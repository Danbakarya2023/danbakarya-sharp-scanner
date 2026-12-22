from __future__ import annotations

import ctypes
import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class CommandResult:
    returncode: int | None
    stdout: str = ""
    stderr: str = ""
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and self.error is None


class WindowsServiceError(RuntimeError):
    pass


def is_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
        return False


def powershell_literal(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def run_powershell(script: str, timeout: int = 30) -> CommandResult:
    if os.name != "nt":
        return CommandResult(
            None, error="Windows PowerShell integration is only available on Windows."
        )
    try:
        completed = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                script,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            shell=False,
            check=False,
        )
    except FileNotFoundError as exc:
        return CommandResult(None, error=f"PowerShell was not found: {exc}")
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else exc.stdout
        stderr = exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else exc.stderr
        return CommandResult(
            None,
            stdout=stdout or "",
            stderr=stderr or "",
            error=f"PowerShell command timed out after {timeout} seconds.",
        )
    return CommandResult(
        completed.returncode, completed.stdout.strip(), completed.stderr.strip()
    )


def _require_success(result: CommandResult, operation: str) -> str:
    if not result.ok:
        detail = result.error or result.stderr or result.stdout or "No details returned."
        raise WindowsServiceError(f"{operation} failed: {detail}")
    return result.stdout


def _json_result(result: CommandResult, operation: str) -> Any:
    output = _require_success(result, operation)
    if not output:
        raise WindowsServiceError(f"{operation} returned no data.")
    try:
        return json.loads(output)
    except json.JSONDecodeError as exc:
        raise WindowsServiceError(
            f"{operation} returned invalid JSON: {exc}"
        ) from exc


def get_defender_status() -> dict[str, Any]:
    script = (
        "$ErrorActionPreference='Stop'; "
        "Get-MpComputerStatus | Select-Object AntivirusEnabled, "
        "RealTimeProtectionEnabled, AntivirusSignatureLastUpdated, "
        "QuickScanStartTime, QuickScanEndTime, FullScanEndTime | "
        "ConvertTo-Json -Compress"
    )
    value = _json_result(run_powershell(script, timeout=30), "Defender status")
    if not isinstance(value, dict):
        raise WindowsServiceError("Defender status returned an unexpected data shape.")
    return value


def get_firewall_profiles() -> list[dict[str, Any]]:
    script = (
        "$ErrorActionPreference='Stop'; "
        "$items = @(Get-NetFirewallProfile | "
        "Select-Object Name, Enabled); "
        "ConvertTo-Json -InputObject $items -Compress"
    )
    value = _json_result(run_powershell(script, timeout=30), "Firewall status")
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    raise WindowsServiceError("Firewall status returned an unexpected data shape.")


def start_defender_scan(scan_type: str, scan_path: str | None = None) -> str:
    if scan_type not in {"QuickScan", "FullScan", "CustomScan"}:
        raise ValueError("Unsupported Defender scan type.")
    if scan_type == "CustomScan":
        if not scan_path:
            raise ValueError("A path is required for a custom scan.")
        target = Path(scan_path).expanduser().resolve()
        if not target.exists():
            raise FileNotFoundError(f"Scan target does not exist: {target}")
        script = (
            "$ErrorActionPreference='Stop'; try { "
            "Start-MpScan -ScanType CustomScan "
            f"-ScanPath {powershell_literal(str(target))}; "
            "Write-Output 'Microsoft Defender accepted the custom scan request.' "
            "} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }"
        )
    else:
        script = (
            "$ErrorActionPreference='Stop'; try { "
            f"Start-MpScan -ScanType {scan_type}; "
            "Write-Output 'Microsoft Defender accepted the scan request.' "
            "} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }"
        )
    result = run_powershell(script, timeout=60)
    return _require_success(result, "Microsoft Defender scan")


def get_defender_threats() -> list[dict[str, Any]]:
    script = (
        "$ErrorActionPreference='Stop'; "
        "$items = @(Get-MpThreatDetection | Select-Object "
        "InitialDetectionTime, ThreatID, ActionSuccess, Resources); "
        "ConvertTo-Json -InputObject $items -Compress -Depth 4"
    )
    value = _json_result(run_powershell(script, timeout=45), "Defender threat history")
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    raise WindowsServiceError("Defender threat history returned an unexpected data shape.")


def get_pending_updates() -> dict[str, Any]:
    script = r"""
$ErrorActionPreference = 'Stop'
try {
    $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    $result = $searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0")
    $updates = @()
    foreach ($update in $result.Updates) {
        $updates += [pscustomobject]@{
            Title = $update.Title
            MsrcSeverity = $update.MsrcSeverity
            IsDownloaded = $update.IsDownloaded
        }
    }
    [pscustomobject]@{
        Available = $true
        Count = $updates.Count
        Updates = $updates
    } | ConvertTo-Json -Compress -Depth 4
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
"""
    value = _json_result(
        run_powershell(script, timeout=180), "Windows Update audit"
    )
    if not isinstance(value, dict):
        raise WindowsServiceError("Windows Update audit returned an unexpected data shape.")
    return value


def get_recent_critical_events(hours: int = 24, limit: int = 25) -> list[dict[str, Any]]:
    if hours < 1 or limit < 1 or limit > 100:
        raise ValueError("Event query bounds are invalid.")
    script = (
        "$ErrorActionPreference='Stop'; "
        f"$start = (Get-Date).AddHours(-{hours}); "
        "$items = @(Get-WinEvent -FilterHashtable "
        "@{LogName='System'; Level=1; StartTime=$start} "
        f"-MaxEvents {limit} -ErrorAction SilentlyContinue | "
        "Select-Object TimeCreated, Id, ProviderName, LevelDisplayName, Message); "
        "ConvertTo-Json -InputObject $items -Compress -Depth 3"
    )
    value = _json_result(
        run_powershell(script, timeout=45), "Recent critical event query"
    )
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    raise WindowsServiceError("Event query returned an unexpected data shape.")


def get_file_signature(path: str) -> dict[str, Any]:
    target = Path(path).expanduser().resolve(strict=True)
    if not target.is_file():
        raise ValueError("Signature checks require a file.")
    script = (
        "$ErrorActionPreference='Stop'; "
        f"$s = Get-AuthenticodeSignature -LiteralPath {powershell_literal(str(target))}; "
        "$signer = $null; if ($s.SignerCertificate) {$signer = $s.SignerCertificate.Subject}; "
        "[pscustomobject]@{Status=$s.Status; StatusMessage=$s.StatusMessage; "
        "Signer=$signer} "
        "| ConvertTo-Json -Compress"
    )
    value = _json_result(
        run_powershell(script, timeout=30), "Authenticode signature check"
    )
    if not isinstance(value, dict):
        raise WindowsServiceError("Signature check returned an unexpected data shape.")
    return value
