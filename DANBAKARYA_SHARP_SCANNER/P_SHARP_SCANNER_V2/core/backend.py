from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

if getattr(sys, "frozen", False):
    V2_ROOT = Path(sys._MEIPASS)
    V1_ROOT = V2_ROOT
else:
    V2_ROOT = Path(__file__).resolve().parents[1]
    V1_ROOT = V2_ROOT.parent

for root in (V1_ROOT, V2_ROOT):
    root_string = str(root)
    while root_string in sys.path:
        sys.path.remove(root_string)
sys.path.insert(0, str(V2_ROOT))
if V1_ROOT != V2_ROOT:
    sys.path.insert(1, str(V1_ROOT))

from app_scanner import get_installed_applications
from dashboard import collect_dashboard_data
from database import ScannerDatabase
from disk_cleanup import (
    analyze_user_temp,
    delete_user_temp_contents,
    list_temp_cleanup_items,
)
from event_analyzer import query_event_log
from hardware_diagnostics import collect_hardware_diagnostics
from logger import (
    APP_DATA_DIR,
    LOG_FILE,
    REPORTS_DIR,
    ensure_app_directories,
    get_logger,
)
from malware import get_malware_report
from pc_info import get_pc_information
from performance import PerformanceMonitor
from privacy import audit_windows_privacy
from repair_center import REPAIR_ACTIONS, execute_repair_action
from report_generator import generate_pdf_report
from scanner import submit_scan
from startup_manager import list_startup_manager_entries, set_startup_state
from system_health import HealthCheck, overall_score, score_checks
from update_manager import check_for_updates
from vulnerabilities import (
    VulnerabilityFinding,
    audit_vulnerabilities,
)
from windows_services import (
    WindowsServiceError,
    _json_result,
    get_defender_status,
    get_firewall_profiles,
    get_pending_updates,
    is_admin,
    run_powershell,
)

__all__ = [
    "APP_DATA_DIR",
    "LOG_FILE",
    "REPAIR_ACTIONS",
    "REPORTS_DIR",
    "V1_ROOT",
    "V2_ROOT",
    "HealthCheck",
    "PerformanceMonitor",
    "ScannerDatabase",
    "analyze_user_temp",
    "audit_vulnerabilities",
    "audit_windows_privacy",
    "check_for_updates",
    "collect_dashboard_data",
    "collect_hardware_diagnostics",
    "collect_v2_dashboard_data",
    "collect_v2_pc_information",
    "collect_v2_vulnerability_audit",
    "delete_user_temp_contents",
    "ensure_app_directories",
    "execute_repair_action",
    "generate_pdf_report",
    "get_defender_status",
    "get_firewall_profiles",
    "get_installed_applications",
    "get_logger",
    "get_malware_report",
    "get_pc_information",
    "get_pending_updates",
    "get_security_center_status",
    "is_admin",
    "is_v2_startup_enabled",
    "list_startup_manager_entries",
    "list_temp_cleanup_items",
    "overall_score",
    "query_event_log",
    "score_checks",
    "set_startup_state",
    "set_v2_startup_enabled",
    "submit_scan",
]


V2_STARTUP_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
V2_STARTUP_VALUE = "PSharpScannerToolV2"


def is_v2_startup_enabled() -> bool:
    if sys.platform != "win32":
        return False
    import winreg

    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, V2_STARTUP_KEY, 0, winreg.KEY_READ
        ) as key:
            winreg.QueryValueEx(key, V2_STARTUP_VALUE)
        return True
    except FileNotFoundError:
        return False


def set_v2_startup_enabled(enabled: bool) -> None:
    if sys.platform != "win32":
        raise OSError("Windows startup settings are available only on Windows.")
    import winreg

    if enabled:
        if getattr(sys, "frozen", False):
            command = subprocess.list2cmdline([sys.executable])
        else:
            entry = V1_ROOT / "P_SHARP_SCANNER_V2" / "main.py"
            command = subprocess.list2cmdline([sys.executable, str(entry)])
        with winreg.CreateKeyEx(
            winreg.HKEY_CURRENT_USER, V2_STARTUP_KEY, 0, winreg.KEY_SET_VALUE
        ) as key:
            winreg.SetValueEx(
                key, V2_STARTUP_VALUE, 0, winreg.REG_SZ, command
            )
        return

    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            V2_STARTUP_KEY,
            0,
            winreg.KEY_SET_VALUE,
        ) as key:
            winreg.DeleteValue(key, V2_STARTUP_VALUE)
    except FileNotFoundError:
        return


def get_security_center_status() -> list[dict[str, Any]]:
    script = """
$ErrorActionPreference = 'Stop'
$products = @(Get-CimInstance -Namespace 'root/SecurityCenter2' `
    -ClassName AntiVirusProduct |
    Select-Object displayName, pathToSignedProductExe, productState)
ConvertTo-Json -InputObject $products -Compress -Depth 3
"""
    result = run_powershell(script, timeout=45)
    value = _json_result(result, "Windows Security Center antivirus inventory")
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    raise WindowsServiceError(
        "Windows Security Center returned an unexpected antivirus inventory shape."
    )


def collect_v2_dashboard_data(
    database: ScannerDatabase, monitor: PerformanceMonitor
) -> dict[str, Any]:
    data = collect_dashboard_data(database, monitor)
    try:
        data["security_center"] = get_security_center_status()
    except WindowsServiceError as exc:
        data["security_center"] = {"status": "Not Available", "error": str(exc)}
    return data


def collect_v2_vulnerability_audit() -> tuple[list[Any], list[str]]:
    findings, errors = audit_vulnerabilities()
    try:
        products = get_security_center_status()
    except WindowsServiceError as exc:
        errors.append(str(exc))
        findings.append(
            VulnerabilityFinding(
                "Windows Security Center registration",
                "Not Available",
                str(exc),
                "Review antivirus registration and status in Windows Security.",
            )
        )
    else:
        findings.append(
            VulnerabilityFinding(
                "Windows Security Center registration",
                "Informational" if products else "Not Available",
                (
                    f"Windows reported {len(products)} antivirus product(s): "
                    + ", ".join(
                        str(item.get("displayName", "Not Available"))
                        for item in products
                    )
                    if products
                    else "Windows returned no antivirus products."
                ),
                "Review registered antivirus products in Windows Security; this check does not validate malware signatures.",
            )
        )
    return findings, errors


def collect_v2_pc_information() -> dict[str, Any]:
    return {
        "operating_system": get_pc_information(),
        "hardware_diagnostics": collect_hardware_diagnostics(),
    }
