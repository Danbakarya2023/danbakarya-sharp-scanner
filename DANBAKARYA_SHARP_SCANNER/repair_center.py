from __future__ import annotations

import subprocess
from dataclasses import dataclass
from tkinter import messagebox
from typing import Any

import customtkinter as ctk

from database import ScannerDatabase
from logger import get_logger
from modules.ui import BasePage, action_button, run_background
from windows_services import (
    CommandResult,
    WindowsServiceError,
    get_pending_updates,
    is_admin,
    run_powershell,
)


@dataclass(frozen=True)
class RepairAction:
    action_id: str
    title: str
    description: str
    command: tuple[str, ...] | None
    requires_admin: bool
    timeout: int = 180
    powershell: str | None = None


REPAIR_ACTIONS = (
    RepairAction(
        "sfc",
        "SFC /scannow",
        "Scans protected Windows system files and attempts to repair detected corruption.",
        ("sfc.exe", "/scannow"),
        True,
        3600,
    ),
    RepairAction(
        "dism_check",
        "DISM CheckHealth",
        "Checks whether the Windows component store is already marked as corrupted.",
        ("DISM.exe", "/Online", "/Cleanup-Image", "/CheckHealth"),
        True,
        900,
    ),
    RepairAction(
        "dism_scan",
        "DISM ScanHealth",
        "Performs a more detailed component-store corruption scan; it does not restore files.",
        ("DISM.exe", "/Online", "/Cleanup-Image", "/ScanHealth"),
        True,
        3600,
    ),
    RepairAction(
        "dism_restore",
        "DISM RestoreHealth",
        "Attempts to repair the Windows component store using available repair sources.",
        ("DISM.exe", "/Online", "/Cleanup-Image", "/RestoreHealth"),
        True,
        7200,
    ),
    RepairAction(
        "windows_update",
        "Windows Update diagnostics",
        "Searches Windows Update for applicable software updates; does not install updates.",
        None,
        False,
        180,
    ),
    RepairAction(
        "time_status",
        "Windows Time diagnostics",
        "Reads Windows Time service status and synchronization state.",
        ("w32tm.exe", "/query", "/status"),
        False,
        60,
    ),
    RepairAction(
        "time_sync",
        "Synchronize system time",
        "Requests a time synchronization using the Windows Time service.",
        ("w32tm.exe", "/resync"),
        True,
        120,
    ),
    RepairAction(
        "dns",
        "DNS diagnostics",
        "Reads configured DNS servers for network interfaces; does not flush or change DNS.",
        None,
        False,
        45,
        "$ErrorActionPreference='Stop'; Get-DnsClientServerAddress | "
        "Select-Object InterfaceAlias, AddressFamily, ServerAddresses | "
        "ConvertTo-Json -Compress -Depth 3",
    ),
    RepairAction(
        "dns_flush",
        "Flush DNS cache",
        "Clears the local Windows DNS resolver cache; it does not change configured DNS servers.",
        ("ipconfig.exe", "/flushdns"),
        False,
        45,
    ),
    RepairAction(
        "update_service",
        "Windows Update service diagnostics",
        "Reads Windows Update service state and start mode; does not change the service.",
        None,
        False,
        45,
        "$ErrorActionPreference='Stop'; Get-CimInstance Win32_Service "
        "-Filter \"Name='wuauserv'\" | Select-Object Name, State, StartMode | "
        "ConvertTo-Json -Compress -Depth 3",
    ),
    RepairAction(
        "disk_health",
        "Disk health information",
        "Reads Windows physical-disk health fields where the storage provider supports them.",
        None,
        False,
        60,
        "$ErrorActionPreference='Stop'; Get-PhysicalDisk | "
        "Select-Object FriendlyName, MediaType, OperationalStatus, HealthStatus, Size | "
        "ConvertTo-Json -Compress -Depth 3",
    ),
    RepairAction(
        "network",
        "Network diagnostics",
        "Reads network adapter state and link speed; does not reset network settings.",
        None,
        False,
        45,
        "$ErrorActionPreference='Stop'; Get-NetAdapter | "
        "Select-Object Name, Status, LinkSpeed, InterfaceDescription | "
        "ConvertTo-Json -Compress -Depth 3",
    ),
)


def _run_executable(action: RepairAction) -> CommandResult:
    if action.command is None:
        raise ValueError(f"{action.title} has no executable command.")
    try:
        completed = subprocess.run(
            list(action.command),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=action.timeout,
            shell=False,
            check=False,
        )
    except FileNotFoundError as exc:
        return CommandResult(None, error=f"Command was not found: {exc}")
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else exc.stdout
        stderr = exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else exc.stderr
        return CommandResult(
            None,
            stdout=stdout or "",
            stderr=stderr or "",
            error=f"{action.title} timed out after {action.timeout} seconds.",
        )
    return CommandResult(
        completed.returncode, completed.stdout.strip(), completed.stderr.strip()
    )


def execute_repair_action(
    action_id: str, database: ScannerDatabase
) -> dict[str, Any]:
    action = next(
        (item for item in REPAIR_ACTIONS if item.action_id == action_id), None
    )
    if action is None:
        raise ValueError("Unknown repair action.")

    record_id = database.record_repair(
        action.title, "Started", action.description
    )
    logger = get_logger()
    logger.info("Started repair/diagnostic action: %s", action.action_id)
    try:
        if action_id == "windows_update":
            update_result = get_pending_updates()
            output = (
                f"Windows Update search completed. Applicable updates: "
                f"{update_result.get('Count', 'Not Available')}.\n"
                f"Details: {update_result.get('Updates', [])}"
            )
            result = CommandResult(0, output)
        elif action.powershell is not None:
            result = run_powershell(action.powershell, timeout=action.timeout)
        else:
            result = _run_executable(action)
    except (OSError, ValueError, WindowsServiceError) as exc:
        details = f"ERROR: {exc}"
        database.update_repair(record_id, "Failed", details)
        logger.exception("Repair/diagnostic action failed: %s", action.action_id)
        database.record_security_event(
            "Repair/diagnostic failed", "Warning", f"{action.title}: {exc}"
        )
        return {
            "title": action.title,
            "status": "Failed",
            "returncode": None,
            "output": details,
            "verification": "The operation did not complete.",
        }

    detail_text = "\n".join(
        part for part in (result.stdout, result.stderr, result.error or "") if part
    )
    if not result.ok:
        status = "Failed"
        detail_text = detail_text or "No command output was returned."
        verification = "Failure reported by the command or operating system."
    else:
        status = "Command completed"
        verification = (
            "Windows returned exit code 0. Review the command output; "
            "this is not an independent proof that the system was repaired."
        )
    database.update_repair(
        record_id,
        status,
        f"Exit code: {result.returncode}\n{detail_text[:12000]}",
    )
    database.record_security_event(
        f"Repair/diagnostic {status.lower()}",
        "Informational" if result.ok else "Warning",
        f"{action.title}; exit code={result.returncode}",
    )
    logger.info(
        "Finished repair/diagnostic action %s with exit code %s",
        action.action_id,
        result.returncode,
    )
    return {
        "title": action.title,
        "status": status,
        "returncode": result.returncode,
        "output": detail_text[:12000] or "(No output returned.)",
        "verification": verification,
    }


class RepairCenterPage(BasePage):
    def __init__(self, parent: Any, database: ScannerDatabase) -> None:
        super().__init__(
            parent,
            "Windows Repair Center",
            "Every operation explains its effect, asks for confirmation, and records the result.",
        )
        self.database = database
        self.admin_label = ctk.CTkLabel(
            self.content,
            text=(
                "Administrator permissions are available."
                if is_admin()
                else "Standard user session; protected repairs may be denied. "
                "No UAC restrictions are bypassed."
            ),
            text_color="#73D9A2" if is_admin() else "#FFCC73",
            anchor="w",
        )
        self.admin_label.pack(fill="x", padx=10, pady=(4, 8))
        buttons = ctk.CTkFrame(self.content, fg_color="transparent")
        buttons.pack(fill="x", padx=4, pady=4)
        for action in REPAIR_ACTIONS:
            action_button(
                buttons,
                action.title,
                lambda action_id=action.action_id: self.run_action(action_id),
            ).pack(fill="x", padx=4, pady=3)
        self.output = self.add_output(height=320)

    def run_action(self, action_id: str) -> None:
        action = next(
            item for item in REPAIR_ACTIONS if item.action_id == action_id
        )
        admin_note = (
            "\n\nThis action normally requires Administrator permission. "
            "Running under a standard account may fail."
            if action.requires_admin and not is_admin()
            else ""
        )
        if not messagebox.askyesno(
            f"Confirm {action.title}",
            f"{action.description}{admin_note}\n\nContinue?",
            parent=self,
        ):
            return
        self.status.configure(text=f"Running {action.title}...")
        self.set_output(
            self.output,
            f"Starting {action.title}...\nThis operation may take several minutes.",
        )

        def succeeded(result: dict[str, Any]) -> None:
            text = (
                f"{result['title']}\nStatus: {result['status']}\n"
                f"Exit code: {result['returncode']}\n"
                f"Verification: {result['verification']}\n\n"
                f"{result['output']}"
            )
            self.set_output(self.output, text)
            self.status.configure(
                text=f"{result['title']}: {result['status']}; see output and repair history."
            )

        run_background(
            self,
            lambda: execute_repair_action(action_id, self.database),
            succeeded,
            lambda error: self.status.configure(text=f"Repair action failed: {error}"),
        )

    def refresh(self) -> None:
        records = self.database.recent_repairs()
        lines = ["RECENT REPAIR / DIAGNOSTIC HISTORY"]
        lines.extend(
            f"{item['created_at']} | {item['operation']} | {item['status']}\n{item['details']}"
            for item in records
        )
        if not records:
            lines.append("No repair or diagnostic operations have been recorded.")
        self.set_output(self.output, "\n\n".join(lines))
