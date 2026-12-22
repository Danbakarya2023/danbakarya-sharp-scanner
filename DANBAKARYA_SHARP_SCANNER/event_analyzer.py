from __future__ import annotations

from tkinter import filedialog
from typing import Any

import customtkinter as ctk

from modules.ui import BasePage, action_button, run_background
from report_generator import generate_pdf_report
from windows_services import WindowsServiceError, _json_result, run_powershell

LOG_NAMES = ("System", "Application", "Security")
LEVELS: dict[str, int | None] = {
    "All": None,
    "Critical": 1,
    "Error": 2,
    "Warning": 3,
    "Information": 4,
}


def query_event_log(
    log_name: str, level_name: str = "All", limit: int = 100
) -> list[dict[str, Any]]:
    if log_name not in LOG_NAMES:
        raise ValueError("Unsupported Windows event log.")
    if level_name not in LEVELS:
        raise ValueError("Unsupported event severity filter.")
    if not 1 <= limit <= 500:
        raise ValueError("Event limit must be between 1 and 500.")

    level = LEVELS[level_name]
    level_filter = f"; Level={level}" if level is not None else ""
    script = f"""
$ErrorActionPreference = 'Stop'
try {{
    $start = (Get-Date).AddDays(-7)
    $events = @(Get-WinEvent -FilterHashtable @{{LogName='{log_name}'; StartTime=$start{level_filter}}} -MaxEvents {limit})
    $items = @()
    foreach ($event in $events) {{
        $message = [string]$event.Message
        if ($message.Length -gt 4000) {{ $message = $message.Substring(0, 4000) + '...' }}
        $items += [pscustomobject]@{{
            TimeCreated = $event.TimeCreated
            Id = $event.Id
            ProviderName = $event.ProviderName
            LevelDisplayName = $event.LevelDisplayName
            Message = $message
        }}
    }}
    ConvertTo-Json -InputObject $items -Compress -Depth 3
}} catch {{
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}}
"""
    value = _json_result(
        run_powershell(script, timeout=60), f"{log_name} event log query"
    )
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    raise WindowsServiceError("Event log query returned an unexpected data shape.")


class EventAnalyzerPage(BasePage):
    def __init__(self, parent: Any) -> None:
        super().__init__(
            parent,
            "Event Log Analyzer",
            "Reads recent Windows events from the selected log; Security log access may require Administrator permission.",
        )
        controls = ctk.CTkFrame(self.content, fg_color="transparent")
        controls.pack(fill="x", padx=8, pady=8)
        self.log_menu = ctk.CTkOptionMenu(controls, values=list(LOG_NAMES))
        self.log_menu.pack(side="left", padx=4)
        self.level_menu = ctk.CTkOptionMenu(controls, values=list(LEVELS))
        self.level_menu.pack(side="left", padx=4)
        self.limit_entry = ctk.CTkEntry(
            controls, width=100, placeholder_text="1-500 events"
        )
        self.limit_entry.insert(0, "100")
        self.limit_entry.pack(side="left", padx=4)
        action_button(controls, "Search events", self.refresh).pack(
            side="left", padx=4
        )
        action_button(controls, "Export PDF", self.export_pdf).pack(
            side="left", padx=4
        )
        self.output = self.add_output(height=420)
        self.events: list[dict[str, Any]] = []

    def refresh(self) -> None:
        try:
            limit = int(self.limit_entry.get())
        except ValueError:
            self.status.configure(text="Enter an integer event limit from 1 to 500.")
            return
        log_name = self.log_menu.get()
        level_name = self.level_menu.get()
        self.status.configure(text=f"Reading {log_name} event log...")

        def succeeded(events: list[dict[str, Any]]) -> None:
            self.events = events
            lines = [f"{log_name} events: {len(events)} result(s) in the last 7 days"]
            if not events:
                lines.append("Windows returned no matching events.")
            for event in events:
                lines.extend(
                    [
                        (
                        f"{event.get('TimeCreated', 'Not Available')} | "
                        f"{event.get('LevelDisplayName', 'Not Available')} | "
                        f"Event ID {event.get('Id', 'Not Available')} | "
                        f"{event.get('ProviderName', 'Not Available')}"
                        ),
                        str(event.get("Message", "Not Available")),
                        "",
                    ]
                )
            self.set_output(self.output, "\n".join(lines))
            self.status.configure(text=f"Loaded {len(events)} event(s).")

        run_background(
            self,
            lambda: query_event_log(log_name, level_name, limit),
            succeeded,
            lambda error: self.status.configure(text=f"Event query failed: {error}"),
        )

    def export_pdf(self) -> None:
        if not self.events:
            self.status.configure(text="Search an event log before exporting.")
            return
        destination = filedialog.asksaveasfilename(
            title="Save event log report",
            defaultextension=".pdf",
            filetypes=[("PDF report", "*.pdf")],
        )
        if not destination:
            return
        try:
            result = generate_pdf_report(
                "Windows Event Log Report",
                [
                    (
                        f"{self.log_menu.get()} - {self.level_menu.get()}",
                        [
                            f"{item.get('TimeCreated')} | {item.get('LevelDisplayName')} | "
                            f"Event ID {item.get('Id')} | {item.get('ProviderName')}: "
                            f"{item.get('Message')}"
                            for item in self.events
                        ],
                    )
                ],
                destination,
            )
        except OSError as exc:
            self.status.configure(text=f"Could not export event report: {exc}")
            return
        self.status.configure(text=f"PDF report saved: {result}")
