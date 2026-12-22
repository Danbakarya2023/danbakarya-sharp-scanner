from __future__ import annotations

from typing import Any

import customtkinter as ctk

from database import ScannerDatabase
from modules.ui import BasePage, action_button, run_background
from windows_services import WindowsServiceError, start_defender_scan


def submit_scan(
    database: ScannerDatabase,
    scan_type: str,
    scan_path: str | None = None,
) -> int:
    scan_id = database.record_scan(scan_type, "Requested", "Waiting for Defender.")
    try:
        response = start_defender_scan(scan_type, scan_path)
    except (WindowsServiceError, FileNotFoundError, ValueError) as exc:
        database.finish_scan(scan_id, "Failed", str(exc))
        database.record_security_event(
            "Defender scan request failed", "Warning", str(exc)
        )
        raise
    summary = (
        "Defender accepted the scan request. Scan completion and any remediation "
        "must be confirmed in Windows Security or Defender history."
    )
    database.finish_scan(scan_id, "Submitted", summary)
    database.record_security_event(
        "Defender scan requested", "Informational", response or summary
    )
    return scan_id


class ScannerPage(BasePage):
    def __init__(self, parent: Any, database: ScannerDatabase) -> None:
        super().__init__(
            parent,
            "Quick scan",
            "Requests a Microsoft Defender quick scan and records the request locally.",
        )
        self.database = database
        panel = ctk.CTkFrame(self.content, fg_color="#14243A", corner_radius=12)
        panel.pack(fill="x", padx=8, pady=8)
        ctk.CTkLabel(
            panel,
            text=(
                "Defender controls the scan and its remediation. This app reports that "
                "a request was accepted; it does not invent a completion result."
            ),
            wraplength=800,
            justify="left",
            text_color="#C7D7EA",
        ).pack(anchor="w", padx=18, pady=(16, 10))
        action_button(panel, "Start Defender Quick Scan", self.start_quick_scan).pack(
            anchor="w", padx=18, pady=(0, 16)
        )
        self.progress = ctk.CTkProgressBar(self.content, mode="indeterminate")
        self.progress.pack(fill="x", padx=10, pady=(6, 4))
        self.progress.set(0)
        action_button(self.content, "Refresh scan history", self.refresh_history).pack(
            anchor="w", padx=8, pady=(12, 4)
        )
        self.history_output = self.add_output(height=320)
        self.refresh_history()

    def start_quick_scan(self) -> None:
        self.status.configure(text="Submitting scan request to Microsoft Defender...")
        self.progress.start()

        def succeeded(scan_id: int) -> None:
            self.progress.stop()
            self.status.configure(
                text=f"Defender accepted the request (history ID {scan_id}). Completion is not yet confirmed."
            )
            self.refresh_history()

        def failed(error: Exception) -> None:
            self.progress.stop()
            self.status.configure(text=f"Defender scan request failed: {error}")

        run_background(
            self,
            lambda: submit_scan(self.database, "QuickScan"),
            succeeded,
            failed,
        )

    def refresh_history(self) -> None:
        def succeeded(records: list[dict[str, object]]) -> None:
            lines = ["Local scan request history"]
            if not records:
                lines.append("No scan requests have been recorded.")
            for record in records:
                lines.append(
                    f"#{record['id']}  {record['started_at']}  {record['scan_type']}  "
                    f"{record['status']}\n{record['summary']}"
                )
            self.set_output(self.history_output, "\n\n".join(lines))

        run_background(
            self,
            lambda: self.database.recent_scans(),
            succeeded,
            lambda error: self.status.configure(text=f"Could not load history: {error}"),
        )
