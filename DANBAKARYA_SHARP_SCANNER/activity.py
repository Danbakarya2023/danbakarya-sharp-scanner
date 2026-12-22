from __future__ import annotations

import sqlite3
from tkinter import messagebox
from typing import Any

import customtkinter as ctk

from database import ScannerDatabase
from modules.ui import BasePage, action_button, run_background
from report_generator import export_activity_report


class ActivityPage(BasePage):
    def __init__(self, parent: Any, database: ScannerDatabase) -> None:
        super().__init__(
            parent,
            "Recent Activity",
            "Locally stored scan requests, security checks, and repair operations.",
        )
        self.database = database
        controls = ctk.CTkFrame(self.content, fg_color="transparent")
        controls.pack(fill="x", padx=4, pady=8)
        action_button(controls, "Refresh activity", self.refresh).pack(
            side="left", padx=4
        )
        action_button(controls, "Export activity PDF", self.export_pdf).pack(
            side="left", padx=4
        )
        action_button(controls, "Clear history", self.clear_history).pack(
            side="left", padx=4
        )
        self.output = self.add_output(height=420)
        self.scans: list[dict[str, object]] = []
        self.events: list[dict[str, object]] = []
        self.repairs: list[dict[str, object]] = []
        self.refresh()

    def refresh(self) -> None:
        def succeeded(
            result: tuple[
                list[dict[str, object]],
                list[dict[str, object]],
                list[dict[str, object]],
            ]
        ) -> None:
            self.scans, self.events, self.repairs = result
            lines = ["SCAN REQUESTS"]
            lines.extend(
                f"{item['started_at']} | {item['scan_type']} | {item['status']} | {item['summary']}"
                for item in self.scans
            )
            if not self.scans:
                lines.append("No scan requests recorded.")
            lines.extend(["", "SECURITY EVENTS"])
            lines.extend(
                f"{item['created_at']} | {item['severity']} | {item['event_type']} | {item['details']}"
                for item in self.events
            )
            if not self.events:
                lines.append("No security events recorded.")
            lines.extend(["", "REPAIR / DIAGNOSTIC OPERATIONS"])
            lines.extend(
                f"{item['created_at']} | {item['operation']} | {item['status']} | {item['details']}"
                for item in self.repairs
            )
            if not self.repairs:
                lines.append("No repair or diagnostic operations recorded.")
            self.set_output(self.output, "\n".join(lines))
            self.status.configure(text="Activity history refreshed.")

        def collect():
            return (
                self.database.recent_scans(limit=500),
                self.database.recent_security_events(limit=500),
                self.database.recent_repairs(limit=500),
            )

        run_background(
            self,
            collect,
            succeeded,
            lambda error: self.status.configure(text=f"Could not load activity: {error}"),
        )

    def export_pdf(self) -> None:
        try:
            destination = export_activity_report(
                self.database.recent_scans(limit=500),
                self.database.recent_security_events(limit=500),
                repairs=self.database.recent_repairs(limit=500),
            )
        except (OSError, sqlite3.Error) as exc:
            self.status.configure(text=f"Activity report export failed: {exc}")
            return
        self.status.configure(text=f"Activity PDF saved: {destination}")

    def clear_history(self) -> None:
        if not messagebox.askyesno(
            "Clear activity history",
            "This permanently clears this app's scan, security-event, and repair history from its local database. Continue?",
            parent=self,
        ):
            return
        try:
            self.database.clear_activity()
        except (OSError, sqlite3.Error) as exc:
            self.status.configure(text=f"Could not clear activity: {exc}")
            return
        self.status.configure(text="Local activity history cleared.")
        self.refresh()
