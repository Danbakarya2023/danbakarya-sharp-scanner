from __future__ import annotations

import csv
import sqlite3
from tkinter import filedialog, messagebox
from typing import Any

import customtkinter as ctk

from database import ScannerDatabase
from event_analyzer import query_event_log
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
        action_button(controls, "Add Security log snapshot", self.load_security_log).pack(
            side="left", padx=4
        )
        action_button(controls, "Export timeline CSV", self.export_csv).pack(
            side="left", padx=4
        )
        filters = ctk.CTkFrame(self.content, fg_color="transparent")
        filters.pack(fill="x", padx=4, pady=(0, 8))
        self.category_menu = ctk.CTkOptionMenu(
            filters, values=["All", "Scan", "Security", "Repair"]
        )
        self.category_menu.pack(side="left", padx=4)
        self.severity_menu = ctk.CTkOptionMenu(
            filters,
            values=["All", "Informational", "Warning", "High", "Medium", "Low", "Critical"],
        )
        self.severity_menu.pack(side="left", padx=4)
        self.search_entry = ctk.CTkEntry(
            filters, width=220, placeholder_text="Search timestamp, title, details..."
        )
        self.search_entry.pack(side="left", padx=4)
        action_button(filters, "Apply timeline filters", self.refresh).pack(
            side="left", padx=4
        )
        self.output = self.add_output(height=420)
        self.scans: list[dict[str, object]] = []
        self.events: list[dict[str, object]] = []
        self.repairs: list[dict[str, object]] = []
        self.timeline: list[dict[str, object]] = []
        self.windows_security_events: list[dict[str, object]] = []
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
            lines = ["SECURITY FORENSIC TIMELINE"]
            timeline = self.database.security_timeline(
                limit=500,
                category=self.category_menu.get(),
                severity=self.severity_menu.get(),
                search=self.search_entry.get(),
            )
            live_events = self.windows_security_events
            for event in live_events:
                level = str(event.get("LevelDisplayName", "Not Available"))
                severity = (
                    "Critical"
                    if level.lower() in {"critical", "error"}
                    else "Warning"
                    if level.lower() == "warning"
                    else "Informational"
                )
                timeline.append(
                    {
                        "timestamp": str(event.get("TimeCreated", "Not Available")),
                        "category": "Security",
                        "severity": severity,
                        "title": f"Windows Event ID {event.get('Id', 'Not Available')}",
                        "details": str(event.get("Message", "Not Available")),
                        "source": f"Windows Security log | {event.get('ProviderName', 'Not Available')}",
                        "reference_id": event.get("Id"),
                    }
                )
            timeline.sort(
                key=lambda item: str(item["timestamp"]),
                reverse=True,
            )
            self.timeline = timeline
            if not timeline:
                lines.append("No timeline records match the current filters.")
            for item in timeline:
                lines.append(
                    f"[{item['timestamp']}] {item['severity']} | {item['category']} | "
                    f"{item['title']} | {item['source']} | {item['details']}"
                )
            lines.extend(
                [
                    "",
                    "Forensic scope:",
                    "- Local records contain app actions and confirmed Windows command operations.",
                    "- Windows Security log snapshot entries are live reads and are not malware-removal claims.",
                    "- Security Event log access may require Administrator permission.",
                ]
            )
            self.set_output(self.output, "\n".join(lines))
            self.status.configure(text=f"Timeline refreshed: {len(timeline)} record(s).")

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

    def load_security_log(self) -> None:
        self.status.configure(text="Reading Windows Security event log...")

        def succeeded(events: list[dict[str, Any]]) -> None:
            self.windows_security_events = events
            self.status.configure(
                text=f"Loaded {len(events)} live Security log record(s)."
            )
            self.refresh()

        run_background(
            self,
            lambda: query_event_log("Security", "All", 100),
            succeeded,
            lambda error: self.status.configure(
                text=f"Windows Security log snapshot failed: {error}"
            ),
        )

    def export_csv(self) -> None:
        if not self.timeline:
            self.status.configure(text="Refresh or add timeline records before exporting.")
            return
        destination = filedialog.asksaveasfilename(
            title="Save security timeline",
            defaultextension=".csv",
            filetypes=[("CSV file", "*.csv")],
        )
        if not destination:
            return
        try:
            with open(destination, "w", newline="", encoding="utf-8-sig") as handle:
                writer = csv.DictWriter(
                    handle,
                    fieldnames=[
                        "timestamp",
                        "category",
                        "severity",
                        "title",
                        "details",
                        "source",
                        "reference_id",
                    ],
                )
                writer.writeheader()
                writer.writerows(self.timeline)
        except OSError as exc:
            self.status.configure(text=f"Timeline CSV export failed: {exc}")
            return
        self.status.configure(text=f"Timeline CSV saved: {destination}")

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
        self.windows_security_events = []
        self.status.configure(text="Local activity history cleared.")
        self.refresh()
