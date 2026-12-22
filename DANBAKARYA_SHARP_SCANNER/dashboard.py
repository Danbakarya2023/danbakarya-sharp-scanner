from __future__ import annotations

import tkinter as tk
from tkinter import messagebox
from typing import Any

import customtkinter as ctk

from database import ScannerDatabase
from modules.ui import BasePage, action_button, run_background
from performance import PerformanceMonitor, PerformanceSnapshot
from privacy import audit_windows_privacy
from system_health import HealthCheck, overall_score, score_checks
from windows_services import (
    WindowsServiceError,
    get_defender_status,
    get_firewall_profiles,
    get_recent_critical_events,
)


def _known_bool(value: Any) -> bool | None:
    return value if isinstance(value, bool) else None


def collect_dashboard_data(
    database: ScannerDatabase, monitor: PerformanceMonitor
) -> dict[str, Any]:
    performance = monitor.sample()
    errors: list[str] = []
    try:
        defender = get_defender_status()
    except WindowsServiceError as exc:
        defender = {}
        errors.append(str(exc))
    try:
        firewall = get_firewall_profiles()
        firewall_enabled: bool | None = (
            all(item.get("Enabled") is True for item in firewall)
            if firewall
            else None
        )
    except WindowsServiceError as exc:
        firewall_enabled = None
        errors.append(str(exc))
    try:
        privacy = audit_windows_privacy()
    except OSError as exc:
        privacy = []
        errors.append(f"Privacy audit failed: {exc}")
    try:
        critical_events = get_recent_critical_events(hours=24)
    except WindowsServiceError as exc:
        critical_events = None
        errors.append(str(exc))

    security_checks = [
        HealthCheck(
            "Antivirus enabled",
            _known_bool(defender.get("AntivirusEnabled")),
            str(defender.get("AntivirusEnabled", "Not Available")),
        ),
        HealthCheck(
            "Real-time protection",
            _known_bool(defender.get("RealTimeProtectionEnabled")),
            str(defender.get("RealTimeProtectionEnabled", "Not Available")),
        ),
        HealthCheck(
            "Firewall profiles",
            firewall_enabled,
            "All returned profiles enabled"
            if firewall_enabled is True
            else "One or more profiles disabled"
            if firewall_enabled is False
            else "Not Available",
        ),
    ]
    performance_checks = [
        HealthCheck(
            "CPU load below 90%",
            performance.cpu_percent < 90 if performance.cpu_percent is not None else None,
            f"{performance.cpu_percent:.1f}%" if performance.cpu_percent is not None else "Not Available",
        ),
        HealthCheck(
            "Memory use below 90%",
            performance.memory_percent < 90 if performance.memory_percent is not None else None,
            f"{performance.memory_percent:.1f}%" if performance.memory_percent is not None else "Not Available",
        ),
        HealthCheck(
            "System drive use below 95%",
            performance.disk_percent < 95 if performance.disk_percent is not None else None,
            f"{performance.disk_percent:.1f}%" if performance.disk_percent is not None else "Not Available",
        ),
    ]
    privacy_by_name = {item.name: item for item in privacy}
    privacy_checks: list[HealthCheck] = []
    for name in ("Windows advertising ID", "Tailored experiences"):
        finding = privacy_by_name.get(name)
        passed = (
            finding.status == "Disabled"
            if finding is not None and finding.status in {"Enabled", "Disabled"}
            else None
        )
        privacy_checks.append(
            HealthCheck(name, passed, finding.status if finding else "Not Available")
        )
    stability_checks = [
        HealthCheck(
            "Critical system events in the last 24 hours",
            len(critical_events) == 0 if critical_events is not None else None,
            f"{len(critical_events)} events" if critical_events is not None else "Not Available",
        )
    ]

    scores = {
        "Security": score_checks(security_checks),
        "Performance": score_checks(performance_checks),
        "Privacy": score_checks(privacy_checks),
        "Stability": score_checks(stability_checks),
    }
    return {
        "performance": performance,
        "scores": scores,
        "overall": overall_score(list(scores.values())),
        "checks": {
            "Security": security_checks,
            "Performance": performance_checks,
            "Privacy": privacy_checks,
            "Stability": stability_checks,
        },
        "activity": database.recent_security_events(limit=8),
        "defender": defender,
        "firewall_enabled": firewall_enabled,
        "last_scan": database.recent_scans(limit=1),
        "severity_counts": database.vulnerability_severity_counts(),
        "errors": errors,
    }


class DashboardPage(BasePage):
    def __init__(
        self,
        parent: Any,
        database: ScannerDatabase,
        navigate: Any,
        auto_refresh: bool = True,
    ) -> None:
        super().__init__(
            parent,
            "Welcome back!",
            "Your PC overview is based on current Windows diagnostics; unavailable checks are identified.",
        )
        self.database = database
        self.monitor = PerformanceMonitor()
        self.navigate = navigate
        self._refreshing = False

        actions = ctk.CTkFrame(self.content, fg_color="transparent")
        actions.pack(fill="x", padx=8, pady=(4, 10))
        action_button(actions, "Refresh diagnostics", self.refresh).pack(
            side="left", padx=(0, 8)
        )
        action_button(actions, "Open Quick Scan", lambda: self.navigate("Quick Scan")).pack(side="left")

        hero = ctk.CTkFrame(self.content, fg_color="transparent")
        hero.pack(fill="x", padx=8, pady=(6, 10))
        shield = tk.Canvas(
            hero,
            width=92,
            height=98,
            bg="#0A1322",
            highlightthickness=0,
        )
        shield.pack(side="left", padx=(0, 14))
        points = (46, 7, 82, 20, 77, 59, 46, 88, 15, 59, 10, 20)
        shield.create_polygon(
            points, fill="#0C4B91", outline="#45C8FF", width=4, smooth=True
        )
        shield.create_polygon(
            (46, 17, 72, 26, 68, 55, 46, 76, 24, 55, 20, 26),
            fill="#1266D6",
            outline="#8BE5FF",
            width=2,
            smooth=True,
        )
        shield.create_line(
            32, 45, 43, 56, 61, 36, fill="#80F0B0", width=5, capstyle="round"
        )
        self.overall_label = ctk.CTkLabel(
            hero,
            text="System Health: Not Available",
            font=ctk.CTkFont(size=22, weight="bold"),
            text_color="#65C8FF",
        )
        self.overall_label.pack(side="left", anchor="center")

        self.protection_label = ctk.CTkLabel(
            self.content,
            text="Protection: Not Available | Defender signature: Not Available | Last scan request: Not Available",
            anchor="w",
            text_color="#C7D7EA",
            font=ctk.CTkFont(size=12),
        )
        self.protection_label.pack(fill="x", padx=12, pady=(0, 10))

        quick_actions = ctk.CTkFrame(self.content, fg_color="transparent")
        quick_actions.pack(fill="x", padx=4, pady=(2, 8))
        quick_action_items = [
            ("Quick Scan", "Quick Scan"),
            ("Privacy Scan", "Spyware & Privacy"),
            ("Vulnerability Check", "Vulnerabilities"),
            ("Malware Removal", "Malware Removal"),
            ("App Updates", "Settings"),
        ]
        for column, (title, page_name) in enumerate(quick_action_items):
            quick_actions.grid_columnconfigure(column, weight=1)
            card = ctk.CTkFrame(
                quick_actions,
                fg_color="#14243A",
                border_color="#213B5C",
                border_width=1,
                corner_radius=10,
            )
            card.grid(row=0, column=column, sticky="nsew", padx=4)
            ctk.CTkLabel(
                card, text=title, text_color="#DCE8F7", wraplength=130
            ).pack(anchor="w", padx=10, pady=(10, 4))
            action_button(
                card,
                "Open",
                lambda page=page_name: self.navigate(page),
            ).pack(fill="x", padx=8, pady=(0, 10))

        self.score_cards: dict[str, ctk.CTkLabel] = {}
        score_row = ctk.CTkFrame(self.content, fg_color="transparent")
        score_row.pack(fill="x", padx=4, pady=4)
        for column, name in enumerate(("Security", "Performance", "Privacy", "Stability")):
            score_row.grid_columnconfigure(column, weight=1)
            card = ctk.CTkFrame(
                score_row,
                fg_color="#14243A",
                border_color="#213B5C",
                border_width=1,
                corner_radius=12,
            )
            card.grid(row=0, column=column, sticky="nsew", padx=5)
            ctk.CTkLabel(
                card, text=name, text_color="#91A9C6", font=ctk.CTkFont(size=12)
            ).pack(anchor="w", padx=14, pady=(12, 4))
            label = ctk.CTkLabel(
                card,
                text="Not Available",
                text_color="#F2F7FF",
                font=ctk.CTkFont(size=16, weight="bold"),
                wraplength=155,
            )
            label.pack(anchor="w", padx=14, pady=(0, 14))
            self.score_cards[name] = label

        self.issue_summary = ctk.CTkLabel(
            self.content,
            text="Vulnerability summary: no audit recorded yet.",
            anchor="w",
            text_color="#C7D7EA",
        )
        self.issue_summary.pack(fill="x", padx=12, pady=(8, 2))
        action_button(
            self.content,
            "View vulnerability findings",
            lambda: self.navigate("Vulnerabilities"),
        ).pack(anchor="w", padx=10, pady=(0, 8))

        self.metrics_label = ctk.CTkLabel(
            self.content,
            text="CPU: Not Available   RAM: Not Available   Disk: Not Available   Network: Not Available",
            anchor="w",
            text_color="#DCE8F7",
            font=ctk.CTkFont(size=13),
        )
        self.metrics_label.pack(fill="x", padx=12, pady=(14, 8))

        activity_actions = ctk.CTkFrame(self.content, fg_color="transparent")
        activity_actions.pack(fill="x", padx=4, pady=(12, 2))
        ctk.CTkLabel(
            activity_actions,
            text="Recent Activity",
            font=ctk.CTkFont(size=15, weight="bold"),
            text_color="#F2F7FF",
        ).pack(side="left", padx=6)
        action_button(
            activity_actions,
            "View all",
            lambda: self.navigate("Recent Activity"),
        ).pack(side="right", padx=4)
        action_button(
            activity_actions, "Clear history", self.clear_history
        ).pack(side="right", padx=4)
        self.activity_output = self.add_output(height=150)
        self.set_output(
            self.activity_output,
            "Recent security events\nNo events have been recorded by this application yet.",
        )
        if auto_refresh:
            self.refresh()

    def refresh(self) -> None:
        if self._refreshing:
            return
        self._refreshing = True
        self.status.configure(text="Collecting Windows diagnostics...")

        def succeeded(data: dict[str, Any]) -> None:
            self._refreshing = False
            overall = data["overall"]
            self.overall_label.configure(
                text=(
                    f"System Health: {overall}/100"
                    if overall is not None
                    else "System Health: Not Available"
                )
            )
            for name, score in data["scores"].items():
                value = (
                    f"{score.value}/100"
                    if score.value is not None
                    else "Not Available"
                )
                self.score_cards[name].configure(
                    text=f"{value}\n{score.available_checks}/{score.total_checks} checks"
                )
            metrics: PerformanceSnapshot = data["performance"]
            cpu = f"{metrics.cpu_percent:.1f}%" if metrics.cpu_percent is not None else "Not Available"
            memory = f"{metrics.memory_percent:.1f}%" if metrics.memory_percent is not None else "Not Available"
            disk = f"{metrics.disk_percent:.1f}%" if metrics.disk_percent is not None else "Not Available"
            upload = (
                f"{metrics.upload_bytes_per_second / 1024:.1f} KB/s"
                if metrics.upload_bytes_per_second is not None
                else "Sampling..."
            )
            download = (
                f"{metrics.download_bytes_per_second / 1024:.1f} KB/s"
                if metrics.download_bytes_per_second is not None
                else "Sampling..."
            )
            self.metrics_label.configure(
                text=f"CPU {cpu}   RAM {memory}   Disk {disk}   Network ↑ {upload} / ↓ {download}"
            )
            defender = data["defender"]
            realtime = defender.get("RealTimeProtectionEnabled", "Not Available")
            signature = defender.get(
                "AntivirusSignatureLastUpdated", "Not Available"
            )
            last_scan = (
                f"{data['last_scan'][0]['started_at']} ({data['last_scan'][0]['status']})"
                if data["last_scan"]
                else "Not Available"
            )
            self.protection_label.configure(
                text=f"Real-time protection: {realtime} | "
                f"Firewall: {data['firewall_enabled'] if data['firewall_enabled'] is not None else 'Not Available'} | "
                f"Defender signature updated: {signature} | Last scan request: {last_scan}"
            )
            severity_counts = data["severity_counts"]
            if severity_counts:
                self.issue_summary.configure(
                    text="Vulnerability findings: "
                    + " | ".join(
                        f"{severity}: {severity_counts.get(severity, 0)}"
                        for severity in ("Critical", "High", "Medium", "Low")
                    )
                    + " | Not Available: "
                    + str(severity_counts.get("Not Available", 0))
                )
            else:
                self.issue_summary.configure(
                    text="Vulnerability summary: no audit recorded yet."
                )
            lines = ["Recent security events"]
            if data["activity"]:
                for event in data["activity"]:
                    lines.append(
                        f"[{event['created_at']}] {event['severity']}: "
                        f"{event['event_type']} - {event['details']}"
                    )
            else:
                lines.append(
                    "No events have been recorded by this application yet. "
                    "This does not mean Defender found no threats."
                )
            if data["errors"]:
                lines.extend(["", "Unavailable checks:"])
                lines.extend(f"- {error}" for error in data["errors"])
            self.set_output(self.activity_output, "\n".join(lines))
            self.status.configure(text="Diagnostics refreshed.")

        def failed(error: Exception) -> None:
            self._refreshing = False
            self.status.configure(text=f"Diagnostic refresh failed: {error}")
            self.set_output(self.activity_output, f"ERROR: {error}")

        run_background(
            self,
            lambda: collect_dashboard_data(self.database, self.monitor),
            succeeded,
            failed,
        )

    def clear_history(self) -> None:
        if not messagebox.askyesno(
            "Clear activity history",
            "This clears this app's local scan, security-event, and repair history. Continue?",
            parent=self,
        ):
            return
        self.database.clear_activity()
        self.refresh()
