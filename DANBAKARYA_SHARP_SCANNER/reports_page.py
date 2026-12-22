from __future__ import annotations

from tkinter import filedialog
from typing import Any

import customtkinter as ctk

from database import ScannerDatabase
from hardware_diagnostics import collect_hardware_diagnostics
from logger import get_logger
from malware import get_malware_report
from modules.ui import BasePage, action_button, run_background
from pc_info import get_pc_information
from performance import PerformanceMonitor
from privacy import audit_windows_privacy
from report_generator import generate_pdf_report
from vulnerabilities import audit_vulnerabilities
from windows_services import get_defender_status, get_firewall_profiles

REPORT_TYPES = (
    "Full PC Report",
    "Security Report",
    "Quick Scan Report",
    "Malware Report",
    "Vulnerability Report",
    "Hardware Report",
    "Performance Report",
    "Repair Report",
    "Privacy Report",
    "Recent Activity Report",
)


def _lines(value: Any) -> list[str]:
    if isinstance(value, dict):
        return [f"{key}: {nested}" for key, nested in value.items()]
    if isinstance(value, list):
        return [str(item) for item in value] or ["No records returned."]
    return [str(value)]


def collect_report_sections(
    report_type: str, database: ScannerDatabase
) -> list[tuple[str, list[str]]]:
    if report_type not in REPORT_TYPES:
        raise ValueError("Unsupported report type.")
    if report_type in {"Full PC Report", "Hardware Report"}:
        hardware = collect_hardware_diagnostics()
        pc = get_pc_information()
        sections = [
            ("PC information", _lines(pc)),
            ("Hardware diagnostics", _lines(hardware)),
        ]
        if report_type == "Full PC Report":
            sections.extend(
                [
                    ("Performance", _lines(PerformanceMonitor().sample().__dict__)),
                    ("Windows privacy", _lines([item.__dict__ for item in audit_windows_privacy()])),
                    ("Vulnerabilities", _lines([item.__dict__ for item in audit_vulnerabilities()[0]])),
                ]
            )
        return sections
    if report_type == "Security Report":
        sections = []
        for title, operation in (
            ("Microsoft Defender", get_defender_status),
            ("Windows Firewall", get_firewall_profiles),
        ):
            try:
                sections.append((title, _lines(operation())))
            except Exception as exc:  # noqa: BLE001 - report the exact unavailable Windows integration.
                sections.append((title, [f"Not Available: {exc}"]))
        return sections
    if report_type == "Quick Scan Report":
        return [("Defender scan request history", _lines(database.recent_scans(limit=500)))]
    if report_type == "Malware Report":
        status, threats, errors = get_malware_report()
        return [
            ("Defender status", _lines(status or "Not Available")),
            ("Threat detection history", _lines(threats or "Not Available")),
            ("Query errors", errors or ["None returned."]),
        ]
    if report_type == "Vulnerability Report":
        findings, errors = audit_vulnerabilities()
        return [
            ("Findings", _lines([item.__dict__ for item in findings])),
            ("Audit errors", errors or ["None returned."]),
        ]
    if report_type == "Performance Report":
        return [("Performance snapshot", _lines(PerformanceMonitor().sample().__dict__))]
    if report_type == "Repair Report":
        return [("Repair history", _lines(database.recent_repairs(limit=500)))]
    if report_type == "Privacy Report":
        return [("Windows privacy audit", _lines([item.__dict__ for item in audit_windows_privacy()]))]
    return [
        ("Scan history", _lines(database.recent_scans(limit=500))),
        ("Security events", _lines(database.recent_security_events(limit=500))),
        ("Repair history", _lines(database.recent_repairs(limit=500))),
    ]


class ReportsPage(BasePage):
    def __init__(self, parent: Any, database: ScannerDatabase) -> None:
        super().__init__(
            parent,
            "Reports",
            "Generate branded PDF reports from available local Windows data. Unavailable integrations are identified.",
        )
        self.database = database
        controls = ctk.CTkFrame(self.content, fg_color="transparent")
        controls.pack(fill="x", padx=4, pady=8)
        self.report_menu = ctk.CTkOptionMenu(controls, values=list(REPORT_TYPES), width=230)
        self.report_menu.pack(side="left", padx=4)
        action_button(controls, "Generate PDF", self.generate).pack(side="left", padx=4)
        self.output = self.add_output(height=360)
        self.report_menu.set(REPORT_TYPES[0])

    def generate(self) -> None:
        report_type = self.report_menu.get()
        destination = filedialog.asksaveasfilename(
            title="Save branded PDF report",
            defaultextension=".pdf",
            initialfile=f"{report_type.lower().replace(' ', '_')}.pdf",
            filetypes=[("PDF report", "*.pdf")],
        )
        if not destination:
            return
        self.status.configure(text=f"Collecting data for {report_type}...")

        def create_report() -> tuple[list[tuple[str, list[str]]], Any]:
            sections = collect_report_sections(report_type, self.database)
            result = generate_pdf_report(report_type, sections, destination)
            return sections, result

        def succeeded(
            result_data: tuple[list[tuple[str, list[str]]], Any]
        ) -> None:
            sections, result = result_data
            self.database.save_report(
                report_type,
                {"destination": str(result), "sections": sections},
            )
            get_logger().info("Generated %s at %s", report_type, result)
            self.set_output(
                self.output,
                f"{report_type} generated successfully:\n{result}\n\n"
                "The report contains data returned by Windows and identifies unavailable checks.",
            )
            self.status.configure(text=f"PDF report saved: {result}")

        run_background(
            self,
            create_report,
            succeeded,
            lambda error: self.status.configure(text=f"Report generation failed: {error}"),
        )
