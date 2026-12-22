from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import customtkinter as ctk

from database import ScannerDatabase
from modules.ui import BasePage, action_button, run_background
from windows_services import (
    WindowsServiceError,
    get_defender_status,
    get_firewall_profiles,
    get_pending_updates,
)


@dataclass(frozen=True)
class VulnerabilityFinding:
    title: str
    severity: str
    evidence: str
    recommendation: str


def _bool_finding(
    title: str, value: Any, severity: str, recommendation: str
) -> VulnerabilityFinding:
    if not isinstance(value, bool):
        return VulnerabilityFinding(
            title, "Not Available", "The Windows status value was not returned.", recommendation
        )
    return VulnerabilityFinding(
        title,
        "Low" if bool(value) else severity,
        "Enabled" if bool(value) else "Disabled",
        recommendation,
    )


def audit_vulnerabilities() -> tuple[list[VulnerabilityFinding], list[str]]:
    findings: list[VulnerabilityFinding] = []
    errors: list[str] = []

    try:
        defender = get_defender_status()
    except WindowsServiceError as exc:
        errors.append(str(exc))
        findings.append(
            VulnerabilityFinding(
                "Microsoft Defender real-time protection",
                "Not Available",
                str(exc),
                "Check Microsoft Defender status in Windows Security.",
            )
        )
    else:
        findings.append(
            _bool_finding(
                "Microsoft Defender antivirus",
                defender.get("AntivirusEnabled"),
                "High",
                "Review antivirus protection in Windows Security.",
            )
        )
        findings.append(
            _bool_finding(
                "Microsoft Defender real-time protection",
                defender.get("RealTimeProtectionEnabled"),
                "High",
                "Enable real-time protection in Windows Security if it was not intentionally disabled by policy.",
            )
        )

    try:
        profiles = get_firewall_profiles()
    except WindowsServiceError as exc:
        errors.append(str(exc))
        findings.append(
            VulnerabilityFinding(
                "Windows Firewall profiles",
                "Not Available",
                str(exc),
                "Review firewall status in Windows Security.",
            )
        )
    else:
        if not profiles:
            findings.append(
                VulnerabilityFinding(
                    "Windows Firewall profiles",
                    "Not Available",
                    "Windows returned no firewall profiles.",
                    "Review firewall status in Windows Security.",
                )
            )
        else:
            disabled = [
                str(profile.get("Name", "Unknown"))
                for profile in profiles
                if profile.get("Enabled") is False
            ]
            findings.append(
                VulnerabilityFinding(
                    "Windows Firewall profiles",
                    "High" if disabled else "Low",
                    (
                        f"Disabled profiles: {', '.join(disabled)}"
                        if disabled
                        else f"All {len(profiles)} returned profiles are enabled."
                    ),
                    "Enable firewall profiles in Windows Security if they were not intentionally managed by your organization.",
                )
            )

    try:
        update_result = get_pending_updates()
    except WindowsServiceError as exc:
        errors.append(str(exc))
        findings.append(
            VulnerabilityFinding(
                "Pending Windows updates",
                "Not Available",
                str(exc),
                "Check for updates in Windows Settings.",
            )
        )
    else:
        updates = update_result.get("Updates")
        if not isinstance(updates, list):
            findings.append(
                VulnerabilityFinding(
                    "Pending Windows updates",
                    "Not Available",
                    "Windows Update returned an unexpected update list.",
                    "Check for updates in Windows Settings.",
                )
            )
        elif not updates:
            findings.append(
                VulnerabilityFinding(
                    "Pending Windows updates",
                    "Low",
                    "Windows Update search found no applicable software updates.",
                    "Keep automatic updates enabled.",
                )
            )
        else:
            severity_map = {
                "critical": "Critical",
                "important": "High",
                "moderate": "Medium",
                "low": "Low",
            }
            for update in updates:
                title = str(update.get("Title", "Windows update"))
                source_severity = str(update.get("MsrcSeverity", "")).lower()
                findings.append(
                    VulnerabilityFinding(
                        f"Pending update: {title}",
                        severity_map.get(source_severity, "Not Available"),
                        f"Windows Update MSRC severity: {source_severity or 'not supplied'}.",
                        "Review and install this update through Windows Settings when appropriate.",
                    )
                )

    findings.append(
        VulnerabilityFinding(
            "Windows support lifecycle",
            "Not Available",
            "This scanner does not use a maintained Microsoft lifecycle feed to classify support status.",
            "Check your Windows edition and release on Microsoft's official lifecycle pages.",
        )
    )
    findings.append(
        VulnerabilityFinding(
            "Installed application security advisories",
            "Not Available",
            "Installed versions can be inventoried, but no maintained publisher advisory feed is configured.",
            "Review high-risk applications with their publishers and install updates from trusted sources.",
        )
    )
    return findings, errors


class VulnerabilityPage(BasePage):
    def __init__(self, parent: Any, database: ScannerDatabase) -> None:
        super().__init__(
            parent,
            "Vulnerability scanner",
            "Checks Defender, firewall profiles, and applicable Windows updates without installing anything.",
        )
        self.database = database
        action_button(self.content, "Run vulnerability audit", self.refresh).pack(
            anchor="w", padx=8, pady=8
        )
        self.output = self.add_output(height=420)
        ctk.CTkLabel(
            self.content,
            text="Windows servicing lifecycle is marked Not Available unless verified by a maintained source.",
            text_color="#91A9C6",
            anchor="w",
        ).pack(fill="x", padx=10, pady=(4, 12))
        self.refresh()

    def refresh(self) -> None:
        self.status.configure(text="Checking Windows security configuration and updates...")

        def succeeded(
            result: tuple[list[VulnerabilityFinding], list[str]]
        ) -> None:
            findings, errors = result
            payload = [
                {
                    "title": finding.title,
                    "severity": finding.severity,
                    "evidence": finding.evidence,
                    "recommendation": finding.recommendation,
                }
                for finding in findings
            ]
            self.database.save_report("vulnerability_audit", payload)
            self.database.save_vulnerability_findings(
                [
                    {key: str(value) for key, value in item.items()}
                    for item in payload
                ]
            )
            lines = ["VULNERABILITY AUDIT"]
            for finding in findings:
                lines.extend(
                    [
                        f"[{finding.severity}] {finding.title}",
                        f"Evidence: {finding.evidence}",
                        f"Recommendation: {finding.recommendation}",
                        "",
                    ]
                )
            if errors:
                lines.extend(["AUDIT ERRORS", *[f"- {error}" for error in errors]])
            self.set_output(self.output, "\n".join(lines))
            self.status.configure(
                text=f"Audit completed: {len(findings)} findings; no updates were installed."
            )

        run_background(
            self,
            audit_vulnerabilities,
            succeeded,
            lambda error: self.status.configure(text=f"Audit failed: {error}"),
        )
