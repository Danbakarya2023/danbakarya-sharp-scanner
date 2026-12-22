from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

from app_scanner import get_startup_items
from modules.ui import BasePage, action_button, run_background


@dataclass(frozen=True)
class PrivacyFinding:
    name: str
    status: str
    evidence: str
    recommendation: str


def _read_registry_value(
    hive: Any, path: str, value_name: str
) -> tuple[Any | None, str | None]:
    try:
        import winreg

        with winreg.OpenKey(hive, path, 0, winreg.KEY_READ) as key:
            value, _ = winreg.QueryValueEx(key, value_name)
        return value, None
    except FileNotFoundError:
        return None, "Setting is not present in the registry."
    except OSError as exc:
        return None, f"Registry setting could not be read: {exc}"


def audit_windows_privacy() -> list[PrivacyFinding]:
    if os.name != "nt":
        return [
            PrivacyFinding(
                "Windows privacy settings",
                "Not Available",
                "This check is available only on Windows.",
                "Run this check on a supported Windows installation.",
            )
        ]

    import winreg

    advertising_id, advertising_error = _read_registry_value(
        winreg.HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
        "Enabled",
    )
    tailored, tailored_error = _read_registry_value(
        winreg.HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Privacy",
        "TailoredExperiencesWithDiagnosticDataEnabled",
    )
    telemetry, telemetry_error = _read_registry_value(
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
        "AllowTelemetry",
    )

    return [
        PrivacyFinding(
            name="Windows advertising ID",
            status=(
                "Enabled" if advertising_id == 1
                else "Disabled" if advertising_id == 0
                else "Not Available"
            ),
            evidence=(
                f"Registry value Enabled={advertising_id}."
                if advertising_id is not None
                else advertising_error or "No value returned."
            ),
            recommendation="Disable it in Windows privacy settings if you do not want apps to use an advertising ID.",
        ),
        PrivacyFinding(
            name="Tailored experiences",
            status=(
                "Enabled" if tailored == 1
                else "Disabled" if tailored == 0
                else "Not Available"
            ),
            evidence=(
                f"Registry value={tailored}."
                if tailored is not None
                else tailored_error or "No value returned."
            ),
            recommendation="Review the Windows diagnostics and tailored experiences privacy settings.",
        ),
        PrivacyFinding(
            name="Diagnostic data policy",
            status=(
                "Restricted" if telemetry == 0
                else f"Policy value {telemetry}" if telemetry is not None
                else "Not Available"
            ),
            evidence=(
                f"Policy value AllowTelemetry={telemetry}."
                if telemetry is not None
                else telemetry_error or "No managed policy value was found."
            ),
            recommendation="Review diagnostic-data options in Windows Settings; policy availability depends on Windows edition and management.",
        ),
        PrivacyFinding(
            name="Browser cookies and tracking data",
            status="Not Accessed",
            evidence="The scanner does not read browser profiles, cookies, or browsing history.",
            recommendation="Review tracking protection in each browser directly.",
        ),
    ]


class PrivacyPage(BasePage):
    def __init__(self, parent: Any) -> None:
        super().__init__(
            parent,
            "Spyware & privacy",
            "Read-only Windows privacy checks. Browser profiles, cookies, and history are never read.",
        )
        action_button(self.content, "Run privacy audit", self.refresh).pack(
            anchor="w", padx=8, pady=8
        )
        self.output = self.add_output(height=360)
        self.refresh()

    def refresh(self) -> None:
        self.status.configure(text="Reading privacy settings and startup entries...")

        def collect() -> tuple[list[PrivacyFinding], list[dict[str, str]], list[str]]:
            findings = audit_windows_privacy()
            startup, errors = get_startup_items()
            return findings, startup, errors

        def succeeded(
            result: tuple[list[PrivacyFinding], list[dict[str, str]], list[str]]
        ) -> None:
            findings, startup, errors = result
            lines = ["WINDOWS PRIVACY AUDIT"]
            for finding in findings:
                lines.extend(
                    [
                        f"{finding.name}: {finding.status}",
                        f"Evidence: {finding.evidence}",
                        f"Recommendation: {finding.recommendation}",
                        "",
                    ]
                )
            lines.append(f"STARTUP APPLICATIONS ({len(startup)} found)")
            for item in startup:
                lines.append(
                    f"- {item['name']} [{item['source']}]: {item['command']}"
                )
            if not startup:
                lines.append("No startup entries were returned.")
            if errors:
                lines.extend(["", "READ ERRORS"])
                lines.extend(f"- {error}" for error in errors)
            self.set_output(self.output, "\n".join(lines))
            self.status.configure(
                text="Privacy audit completed; unavailable values are identified."
            )

        run_background(
            self,
            collect,
            succeeded,
            lambda error: self.status.configure(text=f"Privacy audit failed: {error}"),
        )
