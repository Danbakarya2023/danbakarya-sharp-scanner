from core import backend
from PySide6.QtWidgets import QApplication
from ui.main_window import NAVIGATION, ToolPage, build_activity_timeline

from config import APP_NAME, APP_VERSION
from report_generator import generate_pdf_report


def test_v2_brand_and_navigation_are_present():
    assert APP_NAME == "P SHARP SCANNER TOOL V2"
    assert APP_VERSION == "2.1.0"
    assert "Dashboard" in NAVIGATION
    assert "Windows Repair Center" in NAVIGATION
    assert "Settings" in NAVIGATION


def test_qt_page_has_read_only_output():
    application = QApplication.instance() or QApplication([])
    page = ToolPage("Test", "Read-only test page")

    assert page.output.isReadOnly()
    page.close()
    application.processEvents()


def test_security_center_audit_records_actual_registration(monkeypatch):
    monkeypatch.setattr(backend, "audit_vulnerabilities", lambda: ([], []))
    monkeypatch.setattr(
        backend,
        "get_security_center_status",
        lambda: [{"displayName": "Microsoft Defender"}],
    )

    findings, errors = backend.collect_v2_vulnerability_audit()

    assert errors == []
    assert findings[0].severity == "Informational"
    assert "Microsoft Defender" in findings[0].evidence


def test_v2_report_branding_metadata_does_not_break_pdf_generation(tmp_path):
    report = tmp_path / "v2-report.pdf"

    result = generate_pdf_report(
        "System Report",
        [("System", ["Windows information"])],
        report,
        company_name=APP_NAME,
        developer_name="DANBAKARYA PHONE REPAIR",
        slogan="PROTECT. OPTIMIZE. PERFORM.",
        reference="PSV2-TEST-0001",
    )

    assert result == report
    assert report.read_bytes().startswith(b"%PDF")


def test_cyber_shield_status_uses_actual_protection_flags():
    from ui.main_window import CyberShieldWidget

    application = QApplication.instance() or QApplication([])
    shield = CyberShieldWidget()

    shield.set_metrics(80, 25.0, 60.0, 45.0, True, True)
    assert shield.protection_status == "PROTECTED"

    shield.set_metrics(80, 25.0, 60.0, 45.0, None, None)
    assert shield.protection_status == "NOT AVAILABLE"

    shield.close()
    application.processEvents()


def test_activity_timeline_maps_windows_severity_and_filters():
    records = build_activity_timeline(
        {
            "timeline": [
                {
                    "timestamp": "2026-12-22T10:00:00+00:00",
                    "category": "Repair",
                    "severity": "Informational",
                    "title": "DNS Flush",
                    "details": "Completed",
                    "source": "Local repair history",
                    "reference_id": 1,
                }
            ]
        },
        [
            {
                "TimeCreated": "2026-12-22T11:00:00+00:00",
                "LevelDisplayName": "Error",
                "Id": 1001,
                "ProviderName": "Windows Security",
                "Message": "Protection event",
            }
        ],
        category="Security",
        severity="Critical",
        search="protection",
    )

    assert len(records) == 1
    assert records[0]["severity"] == "Critical"
    assert records[0]["source"] == "Windows Security log | Windows Security"
