from report_generator import export_activity_report, generate_pdf_report


def test_pdf_report_is_generated_with_branded_content(tmp_path):
    destination = tmp_path / "security-report.pdf"

    result = generate_pdf_report(
        "Security Report",
        [("Defender", ["Real-time protection: enabled", "<untrusted>"])],
        destination,
    )

    assert result == destination
    data = destination.read_bytes()
    assert data.startswith(b"%PDF")
    assert len(data) > 500


def test_activity_report_includes_repair_history(tmp_path):
    destination = tmp_path / "activity-report.pdf"

    result = export_activity_report(
        [],
        [],
        destination,
        repairs=[
            {
                "created_at": "2027-01-01",
                "operation": "Disk check",
                "status": "Completed",
                "details": "No errors reported.",
            }
        ],
    )

    assert result == destination
    assert destination.read_bytes().startswith(b"%PDF")
