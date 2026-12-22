import pytest

from database import ScannerDatabase


def test_scan_history_and_preference_are_persistent(tmp_path):
    database = ScannerDatabase(tmp_path / "scanner.sqlite3")

    scan_id = database.record_scan("QuickScan", "Requested", "Waiting for Defender.")
    database.finish_scan(scan_id, "Submitted", "Defender accepted request.")
    database.set_preference("notifications", False)

    assert database.recent_scans()[0]["status"] == "Submitted"
    assert database.recent_scans()[0]["summary"] == "Defender accepted request."
    assert database.get_preference("notifications") is False


def test_security_events_and_reports_are_stored(tmp_path):
    database = ScannerDatabase(tmp_path / "scanner.sqlite3")

    event_id = database.record_security_event("Audit", "Informational", "Completed")
    report_id = database.save_report("system", {"cpu": 12.5})

    assert event_id > 0
    assert report_id > 0
    assert database.recent_security_events()[0]["details"] == "Completed"


def test_security_timeline_merges_scan_security_and_repair_records(tmp_path):
    database = ScannerDatabase(tmp_path / "scanner.sqlite3")

    database.record_scan("QuickScan", "Submitted", "Defender accepted the request.")
    database.record_security_event("Audit", "Warning", "Firewall check unavailable.")
    database.record_repair("DNS Flush", "Completed", "DNS cache flushed.")

    timeline = database.security_timeline(limit=500)

    categories = {str(item["category"]) for item in timeline}
    assert categories == {"Scan", "Security", "Repair"}
    assert len(timeline) == 3
    assert all(item["timestamp"] for item in timeline)


def test_database_backup_is_readable_and_cannot_overwrite_live_database(tmp_path):
    database = ScannerDatabase(tmp_path / "scanner.sqlite3")
    database.record_scan("QuickScan", "Submitted", "Request accepted.")

    backup_path = database.backup(tmp_path / "backups" / "scanner-copy.sqlite3")
    backup = ScannerDatabase(backup_path)

    assert backup.recent_scans()[0]["summary"] == "Request accepted."
    with pytest.raises(ValueError, match="differ from the live database"):
        database.backup(database.path)
