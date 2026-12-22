
import pytest

import windows_services
from windows_services import CommandResult, powershell_literal, start_defender_scan


def test_powershell_literal_escapes_single_quotes_without_shell():
    assert powershell_literal(r"C:\Users\O'Neil") == r"'C:\Users\O''Neil'"


def test_scan_type_is_validated_before_running_powershell(monkeypatch):
    def unexpected_call(*args, **kwargs):
        raise AssertionError("PowerShell should not run for an invalid scan type.")

    monkeypatch.setattr(windows_services, "run_powershell", unexpected_call)
    with pytest.raises(ValueError, match="Unsupported"):
        start_defender_scan("RemoveThreats")


def test_custom_scan_path_is_passed_as_a_literal(monkeypatch, tmp_path):
    target = tmp_path / "customer's folder"
    target.mkdir()
    captured = {}

    def fake_run(script, timeout):
        captured["script"] = script
        captured["timeout"] = timeout
        return CommandResult(0, "accepted")

    monkeypatch.setattr(windows_services, "run_powershell", fake_run)

    assert start_defender_scan("CustomScan", str(target)) == "accepted"
    assert "customer''s folder" in captured["script"]
    assert captured["timeout"] == 60
