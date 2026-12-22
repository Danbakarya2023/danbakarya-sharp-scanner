import vulnerabilities


def test_audit_maps_disabled_security_controls_to_high(monkeypatch):
    monkeypatch.setattr(
        vulnerabilities,
        "get_defender_status",
        lambda: {
            "AntivirusEnabled": True,
            "RealTimeProtectionEnabled": False,
        },
    )
    monkeypatch.setattr(
        vulnerabilities,
        "get_firewall_profiles",
        lambda: [{"Name": "Domain", "Enabled": False}],
    )
    monkeypatch.setattr(
        vulnerabilities,
        "get_pending_updates",
        lambda: {"Count": 0, "Updates": []},
    )

    findings, errors = vulnerabilities.audit_vulnerabilities()
    by_title = {item.title: item for item in findings}

    assert not errors
    assert by_title["Microsoft Defender real-time protection"].severity == "High"
    assert by_title["Windows Firewall profiles"].severity == "High"


def test_unavailable_windows_update_feed_is_not_reported_as_clean(monkeypatch):
    monkeypatch.setattr(
        vulnerabilities,
        "get_defender_status",
        lambda: {"AntivirusEnabled": True, "RealTimeProtectionEnabled": True},
    )
    monkeypatch.setattr(
        vulnerabilities,
        "get_firewall_profiles",
        lambda: [{"Name": "Private", "Enabled": True}],
    )

    def fail_updates():
        raise vulnerabilities.WindowsServiceError("Update service unavailable")

    monkeypatch.setattr(vulnerabilities, "get_pending_updates", fail_updates)
    findings, errors = vulnerabilities.audit_vulnerabilities()
    updates = next(item for item in findings if item.title == "Pending Windows updates")

    assert updates.severity == "Not Available"
    assert "Update service unavailable" in errors[0]
