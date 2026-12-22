from system_health import HealthCheck, overall_score, score_checks, score_label


def test_unknown_checks_are_excluded_and_coverage_is_reported():
    score = score_checks(
        [
            HealthCheck("Firewall", True, "enabled"),
            HealthCheck("Defender", None, "not available"),
        ]
    )

    assert score.value == 100
    assert score.available_checks == 1
    assert score.total_checks == 2
    assert "1/2 checks" in score_label(score)


def test_no_available_checks_returns_not_available():
    score = score_checks([HealthCheck("Defender", None, "unknown")])

    assert score.value is None
    assert score_label(score) == "Not Available"


def test_overall_is_unavailable_without_category_scores():
    assert overall_score([score_checks([HealthCheck("x", None, "n/a")])]) is None
