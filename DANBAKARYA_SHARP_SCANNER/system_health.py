from __future__ import annotations

from dataclasses import dataclass
from statistics import mean


@dataclass(frozen=True)
class HealthCheck:
    name: str
    passed: bool | None
    evidence: str


@dataclass(frozen=True)
class HealthScore:
    value: int | None
    available_checks: int
    total_checks: int


def score_checks(checks: list[HealthCheck]) -> HealthScore:
    available = [check for check in checks if check.passed is not None]
    if not available:
        return HealthScore(None, 0, len(checks))
    value = round(mean(100 if check.passed else 0 for check in available))
    return HealthScore(value, len(available), len(checks))


def overall_score(scores: list[HealthScore]) -> int | None:
    values = [score.value for score in scores if score.value is not None]
    return round(mean(values)) if values else None


def score_label(score: HealthScore) -> str:
    if score.value is None:
        return "Not Available"
    return f"{score.value}/100 ({score.available_checks}/{score.total_checks} checks)"
