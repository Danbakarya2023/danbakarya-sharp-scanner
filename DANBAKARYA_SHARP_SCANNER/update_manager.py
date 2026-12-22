from __future__ import annotations

from dataclasses import dataclass

from config import APP_VERSION


@dataclass(frozen=True)
class UpdateStatus:
    current_version: str
    latest_version: str | None
    available: bool | None
    message: str


def check_for_updates() -> UpdateStatus:
    return UpdateStatus(
        current_version=APP_VERSION,
        latest_version=None,
        available=None,
        message=(
            "No verified official update endpoint is configured. "
            "No update was downloaded or installed."
        ),
    )
