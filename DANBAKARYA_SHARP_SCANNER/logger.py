from __future__ import annotations

import logging
import os
from pathlib import Path

APP_DATA_DIR = Path(
    os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local")
) / "DanbakaryaSharpScanner"
LOG_DIR = APP_DATA_DIR / "logs"
LOG_FILE = LOG_DIR / "sharp_scanner.log"
REPORTS_DIR = APP_DATA_DIR / "reports"


def ensure_app_directories() -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)


def get_logger() -> logging.Logger:
    logger = logging.getLogger("danbakarya.sharp_scanner")
    if not logger.handlers:
        ensure_app_directories()
        handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
        handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
        )
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
    return logger
