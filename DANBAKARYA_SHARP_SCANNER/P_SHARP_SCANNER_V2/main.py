from __future__ import annotations

import os
import platform
import sys

from core.backend import V1_ROOT
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication
from ui.main_window import SharpScannerWindow

from config import APP_NAME, APP_VERSION


def main() -> int:
    if os.name != "nt":
        raise SystemExit(f"{APP_NAME} requires Windows 10 or later.")
    if sys.version_info < (3, 11):
        raise SystemExit(f"{APP_NAME} requires Python 3.11 or later.")
    if sys.maxsize <= 2**32:
        raise SystemExit(f"{APP_NAME} requires 64-bit Python on Windows 10/11.")
    windows_version = platform.win32_ver()[0]
    if windows_version not in {"10", "11"}:
        raise SystemExit(f"{APP_NAME} supports Windows 10 and Windows 11 only.")

    application = QApplication(sys.argv)
    application.setApplicationName(APP_NAME)
    application.setApplicationVersion(APP_VERSION)
    resource_root = getattr(sys, "_MEIPASS", str(V1_ROOT))
    icon_path = os.path.join(resource_root, "assets", "sharp_scanner.ico")
    if os.path.isfile(icon_path):
        application.setWindowIcon(QIcon(icon_path))
    window = SharpScannerWindow()
    window.show()
    return application.exec()


if __name__ == "__main__":
    raise SystemExit(main())
