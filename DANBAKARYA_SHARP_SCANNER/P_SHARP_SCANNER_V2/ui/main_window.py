from __future__ import annotations

import csv
import datetime as dt
import json
import os
import platform
import sys
import uuid
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Any

import psutil
from core import backend
from core.workers import Worker
from PySide6.QtCore import QSignalBlocker, Qt, QThreadPool, QTimer
from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QPainterPath, QPen, QPixmap
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QStackedWidget,
    QSystemTrayIcon,
    QVBoxLayout,
    QWidget,
)

from config import APP_NAME, APP_VERSION, DEVELOPER, SLOGAN

NAVIGATION = (
    "Dashboard",
    "Quick Scan",
    "Privacy Center",
    "Vulnerability Scanner",
    "Application Scanner",
    "Performance",
    "PC Information",
    "Windows Repair Center",
    "Malware Removal Center",
    "Startup Manager",
    "Disk Cleanup",
    "Event Log Analyzer",
    "Recent Activity",
    "Reports",
    "Settings",
)
ASSET_ROOT = Path(getattr(sys, "_MEIPASS", backend.V1_ROOT)) / "assets"


def _json_default(value: Any) -> Any:
    if is_dataclass(value) and not isinstance(value, type):
        return asdict(value)
    if isinstance(value, Path):
        return str(value)
    if hasattr(value, "__dict__"):
        return vars(value)
    return str(value)


def _format_result(value: Any) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False, default=_json_default)


def build_activity_timeline(
    data: dict[str, Any],
    security_events: list[dict[str, Any]] | None = None,
    category: str = "All",
    severity: str = "All",
    search: str = "",
) -> list[dict[str, Any]]:
    records = [dict(item) for item in data.get("timeline", [])]
    for event in security_events or []:
        level = str(event.get("LevelDisplayName", "Not Available"))
        level_lower = level.casefold()
        event_severity = (
            "Critical"
            if level_lower in {"critical", "error"}
            else "Warning"
            if level_lower == "warning"
            else "Informational"
        )
        records.append(
            {
                "timestamp": str(event.get("TimeCreated", "Not Available")),
                "category": "Security",
                "severity": event_severity,
                "title": f"Windows Event ID {event.get('Id', 'Not Available')}",
                "details": str(event.get("Message", "Not Available")),
                "source": f"Windows Security log | {event.get('ProviderName', 'Not Available')}",
                "reference_id": event.get("Id"),
            }
        )

    if category != "All":
        records = [item for item in records if item.get("category") == category]
    if severity != "All":
        records = [item for item in records if item.get("severity") == severity]
    query = search.strip().casefold()
    if query:
        records = [
            item
            for item in records
            if query
            in " ".join(
                str(item.get(field, ""))
                for field in (
                    "timestamp",
                    "category",
                    "severity",
                    "title",
                    "details",
                    "source",
                    "reference_id",
                )
            ).casefold()
        ]
    records.sort(key=lambda item: str(item.get("timestamp", "")), reverse=True)
    return records


def _button(text: str, callback: Any) -> QPushButton:
    button = QPushButton(text)
    button.setCursor(Qt.CursorShape.PointingHandCursor)
    button.clicked.connect(callback)
    return button


class CyberShieldWidget(QWidget):
    """Animated holographic dashboard treatment using real protection metrics."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedHeight(220)
        self.health: float | None = None
        self.cpu: float | None = None
        self.ram: float | None = None
        self.disk: float | None = None
        self.protection_status = "Not Available"
        self._phase = 0.0
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._advance)
        self._timer.start(40)

    def set_metrics(
        self,
        health: float | None,
        cpu: float | None,
        ram: float | None,
        disk: float | None,
        defender_enabled: bool | None,
        firewall_enabled: bool | None,
    ) -> None:
        self.health = health
        self.cpu = cpu
        self.ram = ram
        self.disk = disk
        if defender_enabled is True and firewall_enabled is True:
            self.protection_status = "PROTECTED"
        elif defender_enabled is None or firewall_enabled is None:
            self.protection_status = "NOT AVAILABLE"
        else:
            self.protection_status = "ATTENTION REQUIRED"
        self.update()

    def _advance(self) -> None:
        self._phase = (self._phase + 0.025) % (2 * 3.141592653589793)
        self.update()

    @staticmethod
    def _metric_text(value: float | None) -> str:
        return f"{value:.0f}%" if value is not None else "N/A"

    def paintEvent(self, event: Any) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.fillRect(self.rect(), QColor("#081424"))

        width = self.width()
        height = self.height()
        center_x = 112
        center_y = height / 2

        glow = 18 + 5 * (0.5 + 0.5 * abs(1 - ((self._phase * 0.6) % 2)))
        painter.setPen(QPen(QColor(30, 150, 230, 95), 2))
        painter.drawEllipse(
            int(center_x - glow - 34),
            int(center_y - glow - 34),
            int((glow + 34) * 2),
            int((glow + 34) * 2),
        )

        painter.setPen(QPen(QColor(73, 201, 255, 180), 2))
        painter.drawEllipse(int(center_x - 58), int(center_y - 58), 116, 116)
        painter.setPen(QPen(QColor(34, 104, 180, 150), 1))
        painter.drawEllipse(int(center_x - 70), int(center_y - 70), 140, 140)

        pulse_angle = int((self._phase * 57.2958) % 360)
        painter.setPen(QPen(QColor(88, 224, 255, 230), 5))
        painter.drawArc(
            int(center_x - 64),
            int(center_y - 64),
            128,
            128,
            pulse_angle * 16,
            70 * 16,
        )

        shield = QPainterPath()
        shield.moveTo(center_x, center_y - 45)
        shield.lineTo(center_x + 35, center_y - 27)
        shield.lineTo(center_x + 29, center_y + 15)
        shield.quadTo(center_x + 14, center_y + 40, center_x, center_y + 50)
        shield.quadTo(center_x - 14, center_y + 40, center_x - 29, center_y + 15)
        shield.lineTo(center_x - 35, center_y - 27)
        shield.closeSubpath()
        painter.fillPath(shield, QColor(17, 74, 123, 230))
        painter.setPen(QPen(QColor(88, 218, 255), 3))
        painter.drawPath(shield)

        painter.setPen(QPen(QColor("#EAF7FF")))
        font = QFont()
        font.setPixelSize(34)
        font.setBold(True)
        painter.setFont(font)
        health_text = f"{self.health:.0f}" if self.health is not None else "--"
        painter.drawText(
            int(center_x - 46),
            int(center_y - 10),
            92,
            44,
            Qt.AlignmentFlag.AlignCenter,
            health_text,
        )
        font.setPixelSize(11)
        painter.setFont(font)
        painter.drawText(
            int(center_x - 46),
            int(center_y + 24),
            92,
            24,
            Qt.AlignmentFlag.AlignCenter,
            "HEALTH",
        )

        panel_x = 210
        panel_width = max(280, width - panel_x - 24)
        painter.setPen(QPen(QColor(36, 92, 145, 220), 1))
        painter.drawRoundedRect(panel_x, 24, panel_width, height - 48, 12, 12)

        status_color = (
            QColor("#58E49B")
            if self.protection_status == "PROTECTED"
            else QColor("#F5C76E")
        )
        font.setPixelSize(12)
        font.setBold(True)
        painter.setFont(font)
        painter.setPen(QPen(status_color))
        painter.drawText(panel_x + 20, 48, panel_width - 40, 24, Qt.AlignmentFlag.AlignLeft, self.protection_status)

        font.setPixelSize(18)
        painter.setFont(font)
        painter.setPen(QPen(QColor("#EAF7FF")))
        painter.drawText(panel_x + 20, 78, panel_width - 40, 34, Qt.AlignmentFlag.AlignLeft, "LIVE CYBER SHIELD")

        font.setPixelSize(12)
        font.setBold(False)
        painter.setFont(font)
        painter.setPen(QPen(QColor("#91A9C6")))
        painter.drawText(
            panel_x + 20,
            116,
            panel_width - 40,
            20,
            Qt.AlignmentFlag.AlignLeft,
            f"CPU  {self._metric_text(self.cpu)}",
        )
        painter.drawText(
            panel_x + 20,
            142,
            panel_width - 40,
            20,
            Qt.AlignmentFlag.AlignLeft,
            f"RAM  {self._metric_text(self.ram)}",
        )
        painter.drawText(
            panel_x + 20,
            168,
            panel_width - 40,
            20,
            Qt.AlignmentFlag.AlignLeft,
            f"DISK  {self._metric_text(self.disk)}",
        )
        painter.end()


class ToolPage(QWidget):
    def __init__(self, title: str, subtitle: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(title)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(26, 22, 26, 18)
        layout.setSpacing(12)

        heading = QLabel(title)
        heading.setObjectName("PageTitle")
        layout.addWidget(heading)
        description = QLabel(subtitle)
        description.setObjectName("PageSubtitle")
        description.setWordWrap(True)
        layout.addWidget(description)

        self.controls_widget = QWidget()
        self.controls = QHBoxLayout(self.controls_widget)
        self.controls.setContentsMargins(0, 0, 0, 0)
        self.controls.setSpacing(8)
        self.controls_scroll = QScrollArea()
        self.controls_scroll.setWidgetResizable(True)
        self.controls_scroll.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAsNeeded
        )
        self.controls_scroll.setVerticalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff
        )
        self.controls_scroll.setMaximumHeight(62)
        self.controls_scroll.setWidget(self.controls_widget)
        layout.addWidget(self.controls_scroll)

        self.summary_cards: dict[str, QLabel] = {}
        cards = QHBoxLayout()
        cards.setSpacing(10)
        for label in ("Health", "Security", "Performance", "Privacy", "Stability"):
            card = QFrame()
            card.setObjectName("MetricCard")
            card_layout = QVBoxLayout(card)
            card_layout.setContentsMargins(12, 9, 12, 9)
            heading = QLabel(label)
            heading.setObjectName("PageSubtitle")
            metric = QLabel("Not Available")
            metric.setObjectName("MetricValue")
            card_layout.addWidget(heading)
            card_layout.addWidget(metric)
            cards.addWidget(card, 1)
            self.summary_cards[label] = metric
        self.summary_widget = QWidget()
        self.summary_widget.setLayout(cards)
        self.summary_widget.setVisible(False)
        layout.addWidget(self.summary_widget)

        self.dashboard_status = QLabel("")
        self.dashboard_status.setWordWrap(True)
        self.dashboard_status.setObjectName("PageSubtitle")
        self.dashboard_status.setVisible(False)
        layout.addWidget(self.dashboard_status)

        self.progress = QProgressBar()
        self.progress.setRange(0, 1)
        self.progress.setVisible(False)
        layout.addWidget(self.progress)

        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        self.output.setPlaceholderText("Select an action to read current Windows information.")
        self.output.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        layout.addWidget(self.output, 1)

        self.status = QLabel("Ready.")
        self.status.setObjectName("StatusText")
        layout.addWidget(self.status)

    def add_control(self, widget: QWidget) -> None:
        self.controls.addWidget(widget)


class SharpScannerWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        backend.ensure_app_directories()
        self.logger = backend.get_logger()
        self.database = backend.ScannerDatabase()
        saved_report_directory = self.database.get_preference("report_directory", "")
        if isinstance(saved_report_directory, str) and saved_report_directory:
            os.environ["DSS_REPORT_DIR"] = saved_report_directory
        self.thread_pool = QThreadPool.globalInstance()
        self.pages: dict[str, ToolPage] = {}
        self.last_data: dict[str, Any] = {}
        self.last_apps: list[dict[str, str]] = []
        self.last_startup_entries: list[dict[str, Any]] = []
        self.last_temp_review: tuple[Path, list[Path], list[str]] | None = None
        self.activity_security_events: list[dict[str, Any]] = []
        self.performance_monitor = backend.PerformanceMonitor()
        self._busy_count = 0

        self.setWindowTitle(f"{APP_NAME} | {APP_VERSION}")
        self.setMinimumSize(1120, 740)
        self.resize(1480, 920)
        icon_path = ASSET_ROOT / "sharp_scanner.ico"
        if icon_path.is_file():
            self.setWindowIcon(QIcon(str(icon_path)))
        self._build_window()
        self._apply_theme(str(self.database.get_preference("theme", "Dark")))
        self._setup_notifications()
        self.schedule_timer = QTimer(self)
        self.schedule_timer.timeout.connect(self._check_scan_schedule)
        self.schedule_timer.start(30_000)
        self.monitor_timer = QTimer(self)
        self.monitor_timer.timeout.connect(self._monitor_resources)
        self.monitor_timer.start(60_000)
        self.performance_timer = QTimer(self)
        self.performance_timer.timeout.connect(self._refresh_visible_performance)
        self.performance_timer.start(5_000)
        self._resource_alert_state = {"cpu": False, "disk": False}
        self.logger.info("%s started; admin=%s", APP_NAME, backend.is_admin())

    def _build_window(self) -> None:
        container = QWidget()
        outer = QHBoxLayout(container)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(250)
        side_layout = QVBoxLayout(sidebar)
        side_layout.setContentsMargins(16, 20, 16, 14)
        logo_path = ASSET_ROOT / "danbakarya-logo.jpeg"
        if logo_path.is_file():
            logo = QLabel()
            pixmap = QPixmap(str(logo_path))
            logo.setPixmap(
                pixmap.scaled(
                    210,
                    112,
                    Qt.AspectRatioMode.KeepAspectRatio,
                    Qt.TransformationMode.SmoothTransformation,
                )
            )
            logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
            side_layout.addWidget(logo)
        brand = QLabel(f"{APP_NAME}\n{SLOGAN}")
        brand.setObjectName("Brand")
        brand.setWordWrap(True)
        side_layout.addWidget(brand)
        company = QLabel(DEVELOPER)
        company.setObjectName("Company")
        side_layout.addWidget(company)

        self.navigation = QListWidget()
        self.navigation.addItems(list(NAVIGATION))
        self.navigation.currentRowChanged.connect(self._open_page)
        side_layout.addWidget(self.navigation, 1)

        self.admin_status = QLabel(
            "Administrator session"
            if backend.is_admin()
            else "Standard user\nProtected actions may require UAC"
        )
        self.admin_status.setWordWrap(True)
        self.admin_status.setObjectName("PermissionStatus")
        side_layout.addWidget(self.admin_status)

        right = QWidget()
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(0, 0, 0, 0)
        self.top_status = QLabel("Windows diagnostics are collected only when requested.")
        self.top_status.setObjectName("TopStatus")
        right_layout.addWidget(self.top_status)
        self.stack = QStackedWidget()
        right_layout.addWidget(self.stack, 1)

        outer.addWidget(sidebar)
        outer.addWidget(right, 1)
        self.setCentralWidget(container)
        self.navigation.setCurrentRow(0)

    def _setup_notifications(self) -> None:
        self.tray: QSystemTrayIcon | None = None
        if QSystemTrayIcon.isSystemTrayAvailable():
            self.tray = QSystemTrayIcon(self.windowIcon(), self)
            self.tray.setToolTip(APP_NAME)
            self.tray.show()

    def _notify(self, title: str, message: str) -> None:
        if not bool(self.database.get_preference("notifications", True)):
            return
        self.database.record_notification(title, message)
        if self.tray is not None and self.tray.isVisible():
            self.tray.showMessage(title, message)
        else:
            self.statusBar().showMessage(f"{title}: {message}", 10_000)

    def _apply_theme(self, theme: str) -> None:
        dark = theme != "Light"
        background = "#0A1322" if dark else "#F2F6FA"
        panel = "#0E1C30" if dark else "#FFFFFF"
        text = "#E7F1FC" if dark else "#14243A"
        muted = "#91A9C6" if dark else "#53657A"
        border = "#213B5C" if dark else "#CBD7E4"
        accent = "#1687E8"
        self.setStyleSheet(
            f"""
            QMainWindow, QWidget {{ background: {background}; color: {text}; }}
            #Sidebar {{ background: {panel}; border-right: 1px solid {border}; }}
            #Brand {{ color: #53C8FF; font-size: 19px; font-weight: 700; }}
            #Company, #PageSubtitle, #StatusText, #TopStatus {{ color: {muted}; }}
            #PermissionStatus {{ color: #F5C76E; font-size: 11px; }}
            #PageTitle {{ font-size: 25px; font-weight: 700; }}
            #MetricCard {{ background: {panel}; border: 1px solid {border}; border-radius: 10px; }}
            #MetricValue {{ color: #53C8FF; font-size: 17px; font-weight: 700; }}
            QListWidget {{ background: transparent; border: 0; outline: 0; }}
            QListWidget::item {{ padding: 11px 9px; border-radius: 7px; }}
            QListWidget::item:selected {{ background: #173B63; color: white; }}
            QPlainTextEdit, QLineEdit, QComboBox {{
                background: {panel}; border: 1px solid {border};
                border-radius: 7px; padding: 8px; selection-background-color: {accent};
            }}
            QPushButton {{ background: {accent}; color: white; border: 0;
                border-radius: 7px; padding: 9px 13px; font-weight: 600; }}
            QPushButton:hover {{ background: #0E67B8; }}
            QPushButton:disabled {{ background: #60758A; }}
            QProgressBar {{ border: 1px solid {border}; border-radius: 5px; text-align: center; }}
            QProgressBar::chunk {{ background: {accent}; border-radius: 4px; }}
            """
        )

    def _new_page(self, name: str) -> ToolPage:
        subtitles = {
            "Dashboard": "Live overview based on Windows and hardware data. Unknown results remain unavailable.",
            "Quick Scan": "Microsoft Defender controls scan execution, results, quarantine, and remediation.",
            "Privacy Center": "Read-only Windows privacy audit. Browser profiles and personal content are not accessed.",
            "Vulnerability Scanner": "Security configuration checks, not a complete CVE assessment.",
            "Application Scanner": "Installed application inventory and CSV export; nothing is automatically uninstalled.",
            "Performance": "Current resource usage and high-memory processes. No process is stopped automatically.",
            "PC Information": "Windows, hardware, storage, and network details from available system interfaces.",
            "Windows Repair Center": "Every command requires confirmation and its Windows result is recorded.",
            "Malware Removal Center": "Microsoft Defender is the only scanning and remediation engine.",
            "Startup Manager": "Review startup records. Changes affect only supported current-user entries after confirmation.",
            "Disk Cleanup": "Analyze first; cleanup is limited to reviewed files in this user's validated TEMP directory.",
            "Event Log Analyzer": "Read recent Windows event records. Security log access can require Administrator permission.",
            "Recent Activity": "A searchable timeline of local scan, security, and repair records, with an optional live Windows Security event snapshot.",
            "Reports": "Create branded PDF reports from real local Windows data.",
            "Settings": "Personalize V2, schedule a scan while this app is open, and manage local data.",
        }
        page = ToolPage(name, subtitles[name])
        self.pages[name] = page
        self.stack.addWidget(page)
        self._configure_page(name, page)
        return page

    def _open_page(self, row: int) -> None:
        if row < 0 or row >= len(NAVIGATION):
            return
        name = NAVIGATION[row]
        page = self.pages.get(name) or self._new_page(name)
        self.stack.setCurrentWidget(page)
        self.top_status.setText(name)
        if name in {
            "Dashboard",
            "Privacy Center",
            "Vulnerability Scanner",
            "Application Scanner",
            "Performance",
            "PC Information",
            "Malware Removal Center",
            "Startup Manager",
            "Recent Activity",
            "Settings",
        }:
            self._refresh_page(name)

    def _configure_page(self, name: str, page: ToolPage) -> None:
        if name == "Quick Scan":
            self.scan_type = QComboBox()
            self.scan_type.addItem("Quick Scan", "QuickScan")
            self.scan_type.addItem("Full Scan", "FullScan")
            self.scan_type.addItem("Custom Folder Scan", "CustomScan")
            page.add_control(self.scan_type)
            page.add_control(_button("Submit to Defender", self._start_scan))
            page.add_control(_button("Refresh scan history", lambda: self._refresh_page(name)))
            page.add_control(_button("Export scan report", self._export_scan_history))
        elif name == "Application Scanner":
            self.app_filter = QLineEdit()
            self.app_filter.setPlaceholderText("Filter by app name or publisher")
            self.app_filter.textChanged.connect(self._render_apps)
            page.add_control(self.app_filter)
            page.add_control(_button("Refresh inventory", lambda: self._refresh_page(name)))
            page.add_control(_button("Export CSV", self._export_apps))
            page.add_control(_button("Check update source", self._explain_app_updates))
        elif name == "Performance":
            page.add_control(_button("Refresh metrics", lambda: self._refresh_page(name)))
        elif name == "Dashboard":
            page.summary_widget.setVisible(True)
            page.dashboard_status.setVisible(True)
            self.cyber_shield = CyberShieldWidget()
            page.layout().insertWidget(4, self.cyber_shield)
            for label, target in (
                ("Quick Scan", "Quick Scan"),
                ("Privacy", "Privacy Center"),
                ("Vulnerabilities", "Vulnerability Scanner"),
                ("Performance", "Performance"),
            ):
                page.add_control(
                    _button(label, lambda target=target: self.navigation.setCurrentRow(NAVIGATION.index(target)))
                )
        elif name == "PC Information":
            page.add_control(_button("Refresh", lambda: self._refresh_page(name)))
            page.add_control(_button("Export TXT", self._export_pc_txt))
            page.add_control(_button("Export PDF", self._export_pc_pdf))
        elif name == "Windows Repair Center":
            self.repair_select = QComboBox()
            for action in backend.REPAIR_ACTIONS:
                self.repair_select.addItem(action.title, action.action_id)
            self.repair_select.currentIndexChanged.connect(self._show_repair_description)
            page.add_control(self.repair_select)
            page.add_control(_button("Run selected operation", self._run_repair))
            self._show_repair_description()
        elif name == "Malware Removal Center":
            page.add_control(_button("Refresh protection and threat history", lambda: self._refresh_page(name)))
            page.add_control(_button("Quick Scan", lambda: self._submit_scan("QuickScan")))
            page.add_control(_button("Full Scan", lambda: self._submit_scan("FullScan")))
            page.add_control(_button("Open Windows Security", self._open_windows_security))
        elif name == "Startup Manager":
            self.startup_select = QComboBox()
            self.startup_select.setMinimumWidth(320)
            page.add_control(self.startup_select)
            page.add_control(_button("Refresh", lambda: self._refresh_page(name)))
            page.add_control(_button("Disable selected", lambda: self._change_startup(False)))
            page.add_control(_button("Restore selected", lambda: self._change_startup(True)))
        elif name == "Disk Cleanup":
            page.add_control(_button("Analyze user TEMP", self._analyze_temp))
            page.add_control(_button("Review and clean TEMP", self._review_temp_cleanup))
        elif name == "Event Log Analyzer":
            self.event_log_select = QComboBox()
            self.event_log_select.addItems(["System", "Application", "Security"])
            page.add_control(self.event_log_select)
            page.add_control(_button("Read recent events", self._refresh_events))
            page.add_control(_button("Export PDF", self._export_events))
        elif name == "Recent Activity":
            self.activity_category = QComboBox()
            self.activity_category.addItems(["All", "Scan", "Security", "Repair"])
            page.add_control(self.activity_category)
            self.activity_severity = QComboBox()
            self.activity_severity.addItems(
                ["All", "Informational", "Warning", "High", "Medium", "Low", "Critical"]
            )
            page.add_control(self.activity_severity)
            self.activity_search = QLineEdit()
            self.activity_search.setPlaceholderText("Search timeline")
            self.activity_search.setMaximumWidth(220)
            page.add_control(self.activity_search)
            page.add_control(_button("Apply filters", self._render_activity_timeline))
            page.add_control(_button("Refresh activity", lambda: self._refresh_page(name)))
            page.add_control(_button("Capture Security log", self._capture_activity_security_log))
            page.add_control(_button("Export timeline CSV", self._export_activity_csv))
            page.add_control(_button("Export activity PDF", self._export_activity))
        elif name == "Reports":
            self.report_type = QComboBox()
            self.report_type.addItems(
                ["Full PC Report", "Security Report", "Activity Report", "Privacy Report"]
            )
            page.add_control(self.report_type)
            page.add_control(_button("Generate PDF", self._generate_report))
        elif name == "Settings":
            self.theme_select = QComboBox()
            self.theme_select.addItems(["Dark", "Light"])
            self.theme_select.setCurrentText(str(self.database.get_preference("theme", "Dark")))
            page.add_control(self.theme_select)
            self.scan_schedule = QLineEdit()
            self.scan_schedule.setPlaceholderText("Daily Defender scan time (HH:MM)")
            saved_time = self.database.get_preference("daily_scan_time", "")
            if isinstance(saved_time, str):
                self.scan_schedule.setText(saved_time)
            self.notifications_check = QCheckBox("Show desktop notifications")
            self.notifications_check.setChecked(
                bool(self.database.get_preference("notifications", True))
            )
            self.notifications_check.toggled.connect(self._save_notifications)
            self.startup_check = QCheckBox("Start P SHARP SCANNER TOOL V2 when I sign in")
            try:
                self.startup_check.setChecked(backend.is_v2_startup_enabled())
            except OSError as exc:
                page.status.setText(f"Could not read startup preference: {exc}")
            self.startup_check.toggled.connect(self._toggle_v2_startup)
            page.add_control(self.notifications_check)
            page.add_control(self.startup_check)
            page.add_control(_button("Apply theme", self._save_theme))
            page.add_control(_button("Save scan schedule", self._save_scan_schedule))
            page.add_control(_button("Disable schedule", self._disable_scan_schedule))
            page.add_control(_button("Choose report folder", self._choose_report_folder))
            page.add_control(_button("Back up database", self._backup_database))
            page.add_control(_button("Export settings", self._export_settings))
            page.add_control(_button("Restore settings", self._restore_settings))
            page.add_control(_button("Check for updates", self._check_updates))
        else:
            page.add_control(_button("Refresh", lambda: self._refresh_page(name)))

    def _run(
        self,
        page: ToolPage,
        operation: Any,
        on_success: Any,
    ) -> None:
        page.status.setText("Working with Windows data…")
        page.progress.setVisible(True)
        page.progress.setRange(0, 0)
        self._busy_count += 1
        worker = Worker(operation)
        worker.signals.succeeded.connect(
            lambda value, current=page: self._finish_success(current, value, on_success)
        )
        worker.signals.failed.connect(
            lambda error, current=page: self._finish_error(current, error)
        )
        self.thread_pool.start(worker)

    def _finish_success(self, page: ToolPage, value: Any, callback: Any) -> None:
        self._busy_count = max(0, self._busy_count - 1)
        page.progress.setVisible(False)
        callback(value)

    def _finish_error(self, page: ToolPage, error: str) -> None:
        self._busy_count = max(0, self._busy_count - 1)
        page.progress.setVisible(False)
        page.status.setText(f"Operation failed: {error}")
        self.logger.error("%s operation failed: %s", page.windowTitle(), error)
        self.database.record_security_event(
            "Application operation failed", "Warning", f"{page.windowTitle()}: {error}"
        )
        self._notify("Operation failed", error)

    def _set_output(self, name: str, value: Any) -> None:
        page = self.pages[name]
        if name == "Recent Activity":
            self.last_data[name] = value
            self._render_activity_timeline()
            return
        page.output.setPlainText(_format_result(value))
        page.status.setText("Information refreshed from available Windows sources.")
        self.last_data[name] = value

    def _render_activity_timeline(self) -> None:
        data = self.last_data.get("Recent Activity")
        page = self.pages.get("Recent Activity")
        if not isinstance(data, dict) or page is None:
            return
        records = build_activity_timeline(
            data,
            self.activity_security_events,
            self.activity_category.currentText(),
            self.activity_severity.currentText(),
            self.activity_search.text(),
        )
        lines = ["SECURITY & FORENSIC TIMELINE"]
        if not records:
            lines.append("No timeline records match these filters.")
        for item in records:
            lines.append(
                f"[{item['timestamp']}] {item['severity']} | {item['category']} | "
                f"{item['title']} | {item['source']} | {item['details']}"
            )
        lines.extend(
            [
                "",
                "Evidence notes:",
                "- Local application history and live Windows Security events are shown separately by source.",
                "- Security log snapshots are held for this app session and are not saved as application history.",
                "- Event severity comes from Windows event levels; it is not a malware verdict.",
                "- Defender scan requests are not proof that a scan completed or removed a threat.",
            ]
        )
        page.output.setPlainText("\n".join(lines))
        page.status.setText(f"Timeline contains {len(records)} matching record(s).")

    def _capture_activity_security_log(self) -> None:
        page = self.pages.get("Recent Activity")
        if page is None:
            return

        def show(events: list[dict[str, Any]]) -> None:
            self.activity_security_events = events
            self._render_activity_timeline()
            page.status.setText(
                f"Captured {len(events)} Windows Security event(s) for this session."
            )

        self._run(
            page,
            lambda: backend.query_event_log("Security", "All", 100),
            show,
        )

    def _export_activity_csv(self) -> None:
        records = build_activity_timeline(
            self.last_data.get("Recent Activity", {}),
            self.activity_security_events,
            self.activity_category.currentText(),
            self.activity_severity.currentText(),
            self.activity_search.text(),
        )
        if not records:
            QMessageBox.information(
                self, APP_NAME, "There are no matching timeline records to export."
            )
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Export forensic timeline", "security-timeline.csv", "CSV (*.csv)"
        )
        if not path:
            return
        try:
            with Path(path).open("w", newline="", encoding="utf-8-sig") as output:
                writer = csv.DictWriter(
                    output,
                    fieldnames=[
                        "timestamp",
                        "category",
                        "severity",
                        "title",
                        "details",
                        "source",
                        "reference_id",
                    ],
                )
                writer.writeheader()
                writer.writerows(records)
        except OSError as exc:
            self.pages["Recent Activity"].status.setText(
                f"Timeline CSV export failed: {exc}"
            )
            return
        self.pages["Recent Activity"].status.setText(
            f"Timeline CSV saved to {path}"
        )

    def _refresh_page(self, name: str) -> None:
        if name == "Settings":
            self._show_settings()
            return
        page = self.pages[name]
        operations: dict[str, Any] = {
            "Dashboard": lambda: backend.collect_v2_dashboard_data(
                self.database, self.performance_monitor
            ),
            "Privacy Center": backend.audit_windows_privacy,
            "Vulnerability Scanner": backend.collect_v2_vulnerability_audit,
            "Application Scanner": backend.get_installed_applications,
            "Performance": self.performance_monitor.sample,
            "PC Information": backend.collect_v2_pc_information,
            "Malware Removal Center": backend.get_malware_report,
            "Startup Manager": backend.list_startup_manager_entries,
            "Quick Scan": lambda: self.database.recent_scans(limit=100),
            "Recent Activity": lambda: {
                "scan_history": self.database.recent_scans(limit=200),
                "security_events": self.database.recent_security_events(limit=200),
                "repair_history": self.database.recent_repairs(limit=200),
                "timeline": self.database.security_timeline(limit=500),
            },
        }
        operation = operations.get(name)
        if operation is None:
            return

        def show(value: Any) -> None:
            if name == "Application Scanner":
                self.last_apps, errors = value
                self.database.save_inventory(self.last_apps)
                self._application_errors = errors
                value = self._filtered_applications()
            elif name == "Privacy Center":
                value = {
                    "windows_privacy_settings": value,
                    "application_permissions": "Not Available: this release does not use a consolidated permission inventory.",
                    "browser_privacy": "Not Accessed: browser profiles, cookies, passwords, and browsing history are not read.",
                }
            elif name == "Performance":
                snapshot = asdict(value)
                snapshot["disk_free_bytes"] = (
                    value.disk_total_bytes - value.disk_used_bytes
                    if value.disk_total_bytes is not None
                    and value.disk_used_bytes is not None
                    else None
                )
                snapshot["system_uptime_seconds"] = max(
                    0, int(dt.datetime.now().timestamp() - psutil.boot_time())
                )
                self.database.record_performance(asdict(value))
                value = snapshot
            elif name == "Startup Manager":
                self.last_startup_entries, errors = value
                self.startup_select.clear()
                for index, entry in enumerate(self.last_startup_entries):
                    state = "Enabled" if entry["enabled"] else "Disabled"
                    self.startup_select.addItem(f"{entry['name']} | {state}", index)
                value = {"entries": self.last_startup_entries, "read_errors": errors}
            elif name == "Vulnerability Scanner":
                findings, errors = value
                self.database.save_vulnerability_findings(
                    [asdict(item) for item in findings]
                )
                value = {"findings": findings, "errors": errors}
            elif name == "Malware Removal Center":
                status, threats, errors = value
                value = {"defender_status": status, "threat_history": threats, "errors": errors}
            elif name == "Quick Scan":
                value = {"scan_request_history": value}
            self._set_output(name, value)
            if name == "Dashboard":
                for label, score in value["scores"].items():
                    value_text = (
                        f"{score.value}/100"
                        if score.value is not None
                        else "Not Available"
                    )
                    page.summary_cards[label].setText(value_text)
                overall = value["overall"]
                page.summary_cards["Health"].setText(
                    f"{overall}/100" if overall is not None else "Not Available"
                )
                performance = value["performance"]
                defender = value["defender"]
                security_center = value["security_center"]
                scan = value["last_scan"][0] if value["last_scan"] else {}
                recent_events = value["activity"]
                page.dashboard_status.setText(
                    f"Computer: {platform.node()} | "
                    f"Defender real-time protection: {defender.get('RealTimeProtectionEnabled', 'Not Available')} | "
                    f"Firewall: {value['firewall_enabled'] if value['firewall_enabled'] is not None else 'Not Available'}\n"
                    f"Last scan request: {scan.get('started_at', 'Not Available')} | "
                    f"Last Defender signature update: {defender.get('AntivirusSignatureLastUpdated', 'Not Available')}\n"
                    f"Security Center antivirus registrations: "
                    f"{len(security_center) if isinstance(security_center, list) else security_center.get('status', 'Not Available')} | "
                    f"CPU: {performance.cpu_percent if performance.cpu_percent is not None else 'Not Available'}% | "
                    f"RAM: {performance.memory_percent if performance.memory_percent is not None else 'Not Available'}% | "
                    f"Disk: {performance.disk_percent if performance.disk_percent is not None else 'Not Available'}% | "
                    f"Recent security events: {len(recent_events)} | "
                    f"Detected issues: {value['severity_counts']}"
                )
                defender_enabled = (
                    defender.get("RealTimeProtectionEnabled")
                    if isinstance(defender.get("RealTimeProtectionEnabled"), bool)
                    else None
                )
                self.cyber_shield.set_metrics(
                    overall,
                    performance.cpu_percent,
                    performance.memory_percent,
                    performance.disk_percent,
                    defender_enabled,
                    value["firewall_enabled"],
                )
                self.database.save_report(
                    "v2_dashboard_diagnostics",
                    {
                        "health": overall,
                        "scores": {key: score.value for key, score in value["scores"].items()},
                        "computer": platform.node(),
                    },
                )
                if (
                    performance.disk_percent is not None
                    and performance.disk_percent >= 95
                    and not self._resource_alert_state["disk"]
                ):
                    self._notify("Low disk space", f"System drive is {performance.disk_percent:.1f}% used.")
                    self._resource_alert_state["disk"] = True
        self._run(page, operation, show)

    def _start_scan(self) -> None:
        scan_type = str(self.scan_type.currentData())
        scan_path: str | None = None
        if scan_type == "CustomScan":
            scan_path = QFileDialog.getExistingDirectory(self, "Choose folder for Defender scan")
            if not scan_path:
                return
        self._submit_scan(scan_type, scan_path)

    def _submit_scan(
        self,
        scan_type: str,
        scan_path: str | None = None,
        confirmed: bool = False,
    ) -> None:
        if not confirmed:
            answer = QMessageBox.question(
                self,
                "Confirm Microsoft Defender scan",
                f"Submit a {scan_type} request to Microsoft Defender?\n"
                "Defender controls scan completion and remediation.",
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
        page = self.pages.get("Quick Scan") or self.pages.get("Malware Removal Center")
        if page is None:
            return

        def succeeded(scan_id: int) -> None:
            page.status.setText(
                f"Defender accepted request #{scan_id}. Completion is not yet confirmed."
            )
            page.output.setPlainText(
                "Status: Submitted\n"
                f"Local history ID: {scan_id}\n"
                "Verify completion and any remediation in Windows Security."
            )
            self._notify("Defender scan request submitted", f"Local request #{scan_id}; completion is unconfirmed.")
        self._run(page, lambda: backend.submit_scan(self.database, scan_type, scan_path), succeeded)

    def _show_repair_description(self) -> None:
        if not hasattr(self, "repair_select"):
            return
        action_id = self.repair_select.currentData()
        action = next((item for item in backend.REPAIR_ACTIONS if item.action_id == action_id), None)
        if action:
            note = "\nAdministrator permissions may be required." if action.requires_admin else ""
            self.pages["Windows Repair Center"].output.setPlainText(
                f"{action.title}\n\n{action.description}{note}"
            )

    def _run_repair(self) -> None:
        action_id = str(self.repair_select.currentData())
        action = next(item for item in backend.REPAIR_ACTIONS if item.action_id == action_id)
        answer = QMessageBox.question(
            self,
            f"Confirm {action.title}",
            f"{action.description}\n\nThis operation will be logged. Continue?",
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        page = self.pages["Windows Repair Center"]

        def show(result: dict[str, Any]) -> None:
            self._set_output("Windows Repair Center", result)
            self._notify("Maintenance operation finished", f"{result['title']}: {result['status']}")
        self._run(page, lambda: backend.execute_repair_action(action_id, self.database), show)

    def _change_startup(self, enabled: bool) -> None:
        index = self.startup_select.currentData()
        if index is None:
            return
        entry = self.last_startup_entries[int(index)]
        if not entry["manageable"]:
            self.pages["Startup Manager"].status.setText(
                "This startup entry is read-only; no change was made."
            )
            return
        verb = "restore" if enabled else "disable"
        answer = QMessageBox.question(
            self,
            f"Confirm startup {verb}",
            f"{verb.capitalize()} this current-user startup entry?\n\n"
            f"{entry['name']}\n{entry['command']}\n\n"
            "The original command is preserved by the startup manager.",
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        page = self.pages["Startup Manager"]

        def show(_: Any) -> None:
            self.database.record_security_event(
                "Startup entry changed", "Informational",
                f"{verb.capitalize()}d current-user entry {entry['name']}",
            )
            self._refresh_page("Startup Manager")
        self._run(page, lambda: backend.set_startup_state(entry["name"], enabled), show)

    def _analyze_temp(self) -> None:
        page = self.pages["Disk Cleanup"]
        self._run(page, backend.analyze_user_temp, lambda data: self._set_output("Disk Cleanup", data))

    def _review_temp_cleanup(self) -> None:
        page = self.pages["Disk Cleanup"]

        def reviewed(result: tuple[Path, list[Path], list[str]]) -> None:
            root, items, errors = result
            self.last_temp_review = result
            page.output.setPlainText(
                f"Cleanup review: {root}\nItems: {len(items)}\n\n"
                + "\n".join(str(item) for item in items)
                + ("\n\nListing errors:\n" + "\n".join(errors) if errors else "")
            )
            if errors:
                page.status.setText("Review incomplete; cleanup is disabled.")
                return
            if not items:
                page.status.setText("TEMP folder contains no items to clean.")
                return
            answer = QMessageBox.question(
                self,
                "Confirm reviewed TEMP cleanup",
                f"Remove only the {len(items)} listed files and empty folders in:\n{root}\n\n"
                "New or changed items will not be selected. Continue?",
            )
            if answer != QMessageBox.StandardButton.Yes:
                return

            def show(result: Any) -> None:
                removed, skipped, cleanup_errors = result
                self._set_output(
                    "Disk Cleanup",
                    {"removed_reviewed_items": removed, "skipped_or_changed": skipped, "errors": cleanup_errors},
                )
                self.database.record_repair(
                    "Reviewed user TEMP cleanup",
                    "Completed with warnings" if skipped or cleanup_errors else "Completed",
                    f"Removed {removed}; skipped {skipped}; errors {len(cleanup_errors)}.",
                )
            self._run(
                page,
                lambda: backend.delete_user_temp_contents([str(item) for item in items]),
                show,
            )
        self._run(page, backend.list_temp_cleanup_items, reviewed)

    def _refresh_events(self) -> None:
        name = self.event_log_select.currentText()
        page = self.pages["Event Log Analyzer"]
        self._run(page, lambda: backend.query_event_log(name), lambda value: self._set_output("Event Log Analyzer", value))

    def _export_events(self) -> None:
        events = self.last_data.get("Event Log Analyzer")
        if not events:
            QMessageBox.information(self, APP_NAME, "Read event log entries before exporting.")
            return
        self._save_pdf("Windows Event Log Report", [("Events", [str(item) for item in events])])

    def _export_apps(self) -> None:
        if not self.last_apps:
            QMessageBox.information(self, APP_NAME, "Refresh application inventory before exporting.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export application inventory", "applications.csv", "CSV (*.csv)")
        if not path:
            return
        try:
            with Path(path).open("w", newline="", encoding="utf-8-sig") as output:
                writer = csv.DictWriter(
                    output,
                    fieldnames=["name", "publisher", "version", "install_date", "install_location", "source"],
                )
                writer.writeheader()
                writer.writerows(self.last_apps)
        except OSError as exc:
            self.pages["Application Scanner"].status.setText(f"CSV export failed: {exc}")
            return
        self.pages["Application Scanner"].status.setText(f"Inventory exported to {path}")

    def _export_scan_history(self) -> None:
        records = self.last_data.get("Quick Scan")
        if isinstance(records, dict):
            records = records.get("scan_request_history")
        if not records:
            records = self.database.recent_scans(limit=500)
        if not records:
            QMessageBox.information(self, APP_NAME, "There are no scan requests to export.")
            return
        self._save_pdf(
            "Defender Scan Request History",
            [("Scan requests", [str(row) for row in records])],
        )

    def _filtered_applications(self) -> dict[str, Any]:
        query = self.app_filter.text().casefold()
        filtered = [
            app
            for app in self.last_apps
            if query in app["name"].casefold()
            or query in app["publisher"].casefold()
        ]
        missing_metadata = [
            app["name"]
            for app in filtered
            if not app["name"] or not app["publisher"] or not app["version"]
        ]
        return {
            "applications": filtered,
            "count": len(filtered),
            "read_errors": getattr(self, "_application_errors", []),
            "manual_metadata_review": missing_metadata,
            "note": "Missing publisher/version fields warrant manual review; they do not prove an application is malicious.",
            "update_advisory_status": "Not Available: no trusted publisher advisory feed is configured.",
        }

    def _render_apps(self) -> None:
        if "Application Scanner" in self.pages and self.last_apps:
            self._set_output("Application Scanner", self._filtered_applications())

    def _explain_app_updates(self) -> None:
        self.pages["Application Scanner"].status.setText(
            "Not Available: no trusted publisher-version advisory source is configured."
        )

    def _export_pc_txt(self) -> None:
        data = self.last_data.get("PC Information")
        if not data:
            QMessageBox.information(self, APP_NAME, "Refresh PC information first.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export PC information", "pc-information.txt", "Text (*.txt)")
        if path:
            try:
                Path(path).write_text(_format_result(data), encoding="utf-8")
            except OSError as exc:
                self.pages["PC Information"].status.setText(f"TXT export failed: {exc}")
            else:
                self.pages["PC Information"].status.setText(f"TXT report saved to {path}")

    def _export_pc_pdf(self) -> None:
        data = self.last_data.get("PC Information")
        if not data:
            QMessageBox.information(self, APP_NAME, "Refresh PC information first.")
            return
        self._save_pdf("PC Information Report", [("System information", [str(data)])])

    def _export_activity(self) -> None:
        data = self.last_data.get("Recent Activity")
        if not data:
            QMessageBox.information(self, APP_NAME, "Refresh activity before exporting.")
            return
        self._save_pdf(
            "Recent Activity Report",
            [(key.replace("_", " ").title(), [str(row) for row in rows]) for key, rows in data.items()],
        )

    def _save_scan_schedule(self) -> None:
        value = self.scan_schedule.text().strip()
        try:
            parsed = dt.datetime.strptime(value, "%H:%M")
        except ValueError:
            self.pages["Settings"].status.setText(
                "Use 24-hour HH:MM time, for example 18:30."
            )
            return
        normalized = parsed.strftime("%H:%M")
        self.database.set_preference("daily_scan_time", normalized)
        self.pages["Settings"].status.setText(
            f"Daily Defender Quick Scan scheduled for {normalized}; the app must remain open."
        )

    def _disable_scan_schedule(self) -> None:
        self.database.set_preference("daily_scan_time", "")
        self.scan_schedule.clear()
        self.pages["Settings"].status.setText("Daily scan schedule disabled.")

    def _save_pdf(self, title: str, sections: list[tuple[str, list[str]]]) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self, "Save PDF report", f"{title.lower().replace(' ', '-')}.pdf", "PDF (*.pdf)"
        )
        if not path:
            return
        page = self.stack.currentWidget()

        def saved(result: Path) -> None:
            self.database.save_report(title, {"destination": str(result)})
            page.status.setText(f"PDF saved: {result}")
        reference = f"PSV2-{dt.datetime.now():%Y%m%d}-{uuid.uuid4().hex[:8].upper()}"
        self._run(
            page,
            lambda: backend.generate_pdf_report(
                title,
                sections,
                path,
                company_name=APP_NAME,
                developer_name=DEVELOPER,
                slogan=SLOGAN,
                reference=reference,
            ),
            saved,
        )

    def _generate_report(self) -> None:
        report_type = self.report_type.currentText()
        reference = f"PSV2-{dt.datetime.now():%Y%m%d}-{uuid.uuid4().hex[:8].upper()}"
        path, _ = QFileDialog.getSaveFileName(
            self, "Generate report", f"{reference}.pdf", "PDF (*.pdf)"
        )
        if not path:
            return

        def collect_and_generate() -> tuple[Path, list[tuple[str, list[str]]]]:
            sections: list[tuple[str, list[str]]] = [
                ("Report reference", [reference]),
                ("Generated", [dt.datetime.now().astimezone().isoformat(timespec="seconds")]),
                ("Computer", [platform.node()]),
            ]
            if report_type == "Privacy Report":
                sections.append(("Privacy audit", [str(item) for item in backend.audit_windows_privacy()]))
            elif report_type == "Activity Report":
                sections.extend(
                    (name, [str(item) for item in rows])
                    for name, rows in {
                        "Scan history": self.database.recent_scans(limit=500),
                        "Security events": self.database.recent_security_events(limit=500),
                        "Repair history": self.database.recent_repairs(limit=500),
                    }.items()
                )
            else:
                findings, errors = backend.collect_v2_vulnerability_audit()
                sections.extend(
                    [
                        ("PC and hardware information", [str(backend.collect_v2_pc_information())]),
                        ("Defender status", [str(backend.get_defender_status())]),
                        (
                            "Vulnerability findings",
                            [str(item) for item in findings],
                        ),
                        ("Vulnerability audit errors", errors or ["None returned."]),
                    ]
                )
            destination = backend.generate_pdf_report(
                report_type,
                sections,
                path,
                company_name=APP_NAME,
                developer_name=DEVELOPER,
                slogan=SLOGAN,
                reference=reference,
            )
            return destination, sections

        def saved(result: tuple[Path, list[tuple[str, list[str]]]]) -> None:
            destination, sections = result
            self.database.save_report(
                report_type,
                {"reference": reference, "path": str(destination), "sections": sections},
            )
            self.pages["Reports"].output.setPlainText(
                f"Report reference: {reference}\nSaved: {destination}"
            )
            self.pages["Reports"].status.setText("PDF report generated from current system data.")
        self._run(self.pages["Reports"], collect_and_generate, saved)

    def _show_settings(self) -> None:
        preferences = {
            "theme": self.database.get_preference("theme", "Dark"),
            "notifications": self.database.get_preference("notifications", True),
            "daily_scan_time": self.database.get_preference("daily_scan_time", ""),
            "report_directory": self.database.get_preference("report_directory", str(backend.REPORTS_DIR)),
            "language": "English (Hausa translation not available)",
            "current_version": APP_VERSION,
            "update_source": "Not configured; automatic downloads are disabled.",
            "database": str(self.database.path),
            "log_file": str(backend.LOG_FILE),
        }
        self._set_output("Settings", preferences)

    def _save_theme(self) -> None:
        theme = self.theme_select.currentText()
        self.database.set_preference("theme", theme)
        self._apply_theme(theme)
        self.pages["Settings"].status.setText(f"{theme} theme saved.")

    def _save_notifications(self, enabled: bool) -> None:
        self.database.set_preference("notifications", enabled)

    def _toggle_v2_startup(self, enabled: bool) -> None:
        verb = "enable" if enabled else "disable"
        answer = QMessageBox.question(
            self,
            f"Confirm application startup {verb}",
            f"{verb.capitalize()} the visible current-user startup entry for {APP_NAME}?",
        )
        if answer != QMessageBox.StandardButton.Yes:
            with QSignalBlocker(self.startup_check):
                self.startup_check.setChecked(not enabled)
            return
        try:
            backend.set_v2_startup_enabled(enabled)
        except OSError as exc:
            with QSignalBlocker(self.startup_check):
                self.startup_check.setChecked(not enabled)
            self.pages["Settings"].status.setText(f"Startup preference failed: {exc}")
            return
        self.database.record_security_event(
            "V2 application startup preference changed",
            "Informational",
            f"Current-user Run entry enabled={enabled}.",
        )
        self.pages["Settings"].status.setText(f"Current-user startup preference {verb}d.")

    def _choose_report_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Choose PDF report folder")
        if folder:
            self.database.set_preference("report_directory", folder)
            os.environ["DSS_REPORT_DIR"] = folder
            self.pages["Settings"].status.setText(f"Report folder saved: {folder}")

    def _backup_database(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self, "Back up scanner database", "scanner-backup.sqlite3", "SQLite (*.sqlite3)"
        )
        if not path:
            return
        try:
            result = self.database.backup(path)
        except (OSError, ValueError) as exc:
            QMessageBox.critical(self, APP_NAME, f"Database backup failed: {exc}")
            return
        self.pages["Settings"].status.setText(f"Database backup saved: {result}")

    def _export_settings(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Export application settings", "p-sharp-settings.json", "JSON (*.json)")
        if not path:
            return
        keys = ("theme", "notifications", "daily_scan_time", "report_directory", "auto_diagnostics")
        preferences = {key: self.database.get_preference(key, None) for key in keys}
        try:
            Path(path).write_text(json.dumps(preferences, indent=2), encoding="utf-8")
        except OSError as exc:
            QMessageBox.critical(self, APP_NAME, f"Settings export failed: {exc}")
            return
        self.pages["Settings"].status.setText(f"Settings exported: {path}")

    def _restore_settings(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Restore application settings", "", "JSON (*.json)")
        if not path:
            return
        try:
            values = json.loads(Path(path).read_text(encoding="utf-8"))
            if not isinstance(values, dict):
                raise TypeError("Settings file must contain a JSON object.")
            allowed = {"theme", "notifications", "daily_scan_time", "report_directory", "auto_diagnostics"}
            if set(values) - allowed:
                raise ValueError("Settings file contains unsupported preference keys.")
            theme = values.get("theme", "Dark")
            if not isinstance(theme, str) or theme not in {"Dark", "Light"}:
                raise ValueError("Unsupported theme setting.")
            if "notifications" in values and not isinstance(values["notifications"], bool):
                raise ValueError("Notification setting must be true or false.")
            if "auto_diagnostics" in values and not isinstance(values["auto_diagnostics"], bool):
                raise ValueError("Automatic diagnostics setting must be true or false.")
            schedule = values.get("daily_scan_time", "")
            if not isinstance(schedule, str):
                raise TypeError("Scan schedule must be a time string.")
            if schedule:
                dt.datetime.strptime(schedule, "%H:%M")
            report_folder = values.get("report_directory")
            if report_folder is not None and not isinstance(report_folder, str):
                raise ValueError("Report directory must be a path string.")
        except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
            QMessageBox.critical(self, APP_NAME, f"Could not read settings: {exc}")
            return
        if QMessageBox.question(self, "Confirm settings restore", "Replace the current supported preferences with these saved settings?") != QMessageBox.StandardButton.Yes:
            return
        for key, value in values.items():
            self.database.set_preference(key, value)
        report_folder = values.get("report_directory")
        if isinstance(report_folder, str) and report_folder:
            os.environ["DSS_REPORT_DIR"] = report_folder
        elif report_folder == "":
            os.environ.pop("DSS_REPORT_DIR", None)
        self._apply_theme(str(values.get("theme", self.database.get_preference("theme", "Dark"))))
        self.theme_select.setCurrentText(str(self.database.get_preference("theme", "Dark")))
        self.scan_schedule.setText(str(self.database.get_preference("daily_scan_time", "")))
        self.notifications_check.setChecked(
            bool(self.database.get_preference("notifications", True))
        )
        self.pages["Settings"].status.setText("Supported settings restored.")
        self._show_settings()

    def _check_updates(self) -> None:
        status = backend.check_for_updates()
        self._set_output(
            "Settings",
            {
                "current_version": status.current_version,
                "latest_version": status.latest_version or "Not Available",
                "available": status.available if status.available is not None else "Not Available",
                "message": status.message,
                "downloads_enabled": False,
            },
        )

    def _open_windows_security(self) -> None:
        if os.name != "nt":
            self.pages["Malware Removal Center"].status.setText("Windows Security is available only on Windows.")
            return
        try:
            os.startfile("windowsdefender:")
        except (OSError, AttributeError) as exc:
            self.pages["Malware Removal Center"].status.setText(f"Could not open Windows Security: {exc}")

    def _check_scan_schedule(self) -> None:
        value = self.database.get_preference("daily_scan_time", "")
        if not isinstance(value, str) or not value:
            return
        now = dt.datetime.now()
        if now.strftime("%H:%M") < value:
            return
        today = now.date().isoformat()
        if self.database.get_preference("last_scheduled_scan_date", "") == today:
            return
        self.database.set_preference("last_scheduled_scan_date", today)
        self.logger.info("Submitting configured scheduled Defender quick scan.")
        self._notify("Scheduled Defender scan", "Submitting the configured quick scan request.")
        self._submit_scan("QuickScan", confirmed=True)

    def _monitor_resources(self) -> None:
        try:
            cpu = psutil.cpu_percent(interval=None)
            disk = psutil.disk_usage(os.environ.get("SystemDrive", "C:") + "\\")
        except OSError as exc:
            self.logger.warning("Background resource notification check failed: %s", exc)
            return
        if disk.percent >= 95 and not self._resource_alert_state["disk"]:
            self._notify("Low disk space", f"System drive is {disk.percent:.1f}% used.")
            self._resource_alert_state["disk"] = True
        elif disk.percent < 95:
            self._resource_alert_state["disk"] = False
        if cpu >= 95 and not self._resource_alert_state["cpu"]:
            self._notify("High CPU usage", f"Current CPU usage is {cpu:.1f}%.")
            self._resource_alert_state["cpu"] = True
        elif cpu < 95:
            self._resource_alert_state["cpu"] = False

    def _refresh_visible_performance(self) -> None:
        current = self.navigation.currentItem()
        if (
            current is not None
            and current.text() == "Performance"
            and not self._busy_count
        ):
            self._refresh_page("Performance")

    def closeEvent(self, event: Any) -> None:
        self.logger.info("%s closed.", APP_NAME)
        if self.tray is not None:
            self.tray.hide()
        super().closeEvent(event)

