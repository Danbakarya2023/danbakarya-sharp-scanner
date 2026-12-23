from __future__ import annotations

import datetime as dt
import os
from pathlib import Path
from tkinter import messagebox
from typing import Any

import customtkinter as ctk
from PIL import Image

from activity import ActivityPage
from app_scanner import AppScannerPage
from config import APP_NAME, APP_VERSION
from dashboard import DashboardPage
from database import ScannerDatabase
from disk_cleanup import DiskCleanupPage
from event_analyzer import EventAnalyzerPage
from hardware_diagnostics import HardwareDiagnosticsPage
from logger import ensure_app_directories, get_logger
from malware import MalwarePage
from modules.ui import run_background
from pc_info import PcInfoPage
from performance import PerformancePage
from privacy import PrivacyPage
from repair_center import RepairCenterPage
from reports_page import ReportsPage
from scanner import ScannerPage, submit_scan
from settings import SettingsPage
from startup_manager import StartupManagerPage
from vulnerabilities import VulnerabilityPage
from windows_services import is_admin

APP_DIR = Path(__file__).resolve().parent
LOGO_PATH = APP_DIR / "assets" / "danbakarya-logo.jpeg"
ICON_PATH = APP_DIR / "assets" / "sharp_scanner.ico"
BACKGROUND = "#0A1322"
SIDEBAR = "#0E1C30"


def filter_navigation_pages(pages: list[str], query: str) -> list[str]:
    normalized_query = query.strip().casefold()
    return [name for name in pages if normalized_query in name.casefold()]


class SharpScannerApp(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()
        ensure_app_directories()
        self.logger = get_logger()
        self.database = ScannerDatabase()
        report_directory = self.database.get_preference("report_directory", "")
        if isinstance(report_directory, str) and report_directory:
            os.environ["DSS_REPORT_DIR"] = report_directory
        self.pages: dict[str, Any] = {}
        self.current_page = ""

        theme = str(self.database.get_preference("theme", "Dark"))
        ctk.set_appearance_mode(theme if theme in {"Dark", "Light", "System"} else "Dark")
        self.title(f"{APP_NAME} | {APP_VERSION}")
        self.geometry("1440x900")
        self.minsize(1120, 720)
        self.configure(fg_color=BACKGROUND)
        self.protocol("WM_DELETE_WINDOW", self.close)
        if ICON_PATH.is_file():
            try:
                self.iconbitmap(str(ICON_PATH))
            except OSError as exc:
                self.logger.warning("Could not load application icon: %s", exc)

        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self._build_sidebar()
        self._build_workspace()
        self.open_page("Dashboard")
        self.after(15000, self._schedule_tick)
        self.logger.info("Application started; admin=%s", is_admin())

    def _build_sidebar(self) -> None:
        sidebar = ctk.CTkFrame(
            self,
            width=248,
            corner_radius=0,
            fg_color=SIDEBAR,
            border_color="#213B5C",
            border_width=1,
        )
        sidebar.grid(row=0, column=0, sticky="nsew")
        sidebar.grid_propagate(False)

        logo_card = ctk.CTkFrame(
            sidebar, fg_color="#FFFFFF", corner_radius=12, height=132
        )
        logo_card.pack(fill="x", padx=16, pady=(18, 12))
        logo_card.pack_propagate(False)
        if LOGO_PATH.is_file():
            self.logo_image = ctk.CTkImage(
                light_image=Image.open(LOGO_PATH),
                dark_image=Image.open(LOGO_PATH),
                size=(204, 116),
            )
            ctk.CTkLabel(logo_card, text="", image=self.logo_image).pack(
                expand=True, padx=4, pady=4
            )
        else:
            ctk.CTkLabel(
                logo_card,
                text="DANBAKARYA\nSHARP SCANNER",
                text_color="#0B2B66",
                font=ctk.CTkFont(size=18, weight="bold"),
            ).pack(expand=True)

        ctk.CTkLabel(
            sidebar,
            text="SECURITY CONSOLE",
            text_color="#73B9FF",
            font=ctk.CTkFont(size=11, weight="bold"),
        ).pack(anchor="w", padx=20, pady=(8, 8))

        self.navigation_pages = [
            "Dashboard",
            "Quick Scan",
            "Spyware & Privacy",
            "Vulnerabilities",
            "App Scanner",
            "Performance",
            "PC Information",
            "Malware Removal",
            "Windows Repair Center",
            "Startup Manager",
            "Disk Cleanup",
            "Event Log Analyzer",
            "Hardware Diagnostics",
            "Recent Activity",
            "Reports",
            "Settings",
        ]
        self.navigation_query = ctk.StringVar()
        self.navigation_query.trace_add("write", self._filter_navigation)
        self.navigation_search = ctk.CTkEntry(
            sidebar,
            textvariable=self.navigation_query,
            placeholder_text="Search tools...",
            height=36,
        )
        self.navigation_search.pack(fill="x", padx=16, pady=(0, 8))

        navigation_frame = ctk.CTkScrollableFrame(
            sidebar, fg_color="transparent", corner_radius=0
        )
        navigation_frame.pack(fill="both", expand=True, padx=4, pady=(0, 8))
        self.nav_buttons: dict[str, ctk.CTkButton] = {}
        for name in self.navigation_pages:
            button = ctk.CTkButton(
                navigation_frame,
                text=name,
                anchor="w",
                fg_color="transparent",
                hover_color="#1B3555",
                text_color="#DCE8F7",
                height=38,
                corner_radius=8,
                command=lambda page=name: self.open_page(page),
            )
            button.pack(fill="x", padx=12, pady=2)
            self.nav_buttons[name] = button
        self.navigation_empty_label = ctk.CTkLabel(
            navigation_frame,
            text="No tools match your search.",
            text_color="#91A9C6",
        )
        self.navigation_empty_label.pack_forget()

        permission_text = (
            "Administrator session"
            if is_admin()
            else "Standard user session\nSome Windows actions may need UAC"
        )
        self.permission_label = ctk.CTkLabel(
            sidebar,
            text=permission_text,
            justify="left",
            text_color="#73D9A2" if is_admin() else "#FFCC73",
            font=ctk.CTkFont(size=10),
        )
        self.permission_label.pack(side="bottom", anchor="w", padx=18, pady=(6, 8))
        self.brand_label = ctk.CTkLabel(
            sidebar,
            text=f"{APP_NAME}\nVersion {APP_VERSION} | DANBAKARYA PHONE REPAIR",
            justify="left",
            wraplength=216,
            text_color="#91A9C6",
            font=ctk.CTkFont(size=9),
        )
        self.brand_label.pack(side="bottom", anchor="w", padx=18, pady=(8, 2))

    def _filter_navigation(self, *_: str) -> None:
        matches = filter_navigation_pages(
            self.navigation_pages, self.navigation_query.get()
        )
        for button in self.nav_buttons.values():
            button.pack_forget()
        self.navigation_empty_label.pack_forget()
        if not matches:
            self.navigation_empty_label.pack(anchor="w", padx=16, pady=8)
            return
        for name in matches:
            self.nav_buttons[name].pack(fill="x", padx=12, pady=2)

    def _build_workspace(self) -> None:
        self.workspace = ctk.CTkFrame(self, fg_color=BACKGROUND, corner_radius=0)
        self.workspace.grid(row=0, column=1, sticky="nsew")
        self.workspace.grid_rowconfigure(1, weight=1)
        self.workspace.grid_columnconfigure(0, weight=1)
        topbar = ctk.CTkFrame(self.workspace, fg_color="transparent", height=52)
        topbar.grid(row=0, column=0, sticky="ew", padx=24, pady=(8, 0))
        self.page_status = ctk.CTkLabel(
            topbar,
            text="Windows security and system overview",
            text_color="#91A9C6",
            font=ctk.CTkFont(size=11),
        )
        self.page_status.pack(side="right", padx=4)
        self.page_host = ctk.CTkFrame(self.workspace, fg_color="transparent")
        self.page_host.grid(row=1, column=0, sticky="nsew")
        self.page_host.grid_rowconfigure(0, weight=1)
        self.page_host.grid_columnconfigure(0, weight=1)

    def _create_page(self, name: str) -> Any:
        factories = {
            "Dashboard": lambda: DashboardPage(
                self.page_host,
                self.database,
                lambda page: self.open_page(page),
                auto_refresh=bool(
                    self.database.get_preference("auto_diagnostics", True)
                ),
            ),
            "Quick Scan": lambda: ScannerPage(self.page_host, self.database),
            "Spyware & Privacy": lambda: PrivacyPage(self.page_host),
            "Vulnerabilities": lambda: VulnerabilityPage(
                self.page_host, self.database
            ),
            "App Scanner": lambda: AppScannerPage(self.page_host, self.database),
            "Performance": lambda: PerformancePage(self.page_host),
            "PC Information": lambda: PcInfoPage(self.page_host, self.database),
            "Malware Removal": lambda: MalwarePage(self.page_host, self.database),
            "Windows Repair Center": lambda: RepairCenterPage(
                self.page_host, self.database
            ),
            "Startup Manager": lambda: StartupManagerPage(
                self.page_host, self.database
            ),
            "Disk Cleanup": lambda: DiskCleanupPage(self.page_host),
            "Event Log Analyzer": lambda: EventAnalyzerPage(self.page_host),
            "Hardware Diagnostics": lambda: HardwareDiagnosticsPage(
                self.page_host, self.database
            ),
            "Recent Activity": lambda: ActivityPage(
                self.page_host, self.database
            ),
            "Reports": lambda: ReportsPage(self.page_host, self.database),
            "Settings": lambda: SettingsPage(
                self.page_host, self.database, self.apply_theme
            ),
        }
        return factories[name]()

    def open_page(self, name: str) -> None:
        page = self.pages.get(name)
        is_new = page is None
        if page is None:
            page = self._create_page(name)
            page.grid(row=0, column=0, sticky="nsew")
            self.pages[name] = page
        page.tkraise()
        self.current_page = name
        self.page_status.configure(text=name)
        for nav_name, button in self.nav_buttons.items():
            button.configure(
                fg_color="#173B63" if nav_name == name else "transparent"
            )
        if not is_new:
            refresh = getattr(page, "refresh", None)
            if callable(refresh):
                refresh()
            elif name == "Quick Scan":
                page.refresh_history()

    def apply_theme(self, theme: str) -> None:
        ctk.set_appearance_mode(theme)

    def _schedule_tick(self) -> None:
        scan_time = self.database.get_preference("daily_scan_time", "")
        if isinstance(scan_time, str) and scan_time:
            now = dt.datetime.now()
            if now.strftime("%H:%M") >= scan_time:
                today = now.date().isoformat()
                last_run = self.database.get_preference("last_scheduled_scan_date", "")
                if last_run != today:
                    self.database.set_preference("last_scheduled_scan_date", today)
                    self._submit_scheduled_scan()
        self.after(30000, self._schedule_tick)

    def _submit_scheduled_scan(self) -> None:
        def succeeded(scan_id: int) -> None:
            text = (
                f"Scheduled Defender scan request #{scan_id} was accepted. "
                "Completion must be verified in Windows Security."
            )
            self.logger.info(text)
            if bool(self.database.get_preference("notifications", True)):
                messagebox.showinfo(APP_NAME, text, parent=self)

        def failed(error: Exception) -> None:
            text = f"Scheduled Defender scan request failed: {error}"
            self.logger.error(text)
            self.database.record_security_event(
                "Scheduled Defender scan failed", "Warning", str(error)
            )
            if bool(self.database.get_preference("notifications", True)):
                messagebox.showwarning(APP_NAME, text, parent=self)

        run_background(
            self,
            lambda: submit_scan(self.database, "QuickScan"),
            succeeded,
            failed,
        )

    def close(self) -> None:
        self.logger.info("Application closed.")
        self.destroy()


def main() -> None:
    if os.name != "nt":
        raise SystemExit(f"{APP_NAME} requires Windows 10 or later.")
    app = SharpScannerApp()
    app.mainloop()


if __name__ == "__main__":
    main()
