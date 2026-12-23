from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
from pathlib import Path
from tkinter import filedialog, messagebox
from typing import Any

import customtkinter as ctk

from config import APP_NAME, APP_VERSION, DEVELOPER
from database import ScannerDatabase
from logger import LOG_DIR, LOG_FILE, REPORTS_DIR, get_logger
from modules.ui import BasePage, action_button
from update_manager import check_for_updates

STARTUP_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
STARTUP_VALUE = "DanbakaryaSharpScanner"


def is_startup_enabled() -> bool:
    if os.name != "nt":
        return False
    import winreg

    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, STARTUP_KEY, 0, winreg.KEY_READ
        ) as key:
            winreg.QueryValueEx(key, STARTUP_VALUE)
        return True
    except FileNotFoundError:
        return False


def set_startup_enabled(enabled: bool) -> None:
    if os.name != "nt":
        raise OSError("Windows startup settings are available only on Windows.")
    import winreg

    if enabled:
        if getattr(sys, "frozen", False):
            command = subprocess.list2cmdline([sys.executable])
        else:
            entry = Path(__file__).resolve().with_name("main.py")
            command = subprocess.list2cmdline([sys.executable, str(entry)])
        with winreg.CreateKeyEx(
            winreg.HKEY_CURRENT_USER,
            STARTUP_KEY,
            0,
            winreg.KEY_SET_VALUE,
        ) as key:
            winreg.SetValueEx(key, STARTUP_VALUE, 0, winreg.REG_SZ, command)
    else:
        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                STARTUP_KEY,
                0,
                winreg.KEY_SET_VALUE,
            ) as key:
                winreg.DeleteValue(key, STARTUP_VALUE)
        except FileNotFoundError:
            return


class SettingsPage(BasePage):
    def __init__(
        self,
        parent: Any,
        database: ScannerDatabase,
        apply_theme: Any,
    ) -> None:
        super().__init__(
            parent,
            "Settings",
            "Preferences are stored locally for the current Windows user.",
        )
        self.database = database
        self.apply_theme = apply_theme

        self.auto_diagnostics = ctk.CTkSwitch(
            self.content,
            text="Run read-only diagnostics automatically at app start",
            command=self.save_boolean_preferences,
        )
        self.auto_diagnostics.pack(anchor="w", padx=12, pady=(12, 8))
        if bool(database.get_preference("auto_diagnostics", True)):
            self.auto_diagnostics.select()

        self.notifications = ctk.CTkSwitch(
            self.content,
            text="Show in-app notifications after scan requests",
            command=self.save_boolean_preferences,
        )
        self.notifications.pack(anchor="w", padx=12, pady=8)
        if bool(database.get_preference("notifications", True)):
            self.notifications.select()

        self.startup_switch = ctk.CTkSwitch(
            self.content,
            text="Start DANBAKARYA SHARP SCANNER when I sign in",
            command=self.toggle_startup,
        )
        self.startup_switch.pack(anchor="w", padx=12, pady=8)
        try:
            if is_startup_enabled():
                self.startup_switch.select()
        except OSError as exc:
            self.status.configure(text=f"Could not read startup preference: {exc}")

        schedule_frame = ctk.CTkFrame(self.content, fg_color="#14243A", corner_radius=12)
        schedule_frame.pack(fill="x", padx=8, pady=14)
        ctk.CTkLabel(
            schedule_frame,
            text="Daily Defender quick scan (runs only while this app is open)",
            text_color="#F2F7FF",
            font=ctk.CTkFont(size=14, weight="bold"),
        ).pack(anchor="w", padx=14, pady=(14, 6))
        self.schedule_entry = ctk.CTkEntry(
            schedule_frame,
            width=140,
            placeholder_text="HH:MM (24-hour)",
        )
        self.schedule_entry.pack(anchor="w", padx=14, pady=(0, 8))
        saved_time = database.get_preference("daily_scan_time", "")
        if isinstance(saved_time, str) and saved_time:
            self.schedule_entry.insert(0, saved_time)
        action_button(schedule_frame, "Save scan schedule", self.save_schedule).pack(
            anchor="w", padx=14, pady=(0, 8)
        )
        action_button(schedule_frame, "Disable scan schedule", self.disable_schedule).pack(
            anchor="w", padx=14, pady=(0, 14)
        )

        theme_frame = ctk.CTkFrame(self.content, fg_color="transparent")
        theme_frame.pack(fill="x", padx=10, pady=6)
        ctk.CTkLabel(theme_frame, text="Appearance").pack(side="left", padx=(0, 12))
        self.theme_menu = ctk.CTkOptionMenu(
            theme_frame,
            values=["Dark", "Light", "System"],
            command=self.change_theme,
        )
        self.theme_menu.set(str(database.get_preference("theme", "Dark")))
        self.theme_menu.pack(side="left")

        language_frame = ctk.CTkFrame(self.content, fg_color="transparent")
        language_frame.pack(fill="x", padx=10, pady=6)
        ctk.CTkLabel(
            language_frame,
            text="Language (only English is available in this release)",
        ).pack(side="left", padx=(0, 12))
        self.language_menu = ctk.CTkOptionMenu(
            language_frame,
            values=["English", "Hausa (Not Available)"],
            command=self.change_language,
        )
        self.language_menu.set("English")
        self.language_menu.pack(side="left")

        report_frame = ctk.CTkFrame(
            self.content, fg_color="#14243A", corner_radius=12
        )
        report_frame.pack(fill="x", padx=8, pady=14)
        self.report_directory = str(
            database.get_preference("report_directory", "") or REPORTS_DIR
        )
        self.report_path_label = ctk.CTkLabel(
            report_frame,
            text=f"Report directory: {self.report_directory}",
            wraplength=800,
            justify="left",
        )
        self.report_path_label.pack(anchor="w", padx=14, pady=(14, 8))
        action_button(
            report_frame, "Choose report directory", self.choose_report_directory
        ).pack(side="left", padx=14, pady=(0, 14))

        database_frame = ctk.CTkFrame(
            self.content, fg_color="#14243A", corner_radius=12
        )
        database_frame.pack(fill="x", padx=8, pady=14)
        ctk.CTkLabel(
            database_frame,
            text="Database management",
            font=ctk.CTkFont(size=14, weight="bold"),
        ).pack(anchor="w", padx=14, pady=(14, 8))
        action_button(
            database_frame, "Back up local database", self.backup_database
        ).pack(side="left", padx=14, pady=(0, 14))

        log_frame = ctk.CTkFrame(self.content, fg_color="#14243A", corner_radius=12)
        log_frame.pack(fill="x", padx=8, pady=14)
        ctk.CTkLabel(
            log_frame,
            text=f"Local log: {LOG_FILE}",
            wraplength=800,
            justify="left",
        ).pack(anchor="w", padx=14, pady=(14, 8))
        action_button(log_frame, "Open log folder", self.open_log_folder).pack(
            side="left", padx=14, pady=(0, 14)
        )
        action_button(log_frame, "Clear application log", self.clear_log).pack(
            side="left", padx=8, pady=(0, 14)
        )

        self.update_status = ctk.CTkLabel(
            self.content,
            text=f"Application update: current version {APP_VERSION}; no verified update source configured.",
            anchor="w",
            text_color="#91A9C6",
        )
        self.update_status.pack(fill="x", padx=12, pady=(4, 2))
        action_button(
            self.content, "Check for application updates", self.check_updates
        ).pack(anchor="w", padx=10, pady=(0, 10))

        ctk.CTkLabel(
            self.content,
            text=(
                f"About: {APP_NAME} {APP_VERSION}\n"
                f"Developer: {DEVELOPER}\n"
                "Windows Defender performs scans and controls quarantine. "
                "This app does not disable security controls."
            ),
            justify="left",
            text_color="#91A9C6",
        ).pack(anchor="w", padx=12, pady=12)

    def save_boolean_preferences(self) -> None:
        self.database.set_preference(
            "auto_diagnostics", bool(self.auto_diagnostics.get())
        )
        self.database.set_preference("notifications", bool(self.notifications.get()))
        self.status.configure(text="Preferences saved.")

    def change_theme(self, theme: str) -> None:
        self.database.set_preference("theme", theme)
        self.apply_theme(theme)

    def change_language(self, language: str) -> None:
        if language != "English":
            self.language_menu.set("English")
            self.status.configure(
                text=f"Hausa translation is not available in version {APP_VERSION}; the interface remains in English."
            )
            return
        self.database.set_preference("language", "English")
        self.status.configure(text="Language set to English.")

    def choose_report_directory(self) -> None:
        selected = filedialog.askdirectory(
            title="Choose a folder for PDF reports",
            initialdir=(
                self.report_directory
                if Path(self.report_directory).is_dir()
                else str(REPORTS_DIR)
            ),
        )
        if not selected:
            return
        self.report_directory = selected
        self.database.set_preference("report_directory", selected)
        os.environ["DSS_REPORT_DIR"] = selected
        self.report_path_label.configure(text=f"Report directory: {selected}")
        self.status.configure(text="Report directory preference saved.")

    def backup_database(self) -> None:
        destination = filedialog.asksaveasfilename(
            title="Back up scanner database",
            defaultextension=".sqlite3",
            filetypes=[("SQLite database", "*.sqlite3"), ("All files", "*.*")],
        )
        if not destination:
            return
        try:
            saved = self.database.backup(destination)
        except (OSError, ValueError, sqlite3.Error) as exc:
            self.status.configure(text=f"Database backup failed: {exc}")
            return
        self.status.configure(text=f"Database backup created: {saved}")

    def check_updates(self) -> None:
        status = check_for_updates()
        self.update_status.configure(
            text=f"Current: {status.current_version} | Latest: "
            f"{status.latest_version or 'Not Available'} | {status.message}"
        )
        self.status.configure(
            text="Update check completed without downloading anything."
        )

    def toggle_startup(self) -> None:
        enabled = bool(self.startup_switch.get())
        action = "add" if enabled else "remove"
        if not messagebox.askyesno(
            "Confirm startup preference",
            f"This will {action} this app's visible entry in your current-user Windows startup list. Continue?",
            parent=self,
        ):
            self.startup_switch.toggle()
            return
        try:
            set_startup_enabled(enabled)
        except OSError as exc:
            self.startup_switch.toggle()
            self.status.configure(text=f"Could not update startup preference: {exc}")
            return
        get_logger().info("Current-user startup preference set to %s", enabled)
        self.status.configure(
            text="Startup preference updated for this Windows user."
        )

    def save_schedule(self) -> None:
        value = self.schedule_entry.get().strip()
        parts = value.split(":")
        if (
            len(parts) != 2
            or not all(part.isdigit() for part in parts)
            or not 0 <= int(parts[0]) <= 23
            or not 0 <= int(parts[1]) <= 59
        ):
            self.status.configure(text="Enter a valid time in 24-hour HH:MM format.")
            return
        normalized = f"{int(parts[0]):02d}:{int(parts[1]):02d}"
        self.database.set_preference("daily_scan_time", normalized)
        self.status.configure(
            text=f"Daily scan scheduled for {normalized}; the app must remain open."
        )

    def disable_schedule(self) -> None:
        self.database.set_preference("daily_scan_time", "")
        self.schedule_entry.delete(0, "end")
        self.status.configure(text="Daily scan schedule disabled.")

    def open_log_folder(self) -> None:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        try:
            os.startfile(LOG_DIR)
        except OSError as exc:
            self.status.configure(text=f"Could not open log folder: {exc}")

    def clear_log(self) -> None:
        if not messagebox.askyesno(
            "Clear application log",
            "This clears only this application's local log file. Continue?",
            parent=self,
        ):
            return
        logger = get_logger()
        for handler in list(logger.handlers):
            handler.flush()
            handler.close()
            logger.removeHandler(handler)
        LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        LOG_FILE.write_text("", encoding="utf-8")
        get_logger().info("Application log cleared by user.")
        self.status.configure(text="Application log cleared.")
