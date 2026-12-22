from __future__ import annotations

import os
import re
from tkinter import messagebox
from typing import Any

import customtkinter as ctk

from app_scanner import get_startup_items
from database import ScannerDatabase
from modules.ui import BasePage, action_button, run_background

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
DISABLED_KEY = r"Software\DanbakaryaSharpScanner\DisabledStartup"


def executable_from_command(command: str) -> str:
    quoted = re.match(r'\s*"([^"]+)"', command)
    if quoted:
        return quoted.group(1)
    executable = re.match(r"\s*(.+?\.exe)(?:\s|$)", command, flags=re.IGNORECASE)
    return executable.group(1) if executable else "Not Available"


def list_startup_manager_entries() -> tuple[list[dict[str, Any]], list[str]]:
    entries: list[dict[str, Any]] = []
    errors: list[str] = []
    if os.name != "nt":
        return [], ["Startup management is available only on Windows."]

    import winreg

    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_READ
        ) as key:
            count = winreg.QueryInfoKey(key)[1]
            for index in range(count):
                try:
                    name, command, _value_type = winreg.EnumValue(key, index)
                    entries.append(
                        {
                            "name": str(name),
                            "command": str(command),
                            "executable": executable_from_command(str(command)),
                            "source": "Current user Run",
                            "enabled": True,
                            "manageable": True,
                        }
                    )
                except OSError as exc:
                    errors.append(f"Could not read a current-user startup entry: {exc}")
    except FileNotFoundError:
        pass
    except OSError as exc:
        errors.append(f"Could not read current-user startup entries: {exc}")

    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, DISABLED_KEY, 0, winreg.KEY_READ
        ) as key:
            count = winreg.QueryInfoKey(key)[1]
            for index in range(count):
                try:
                    name, command, _value_type = winreg.EnumValue(key, index)
                    entries.append(
                        {
                            "name": str(name),
                            "command": str(command),
                            "executable": executable_from_command(str(command)),
                            "source": "Disabled by Sharp Scanner",
                            "enabled": False,
                            "manageable": True,
                        }
                    )
                except OSError as exc:
                    errors.append(f"Could not read a disabled startup entry: {exc}")
    except FileNotFoundError:
        pass
    except OSError as exc:
        errors.append(f"Could not read disabled startup entries: {exc}")

    other_entries, other_errors = get_startup_items()
    for item in other_entries:
        if item["source"] != "Current user Run key":
            entries.append(
                {
                    "name": item["name"],
                    "command": item["command"],
                    "executable": executable_from_command(item["command"]),
                    "source": item["source"],
                    "enabled": True,
                    "manageable": False,
                }
            )
    errors.extend(other_errors)
    entries.sort(key=lambda item: (not item["manageable"], item["name"].casefold()))
    return entries, errors


def set_startup_state(name: str, enabled: bool) -> None:
    if os.name != "nt":
        raise OSError("Startup management is available only on Windows.")
    if not name or len(name) > 255:
        raise ValueError("Startup entry name is invalid.")

    import winreg

    if enabled:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, DISABLED_KEY, 0, winreg.KEY_READ
        ) as disabled:
            command, value_type = winreg.QueryValueEx(disabled, name)
        with winreg.CreateKeyEx(
            winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE
        ) as run:
            winreg.SetValueEx(run, name, 0, value_type, command)
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, DISABLED_KEY, 0, winreg.KEY_SET_VALUE
        ) as disabled:
            winreg.DeleteValue(disabled, name)
        return

    with winreg.OpenKey(
        winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE
    ) as run:
        command, value_type = winreg.QueryValueEx(run, name)
        with winreg.CreateKeyEx(
            winreg.HKEY_CURRENT_USER, DISABLED_KEY, 0, winreg.KEY_SET_VALUE
        ) as disabled:
            winreg.SetValueEx(disabled, name, 0, value_type, command)
        try:
            winreg.DeleteValue(run, name)
        except OSError:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER, DISABLED_KEY, 0, winreg.KEY_SET_VALUE
            ) as disabled:
                winreg.DeleteValue(disabled, name)
            raise


class StartupManagerPage(BasePage):
    def __init__(self, parent: Any, database: ScannerDatabase) -> None:
        super().__init__(
            parent,
            "Startup Manager",
            "Review startup entries. Changes are limited to current-user Run entries and require confirmation.",
        )
        self.database = database
        self.entries: list[dict[str, Any]] = []
        controls = ctk.CTkFrame(self.content, fg_color="transparent")
        controls.pack(fill="x", padx=4, pady=8)
        self.entry_menu = ctk.CTkOptionMenu(
            controls, values=["Refresh to load entries"], width=420
        )
        self.entry_menu.pack(side="left", padx=4)
        action_button(controls, "Refresh", self.refresh).pack(side="left", padx=4)
        action_button(controls, "Disable selected", lambda: self.change_selected(False)).pack(
            side="left", padx=4
        )
        action_button(controls, "Enable selected", lambda: self.change_selected(True)).pack(
            side="left", padx=4
        )
        self.output = self.add_output(height=360)
        self.refresh()

    def refresh(self) -> None:
        self.status.configure(text="Reading startup entries...")

        def succeeded(result: tuple[list[dict[str, Any]], list[str]]) -> None:
            self.entries, errors = result
            values = ["(Select a startup entry)"] + [
                f"{index} - {item['name']} ({'Enabled' if item['enabled'] else 'Disabled'})"
                for index, item in enumerate(self.entries)
            ]
            self.entry_menu.configure(values=values)
            self.entry_menu.set(values[0])
            lines = [f"STARTUP ENTRIES ({len(self.entries)})"]
            for item in self.entries:
                lines.append(
                    f"{item['name']} | {'Enabled' if item['enabled'] else 'Disabled'} | "
                    f"{item['source']} | Publisher: Not Available\n"
                    f"Executable: {item['executable']}\nCommand: {item['command']}"
                )
            if not self.entries:
                lines.append("Windows returned no startup entries.")
            if errors:
                lines.extend(["", "READ ERRORS", *[f"- {error}" for error in errors]])
            lines.extend(
                [
                    "",
                    "All-users startup entries and Startup-folder shortcuts are read-only here.",
                    "Critical Windows services are not modified by this manager.",
                ]
            )
            self.set_output(self.output, "\n\n".join(lines))
            self.status.configure(text="Startup list refreshed.")

        run_background(
            self,
            list_startup_manager_entries,
            succeeded,
            lambda error: self.status.configure(text=f"Startup inventory failed: {error}"),
        )

    def change_selected(self, enabled: bool) -> None:
        try:
            index = int(self.entry_menu.get().split(" - ", 1)[0])
            entry = self.entries[index]
        except (ValueError, IndexError):
            self.status.configure(text="Select a startup entry first.")
            return
        if not entry["manageable"]:
            self.status.configure(
                text="This startup method is read-only in this version; no change was made."
            )
            return
        current_state = bool(entry["enabled"])
        if current_state == enabled:
            self.status.configure(text="The selected entry already has that state.")
            return
        verb = "enable" if enabled else "disable"
        if not messagebox.askyesno(
            f"Confirm {verb}",
            f"{verb.capitalize()} this current-user startup entry?\n\n"
            f"{entry['name']}\n{entry['command']}\n\n"
            "The original command is preserved so this app can restore it.",
            parent=self,
        ):
            return
        try:
            set_startup_state(str(entry["name"]), enabled)
        except (OSError, ValueError) as exc:
            self.status.configure(text=f"Startup change failed: {exc}")
            self.database.record_security_event(
                "Startup change failed", "Warning", str(exc)
            )
            return
        action = "Enabled" if enabled else "Disabled"
        self.database.record_security_event(
            f"Startup entry {action.lower()}", "Informational", str(entry["name"])
        )
        self.database.record_repair(
            f"Startup {action.lower()}",
            "Completed",
            f"{entry['name']}: {entry['command']}",
        )
        self.refresh()
