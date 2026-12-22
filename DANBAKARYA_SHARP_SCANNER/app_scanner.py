from __future__ import annotations

import csv
import hashlib
import os
from pathlib import Path
from tkinter import filedialog
from typing import Any

import customtkinter as ctk

from database import ScannerDatabase
from modules.ui import BasePage, action_button, run_background
from scanner import submit_scan
from windows_services import get_file_signature


def get_installed_applications() -> tuple[list[dict[str, str]], list[str]]:
    if os.name != "nt":
        return [], ["Installed application inventory is available only on Windows."]

    import winreg

    uninstall_path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
    views = (
        ("64-bit", getattr(winreg, "KEY_WOW64_64KEY", 0)),
        ("32-bit", getattr(winreg, "KEY_WOW64_32KEY", 0)),
    )
    roots = (
        (winreg.HKEY_LOCAL_MACHINE, "HKLM"),
        (winreg.HKEY_CURRENT_USER, "HKCU"),
    )
    applications: dict[tuple[str, str, str, str], dict[str, str]] = {}
    errors: list[str] = []

    for hive, hive_name in roots:
        for view_name, view_flag in views:
            try:
                with winreg.OpenKey(
                    hive, uninstall_path, 0, winreg.KEY_READ | view_flag
                ) as root_key:
                    subkey_count = winreg.QueryInfoKey(root_key)[0]
                    for index in range(subkey_count):
                        try:
                            subkey_name = winreg.EnumKey(root_key, index)
                            with winreg.OpenKey(root_key, subkey_name) as app_key:
                                values: dict[str, Any] = {}
                                for value_name in (
                                    "DisplayName",
                                    "DisplayVersion",
                                    "Publisher",
                                    "InstallDate",
                                    "InstallLocation",
                                ):
                                    try:
                                        values[value_name] = winreg.QueryValueEx(
                                            app_key, value_name
                                        )[0]
                                    except FileNotFoundError:
                                        values[value_name] = ""
                                name = str(values["DisplayName"] or "").strip()
                                if not name:
                                    continue
                                item = {
                                    "name": name,
                                    "version": str(values["DisplayVersion"] or ""),
                                    "publisher": str(values["Publisher"] or ""),
                                    "install_date": str(values["InstallDate"] or ""),
                                    "install_location": str(values["InstallLocation"] or ""),
                                    "source": f"{hive_name} {view_name}",
                                }
                                key = (
                                    item["name"].casefold(),
                                    item["version"],
                                    item["publisher"].casefold(),
                                    item.get("install_location", "").casefold(),
                                )
                                applications[key] = item
                        except OSError as exc:
                            errors.append(
                                f"Could not read an application registry entry: {exc}"
                            )
            except FileNotFoundError:
                continue
            except OSError as exc:
                errors.append(f"Could not read {hive_name} {view_name}: {exc}")

    result = sorted(applications.values(), key=lambda item: item["name"].casefold())
    return result, errors


def get_startup_items() -> tuple[list[dict[str, str]], list[str]]:
    if os.name != "nt":
        return [], ["Startup inventory is available only on Windows."]

    import winreg

    run_key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
    items: list[dict[str, str]] = []
    errors: list[str] = []
    for hive, hive_name in (
        (winreg.HKEY_CURRENT_USER, "Current user"),
        (winreg.HKEY_LOCAL_MACHINE, "All users"),
    ):
        try:
            with winreg.OpenKey(hive, run_key_path, 0, winreg.KEY_READ) as key:
                count = winreg.QueryInfoKey(key)[1]
                for index in range(count):
                    try:
                        name, command, _ = winreg.EnumValue(key, index)
                        items.append(
                            {
                                "name": str(name),
                                "command": str(command),
                                "source": f"{hive_name} Run key",
                            }
                        )
                    except OSError as exc:
                        errors.append(f"Could not read a startup entry: {exc}")
        except FileNotFoundError:
            continue
        except OSError as exc:
            errors.append(f"Could not read {hive_name} startup entries: {exc}")

    startup_folder = (
        Path(os.environ.get("APPDATA", ""))
        / "Microsoft"
        / "Windows"
        / "Start Menu"
        / "Programs"
        / "Startup"
    )
    try:
        if startup_folder.is_dir():
            for item in startup_folder.iterdir():
                items.append(
                    {
                        "name": item.name,
                        "command": str(item),
                        "source": "Current user Startup folder",
                    }
                )
    except OSError as exc:
        errors.append(f"Could not read the Startup folder: {exc}")
    return items, errors


def inspect_file(path: str) -> dict[str, Any]:
    target = Path(path).expanduser().resolve(strict=True)
    if not target.is_file():
        raise ValueError("Select a regular file for hash and signature inspection.")

    digest = hashlib.sha256()
    with target.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    signature = get_file_signature(str(target))
    return {
        "path": str(target),
        "size_bytes": target.stat().st_size,
        "sha256": digest.hexdigest(),
        "signature": signature,
    }


class AppScannerPage(BasePage):
    def __init__(self, parent: Any, database: ScannerDatabase) -> None:
        super().__init__(
            parent,
            "Application scanner",
            "Read-only installed-app inventory; inspect a chosen file's SHA-256 and Authenticode signature.",
        )
        self.database = database
        self.selected_file: str | None = None
        self.applications: list[dict[str, str]] = []
        self.inventory_errors: list[str] = []
        self.selected_label = ctk.CTkLabel(
            self.content, text="No file selected.", text_color="#91A9C6"
        )
        self.selected_label.pack(anchor="w", padx=10, pady=(4, 8))

        filters = ctk.CTkFrame(self.content, fg_color="transparent")
        filters.pack(fill="x", padx=4, pady=4)
        self.search_entry = ctk.CTkEntry(
            filters, width=220, placeholder_text="Search name or publisher"
        )
        self.search_entry.pack(side="left", padx=4)
        self.publisher_entry = ctk.CTkEntry(
            filters, width=180, placeholder_text="Filter publisher"
        )
        self.publisher_entry.pack(side="left", padx=4)
        self.sort_menu = ctk.CTkOptionMenu(
            filters, values=["Name", "Publisher", "Version"], width=130
        )
        self.sort_menu.pack(side="left", padx=4)
        action_button(filters, "Apply filters", self.render_inventory).pack(
            side="left", padx=4
        )
        action_button(filters, "Export CSV", self.export_inventory).pack(
            side="left", padx=4
        )
        action_button(filters, "Check outdated", self.check_outdated).pack(
            side="left", padx=4
        )

        buttons = ctk.CTkFrame(self.content, fg_color="transparent")
        buttons.pack(fill="x", padx=4, pady=4)
        action_button(buttons, "Refresh installed apps", self.refresh_inventory).pack(
            side="left", padx=4
        )
        action_button(buttons, "Inspect file", self.choose_file).pack(
            side="left", padx=4
        )
        action_button(buttons, "Scan selected file with Defender", self.scan_selected).pack(
            side="left", padx=4
        )
        self.output = self.add_output(height=390)
        self.refresh_inventory()

    def refresh(self) -> None:
        self.refresh_inventory()

    def refresh_inventory(self) -> None:
        self.status.configure(text="Reading installed-app registry entries...")

        def succeeded(
            result: tuple[list[dict[str, str]], list[str]]
        ) -> None:
            self.applications, self.inventory_errors = result
            self.database.save_inventory(self.applications)
            self.render_inventory()
            self.status.configure(
                text=f"Inventory read completed: {len(self.applications)} applications."
            )

        run_background(
            self,
            get_installed_applications,
            succeeded,
            lambda error: self.status.configure(text=f"Inventory failed: {error}"),
        )

    def render_inventory(self) -> None:
        search = self.search_entry.get().strip().casefold()
        publisher_filter = self.publisher_entry.get().strip().casefold()
        applications = [
            item
            for item in self.applications
            if (
                not search
                or search in item["name"].casefold()
                or search in item["publisher"].casefold()
            )
            and (
                not publisher_filter
                or publisher_filter in item["publisher"].casefold()
            )
        ]
        sort_key = {
            "Publisher": "publisher",
            "Version": "version",
        }.get(self.sort_menu.get(), "name")
        applications.sort(key=lambda item: item[sort_key].casefold())
        lines = [
            (
            f"INSTALLED APPLICATIONS ({len(applications)} shown; "
            f"{len(self.applications)} total)"
            )
        ]
        for app in applications:
            lines.append(
                f"{app['name']} | Version: {app['version'] or 'Not Available'} | "
                f"Publisher: {app['publisher'] or 'Not Available'} | "
                f"Installed: {app['install_date'] or 'Not Available'} | "
                f"Location: {app['install_location'] or 'Not Available'} | "
                f"Source: {app['source']}"
            )
        if not applications:
            lines.append("No entries match the current filters.")
        if self.inventory_errors:
            lines.extend(
                ["", "READ ERRORS", *[f"- {error}" for error in self.inventory_errors]]
            )
        self.set_output(self.output, "\n".join(lines))

    def export_inventory(self) -> None:
        if not self.applications:
            self.status.configure(text="Refresh the inventory before exporting.")
            return
        destination = filedialog.asksaveasfilename(
            title="Export installed application inventory",
            defaultextension=".csv",
            filetypes=[("CSV file", "*.csv")],
        )
        if not destination:
            return
        fields = [
            "name",
            "publisher",
            "version",
            "install_date",
            "install_location",
            "source",
        ]
        try:
            with open(destination, "w", newline="", encoding="utf-8-sig") as file:
                writer = csv.DictWriter(file, fieldnames=fields)
                writer.writeheader()
                writer.writerows(self.applications)
        except OSError as exc:
            self.status.configure(text=f"Inventory export failed: {exc}")
            return
        self.status.configure(text=f"Application inventory exported to {destination}")

    def check_outdated(self) -> None:
        self.status.configure(
            text=(
                "Not Available: no maintained publisher-version advisory feed is configured. "
                "No application is labeled outdated without evidence."
            )
        )

    def choose_file(self) -> None:
        path = filedialog.askopenfilename(
            title="Choose a file to inspect or scan",
            filetypes=[("All files", "*.*")],
        )
        if path:
            self.selected_file = path
            self.selected_label.configure(text=path)
            self.inspect_selected()

    def inspect_selected(self) -> None:
        if not self.selected_file:
            self.status.configure(text="Choose a file first.")
            return
        self.status.configure(text="Calculating hash and checking signature...")

        def succeeded(result: dict[str, Any]) -> None:
            signature = result["signature"]
            lines = [
                f"File: {result['path']}",
                f"Size: {result['size_bytes']:,} bytes",
                f"SHA-256: {result['sha256']}",
                f"Authenticode status: {signature.get('Status', 'Not Available')}",
                f"Signer: {signature.get('Signer') or 'Not Available'}",
                f"Details: {signature.get('StatusMessage') or 'Not Available'}",
                "",
                "A valid signature does not prove a file is harmless.",
            ]
            self.set_output(self.output, "\n".join(lines))
            self.status.configure(text="File inspection completed.")

        run_background(
            self,
            lambda: inspect_file(self.selected_file or ""),
            succeeded,
            lambda error: self.status.configure(text=f"File inspection failed: {error}"),
        )

    def scan_selected(self) -> None:
        if not self.selected_file:
            self.status.configure(text="Choose a file first.")
            return
        self.status.configure(text="Submitting selected-file scan to Defender...")

        def succeeded(scan_id: int) -> None:
            self.status.configure(
                text=f"Defender accepted scan request #{scan_id}; completion is not confirmed here."
            )

        run_background(
            self,
            lambda: submit_scan(self.database, "CustomScan", self.selected_file),
            succeeded,
            lambda error: self.status.configure(text=f"Defender scan failed: {error}"),
        )
