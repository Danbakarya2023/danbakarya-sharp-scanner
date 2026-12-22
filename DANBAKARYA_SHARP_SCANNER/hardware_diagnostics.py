from __future__ import annotations

from tkinter import filedialog
from typing import Any

import customtkinter as ctk
import psutil

from modules.ui import BasePage, action_button, run_background
from report_generator import generate_pdf_report


def collect_hardware_diagnostics() -> dict[str, Any]:
    result: dict[str, Any] = {
        "cpu_frequency_mhz": None,
        "battery": "Not Available",
        "gpus": [],
        "physical_disks": [],
        "usb_devices": [],
        "motherboard": "Not Available",
        "bios": "Not Available",
        "cpu_temperature": "Not Available",
        "disk_smart_health": "Not Available",
        "errors": [],
    }

    frequency = psutil.cpu_freq()
    if frequency is not None:
        result["cpu_frequency_mhz"] = frequency.current
    try:
        battery = psutil.sensors_battery()
    except (AttributeError, NotImplementedError, OSError) as exc:
        result["errors"].append(f"Battery information unavailable: {exc}")
    else:
        if battery is not None:
            result["battery"] = {
                "percent": battery.percent,
                "plugged_in": battery.power_plugged,
                "seconds_left": battery.secsleft,
            }

    try:
        import pythoncom
        import wmi

        pythoncom.CoInitialize()
        try:
            connection = wmi.WMI()
            boards = connection.Win32_BaseBoard()
            if boards:
                result["motherboard"] = " ".join(
                    str(value)
                    for value in (boards[0].Manufacturer, boards[0].Product)
                    if value
                )
            bios_records = connection.Win32_BIOS()
            if bios_records:
                result["bios"] = " ".join(
                    str(value)
                    for value in (
                        bios_records[0].Manufacturer,
                        bios_records[0].SMBIOSBIOSVersion,
                    )
                    if value
                )
            result["gpus"] = [
                {
                    "name": str(gpu.Name or "Not Available"),
                    "driver_version": str(gpu.DriverVersion or "Not Available"),
                    "adapter_ram_bytes": (
                        int(gpu.AdapterRAM) if gpu.AdapterRAM is not None else None
                    ),
                    "temperature": "Not Available",
                }
                for gpu in connection.Win32_VideoController()
            ]
            result["physical_disks"] = [
                {
                    "model": str(disk.Model or "Not Available"),
                    "interface": str(disk.InterfaceType or "Not Available"),
                    "media_type": str(disk.MediaType or "Not Available"),
                    "size_bytes": int(disk.Size) if disk.Size else None,
                    "status": str(disk.Status or "Not Available"),
                    "smart_health": "Not Available",
                }
                for disk in connection.Win32_DiskDrive()
            ]
            usb_devices = connection.Win32_PnPEntity(PNPClass="USB")
            result["usb_devices"] = [
                str(device.Name or "Not Available") for device in usb_devices[:100]
            ]
        finally:
            pythoncom.CoUninitialize()
    except (ImportError, OSError, AttributeError, RuntimeError) as exc:
        result["errors"].append(f"WMI hardware query unavailable: {exc}")
    except Exception as exc:  # noqa: BLE001 - COM providers use implementation-specific exceptions.
        result["errors"].append(f"WMI hardware query failed: {exc}")
    return result


class HardwareDiagnosticsPage(BasePage):
    def __init__(self, parent: Any) -> None:
        super().__init__(
            parent,
            "Hardware Diagnostics",
            "Reads actual hardware information. Temperature and SMART health are not fabricated.",
        )
        controls = ctk.CTkFrame(self.content, fg_color="transparent")
        controls.pack(fill="x", padx=4, pady=8)
        action_button(controls, "Refresh hardware information", self.refresh).pack(
            side="left", padx=4
        )
        action_button(controls, "Export hardware PDF", self.export_pdf).pack(
            side="left", padx=4
        )
        self.output = self.add_output(height=410)
        self.report_data: dict[str, Any] = {}
        self.refresh()

    def refresh(self) -> None:
        self.status.configure(text="Reading WMI hardware information...")

        def succeeded(data: dict[str, Any]) -> None:
            self.report_data = data
            lines = [
                f"CPU frequency: {data['cpu_frequency_mhz']} MHz"
                if data["cpu_frequency_mhz"] is not None
                else "CPU frequency: Not Available",
                f"CPU temperature: {data['cpu_temperature']}",
                f"Battery: {data['battery']}",
                f"Motherboard: {data['motherboard']}",
                f"BIOS: {data['bios']}",
                "",
                "GRAPHICS PROCESSORS",
            ]
            lines.extend(
                f"{gpu['name']} | Driver {gpu['driver_version']} | "
                f"VRAM {gpu['adapter_ram_bytes'] or 'Not Available'} bytes | "
                f"Temperature {gpu['temperature']}"
                for gpu in data["gpus"]
            )
            if not data["gpus"]:
                lines.append("GPU details: Not Available")
            lines.extend(["", "PHYSICAL DISKS"])
            lines.extend(
                f"{disk['model']} | {disk['interface']} | {disk['media_type']} | "
                f"Size {disk['size_bytes'] or 'Not Available'} bytes | "
                f"Status {disk['status']} | SMART {disk['smart_health']}"
                for disk in data["physical_disks"]
            )
            if not data["physical_disks"]:
                lines.append("Physical disk details: Not Available")
            lines.extend(["", "USB DEVICES"])
            lines.extend(f"- {name}" for name in data["usb_devices"])
            if not data["usb_devices"]:
                lines.append("USB device inventory: Not Available")
            lines.append(
                "SMART health and hardware temperatures are not reported because no verified sensor interface returned them."
            )
            if data["errors"]:
                lines.extend(
                    ["", "READ ERRORS", *[f"- {error}" for error in data["errors"]]]
                )
            self.set_output(self.output, "\n".join(lines))
            self.status.configure(text="Hardware information updated.")

        run_background(
            self,
            collect_hardware_diagnostics,
            succeeded,
            lambda error: self.status.configure(text=f"Hardware query failed: {error}"),
        )

    def export_pdf(self) -> None:
        if not self.report_data:
            self.status.configure(text="Refresh hardware information before exporting.")
            return
        destination = filedialog.asksaveasfilename(
            title="Save hardware report",
            defaultextension=".pdf",
            filetypes=[("PDF report", "*.pdf")],
        )
        if not destination:
            return
        try:
            result = generate_pdf_report(
                "Hardware Diagnostics Report",
                [
                    (
                        "Collected data",
                        [
                            f"{key}: {value}"
                            for key, value in self.report_data.items()
                        ],
                    )
                ],
                destination,
            )
        except OSError as exc:
            self.status.configure(text=f"Could not export hardware report: {exc}")
            return
        self.status.configure(text=f"Hardware PDF saved: {result}")
