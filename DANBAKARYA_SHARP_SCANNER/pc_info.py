from __future__ import annotations

import platform
import socket
from typing import Any

import psutil

from modules.ui import BasePage, action_button, run_background


def get_pc_information() -> dict[str, Any]:
    memory = psutil.virtual_memory()
    disks = []
    for partition in psutil.disk_partitions(all=False):
        try:
            usage = psutil.disk_usage(partition.mountpoint)
        except OSError:
            continue
        disks.append(
            {
                "device": partition.device,
                "mountpoint": partition.mountpoint,
                "filesystem": partition.fstype or "Not Available",
                "total_bytes": usage.total,
                "free_bytes": usage.free,
            }
        )

    adapters = []
    for name, addresses in psutil.net_if_addrs().items():
        ipv4 = [
            address.address
            for address in addresses
            if address.family == socket.AF_INET
        ]
        adapters.append({"name": name, "ipv4": ", ".join(ipv4) or "Not Available"})

    result: dict[str, Any] = {
        "computer_name": platform.node(),
        "windows": platform.platform(),
        "windows_version": platform.win32_ver(),
        "architecture": platform.machine(),
        "processor": platform.processor() or "Not Available",
        "cpu_logical_count": psutil.cpu_count(logical=True),
        "cpu_physical_count": psutil.cpu_count(logical=False),
        "memory_total_bytes": memory.total,
        "disks": disks,
        "network_adapters": adapters,
        "motherboard": "Not Available",
        "bios": "Not Available",
        "drivers": [],
        "errors": [],
    }

    try:
        import pythoncom
        import wmi

        pythoncom.CoInitialize()
        try:
            connection = wmi.WMI()
            systems = connection.Win32_ComputerSystem()
            if systems:
                result["manufacturer"] = systems[0].Manufacturer or "Not Available"
                result["model"] = systems[0].Model or "Not Available"
            boards = connection.Win32_BaseBoard()
            if boards:
                result["motherboard"] = " ".join(
                    str(value)
                    for value in (boards[0].Manufacturer, boards[0].Product)
                    if value
                ) or "Not Available"
            bios_records = connection.Win32_BIOS()
            if bios_records:
                result["bios"] = " ".join(
                    str(value)
                    for value in (
                        bios_records[0].Manufacturer,
                        bios_records[0].SMBIOSBIOSVersion,
                    )
                    if value
                ) or "Not Available"
            driver_records = connection.Win32_PnPSignedDriver()
            for driver in driver_records[:100]:
                signed_value = driver.IsSigned
                signed = (
                    signed_value.casefold() == "true"
                    if isinstance(signed_value, str)
                    else bool(signed_value)
                )
                result["drivers"].append(
                    {
                        "name": str(driver.DeviceName or "Not Available"),
                        "manufacturer": str(
                            driver.DriverProviderName or "Not Available"
                        ),
                        "version": str(driver.DriverVersion or "Not Available"),
                        "signed": signed,
                    }
                )
        finally:
            pythoncom.CoUninitialize()
    except (ImportError, OSError, AttributeError, RuntimeError) as exc:
        result["errors"].append(f"WMI details unavailable: {exc}")
    except Exception as exc:  # noqa: BLE001 - WMI providers raise implementation-specific COM exceptions.
        result["errors"].append(f"WMI query failed: {exc}")

    return result


class PcInfoPage(BasePage):
    def __init__(self, parent: Any, database: Any) -> None:
        super().__init__(
            parent,
            "PC information",
            "Hardware, Windows, network adapter, BIOS, motherboard, and signed-driver inventory.",
        )
        self.database = database
        action_button(self.content, "Refresh PC information", self.refresh).pack(
            anchor="w", padx=8, pady=8
        )
        self.output = self.add_output(height=430)
        self.refresh()

    def refresh(self) -> None:
        self.status.configure(text="Reading Windows and hardware information...")

        def succeeded(info: dict[str, Any]) -> None:
            self.database.save_report("pc_information", info)
            lines = [
                f"Computer: {info['computer_name']}",
                f"Windows: {info['windows']}",
                f"Windows version tuple: {info['windows_version']}",
                f"Architecture: {info['architecture']}",
                f"Processor: {info['processor']}",
                f"CPU cores: {info['cpu_physical_count']} physical / {info['cpu_logical_count']} logical",
                f"RAM: {info['memory_total_bytes'] / (1024 ** 3):.2f} GiB",
                f"Manufacturer: {info.get('manufacturer', 'Not Available')}",
                f"Model: {info.get('model', 'Not Available')}",
                f"Motherboard: {info['motherboard']}",
                f"BIOS: {info['bios']}",
                "",
                "DISKS",
            ]
            lines.extend(
                f"{item['device']} mounted at {item['mountpoint']} ({item['filesystem']}): "
                f"{item['free_bytes'] / (1024 ** 3):.1f} GiB free of "
                f"{item['total_bytes'] / (1024 ** 3):.1f} GiB"
                for item in info["disks"]
            )
            lines.extend(["", "NETWORK ADAPTERS"])
            lines.extend(
                f"{item['name']}: {item['ipv4']}" for item in info["network_adapters"]
            )
            lines.extend(["", "SIGNED DRIVER INVENTORY (up to 100 entries)"])
            lines.extend(
                f"{driver['name']} | {driver['manufacturer']} | "
                f"{driver['version']} | Signed: {driver['signed']}"
                for driver in info["drivers"]
            )
            if not info["drivers"]:
                lines.append("Driver inventory: Not Available")
            if info["errors"]:
                lines.extend(["", "UNAVAILABLE DETAILS"])
                lines.extend(f"- {error}" for error in info["errors"])
            self.set_output(self.output, "\n".join(lines))
            self.status.configure(text="PC information updated.")

        run_background(
            self,
            get_pc_information,
            succeeded,
            lambda error: self.status.configure(text=f"PC information failed: {error}"),
        )
