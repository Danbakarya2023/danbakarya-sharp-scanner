from __future__ import annotations

import os
import time
import tkinter as tk
from dataclasses import dataclass
from typing import Any

import customtkinter as ctk
import psutil

from modules.ui import BasePage, action_button, run_background


@dataclass(frozen=True)
class PerformanceSnapshot:
    cpu_percent: float | None
    memory_percent: float | None
    memory_used_bytes: int | None
    memory_total_bytes: int | None
    disk_percent: float | None
    disk_used_bytes: int | None
    disk_total_bytes: int | None
    upload_bytes_per_second: float | None
    download_bytes_per_second: float | None
    process_memory: list[tuple[int, str, int]]


class PerformanceMonitor:
    def __init__(self) -> None:
        self._previous_network: tuple[float, int, int] | None = None

    def sample(self) -> PerformanceSnapshot:
        cpu = psutil.cpu_percent(interval=0.2)
        memory = psutil.virtual_memory()
        disk_path = os.environ.get("SystemDrive", "C:") + "\\"
        disk = psutil.disk_usage(disk_path)

        network = psutil.net_io_counters()
        now = time.monotonic()
        upload_rate: float | None = None
        download_rate: float | None = None
        if self._previous_network is not None:
            previous_time, previous_sent, previous_received = self._previous_network
            elapsed = now - previous_time
            if elapsed > 0:
                upload_rate = max(0, network.bytes_sent - previous_sent) / elapsed
                download_rate = max(0, network.bytes_recv - previous_received) / elapsed
        self._previous_network = (now, network.bytes_sent, network.bytes_recv)

        processes: list[tuple[int, str, int]] = []
        for process in psutil.process_iter(["pid", "name"]):
            try:
                info = process.info
                memory_bytes = process.memory_info().rss
                processes.append(
                    (int(info["pid"]), str(info["name"] or "Unknown"), memory_bytes)
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        processes.sort(key=lambda item: item[2], reverse=True)

        return PerformanceSnapshot(
            cpu_percent=cpu,
            memory_percent=memory.percent,
            memory_used_bytes=memory.used,
            memory_total_bytes=memory.total,
            disk_percent=disk.percent,
            disk_used_bytes=disk.used,
            disk_total_bytes=disk.total,
            upload_bytes_per_second=upload_rate,
            download_bytes_per_second=download_rate,
            process_memory=processes[:15],
        )


class PerformancePage(BasePage):
    def __init__(self, parent: Any) -> None:
        super().__init__(
            parent,
            "Performance",
            "Live resource measurements and process memory use. No automatic optimization is applied.",
        )
        self.monitor = PerformanceMonitor()
        self.live = False
        self.chart_samples: list[tuple[float, float]] = []
        controls = ctk.CTkFrame(self.content, fg_color="transparent")
        controls.pack(fill="x", padx=4, pady=6)
        action_button(controls, "Refresh metrics", self.refresh).pack(
            side="left", padx=4
        )
        self.live_switch = ctk.CTkSwitch(
            controls,
            text="Live refresh every 5 seconds",
            command=self.toggle_live,
            progress_color="#1687E8",
        )
        self.live_switch.pack(side="left", padx=16)
        self.chart = tk.Canvas(
            self.content,
            height=210,
            bg="#0B1423",
            highlightthickness=1,
            highlightbackground="#213B5C",
        )
        self.chart.pack(fill="x", padx=8, pady=(8, 3))
        self.chart.bind("<Configure>", lambda _event: self.draw_chart())
        self.chart.bind("<Motion>", self._chart_hover)
        self.chart_note = ctk.CTkLabel(
            self.content,
            text="CPU and RAM history appears as samples are collected. Hover over the chart for a sample.",
            anchor="w",
            text_color="#91A9C6",
        )
        self.chart_note.pack(fill="x", padx=10, pady=(0, 8))
        self.output = self.add_output(height=430)
        self.refresh()

    def toggle_live(self) -> None:
        self.live = bool(self.live_switch.get())
        if self.live:
            self._schedule_refresh()
        else:
            self.status.configure(text="Live refresh paused.")

    def _schedule_refresh(self) -> None:
        if self.live:
            self.after(5000, self._live_refresh)

    def _live_refresh(self) -> None:
        if self.live:
            self.refresh()
            self._schedule_refresh()

    def refresh(self) -> None:
        self.status.configure(text="Sampling CPU, memory, disk, network, and processes...")

        def succeeded(snapshot: PerformanceSnapshot) -> None:
            if snapshot.cpu_percent is not None and snapshot.memory_percent is not None:
                self.chart_samples.append(
                    (snapshot.cpu_percent, snapshot.memory_percent)
                )
                self.chart_samples = self.chart_samples[-60:]
                self.draw_chart()
            lines = [
                f"CPU: {snapshot.cpu_percent:.1f}%" if snapshot.cpu_percent is not None else "CPU: Not Available",
                f"RAM: {snapshot.memory_percent:.1f}% "
                f"({snapshot.memory_used_bytes / (1024 ** 3):.2f} / "
                f"{snapshot.memory_total_bytes / (1024 ** 3):.2f} GiB)"
                if snapshot.memory_percent is not None
                and snapshot.memory_used_bytes is not None
                and snapshot.memory_total_bytes is not None
                else "RAM: Not Available",
                f"System disk: {snapshot.disk_percent:.1f}% "
                f"({snapshot.disk_used_bytes / (1024 ** 3):.1f} / "
                f"{snapshot.disk_total_bytes / (1024 ** 3):.1f} GiB)"
                if snapshot.disk_percent is not None
                and snapshot.disk_used_bytes is not None
                and snapshot.disk_total_bytes is not None
                else "System disk: Not Available",
                (
                    f"Network: upload {snapshot.upload_bytes_per_second / 1024:.1f} KB/s; "
                    f"download {snapshot.download_bytes_per_second / 1024:.1f} KB/s"
                    if snapshot.upload_bytes_per_second is not None
                    and snapshot.download_bytes_per_second is not None
                    else "Network: Sampling baseline; refresh again for transfer rates."
                ),
                "",
                "TOP PROCESSES BY MEMORY",
            ]
            if snapshot.process_memory:
                lines.extend(
                    f"PID {pid:<7} {memory / (1024 ** 2):>8.1f} MiB  {name}"
                    for pid, name, memory in snapshot.process_memory
                )
            else:
                lines.append("Process list is unavailable.")
            lines.extend(
                [
                    "",
                    "Process command lines and user data are not collected.",
                    (
                        "Recommendations: close applications you recognize and no longer need; "
                        "do not terminate unfamiliar system processes automatically."
                    ),
                ]
            )
            self.set_output(self.output, "\n".join(lines))
            self.status.configure(text="Performance measurements updated.")

        run_background(
            self,
            self.monitor.sample,
            succeeded,
            lambda error: self.status.configure(text=f"Performance sampling failed: {error}"),
        )

    def draw_chart(self) -> None:
        width = max(self.chart.winfo_width(), 420)
        height = max(self.chart.winfo_height(), 180)
        left, right, top, bottom = 42, width - 14, 14, height - 28
        self.chart.delete("all")
        for value in (0, 25, 50, 75, 100):
            y = bottom - (bottom - top) * value / 100
            self.chart.create_line(left, y, right, y, fill="#1C3047")
            self.chart.create_text(
                left - 8,
                y,
                text=str(value),
                fill="#91A9C6",
                anchor="e",
                font=("Segoe UI", 8),
            )
        self.chart.create_text(
            left, top - 4, text="CPU", fill="#48B9FF", anchor="w", font=("Segoe UI", 9, "bold")
        )
        self.chart.create_text(
            left + 38, top - 4, text="RAM", fill="#80F0B0", anchor="w", font=("Segoe UI", 9, "bold")
        )
        if not self.chart_samples:
            self.chart.create_text(
                (left + right) / 2,
                (top + bottom) / 2,
                text="Waiting for live samples",
                fill="#91A9C6",
            )
            return

        def coordinates(index: int, value: float) -> tuple[float, float]:
            x = (
                left
                if len(self.chart_samples) == 1
                else left + (right - left) * index / (len(self.chart_samples) - 1)
            )
            y = bottom - (bottom - top) * max(0, min(100, value)) / 100
            return x, y

        for series, color in ((0, "#48B9FF"), (1, "#80F0B0")):
            points = [
                coordinate
                for index, sample in enumerate(self.chart_samples)
                for coordinate in coordinates(index, sample[series])
            ]
            if len(points) >= 4:
                self.chart.create_line(*points, fill=color, width=2, smooth=True)
            elif len(points) == 2:
                self.chart.create_oval(
                    points[0] - 3,
                    points[1] - 3,
                    points[0] + 3,
                    points[1] + 3,
                    fill=color,
                    outline=color,
                )

    def _chart_hover(self, event: tk.Event) -> None:
        if not self.chart_samples:
            return
        left, right = 42, max(self.chart.winfo_width(), 420) - 14
        fraction = max(0.0, min(1.0, (event.x - left) / max(1, right - left)))
        index = round(fraction * (len(self.chart_samples) - 1))
        cpu, memory = self.chart_samples[index]
        self.chart_note.configure(
            text=f"Sample {index + 1}/{len(self.chart_samples)}: CPU {cpu:.1f}% | RAM {memory:.1f}%"
        )
