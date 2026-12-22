from __future__ import annotations

import threading
from collections.abc import Callable
from typing import TypeVar

import customtkinter as ctk

from logger import get_logger

T = TypeVar("T")


class BasePage(ctk.CTkFrame):
    def __init__(self, parent: ctk.CTkBaseClass, title: str, subtitle: str) -> None:
        super().__init__(parent, fg_color="transparent")
        self.grid_rowconfigure(1, weight=1)
        self.grid_columnconfigure(0, weight=1)

        header = ctk.CTkFrame(self, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", padx=24, pady=(20, 10))
        ctk.CTkLabel(
            header,
            text=title,
            font=ctk.CTkFont(size=26, weight="bold"),
            text_color="#F2F7FF",
        ).pack(anchor="w")
        ctk.CTkLabel(
            header,
            text=subtitle,
            font=ctk.CTkFont(size=12),
            text_color="#91A9C6",
        ).pack(anchor="w", pady=(4, 0))

        self.content = ctk.CTkScrollableFrame(
            self, fg_color="transparent", corner_radius=0
        )
        self.content.grid(row=1, column=0, sticky="nsew", padx=14, pady=(0, 10))
        self.status = ctk.CTkLabel(
            self, text="Ready.", anchor="w", text_color="#91A9C6"
        )
        self.status.grid(row=2, column=0, sticky="ew", padx=26, pady=(0, 12))

    def add_output(self, height: int = 300) -> ctk.CTkTextbox:
        output = ctk.CTkTextbox(
            self.content,
            height=height,
            fg_color="#0B1423",
            text_color="#DCE8F7",
            border_color="#213B5C",
            border_width=1,
            corner_radius=10,
            font=ctk.CTkFont(family="Consolas", size=12),
            wrap="word",
        )
        output.pack(fill="both", expand=True, padx=8, pady=8)
        output.configure(state="disabled")
        return output

    @staticmethod
    def set_output(output: ctk.CTkTextbox, text: str) -> None:
        output.configure(state="normal")
        output.delete("1.0", "end")
        output.insert("1.0", text)
        output.configure(state="disabled")


def run_background(
    widget: ctk.CTkBaseClass,
    operation: Callable[[], T],
    on_success: Callable[[T], None],
    on_error: Callable[[Exception], None],
) -> None:
    def worker() -> None:
        try:
            result = operation()
        except Exception as exc:  # noqa: BLE001 - surface any worker failure in the UI and log.
            get_logger().exception("Background operation failed")
            widget.after(0, lambda error=exc: on_error(error))
        else:
            widget.after(0, lambda value=result: on_success(value))

    threading.Thread(target=worker, daemon=True).start()


def action_button(parent: ctk.CTkBaseClass, text: str, command: Callable[[], None]) -> ctk.CTkButton:
    return ctk.CTkButton(
        parent,
        text=text,
        command=command,
        fg_color="#1266D6",
        hover_color="#0E50AA",
        text_color="#FFFFFF",
        corner_radius=9,
        height=38,
        font=ctk.CTkFont(size=12, weight="bold"),
    )
