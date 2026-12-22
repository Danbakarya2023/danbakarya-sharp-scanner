from __future__ import annotations

import ctypes
import hashlib
import os
import tempfile
from pathlib import Path
from tkinter import filedialog, messagebox
from typing import Any

import customtkinter as ctk

from modules.ui import BasePage, action_button, run_background
from report_generator import generate_pdf_report

MAX_SCAN_FILES = 20000
LARGE_FILE_BYTES = 500 * 1024 * 1024


def _is_below(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def analyze_folder(
    folder: str | Path,
    max_files: int = MAX_SCAN_FILES,
    large_threshold: int = LARGE_FILE_BYTES,
) -> dict[str, Any]:
    root = Path(folder).expanduser().resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Choose a folder for storage analysis.")
    if max_files < 1 or large_threshold < 0:
        raise ValueError("Storage analysis limits are invalid.")

    files: list[tuple[Path, int]] = []
    errors: list[str] = []
    truncated = False
    for current, directories, filenames in os.walk(root, followlinks=False):
        directories[:] = [
            name
            for name in directories
            if not (Path(current) / name).is_symlink()
        ]
        for filename in filenames:
            path = Path(current) / filename
            try:
                if path.is_symlink():
                    continue
                size = path.stat().st_size
                files.append((path, size))
                if len(files) >= max_files:
                    truncated = True
                    break
            except OSError as exc:
                if len(errors) < 50:
                    errors.append(f"{path}: {exc}")
        if truncated:
            break

    large_files = [
        {"path": str(path), "size_bytes": size}
        for path, size in files
        if size >= large_threshold
    ]
    same_size: dict[int, list[Path]] = {}
    for path, size in files:
        if size:
            same_size.setdefault(size, []).append(path)
    duplicates: list[dict[str, Any]] = []
    for paths in same_size.values():
        if len(paths) < 2:
            continue
        hashes: dict[str, list[str]] = {}
        for path in paths:
            try:
                digest = hashlib.sha256()
                with path.open("rb") as file:
                    for chunk in iter(lambda: file.read(1024 * 1024), b""):
                        digest.update(chunk)
                hashes.setdefault(digest.hexdigest(), []).append(str(path))
            except OSError as exc:
                if len(errors) < 50:
                    errors.append(f"Could not hash {path}: {exc}")
        duplicates.extend(
            {"sha256": digest, "paths": duplicate_paths}
            for digest, duplicate_paths in hashes.items()
            if len(duplicate_paths) > 1
        )

    return {
        "root": str(root),
        "file_count": len(files),
        "total_bytes": sum(size for _, size in files),
        "large_files": sorted(
            large_files, key=lambda item: int(item["size_bytes"]), reverse=True
        ),
        "duplicates": duplicates,
        "errors": errors,
        "truncated": truncated,
    }


def analyze_user_temp() -> dict[str, Any]:
    return analyze_folder(_validated_temp_root())


def _validated_temp_root() -> Path:
    local_app_data = os.environ.get("LOCALAPPDATA")
    if not local_app_data:
        raise OSError("LOCALAPPDATA is unavailable; safe TEMP cleanup was not offered.")
    root = Path(tempfile.gettempdir()).resolve(strict=True)
    allowed_root = Path(local_app_data).resolve(strict=True)
    if root == allowed_root or not _is_below(root, allowed_root):
        raise OSError(
            "The configured TEMP folder must be a child directory inside this user's LocalAppData; "
            "cleanup is disabled for safety."
        )
    if not root.is_dir():
        raise OSError("The configured TEMP path is not a directory.")
    return root


def _is_link_or_junction(path: Path) -> bool:
    is_junction = getattr(path, "is_junction", None)
    return path.is_symlink() or (callable(is_junction) and is_junction())


def list_temp_cleanup_items() -> tuple[Path, list[Path], list[str]]:
    root = _validated_temp_root()
    items: list[Path] = []
    errors: list[str] = []
    pending = [root]
    while pending:
        directory = pending.pop()
        try:
            children = list(directory.iterdir())
        except OSError as exc:
            if len(errors) < 50:
                errors.append(f"Could not list {directory}: {exc}")
            continue
        for child in children:
            items.append(child)
            try:
                if child.is_dir() and not _is_link_or_junction(child):
                    pending.append(child)
            except OSError as exc:
                if len(errors) < 50:
                    errors.append(f"Could not inspect {child}: {exc}")
    items.sort(key=lambda item: str(item).casefold())
    return root, items, errors


def delete_user_temp_contents(
    confirmed_paths: list[str],
) -> tuple[int, int, list[str]]:
    root = _validated_temp_root()

    removed = 0
    skipped = 0
    errors: list[str] = []
    paths = sorted(
        (Path(path) for path in confirmed_paths),
        key=lambda item: len(item.parts),
        reverse=True,
    )
    for item in paths:
        try:
            relative = item.relative_to(root)
            if not relative.parts or ".." in relative.parts:
                raise ValueError("Only reviewed TEMP descendants may be removed.")
            target = root / relative
            if not target.exists() and not _is_link_or_junction(target):
                skipped += 1
                continue
            if _is_link_or_junction(target):
                skipped += 1
                continue
            if any(
                _is_link_or_junction(parent)
                for parent in target.parents
                if parent != root and root in parent.parents
            ):
                skipped += 1
                continue
            if target.is_file():
                target.unlink()
                removed += 1
            elif target.is_dir():
                target.rmdir()
                removed += 1
            else:
                skipped += 1
        except (OSError, ValueError) as exc:
            skipped += 1
            if len(errors) < 50:
                errors.append(f"{item}: {exc}")
    return removed, skipped, errors


def get_recycle_bin_information() -> dict[str, int]:
    if os.name != "nt":
        raise OSError("Recycle Bin information is available only on Windows.")

    class RecycleBinInfo(ctypes.Structure):
        _fields_ = [
            ("cbSize", ctypes.c_ulong),
            ("i64Size", ctypes.c_longlong),
            ("i64NumItems", ctypes.c_longlong),
        ]

    info = RecycleBinInfo()
    info.cbSize = ctypes.sizeof(RecycleBinInfo)
    shell = ctypes.windll.shell32
    shell.SHQueryRecycleBinW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.POINTER(RecycleBinInfo),
    ]
    shell.SHQueryRecycleBinW.restype = ctypes.c_long
    result = shell.SHQueryRecycleBinW(None, ctypes.byref(info))
    if result != 0:
        raise OSError(result, "Windows could not query Recycle Bin information.")
    return {"size_bytes": int(info.i64Size), "item_count": int(info.i64NumItems)}


class DiskCleanupPage(BasePage):
    def __init__(self, parent: Any) -> None:
        super().__init__(
            parent,
            "Disk Cleanup",
            "Analyze storage and show files before any deletion. Cleanup is restricted to the current user's TEMP folder.",
        )
        controls = ctk.CTkFrame(self.content, fg_color="transparent")
        controls.pack(fill="x", padx=4, pady=8)
        action_button(controls, "Analyze user TEMP", self.analyze_temp).pack(
            side="left", padx=4
        )
        action_button(controls, "Analyze chosen folder", self.choose_folder).pack(
            side="left", padx=4
        )
        action_button(controls, "Recycle Bin information", self.recycle_bin).pack(
            side="left", padx=4
        )
        self.delete_button = action_button(
            controls, "Review and remove TEMP contents", self.confirm_temp_cleanup
        )
        self.delete_button.pack(side="left", padx=4)
        action_button(controls, "Export analysis PDF", self.export_analysis).pack(
            side="left", padx=4
        )
        self.output = self.add_output(height=420)
        self.last_analysis: dict[str, Any] | None = None

    def analyze_temp(self) -> None:
        self.status.configure(text="Analyzing current user's TEMP files...")
        run_background(
            self,
            analyze_user_temp,
            self._show_analysis,
            lambda error: self.status.configure(text=f"TEMP analysis failed: {error}"),
        )

    def choose_folder(self) -> None:
        folder = filedialog.askdirectory(title="Choose a folder for storage analysis")
        if folder:
            self.status.configure(text=f"Analyzing {folder}...")
            run_background(
                self,
                lambda: analyze_folder(folder),
                self._show_analysis,
                lambda error: self.status.configure(text=f"Storage analysis failed: {error}"),
            )

    def _show_analysis(self, result: dict[str, Any]) -> None:
        self.last_analysis = result
        lines = [
            f"Folder: {result['root']}",
            f"Files analyzed: {result['file_count']}",
            f"Total size: {result['total_bytes'] / (1024 ** 3):.2f} GiB",
            f"Large files (>= {LARGE_FILE_BYTES / (1024 ** 3):.1f} GiB):",
        ]
        lines.extend(
            f"{item['size_bytes'] / (1024 ** 2):.1f} MiB | {item['path']}"
            for item in result["large_files"]
        )
        if not result["large_files"]:
            lines.append("No files met the large-file threshold.")
        lines.extend(["", f"Duplicate groups: {len(result['duplicates'])}"])
        for group in result["duplicates"]:
            lines.append(f"SHA-256 {group['sha256']}")
            lines.extend(f"  {path}" for path in group["paths"])
        if result["truncated"]:
            lines.append(
                f"Scan stopped at the {MAX_SCAN_FILES}-file safety limit."
            )
        if result["errors"]:
            lines.extend(["", "READ ERRORS", *[f"- {error}" for error in result["errors"]]])
        self.set_output(self.output, "\n".join(lines))
        self.status.configure(text="Storage analysis complete. No files were removed.")

    def export_analysis(self) -> None:
        if self.last_analysis is None:
            self.status.configure(text="Analyze a folder before exporting its report.")
            return
        destination = filedialog.asksaveasfilename(
            title="Save storage analysis report",
            defaultextension=".pdf",
            filetypes=[("PDF report", "*.pdf")],
        )
        if not destination:
            return
        analysis = self.last_analysis
        sections = [
            (
                "Storage summary",
                [
                    f"Folder: {analysis['root']}",
                    f"Files analyzed: {analysis['file_count']}",
                    f"Total size: {analysis['total_bytes']} bytes",
                    f"File scan truncated: {analysis['truncated']}",
                ],
            ),
            (
                "Large files",
                [
                    f"{item['size_bytes']} bytes | {item['path']}"
                    for item in analysis["large_files"]
                ]
                or ["No files met the large-file threshold."],
            ),
            (
                "Duplicate groups",
                [
                    f"SHA-256 {group['sha256']} | {', '.join(group['paths'])}"
                    for group in analysis["duplicates"]
                ]
                or ["No duplicate groups were detected."],
            ),
            ("Read errors", analysis["errors"] or ["None returned."]),
        ]
        try:
            result = generate_pdf_report(
                "Storage Analysis Report", sections, destination
            )
        except (OSError, ValueError) as exc:
            self.status.configure(text=f"Could not export storage report: {exc}")
            return
        self.status.configure(text=f"Storage analysis PDF saved: {result}")

    def confirm_temp_cleanup(self) -> None:
        self.status.configure(text="Building a complete TEMP cleanup review...")

        def present_review(
            result: tuple[Path, list[Path], list[str]]
        ) -> None:
            root, items, errors = result
            if errors:
                self.status.configure(
                    text="TEMP review incomplete; no cleanup was started. Review the listing errors."
                )
                self.set_output(
                    self.output,
                    "\n".join(
                        [
                            f"TEMP CLEANUP REVIEW ({root})",
                            *[str(item) for item in items],
                            "",
                            "REVIEW ERRORS",
                            *errors,
                        ]
                    ),
                )
                return
            if not items:
                self.status.configure(
                    text="The current user's TEMP folder is already empty."
                )
                return
            self.set_output(
                self.output,
                f"TEMP CLEANUP REVIEW ({len(items)} items):\n\n"
                + "\n".join(str(item) for item in items),
            )
            preview = "\n".join(str(item) for item in items[:15])
            more = (
                f"\n...and {len(items) - 15} more item(s), listed in the review panel."
                if len(items) > 15
                else ""
            )
            if not messagebox.askyesno(
                "Confirm TEMP cleanup",
                f"Review these {len(items)} item(s) in {root}:\n\n"
                f"{preview}{more}\n\n"
                "Only listed files and empty folders will be removed. "
                "New or changed items will be skipped. Continue?",
                parent=self,
            ):
                return
            self.status.configure(text="Removing only reviewed TEMP items...")

            def succeeded(cleanup: tuple[int, int, list[str]]) -> None:
                removed, skipped, cleanup_errors = cleanup
                lines = [
                    f"Reviewed items removed: {removed}",
                    f"Items skipped or changed: {skipped}",
                ]
                if cleanup_errors:
                    lines.extend(
                        ["", "ERRORS", *[f"- {error}" for error in cleanup_errors]]
                    )
                self.set_output(self.output, "\n".join(lines))
                self.status.configure(
                    text="TEMP cleanup finished; review skipped items and errors."
                )

            run_background(
                self,
                lambda: delete_user_temp_contents([str(item) for item in items]),
                succeeded,
                lambda error: self.status.configure(
                    text=f"TEMP cleanup failed: {error}"
                ),
            )

        run_background(
            self,
            list_temp_cleanup_items,
            present_review,
            lambda error: self.status.configure(text=f"TEMP review failed: {error}"),
        )

    def recycle_bin(self) -> None:
        def succeeded(result: dict[str, int]) -> None:
            self.set_output(
                self.output,
                f"Recycle Bin items: {result['item_count']}\n"
                f"Reported size: {result['size_bytes'] / (1024 ** 2):.2f} MiB\n"
                "No Recycle Bin contents were deleted.",
            )
            self.status.configure(text="Recycle Bin information read.")

        run_background(
            self,
            get_recycle_bin_information,
            succeeded,
            lambda error: self.status.configure(text=f"Recycle Bin query failed: {error}"),
        )
