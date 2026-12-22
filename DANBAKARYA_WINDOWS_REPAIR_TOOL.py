"""
DANBAKARYA WINDOWS REPAIR TOOL
Version: 1.0
A cautious Windows maintenance utility for Windows 10/11.

Features:
- System information and basic diagnostics
- Date/time service repair and time synchronization
- DISM + SFC system file repair
- Network diagnostics and safe repair commands
- Disk scan (online scan; does not force an offline repair)
- Temporary-file cleanup (current user's TEMP only)
- Activity log

The tool requests Administrator permission at startup through Windows UAC.
Every repair is started only after confirmation.
"""

import ctypes
import datetime as dt
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import threading
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from pathlib import Path

APP_NAME = "DANBAKARYA WINDOWS REPAIR TOOL"
APP_VERSION = "1.0.0"
DEVELOPER = "DANBAKARYA PHONE REPAIR"
LOG_DIR = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "DanbakaryaWindowsRepair"
LOG_FILE = LOG_DIR / "repair.log"


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin():
    if is_admin():
        return True

    if getattr(sys, "frozen", False):
        parameters = subprocess.list2cmdline(sys.argv[1:])
    else:
        script = str(Path(__file__).resolve())
        parameters = subprocess.list2cmdline([script, *sys.argv[1:]])

    shell_execute = ctypes.windll.shell32.ShellExecuteW
    shell_execute.restype = ctypes.c_void_p
    result = shell_execute(
        None,
        "runas",
        sys.executable,
        parameters,
        str(Path(__file__).resolve().parent),
        1,
    )
    result_code = int(result or 0)
    if result_code > 32:
        return False
    if result_code != 1223:
        ctypes.windll.user32.MessageBoxW(
            None,
            f"Windows could not start the tool as Administrator (error {result_code}).",
            APP_NAME,
            0x10,
        )
    return False


def run_command(command, timeout=None):
    """Run a command and return combined output. Commands are passed as argument lists."""
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=timeout,
        creationflags=creationflags,
        shell=False,
    )
    output = (result.stdout or "") + (result.stderr or "")
    return result.returncode, output.strip()


class RepairTool:
    def __init__(self, root):
        self.root = root
        self.root.title(APP_NAME)
        self.root.geometry("900x650")
        self.root.minsize(760, 560)
        self.root.configure(bg="#101827")

        LOG_DIR.mkdir(parents=True, exist_ok=True)
        self._write_log("Application opened.")

        self.busy = False
        self._build_ui()
        self.show_system_info()

    def _write_log(self, message):
        try:
            LOG_DIR.mkdir(parents=True, exist_ok=True)
            stamp = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            with LOG_FILE.open("a", encoding="utf-8") as f:
                f.write(f"[{stamp}] {message}\n")
        except Exception:
            pass

    def _build_ui(self):
        header = tk.Frame(self.root, bg="#17243a", padx=20, pady=16)
        header.pack(fill="x")

        tk.Label(
            header, text=APP_NAME, bg="#17243a", fg="white",
            font=("Segoe UI", 18, "bold")
        ).pack(anchor="w")
        tk.Label(
            header, text=f"Version {APP_VERSION} - Windows 10 / 11 maintenance and diagnostics",
            bg="#17243a", fg="#b8c7dc", font=("Segoe UI", 10)
        ).pack(anchor="w", pady=(4, 0))

        admin_text = (
            "Administrator: YES"
            if is_admin()
            else "Standard user: Windows may block protected repairs"
        )
        self.admin_label = tk.Label(
            header, text=admin_text, bg="#17243a",
            fg="#75e0a2" if is_admin() else "#ffcf70",
            font=("Segoe UI", 9, "bold")
        )
        self.admin_label.pack(anchor="e")

        body = tk.Frame(self.root, bg="#101827", padx=16, pady=14)
        body.pack(fill="both", expand=True)

        sidebar = tk.Frame(body, bg="#17243a", width=235, padx=10, pady=12)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)

        self._add_button(sidebar, "System Information", self.show_system_info)
        self._add_button(sidebar, "Date & Time Repair", self.repair_time)
        self._add_button(sidebar, "Windows File Repair", self.repair_windows_files)
        self._add_button(sidebar, "Network Repair", self.repair_network)
        self._add_button(sidebar, "Disk Scan", self.scan_disk)
        self._add_button(sidebar, "Clean Temporary Files", self.clean_temp)
        self._add_button(sidebar, "Open Repair Log", self.open_log)
        self._add_button(sidebar, "Export Log As...", self.export_log)
        self._add_button(sidebar, "About", self.show_about)

        content = tk.Frame(body, bg="#101827", padx=16)
        content.pack(side="left", fill="both", expand=True)

        self.page_title = tk.Label(
            content, text="System Information", bg="#101827", fg="white",
            font=("Segoe UI", 16, "bold")
        )
        self.page_title.pack(anchor="w", pady=(2, 10))

        self.output = tk.Text(
            content, bg="#0b1220", fg="#d8e2f0", insertbackground="white",
            font=("Consolas", 10), wrap="word", relief="flat",
            padx=12, pady=12
        )
        self.output.pack(fill="both", expand=True)

        bottom = tk.Frame(content, bg="#101827")
        bottom.pack(fill="x", pady=(10, 0))
        self.status = tk.StringVar(value="Ready.")
        tk.Label(
            bottom, textvariable=self.status, bg="#101827", fg="#9fb0c7",
            font=("Segoe UI", 9)
        ).pack(side="left")
        self.progress = ttk.Progressbar(bottom, mode="indeterminate", length=150)
        self.progress.pack(side="right")

        tk.Label(
            self.root,
            text="Important: Back up important files. Review each action before confirming.",
            bg="#101827", fg="#ffcf70", font=("Segoe UI", 9)
        ).pack(fill="x", padx=18, pady=(0, 10))

    def _add_button(self, parent, label, command):
        btn = tk.Button(
            parent, text=label, command=command, anchor="w",
            bg="#243650", fg="white", activebackground="#345277",
            activeforeground="white", relief="flat", padx=12, pady=10,
            font=("Segoe UI", 9, "bold"), cursor="hand2"
        )
        btn.pack(fill="x", pady=4)

    def set_output(self, title, text):
        self.page_title.config(text=title)
        self.output.delete("1.0", "end")
        self.output.insert("1.0", text)

    def append_output(self, text):
        self.output.insert("end", text + "\n")
        self.output.see("end")

    def start_task(self, title, worker):
        if self.busy:
            messagebox.showinfo("Please wait", "Another task is already running.")
            return
        self.busy = True
        self.status.set(f"Running: {title}")
        self.progress.start(10)
        self.set_output(title, "Starting task...\n")

        def task():
            try:
                worker()
            except subprocess.TimeoutExpired:
                self._ui_append("The operation timed out. Check the log and try again.")
                self._write_log(f"{title}: timed out.")
            except Exception as exc:
                self._ui_append(f"ERROR: {exc}")
                self._write_log(f"{title}: ERROR: {exc}")
            finally:
                self.root.after(0, self._finish_task)

        threading.Thread(target=task, daemon=True).start()

    def _ui_append(self, text):
        self.root.after(0, lambda: self.append_output(text))

    def _finish_task(self):
        self.progress.stop()
        self.busy = False
        self.status.set("Finished. Review the result above and the log if needed.")

    def _run_and_show(self, label, command, timeout=None):
        self._ui_append(f"\n> {subprocess.list2cmdline(command)}")
        code, output = run_command(command, timeout=timeout)
        self._ui_append(output if output else "(No text returned.)")
        self._ui_append(f"Exit code: {code}")
        self._write_log(f"{label}: exit={code}; command={subprocess.list2cmdline(command)}")
        if output:
            self._write_log(output[:12000])
        return code

    def show_system_info(self):
        info = [
            f"Application   : {APP_NAME}",
            f"Version       : {APP_VERSION}",
            f"Developer     : {DEVELOPER}",
            f"Computer name : {platform.node()}",
            f"Windows       : {platform.platform()}",
            f"Windows build : {platform.version()}",
            f"Architecture  : {platform.machine()}",
            f"Processor     : {platform.processor()}",
            f"Python        : {platform.python_version()}",
            f"Administrator : {'Yes' if is_admin() else 'No'}",
            f"Current time  : {dt.datetime.now().astimezone().isoformat(timespec='seconds')}",
            "",
            "Disk space:",
        ]
        try:
            drive = Path(os.environ.get("SystemDrive", "C:") + "\\")
            usage = shutil.disk_usage(drive)
            info += [
                f"Drive         : {drive}",
                f"Total         : {usage.total / (1024**3):.1f} GB",
                f"Free          : {usage.free / (1024**3):.1f} GB",
            ]
        except Exception as exc:
            info.append(f"Disk info unavailable: {exc}")
        info += [
            "",
            "Use the menu to run a diagnostic or repair.",
            "Some Windows repairs require Administrator permission and an internet connection.",
        ]
        self.set_output("System Information", "\n".join(info))
        self.status.set("System information loaded.")

    def repair_time(self):
        if not messagebox.askyesno(
            "Confirm Date & Time repair",
            "This will set the Windows time zone to Nigeria (UTC+1), enable Windows Time, "
            "configure public time servers, and request synchronization.\n\nContinue?"
        ):
            return

        def worker():
            self._ui_append("Setting Nigeria time zone...")
            self._run_and_show("Set time zone", [
                "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass",
                "-Command", "Set-TimeZone -Id 'W. Central Africa Standard Time'"
            ], 60)
            self._ui_append("\nSetting Windows Time service to Automatic...")
            self._run_and_show("Enable W32Time", [
                "sc.exe", "config", "W32Time", "start=", "auto"
            ], 60)
            self._run_and_show("Start W32Time", ["sc.exe", "start", "W32Time"], 60)
            self._ui_append("\nConfiguring time servers and synchronizing...")
            self._run_and_show("Configure NTP", [
                "w32tm.exe", "/config", "/syncfromflags:manual",
                "/manualpeerlist:time.windows.com,0x8 pool.ntp.org,0x8", "/update"
            ], 60)
            self._run_and_show("Restart W32Time", [
                "powershell.exe", "-NoProfile", "-Command",
                "Restart-Service W32Time -Force"
            ], 60)
            self._run_and_show("Resync time", ["w32tm.exe", "/resync"], 60)
            self._ui_append("\nVerification:")
            self._run_and_show("Time status", ["w32tm.exe", "/query", "/status"], 60)
            self._run_and_show("Time zone", [
                "powershell.exe", "-NoProfile", "-Command", "Get-TimeZone"
            ], 60)

        self.start_task("Date & Time Repair", worker)

    def repair_windows_files(self):
        if not messagebox.askyesno(
            "Confirm Windows file repair",
            "This runs DISM RestoreHealth followed by System File Checker (SFC).\n"
            "It can take a long time and may use Windows Update/internet.\n"
            "Close other work and keep the PC powered on.\n\nContinue?"
        ):
            return

        def worker():
            self._ui_append("Step 1 of 2: DISM RestoreHealth. Please wait...")
            self._run_and_show("DISM RestoreHealth", [
                "DISM.exe", "/Online", "/Cleanup-Image", "/RestoreHealth"
            ], 3600)
            self._ui_append("\nStep 2 of 2: System File Checker...")
            self._run_and_show("SFC scan", ["sfc.exe", "/scannow"], 3600)
            self._ui_append("\nIf Windows reports that files were repaired, restart the computer.")

        self.start_task("Windows File Repair", worker)

    def repair_network(self):
        if not messagebox.askyesno(
            "Confirm Network repair",
            "This flushes DNS and resets Winsock/TCP-IP settings.\n"
            "A restart may be required. VPN or custom network settings may need to be set up again.\n\nContinue?"
        ):
            return

        def worker():
            commands = [
                ("Flush DNS", ["ipconfig.exe", "/flushdns"]),
                ("Reset Winsock", ["netsh.exe", "winsock", "reset"]),
                ("Reset TCP/IP", ["netsh.exe", "int", "ip", "reset"]),
                ("Renew DHCP lease", ["ipconfig.exe", "/renew"]),
            ]
            for label, command in commands:
                self._run_and_show(label, command, 180)
            self._ui_append("\nNetwork repair commands completed. Restart Windows if connectivity is still affected.")

        self.start_task("Network Repair", worker)

    def scan_disk(self):
        if not messagebox.askyesno(
            "Confirm Disk Scan",
            "This runs CHKDSK online scan on the Windows system drive. "
            "It does not force an offline repair.\n\nContinue?"
        ):
            return

        def worker():
            drive = os.environ.get("SystemDrive", "C:")
            self._run_and_show("CHKDSK online scan", [
                "chkdsk.exe", drive, "/scan"
            ], 3600)
            self._ui_append("\nIf CHKDSK reports errors that need repair, back up important files before planning further repairs.")

        self.start_task("Disk Scan", worker)

    def clean_temp(self):
        temp_path = Path(tempfile.gettempdir()).resolve()
        if not messagebox.askyesno(
            "Confirm Temporary Files cleanup",
            f"This removes files and folders inside your current Windows user TEMP folder only:\n\n"
            f"{temp_path}\n\nFiles currently in use will be skipped. Continue?"
        ):
            return

        def worker():
            deleted_files = 0
            deleted_dirs = 0
            skipped = 0
            self._ui_append(f"Cleaning: {temp_path}")
            for item in temp_path.iterdir():
                try:
                    if item.is_symlink():
                        item.unlink()
                    elif item.is_file():
                        item.unlink()
                        deleted_files += 1
                    elif item.is_dir():
                        shutil.rmtree(item)
                        deleted_dirs += 1
                except Exception:
                    skipped += 1
            summary = (
                f"Cleanup complete.\nFiles removed: {deleted_files}\n"
                f"Folders removed: {deleted_dirs}\nItems skipped (in use/permission): {skipped}"
            )
            self._ui_append(summary)
            self._write_log(summary)

        self.start_task("Clean Temporary Files", worker)

    def open_log(self):
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        if not LOG_FILE.exists():
            LOG_FILE.write_text("DANBAKARYA Windows Repair Tool log\n", encoding="utf-8")
        try:
            os.startfile(LOG_FILE)
        except Exception as exc:
            messagebox.showerror("Cannot open log", str(exc))

    def export_log(self):
        if not LOG_FILE.exists():
            messagebox.showinfo("No log", "No repair log has been created yet.")
            return
        destination = filedialog.asksaveasfilename(
            title="Save repair log",
            defaultextension=".log",
            filetypes=[("Log files", "*.log"), ("Text files", "*.txt"), ("All files", "*.*")]
        )
        if destination:
            shutil.copy2(LOG_FILE, destination)
            messagebox.showinfo("Export complete", f"Log saved to:\n{destination}")

    def show_about(self):
        self.set_output(
            "About",
            "\n".join([
                APP_NAME,
                f"Version: {APP_VERSION}",
                f"Developer: {DEVELOPER}",
                "",
                "A cautious Windows 10/11 maintenance and diagnostics utility.",
                "Repair actions require confirmation and may require Administrator permission.",
                "",
                "Safety:",
                "- Temporary cleanup is limited to the current user's TEMP folder.",
                "- Antivirus and Windows security controls are never disabled.",
                "- Repair results and command exit codes are written to the local log.",
                "",
                f"Log location:",
                str(LOG_FILE),
            ]),
        )
        self.status.set("About information loaded.")


def main():
    if os.name != "nt":
        print("This application is designed for Windows 10/11.")
        sys.exit(1)

    if not relaunch_as_admin():
        return

    root = tk.Tk()
    app = RepairTool(root)
    root.mainloop()


if __name__ == "__main__":
    main()
