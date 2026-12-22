# P SHARP SCANNER TOOL V2

Version 2.1.0  
Developer: DANBAKARYA PHONE REPAIR  
Slogan: PROTECT. OPTIMIZE. PERFORM.

P SHARP SCANNER TOOL V2 is a Windows 10/11 desktop application with a PySide6 interface. It reuses the existing, tested Windows integration and SQLite modules in the sibling `DANBAKARYA_SHARP_SCANNER` V1 source folder so V1 data and safety behavior remain intact. The V2 window itself is implemented with Qt; legacy CustomTkinter modules are retained only as shared backend dependencies.

## Features

- Dashboard with current Defender, firewall, privacy, stability and performance checks; unknown values are excluded from health calculations.
- Microsoft Defender quick, full and custom-folder scan requests and local request history. A request is reported as **Submitted**, never as a completed or clean scan.
- Read-only Windows privacy review, firewall/Defender/update checks, installed application inventory, startup list, event logs, system performance and available PC/hardware information.
- Confirmed Windows repair operations, confirmed current-user startup changes, and reviewed TEMP cleanup limited to listed files and empty folders under a validated current-user TEMP directory.
- Searchable security and forensic timeline combining local scan, security-event, and repair history, with optional live Windows Security event-log capture and filtered CSV export.
- Application inventory CSV export, PC TXT/PDF export, activity/event PDF exports, branded reports, SQLite backup, settings export/restore and theme selection.
- Optional daily Defender quick-scan schedule, which runs only while the application remains open.
- Notifications for high resource use, low system-drive space, submitted scan requests and maintenance operation results.

V2 shares the existing V1 SQLite database under `%LOCALAPPDATA%\DanbakaryaSharpScanner`. Browser profiles, cookies, messages, passwords, and browsing history are not accessed. Application advisory updates are unavailable without an authoritative feed. No software update endpoint or verified update signature is configured; downloads and automatic installation are disabled.

Windows Security event-log captures are live, session-only snapshots. Their severity is taken from Windows event levels and does not represent a malware verdict. Access may require Administrator permission.

## Source layout

- `main.py` — PySide6 application entry point.
- `ui/main_window.py` — Qt navigation, settings, reports and module controls.
- `core/workers.py` — background work pool and result/error signals.
- `core/backend.py` — imports the sibling V1 Windows service, diagnostics and database APIs.
- `tests/` — focused V2 GUI and version tests.

Keep this V2 folder inside `DANBAKARYA_SHARP_SCANNER` so shared backend imports and assets remain available.

## Install and run (Python 3.11+)

From this folder in PowerShell:

```powershell
py -3.13 -m venv .venv
& '.\.venv\Scripts\python.exe' -m pip install --upgrade pip
& '.\.venv\Scripts\python.exe' -m pip install -r .\requirements.txt
& '.\.venv\Scripts\python.exe' .\main.py
```

If using the existing workspace virtual environment, run:

```powershell
& '..\..\.venv\Scripts\python.exe' -m pip install -r .\requirements.txt
& '..\..\.venv\Scripts\python.exe' .\main.py
```

Windows integrations use fixed commands and Windows APIs. Administrator privileges are not requested at startup; protected repair commands can be denied by Windows when the process is not elevated.

## Test and lint

```powershell
& '.\.venv\Scripts\python.exe' -m pytest -q .\tests
& '.\.venv\Scripts\ruff.exe' check .
```

## Build a Windows executable

Run from this folder while the V1 source remains in its parent folder:

```powershell
& '..\..\.venv\Scripts\pyinstaller.exe' --noconfirm --clean `
  .\P_SHARP_SCANNER_TOOL_V2.spec
```

The executable is written to `dist\P_SHARP_SCANNER_TOOL_V2.exe`. Verify the packaged application on supported Windows editions and policies before distribution.
