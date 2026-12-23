# DANBAKARYA SHARP SCANNER

Version 1.1.0

Developer: DANBAKARYA PHONE REPAIR

A Windows 10/11 desktop dashboard for read-only system diagnostics and Microsoft Defender scan requests. It uses actual Windows, registry, WMI, and `psutil` data where available. It does not disable Defender, delete system files, or claim a scan removed a threat.

## Features

- Dark dashboard with the supplied DANBAKARYA logo, security/performance/privacy/stability scores, CPU/RAM/disk/network measurements, and recorded security activity.
- Searchable sidebar navigation to quickly find any scanner, diagnostics, repair, activity, report, or settings page.
- Microsoft Defender quick, full, and selected-folder scan requests. Defender owns scan execution, results, quarantine, and remediation; the app records a request as **Submitted**, not as a completed/clean scan.
- Defender protection state and Defender threat-detection history, including the action-success value Windows returns.
- Windows privacy registry audit and current-user/all-users startup inventory. Browser profiles, cookies, and browsing history are not read.
- Vulnerability checks for Defender protection, firewall profiles, and pending Windows updates. Unsupported Windows and application lifecycle/advisory checks show **Not Available** when no authoritative feed is configured.
- Installed-application inventory, file SHA-256, Authenticode signature status, and an explicit Defender scan action for a chosen file.
- Live CPU, RAM, disk, network transfer-rate, and process-memory measurements. No process is automatically terminated.
- Windows, BIOS, motherboard, network adapter, and up to 100 signed-driver details through WMI when accessible.
- Confirmed Windows repair diagnostics, startup-entry review, recent Windows event-log analysis, hardware diagnostics, and storage analysis. TEMP cleanup is restricted to a validated current-user TEMP directory and displays its contents before confirmation.
- Local SQLite storage for scan requests, security events, system reports, application inventory, preferences, and repair history.
- Security forensic timeline with category/severity/search filters, live Windows Security event snapshot, and CSV export.
- Branded PDF reports, application inventory CSV export, database backup, and configurable report destination.
- User-selected theme, diagnostic preference, notifications, visible current-user startup setting, daily quick-scan scheduling while the app remains open, and log management. English is the only available interface language; no verified application update endpoint is configured.

## Honest scoring and limitations

Each category score is the percentage of available checks that pass. The dashboard shows check coverage; unknown checks are excluded, and a category with no available checks displays **Not Available**. The overall score is the arithmetic mean of available category scores. CPU/RAM load checks use a 90% threshold and system-drive usage uses a 95% threshold; these are operational indicators, not a malware verdict.

Windows Update Agent searches for applicable software updates but does not install them. Windows support lifecycle and third-party application security advisories are **Not Available** because this release does not ship a maintained Microsoft/publisher advisory feed. A Defender scan request is not a scan completion result; verify completion and remediation in Windows Security.

Some read-only data or Defender operations may be unavailable due to Windows edition, local policy, Defender state, PowerShell/WMI access, or permissions. The app displays the error instead of substituting a fabricated status. It does not automatically elevate; run it elevated only if a Windows feature specifically requires it.

## Requirements

- Windows 10 or Windows 11
- Python 3.10 or later (Python 3.13 is supported)
- Windows PowerShell and Microsoft Defender for Defender features
- Administrator permission only for Windows operations that require it

## Install and run

Open PowerShell in this folder:

```powershell
py -3.13 -m venv .venv
& '.\.venv\Scripts\python.exe' -m pip install --upgrade pip
& '.\.venv\Scripts\python.exe' -m pip install -r requirements.txt
& '.\.venv\Scripts\python.exe' .\main.py
```

The project stores its database, logs, and reports under `%LOCALAPPDATA%\DanbakaryaSharpScanner`. The startup setting is opt-in, visible, and limited to the current Windows user. The daily scan schedule operates only while the application is open.

## Tests

```powershell
& '.\.venv\Scripts\python.exe' -m pytest -q
```

Unit tests cover SQLite persistence, scoring behavior, severity mapping, and safe PowerShell argument construction. Windows integration features should also be smoke-tested on a Windows machine with Defender enabled.

## Build a Windows executable

Install the requirements, then run:

```powershell
& '.\.venv\Scripts\pyinstaller.exe' --noconfirm --clean --windowed --onefile `
  --name DANBAKARYA_SHARP_SCANNER `
  --icon .\assets\sharp_scanner.ico `
  --add-data '.\assets;assets' `
  --collect-all customtkinter --collect-all wmi `
  .\main.py
```

The executable is written to `dist\DANBAKARYA_SHARP_SCANNER.exe`. Test the packaged build on a clean Windows 10/11 system before distribution; Defender and WMI access can vary by policy and edition.
