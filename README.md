# DANBAKARYA Windows Repair Tool

A cautious Windows 10/11 maintenance and diagnostics utility for
DANBAKARYA PHONE REPAIR.

## Features

- Version and developer information
- Windows system information
- Date and time service repair
- SFC and DISM system file checks
- DNS and network diagnostics
- Safe disk scan
- Current-user temporary file cleanup
- Confirmed repair actions
- Repair activity log export

## Requirements

- Windows 10 or 11
- Python 3.10 or newer
- Administrator permission for repair operations

No third-party Python package is required.

## Version

Current release: **1.0.0**

## Run from source

```powershell
python .\DANBAKARYA_WINDOWS_REPAIR_TOOL.py
```

Windows UAC will request Administrator permission before the application
opens. Repair operations require the user's confirmation.

## Build a standalone executable

```powershell
python -m pip install pyinstaller
python -m PyInstaller --noconsole --name DANBAKARYA_WINDOWS_REPAIR_TOOL .\DANBAKARYA_WINDOWS_REPAIR_TOOL.py
```

The executable is written to `dist\DANBAKARYA_WINDOWS_REPAIR_TOOL.exe`.

For a one-folder PyInstaller build, the runnable executable is:

```text
dist\DANBAKARYA_WINDOWS_REPAIR_TOOL\DANBAKARYA_WINDOWS_REPAIR_TOOL.exe
```

## Safety

- No repair action runs without confirmation.
- Temporary-file cleanup is limited to the current user's TEMP directory.
- The application does not disable antivirus or Windows security controls.
- Disk scan is online and does not force an offline repair.
- Every repair attempt is written to the local repair log.
