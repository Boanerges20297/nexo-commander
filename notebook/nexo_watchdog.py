"""Run the Windows Remote watchdog without creating a PowerShell window.

The Scheduled Task runs this helper with pythonw.exe (no parent console).
Its child PowerShell runs with CREATE_NO_WINDOW. Both keep the existing
unprivileged user identity, one-minute cadence and RemoteEnsure policy.
"""
import os
from pathlib import Path
import subprocess
import sys


def watchdog_command():
    system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    powershell = system_root / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    script = Path(__file__).with_name("nexo.ps1")
    return [
        str(powershell), "-NoLogo", "-NoProfile", "-NonInteractive",
        "-ExecutionPolicy", "Bypass", "-File", str(script), "remote", "ensure",
    ]


def main():
    try:
        outcome = subprocess.run(
            watchdog_command(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            timeout=50,
            check=False,
        )
        return outcome.returncode
    except (OSError, subprocess.TimeoutExpired):
        return 1


if __name__ == "__main__":
    sys.exit(main())
