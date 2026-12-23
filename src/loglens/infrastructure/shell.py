"""Run a system tool and return its output, or nothing if that fails."""

from __future__ import annotations

import base64
import platform
import shutil
import subprocess

_WSL_POWERSHELL = "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"


def run(cmd: list[str], timeout: float = 120) -> str:
    try:
        done = subprocess.run(
            cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return done.stdout.decode("utf-8", "replace")


def in_wsl() -> bool:
    return "microsoft" in platform.release().lower()


def powershell(script: str, timeout: float = 120) -> str:
    """Run a script in Windows PowerShell. Also works from inside WSL."""
    exe = shutil.which("powershell.exe") or shutil.which("powershell")
    if in_wsl() and not exe:
        exe = _WSL_POWERSHELL
    if not exe:
        return ""
    quiet = (
        "$ProgressPreference='SilentlyContinue'\n$ErrorActionPreference='SilentlyContinue'\n"
        "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8\n"
    )
    encoded = base64.b64encode((quiet + script).encode("utf-16-le")).decode()
    return run([exe, "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded], timeout)
