"""Small questions to git. Every answer may be missing; none of them raises."""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass


@dataclass
class LastChange:
    committed: bool
    commit: str = ""
    author: str = ""
    when: float = 0.0
    summary: str = ""


def git(folder: str, *args: str, timeout: float = 20.0) -> str | None:
    try:
        # Without a stdin of its own, git would share ours. On Windows it then hangs while another
        # thread of ours waits for input, as the language server always does.
        done = subprocess.run(
            ["git", "-C", folder, *args], stdin=subprocess.DEVNULL, capture_output=True,
            timeout=timeout, check=False,
        )  # fmt: skip
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.stdout.decode("utf-8", "replace") if done.returncode == 0 else None


def last_change(file: str, line: int) -> LastChange | None:
    """Who changed a line last, and why."""
    folder, name = os.path.split(os.path.abspath(file))
    text = git(folder, "blame", "--porcelain", "-w", "-L", f"{line},{line}", "--", name)
    if not text:
        return None
    commit = text.split(" ", 1)[0]
    if set(commit) == {"0"}:
        return LastChange(False)
    fields = dict(re.findall(r"^(author|author-time|summary) (.*)$", text, re.MULTILINE))
    when = float(fields.get("author-time", "0") or 0)
    return LastChange(True, commit[:8], fields.get("author", ""), when, fields.get("summary", ""))


def root(folder: str) -> str | None:
    found = git(folder, "rev-parse", "--show-toplevel")
    # git writes C:/x on Windows, Python C:\\x.
    return os.path.normpath(found.strip()) if found else None
