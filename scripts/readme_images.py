"""Draws images/terminal.svg, the picture of the README, from what LogLens really prints.

    python scripts/readme_images.py

Run it again when the output changes.
"""

from __future__ import annotations

import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from rich.console import Console
from rich.terminal_theme import TerminalTheme
from rich.text import Text

ROOT = Path(__file__).resolve().parents[1]
WIDTH = 86
THEME = TerminalTheme(
    (13, 17, 23), (230, 237, 243),
    [(72, 79, 88), (255, 123, 114), (63, 185, 80), (210, 153, 34),
     (88, 166, 255), (188, 140, 255), (57, 197, 207), (177, 186, 196)],
    [(110, 118, 129), (255, 161, 152), (86, 211, 100), (227, 179, 65),
     (121, 192, 255), (210, 168, 255), (86, 212, 221), (240, 246, 252)],
)  # fmt: skip


def output(folder: Path, *args: str) -> str:
    env = {
        **os.environ, "COLUMNS": str(WIDTH), "FORCE_COLOR": "1", "TERM": "xterm-256color",
        "LOGLENS_DAEMON": "0", "LOGLENS_STATE_DIR": str(folder / "state"),
    }  # fmt: skip
    command = [sys.executable, "-m", "loglens", *args]
    done = subprocess.run(command, cwd=folder, env=env, capture_output=True, text=True, check=True)
    return done.stdout.strip("\n")


def main() -> None:
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        shutil.copy(ROOT / "src/loglens/assets/demo_incident.log", folder / "app.log")
        printed = output(folder, "analyze", "app.log", "--no-learn")
    lines = printed.splitlines()  # without the sign that it is working
    start = next(i for i, line in enumerate(lines) if " in " in line and "problems" in line)
    printed = "\n".join(lines[start:])
    screen = Console(record=True, width=WIDTH, file=io.StringIO(), force_terminal=True)
    screen.print(Text.assemble(("$ ", "green"), ("loglens analyze app.log", "bold"), "\n"))
    screen.print(Text.from_ansi(printed))
    svg = screen.export_svg(title="LogLens AI", theme=THEME)
    svg = re.sub(r"\s*@font-face \{.*?\}\n", "\n", svg, flags=re.DOTALL)  # nothing from elsewhere
    svg = svg.replace("Fira Code", "ui-monospace, SFMono-Regular, Menlo, Consolas")
    svg = "\n".join(line.rstrip() for line in svg.splitlines()) + "\n"
    (ROOT / "images/terminal.svg").write_text(svg, encoding="utf-8")


if __name__ == "__main__":
    main()
