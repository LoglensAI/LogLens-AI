"""``loglens watch --save-as`` and ``--compare``: is it worse than before?"""

from __future__ import annotations

import re
from typing import Any

import typer
from rich.table import Table
from rich.text import Text

from loglens.detection.judge import Judge, sort_of
from loglens.detection.normal import Change, compare
from loglens.interface import ui

_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86_400}
_STYLE = {
    "new": "bold red",
    "more": "red",
    "slower": "yellow",
    "missing": "yellow",
    "gone": "green",
}
# What is told while watching and also counts as worse. One odd number in a line does not.
WORSE = ("new", "back", "more", "slower", "stopped", "session", "model")


def seconds(text: str) -> float:
    m = re.fullmatch(r"(\d+(?:\.\d+)?)([smhd])", text.strip())
    if not m or not float(m[1]):
        raise typer.BadParameter(f"{text!r} is not a time. Use 90s, 10m or 2h.", param_hint="--for")
    return float(m[1]) * _UNITS[m[2]]


def show(judge: Judge, name: str) -> list[Change]:
    """Print what is different, and return what is worse."""
    lines, before = judge.all.count - judge.all.before, judge.all.before
    found = compare(judge)
    bad = [c for c in found if c.bad]
    if not lines:
        ui.out.print("No lines came, so there is nothing to compare.")
        return []
    head = "[bold red]Worse than[/bold red]" if bad else "[bold green]No worse than[/bold green]"
    ui.out.print(f"\n{head} {name} ({lines:,} lines now, {before:,} then)")
    if lines < 0.02 * before and lines < 1_000:
        ui.out.print("[dim]These are few lines. Watch longer to be sure.[/dim]")
    if not found:
        return []
    table = Table(box=None, show_header=False, padding=(0, 2, 0, 0))
    table.add_column(no_wrap=True)
    table.add_column(max_width=34)
    table.add_column(overflow="ellipsis", no_wrap=True)
    for c in found[:20]:
        text = re.sub(r"[\x00-\x1f\x7f]", " ", c.text)
        table.add_row(
            Text(c.what, _STYLE[c.what]), Text(f"{c.now}, before {c.before}", "dim"), Text(text)
        )
    ui.out.print(table)
    if len(found) > 20:
        ui.out.print(f"and {len(found) - 20} more")
    return bad


def worse(bad: list[Change], told: list[Any]) -> bool:
    return bool(bad) or any(sort_of(a.reasons) in WORSE for a in told)
