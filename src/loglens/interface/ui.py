"""Small helpers shared by the command modules."""

from __future__ import annotations

import os
import sys
from typing import TYPE_CHECKING, NoReturn

import typer
from rich.console import Console
from rich.markup import escape

from loglens import _policy

if TYPE_CHECKING:
    from loglens.application.run_memory import RunMemory

out = Console(highlight=False)
err = Console(stderr=True, highlight=False)

EVERYDAY = "Everyday development"
PROJECT = "Project standards"
AUTOMATION = "Automation"
COMPUTER = "Your computer"
SAFETY = "Safety"
PASS_THROUGH = {"allow_extra_args": True, "allow_interspersed_args": False}


def stop(message: str, code: int = 1) -> NoReturn:
    err.print(f"[bold red][LogLens][/bold red] {escape(message)}")
    raise typer.Exit(code)


def memory() -> RunMemory:
    """The run memory of the project in the current folder."""
    from loglens.application.run_memory import RunMemory
    from loglens.infrastructure.project_state import StateError

    try:
        return RunMemory(os.getcwd())
    except (StateError, OSError) as exc:
        stop(str(exc))


def must_seal() -> bool:
    """Whether the administrator of this machine wants every command sealed."""
    return _policy.load().require_seal


def confirm(question: str, yes: bool) -> bool:
    if yes:
        return True
    if not sys.stdin.isatty():
        err.print("[LogLens] Add --yes to go ahead without being asked.", markup=False)
        return False
    return typer.confirm(question, err=True)


def patch(text: str) -> None:
    """A small diff in colour."""
    for row in text.splitlines():
        style = "red" if row.startswith("-") else "green" if row.startswith("+") else "dim"
        out.print(f"      [{style}]{escape(row)}[/{style}]")
