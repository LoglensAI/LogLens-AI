"""``loglens doctor``: is this installation well, and what helps if it is not?"""

from __future__ import annotations

import json
import os
import platform
import shutil
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import typer
from rich.markup import escape

from loglens.interface import ui

Row = tuple[str, str, str]  # state (good, info, bad), what was found, what helps


def _python() -> Row:
    return ("good", f"{platform.python_version()} on {platform.system()} {platform.machine()}", "")


def _packages() -> Row:
    import cryptography
    import numpy

    return ("good", f"numpy {numpy.__version__}, cryptography {cryptography.__version__}", "")


def _state() -> Row:
    from loglens import _vault

    home = _vault.private_dir(_vault.home())
    test = Path(home) / f".doctor-{os.getpid()}"
    test.write_bytes(b"x" * 4096)
    test.unlink()
    free = shutil.disk_usage(home).free / 1e9
    if free < 1:
        return ("bad", f"{home}, only {free:.1f} GB free", "Free some space, or move it: LOGLENS_STATE_DIR")  # fmt: skip
    return ("good", f"{home}, {free:.0f} GB free", "")


def _key() -> Row:
    from loglens import _vault

    name = "doctor"
    if _vault.decrypt(_vault.encrypt(b"test", name), name) != b"test":
        return ("bad", "The key does not decrypt what it encrypted", "loglens vault status")
    source = _vault.key_source()
    return ("good", "its own key" if source.endswith("key") else f"the key of {source}", "")


def _rules() -> Row:
    from loglens import _policy

    found = _policy.load()
    return ("info", str(getattr(found, "path", "") or "no rules of an administrator"), "")


def _git() -> Row:
    if shutil.which("git") is None:
        return ("bad", "not found", "Install git. blame, undo, review and rewind need it.")
    from loglens.infrastructure.git_info import git

    return ("good", (git(os.getcwd(), "--version") or "git").strip(), "")


def _docker() -> Row:
    from loglens.application.containers import Containers
    from loglens.application.live_app import no_docker

    try:
        n = len(Containers().look(usage=False))
        return ("good", f"{n} container{'s' if n != 1 else ''}", "")
    except (OSError, ValueError) as exc:
        return ("info", no_docker(exc), "Only needed to watch containers.")


def _read() -> Row:
    """The whole way of a log, from the text to the finding."""
    from loglens.application.live import LiveDetector
    from loglens.application.live_app import whole

    live = LiveDetector()
    lines = [f"2026-01-01 10:00:{i % 60:02d} INFO request {i} served" for i in range(60)]
    lines += [
        "2026-01-01 10:01:00 ERROR disk is full",
        "2026-01-01 10:01:01 INFO request 60 served",
    ]
    found = [a for x in lines for a in live.feed(x)]
    if any("disk is full" in whole(a) for a in found):
        return ("good", "finds an error among other lines", "")
    return ("bad", "did not find the error of the test", "Please report this: loglens feedback")


CHECKS: list[tuple[str, Callable[[], Row]]] = [
    ("Python", _python), ("Packages", _packages), ("Finding problems", _read), ("Its folder", _state), ("Encryption", _key),
    ("Rules", _rules), ("git", _git), ("Docker", _docker),
]  # fmt: skip


def doctor(as_json: bool = typer.Option(False, "--json", help="Print as JSON.")) -> None:
    """Is LogLens well on this computer? Checks everything it needs and says what helps.

    Exits 1 if something is wrong. The answer has no log lines and no keys in it, so you can send
    it to whoever helps you.
    """
    from loglens._version import __version__

    rows: list[dict[str, Any]] = []
    for name, check in CHECKS:
        try:
            state, found, helps = check()
        except Exception as exc:  # noqa: BLE001 — a broken part is what this looks for
            state, found, helps = "bad", f"{type(exc).__name__}: {exc}"[:300], ""
        rows.append({"check": name, "state": state, "found": found, "helps": helps})
    well = all(r["state"] != "bad" for r in rows)
    if as_json:
        print(json.dumps({"version": __version__, "well": well, "command": sys.argv[0], "checks": rows}))  # fmt: skip
        raise typer.Exit(0 if well else 1)
    mark = {"good": "[green]✓[/green]", "info": "[dim]·[/dim]", "bad": "[bold red]✗[/bold red]"}
    ui.out.print(f"LogLens {__version__}\n")
    for r in rows:
        ui.out.print(f"{mark[r['state']]} [bold]{r['check']:<17}[/bold] {escape(r['found'])}")
        if r["helps"]:
            ui.out.print(f"  {'':<17} [dim]{escape(r['helps'])}[/dim]")
    ui.out.print("\nEverything it needs is here." if well else "\n[red]Something is wrong.[/red] See above.")  # fmt: skip
    raise typer.Exit(0 if well else 1)


def register(app: typer.Typer) -> None:
    app.command(rich_help_panel=ui.PROJECT)(doctor)
