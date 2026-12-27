"""``loglens vault``: how the data LogLens keeps is protected."""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

import typer
from rich.markup import escape

from loglens import _policy, _vault
from loglens.interface import ui

vault_app = typer.Typer(
    help="How the data LogLens keeps is protected: status, new key, delete.",
    no_args_is_help=True,
    add_completion=False,
)


@vault_app.command()
def status(as_json: bool = typer.Option(False, "--json", help="Print as JSON.")) -> None:
    """Show what is stored, whether it is encrypted, and the rules of this machine.

    Exits 1 when something is not encrypted or can't be read with the key.
    """
    from loglens.application.stored_data import check, stored

    items, bad = list(stored()), []
    for item in items:
        try:
            if item.encrypted:
                check(item)
            else:
                bad.append(f"{item.path} is not encrypted; `loglens vault rotate` does it")
        except (OSError, _vault.VaultError) as exc:
            bad.append(str(exc))
    source, policy = _vault.key_source(), _policy.load()
    own_file = source not in ("LOGLENS_KEY", "LOGLENS_KEY_FILE", "LOGLENS_KEY_COMMAND")
    if as_json:
        print(json.dumps({"ok": not bad, "files": len(items), "problems": bad, "key": source,
                          "key_next_to_data": own_file, "policy": policy.path or None,
                          "rules": policy.raw}))  # fmt: skip
        raise typer.Exit(1 if bad else 0)
    ui.out.print(f"{len(items)} files, {sum(i.encrypted for i in items)} encrypted (AES-256-GCM)")
    ui.out.print(f"Key from: {escape(source)}")
    if own_file:
        ui.out.print(
            "  [dim]It lies next to the data. In production, take it from your secret store: "
            "LOGLENS_KEY, LOGLENS_KEY_FILE or LOGLENS_KEY_COMMAND.[/dim]"
        )
    ui.out.print(
        f"Rules of this machine: {escape(policy.path)}"
        if policy.path
        else f"Rules of this machine: none ({escape(str(_policy.system_path()))})"
    )
    for table, rules in policy.raw.items():
        for name, value in rules.items():
            ui.out.print(f"  {escape(f'{table}.{name} = {json.dumps(value)}')}")
    for text in bad:
        ui.out.print(f"[red]✗[/red] {escape(text)}")
    raise typer.Exit(1 if bad else 0)


@vault_app.command()
def rotate() -> None:
    """Encrypt everything again with a new key.

    With a key of your own, put the new key on the first line and the old one below it, run
    this, then remove the old one.
    """
    from loglens.application import audit
    from loglens.application.stored_data import _encrypt_again
    from loglens.infrastructure.detection_spool import acquire_owner
    from loglens.interface.agent_cmd import running

    if running():
        ui.stop("The agent writes logs right now. First: loglens agent stop")
    own = _vault.key_source() == str(_vault._own_key_file())
    try:
        with acquire_owner(_vault.home() / "detection-pending"):
            if own:
                _vault.rotate_own_key()
            done, problems = _encrypt_again()
            if own and not problems:
                _vault.forget_old_keys()
    except OSError as exc:
        ui.stop(str(exc), 2)
    audit.record("vault rotate", f"{done} files", f"{len(problems)} problems")
    for text in problems:
        ui.out.print(f"[red]✗[/red] {escape(text)}")
    if problems:
        ui.stop(f"{done} files have the new key. The old key is kept for the others.")
    ui.out.print(f"[green]✓[/green] {done} files are encrypted with the current key.")


@vault_app.command()
def purge(
    older_than: str = typer.Option(..., "--older-than", help="Such as 30d; 0d deletes all."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Do not ask."),
) -> None:
    """Delete what LogLens learned from your logs."""
    from loglens.application import audit
    from loglens.application import stored_data as data
    from loglens.infrastructure.detection_spool import acquire_owner

    match = re.fullmatch(r"(\d+)d?", older_than.strip())
    if not match:
        ui.stop("Say how many days, for example --older-than 30d.", 2)
    days = int(match[1])
    found = [i for i in data.stored() if i.age >= days * data.DAY and (not i.pending or days == 0)]
    if days == 0 and ui.confirm("Delete all that LogLens learned from your logs?", yes):
        yes = True
    elif days == 0:
        raise typer.Exit(1)
    if not found and days != 0:
        ui.out.print("There is nothing that old.")
        return
    if found and not ui.confirm(
        f"Delete {len(found)} files that LogLens learned from your logs?", yes
    ):
        raise typer.Exit(1)
    try:
        if days == 0:
            # Keep the lock through key removal, even if no stored files exist.
            with acquire_owner(_vault.home() / "detection-pending"):
                gone = data._purge(days)
                if _vault.drop_damaged_key():
                    ui.out.print(
                        "The damaged key is gone. LogLens makes a new one when it needs it."
                    )
        else:
            gone = data.purge(days)
    except OSError as exc:
        ui.stop(str(exc), 2)
    audit.record("purge", f"{len(gone)} files", f"older than {days} days")
    ui.out.print(f"Deleted {len(gone)} files.")


@vault_app.command("open")
def open_file(
    file: Path = typer.Argument(..., help="A model or results file that LogLens wrote."),
    out: Path = typer.Option(None, "--out", "-o", help="Write here instead of to the screen."),
) -> None:
    """Decrypt one file, for example to look at it or to give a model to someone."""
    from loglens.application import audit

    if not file.is_file():
        ui.stop(f"{file} is not a file.", 2)
    blob = file.read_bytes()
    data = blob
    if _vault.is_encrypted(blob):
        for name in ("model", "results", "training rows", f"baseline {file.stem}"):
            try:
                data = _vault.decrypt(blob, name)
                break
            except _vault.VaultError as exc:
                problem = exc
        else:
            ui.stop(str(problem))
    audit.record("vault open", str(file), "decrypted")
    if out is not None:
        _vault.write_private(out, data)
        ui.out.print(f"Wrote {escape(str(out))}. It is not encrypted.")
    elif sys.stdout.isatty() and data[:2] == b"PK":
        ui.stop("This is a binary file. Say where to put it with --out.", 2)
    else:
        os.write(sys.stdout.fileno(), data)


def register(app: typer.Typer) -> None:
    app.add_typer(vault_app, name="vault", rich_help_panel=ui.SAFETY)
