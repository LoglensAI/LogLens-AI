"""``loglens prove``, ``rewind``, ``seal`` and ``audit``."""

from __future__ import annotations

import json
import os

import typer
from rich.markup import escape

from loglens.interface import ui
from loglens.interface.run_cmd import _ago, _split, execute, seal_or_stop


def prove(
    ctx: typer.Context,
    since: str = typer.Option("HEAD", "--since", help="Check the changes made after this commit."),
    max_runs: int = typer.Option(60, "--max-runs", min=2, help="Stop after this many runs."),
    max_minutes: float = typer.Option(15.0, "--max-minutes", help="Stop after this long."),
    sealed: bool = typer.Option(
        False, "--sealed", help="No network, no secrets, no writes outside the copy (Linux)."
    ),
    strict: bool = typer.Option(False, "--strict", help="Exit 1 if a change is not tested."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Do not ask first."),
    as_json: bool = typer.Option(False, "--json", help="Print the result as JSON."),
) -> None:
    """Which of my changes do the tests really check?

    Takes each change out again in a private copy. If the tests still pass without it,
    nothing checks it. Also tells you when new tests pass on the old code too, because
    then they prove nothing. Made for reviewing code that an AI wrote.

    Example: [cyan]loglens prove pytest -q[/cyan]
    """
    from loglens.application.prove import prove as run_proof
    from loglens.application.run_memory import command_text, describe
    from loglens.infrastructure.project_state import StateError

    if not ctx.args:
        ui.stop("Say how to run your tests, for example: loglens prove pytest -q", 2)
    argv, shell = _split(ctx.args)
    memory = ui.memory()
    sealed = sealed or ui.must_seal()
    if sealed:
        seal_or_stop(argv, shell, [])
    if not as_json:
        ui.err.print(
            f"This runs [bold]{escape(command_text(argv))}[/bold] many times in private copies."
        )
    if not ui.confirm("Go ahead?", yes):
        raise typer.Exit(1)
    options = {
        "since": since, "max_runs": max_runs, "max_seconds": max_minutes * 60, "sealed": sealed,
    }  # fmt: skip
    try:
        if as_json or not ui.err.is_terminal:
            result = run_proof(memory, argv, shell, **options)  # type: ignore[arg-type]
        else:
            with ui.err.status("starting") as status:
                result = run_proof(
                    memory, argv, shell,
                    progress=lambda note, n: status.update(f"{note} [dim](run {n})[/dim]"),
                    **options,  # type: ignore[arg-type]
                )  # fmt: skip
    except StateError as exc:
        ui.stop(str(exc))
    if as_json:
        print(
            json.dumps(
                {
                    "command": argv,
                    "verdict": result.verdict,
                    "compared_with": result.compared_with,
                    "tested": [describe(c) for c in result.tested],
                    "untested": [
                        {"what": describe(c), "diff": result.patches.get(c, "")}
                        for c in result.untested
                    ],
                    "not_checked": [describe(c) for c in result.unknown],
                    "new_tests_fail_on_old_code": result.tests_need_change,
                    "error": result.detail,
                    "runs": result.runs,
                }
            )
        )
        raise typer.Exit(_proof_code(result, strict))
    _show_proof(result)
    raise typer.Exit(_proof_code(result, strict))


def _proof_code(result, strict: bool) -> int:
    if result.verdict == "fails":
        return 1
    return int(strict and bool(result.untested or result.unknown))


def _show_proof(result) -> None:
    from loglens.application.run_memory import grouped

    effort = f"[dim]{result.runs} runs, {result.seconds:.0f}s[/dim]"
    if result.verdict == "fails":
        ui.out.print("The command fails already, so there is nothing to prove yet.")
        ui.out.print(
            f"  [dim]{escape(result.detail)}[/dim]\nFind out why: [cyan]loglens blame[/cyan]"
        )
        return
    if result.verdict == "no-change":
        ui.out.print(f"Nothing changed since {result.compared_with}.")
        return
    if result.verdict == "nothing-to-test":
        ui.out.print(
            "Only documents, settings, comments or tests changed. There is no code to check."
        )
        return
    total = len(result.tested) + len(result.untested) + len(result.unknown)
    good = len(result.tested)
    color = "green" if good == total else "yellow"
    ui.out.print(
        f"\n[bold {color}]{good} of {total} edits are tested[/bold {color}], since {result.compared_with}"
    )
    if result.tests_need_change is False:
        ui.out.print(
            "[bold yellow]Your new tests pass on the old code too.[/bold yellow] "
            "They do not show that this change works."
        )
    if result.untested:
        ui.out.print("\nTests still pass when these are taken out:")
        groups = grouped(result.untested, [result.patches.get(c, "") for c in result.untested])
        for title, patch in groups[:15]:
            ui.out.print(f"\n  [bold]{escape(title)}[/bold]")
            ui.patch(patch)
        if len(groups) > 15:
            ui.out.print(f"\n  and {len(groups) - 15} more (see --json)")
        ui.out.print("\nEach is either missing a test, or not needed.")
    if result.unknown:
        ui.out.print(
            f"\nOut of time for {len(result.unknown)} more. Raise --max-runs or --max-minutes."
        )
    if result.skipped:
        ui.out.print(f"[dim]Left out: {result.skipped} in documents, settings or comments.[/dim]")
    ui.out.print(effort)


def rewind(
    to: int = typer.Argument(0, help="Which state to go back to: 1 is the latest that worked."),
    back: bool = typer.Option(False, "--undo", help="Undo the last rewind."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Do not ask first."),
) -> None:
    """Go back to a state of the project that worked.

    Every time a command works under `loglens run`, LogLens keeps the project's files,
    even if you never committed them. Your git history and ignored files are not touched,
    and `--undo` brings you back.

    Example: [cyan]loglens rewind[/cyan] to list, then [cyan]loglens rewind 1[/cyan]
    """
    from loglens.application import audit
    from loglens.application.run_memory import summarise

    memory = ui.memory()
    now = memory.project.store_files()
    if back:
        target, name = memory.before_rewind(), "the state before the last rewind"
        if not target:
            ui.stop("There is no rewind to undo.")
    else:
        states = memory.states()
        if not states:
            ui.stop("No working state recorded yet. Use `loglens run` in front of your commands.")
        if to == 0:
            for i, state in enumerate(states, 1):
                changed = summarise(memory.project.file_changes(state["tree"], now))
                what = changed[0].replace("edited", "changed since") if changed else "same as now"
                ui.out.print(
                    f"[bold]{i:>3}[/bold]  {_ago(state['when']):<16} {escape(state['commands'][0])}"
                )
                ui.out.print(f"     [dim]{escape(what)}[/dim]")
            ui.out.print("\nGo back with [cyan]loglens rewind 1[/cyan]")
            return
        if not 1 <= to <= len(states):
            ui.stop(f"There are {len(states)} states. Run `loglens rewind` to see them.", 2)
        target = states[to - 1]["tree"]
        name = f"{_ago(states[to - 1]['when'])}, when `{states[to - 1]['commands'][0]}` worked"
    changed = summarise(memory.project.file_changes(now, target))
    if not changed:
        ui.out.print("Your files are already in that state.")
        return
    ui.err.print(f"Going back to {escape(name)}:\n  {escape(changed[0])}")
    if not ui.confirm("Change these files?", yes):
        raise typer.Exit(1)
    files, _before = memory.rewind(target)
    audit.record("rewind", str(memory.project.root), f"{len(files)} files")
    ui.out.print(f"Done: {len(files)} file{'s' if len(files) != 1 else ''}. Undo with [cyan]loglens rewind --undo[/cyan]")  # fmt: skip


def seal(
    ctx: typer.Context,
    check: bool = typer.Option(False, "--check", help="Only say whether sealing works here."),
    net: bool = typer.Option(False, "--net", help="Leave the network on."),
    write: list[str] = typer.Option([], "--write", help="Another folder it may write to."),
) -> None:
    """Run a command you don't fully trust, without letting it out.

    No network, no access to your keys and tokens, and no changes outside this project.
    If it can't be sealed, it does not run. Linux and WSL.

    Example: [cyan]loglens seal npm test[/cyan]  or  [cyan]loglens seal --net npm install[/cyan]
    """
    from loglens.application import audit
    from loglens.application.run_memory import command_text
    from loglens.infrastructure import seal as room
    from loglens.infrastructure.project_state import find_root

    if check:
        problem = room.available()
        ui.out.print(problem or "Sealed runs work here.")
        raise typer.Exit(1 if problem else 0)
    if not ctx.args:
        ui.stop("Give a command to seal, or use --check.", 2)
    argv, shell = _split(ctx.args)
    root = find_root(os.getcwd())
    if root == root.parent or str(root) == os.path.expanduser("~"):
        ui.stop("Run this inside a project folder, not in your home folder.")
    folders = [str(root), *(os.path.abspath(w) for w in write)]
    command = seal_or_stop(argv, shell, folders, net)
    code, _lines, seconds = execute(command, False, room.clean_env(dict(os.environ)))
    audit.record("seal", command_text(argv), f"exit {code}", network=net, seconds=round(seconds, 1))
    raise typer.Exit(128 - code if code < 0 else code)


def audit_command(
    expect: str = typer.Option(
        "", "--expect", help="A hash you noted before; must still be there."
    ),
    last: int = typer.Option(20, "--last", min=0, help="How many entries to show."),
    as_json: bool = typer.Option(False, "--json", help="Print as JSON."),
) -> None:
    """Show and check the record of what LogLens did on its own.

    Every entry is chained to the one before it, so a changed or removed entry is found.
    Set LOGLENS_AUDIT_KEY to sign the entries as well. Exits 1 if the record was changed.
    """
    from loglens.application import audit

    result = audit.verify(expect)
    entries = list(audit.read())
    if as_json:
        print(json.dumps({"ok": not result.broken_at, "entries": result.lines, "last_hash": result.last_hash,
                          "broken_at": result.broken_at, "reason": result.reason,
                          "log": entries[-last:] if last else []}))  # fmt: skip
        raise typer.Exit(1 if result.broken_at else 0)
    if not entries:
        ui.out.print("Nothing recorded yet.")
        return
    for e in entries[-last:] if last else []:
        ui.out.print(f"{e.get('time', '?')}  [bold]{escape(str(e.get('action', '?')))}[/bold]  {escape(str(e.get('target', '')))}  [dim]{escape(str(e.get('result', '')))}[/dim]")  # fmt: skip
    if result.broken_at:
        ui.stop(f"Entry {result.broken_at} does not fit: {result.reason}.")
    signed = "signed" if os.environ.get("LOGLENS_AUDIT_KEY") else "not signed"
    ui.out.print(
        f"\n[green]✓[/green] {len(entries)} {'entry' if len(entries) == 1 else 'entries'}, unbroken, {signed}. Last hash: {result.last_hash}"
    )


def register(app: typer.Typer) -> None:
    passing = dict(ui.PASS_THROUGH)
    app.command(context_settings=passing, rich_help_panel=ui.EVERYDAY)(prove)
    app.command(rich_help_panel=ui.EVERYDAY)(rewind)
    app.command(context_settings=passing, rich_help_panel=ui.SAFETY)(seal)
    app.command("audit", rich_help_panel=ui.SAFETY)(audit_command)
