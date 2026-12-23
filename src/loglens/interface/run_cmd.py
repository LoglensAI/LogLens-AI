"""``loglens run``, ``blame``, ``undo`` and ``fixes``."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import threading
import time
from collections import deque
from typing import TYPE_CHECKING

import typer
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel

from loglens.interface import ui

if TYPE_CHECKING:
    from loglens.application.run_memory import Cause, Outcome, RunMemory

MAX_LINES = 200_000  # the end of a longer output is what gets compared
# Options before the command are ours; everything from the command on is its own.
_PASS_THROUGH = {"allow_extra_args": True, "allow_interspersed_args": False}

console = Console(stderr=True, highlight=False)


def _split(args: list[str]) -> tuple[list[str], bool]:
    """A single argument with spaces is a shell command line: loglens run "a && b"."""
    if args and args[0] == "--":
        args = args[1:]
    return args, len(args) == 1 and any(ch in args[0] for ch in " \t|&;<>$")


def seal_or_stop(argv: list[str], shell: bool, write: list[str], net: bool = False) -> list[str]:
    """The command that runs ``argv`` sealed. Ends LogLens when that is not possible."""
    from loglens.infrastructure import seal

    problem = seal.available()
    if problem:
        _stop(f"Not run, because it could not be sealed. {problem}")
    command = ["/bin/sh", "-c", argv[0]] if shell else argv
    return seal.wrap(command, write=write, allow_net=net)


def execute(
    argv: list[str],
    shell: bool,
    env: dict[str, str] | None = None,
    lines: deque[str] | None = None,
) -> tuple[int, list[str], float]:
    """Run a command with its output shown as it comes. Returns code, lines, seconds."""
    tail: deque[str] = lines if lines is not None else deque(maxlen=MAX_LINES)
    command: str | list[str] = argv[0] if shell else argv
    if not shell and os.name == "nt":
        command = [shutil.which(argv[0]) or argv[0], *argv[1:]]  # finds npm.cmd and friends
    t0 = time.monotonic()
    try:
        if os.name == "posix" and sys.stdout.isatty():
            code = _run_in_terminal(command, shell, tail, env)
        else:
            code = _run_with_pipes(command, shell, tail, env)
    except OSError as exc:
        text = f"{argv[0]}: {exc.strerror or exc}"
        print(text, file=sys.stderr)
        return 127, [text], time.monotonic() - t0
    return code, list(tail), time.monotonic() - t0


class _Lines:
    """Collects complete lines from a stream of bytes."""

    def __init__(self, into: deque[str]):
        self.into, self.rest = into, b""

    def feed(self, data: bytes) -> None:
        *full, self.rest = (self.rest + data).split(b"\n")
        self.into.extend(x.decode("utf-8", "replace").rstrip("\r") for x in full)

    def close(self) -> None:
        if self.rest:
            self.into.append(self.rest.decode("utf-8", "replace"))
            self.rest = b""


def _wait(proc: subprocess.Popen) -> int:
    """Wait for the command. Ctrl-C reaches it directly, so just let it finish."""
    while True:
        try:
            return proc.wait()
        except KeyboardInterrupt:
            try:
                proc.wait(5)
            except (subprocess.TimeoutExpired, KeyboardInterrupt):
                proc.kill()
                proc.wait()
            return 130


def _run_with_pipes(
    command: str | list[str], shell: bool, tail: deque[str], env: dict[str, str] | None
) -> int:
    proc = subprocess.Popen(
        command, shell=shell, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env
    )
    lock = threading.Lock()

    def pump(source, sink) -> None:
        lines = _Lines(tail)
        raw = getattr(sink, "buffer", None)
        while data := os.read(source.fileno(), 65536):
            with lock:
                lines.feed(data)
            try:
                if raw is not None:
                    raw.write(data)
                else:
                    sink.write(data.decode("utf-8", "replace"))
                sink.flush()
            except (OSError, ValueError):
                pass  # the reader of our output went away; keep the command going
        with lock:
            lines.close()

    threads = [
        threading.Thread(target=pump, args=(proc.stdout, sys.stdout), daemon=True),
        threading.Thread(target=pump, args=(proc.stderr, sys.stderr), daemon=True),
    ]
    for t in threads:
        t.start()
    code = _wait(proc)
    for t in threads:
        t.join(2)  # a background child may keep the pipe open
    return code


def _run_in_terminal(
    command: str | list[str], shell: bool, tail: deque[str], env: dict[str, str] | None
) -> int:
    """Give the command a terminal of its own so that it keeps its colours."""
    import fcntl
    import pty
    import termios

    ours, theirs = pty.openpty()
    try:
        size = fcntl.ioctl(sys.stdout.fileno(), termios.TIOCGWINSZ, b"\0" * 8)
        fcntl.ioctl(theirs, termios.TIOCSWINSZ, size)
        mode = termios.tcgetattr(theirs)
        mode[1] &= ~termios.OPOST  # leave line ends alone; the real terminal handles them
        termios.tcsetattr(theirs, termios.TCSANOW, mode)
        proc = subprocess.Popen(command, shell=shell, stdout=theirs, stderr=theirs, env=env)
    finally:
        os.close(theirs)

    def pump() -> None:
        lines = _Lines(tail)
        while True:
            try:
                data = os.read(ours, 65536)
            except OSError:  # Linux reports the end of a terminal as an error
                break
            if not data:
                break
            lines.feed(data)
            sys.stdout.buffer.write(data)
            sys.stdout.flush()
        lines.close()

    thread = threading.Thread(target=pump, daemon=True)
    thread.start()
    code = _wait(proc)
    thread.join(2)
    os.close(ours)
    return code


def _memory() -> RunMemory:
    from loglens.application.run_memory import RunMemory

    return RunMemory(os.getcwd())


def _shell_code(code: int) -> int:
    return 128 - code if code < 0 else code


def run(
    ctx: typer.Context,
    blame_now: bool = typer.Option(
        False, "--blame", help="If it fails, find the exact change that broke it."
    ),
    yes: bool = typer.Option(False, "--yes", "-y", help="Do not ask before running again."),
    quiet: bool = typer.Option(
        False, "--quiet", "-q", help="On failure print only the new lines, not the full output."
    ),
    sealed: bool = typer.Option(
        False, "--sealed", help="No network, no secrets, no writes outside the project (Linux)."
    ),
    as_json: bool = typer.Option(False, "--json", help="Print the result as JSON (for tools)."),
) -> None:
    """Run any command and remember when it works.

    When it fails, LogLens shows what is new in the output and what changed since the
    last good run. `loglens blame` then proves which change did it.

    Example: [cyan]loglens run pytest -q[/cyan]
    """
    from loglens.domain.errors import LogLensError
    from loglens.infrastructure.project_state import StateError

    if not ctx.args:
        typer.echo(ctx.get_help())
        raise typer.Exit(2)
    argv, shell = _split(ctx.args)
    memory = before = None
    try:
        memory = _memory()
        before = memory.project.snapshot(argv)
    except (StateError, OSError) as exc:  # never stand between the user and the command
        console.print(f"[yellow][LogLens][/yellow] not tracking this run: {escape(str(exc))}")

    command, use_shell, env = argv, shell, None
    sealed = sealed or ui.must_seal()
    if sealed:
        from loglens.infrastructure.seal import clean_env

        root = memory.project.root if memory else os.getcwd()
        command, use_shell = seal_or_stop(argv, shell, [str(root)]), False
        env = clean_env(dict(os.environ))
    if quiet or as_json:
        t0 = time.monotonic()
        try:
            done = subprocess.run(
                command[0] if use_shell else command, shell=use_shell, env=env,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False,
            )  # fmt: skip
            code, lines = done.returncode, done.stdout.decode("utf-8", "replace").splitlines()
        except OSError as exc:
            code, lines = 127, [f"{argv[0]}: {exc.strerror or exc}"]
        seconds = time.monotonic() - t0
    else:
        code, lines, seconds = execute(command, use_shell, env)
    if memory is None or before is None:
        if quiet or as_json:
            print("\n".join(lines))
        raise typer.Exit(_shell_code(code))

    try:
        out = memory.finished(argv, shell, code, lines, seconds, before)
    except (StateError, LogLensError, OSError) as exc:
        console.print(f"[yellow][LogLens][/yellow] could not record this run: {escape(str(exc))}")
        raise typer.Exit(_shell_code(code)) from None
    cause = None
    if blame_now and out.status == "failed":
        if not (as_json or quiet):
            _show_outcome(out, offer=False)
        if yes or _agree(memory, argv, shell, sealed):
            cause = _find(memory, argv, shell, show=not as_json, sealed=sealed)
    if as_json:
        print(json.dumps(_outcome_json(argv, out, cause)))
    elif quiet:
        if out.status == "failed":
            print("\n".join(out.fresh or lines[-40:]))
            if not cause:
                _show_outcome(out)
    elif not (blame_now and out.status == "failed"):
        _show_outcome(out)
    if cause and not as_json:
        _show_cause(cause)
    raise typer.Exit(_shell_code(code))


def blame(
    ctx: typer.Context,
    since: str = typer.Option(
        "", "--since", help="Compare with this commit instead of the last good run."
    ),
    max_runs: int = typer.Option(60, "--max-runs", min=3, help="Stop after this many runs."),
    max_minutes: float = typer.Option(15.0, "--max-minutes", help="Stop after this long."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Do not ask before running again."),
    as_json: bool = typer.Option(False, "--json", help="Print the result as JSON (for tools)."),
    sealed: bool = typer.Option(
        False, "--sealed", help="No network, no secrets, no writes outside the copy (Linux)."
    ),
    demo: bool = typer.Option(False, "--demo", help="See it work on a small made-up project."),
) -> None:
    """Find the exact change that broke a command, and prove it.

    Runs the command again in private copies of your project, mixing old and new until
    one change is left: a line of code, a package version or a setting. Your files are
    not touched. Without a command it uses the last one that failed.

    Example: [cyan]loglens blame[/cyan]  or  [cyan]loglens blame pytest -q[/cyan]
    """
    if demo:
        _demo()
        return
    memory = _memory_or_exit()
    from loglens.infrastructure.project_state import StateError

    try:
        argv, shell = _split(ctx.args) if ctx.args else memory.last_failure()
        sealed = sealed or ui.must_seal()
        if sealed:
            seal_or_stop(argv, shell, [])
        if not yes and not _agree(memory, argv, shell, sealed):
            raise typer.Exit(1)
        cause = _find(
            memory, argv, shell, show=not as_json,
            since=since, max_runs=max_runs, max_seconds=max_minutes * 60, sealed=sealed,
        )  # fmt: skip
    except StateError as exc:
        _stop(str(exc))
    if as_json:
        print(json.dumps(_cause_json(cause)))
    else:
        _show_cause(cause)
    raise typer.Exit(0 if cause.verdict == "found" else 1)


def undo(
    yes: bool = typer.Option(False, "--yes", "-y", help="Do not ask first."),
    keep: bool = typer.Option(False, "--keep", help="Keep the edit even if it does not help."),
) -> None:
    """Take out only the change that `loglens blame` found, and keep all other work.

    The command is then run again. If it still fails, everything is put back.
    """
    from loglens.application.run_memory import command_text, describe_lines, grouped
    from loglens.infrastructure.project_state import StateError

    memory = _memory_or_exit()
    try:
        plan = memory.undo_plan()
        patches = [describe_lines(memory.project, c) for c in plan.culprits]
        for title, patch in grouped(plan.culprits, patches):
            console.print(f"  undo [bold]{escape(title)}[/bold]")
            _show_patch(patch)
        for c in plan.by_hand:
            fix = f"unset {c.name}" if c.old is None else f"export {c.name}={c.old!r}"
            if os.name == "nt":
                fix = f"$env:{c.name} = {c.old!r}" if c.old else f"Remove-Item Env:{c.name}"
            console.print(f"  Your shell's own setting; run this yourself: [cyan]{escape(fix)}")
        if not plan.files and not plan.packages:
            raise typer.Exit(1)
        if not yes and not typer.confirm("Change these in your project?", err=True):
            raise typer.Exit(1)
        put_back = memory.take_out(plan)
    except StateError as exc:
        _stop(str(exc))
    argv = plan.check or plan.argv
    console.print(f"[dim]Running again: {escape(command_text(argv))}[/dim]")
    before = memory.project.snapshot(plan.argv)
    code, lines, seconds = execute(argv, plan.shell)
    if code != 0 and not keep:
        put_back()
        _stop("It still fails, so everything was put back as it was.")
    if not plan.check:
        memory.finished(plan.argv, plan.shell, code, lines, seconds, before)
    if code == 0:
        console.print(
            "[bold green][LogLens][/bold green] Works again. Only that change was undone."
        )
        if plan.check:
            console.print(
                "Only the tests that had failed were run. Run the whole suite when ready."
            )
    if plan.backup:
        console.print(f"[dim]The previous version is kept in {escape(plan.backup)}[/dim]")
    raise typer.Exit(_shell_code(code))


def fixes(
    forget: bool = typer.Option(False, "--forget", help="Delete all remembered fixes."),
    as_json: bool = typer.Option(False, "--json", help="Print as JSON."),
) -> None:
    """List the fixes LogLens has learned from commands that failed and then worked."""
    from loglens.application.run_memory import _load, run_state_dir

    path = run_state_dir() / "fixes.json"
    if forget:
        path.unlink(missing_ok=True)
        console.print("[LogLens] All remembered fixes were deleted.", markup=False)
        return
    known = _load(path, [])
    if as_json:
        print(json.dumps(known))
        return
    out = Console(highlight=False)
    if not known:
        out.print("No fixes learned yet. Run your commands with [cyan]loglens run[/cyan].")
    for fix in sorted(known, key=lambda f: -f["when"]):
        out.print(f"[bold]{escape(fix['headline'] or fix['command'])}[/bold]")
        day = time.strftime("%d %b %Y", time.localtime(fix["when"]))
        out.print(f"  [dim]{escape(fix['project'])}, {day}, worked {fix['worked']}x[/dim]")
        for row in fix["what"]:
            out.print(f"  {escape(row)}")


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _demo() -> None:
    """A small project, 60 edits, one of them wrong. Everything is in a temp folder."""
    import tempfile
    from pathlib import Path

    from loglens.application.run_memory import RunMemory
    from loglens.infrastructure.project_state import StateError, remove_tree

    python = sys.executable
    if getattr(sys, "frozen", False):  # the standalone build has no Python inside
        python = shutil.which("python3") or shutil.which("python") or ""
        if not python:
            _stop("The demo needs Python on this computer. `loglens run` itself does not.")
    home = Path(tempfile.mkdtemp(prefix="loglens-demo-"))
    shop = home / "shop"
    shop.mkdir()

    def write(tidy: str, line: str, rate: str) -> None:
        for i in range(12):
            body = "\n\n".join(f"def step{j}(x):\n    return x + {j}{tidy}" for j in range(5))
            (shop / f"part{i}.py").write_text(body + "\n", encoding="utf-8")
        (shop / "price.py").write_text(
            f"def total(items):\n    out = 0\n    for price, qty in items:\n        {line}\n"
            f"    return out\n\n\ndef tax(amount):\n    return round(amount * {rate}, 2)\n",
            encoding="utf-8",
        )

    (shop / "check.py").write_text(
        "from price import tax, total\n\ngot = total([(10, 3), (5, 2)])\n"
        "assert got == 40, f'total should be 40 but is {got}'\nassert tax(100) == 18\n"
        "print('all good')\n",
        encoding="utf-8",
    )
    argv = [python, "check.py"]
    try:
        memory = RunMemory(str(shop), home / "state")

        def step() -> Outcome:
            before = memory.project.snapshot(argv)
            t0 = time.monotonic()
            r = subprocess.run(argv, cwd=shop, capture_output=True, check=False)
            lines = (r.stdout + r.stderr).decode("utf-8", "replace").splitlines()
            return memory.finished(argv, False, r.returncode, lines, time.monotonic() - t0, before)

        write("", "out += price * qty", "0.18")
        step()
        console.print("[bold]$ loglens run python check.py[/bold]\nall good\n")
        write("  # tidied", "out += price + qty", "0.180")
        console.print("[dim]Now somebody, or an AI assistant, edits 13 files...[/dim]\n")
        out = step()
        console.print("[bold]$ loglens run python check.py[/bold]")
        _show_outcome(out)
        console.print("\n[bold]$ loglens blame[/bold]")
        _show_cause(_find(memory, argv, False, show=True))
        console.print(
            "\nNow try it on yours: put [cyan]loglens run[/cyan] in front of any command."
        )
    except StateError as exc:
        _stop(str(exc))
    finally:
        remove_tree(home)


def _stop(message: str) -> None:
    console.print(f"[bold red][LogLens][/bold red] {escape(message)}")
    raise typer.Exit(1)


def _memory_or_exit() -> RunMemory:
    from loglens.infrastructure.project_state import StateError

    try:
        return _memory()
    except (StateError, OSError) as exc:
        _stop(str(exc))
        raise


def _agree(memory: RunMemory, argv: list[str], shell: bool, sealed: bool = False) -> bool:
    from loglens.application.run_memory import command_text

    if not sys.stdin.isatty():
        console.print("[LogLens] Add --yes to allow running the command again.", markup=False)
        return False
    console.print(
        f"This runs [bold]{escape(command_text(argv))}[/bold] several times in private copies of "
        "your project."
    )
    if sealed:
        console.print(
            "It is sealed: no network, no secrets, and nothing outside the copy can change."
        )
    else:
        console.print(
            "Your files are safe, but databases and web services it uses are the real ones."
            + (" `--sealed` cuts them off." if sys.platform.startswith("linux") else "")
        )
    seconds, tests = memory.expected_effort(argv, shell)
    if tests:
        what = "the test that failed" if tests == 1 else f"the {tests} tests that failed"
        console.print(f"Only {what} will run, not the whole suite.")
    elif seconds >= 60:
        console.print(
            f"[yellow]One run took {seconds / 60:.0f} min and about 10 are needed.[/yellow] "
            "Running a smaller part of it with `loglens run` first is much faster."
        )
    return typer.confirm("Go ahead?", default=True, err=True)


def _find(memory: RunMemory, argv: list[str], shell: bool, *, show: bool, **options) -> Cause:
    if not show or not console.is_terminal:
        return memory.find_cause(argv, shell, **options)
    with console.status("[LogLens] starting") as status:
        return memory.find_cause(
            argv, shell,
            progress=lambda note, n: status.update(f"{escape(note)} [dim](run {n})[/dim]"),
            **options,
        )  # fmt: skip


def _show_patch(patch: str) -> None:
    for row in patch.splitlines():
        style = "red" if row.startswith("-") else "green" if row.startswith("+") else "dim"
        console.print(f"      [{style}]{escape(row)}[/{style}]")


def _ago(when: float) -> str:
    seconds = max(0, time.time() - when)
    for size, name in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size:
            n = int(seconds // size)
            return f"{n} {name}{'s' if n > 1 else ''} ago"
    return "just now"


def _show_outcome(out: Outcome, offer: bool = True) -> None:
    from loglens.application.run_memory import summarise

    if out.status == "good":
        if out.learned:
            console.print("[green][LogLens][/green] Fixed. I'll remember what did it:")
            for row in out.learned[:6]:
                console.print(f"    {escape(row)}")
        elif out.flaky:
            console.print(
                "[yellow][LogLens][/yellow] It failed before and works now, and nothing changed in "
                "between. This command is unreliable."
            )
        return
    if out.status != "failed":
        return
    rows = [f"[bold]{escape(out.headline)}[/bold]"] if out.headline else []
    if out.had_good:
        rows.append(f"{len(out.fresh)} of {out.lines} lines are new since it last worked.")
        if out.changes:
            rows.append(f"\nChanged since then ({_ago(out.good_when)}):")
            rows += [f"  {escape(x)}" for x in summarise(out.changes)[:8]]
        else:
            rows.append(
                f"\nNothing changed here since it last worked ({_ago(out.good_when)}): not the "
                "files, packages or settings. Look at what it talks to, or just run it again."
            )
    if out.past_fix:
        fix = out.past_fix
        rows.append(f"\n[green]You fixed this before[/green] ({_ago(fix['when'])}):")
        rows += [f"  {escape(x)}" for x in fix["what"][:4]]
        rows += [f"  [dim]{escape(x)}[/dim]" for x in _changed_rows(fix.get("patch", ""))[:8]]
    if offer and (out.changes or not out.had_good):
        rows.append("\nFind the exact change: [cyan]loglens blame[/cyan]")
    console.print(
        Panel("\n".join(rows), title="LogLens: failed", title_align="left", border_style="red")
    )


def _changed_rows(patch: str) -> list[str]:
    return [
        x
        for x in patch.splitlines()
        if x[:1] in "+-" and x[:3] not in ("+++", "---") and x[1:].strip()
    ]


def _show_proof(cause: Cause) -> None:
    yes, no = "  [green]✓[/green] ", "  [yellow]-[/yellow] "
    console.print("\nProof:")
    if cause.adding_breaks:
        console.print(yes + "the old version plus only this: fails the same way")
    elif cause.adding_breaks is False:
        console.print(no + "it only breaks together with your other changes")
    if cause.also:
        console.print(yes + "your version without the edits to this file: works")
    elif cause.removal_fixes:
        console.print(yes + "your version without only this: works")
    elif cause.removal_fixes is False:
        console.print(
            no + "removing only this is not enough: something else is broken or depends on it"
        )


def _show_cause(cause: Cause) -> None:
    from loglens.application.run_memory import grouped, summarise

    effort = f"[dim]{cause.runs} runs, {cause.seconds:.0f}s[/dim]"
    if cause.verdict in ("found", "narrowed"):
        groups = grouped(cause.culprits, cause.patches)
        one = len(groups) == 1
        total = f"{cause.considered} change{'s' if cause.considered != 1 else ''}"
        console.print()
        if cause.verdict == "found":
            what = "This change broke it" if one else f"These {len(groups)} changes broke it"
        else:
            what = "I narrowed it down to these, but could not prove which"
        console.print(f"[bold]{what}[/bold], out of {total} since {escape(cause.compared_with)}:")
        for title, patch in groups[:12]:
            console.print(f"\n  [bold red]{escape(title)}[/bold red]")
            _show_patch(patch)
        if cause.headline:
            console.print(f"\n  [dim]{escape(cause.headline)}[/dim]")
        if cause.verdict == "found":
            _show_proof(cause)
        else:
            hint = "" if cause.exact else " A higher --max-runs may settle it."
            console.print(f"\n[yellow]Not proven.[/yellow]{hint}")
        console.print(effort)
        if cause.removal_fixes:
            console.print("\nTake it out and keep everything else: [cyan]loglens undo[/cyan]")
        return
    text = {
        "passes": "It works when I run your current version in a clean copy. Either it is unreliable, "
        "or it depends on something in the folder that is not part of the project.",
        "outside": "The version that used to work fails now too. The cause is outside your code: "
        "a service, the network, the date, or the system.",
        "no-change": "Nothing changed since it last worked: not the files, packages or settings.",
        "no-baseline": "There is no working version to compare with. Run it with `loglens run` once "
        "while it works, or name a good commit with --since.",
        "differs": "In a clean copy your current version fails in another way (below), so I can't "
        "compare. A leftover file or cache in your folder may be the reason.",
        "cannot-copy": "I could not rebuild the working version in a private copy, so I can't tell.",
        "budget": "Out of runs or time before finding it. Raise --max-runs or --max-minutes.",
    }[cause.verdict]
    if cause.verdict == "outside" and cause.from_commits:
        text = (
            "It fails the same way in every earlier commit I tried, so no recent change broke it. "
            "The reason is this computer or its setup, or it never worked here."
        )
    console.print(f"\n[bold yellow][LogLens][/bold yellow] {escape(text)}")
    if cause.detail:
        console.print(f"  [dim]{escape(cause.detail)}[/dim]")
    if cause.untestable:
        console.print("These also changed, and I can't try them out:")
        for row in summarise(cause.untestable)[:10]:
            console.print(f"  {escape(row)}")
    console.print(effort)


def _cause_json(cause: Cause) -> dict:
    from loglens.application.run_memory import describe, grouped

    return {
        "command": cause.argv,
        "verdict": cause.verdict,
        "error": cause.headline,
        "culprits": [
            {"what": title, "diff": patch}
            for title, patch in grouped(cause.culprits, cause.patches)
        ],
        "also_undone": sorted({c.name for c in cause.also}),
        "compared_with": cause.compared_with,
        "changes_considered": cause.considered,
        "adding_it_breaks": cause.adding_breaks,
        "removing_it_fixes": cause.removal_fixes,
        "exact": cause.exact,
        "not_testable": [describe(c) for c in cause.untestable],
        "runs": cause.runs,
        "only_failing_tests": cause.only_tests,
        "seconds": round(cause.seconds, 1),
    }


def _outcome_json(argv: list[str], out: Outcome, cause: Cause | None) -> dict:
    from loglens.application.run_memory import summarise

    return {
        "command": argv,
        "exit_code": out.code,
        "status": out.status,
        "seconds": round(out.seconds, 2),
        "error": out.headline,
        "output_lines": out.lines,
        "new_lines": out.fresh[:200],
        "changed_since_good": summarise(out.changes),
        "known_fix": out.past_fix and {k: out.past_fix[k] for k in ("what", "patch", "worked")},
        "learned_fix": out.learned,
        "blame": _cause_json(cause) if cause else None,
    }


def register(app: typer.Typer) -> None:
    panel = "Everyday development"
    app.command(context_settings=dict(_PASS_THROUGH), rich_help_panel=panel)(run)
    app.command(context_settings=dict(_PASS_THROUGH), rich_help_panel=panel)(blame)
    app.command(rich_help_panel=panel)(undo)
    app.command(rich_help_panel=panel)(fixes)
