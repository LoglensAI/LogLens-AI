"""``loglens debug`` and ``loglens errors``: from an error to the line that caused it."""

from __future__ import annotations

import json
import linecache
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import typer
from rich.markup import escape
from rich.panel import Panel

from loglens._policy import PolicyError
from loglens.interface import ui
from loglens.interface.run_cmd import _ago, _split, execute, seal_or_stop

_SHIM = Path(__file__).resolve().parents[1] / "shim"


def debug_env(out: str, steps_in: str = "", record: str = "") -> dict[str, str]:
    """The environment in which a Python program tells us about its exceptions."""
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(p for p in (str(_SHIM), env.get("PYTHONPATH")) if p)
    plugins = [p for p in env.get("PYTEST_PLUGINS", "").split(",") if p]
    env["PYTEST_PLUGINS"] = ",".join([*plugins, "loglens_pytest_shim"])
    env["LOGLENS_DEBUG_OUT"] = out
    env["LOGLENS_DEBUG_CULPRIT"] = str(_SHIM.parent / "detection" / "culprit.py")
    if steps_in:
        env["LOGLENS_DEBUG_STEPS"] = steps_in
    if record:
        env["LOGLENS_RECORD"] = record
    return env


def read_findings(path: str) -> list[dict[str, Any]]:
    """The diagnoses a program wrote, each mistake once, with how often it came."""
    found: dict[str, dict[str, Any]] = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                try:
                    d = json.loads(line)
                except ValueError:
                    continue
                key = d.get("fingerprint") or d.get("error", "")
                found.setdefault(key, {**d, "count": 0})["count"] += 1
    except OSError:
        pass
    return list(found.values())


def from_output(lines: list[str], root: str) -> list[dict[str, Any]]:
    """For programs that are not Python: the stack trace they printed."""
    from loglens.detection.culprit import _code
    from loglens.detection.trace import extract_frames

    files: list[str] | None = None
    for start in range(len(lines) - 1, -1, -1):
        frames = extract_frames(lines[start])
        if not frames:
            continue
        begin = start
        while begin > 0 and extract_frames(lines[begin - 1]):
            begin -= 1
        block = [f for text in lines[begin : start + 1] for f in extract_frames(text)]
        for frame in block:
            if frame.is_library or frame.line is None:
                continue
            path = Path(root, frame.file.removeprefix("file://"))
            if not path.is_file():
                if files is None:
                    from loglens.infrastructure.git_info import git

                    files = (git(root, "ls-files", "-co", "--exclude-standard") or "").splitlines()
                same = [f for f in files if Path(f).name == frame.basename]
                if len(same) != 1:
                    continue
                path = Path(root, same[0])
            error = next(
                (t.strip() for t in reversed(lines[max(0, begin - 6) : begin]) if t.strip()), ""
            )
            place = {"file": str(path), "line": frame.line, "func": frame.func,
                     "code": _code(str(path), frame.line)}  # fmt: skip
            return [{"error": error[:300], "kind": error.split(":")[0][:80], "message": error[:300],
                     "broke": place, "cause": None, "why": "", "steps": [], "values": {}, "stack": [place],
                     "fingerprint": "", "count": 1, "history": []}]  # fmt: skip
    return []


def debug(
    ctx: typer.Context,
    steps: bool = typer.Option(
        False, "--steps", help="Also show the last lines that ran and what each changed (slower)."
    ),
    sealed: bool = typer.Option(
        False, "--sealed", help="No network, no secrets, no writes outside the project (Linux)."
    ),
    open_editor: bool = typer.Option(False, "--open", help="Open the line in your editor."),
    as_json: bool = typer.Option(False, "--json", help="Print the findings as JSON at the end."),
    record: Path = typer.Option(
        None, "--record", help="Write the whole run to this file, for `loglens replay` (slower)."
    ),
) -> None:
    """Run a command and find the line that caused its error.

    A traceback shows where the program noticed the problem. This follows the wrong value back
    to where it comes from, and shows who changed that line last. Your code is not changed.

    Full analysis for Python programs and tests; for other languages, the line in your code that
    the stack trace points to.

    Example: [cyan]loglens debug pytest -q[/cyan]
    """
    from loglens.infrastructure.git_info import root as git_root

    if ctx.args:
        argv, shell = _split(ctx.args)
    else:
        argv, shell = ui.memory().last_failure()
        ui.err.print(f"[dim]$ {escape(argv[0] if shell else ' '.join(argv))}[/dim]")
    root = git_root(os.getcwd()) or os.getcwd()
    with tempfile.TemporaryDirectory(prefix="loglens-debug-") as folder:
        out = os.path.join(folder, "found.jsonl")
        env = debug_env(out, root if steps or record else "", folder if record else "")
        if sealed or ui.must_seal():
            from loglens.infrastructure.seal import clean_env

            wanted = {
                k: v for k, v in env.items() if k.startswith(("PYTHON", "PYTEST", "LOGLENS_DEBUG"))
            }
            argv, shell = seal_or_stop(argv, shell, [root, folder]), False
            env = {**clean_env(env), **wanted}
        code, lines, _seconds = execute(argv, shell, env)
        found = read_findings(out)
        if record:
            _keep_recording(folder, record)
    if not found and code != 0:
        found = from_output(lines, root)
    if as_json:
        print(json.dumps({"exit_code": code, "findings": found}))
        raise typer.Exit(code)
    if not found:
        if code != 0:
            ui.out.print(
                "\n[LogLens] It failed, but no line of your code shows up in what it said.",
                markup=False,
            )
        raise typer.Exit(code)
    # What ended the program comes last; show that first.
    for d in found[::-1][:5]:
        show_finding(d, root)
    if len(found) > 5:
        ui.out.print(f"… and {len(found) - 5} more.")
    remember(found, root)
    if open_editor:
        _open(found[-1])
    raise typer.Exit(code)


def _keep_recording(folder: str, target: Path) -> None:
    from loglens import _vault
    from loglens.application.replay import RecordingError, newest

    kept = newest(folder)
    if kept is None or kept.path is None:
        raise RecordingError("No line of a Python file in this project ran, so nothing was kept.")
    _vault.write_private(target, kept.path.read_bytes())
    ui.err.print(
        f"[dim]The run is in {escape(str(target))}: loglens replay {escape(str(target))}[/dim]"
    )


def replay(
    file: Path = typer.Argument(None, help="A recording of `loglens debug --record`."),
    var: str = typer.Option(
        "", "--var", help="Every value of this variable, as FUNCTION.NAME or NAME."
    ),
    last: int = typer.Option(20, "--last", min=1, help="Show this many steps before the end."),
    dap: bool = typer.Option(False, "--dap", hidden=True),
) -> None:
    """Walk back through a run that is over: what each line changed, up to the error.

    In VS Code this is a debugger that also goes backwards: "Record and Replay" in the Run view.
    Other editors with the Debug Adapter Protocol start [cyan]loglens replay --dap[/cyan].

    Example: [cyan]loglens debug --record run.json pytest -q[/cyan], then [cyan]loglens replay run.json[/cyan]
    """
    if dap:
        from loglens.interface.dap import main

        raise typer.Exit(main())
    if file is None:
        ui.stop("Say which recording: loglens replay run.json", 2)
    from loglens.application.replay import RAISED, Recording, text_of

    run = Recording.load(file)
    if var:
        function, _, name = var.rpartition(".")
        rows = [
            (step, row, run.frames[frame][1])
            for frame in run.frames
            if not function
            or run.frames[frame][1].rpartition(".")[2] == function.rpartition(".")[2]
            for step, *row in run.history(frame, name)
        ]
        if not rows:
            ui.stop(f"There is no variable {var} in this recording.")
        for _step, (line, value), where in sorted(rows, key=lambda r: r[0]):
            ui.out.print(f"{where}:{line}  {text_of(value)}", markup=False)
        return
    at = run.error()
    end = at if at is not None else run.last()
    shown = [i for i in range(end + 1) if run.events[i][2] in (0, RAISED)][-last:]
    for i in shown:
        frame, line, kind, _before, extra = run.events[i]
        changed = run.result(i) if i < end else {}
        now = ", ".join(f"{k} = {text_of(v)}" for k, v in (changed or {}).items() if v is not None)
        place = f"{os.path.basename(run.file(i))}:{line}"
        text = linecache.getline(run.file(i), line).strip()
        ui.out.print(f"{place:<18} {'  ' * min(run.depth(frame), 12)}{text}", markup=False)
        if now:
            ui.out.print(
                f"[dim]{'':<18} {'  ' * min(run.depth(frame), 12)}→ {escape(now[:300])}[/dim]"
            )
        if kind == RAISED:
            ui.out.print(f"[red]{'':<18} {escape(str(extra))}[/red]")
    if run.found:
        show_finding({"count": 1, **run.found[-1][1]}, run.folder)


def remember(found: list[dict[str, Any]], root: str) -> None:
    """Keep them for `loglens errors` and the editor."""
    from loglens import _vault
    from loglens.application.events import EventStore

    store = EventStore(Path(root).name)
    for d in found:
        if d.get("fingerprint"):
            event = {k: v for k, v in d.items() if k not in ("history", "count")}
            try:
                store.record({**event, "from": "debug", "root": root}, d.get("count", 1))
            except (OSError, _vault.VaultError):
                return


def _short_path(file: str, root: str) -> str:
    try:
        relative = os.path.relpath(file, root)
    except ValueError:
        return file
    return file if relative.startswith("..") else relative


def _changed(place: dict[str, Any]) -> str:
    from loglens.infrastructure.git_info import last_change

    change = last_change(place["file"], place["line"])
    if change is None:
        return ""
    if not change.committed:
        return "changed since the last commit"
    return f"last changed {_ago(change.when)} by {change.author}: {change.summary[:70]}"


def show_finding(d: dict[str, Any], root: str, note: str = "") -> None:
    rows: list[str] = []

    def place(title: str, p: dict[str, Any]) -> None:
        where = f"{_short_path(p['file'], root)}:{p['line']}"
        inside = f" in {p['func']}" if p.get("func") else ""
        rows.append(f"[bold]{title}[/bold]  [cyan]{escape(where)}[/cyan]{escape(inside)}")
        for n in range(max(1, p["line"] - 1), p["line"] + 2):
            text = linecache.getline(p["file"], n).rstrip()
            if text or n == p["line"]:
                shown = escape(f"{n:5} │ {(text or p.get('code', ''))[:110]}")
                rows.append(
                    f"[bold red]{shown}[/bold red]" if n == p["line"] else f"[dim]{shown}[/dim]"
                )
        changed = _changed(p)
        if changed:
            rows.append(f"        [dim]{escape(changed)}[/dim]")

    if d.get("why"):
        rows.append(escape(d["why"]) + "\n")
    if d.get("cause"):
        place("The cause", d["cause"])
        rows.append("")
    if d.get("broke"):
        place("Where it broke" if d.get("cause") else "The line", d["broke"])
    if d.get("raised_in"):
        rows.append(f"        [dim]raised in {escape(d['raised_in'])}[/dim]")
    if d.get("steps"):
        rows.append("\n[bold]How it got there[/bold]")
        for s in d["steps"]:
            p = s["place"]
            rows.append(
                f"  [cyan]{escape(_short_path(p['file'], root))}:{p['line']}[/cyan]  {escape(s['what'])}"
            )
    if d.get("values"):
        rows.append("\n[bold]Values[/bold]")
        rows += [f"  {escape(k)} = {escape(v)}" for k, v in d["values"].items()]
    if any(h for h in d.get("history", [])):
        rows.append("\n[bold]The last lines that ran[/bold]")
        for file, line, _func, _id, changed in d["history"][-15:]:
            what = ", ".join(f"{k} → {v}" for k, v in list(changed.items())[:3])
            code = linecache.getline(file, line).strip()[:60]
            where = f"{_short_path(file, root)}:{line}"
            rows.append(
                f"  [cyan]{escape(where)}[/cyan]  {escape(code)}"
                + (f"  [green]{escape(what)}[/green]" if what else "")
            )
    count = f"  ({d['count']} times)" if d.get("count", 1) > 1 else ""
    ui.out.print(
        Panel("\n".join(rows), title=escape(f"{d['error'][:140]}{count}{note}"), title_align="left",
              border_style="red")
    )  # fmt: skip


def _open(d: dict[str, Any]) -> None:
    place = d.get("cause") or d.get("broke")
    if not place:
        return
    where = f"{place['file']}:{place['line']}"
    for name in ("code", "cursor", "windsurf"):
        if shutil.which(name):
            subprocess.run([shutil.which(name) or name, "-g", where], check=False)
            return
    editor = os.environ.get("VISUAL") or os.environ.get("EDITOR")
    if editor:
        subprocess.run([*editor.split(), f"+{place['line']}", place["file"]], check=False)
    else:
        ui.out.print(f"No editor found. The line is {escape(where)}")


def errors(
    number: int = typer.Argument(0, help="Show this one in full."),
    app: str = typer.Option("", "--app", help="Of this program (default: the current project)."),
    fixed: int = typer.Option(
        0, "--fixed", help="Mark this one as fixed. It shows up again if it comes back."
    ),
    all_apps: bool = typer.Option(False, "--all", help="Of every program."),
    as_json: bool = typer.Option(False, "--json", help="Print as JSON."),
) -> None:
    """The errors of your programs, each mistake once.

    They come from programs that call [cyan]loglens.init()[/cyan] and from [cyan]loglens debug[/cyan],
    and from the server in LOGLENS_URL if that is set.
    """
    from loglens.application.events import gather, mark_fixed, of_server
    from loglens.infrastructure.git_info import root as git_root

    root = git_root(os.getcwd()) or os.getcwd()
    server: list[dict[str, Any]] = []
    try:
        server = of_server()
    except (OSError, ValueError, KeyError, PolicyError) as exc:
        ui.err.print(f"[LogLens] The server does not answer: {exc}", markup=False)
    found = gather(server)
    wanted_app = app or Path(root).name
    if not all_apps and (app or any(e["app"] == wanted_app for e in found)):
        found = [e for e in found if e["app"] == wanted_app]
    if as_json:
        print(json.dumps(found))
        return
    if not found:
        ui.out.print("No errors. Programs report here after `loglens.init()`; see docs/SDK.md.")
        return
    wanted = fixed or number
    if wanted:
        if not 1 <= wanted <= len(found):
            ui.stop(f"There is no number {wanted}; there are {len(found)}.", 2)
        entry = found[wanted - 1]
        if fixed:
            try:
                mark_fixed(entry["app"], entry["fingerprint"])
            except (OSError, ValueError, KeyError, PolicyError) as exc:
                ui.stop(f"The server does not answer: {exc}")
            ui.out.print("Marked as fixed. If it comes back, it shows up here again.")
            return
        show_finding(entry, entry.get("root") or root)
        if entry.get("context"):
            known = ", ".join(f"{k}={v}" for k, v in entry["context"].items())
            ui.out.print(f"  With {escape(known)[:300]}", highlight=False)
        for text in entry.get("breadcrumbs", [])[-10:]:
            ui.out.print(f"  [dim]{escape(str(text))[:160]}[/dim]")
        return
    for i, e in enumerate(found[:30], 1):
        place = e.get("cause") or e.get("broke") or {}
        where = (
            f"{_short_path(place.get('file', '?'), e.get('root') or root)}:{place.get('line', '?')}"
        )
        news = "  [bold yellow]came back[/bold yellow]" if e.get("came_back") else ""
        ui.out.print(f"[bold]{i:3}[/bold]  {escape(e['error'][:90])}{news}")
        ui.out.print(
            f"     [cyan]{escape(where)}[/cyan]  [dim]{e['count']}×, last {_ago(e['last'])}, {escape(e['app'])}[/dim]"
        )
    ui.out.print("\nMore: [cyan]loglens errors 1[/cyan]")


def register(app: typer.Typer) -> None:
    app.command(context_settings=dict(ui.PASS_THROUGH), rich_help_panel=ui.EVERYDAY)(debug)
    app.command(rich_help_panel=ui.EVERYDAY)(replay)
    app.command(rich_help_panel=ui.EVERYDAY)(errors)
