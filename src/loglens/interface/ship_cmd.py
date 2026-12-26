"""``loglens dev``, ``loglens ship``, ``loglens setup`` and ``loglens lsp``: the way from the
first run of a program to its deployment."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

import typer
from rich.markup import escape

from loglens import _me
from loglens.interface import ui
from loglens.interface.run_cmd import _split, execute

# --------------------------------------------------------------------------- #
# dev
# --------------------------------------------------------------------------- #


def dev(
    ctx: typer.Context,
    full: bool = typer.Option(
        False, "--full", help="Show each error with its values and the whole way."
    ),
) -> None:
    """Start your dev server or watcher; errors are explained the moment they happen.

    The program runs as always. When it logs or throws an error, a line below tells you where
    the wrong value comes from. Your editor marks the same line (see [cyan]loglens lsp[/cyan]).

    Example: [cyan]loglens dev flask run --debug[/cyan]
    """
    from loglens.infrastructure.git_info import root as git_root
    from loglens.interface.debug_cmd import debug_env, remember, show_finding

    if not ctx.args:
        ui.stop("Say what to start, for example: loglens dev npm run dev", 2)
    argv, shell = _split(ctx.args)
    root = git_root(os.getcwd()) or os.getcwd()
    stop = threading.Event()
    seen: dict[str, float] = {}

    def tell(d: dict[str, Any]) -> None:
        key = d.get("fingerprint") or d.get("error", "")
        remember([{**d, "fingerprint": key or "unknown", "count": 1}], root)
        if time.monotonic() - seen.get(key, -60.0) < 30:
            return  # shown a moment ago
        seen[key] = time.monotonic()
        if full:
            show_finding(d, root)
            return
        place = d.get("cause") or d.get("broke") or {}
        where = os.path.relpath(place["file"], root) if place else "?"
        what = d["steps"][0]["what"] if d.get("steps") else d.get("why", "")
        ui.err.print(f"\n[bold red]●[/bold red] {escape(d['error'][:160])}")
        ui.err.print(
            f"  [cyan]{escape(where)}:{place.get('line', '?')}[/cyan]  {escape(place.get('code', '')[:100])}"
        )
        if what:
            ui.err.print(f"  [dim]{escape(what)}[/dim]")

    def follow(path: str) -> None:
        at, rest = 0, b""
        while True:
            last_round = stop.is_set()
            try:
                with open(path, "rb") as fh:
                    fh.seek(at)
                    data = fh.read()
                    at = fh.tell()
            except OSError:
                data = b""
            *lines, rest = (rest + data).split(b"\n")
            for line in lines:
                try:
                    tell(json.loads(line))
                except (ValueError, KeyError, TypeError):
                    continue
            if last_round:
                return
            stop.wait(0.2)

    with tempfile.TemporaryDirectory(prefix="loglens-dev-") as folder:
        out = os.path.join(folder, "found.jsonl")
        env = debug_env(out)
        env.setdefault("PYTHONUNBUFFERED", "1")
        thread = threading.Thread(target=follow, args=(out,), daemon=True)
        thread.start()
        watcher = _Traces(root, tell)
        code, _lines, _seconds = execute(argv, shell, env, watcher)
        watcher.flush()
        stop.set()
        thread.join(3)
    raise typer.Exit(code)


class _Traces(deque):
    """Receives the lines a program prints, and finds stack traces of other languages in them."""

    def __init__(self, root: str, tell: Any):
        super().__init__(maxlen=2_000)
        self.root, self.tell, self.block, self.quiet = root, tell, [], 0  # type: ignore[var-annotated]
        self.python = False

    def append(self, line: str) -> None:
        super().append(line)
        from loglens.detection.rundiff import strip_ansi

        text = strip_ansi(line)
        if text.startswith("Traceback (most recent"):
            self.python = True  # our part inside the program tells more about those
        frame = re.match(r"\s*at .+[:(].+:\d+|\s+\S+\.go:\d+", text)
        if frame:
            self.block.append(text)
        elif self.block and any(re.match(r"\s*at |\s+\S+\.go:\d+", b) for b in self.block):
            self.flush()
            self.block = [text]
        else:
            self.block = [*self.block, text][-6:]

    def extend(self, lines: Any) -> None:
        for line in lines:
            self.append(line)

    def flush(self) -> None:
        from loglens.interface.debug_cmd import from_output

        block, self.block = self.block, []
        if any(re.match(r"\s*at .+:\d+|\s+\S+\.go:\d+", b) for b in block):
            for d in from_output(block, self.root):
                place = d["broke"]
                d["fingerprint"] = re.sub(r"\W+", "", f"{d['kind']}{place['line']}{place['file']}")[
                    -40:
                ]
                self.tell(d)


# --------------------------------------------------------------------------- #
# ship
# --------------------------------------------------------------------------- #

ship_app = typer.Typer(
    help="Before and after a deployment: may it go out, and should it stay?",
    no_args_is_help=True,
    add_completion=False,
)


@ship_app.command("check")
def ship_check(
    since: str = typer.Option("", "--since", help="What runs now: a branch, tag or commit."),
    skip_checks: bool = typer.Option(
        False, "--skip-checks", help="Do not run the checks of .loglens.toml."
    ),
    as_json: bool = typer.Option(False, "--json", help="Print as JSON."),
) -> None:
    """May this go out? One answer from everything LogLens knows about the project.

    Looks at the state of git, runs the checks of .loglens.toml, reviews the change, compares this
    computer with the lock file, and lists errors that are not fixed. Exits 1 if it should wait.
    """
    from loglens.application import review as r
    from loglens.application.check import Gate
    from loglens.application.events import EventStore
    from loglens.application.settings import SettingsError, load_settings
    from loglens.infrastructure.git_info import git
    from loglens.infrastructure.git_info import root as git_root

    root = git_root(os.getcwd())
    if root is None:
        ui.stop("There is no git repository here.", 2)
    rows: list[tuple[str, str, str]] = []  # state, title, detail

    dirty = [line for line in (git(root, "status", "--porcelain") or "").splitlines() if line]
    rows.append(
        ("no", "Files that are not committed", f"{len(dirty)}, such as {dirty[0][3:]}")
        if dirty
        else ("yes", "Everything is committed", "")
    )
    ahead = git(root, "rev-list", "--count", "@{upstream}..HEAD")
    if ahead is None:
        rows.append(("maybe", "This branch is not on a server", ""))
    elif ahead.strip() != "0":
        rows.append(("no", "Commits that are not pushed", ahead.strip()))

    if not skip_checks:
        try:
            checks = load_settings(root).checks
        except SettingsError as exc:
            ui.stop(str(exc), 2)
        gate = Gate(ui.memory())
        for rule in checks:
            result = gate.run(rule)
            detail = "nothing changed since it passed" if result.status == "same" else ""
            if not result.ok and result.outcome:
                detail = result.outcome.headline or ""
            rows.append(("yes" if result.ok else "no", f"Check {rule.name}", detail))
        if not checks:
            rows.append(("maybe", "No checks", "`loglens check --init` sets them up"))

    try:
        base = r.merge_base(root, since, "HEAD") if since else r.default_base(root)
        result_review = r.review(root, base, "HEAD" if base != "HEAD" else "")
    except r.ReviewError as exc:
        ui.stop(str(exc), 2)
    high = [f for f in result_review.findings if f.severity == "high"]
    where = (
        f"{high[0].file}:{high[0].line} {high[0].message}"
        if high
        else f"{len(result_review.findings)} smaller finding{'s' if len(result_review.findings) != 1 else ''}"
        if result_review.findings
        else ""
    )
    rows.append(
        (
            "no" if high else "yes",
            f"Review: {len(high)} serious finding{'s' if len(high) != 1 else ''}"
            if high
            else "Review",
            where,
        )
    )
    delicate = [
        f.path for f in result_review.files if re.search(r"(?i)migrat|\.sql$|schema", f.path)
    ]
    if delicate:
        rows.append(
            (
                "maybe",
                "The database changes",
                f"{delicate[0]}; can the version before still work with it?",
            )
        )

    lock = Path(root, "loglens.lock.json")
    if lock.exists():
        done = subprocess.run(
            [*_me.command(), "same", "--json"],
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
        )
        rows.append(
            (
                "yes" if done.returncode == 0 else "no",
                "Same tools and packages as in loglens.lock.json",
                "",
            )
        )
    open_errors = EventStore(Path(root).name).entries()
    if open_errors:
        rows.append(
            (
                "maybe",
                "1 known error is not fixed"
                if len(open_errors) == 1
                else f"{len(open_errors)} known errors are not fixed",
                open_errors[0]["error"][:80],
            )
        )

    go = not any(state == "no" for state, _t, _d in rows)
    if as_json:
        print(
            json.dumps(
                {"go": go, "rows": [{"state": s, "title": t, "detail": d} for s, t, d in rows]}
            )
        )
    else:
        mark = {
            "yes": "[green]✓[/green]",
            "no": "[bold red]✗[/bold red]",
            "maybe": "[yellow]?[/yellow]",
        }
        for state, title, detail in rows:
            ui.out.print(
                f"{mark[state]} {escape(title)}"
                + (f"  [dim]{escape(detail[:150])}[/dim]" if detail else "")
            )
        ui.out.print(
            "\n[bold green]It can go out.[/bold green]"
            if go
            else "\n[bold red]It should wait.[/bold red]"
        )
    raise typer.Exit(0 if go else 1)


@ship_app.command("watch")
def ship_watch(
    app: str = typer.Option(..., "--app", help="Name of the program, as in loglens.init(...)."),
    minutes: float = typer.Option(10.0, "--minutes", min=0.05, help="How long to watch."),
    before: float = typer.Option(
        60.0, "--before", min=1, help="Minutes before now to compare with."
    ),
    rollback: str = typer.Option(
        "",
        "--rollback",
        help="Command that brings the version before back. Run when it gets worse.",
    ),
    every: float = typer.Option(15.0, "--every", min=0.05, help="Seconds between two looks."),
) -> None:
    """Run this right after a deployment: is the new version worse than the one before?

    Compares errors, failed requests and how long requests take with the time before, and takes in
    what the live detection sees in the logs that `loglens agent` follows. New errors,
    or clearly worse numbers, end the watch at once with exit code 1, and run --rollback if given.
    Reads the metrics of this computer, or of the server in LOGLENS_URL.
    """
    ask = _asker()
    started = time.time()
    job = json.dumps(app)
    span = f"{max(1, int(before))}m"
    base_errors = {
        _key(m)
        for m, _v in ask(
            f"sum by (error, where) (last_over_time(loglens_errors_total{{job={job}}}[{span}]))",
            started,
        )
    }
    fails = f'sum(increase(http_requests_total{{job={job},status=~"5.."}}[%s])) / sum(increase(http_requests_total{{job={job}}}[%s]))'
    slow = f"histogram_quantile(0.95, sum by (le) (increase(http_request_duration_seconds_bucket{{job={job}}}[%s])))"
    was_failing = _one(ask(fails % (span, span), started))
    was_slow = _one(ask(slow % span, started))
    told = f"sum by (why) (last_over_time(loglens_anomalies_total{{job={job}}}[%s]))"
    was_told = {m.get("why", ""): v for m, v in ask(told % "10m", started)}
    ui.out.print(f"Watching {escape(app)} for {minutes:g} minutes. Before: {len(base_errors)} kinds of errors"
                 + (f", {was_failing:.2%} failed requests" if was_failing is not None else "")
                 + (f", 95% within {was_slow * 1000:.0f} ms" if was_slow is not None else ""))  # fmt: skip
    problem = ""
    while not problem and time.time() < started + minutes * 60:
        time.sleep(every)
        now = time.time()
        since = f"{max(1, int(now - started) + 1)}s"
        fresh = ask(
            f"sum by (error, where) (last_over_time(loglens_errors_total{{job={job}}}[{since}]))",
            now,
        )
        new = [(m, v) for m, v in fresh if _key(m) not in base_errors and v > 0]
        if new:
            labels = new[0][0]
            problem = f"new error {labels.get('error', '?')} at {labels.get('where', '?')}" + (
                f" and {len(new) - 1} more" if len(new) > 1 else ""
            )
            break
        # What the live detection saw in the logs, when `loglens agent` or `serve` follows them.
        signs = {
            m.get("why", ""): v - was_told.get(m.get("why", ""), 0)
            for m, v in ask(told % since, now)
        }
        worse = [_SIGNS[w] for w, n in signs.items() if n > 0 and w in _SIGNS]
        if worse:
            problem = (
                f"the logs show {' and '.join(worse)} (loglens logs --app {app} --since {since})"
            )
            break
        total = _one(ask(f"sum(increase(http_requests_total{{job={job}}}[{since}]))", now)) or 0
        if total < 50:
            continue  # too few to compare
        failing = _one(ask(fails % (since, since), now)) or 0.0
        if failing > max(0.01, 3 * (was_failing or 0.0)):
            problem = f"{failing:.1%} of the requests fail, before it were {was_failing or 0:.1%}"
        slower = _one(ask(slow % since, now))
        if (
            not problem
            and slower is not None
            and was_slow
            and slower > 2 * was_slow
            and slower - was_slow > 0.1
        ):
            problem = f"requests take {slower * 1000:.0f} ms (95%), before it were {was_slow * 1000:.0f} ms"
    if not problem:
        ui.out.print("[bold green]No worse than before.[/bold green] It can stay.")
        return
    ui.out.print(f"[bold red]Worse than before:[/bold red] {escape(problem)}")
    if rollback:
        from loglens.application import audit

        ui.out.print(f"[dim]$ {escape(rollback)}[/dim]")
        code = subprocess.run(rollback, shell=True, check=False).returncode
        audit.record("rollback", app, f"{problem}; exit {code}")
        ui.out.print(
            "The version before is back."
            if code == 0
            else f"The rollback failed with exit code {code}."
        )
    raise typer.Exit(1)


_SIGNS = {
    "new": "a new kind of error", "more": "far more errors than usual",
    "slower": "steps that take longer", "stopped": "that something stopped",
    "back": "an error that had gone", "session": "requests that went another way",
    "model": "a problem that the trained model knows",
}  # fmt: skip


def _key(labels: dict[str, str]) -> tuple:
    return labels.get("error", ""), re.sub(r":\d+$", "", labels.get("where", ""))  # lines move


def _one(found: list[tuple[dict[str, str], float]]) -> float | None:
    return found[0][1] if found and found[0][1] == found[0][1] else None


def _asker() -> Any:
    """A function that answers PromQL, from the server or from the file on this computer."""
    from loglens import _net

    servers = _net.Servers(os.environ.get("LOGLENS_URL", ""))
    if not servers:
        from loglens.detection.promql import Engine
        from loglens.infrastructure.metrics_store import MetricsStore

        store = MetricsStore()
        return lambda query, when: Engine(store.select).instant(query, when)[1]

    import urllib.error
    import urllib.request
    from urllib.parse import urlencode

    def ask(query: str, when: float) -> list[tuple[dict[str, str], float]]:
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        if os.environ.get("LOGLENS_TOKEN"):
            headers["Authorization"] = f"Bearer {os.environ['LOGLENS_TOKEN']}"
        body = urlencode({"query": query, "time": when}).encode()
        try:
            with servers.ask(
                lambda url: urllib.request.Request(f"{url}/api/v1/query", body, headers), timeout=20
            ) as answer:
                data = json.loads(answer.read())
        except (urllib.error.URLError, OSError, ValueError) as exc:
            ui.stop(f"{servers}: {exc}", 2)
        return [(r["metric"], float(r["value"][1])) for r in data["data"]["result"]]

    return ask


# --------------------------------------------------------------------------- #
# setup
# --------------------------------------------------------------------------- #

_ENTRY = re.compile(
    r"^([ \t]*)(\w+)\s*=\s*(FastAPI|Flask|Starlette|Quart|Sanic|Celery)\(", re.MULTILINE
)


def setup(
    write: bool = typer.Option(False, "--write", "-y", help="Change the file without asking."),
    name: str = typer.Option("", "--name", help="Name of the program (default: the folder)."),
) -> None:
    """Set up monitoring for this project in one step.

    Finds where the program starts, shows the two lines that belong there, and puts them in when
    you agree. Then [cyan]loglens serve[/cyan] and [cyan]loglens grafana[/cyan] show what happens.
    """
    from loglens.infrastructure.git_info import git
    from loglens.infrastructure.git_info import root as git_root

    root = git_root(os.getcwd()) or os.getcwd()
    name = name or Path(root).name
    listed = (git(root, "ls-files", "-co", "--exclude-standard") or "").splitlines()
    python = [
        f
        for f in listed
        if f.endswith(".py") and not re.search(r"(?:^|/)(?:tests?|docs?|examples?)/|test_", f)
    ]
    found = None
    for file in sorted(python, key=lambda f: (f.count("/"), f))[:2_000]:
        try:
            text = Path(root, file).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        if "loglens.init(" in text:
            ui.out.print(f"[green]✓[/green] {escape(file)} calls loglens.init() already.")
            _next_steps()
            return
        m = _ENTRY.search(text)
        if m and found is None and not m[1]:
            found = (file, text, m)
        if Path(file).name == "manage.py" and "DJANGO_SETTINGS_MODULE" in text:
            _django(name)
            return
    if found is None:
        if "package.json" in listed:
            ui.out.print(
                "This looks like a JavaScript project. Copy the SDK next to your code and start it first:"
            )
            ui.out.print(
                f'  loglens setup-js > loglens.js\n  const loglens = require("./loglens.js");\n  loglens.init({{ url: process.env.LOGLENS_URL, token: process.env.LOGLENS_TOKEN, app: "{name}" }});',
                markup=False,
            )
        else:
            ui.out.print("Put this where your program starts:")
            ui.out.print(f'  import loglens\n  loglens.init("{name}")', markup=False)
        _next_steps()
        return
    file, text, m = found
    changed = _with_init(text, m, name)
    import difflib

    ui.out.print(f"[bold]{escape(file)}[/bold]")
    diff = difflib.unified_diff(text.splitlines(), changed.splitlines(), lineterm="", n=2)
    ui.patch("\n".join(list(diff)[2:]))
    if not ui.confirm("Put these lines in?", write):
        raise typer.Exit(1)
    Path(root, file).write_text(changed, encoding="utf-8")
    ui.out.print(
        "[green]✓[/green] Done. Errors, requests and log lines of this program are watched from the next start on."
    )
    _next_steps()


def _with_init(text: str, m: re.Match, name: str) -> str:
    """The text with the import, and the call after the statement that makes the app."""
    import ast

    tree = ast.parse(text)
    made = next(
        n
        for n in tree.body
        if isinstance(n, ast.Assign) and n.lineno == text[: m.start()].count("\n") + 1
    )
    given = "" if m[3] in ("Celery", "Sanic") else f", app={m[2]}"
    lines = text.splitlines(keepends=True)
    end = made.end_lineno or made.lineno
    if lines and not lines[end - 1].endswith("\n"):
        lines[end - 1] += "\n"
    lines.insert(end, f"loglens.init({json.dumps(name)}{given})\n")
    imports = [
        n
        for n in tree.body
        if isinstance(n, (ast.Import, ast.ImportFrom)) and n.lineno < made.lineno
    ]
    at = (imports[-1].end_lineno or 0) if imports else 0
    lines.insert(at, "import loglens\n" if imports else "import loglens\n\n")
    return "".join(lines)


def _django(name: str) -> None:
    ui.out.print("This is a Django project. Put this at the end of settings.py:")
    ui.out.print(
        f'  import loglens\n  loglens.init("{name}")\n  MIDDLEWARE.insert(0, "loglens.django")',
        markup=False,
    )
    _next_steps()


def _next_steps() -> None:
    ui.out.print("\n[bold]Then[/bold]")
    ui.out.print("  loglens errors          what went wrong, with the line that caused it\n"
                 "  loglens serve           metrics for Grafana, errors of other programs\n"
                 "  loglens grafana         a ready dashboard", markup=False)  # fmt: skip


def setup_js() -> None:
    """Print the JavaScript SDK, to save it in your project."""
    from importlib.resources import files

    sys.stdout.write((files("loglens") / "assets" / "loglens.js").read_text(encoding="utf-8"))


def lsp(stdio: bool = typer.Option(True, "--stdio", hidden=True)) -> None:
    """LogLens inside your editor: real errors and review findings at the line itself.

    For editors, not for people. VS Code: install the extension "LogLens". Others: docs/EDITOR.md.
    """
    from loglens.interface.lsp import main

    raise typer.Exit(main())


def register(app: typer.Typer) -> None:
    app.command(context_settings=dict(ui.PASS_THROUGH), rich_help_panel=ui.EVERYDAY)(dev)
    app.command(rich_help_panel=ui.EVERYDAY)(setup)
    app.command("setup-js", hidden=True)(setup_js)
    app.command(rich_help_panel=ui.EVERYDAY)(lsp)
    app.add_typer(ship_app, name="ship", rich_help_panel=ui.PROJECT)
