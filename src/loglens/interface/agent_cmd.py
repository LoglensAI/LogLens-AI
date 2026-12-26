"""``loglens logs`` (search) and ``loglens agent`` (the server in the background)."""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import typer
from rich.text import Text
from typer.core import TyperCommand

from loglens import _me, _net, _policy, _vault
from loglens.interface import ui

_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86_400, "w": 604_800}
_STYLE = {"fatal": "bold red", "error": "red", "warn": "yellow", "debug": "dim"}


def _moment(text: str) -> float:
    """``30m`` ago, or a time such as 2026-01-31 or 2026-01-31T10:00."""
    m = re.fullmatch(r"(\d+(?:\.\d+)?)([smhdw])", text.strip())
    if m:
        return time.time() - float(m[1]) * _UNITS[m[2]]
    from loglens.detection.timeutil import epoch

    found = epoch(text if len(text) > 10 else f"{text} 00:00")
    if found is None:
        ui.stop(f"{text!r} is not a time. Use 30m, 2h, 7d or 2026-01-31T10:00.", 2)
    return found


def _size(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1000 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1000
    return ""


class _Source:
    """The store on this computer, or the server in LOGLENS_URL."""

    def __init__(self) -> None:
        self.servers = _net.Servers(os.environ.get("LOGLENS_URL", ""))
        if not self.url:
            from loglens.infrastructure.log_store import LogStore

            self.store = LogStore()

    @property
    def url(self) -> str:
        return str(self.servers)

    def _ask(self, path: str, **args: Any) -> dict[str, Any]:
        headers = {}
        if os.environ.get("LOGLENS_TOKEN"):
            headers["Authorization"] = f"Bearer {os.environ['LOGLENS_TOKEN']}"

        def request(url: str) -> urllib.request.Request:
            return urllib.request.Request(f"{url}{path}?{urlencode(args)}", headers=headers)

        try:
            with self.servers.ask(request, timeout=60) as answer:
                return json.loads(answer.read())
        except urllib.error.HTTPError as exc:
            try:
                why = json.loads(exc.read())["error"]
            except (ValueError, KeyError):
                why = "the token is wrong or missing (LOGLENS_TOKEN)" if exc.code == 401 else exc
            ui.stop(f"{self.url}: {why}")
        except (OSError, ValueError, _policy.PolicyError) as exc:
            ui.stop(f"{self.url}: {exc}")

    def search(self, q: str, app: str, since: float, until: float, limit: int) -> list[Any]:
        from loglens.infrastructure.log_store import Line

        if self.url:
            found = self._ask("/v1/search", q=q, app=app, since=since, until=until, limit=limit)
            return [Line(*row) for row in found["lines"]]
        return self.store.search(q, app or None, since=since, until=until, limit=limit)

    def count(self, q: str, app: str, since: float, until: float) -> int:
        if self.url:
            return self._ask("/v1/count", q=q, app=app, since=since, until=until)["count"]
        return sum(self.store.count(q, app or None, since=since, until=until).values())

    def stats(self) -> list[dict]:
        return self._ask("/v1/apps")["apps"] if self.url else self.store.stats()


NOT = "not:\0"  # what a word with a minus is called until the options are read


class LogsCommand(TyperCommand):
    """``-retry`` is a word that must not be there, and not the options -r -e -t -r -y."""

    def parse_args(self, ctx: Any, args: list[str]) -> list[str]:
        out, words = [], True
        for a in args:
            words &= a != "--"
            is_word = a[:1] == "-" and a[1:2] not in ("", "-") and len(a) > 2
            if words and is_word and not re.fullmatch(r"-n\d+|-[fc]{2,}", a):
                a = NOT + a[1:]
            out.append(a)
        return super().parse_args(ctx, out)


def logs(
    query: list[str] = typer.Argument(
        None, help='Words that must be in the line. "-word" must not.'
    ),  # fmt: skip
    app: str = typer.Option("", "--app", "-a", help="Only of this program."),
    since: str = typer.Option("", "--since", "-s", help="From here on: 30m, 2h, 7d, or a time."),
    until: str = typer.Option("", "--until", help="Up to here."),
    level: str = typer.Option(
        "", "--level", "-l", help="Only these: fatal, error, warn, info, debug."
    ),  # fmt: skip
    limit: int = typer.Option(
        50, "--limit", "-n", min=1, max=10_000, help="At most so many lines."
    ),  # fmt: skip
    follow: bool = typer.Option(False, "--follow", "-f", help="Go on with new lines as they come."),
    count: bool = typer.Option(False, "--count", "-c", help="Only the number of lines."),
    apps: bool = typer.Option(False, "--apps", help="List the programs and what they take up."),
    as_json: bool = typer.Option(False, "--json", help="One JSON object per line."),
) -> None:
    """Search the logs that LogLens keeps.

    All words must fit, upper and lower case are the same. "two words" stay together,
    /a.*b/ is a regular expression. Reads the server in LOGLENS_URL if that is set.

    Example: [cyan]loglens logs timeout -retry --level error --since 2h[/cyan]
    """
    source = _Source()
    if apps:
        _show_apps(source.stats(), as_json)
        return
    words = []
    for w in query or []:
        sign, w = ("-", w[len(NOT) :]) if w.startswith(NOT) else ("", w)
        words.append(sign + (w if re.fullmatch(r'\S+|".*"|/.*/', w) else f'"{w}"'))
    q = " ".join([*words, *([f"level:{level}"] if level else [])])
    start, end = _moment(since) if since else 0.0, _moment(until) if until else 0.0
    try:
        if count:
            n = source.count(q, app, start, end)
            print(json.dumps({"count": n}) if as_json else f"{n:,}")
            return
        found = source.search(q, app, start, end, limit)
    except ValueError as exc:
        ui.stop(str(exc), 2)
    for line in found:
        _show(line, as_json, with_app=not app)
    if not found and not follow:
        if not as_json:
            some = source.stats()
            ui.err.print(
                "Nothing fits." if some else "No logs are kept yet. Start: loglens agent start",
                markup=False,
            )
        raise typer.Exit(1)
    if not follow:
        if len(found) == limit and not as_json:
            ui.err.print(f"[dim]The newest {limit}. More: -n {limit * 10}[/dim]")
        return
    newest = max((x.time for x in found), default=time.time())
    seen = {(x.time, x.app, x.text) for x in found if x.time >= newest - 1}
    try:
        while True:
            time.sleep(1)
            fresh = [x for x in source.search(q, app, newest - 1, 0.0, 10_000) if (x.time, x.app, x.text) not in seen]  # fmt: skip
            for line in fresh:
                _show(line, as_json, with_app=not app)
            newest = max([newest, *(x.time for x in fresh)])
            seen = {k for k in seen if k[0] >= newest - 1} | {(x.time, x.app, x.text) for x in fresh}  # fmt: skip
    except KeyboardInterrupt:
        return


def _show(line: Any, as_json: bool, with_app: bool) -> None:
    if as_json:
        print(json.dumps({"time": line.time, "app": line.app, "level": line.level, "text": line.text}))  # fmt: skip
        return
    stamp = time.strftime("%m-%d %H:%M:%S", time.localtime(line.time))
    row = Text(f"{stamp} ", style="dim")
    if with_app:
        row.append(f"{line.app} ", style="cyan")
    text = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", line.text)  # no control codes of others
    row.append(text, style=_STYLE.get(line.level, ""))
    ui.out.print(row, soft_wrap=True)


def _show_apps(rows: list[dict], as_json: bool) -> None:
    if as_json:
        print(json.dumps(rows))
        return
    if not rows:
        ui.out.print("No logs are kept yet. Start: loglens agent start")
        return
    for r in sorted(rows, key=lambda r: -r["raw"]):
        errors = r["levels"][1] + r["levels"][2]
        ui.out.print(
            f"[cyan]{r['app'][:28]:28}[/cyan] {r['lines']:>12,} lines  {_size(r['raw']):>9} kept in "
            f"{_size(r['stored']):>8}" + (f"  [red]{errors:,} errors[/red]" if errors else "")
        )


# --------------------------------------------------------------------------- #
# agent
# --------------------------------------------------------------------------- #

agent_app = typer.Typer(
    help="Watch logs in the background: files, containers, the system. No terminal stays open.",
    no_args_is_help=True,
    add_completion=False,
)
_SETTINGS = {"allow_extra_args": True, "ignore_unknown_options": True}
_NAME = "loglens-agent"


def _state() -> Path:
    return _vault.home() / "agent.json"


def _command(args: list[str]) -> list[str]:
    return _me.command("serve", *args)


def _load() -> dict[str, Any]:
    try:
        return json.loads(_state().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _alive(pid: int) -> bool:
    if not pid:
        return False
    if os.name == "nt":
        found = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True, stdin=subprocess.DEVNULL)  # fmt: skip
        return str(pid) in found.stdout
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    try:  # another program may have got the number since
        return b"loglens" in Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return True


def _check(args: list[str]) -> None:
    """Say what is wrong now, and not in a log file that nobody reads."""
    from typer.testing import CliRunner

    from loglens.interface.serve_cmd import serve

    probe = typer.Typer()

    @probe.command()
    def _nothing() -> None: ...

    probe.command("serve")(serve)
    result = CliRunner().invoke(probe, ["serve", *args, "--help"])
    if result.exit_code:
        plain = re.sub(r"\x1b\[[\d;]*m", "", result.output)
        said = " ".join(re.sub(r"[╭╮╰╯│─]", " ", plain.partition("Error")[2]).split())
        ui.stop(said or plain[-300:], 2)
    if not any(a in ("--docker", "--kubernetes", "--journal", "--log", "--scrape") or a.startswith("--log=") for a in args):  # fmt: skip
        ui.out.print(
            "[dim]Nothing is followed; programs have to send their logs. Add --log FILE, --docker "
            "or --journal.[/dim]"
        )


@agent_app.command(context_settings=_SETTINGS)
def start(ctx: typer.Context) -> None:
    """Start in the background. Takes every option of `loglens serve`.

    Example: [cyan]loglens agent start --docker --alert[/cyan]
    """
    now = _load()
    if _alive(now.get("pid", 0)):
        ui.stop(f"It runs already (process {now['pid']}). `loglens agent stop` ends it.")
    _check(ctx.args)
    home = _vault.private_dir(_vault.home())
    out = Path(home) / "agent.log"
    if out.exists() and out.stat().st_size > 5_000_000:
        out.replace(out.with_suffix(".log.1"))
    how: dict[str, Any] = (
        {"creationflags": 0x00000008 | 0x00000200} if os.name == "nt" else {"start_new_session": True}
    )  # fmt: skip
    with open(out, "ab") as fh:
        begin = fh.tell()
        p = subprocess.Popen(
            _command(ctx.args), stdin=subprocess.DEVNULL, stdout=fh, stderr=fh, **how
        )
    for _ in range(100):
        time.sleep(0.1)
        said = out.read_bytes()[begin:].decode("utf-8", "replace")
        if p.poll() is not None:
            ui.stop(said.strip()[-600:] or "It ended at once.")
        if "LogLens listens" in said or "Sending to" in said:
            break
    _vault.write_private(_state(), json.dumps({"pid": p.pid, "args": ctx.args, "since": time.time()}).encode())  # fmt: skip
    ui.out.print(f"[green]Running in the background.[/green] {said.strip().splitlines()[-1]}")
    ui.out.print("Search: [cyan]loglens logs[/cyan]   Look after it: [cyan]loglens agent status[/cyan]")  # fmt: skip


def running() -> bool:
    return _alive(_load().get("pid", 0)) or _service_runs()


@agent_app.command()
def stop() -> None:
    """Stop it. What was read is kept, and it goes on from there next time."""
    now = _load()
    pid = now.get("pid", 0)
    if not _alive(pid):
        ui.out.print("It does not run.")
        return
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True, stdin=subprocess.DEVNULL)  # fmt: skip
    else:
        os.kill(pid, signal.SIGTERM)
        for _ in range(250):
            if not _alive(pid):
                break
            time.sleep(0.1)
        else:
            os.kill(pid, signal.SIGKILL)
    _vault.write_private(_state(), json.dumps({**now, "pid": 0}).encode())
    ui.out.print("Stopped.")


@agent_app.command()
def status(as_json: bool = typer.Option(False, "--json", help="Print as JSON.")) -> None:
    """Does it run, what does it follow, and how much has it got? Exits 1 if it does not run."""
    now = _load()
    runs = running()
    rows = _Source().stats()
    if as_json:
        print(json.dumps({"running": runs, "args": now.get("args", []), "apps": rows}))
        raise typer.Exit(0 if runs else 1)
    if runs:
        ui.out.print(f"[green]Running[/green]  loglens serve {' '.join(now.get('args', []))}")
    else:
        ui.out.print("[yellow]Not running.[/yellow] Start: loglens agent start --docker")
        problem = _vault.home() / "agent.log"
        last = problem.read_text(errors="replace").strip().splitlines()[-1:] if problem.exists() else []  # fmt: skip
        if last and now.get("pid"):
            ui.out.print(f"[dim]Last said: {last[0][:200]}[/dim]")
    if rows or "--to" not in now.get("args", []):
        _show_apps(rows, False)
    raise typer.Exit(0 if runs else 1)


def _unit(args: list[str]) -> str:
    from shlex import quote

    line = " ".join(quote(a).replace("%", "%%") for a in _command(args))
    return (
        "[Unit]\nDescription=LogLens agent\nAfter=network-online.target\n\n[Service]\n"
        f"ExecStart={line}\nEnvironmentFile=-%h/.loglens/agent.env\nRestart=always\nRestartSec=5\n"
        "NoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=full\nMemoryMax=1G\n\n"
        "[Install]\nWantedBy=default.target\n"
    )


def _plist(args: list[str]) -> str:
    from xml.sax.saxutils import escape

    words = "".join(f"<string>{escape(a)}</string>" for a in _command(args))
    log = escape(str(_vault.home() / "agent.log"))
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict>'
        f"<key>Label</key><string>ai.loglens.agent</string><key>ProgramArguments</key><array>{words}</array>"
        "<key>RunAtLoad</key><true/><key>KeepAlive</key><true/>"
        f"<key>StandardOutPath</key><string>{log}</string><key>StandardErrorPath</key><string>{log}</string>"
        "</dict></plist>\n"
    )


def _service_file() -> Path:
    if sys.platform == "darwin":
        return Path.home() / "Library/LaunchAgents/ai.loglens.agent.plist"
    return Path.home() / f".config/systemd/user/{_NAME}.service"


def _service_runs() -> bool:
    if sys.platform.startswith("linux") and shutil.which("systemctl") and _service_file().exists():
        done = subprocess.run(["systemctl", "--user", "is-active", "-q", _NAME], stdin=subprocess.DEVNULL, capture_output=True)  # fmt: skip
        return done.returncode == 0
    return False


def _run(*command: str) -> None:
    done = subprocess.run(command, capture_output=True, text=True, stdin=subprocess.DEVNULL)
    if done.returncode:
        ui.stop(f"{' '.join(command[:4])}: {(done.stderr or done.stdout).strip()[-300:]}")


@agent_app.command(context_settings=_SETTINGS)
def install(
    ctx: typer.Context,
    show: bool = typer.Option(False, "--show", help="Only print the service file."),
) -> None:
    """Start with the computer, as a service of your user (systemd, launchd, Task Scheduler).

    Settings such as LOGLENS_SLACK_WEBHOOK go into ~/.loglens/agent.env (Linux).

    Example: [cyan]loglens agent install --docker --alert[/cyan]
    """
    _check(ctx.args)
    if os.name == "nt":
        line = subprocess.list2cmdline(_command(ctx.args))
        if show:
            print(line)
            return
        _run("schtasks", "/Create", "/F", "/SC", "ONLOGON", "/TN", _NAME, "/TR", line)
        _run("schtasks", "/Run", "/TN", _NAME)
    else:
        text = _plist(ctx.args) if sys.platform == "darwin" else _unit(ctx.args)
        if show:
            print(text, end="")
            return
        path = _service_file()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        if sys.platform == "darwin":
            subprocess.run(["launchctl", "unload", str(path)], capture_output=True)
            _run("launchctl", "load", "-w", str(path))
        else:
            if shutil.which("systemctl") is None:
                ui.stop("There is no systemd here. Use `loglens agent start`, or a container.")
            _run("systemctl", "--user", "daemon-reload")
            _run("systemctl", "--user", "enable", "--now", _NAME)
    _vault.private_dir(_vault.home())
    _vault.write_private(_state(), json.dumps({"pid": 0, "args": ctx.args}).encode())
    ui.out.print("[green]Installed.[/green] It runs now and after every start of the computer.")
    if sys.platform.startswith("linux"):
        ui.out.print("[dim]To run also while nobody is logged in: loginctl enable-linger[/dim]")


@agent_app.command()
def uninstall() -> None:
    """Remove the service. The kept logs stay."""
    if os.name == "nt":
        _run("schtasks", "/Delete", "/F", "/TN", _NAME)
    else:
        path = _service_file()
        if not path.exists():
            ui.out.print("It is not installed.")
            return
        if sys.platform == "darwin":
            _run("launchctl", "unload", "-w", str(path))
        else:
            _run("systemctl", "--user", "disable", "--now", _NAME)
        path.unlink()
    ui.out.print("Removed.")


@agent_app.command("test-alert")
def test_alert() -> None:
    """Send a test message to every channel that is set up."""
    from loglens.domain.models import Anomaly
    from loglens.infrastructure.alerts import alerters_from_env

    try:
        channels = alerters_from_env()
    except ValueError as exc:
        ui.stop(str(exc), 2)
    if not channels:
        ui.stop("No channel is set up. For example: export LOGLENS_SLACK_WEBHOOK=https://...", 2)
    bad = 0
    test = Anomaly(level="INFO", score=0.0, message="This is a test. Alerts of LogLens arrive here.", service="loglens")  # fmt: skip
    for channel in channels:
        try:
            channel.send("LogLens", test, None)
            ui.out.print(f"[green]✓[/green] {channel.name}")
        except Exception as exc:  # noqa: BLE001 — say what is wrong with each
            bad += 1
            ui.out.print(f"[red]✗[/red] {channel.name}: {str(exc)[:200]}", markup=True)
    raise typer.Exit(1 if bad else 0)


def register(app: typer.Typer) -> None:
    app.command(rich_help_panel=ui.COMPUTER, cls=LogsCommand)(logs)
    app.add_typer(agent_app, name="agent", rich_help_panel=ui.COMPUTER)
