"""``loglens live`` and ``loglens load``: an application while you work on it."""

from __future__ import annotations

import json
import os
import re
import shlex
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import IO, Any

import typer
from rich.markup import escape

from loglens.interface import ui
from loglens.interface.report import clean
from loglens.interface.run_cmd import _split

Json = dict[str, Any]
MOST_FOUND = 8 << 20  # bytes of errors that are kept while a program runs for days


class _Program:
    """A command that is started, read, and stopped together with everything it started."""

    def __init__(self, command: str, app: Any, folder: str):
        self.command, self.app, self.folder = command, app, folder
        try:
            words = shlex.split(command, posix=os.name != "nt") or [command]
        except ValueError:
            words = command.split() or [command]
        runs = re.fullmatch(
            r"(?:python[\d.]*|node|ruby|php|deno|bun)(?:\.exe)?", Path(words[0].strip('"')).name
        )
        script = next((w for w in words[1:] if not w.startswith("-")), "")
        self.name = Path(script).name if runs and script else command[:40]
        self.proc: subprocess.Popen | None = None
        self.wanted = True
        self._seen = 0

    def start(self) -> None:
        from loglens.interface.debug_cmd import debug_env

        self.found = os.path.join(self.folder, "found.jsonl")
        env = {**debug_env(self.found), "PYTHONUNBUFFERED": "1"}
        argv, shell = _split([self.command])
        kwargs: Json = {"start_new_session": True} if os.name == "posix" else {}
        try:
            self.proc = subprocess.Popen(
                argv[0] if shell else argv, shell=shell, env=env, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **kwargs,
            )  # fmt: skip
        except OSError as exc:
            self.app.tell("program", name=self.name, command=self.command, state="failed", code=127, text=f"{argv[0]}: {exc.strerror}")  # fmt: skip
            return
        self.app.tell("program", name=self.name, command=self.command, state="running", code=None, text="")  # fmt: skip
        self.app.changed("started", self.name)
        threading.Thread(target=self._read, args=(self.proc,), daemon=True).start()

    def _read(self, proc: subprocess.Popen[bytes]) -> None:
        assert proc.stdout is not None
        rest = b""
        while data := proc.stdout.read1(1 << 16):  # type: ignore[attr-defined]
            *lines, rest = (rest + data).split(b"\n")
            rest = rest[-(1 << 20) :]
            if lines:
                self.app.lines(self.name, [x.rstrip(b"\r").decode("utf-8", "replace") for x in lines])  # fmt: skip
        if rest:
            self.app.lines(self.name, [rest.decode("utf-8", "replace")])
        code = proc.wait()
        if proc is self.proc:
            self.app.tell("program", name=self.name, command=self.command, state="ended", code=code, text="")  # fmt: skip
            if self.wanted:
                self.app.changed("ended", self.name)

    def errors(self) -> list[Json]:
        """What the exceptions of a Python program say about where they come from."""
        try:
            with open(self.found, encoding="utf-8", errors="replace") as fh:
                fh.seek(self._seen)
                text = fh.read()
                end = text.rfind("\n") + 1
                self._seen += len(text[:end].encode("utf-8", "replace"))
                if self._seen > MOST_FOUND and self._seen >= os.path.getsize(self.found):
                    os.truncate(self.found, 0)
                    self._seen = 0
        except (OSError, AttributeError):
            return []
        out = []
        for line in text[:end].splitlines():
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
        return out

    def stop(self) -> None:
        self.wanted = False
        p = self.proc
        if p is None or p.poll() is not None:
            return
        try:
            if os.name == "posix":
                os.killpg(p.pid, signal.SIGTERM)
            else:
                subprocess.run(["taskkill", "/T", "/F", "/PID", str(p.pid)], capture_output=True, check=False)  # fmt: skip
            p.wait(5)
        except (OSError, subprocess.TimeoutExpired):
            if os.name == "posix":
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except OSError:
                    pass
            p.kill()


def _orders(source: IO[str], do: Any) -> None:
    """What an editor says while it runs, one JSON object per line. It ends when that ends."""
    for line in source:
        try:
            order = json.loads(line)
        except ValueError:
            continue
        if isinstance(order, dict):
            do(order)
    do({"do": "stop"})


def live(
    command: list[str] = typer.Argument(None, help='Start this and watch it, such as "npm run dev".'),
    log: list[str] = typer.Option([], "--log", help="Log file or pattern to follow, also as name=path. Repeat for more. Default: the *.log files of the project."),
    url: list[str] = typer.Option([], "--url", help="Web address that should answer, such as http://localhost:8000/health. Repeat for more."),
    docker: bool = typer.Option(True, "--docker/--no-docker", help="Also watch the containers of this computer."),
    for_: str = typer.Option("", "--for", help="Stop after this time: 90s, 10m or 2h."),
    as_json: bool = typer.Option(False, "--json", help="Every event as one JSON object per line, for editors and scripts."),
) -> None:  # fmt: skip
    """Watch your application while you change it: program, log files, containers, web addresses.

    Says when a new problem begins, which line of your code it names, and what you changed just
    before it. The VS Code extension shows the same as "Live".

    Example: [cyan]loglens live "npm run dev" --url http://localhost:3000[/cyan]
    """
    from loglens.application.containers import Containers
    from loglens.application.followers import FileFollower, Places
    from loglens.application.live_app import LiveApp, logs_in
    from loglens.interface import compare
    from loglens.interface.debug_cmd import remember

    for one in url:
        if not one.startswith(("http://", "https://")):
            ui.stop(f"{one} is not a web address. Write it as http://localhost:8000/", 2)
    left = compare.seconds(for_) if for_ else None
    writing, stop = threading.Lock(), threading.Event()
    root = os.getcwd()

    def tell(event: Json) -> None:
        with writing:
            if as_json:
                try:
                    sys.stdout.write(json.dumps(event, default=str) + "\n")
                    sys.stdout.flush()
                except (OSError, ValueError):
                    stop.set()
            else:
                _say(event)

    app = LiveApp(tell)
    urls = list(dict.fromkeys(url))
    with tempfile.TemporaryDirectory(prefix="loglens-live-", ignore_cleanup_errors=True) as folder:
        # Files in the state of other LogLens commands must not move on: this only looks.
        places = Places(Path(folder) / "places.json")
        files = FileFollower([_whole(x) for x in log] or logs_in(root), places)
        programs = [_Program(" ".join(command), app, folder)] if command else []

        def do(order: Json) -> None:
            what = order.get("do")
            if what == "stop":
                stop.set()
            elif what == "saved" and isinstance(order.get("file"), str):
                app.changed("saved", order["file"])
            elif what == "url" and str(order.get("url")).startswith(("http://", "https://")):
                if order["url"] not in urls:
                    urls.append(order["url"])
            elif what == "no url" and order.get("url") in urls:
                urls.remove(order["url"])
                app.checks.pop(order["url"], None)
            elif what == "log" and isinstance(order.get("path"), str):
                files.patterns.append(("", _whole(order["path"])))
                files._next_look = 0.0
            elif what in ("start", "restart") and isinstance(order.get("command"), str):
                for p in [p for p in programs if p.command == order["command"]]:
                    p.stop()
                    programs.remove(p)
                programs.append(_Program(order["command"], app, folder))
                programs[-1].start()
            elif what == "end":
                for p in programs:
                    if p.command == order.get("command"):
                        p.stop()

        tell({"type": "hello", "version": 1, "folder": root, "time": time.time()})
        for name in ("SIGTERM", "SIGINT"):
            signal.signal(getattr(signal, name), lambda *_: stop.set())
        for p in programs:
            p.start()
        if as_json and not sys.stdin.isatty():
            threading.Thread(target=_orders, args=(sys.stdin, do), daemon=True).start()

        def follow() -> None:
            while not stop.wait(0.3):
                try:
                    files.poll(app.take)
                except OSError as exc:
                    tell({"type": "note", "text": str(exc)})

        def containers() -> None:
            look = Containers()
            while not stop.is_set():
                app.look_at_containers(look)
                stop.wait(3 if not app._docker_away else 15)

        def container_logs() -> None:
            from loglens.application.followers import DockerFollower

            while app._containers is None and not stop.wait(0.5):
                pass
            DockerFollower(places).run(app.take, stop)

        def addresses() -> None:
            while not stop.is_set():
                for one in list(urls):
                    app.look_at(one)
                stop.wait(5)

        work = [follow, addresses, *([containers, container_logs] if docker else [])]
        for w in work:
            threading.Thread(target=w, daemon=True, name=w.__name__).start()
        end = time.monotonic() + left if left is not None else None
        try:
            while not stop.wait(1.0) and (end is None or time.monotonic() < end):
                app.tick()
                for p in programs:
                    kinds: dict[str, Json] = {}  # a thousand times the same error is one event
                    for d in p.errors():
                        kinds.setdefault(str(d.get("fingerprint") or d.get("error")), {**d, "count": 0})["count"] += 1  # fmt: skip
                    found = list(kinds.values())[-20:]
                    for d in found:
                        tell({"type": "error", "time": time.time(), "app": p.name, "after": app._before(p.name), "count": d["count"], "found": d})  # fmt: skip
                    if found:
                        remember(found, root)
                if not as_json and programs and all(p.proc is None or p.proc.poll() is not None for p in programs):  # fmt: skip
                    time.sleep(0.5)
                    app.tick()
                    break
        except KeyboardInterrupt:
            pass
        finally:
            stop.set()
            for p in programs:
                p.stop()
    if as_json:  # a thread waits for standard input, and Python cannot shut down around that
        with writing:
            try:
                sys.stdout.flush()
            except (OSError, ValueError):
                pass
            os._exit(0)


def _whole(pattern: str) -> str:
    name, eq, path = pattern.partition("=")
    if eq and "/" not in name and "\\" not in name:
        return f"{name}={os.path.abspath(os.path.expanduser(path))}"
    return os.path.abspath(os.path.expanduser(pattern))


def after(change: Json | None) -> str:
    if not change:
        return ""
    names = {"saved": "you saved {}", "started": "{} started", "ended": "{} ended", "restarted": "{} restarted"}  # fmt: skip
    name = os.path.basename(change["name"]) if change["what"] == "saved" else change["name"]
    said = names.get(change["what"], "{} changed").format(name)
    return f"{change['seconds']:.0f} s after {said}"


def _say(e: Json) -> None:
    kind, clock = e["type"], time.strftime("%H:%M:%S")
    if kind == "problem":
        color = "red" if e["level"] in ("ERROR", "CRITICAL", "FATAL") else "yellow"
        place = f"  [cyan]{escape(e['places'][-1]['file'])}:{e['places'][-1]['line']}[/cyan]" if e["places"] else ""  # fmt: skip
        ui.out.print(f"{clock}  [{color}]{escape(e['level'])}[/{color}]  {escape(e['app'])}  {escape(clean(e['text'][:300]))}{place}")  # fmt: skip
        for w in [*e["why"][:1], after(e.get("after"))]:
            if w:
                ui.out.print(f"          [dim]{escape(clean(w))}[/dim]")
    elif kind == "change":
        ui.out.print(f"{clock}  [dim]{escape(e['name'])} {escape(e['what'])}[/dim]")
    elif kind == "program" and e["state"] != "running":
        ui.out.print(f"{clock}  [bold]{escape(e['name'])}[/bold] {escape(e['text'] or 'ended with ' + str(e['code']))}")  # fmt: skip
    elif kind == "error":
        d = e["found"]
        at = d.get("cause") or d.get("broke") or {}
        if at:
            ui.out.print(f"{clock}  [red]{escape(clean(d.get('error', '')[:200]))}[/red]  caused at [cyan]{escape(at['file'])}:{at['line']}[/cyan]")  # fmt: skip


def load(
    url: str = typer.Argument(..., help="Address to ask, such as http://localhost:8000/"),
    users: int = typer.Option(10, "--users", "-u", min=1, max=2000, help="How many ask at the same time."),
    for_: str = typer.Option("10s", "--for", help="How long: 10s, 2m."),
    find_limit: bool = typer.Option(False, "--find-limit", help="More and more users, until it gets slow or fails."),
    most: int = typer.Option(512, "--most", min=1, max=2000, help="With --find-limit: stop at this many users."),
    method: str = typer.Option("GET", "--method", "-X", help="GET, POST, ..."),
    header: list[str] = typer.Option([], "--header", "-H", help='Such as "Authorization: Bearer x". Repeat for more.'),
    body: str = typer.Option("", "--body", help="Text to send, or @file."),
    max_p95: float = typer.Option(0, "--max-p95", min=0, help="Exit 1 if one of twenty requests waits longer than this, in ms."),
    max_failed: float = typer.Option(1.0, "--max-failed", min=0, max=100, help="Exit 1 if more than this percentage fails."),
    mine: bool = typer.Option(False, "--mine", help="Yes, I may put load on this address. Needed when it is not on this computer or in a private network."),
    as_json: bool = typer.Option(False, "--json", help="One JSON object per second and one at the end."),
) -> None:  # fmt: skip
    """How many users does your application take before it gets slow or fails?

    Compares with your last check of the same address. Only for applications that are yours.

    Example: [cyan]loglens load http://localhost:8000/ --users 50[/cyan]  or  [cyan]--find-limit[/cyan]
    """
    from loglens.application import load_check as check
    from loglens.interface import compare

    seconds = compare.seconds(for_)
    headers: dict[str, str] = {}
    for h in header:
        name, colon, value = h.partition(":")
        if not colon:
            ui.stop(f'--header {h!r}: write it as "Name: value".', 2)
        headers[name.strip()] = value.strip()
    data = Path(body[1:]).read_bytes() if body.startswith("@") else body.encode()
    plan = check.Plan(url, users, seconds, method, headers, data)
    if not mine and not check.is_near(url):
        ui.stop(
            f"{plan.host} is not on this computer or in a private network. Load on a server that "
            "is not yours is an attack. If you may do this, add --mine.",
            2,
        )

    def tell(event: Json) -> None:
        if as_json:
            print(json.dumps(event), flush=True)
        elif event["type"] == "second" and not find_limit:
            ui.err.print(f"[dim]{event['at']:>5.0f} s  {event['per_second']:>8,.0f} per second  p95 {event['p95']:>6.0f} ms  {event['failed']} failed[/dim]")  # fmt: skip
        elif event["type"] == "stage":
            ui.out.print(f"{event['users']:>5} users  {event['per_second']:>8,.0f} per second  half in {event['p50']:>5.0f} ms  p95 {event['p95']:>6.0f} ms  {event['failed_share']:.1%} failed")  # fmt: skip

    allowed = max_failed / 100
    if find_limit:
        plan.seconds = min(seconds, 5.0)
        found = check.find_limit(
            plan, max_p95=max_p95 or 1_000, max_failed=allowed, most=most, tell=tell
        )
        if as_json:
            print(json.dumps({"type": "limit", **found}))
        elif found["best"]:
            best = found["best"]
            ui.out.print(f"\n[bold]It takes about {best['per_second']:,.0f} requests per second[/bold] ({best['users']} users at once, p95 {best['p95']:.0f} ms).")  # fmt: skip
            ui.out.print(f"Then: {escape(found['why'])}.")
        else:
            ui.stop(f"It does not take one user: {found['why']}. {_problems(found['stages'][0])}")
        raise typer.Exit(0 if found["best"] else 1)

    earlier = check.before(plan)
    result = check.run(plan, tell)
    bad = []
    if not result["requests"] or result["failed_share"] > allowed:
        bad.append(f"{result['failed_share']:.1%} of the requests failed. {_problems(result)}")
    if max_p95 and result["p95"] > max_p95:
        bad.append(f"one of twenty waited over {result['p95']:.0f} ms, allowed are {max_p95:.0f}")
    slower = earlier and result["p95"] > 1.3 * earlier["p95"] and result["p95"] - earlier["p95"] > 5
    if not bad:
        check.keep(plan, result)
    if as_json:
        print(json.dumps({"type": "result", **result, "ok": not bad, "bad": bad, "before": earlier, "slower": bool(slower)}))  # fmt: skip
        raise typer.Exit(1 if bad else 0)
    ui.out.print(f"\n[bold]{result['per_second']:,.0f} requests per second[/bold] with {users} users, {result['requests']:,} in all.")  # fmt: skip
    if result["p50"]:
        ui.out.print(f"Half were answered in {result['p50']:.0f} ms, 95 of 100 in {result['p95']:.0f} ms, 99 in {result['p99']:.0f} ms.")  # fmt: skip
    if slower and earlier:
        ui.out.print(f"[yellow]Slower than last time:[/yellow] p95 was {earlier['p95']:.0f} ms.")
    if 39 <= result["p50"] <= 55 and result["p90"] - result["p50"] < 8:
        ui.out.print("Nearly every answer took 40 to 50 ms. That is typical of a server that sends an answer in two small pieces: set TCP_NODELAY, or send it in one.")  # fmt: skip
    for b in bad:
        ui.out.print(f"[red]✗[/red] {escape(b)}")
    if not bad:
        ui.out.print("[green]✓[/green] No problems.")
    raise typer.Exit(1 if bad else 0)


def _problems(result: Json) -> str:
    said = [f"{n}x {k}" for k, n in result["problems"].items()]
    said += [f"{n}x status {c}" for c, n in result["codes"].items() if int(c) >= 500 or c == "429"]
    return ", ".join(said)


def register(app: typer.Typer) -> None:
    app.command(rich_help_panel=ui.EVERYDAY)(live)
    app.command(rich_help_panel=ui.EVERYDAY)(load)
