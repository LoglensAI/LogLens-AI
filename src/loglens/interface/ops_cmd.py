"""``loglens flow`` and ``autopilot``."""

from __future__ import annotations

import json
import subprocess
import threading
import time
from pathlib import Path

import typer
from rich.markup import escape

from loglens import _policy
from loglens.interface import ui


def flow(
    path: str = typer.Argument("", help="The job: a TOML file with [[step]] entries."),
    resume: bool = typer.Option(False, "--resume", help="Go on where the last run stopped."),
    plan: bool = typer.Option(False, "--plan", help="Show the steps and stop."),
    example: bool = typer.Option(False, "--example", help="Print an example job."),
    alert: bool = typer.Option(
        False, "--alert", help="Tell Slack, Teams or email (.env) if it fails."
    ),
    as_json: bool = typer.Option(False, "--json", help="Print the result as JSON."),
) -> None:
    """Run a job of many steps that looks after itself.

    Passing faults such as a timeout or a rate limit are tried again, later each time.
    Faults with a repair you approved in the file are repaired. Real errors stop the job at
    once instead of being tried ten times, and `--resume` goes on from there.

    Example: [cyan]loglens flow nightly.toml[/cyan]
    """
    from loglens.application.flow import EXAMPLE, Report, Runner, load_job
    from loglens.application.settings import SettingsError

    if example:
        print(EXAMPLE)
        return
    if not path:
        ui.stop("Give a job file. `loglens flow --example` prints one.", 2)
    try:
        job = load_job(path)
    except SettingsError as exc:
        ui.stop(str(exc), 2)
    if plan:
        for step in job.steps:
            after = f"  [dim]after {escape(', '.join(step.needs))}[/dim]" if step.needs else ""
            ui.out.print(f"[bold]{escape(step.name)}[/bold]{after}\n  {escape(step.run)}")
        return
    marks = {
        "start": "[cyan]>[/cyan]", "done": "[green]✓[/green]", "earlier": "[green]=[/green]",
        "retry": "[yellow]…[/yellow]", "repair": "[yellow]+[/yellow]", "failed": "[red]✗[/red]",
    }  # fmt: skip
    lock = threading.Lock()

    def say(kind: str, step, text: str) -> None:
        words = {"earlier": "finished in the last run", "repair": f"repairing: {text}"}.get(
            kind, text
        )
        with lock:
            ui.err.print(f"{marks[kind]} {escape(step.name)}  [dim]{escape(words)}[/dim]")

    runner = Runner(job, say=say)
    report: Report = runner.run(resume)
    failed = [d for d in report.results.values() if d.status == "failed"]
    if as_json:
        print(json.dumps({"job": job.name, "ok": report.ok, "seconds": round(report.seconds, 1), "steps": [
            {"name": d.step.name, "status": d.status, "exit_code": d.code, "tries": d.tries,
             "seconds": round(d.seconds, 1), "error": d.error if d.status == "failed" else "",
             "reason": d.reason, "repaired_with": d.repaired}
            for d in report.results.values()]}))  # fmt: skip
    else:
        for d in failed:
            ui.out.print(f"\n[bold red]{escape(d.step.name)}[/bold red]: {escape(d.error)}")
            ui.out.print(f"  {escape(d.reason)}. Full output: {escape(str(runner.log_of(d.step)))}")
        if report.ok:
            ui.out.print(
                f"\n[bold green]{escape(job.name)}: done[/bold green] [dim]{report.seconds:.0f}s[/dim]"
            )
        else:
            ui.out.print(f"\nAfter fixing it: [cyan]loglens flow {escape(path)} --resume[/cyan]")
    if alert and not report.ok:
        first = failed[0] if failed else None
        text = f"Job {job.name} failed" + (
            f" at '{first.step.name}': {first.error}" if first else ""
        )
        _alert(job.name, text)
    raise typer.Exit(0 if report.ok else 1)


def _alert(app_name: str, text: str) -> None:
    from loglens.domain.models import Anomaly
    from loglens.infrastructure.alerts import AlertDispatcher, alerters_from_env

    found = alerters_from_env()
    if not found:
        ui.err.print(
            "[yellow]--alert needs a Slack, Teams or email setting. See the docs.[/yellow]"
        )
        return
    AlertDispatcher(found, app=app_name).dispatch(Anomaly("CRITICAL", 1.0, text, app_name))


def autopilot(
    path: str = typer.Argument("", help="The rules: a TOML file with [[rule]] entries."),
    live: bool = typer.Option(
        False, "--live", help="Really act. Without it, actions are only shown."
    ),
    replay_file: str = typer.Option(
        "", "--replay", help="Show what the rules would have done on this log."
    ),
    allow: str = typer.Option(
        "", "--allow-again", help="Switch a rule on again after you looked at it."
    ),
    example: bool = typer.Option(False, "--example", help="Print example rules."),
    alert: bool = typer.Option(False, "--alert", help="Also tell Slack, Teams or email (.env)."),
) -> None:
    """Let approved fixes run by themselves, within limits.

    A rule says what to look for in a log, what to do, and how to check that it helped.
    First try rules on old logs with --replay, then watch what they would do, then use
    --live. A rule whose action does not help switches itself off and calls for a person.
    """
    from loglens.application.autopilot import EXAMPLE, Event, Pilot, load_rules
    from loglens.application.settings import SettingsError

    if example:
        print(EXAMPLE)
        return
    if not path:
        ui.stop("Give a rules file. `loglens autopilot --example` prints one.", 2)
    try:
        rules = load_rules(path)
    except SettingsError as exc:
        ui.stop(str(exc), 2)
    if replay_file:
        _replay(rules, replay_file)
        return
    words = {
        "would": ("cyan", "would do: {do}"), "acting": ("bold yellow", "doing: {do}"),
        "fixed": ("bold green", "it helped"), "not-fixed": ("bold red", "it did not help; the rule is off now"),
        "rolled-back": ("yellow", "rolled back"), "held-back": ("dim", "held back"), "off": ("dim", "is off"),
    }  # fmt: skip
    lock = threading.Lock()

    def tell(event: Event) -> None:
        style, text = words[event.kind]
        text = text.format(do=event.rule.do) if "{do}" in text else text
        with lock:
            ui.out.print(f"[dim]{time.strftime('%H:%M:%S')}[/dim] [{style}]{escape(event.rule.name)}: {escape(text)}[/{style}]")  # fmt: skip
            if event.text:
                ui.out.print(f"         [dim]{escape(event.text)}[/dim]")
        if alert and event.kind in ("fixed", "not-fixed"):
            _alert("autopilot", f"{event.rule.name}: {text}. {event.text}")

    if live and not _policy.load().autopilot_live:
        ui.stop("The policy of this machine only lets autopilot watch. Leave out --live.", 2)
    pilot = Pilot(rules, live=live, tell=tell)
    if allow:
        if allow not in pilot.states:
            ui.stop(f"No rule named '{allow}'.", 2)
        pilot.allow_again(allow)
        ui.out.print(f"'{escape(allow)}' is on again.")
        return
    off = [name for name, state in pilot.states.items() if state.off]
    mode = (
        "[bold red]LIVE[/bold red]: actions are really run"
        if live
        else "showing only; add --live to act"
    )
    ui.out.print(
        f"Watching with {len(rules)} rule{'s' if len(rules) != 1 else ''}, {mode}. Stop with Ctrl-C."
    )
    for name in off:
        ui.out.print(
            f"[yellow]'{escape(name)}' is off. After checking: --allow-again '{escape(name)}'[/yellow]"
        )
    base = Path(path).resolve().parent
    threads = [threading.Thread(target=_follow, args=(pilot, r, base), daemon=True) for r in rules]
    for thread in threads:
        thread.start()
    while any(t.is_alive() for t in threads):
        time.sleep(0.2)
    ui.stop("Every source has ended.")


def _follow(pilot, rule, base: Path) -> None:
    if rule.source.startswith("cmd:"):
        command = rule.source[4:].strip()
        with subprocess.Popen(
            command,
            shell=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        ) as proc:
            assert proc.stdout is not None
            for raw in proc.stdout:
                pilot.see(rule, raw.decode("utf-8", "replace").rstrip("\n"))
        return
    path, position, inode = base / rule.source, None, None
    rest = b""
    while True:
        try:
            info = path.stat()
            if position is None:
                position, inode = info.st_size, info.st_ino  # only what is new from now on
            elif info.st_size < position or info.st_ino != inode:
                position, inode, rest = 0, info.st_ino, b""  # rotated
            if info.st_size > position:
                with open(path, "rb") as fh:
                    fh.seek(position)
                    data = fh.read(8_000_000)
                position += len(data)
                *lines, rest = (rest + data).split(b"\n")
                for raw in lines:
                    pilot.see(rule, raw.decode("utf-8", "replace"))
                continue
        except FileNotFoundError:
            position = position or 0
        time.sleep(0.5)


def _replay(rules, path: str) -> None:
    from loglens.application.autopilot import replay
    from loglens.detection.templates import parse_timestamp

    lines, last = [], None
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                last = parse_timestamp(line[:80]) or last
                if last is not None:
                    lines.append((last, line.rstrip("\n")))
    except OSError as exc:
        ui.stop(f"{path}: {exc.strerror}")
    if not lines:
        ui.stop("No lines with a readable date and time were found.")
    days = max((lines[-1][0] - lines[0][0]) / 86400, 0.01)
    ui.out.print(f"{len(lines):,} lines over {days:.1f} days. Nothing was run.\n")
    for name, events in replay(rules, lines).items():
        would = sum(e.kind == "would" for e in events)
        held = sum(e.kind == "held-back" for e in events)
        ui.out.print(
            f"[bold]{escape(name)}[/bold]: would have acted {would} times, held back {held} times"
        )
        for event in [e for e in events if e.kind == "would"][:3]:
            ui.out.print(f"  [dim]{escape(event.text)}[/dim]")


def register(app: typer.Typer) -> None:
    for command in (flow, autopilot):
        app.command(rich_help_panel=ui.AUTOMATION)(command)
