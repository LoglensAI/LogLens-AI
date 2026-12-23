"""``loglens why``, ``guard``, ``wrapped`` and ``verdict``."""

from __future__ import annotations

import json
import time
from dataclasses import asdict
from pathlib import Path
from typing import TYPE_CHECKING

import typer
from rich.console import Console
from rich.markup import escape

if TYPE_CHECKING:
    from loglens.application.machine import Source
    from loglens.detection.firstsign import Event, Explanation, Sign

console = Console(highlight=False)
errors = Console(stderr=True, highlight=False)

_SOURCE_HELP = "A log file. Leave out to use this computer's own event log."
_EVENT_HELP = "With a log file: treat lines matching this text or pattern as the failure."
_HOURS_HELP = "How long before a crash to look (default: 6 hours, less for short files)."


def _stop(message: str, code: int = 1) -> None:
    errors.print(f"[bold red][LogLens][/bold red] {escape(message)}")
    raise typer.Exit(code)


def _load(
    path: str, *, days: int, hours: float, event: str, demo: bool, quiet: bool = False
) -> Source:
    import re

    from loglens.application import machine

    if demo:
        return machine.demo_source()
    if event and not path:
        _stop("--event needs a log file.", 2)
    if path:
        try:
            source = machine.log_file(path, hours, event)
        except re.error as exc:
            _stop(f"--event is not a valid pattern: {exc}", 2)
        except OSError as exc:
            _stop(f"{path}: {exc.strerror or exc}")
    elif quiet:
        source = machine.this_computer(days, hours)
    else:
        with errors.status("Reading this computer's event log (up to a few minutes)"):
            source = machine.this_computer(days, hours)
    if source.problem:
        _stop(source.problem)
    return source


def _span(seconds: float) -> str:
    seconds = max(0, round(seconds))
    if seconds < 90:
        return f"{seconds} s"
    minutes = round(seconds / 60)
    if minutes < 90:
        return f"{minutes} min"
    hours, rest = divmod(minutes, 60)
    return f"{hours} h {rest:02d} min" if rest else f"{hours} h"


def _length(source: Source) -> str:
    return f"{source.days:.0f} days" if source.days >= 2 else _span(source.days * 86400)


def _message(source: Source, event: Event | Sign) -> str:
    if source.windows:
        from loglens.infrastructure.machine_log import windows_message

        provider, _, code = event.key.rpartition(":")
        return windows_message(provider, code) or event.text or f"event {code}"
    return event.text


def _usual(sign: Sign) -> str:
    share = "never" if sign.normal == 0 else f"{sign.normal:.0%} of the time"
    if sign.strong:
        return f"before {sign.before} of {sign.crashes} of these crashes; on normal days: {share}"
    return f"on normal days: {share}"


def why(
    path: str = typer.Argument("", help=_SOURCE_HELP),
    event: str = typer.Option("", "--event", help=_EVENT_HELP),
    pick: int = typer.Option(1, "--pick", min=1, help="Which crash: 1 is the latest."),
    list_all: bool = typer.Option(False, "--list", help="List the crashes and stop."),
    days: int = typer.Option(90, "--days", min=1, max=366, help="How far back to read."),
    hours: float = typer.Option(0, "--hours", min=0, help=_HOURS_HELP),
    as_json: bool = typer.Option(False, "--json", help="Print the result as JSON."),
    demo: bool = typer.Option(False, "--demo", help="Show it on a made-up laptop."),
) -> None:
    """Why did it crash? Find the first unusual sign before it.

    Compares the hours before a crash with the normal days of the same computer or log,
    and shows what was different, oldest first.

    Example: [cyan]loglens why[/cyan]  or  [cyan]loglens why app.log --event "503 service"[/cyan]
    """
    source = _load(path, days=days, hours=hours, event=event, demo=demo, quiet=as_json)
    crashes = sorted(source.history.crashes, key=lambda c: -c.time)
    if not crashes:
        if as_json:
            print(json.dumps({"crashes": 0}))
            return
        console.print(
            f"No crashes in the {_length(source)} recorded by {escape(source.name)}. "
            + ("Name the failure with --event." if path and not event else "Good news.")
        )
        return
    if list_all:
        if as_json:
            print(json.dumps([{**asdict(c), "pick": i} for i, c in enumerate(crashes, 1)]))
            return
        for i, c in enumerate(crashes[:40], 1):
            console.print(f"{i:>3}  {source.clock(c.time)}  {escape(c.kind)}")
        if len(crashes) > 40:
            console.print(f"     and {len(crashes) - 40} older ones")
        return
    if pick > len(crashes):
        _stop(f"There are only {len(crashes)} crashes. See --list.", 2)
    found = source.history.explain(crashes[pick - 1])
    if as_json:
        print(json.dumps(_why_json(source, found, len(crashes))))
        return
    _show_why(source, found, len(crashes))


def _why_json(source: Source, found: Explanation, total: int) -> dict:
    return {
        "crashes": total,
        "crash": {"what": found.crash.kind, "time": source.clock(found.crash.time, "%Y-%m-%d %H:%M:%S")},
        "enough_history": found.enough_history,
        "signs": [
            {
                "source": e.source,
                "message": _message(source, e),
                "seconds_before": round(found.crash.time - e.time),
                "strong": s.strong,
                "before_crashes": s.before,
                "of_crashes": s.crashes,
                "share_of_normal_time": round(s.normal, 4),
            }
            for e, s in found.chain
        ],
    }  # fmt: skip


def _show_why(source: Source, found: Explanation, total: int) -> None:
    crash = found.crash
    console.print(f"\n[bold]{escape(crash.kind)}[/bold]   {source.clock(crash.time)}")
    more = f"{total} crashes found; see --list" if total > 1 else "the only crash found"
    console.print(f"[dim]{escape(source.name)}, {_length(source)} of history, {more}[/dim]\n")
    if not found.enough_history:
        console.print(
            "There is too little normal history to tell what is unusual. Try again when more days "
            "were recorded, or give a longer log."
        )
        return
    strong = [x for x in found.chain if x[1].strong]
    shown = strong or found.chain
    if not shown:
        console.print(
            f"Nothing unusual was logged in the {_span(source.history.width)} before it. "
            "It came without a warning in this log."
        )
        return
    for i, (event, sign) in enumerate(shown[:8]):
        label = "First sign" if i == 0 else "Then"
        color = "bold yellow" if i == 0 else "yellow"
        ahead = _span(crash.time - event.time)
        console.print(f"[{color}]{label}: {ahead} before[/{color}]   {escape(event.source)}")
        console.print(f"  {escape(_message(source, event))}")
        console.print(f"  [dim]{_usual(sign)}[/dim]\n")
    console.print(f"[bold red]Crash[/bold red]   {source.clock(crash.time)}\n")
    if strong:
        console.print(
            "This pattern repeats, so it is worth following up. It came before the crash, which is "
            "not yet proof that it caused it."
        )
        console.print("Get a warning next time: [cyan]loglens guard[/cyan]")
    else:
        console.print("It happened before this crash only, so it may be a coincidence.")


def guard(
    path: str = typer.Argument("", help=_SOURCE_HELP),
    event: str = typer.Option("", "--event", help=_EVENT_HELP),
    check: bool = typer.Option(False, "--check", help="Only show how it would have done so far."),
    once: bool = typer.Option(False, "--once", help="Look at the last hour once, then stop."),
    every: int = typer.Option(60, "--every", min=5, help="Seconds between looks."),
    alert: bool = typer.Option(False, "--alert", help="Also send to Slack, Teams or email (.env)."),
    days: int = typer.Option(90, "--days", min=1, max=366, help="How much history to learn from."),
    hours: float = typer.Option(0, "--hours", min=0, help=_HOURS_HELP),
    demo: bool = typer.Option(False, "--demo", help="Show it on a made-up laptop."),
) -> None:
    """Warn before a crash, when a sign that came before earlier ones shows up again.

    Learns the signs from your own history and first tells you how well they would have
    worked. If your crashes come without a pattern, it says so and does not start.

    Example: [cyan]loglens guard[/cyan]  or  [cyan]loglens guard app.log --alert[/cyan]
    """
    source = _load(path, days=days, hours=hours, event=event, demo=demo)
    history = source.history
    known = history.warnings()
    if not known:
        n = len(history.crashes)
        reason = (
            "No crashes in this history, so there is nothing to watch for."
            if n == 0
            else f"{n} crash{'es' if n > 1 else ''} found, but no sign that reliably comes before "
            "them. A warning would be a guess."
        )
        console.print(escape(reason))
        raise typer.Exit(0 if check or n == 0 else 3)
    console.print(f"[bold]Watching for {len(known)} sign{'s' if len(known) > 1 else ''}[/bold]")
    for signs in list(known.values())[:8]:
        s = signs[0]
        console.print(f"  {escape(s.source)}: {escape(_message(source, s))}")
        console.print(f"  [dim]{_usual(s)}; usually {_span(s.lead)} ahead[/dim]")
    _show_backtest(source)
    if demo:
        sign = next(iter(known.values()))[0]
        console.print("\nWhen it shows up again, you see this:\n")
        _warn(source, sign, desktop=False)
        return
    if check:
        return
    channels = _alerters() if alert else None
    if once:
        from loglens.application.machine import recent_events

        now = history.times[-1] if path else 0
        recent = history.between(now - 3600, now + 1) if path else recent_events(3600)
        hits = {e.key for e in recent if e.key in known}
        for key in hits:
            _warn(source, known[key][0], channels=channels)
        if not hits:
            console.print("\nNo sign in the last hour.")
        raise typer.Exit(2 if hits else 0)
    console.print("\n[dim]Watching. Stop with Ctrl-C.[/dim]")
    _watch(source, known, path, every, channels)


def _show_backtest(source: Source) -> None:
    result = source.history.backtest()
    if result.crashes:
        lead = (
            f", {_span(sorted(result.leads)[len(result.leads) // 2])} ahead" if result.leads else ""
        )
        console.print(
            f"\nOn your own history it would have warned before [bold]{result.warned} of "
            f"{result.crashes}[/bold] later crashes{lead}, with {result.false_alarms} false "
            f"alarm{'s' if result.false_alarms != 1 else ''} in {result.normal_days:.0f} normal days."
        )
    else:
        console.print("\n[dim]Too few crashes so far to test how well this works.[/dim]")


def _alerters():
    from loglens.infrastructure.alerts import AlertDispatcher, alerters_from_env

    found = alerters_from_env()
    if not found:
        _stop("--alert needs a Slack, Teams or email setting. See `loglens.init` in the docs.", 2)
    return AlertDispatcher(found, app="loglens guard")


def _warn(source: Source, sign: Sign, *, desktop: bool = True, channels=None) -> None:
    what = _message(source, sign)
    title = "A crash may be coming" + (": save your work" if source.local_time else "")
    detail = f"{sign.source}: {what}. Seen before {sign.before} of {sign.crashes} crashes, usually {_span(sign.lead)} ahead."
    console.print(f"[bold yellow]{time.strftime('%H:%M')}  {title}[/bold yellow]")
    console.print(f"  {escape(detail)}")
    if desktop:
        from loglens.infrastructure.machine_log import notify

        notify("LogLens: " + title, detail[:200])
    if channels is not None:
        from loglens.domain.models import Anomaly

        channels.dispatch(Anomaly("WARNING", 1.0, f"{title}. {detail}", sign.source))


def _watch(source: Source, known: dict[str, list[Sign]], path: str, every: int, channels) -> None:
    from loglens.application.machine import follow_file, recent_events

    quiet_until: dict[str, float] = {}

    def look(event: Event) -> None:
        now = time.time()
        if event.key in known and now >= quiet_until.get(event.key, 0):
            quiet_until[event.key] = now + source.history.width
            _warn(source, known[event.key][0], channels=channels)

    if path:
        for event in follow_file(path):
            if event is None:
                time.sleep(min(every, 2))
            else:
                look(event)
        return
    seen_until = time.time()
    while True:
        time.sleep(every)
        started = time.time()
        for event in recent_events(started - seen_until + 30):
            if event.time > seen_until:
                look(event)
        seen_until = started


def wrapped(
    output: str = typer.Option("", "--output", "-o", help="Where to save the card."),
    hide_names: bool = typer.Option(False, "--hide-names", help="Leave out the names of programs."),
    as_json: bool = typer.Option(False, "--json", help="Print the numbers as JSON instead."),
    demo: bool = typer.Option(False, "--demo", help="Make a card for a made-up laptop."),
) -> None:
    """Your computer's year as a card to share.

    Crashes, the longest calm stretch, which program fell over most and when. Made from
    this computer's own logs. Nothing is uploaded.
    """
    from loglens.application import machine
    from loglens.application.run_memory import _load as read_json
    from loglens.application.run_memory import run_state_dir
    from loglens.interface import card as drawing

    if demo:
        source = machine.demo_source()
    elif as_json:
        source = machine.this_computer(days=366)
    else:
        with errors.status("Reading this computer's event log (up to a few minutes)"):
            source = machine.this_computer(days=366)
    stats = {} if demo else read_json(run_state_dir() / "stats.json", {})
    card = machine.year_card(source, stats, names=not hide_names)
    if card.days == 0 and not card.runs:
        _stop(source.problem or "Nothing was recorded this year, so there is no card to make.")
    if as_json:
        print(json.dumps(asdict(card)))
        return
    console.print(f"\n[bold cyan]{escape(card.title)}[/bold cyan]   [dim]{card.year}, {card.days} days of logs[/dim]\n")  # fmt: skip
    for big, small in drawing.rows(card):
        console.print(f"  [bold]{escape(big)}[/bold]  [dim]{escape(small)}[/dim]")
    target = Path(output or f"loglens-wrapped-{card.year}.html")
    try:
        text = drawing.svg(card) if target.suffix.lower() == ".svg" else drawing.page(card)
        target.write_text(text, encoding="utf-8")
    except OSError as exc:
        _stop(f"{target}: {exc.strerror or exc}")
    console.print(f"\nSaved [bold]{escape(str(target))}[/bold]. Open it and press 'Save as image'.")


def verdict(
    as_json: bool = typer.Option(False, "--json", help="Print the facts and findings as JSON."),
    demo: bool = typer.Option(False, "--demo", help="Show three made-up computers."),
) -> None:
    """Keep, fix or replace this computer?

    Reads what it recorded about itself: battery wear, drive health, memory shortages,
    overheating, hardware errors and crashes. Then says whether you need a new computer,
    one new part, or nothing.
    """
    from loglens.detection.verdict import DEMOS, judge
    from loglens.infrastructure.machine_health import collect

    if demo and as_json:
        print(json.dumps({name: judge(facts)[:2] for name, facts in DEMOS.items()}))
        return
    if demo:
        for name, facts in DEMOS.items():
            _show_verdict(facts, name)
        return
    if as_json:
        facts = collect()
    else:
        with errors.status("Reading what this computer recorded about itself (up to a minute)"):
            facts = collect()
    if not facts:
        _stop("This computer's records could not be read.")
    if as_json:
        name, summary, findings, good, unknown = judge(facts)
        listed = [{"what": w, "evidence": e, "do": d} for w, e, d in findings]
        print(json.dumps({"verdict": name, "summary": summary, "findings": listed, "healthy": good,
                          "not_checked": unknown, "facts": facts}))  # fmt: skip
        return
    _show_verdict(facts)


def _show_verdict(facts: dict, title: str = "") -> None:
    from loglens.detection.verdict import judge

    name, summary, findings, good, unknown = judge(facts)
    if title:
        console.print(f"\n[dim]{escape(title)}[/dim]")
    console.print(f"\n{escape(facts.get('model') or 'This computer')}  [dim]{escape(str(facts.get('os', '')))}[/dim]")  # fmt: skip
    console.print(f"[bold cyan]{escape(name)}[/bold cyan]  {escape(summary)}\n")
    for i, (what, evidence, do) in enumerate(findings, 1):
        console.print(f"  {i}. [bold]{escape(what)}[/bold]")
        console.print(f"     Evidence: {escape(evidence)}")
        console.print(f"     Do this:  {escape(do)}")
    if good:
        console.print("  Healthy: " + escape("; ".join(good)))
    if unknown:
        console.print("  Could not check: " + escape(", ".join(unknown)))
    console.print(
        "[dim]  It reads recorded faults. It cannot see a cracked screen or liquid damage.[/dim]"
    )


def register(app: typer.Typer) -> None:
    for command in (why, guard, wrapped, verdict):
        app.command(rich_help_panel="Your computer")(command)
