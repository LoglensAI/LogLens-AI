"""``loglens alerts``: limits of your own, in a file."""

from __future__ import annotations

import os
import time
from pathlib import Path

import typer
from rich.markup import escape

from loglens.interface import ui

alerts_app = typer.Typer(
    help="Alerts of your own, in a file: p99, errors, burn rate, processor, disk, certificates …",
    no_args_is_help=True,
    add_completion=False,
)

EXAMPLE = """\
# Alerts of your own. LogLens finds new errors, bursts and silence without any of this;
# here are the limits that only you know.
#
#   loglens alerts check                        is this file right, and what would it say now?
#   loglens alerts list                         everything that can be measured
#   loglens serve --rules loglens-alerts.toml   use it (also: loglens agent start --rules ...)
#
# A changed file is taken over within 15 seconds, without a restart.

[defaults]
repeat = "4h"             # tell again after this time, while it goes on

[channels]                # where alerts go. Secrets stay outside of the file: "env:NAME"
# ops  = "env:SLACK_WEBHOOK"          # Slack, Teams, Discord, Google Chat or any https address
# mail = "mailto:oncall@example.com"  # also telegram:TOKEN:CHAT, pagerduty:KEY, opsgenie:KEY

# --- Requests -------------------------------------------------------------------

[[alert]]
name = "Requests are slow"
when = "p99 > 800ms"      # p50, p90, p95, p99
for  = "5m"               # so long must it be true
# app = "shop"            # only this program; without it, each program for itself
# by  = "route"           # each route for itself

[[alert]]
name = "Too many requests fail"
when = "error_rate > 2% and requests > 1"
for  = "3m"
severity = "critical"     # info, warning, error or critical

[[alert]]
name = "The error budget burns too fast"
when = "burn_rate > 14.4" # 14.4 times too fast: 2% of the month's budget in one hour
slo  = 99.9               # percent of the requests that must succeed
severity = "critical"
say = "At this speed the budget of the month is gone in two days."

[[alert]]
name = "Traffic is gone"
when = "requests < 30% of 1d ago"  # compared with yesterday at this time
for  = "10m"
enabled = false

# --- The machine ----------------------------------------------------------------

[[alert]]
name = "Processor busy"
when = "cpu > 90%"
for  = "10m"

[[alert]]
name = "Memory nearly full"
when = "memory > 92%"
for  = "5m"

[[alert]]
name = "Disk nearly full"
when = "disk > 90%"
severity = "error"

[[alert]]
name = "Disk will be full soon"
when = "disk_full_in < 24h"
for  = "30m"

# --- Logs -----------------------------------------------------------------------

[[alert]]
name = "Many errors in the logs"
when = "error_logs > 100"
window = "10m"

# [[alert]]
# name = "Payments fail"
# when = 'logs("payment failed") > 5 in 10m'   # a search, as in `loglens logs`
# app  = "shop"
# channel = "ops"
# runbook = "https://wiki.example.com/payments"

# [[alert]]
# name = "The nightly backup did not run"
# when = "silent for 25h"
# app  = "backup"

# A required signal: alerts even if this app has never sent a log.
# [[alert]]
# name = "Payment heartbeat missing"
# when = 'heartbeat("payment_heartbeat_ok") missing for 2m'
# app = "payments"
# severity = "critical"
# repeat = "5m"

# --- Your addresses from outside -------------------------------------------------

# [[check]]
# url = "https://shop.example.com/health"
# every = "1m"
# has = "ok"               # this text must be on the page

# [[alert]]
# name = "The shop does not answer"
# when = "site_down > 0"
# severity = "critical"

# [[alert]]
# name = "A certificate expires soon"
# when = "certificate < 14d"
# repeat = "1d"

# --- Anything else: your own PromQL ------------------------------------------------

# [[alert]]
# name = "Checkout queue"
# promql = "max(queue_length{queue='checkout'}) > 500"
# quiet = "22:00-07:00"    # not at night (critical ones are told all the same)
"""


@alerts_app.command()
def init(
    file: Path = typer.Argument(Path("loglens-alerts.toml"), help="The file to write."),
    force: bool = typer.Option(False, "--force", help="Replace a file that is there."),
) -> None:
    """Write a file with examples for the usual alerts, to change."""
    if file.exists() and not force:
        ui.stop(f"{file} is there already. --force replaces it.")
    file.write_text(EXAMPLE, encoding="utf-8")
    ui.out.print(f"Written: {escape(str(file))}")
    ui.out.print(f"Next: [cyan]loglens alerts check {escape(str(file))}[/cyan]")


@alerts_app.command()
def check(
    file: Path = typer.Argument(Path("loglens-alerts.toml"), help="The file with your alerts."),
    queries: bool = typer.Option(False, "--promql", help="Also show the PromQL of each alert."),
    db: str = typer.Option("", "--db", help="Metrics file (default: ~/.loglens/metrics.db)."),
) -> None:
    """Is the file right, and which alerts would there be now? Tells nobody."""
    from loglens.application.rules import Watcher, load, number, spoken
    from loglens.infrastructure.metrics_store import MetricsStore, default_path

    rules = load(file)
    there = Path(db) if db else default_path()
    watcher = None
    store = None
    if there.is_file():
        from loglens.infrastructure.log_store import LogStore

        store, logs = MetricsStore(there), LogStore()
        watcher = Watcher(
            rules, store.select, lambda _r, _a: None,
            lambda q, app, a, b: float(sum(logs.count(q, app or None, since=a, until=b).values())),
        )  # fmt: skip
    now, bad = time.time(), 0
    try:
        for r in rules.alerts:
            state, more = "[dim]no data yet[/dim]", ""
            if watcher is not None:
                try:
                    found = watcher.values(r, now)
                except Exception as exc:  # noqa: BLE001 — shown, the others go on
                    state, bad = f"[red]can't be asked: {escape(str(exc))}[/red]", bad + 1
                else:
                    state = "[red]would be told now[/red]" if found else "[green]fine[/green]"
                    more = ", ".join(f"{(la.get('job') or '')} {number(v, r.unit)}".strip() for la, v in found[:3])  # fmt: skip
            ui.out.print(f"  {escape(r.name)}: {state}{f' ({escape(more)})' if more else ''}")
            ui.out.print(f"    [dim]{escape(r.when)}{f' for {spoken(r.wait)}' if r.wait else ''}, {r.severity}{f', to {escape(chr(44).join(r.channels))}' if r.channels else ''}[/dim]", highlight=False)  # fmt: skip
            if queries and r.query:
                ui.out.print(f"    [dim]{escape(r.query)}[/dim]", highlight=False, soft_wrap=True)
    finally:
        if store is not None:
            store.close()
    ui.out.print(f"\n{len(rules.alerts)} alerts, {len(rules.checks)} addresses, {len(rules.channels)} channels. The file is right.")  # fmt: skip
    if watcher is None:
        ui.out.print("[dim]There are no measurements on this computer yet. They come with: loglens serve[/dim]")  # fmt: skip
    raise typer.Exit(1 if bad else 0)


@alerts_app.command("list")
def list_measures() -> None:
    """Everything that can stand in `when`."""
    from loglens.application.rules import MEASURES

    wide = max(map(len, MEASURES))
    for name, m in MEASURES.items():
        ui.out.print(f"  [cyan]{name:<{wide}}[/cyan]  {escape(m.about)} [dim]({m.unit}, {m.window})[/dim]", highlight=False, soft_wrap=True)  # fmt: skip
    ui.out.print('\n  [cyan]logs("text") > 5 in 10m[/cyan]   lines that a search finds')
    ui.out.print("  [cyan]silent for 25h[/cyan]             a program says nothing (needs app)")
    ui.out.print("  [cyan]... < 30% of 1d ago[/cyan]        compared with an earlier time")
    ui.out.print('  [cyan]promql = "..."[/cyan]             any query of your own')


@alerts_app.command()
def test(
    file: Path = typer.Argument(Path("loglens-alerts.toml"), help="The file with your alerts."),
) -> None:
    """Send a test message to every channel of the file."""
    from loglens.application.rules import load
    from loglens.domain.models import Anomaly
    from loglens.infrastructure.alerts import channel

    rules = load(file)
    if not rules.channels:
        ui.stop(f"{file} has no channels. Add one under [channels].")
    bad = 0
    for name, where in rules.channels.items():
        try:
            channel(where).send("LogLens", Anomaly("INFO", 1.0, "This is a test of your alerts.", os.uname().nodename if hasattr(os, "uname") else "LogLens"))  # fmt: skip
            ui.out.print(f"  {escape(name)}: [green]sent[/green]")
        except Exception as exc:  # noqa: BLE001 — each channel for itself
            bad += 1
            ui.out.print(f"  {escape(name)}: [red]{escape(type(exc).__name__)}: {escape(str(exc)[:200])}[/red]")  # fmt: skip
    raise typer.Exit(1 if bad else 0)


def register(app: typer.Typer) -> None:
    app.add_typer(alerts_app, name="alerts", rich_help_panel=ui.COMPUTER)
