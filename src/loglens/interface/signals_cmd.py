"""``loglens timeline``: logs, metrics, traces and deployments together."""

from __future__ import annotations

import json
import os
import time
from collections.abc import Callable
from typing import Any, TypeVar

import typer
from rich.markup import escape

from loglens.domain.severity import get_severity
from loglens.interface import ui
from loglens.interface.report import essence

T = TypeVar("T")


def _read(where: str) -> str:
    """A file, or an address such as a Prometheus query_range link."""
    if where.startswith(("http://", "https://")):
        import urllib.error
        import urllib.request

        from loglens import _net

        request = urllib.request.Request(where, headers={"User-Agent": "loglens"})
        token = os.environ.get("LOGLENS_METRICS_TOKEN")
        if token:
            request.add_header("Authorization", f"Bearer {token}")
        try:
            with _net.urlopen(request, timeout=30) as answer:
                return answer.read(200_000_000).decode("utf-8", "replace")
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            ui.stop(f"{where}: {getattr(exc, 'reason', exc)}")
    try:
        with open(where, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError as exc:
        ui.stop(f"{where}: {exc.strerror}")


def _parsed(where: str, parse: Callable[[str], T]) -> T:
    from loglens.detection.signals import SignalError

    try:
        return parse(_read(where))
    except SignalError as exc:
        ui.stop(f"{where}: {exc}")


def timeline(
    logs: list[str] = typer.Argument(None, help="Log files."),
    metrics: list[str] = typer.Option(
        [], "--metrics", help="Prometheus answer (file or link), CSV or JSON lines."
    ),
    traces: list[str] = typer.Option([], "--traces", help="OpenTelemetry or Jaeger JSON."),
    deploys: list[str] = typer.Option(
        [], "--deploys", help="Deployments: JSON or CSV with time, service, version."
    ),
    log_zone: str = typer.Option(
        "+00:00", "--log-zone", help="Time zone of the log files, e.g. +05:30."
    ),
    limit: int = typer.Option(10, "--limit", min=1, help="How many episodes to show."),
    as_json: bool = typer.Option(False, "--json", help="Print the result as JSON."),
) -> None:
    """What moved first? Logs, metrics, traces and deployments on one time line.

    Finds the moments when a metric left its usual level, an operation began to fail or got
    slow, and new problems showed up in the logs. In time order, with the deployment that
    went live just before.

    Example: [cyan]loglens timeline app.log --metrics cpu.csv --deploys deploys.json[/cyan]
    """
    import re

    from loglens.detection import signals

    if not (logs or metrics or traces):
        ui.stop("Give at least one log, --metrics or --traces.", 2)
    zone = re.fullmatch(r"([+-])(\d\d):?(\d\d)", log_zone)
    if not zone:
        ui.stop("--log-zone must look like +05:30.", 2)
    shift = (int(zone[2]) * 3600 + int(zone[3]) * 60) * (1 if zone[1] == "+" else -1)
    moments: list[signals.Moment] = []
    for where in metrics:
        moments += signals.metric_moments(_parsed(where, signals.parse_metrics))
    for where in traces:
        moments += signals.trace_moments(_parsed(where, signals.parse_traces))
    for where in deploys:
        moments += _parsed(where, signals.parse_deploys)
    for path in logs or []:
        moments += _log_moments(path, shift)
    found = signals.episodes(moments)
    if as_json:
        print(json.dumps({"episodes": [
            {"start": e.moments[0].time, "first": vars(e.moments[0]), "moments": [vars(m) for m in e.moments],
             "deployed_before": [vars(d) for d in e.suspects]} for e in found]}))  # fmt: skip
        return
    if not found:
        ui.out.print("Nothing left its usual level.")
        return

    def bad(e: Any) -> tuple[int, int]:
        """What several programs were part of, and then what was worse."""
        worst_level = min((get_severity(m.level) for m in e.moments if m.level), default=9)
        return -len({(m.kind, m.source) for m in e.moments}), worst_level

    worst = sorted(found, key=bad)[:limit]
    marks = {"metric": "cyan", "trace": "magenta", "log": "yellow"}
    for e in sorted(worst, key=lambda e: e.moments[0].time):
        begin = e.moments[0].time
        ui.out.print(f"\n[bold]{time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(begin))} UTC[/bold]")
        for d in e.suspects[:3]:
            ago = _span(begin - d.time)
            ui.out.print(
                f"  [bold red]deployed {ago} before[/bold red]  {escape(d.source)}: {escape(d.text)}"
            )
        for i, m in enumerate(e.moments[:12]):
            after = "first     " if i == 0 else f"+{_span(m.time - begin):<9}"
            color = marks[m.kind]
            ui.out.print(
                f"  {after} [{color}]{m.kind:<6}[/{color}] {escape(m.source)}: {escape(m.text[:160])}"
            )
        if len(e.moments) > 12:
            ui.out.print(f"  and {len(e.moments) - 12} more")
    if len(found) > limit:
        ui.out.print(f"\n{len(found) - limit} smaller episodes left out (--limit).")
    ui.out.print(
        "\n[dim]The first to move is where to look. It is a lead, not proof of the cause.[/dim]"
    )


def _span(seconds: float) -> str:
    seconds = round(seconds)
    if seconds < 90:
        return f"{seconds}s"
    return f"{seconds // 60}m" if seconds < 5400 else f"{seconds / 3600:.1f}h"


def _log_moments(path: str, shift: int) -> list:
    """The first time that each serious problem shows up in a log."""
    from loglens.application.api import analyze
    from loglens.detection.filetype import InvalidSourceError
    from loglens.detection.overall import covered
    from loglens.detection.shown import is_shown
    from loglens.detection.signals import Moment
    from loglens.detection.templates import parse_timestamp, template_key

    try:
        result = analyze(path)
    except (OSError, InvalidSourceError) as exc:
        ui.stop(f"{path}: {getattr(exc, 'strerror', None) or exc}")
    first: dict[str, Moment] = {}
    told = covered(a.entry for a in result.anomalies)
    for a in result.anomalies:
        # What `analyze` does not call a problem, or tells together with others.
        if a.entry is not None and (not is_shown(a.entry) or id(a.entry) in told):
            continue
        when = parse_timestamp(a.timestamp) if a.timestamp else None
        if when is None:
            continue
        key = template_key(a.message)
        if key not in first or when - shift < first[key].time:
            text = f"{a.level} {essence(a.message.splitlines()[0])}"
            first[key] = Moment(
                when - shift, "log", a.service or os.path.basename(path), text, a.level
            )
    return list(first.values())


def register(app: typer.Typer) -> None:
    app.command(rich_help_panel=ui.AUTOMATION)(timeline)
