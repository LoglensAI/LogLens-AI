import asyncio
import codecs
import errno
import functools
import io
import json
import math
import os
import re
import signal
import sys
import time
from collections.abc import Sequence
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, cast
from urllib.error import URLError

import typer
from rich.console import Console
from rich.markup import escape as escape_markup
from rich.panel import Panel
from rich.table import Table

from loglens import __version__
from loglens._policy import PolicyError
from loglens._vault import DamagedError, FolderError, KeyFileError, VaultError
from loglens.detection.filetype import InvalidSourceError
from loglens.detection.grouping import program
from loglens.detection.shown import is_shown as _keep_info_anomaly
from loglens.domain.errors import LogLensError
from loglens.domain.incident import assess_incident as _assess_incident
from loglens.domain.incident import item_level as _incident_level
from loglens.domain.models import LogEntry
from loglens.domain.severity import (
    get_severity,
)
from loglens.interface import (
    agent_cmd,
    alerts_cmd,
    debug_cmd,
    dev_cmd,
    doctor_cmd,
    fleet_cmd,
    live_cmd,
    machine_cmd,
    mcp_cmd,
    models_cmd,
    ops_cmd,
    project_cmd,
    review_cmd,
    run_cmd,
    security_cmd,
    serve_cmd,
    ship_cmd,
    signals_cmd,
    teach_cmd,
)
from loglens.interface.report import alert as show_alert
from loglens.interface.report import explain as show_incident
from loglens.interface.report import show as show_report
from loglens.interface.settings_group import SettingsGroup, arrange


class _Pipe(io.FileIO):
    """`loglens ... | head`: end quietly when the other program has seen enough.

    The signal SIGPIPE would do that as well, but it also comes when somebody hangs up on a
    network connection: one client that lost its line in the middle of a request ended the server.
    """

    def write(self, data: Any) -> int:
        try:
            return super().write(data)
        except BrokenPipeError:
            os._exit(0)


def _end_with_the_reader() -> None:
    out = sys.stdout
    if os.name != "posix" or not isinstance(out, io.TextIOWrapper) or out.isatty():
        return
    try:
        out.flush()
        raw = _Pipe(out.fileno(), "wb", closefd=False)
        # Two names, as Python does it: one that nobody refers to any more closes the output.
        sys.stdout = sys.__stdout__ = io.TextIOWrapper(  # type: ignore[misc]
            io.BufferedWriter(raw),
            encoding=out.encoding,
            errors=out.errors,
            line_buffering=out.line_buffering,
            write_through=out.write_through,
        )
    except (OSError, ValueError):  # it is closed, or no real file
        pass


_CLEAN_ERRORS: tuple[type[BaseException], ...] = (
    LogLensError,
    InvalidSourceError,
    ImportError,  # a missing optional dependency (e.g. deep mode) — show the install hint
    FileNotFoundError,
    IsADirectoryError,
    PermissionError,
    VaultError,
    PolicyError,
)


def _print_clean_error(msg: str) -> None:
    """Print a user-facing error as a clean one-liner (no traceback)."""
    first, _, rest = msg.partition("\n")
    first = _esc(first)
    if console.quiet:  # JSON mode mutes the console; errors must still show
        sys.stderr.write(f"[LogLens] {msg}\n")
        return
    try:
        console.print(f"[bold red][LogLens][/bold red] {first}")
        if rest:
            console.print(rest)
    except Exception:  # noqa: BLE001 — never fail while reporting a failure
        sys.stderr.write(f"[LogLens] {msg}\n")


if TYPE_CHECKING:
    # These names are injected into module globals at runtime by _load() to keep
    # CLI startup fast (heavy imports deferred). Declared here so type-checkers
    # and IDEs can resolve them without importing at runtime.
    from loglens.application.problems import (
        SESSION,
        Problem,
        clock_of,
        in_order,
        is_failure,
        left_out,
        merge,
        problems_of,
        remember,
    )
    from loglens.detection.detector import cluster_summary
    from loglens.detection.grouping import group_anomalies
    from loglens.detection.ingestion import AsyncCommandReader, CommandError, stream_lines
    from loglens.detection.parser import sniff_format
    from loglens.detection.turbo import scan_file as turbo_scan
    from loglens.infrastructure.llm import LLMConfig, LLMError, run_ask, run_rca, save_report
    from loglens.infrastructure.output.html_report import render_html_report

_LOADED = False


def _load():
    global _LOADED
    if _LOADED:
        return
    g = globals()
    from loglens.application.problems import (  # noqa: F401
        SESSION,
        Problem,
        clock_of,
        in_order,
        is_failure,
        left_out,
        merge,
        problems_of,
        remember,
        same_text,
    )
    from loglens.detection.detector import cluster_summary  # noqa: F401
    from loglens.detection.grouping import group_anomalies  # noqa: F401
    from loglens.detection.ingestion import (  # noqa: F401
        AsyncCommandReader,
        CommandError,
        stream_lines,
    )
    from loglens.detection.parser import parse_line, sniff_format  # noqa: F401
    from loglens.detection.turbo import scan_file as turbo_scan  # noqa: F401
    from loglens.infrastructure.llm import (  # noqa: F401
        LLMConfig,
        LLMError,
        run_ask,
        run_rca,
        save_report,
    )
    from loglens.infrastructure.output.html_report import render_html_report  # noqa: F401

    for k, v in list(locals().items()):
        if k != "g":
            g[k] = v
    _LOADED = True


app = typer.Typer(
    name="loglens",
    cls=SettingsGroup,
    help=(
        "Finds what is wrong in your logs and your code. Everything stays on this computer.\n\n"
        "Start with [cyan]loglens analyze app.log[/cyan] or [cyan]loglens demo[/cyan]. "
        "[cyan]loglens COMMAND --help[/cyan] shows the options."
    ),
    add_completion=False,
    no_args_is_help=True,
    rich_markup_mode="rich",
    # We handle errors ourselves in main() with a clean one-line message, so
    # turn off Typer's giant Rich traceback panel — an unhandled exception then
    # propagates up to main()'s boundary instead of being printed raw.
    pretty_exceptions_enable=False,
    context_settings={"help_option_names": ["-h", "--help"]},
)

console = Console()
_details = False


def _show_details(on: bool) -> None:
    global _details
    _details = on


def _markdown(text: str) -> Any:
    from rich.markdown import Markdown  # it takes as long to load as everything of ours

    return Markdown(text)


def _detail(*what: object, **how: Any) -> None:
    """How LogLens got there: shown with --verbose only."""
    if _details:
        console.print(*what, **how)


def _esc(value: object, limit: int | None = None) -> str:
    """Log-derived text made safe for Rich markup, optionally clipped.

    Log lines are data: a line containing `[/bold]` used to crash `analyze` and
    `watch` with a MarkupError, and `[red]...` restyled the report. Clipping
    also keeps Rich's highlighter off huge lines (a 1 MiB token took 36 s).
    """
    text = "" if value is None else str(value)
    if limit is not None and len(text) > limit:
        text = f"{text[:limit]} …[+{len(text) - limit:,} chars]"
    return escape_markup(text)


# `watch`: after this many seconds without output, analyse the line the parser
# is holding back (see LiveDetector.idle), so the last line before a silence
# is reported now rather than when the next line arrives.
_WATCH_IDLE_S = 0.5


# --- CI/CD helpers: machine-readable output + build gating -------------------- #
# Severity a --fail-on threshold maps to (fail if any anomaly is this bad or worse).
_FAIL_ON_RANK = {
    "emergency": 0,
    "alert": 1,
    # The parser normalises FATAL to CRITICAL, so "fatal" must gate at that level
    # or it could never trip on a log that says FATAL.
    "fatal": 2,
    "critical": 2,
    "error": 3,
    "warning": 4,
    "warn": 4,
    "any": 99,  # any anomaly at all
}


def _template_id(template: str) -> str:
    """Stable short id for a template/family, so tooling can join across runs."""
    import hashlib

    return hashlib.sha1((template or "").encode("utf-8"), usedforsecurity=False).hexdigest()[:12]


def _seed_everything(seed: int) -> None:
    """Seed every RNG so a run is reproducible (P1.5).

    The detection pipeline is already deterministic given fixed seeds; this pins
    the global Python/NumPy generators too, for any third-party library or future
    stochastic detector that reads them, and exports PYTHONHASHSEED so forked
    turbo workers inherit it.
    """
    import os
    import random as _random

    os.environ["PYTHONHASHSEED"] = str(seed)
    _random.seed(seed)
    try:
        import numpy as _np

        _np.random.seed(seed)
    except Exception:  # numpy always present in practice; never fail a run on this
        pass


async def _collect_entries(
    source: str, sniff_n: int = 500
) -> tuple[list[Any], int, str, float, dict[str, Any]]:
    """Stream a source, pick its format from a sample, and parse every line.

    Sniffing from a sample (rather than only line 1) is what lets the parser
    recover ``service`` for generic ``<ts> LEVEL service message`` logs instead
    of falling back to ``service=unknown``. Returns
    ``(entries, line_count, fmt, confidence, layout)``.
    """
    from loglens.detection.fastparse import FastParser
    from loglens.detection.parser import Together
    from loglens.detection.run import no_gc

    line_count = 0
    entries: list[Any] = []
    sample_buf: list[str] = []
    fmt: str | None = None
    confidence = 0.0
    layout: dict[str, Any] = {}
    together = Together("PLAINTEXT")
    read = FastParser("PLAINTEXT").parse

    def _add(raw_line: str) -> None:
        # Stack frames and exception lines join the entry they belong to, so an
        # ERROR keeps its trace and frames don't become separate INFO entries.
        # A crash that no line announces gets an entry of its own.
        taken = together.take(raw_line)
        if taken is True:
            return
        e = taken or read(raw_line)
        if e is not None:
            entries.append(e)
            if e is not taken:
                together.new(e)

    with no_gc():
        async for line in stream_lines(source):
            line_count += 1
            if fmt is None:
                sample_buf.append(line)
                if len(sample_buf) >= sniff_n:
                    fmt, confidence, layout = sniff_format(sample_buf)
                    read, together = FastParser(fmt, layout).parse, Together(fmt)
                    for buffered in sample_buf:
                        _add(buffered)
                    sample_buf = []
                continue
            _add(line)

        if fmt is None:  # source smaller than the sniff window
            fmt, confidence, layout = sniff_format(sample_buf)
            read, together = FastParser(fmt, layout).parse, Together(fmt)
            for buffered in sample_buf:
                _add(buffered)

    return entries, line_count, fmt or "PLAINTEXT", confidence, layout


def _facts_of(members: Sequence[Any], g: Any) -> dict[str, Any]:
    from loglens.application.explained import facts

    texts = [getattr(m, "raw", "") or "" for m in list(members)[:20]]
    text = next((t for t in texts if "\n" in t), "") or g.sample
    return facts(text, g.sample, g.level)


async def _as_file(source: str) -> str:
    """What comes through a pipe or from an address, in a file: turbo reads several places at once."""
    import tempfile

    with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".log", delete=False) as f:
        async for line in stream_lines(source):
            f.write(line + "\n")
    return f.name


def _item_without_lines(a: Any) -> dict[str, Any]:
    """A problem of a quick scan or of a scan in parts: these know no numbers of lines."""
    from loglens.detection.diagnosis import diagnose

    _d = diagnose(a.sample, [], level=a.level)
    return {
        "id": _template_id(getattr(a, "template", "") or a.sample),
        "template_id": _template_id(getattr(a, "template", "") or a.sample),
        "template": getattr(a, "template", ""),
        "level": a.level,
        "service": a.service,
        "score": round(a.score, 4),
        "count": a.count,
        "first_seen": getattr(a, "first_seen", None),
        "last_seen": getattr(a, "last_seen", None),
        "line_numbers": [],
        "sample_lines": [a.sample],
        "message": a.sample,
        "calibrated_p": None,
        # turbo skips embeddings + component detectors, so sub-scores aren't
        # computed here; keys stay present (zeros / null) for schema parity.
        "scores": {"N": 0.0, "B": 0.0, "P": 0.0, "C": 0.0, "S": 0.0, "R": None},
        "impact": _d.impact,
        "trace_kind": _d.trace_kind,
        "origin": _d.origin,
        "origin_detail": _d.origin_detail,
        **_facts_of([a], a),
        "confidence": None,
        "r_value": None,
        "r_status": "unknown",
        "r_features_used": [],
        "r_applied": False,
        "provisional": False,
        "retracted": False,
        "incident_id": None,
        "reasons": list(a.reasons or []),
        "detector_votes": {},
    }


def _family_item(
    g, members: list, line_of: dict[int, int], rmap: dict | None = None
) -> dict[str, Any]:
    line_numbers = sorted(line_of[id(m)] for m in members if id(m) in line_of)
    timestamps = [m.timestamp for m in members if getattr(m, "timestamp", "")]
    samples = [(getattr(m, "raw", "") or m.message) for m in members[:3]]
    tid = _template_id(getattr(g, "template", "") or g.sample)
    reasons = list(getattr(g, "reasons", []) or [])

    # Lightweight impact + trace-kind from the family's sample + severity (the deep,
    # trace-reconstructed version lives in `loglens explain`).
    from loglens.detection.diagnosis import diagnose as _diagnose

    _d = _diagnose(g.sample[:4_000], [], level=g.level)

    confidence = None
    r_status = "unknown"
    r_value = None
    r_features: list[str] = []
    if rmap is not None:
        from loglens.detection.routineness import confidence_label

        r = rmap.get(getattr(g, "template", ""))
        confidence, _ = confidence_label(g.max_score, r)
        if r is not None:
            r_status = r.status
            r_value = round(r.r, 4) if r.r is not None else None
            r_features = r.features_used
            if r.note:
                reasons = [*reasons, r.note]

    # Per-detector sub-scores (D12): the max each detector contributed across this
    # family's members. N novelty · B rate/burst · P parameter · C co-occurrence ·
    # S sequence · R routineness (0..1, descriptive). Defaults to 0 on fast paths
    # (e.g. turbo) that don't compute component scores.
    _agg = {"N": 0.0, "B": 0.0, "P": 0.0, "C": 0.0, "S": 0.0}
    for m in members:
        ms = (getattr(m, "metadata", None) or {}).get("scores")
        if ms:
            for k in _agg:
                _agg[k] = max(_agg[k], float(ms.get(k, 0.0)))
    scores_block: dict[str, float | None] = {k: round(v, 4) for k, v in _agg.items()}
    scores_block["R"] = r_value

    # provisional: a low-confidence family the reader should treat as tentative.
    # retracted: reserved for the streaming path (a family later superseded); always
    # False in batch analysis today.
    provisional = bool(confidence and confidence.startswith("Low"))

    return {
        "id": tid,
        "template_id": tid,
        "template": getattr(g, "template", ""),
        "level": g.level,
        "service": g.service,
        "score": round(g.max_score, 4),
        "count": g.count,
        "first_seen": (min(timestamps) if timestamps else None),
        "last_seen": (max(timestamps) if timestamps else None),
        "line_numbers": line_numbers[:1000],  # capped; count carries the true total
        "sample_lines": samples,
        "message": g.sample,
        "calibrated_p": None,  # populated once conformal calibration lands (P3.G)
        "scores": scores_block,  # per-detector sub-scores {N,B,P,R,C,S} (D12)
        "impact": _d.impact,  # blocking | non-blocking | unknown (message+severity based here)
        "trace_kind": _d.trace_kind,  # deep trace reconstruction only in `explain`
        "origin": _d.origin,  # your_code | dependency | upstream_service | system | unknown
        "origin_detail": _d.origin_detail,  # the specific package / service / signal
        **_facts_of(members, g),  # failure: what kind it is, in plain words; stack: file and line
        "confidence": confidence,  # triage badge (blends score + routineness)
        "r_value": r_value,  # routineness 0..1 (higher = more routine); None if unknown
        "r_status": r_status,  # measured | partial(k/4) | unknown
        "r_features_used": r_features,
        "r_applied": False,  # R is descriptive — it never changes the score (D11)
        "provisional": provisional,  # low-confidence family — treat as tentative
        "retracted": False,  # reserved for the streaming path (superseded families)
        "incident_id": None,  # set by _emit_json when the run is an incident (D12)
        "reasons": reasons,
        "detector_votes": {},  # populated once the ensemble lands (P3.F)
    }


def _build_incidents(source: str, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Group families into incidents (D13), stamp each item's ``incident_id`` in place,
    and return a serialisable incident summary list for the JSON payload."""
    from loglens.detection.incidents import Family, group_incidents
    from loglens.detection.timeutil import parse_ts

    fams = [
        Family(
            template_id=it.get("template_id", ""),
            level=_incident_level(it),
            service=it.get("service", ""),
            count=int(it.get("count", 1)),
            first_dt=parse_ts(it.get("first_seen") or ""),
            last_dt=parse_ts(it.get("last_seen") or ""),
            origin=it.get("origin", "unknown"),
            origin_detail=it.get("origin_detail"),
            message=it.get("message", ""),
        )
        for it in items
    ]
    incidents, mapping = group_incidents(fams, source=source)
    for it in items:
        it["incident_id"] = mapping.get(it.get("template_id", ""))
    return [
        {
            "id": inc.id,
            "level": inc.level,
            "events": inc.events,
            "families": inc.family_ids,
            "services": inc.services,
            "first_seen": inc.first_dt.isoformat() if inc.first_dt else None,
            "last_seen": inc.last_dt.isoformat() if inc.last_dt else None,
            "span_seconds": inc.span_seconds,
            "root_cause": {
                "template_id": inc.root_cause_id,
                "message": inc.root_cause_message,
                "origin": inc.root_cause_origin,
                "origin_detail": inc.root_cause_detail,
            },
        }
        for inc in incidents
    ]


def _alert_budget_payload(items: list[dict[str, Any]], budget_per_day: float) -> dict[str, Any]:
    """Per-service alert budget (D14) over the observed window. Report-only."""
    from loglens.detection.calibration import calibrate, to_payload
    from loglens.detection.timeutil import parse_ts

    dts = [
        d
        for it in items
        for k in ("first_seen", "last_seen")
        if (d := parse_ts(it.get(k) or "")) is not None
    ]
    window = (max(dts) - min(dts)).total_seconds() if len(dts) >= 2 else None
    alerts = [(it.get("service", "unknown"), float(it.get("score", 0.0))) for it in items]
    budgets = calibrate(alerts, budget_per_day=budget_per_day, window_seconds=window)
    payload = to_payload(budgets, budget_per_day)
    payload["window_seconds"] = int(window) if window else None
    return payload


def _emit_json(
    source: str,
    mode: str,
    lines_read: int | None,
    lines_parsed: int,
    incident: bool,  # kept for signature stability; recomputed from items below
    items: list[dict[str, Any]],
    alert_budget: float = 5.0,
    *,
    coverage: dict[str, Any] | None = None,
) -> None:
    """Print a machine-readable analysis result to stdout (for CI/CD)."""
    for item in items:
        item["incident_level"] = _incident_level(item)
    is_incident, incident_score, incident_reasons = _assess_incident(items, lines_parsed)

    # Incident grouping (D13): cluster the severe families into distinct incidents by
    # time-gap, each with a root-cause hint + the services it touched, and stamp every
    # participating family with its incident_id (replaces D12's single run-level id).
    incidents = _build_incidents(source, items)

    payload = {
        "schema": "loglens.v1",
        "version": __version__,
        "source": source,
        "mode": mode,
        "coverage": coverage or {"scope": "full_detector", "complete": True},
        "lines_read": lines_read,
        "lines_parsed": lines_parsed,
        "incident": is_incident,
        "incident_score": incident_score,
        "incident_reasons": incident_reasons,
        "incidents": incidents,
        "alert_budget": _alert_budget_payload(items, alert_budget),
        "anomaly_count": len(items),
        "anomalies": items,
    }
    print(json.dumps(payload, indent=2))


_SORT_CHOICES = ("recent", "severity", "time", "service")
_FORMAT_CHOICES = ("terminal", "text", "json")


def _require_source(source: str, command: str, example: str = "") -> str:
    """Exit with a usage hint when a command got no log source."""
    if source:
        return source
    tail = f" {example}" if example else ""
    console.print(
        f"[bold red][LogLens][/bold red] provide a log source: "
        f"`loglens {command} <path>{tail}` or `loglens {command} --source <path>{tail}`"
    )
    raise typer.Exit(code=1)


def _validate_analyze_options(sort_by: str, output_format: str, fail_on: str) -> None:
    """Reject bad option values up front instead of silently ignoring them.

    A mistyped --fail-on used to print "Not gating" and exit 0, so a CI gate
    could pass a broken build without anyone noticing.
    """
    if sort_by.strip().lower() not in _SORT_CHOICES:
        raise typer.BadParameter(
            f"{sort_by!r} is not one of: {', '.join(_SORT_CHOICES)}", param_hint="--sort-by"
        )
    if output_format.strip().lower() not in _FORMAT_CHOICES:
        raise typer.BadParameter(
            f"{output_format!r} is not one of: terminal, json", param_hint="--format"
        )
    key = (fail_on or "").strip().lower()
    if key and key != "none" and key not in _FAIL_ON_RANK:
        raise typer.BadParameter(
            f"{fail_on!r} is not one of: {', '.join(sorted(_FAIL_ON_RANK))}",
            param_hint="--fail-on",
        )


_MODE_CHOICES = ("fast", "deep")  # watch / analyze-multi / bench-suite (turbo is analyze-only)
_BENCH_MODE_CHOICES = ("fast", "turbo", "deep")
_SENSITIVITY_CHOICES = ("low", "normal", "high")
_OUT_CHOICES = ("terminal", "json")
_IMPACT_CHOICES = ("blocking", "non-blocking", "unknown")
_LABEL_FORMAT_CHOICES = ("bgl", "jsonl", "labeled")  # benchmark / train


def _choice(value: str, choices: tuple[str, ...], flag: str, *, allow_empty: bool = False) -> str:
    """Return ``value`` normalised to lower case, or fail with a usage error.

    An unknown value used to be accepted silently and quietly replaced by a
    default (e.g. `watch --mode bogus` ran fast mode and printed "mode=bogus").
    """
    v = (value or "").strip().lower()
    if allow_empty and not v:
        return v
    if v not in choices:
        raise typer.BadParameter(f"{value!r} is not one of: {', '.join(choices)}", param_hint=flag)
    return v


_DURATION_RE = re.compile(
    r"^\s*(?:\d+(?:\.\d+)?\s*(?:s|secs?|seconds?|m|mins?|minutes?|h|hrs?|hours?|"
    r"d|days?|w|weeks?)\s*)+$",
    re.IGNORECASE,
)


def _parse_last(value: str):
    """`explain --last`: a positive duration such as 24h, 90m, 2d or 1h30m."""
    from loglens.detection.timeutil import parse_duration

    dur = parse_duration(value) if _DURATION_RE.match(value or "") else None
    if dur is None or dur.total_seconds() <= 0:
        raise typer.BadParameter(
            f"{value!r} is not a positive duration (e.g. 24h, 90m, 2d, 1h30m)", param_hint="--last"
        )
    return dur


def _parse_bound(value: str, flag: str):
    """`explain --since/--until`: a date or date-time; '' means not given."""
    import datetime as _dt

    from loglens.detection.timeutil import parse_ts

    if not (value or "").strip():
        return None
    ts = parse_ts(value)
    if ts is None:
        try:
            ts = _dt.datetime.strptime(value.strip(), "%Y-%m-%d")
        except ValueError:
            raise typer.BadParameter(
                f"{value!r} is not a date or time (e.g. '2024-01-01' or '2024-01-01 13:00:00')",
                param_hint=flag,
            ) from None
    return ts


def _report_error(msg: str, as_json: bool) -> None:
    """Show an error even when JSON mode has muted the console.

    Always goes to stderr; in JSON mode stdout also gets a loglens.v1 error
    document, so a pipeline parsing stdout sees why there is no result.
    """
    if as_json:
        print(json.dumps({"schema": "loglens.v1", "version": __version__, "error": msg}))
        sys.stderr.write(f"[LogLens] {msg}\n")
    else:
        console.print(f"[bold red][LogLens][/bold red] {msg}")


def _gate(fail_on: str, items: list[dict[str, Any]], usual: Sequence[Any] = ()) -> None:
    """``usual``: errors that are not told as problems because this log is full of them. For a
    pipeline that must not let an error through they count: a build that failed 200 times is no
    good build. What a person called fine is not among them."""
    more = [] if fail_on.strip().lower() == "any" else [{"level": p.level} for p in usual]
    _apply_fail_on(fail_on, [*items, *more])


def _apply_fail_on(fail_on: str, items: list[dict[str, Any]]) -> None:
    """Exit non-zero if any anomaly meets/exceeds the --fail-on severity.

    Exit code 2 == the gate tripped (a CI build should fail). Unknown thresholds
    are reported and ignored so a typo never silently passes a broken build.
    """
    key = (fail_on or "").strip().lower()
    if not key or key == "none":
        return
    from loglens.domain.severity import get_severity

    threshold = _FAIL_ON_RANK.get(key)
    if threshold is None:
        console.print(
            f"[yellow]Note:[/yellow] Unknown --fail-on '{fail_on}' "
            f"(use: {', '.join(sorted(_FAIL_ON_RANK))}). Not gating."
        )
        return
    if key == "any":
        tripped = len(items) > 0
        worst = f"{len(items)} problem{'' if len(items) == 1 else 's'}"
    else:
        breaching = [it for it in items if get_severity(_incident_level(it)) <= threshold]
        tripped = len(breaching) > 0
        kinds = "1 problem is" if len(breaching) == 1 else f"{len(breaching)} problems are"
        worst = f"{kinds} {key.upper()} or worse"
    if tripped:
        console.print(f"[bold red]Stopped by --fail-on {key}[/bold red]: {worst}. Exit code 2.")
        raise typer.Exit(code=2)


def _level_color(lvl: str) -> str:
    lvl = lvl.upper()
    if lvl in ("ERROR", "CRITICAL", "FATAL", "EMERGENCY"):
        return "bold red"
    elif lvl in ("WARN", "WARNING"):
        return "bold yellow"
    return "dim"


def _severity(a) -> int:
    # Canonical rank: 0 = most severe. Sort ascending for worst-first.
    return get_severity(a.level)


def _groups_to_rca_entries(groups) -> list:
    return [
        LogEntry(
            level=g.level,
            service=g.service,
            message=f"{g.sample} (occurred ×{g.count:,}, score {g.max_score:.2f})",
            raw=g.sample,
        )
        for g in groups
    ]


def _print_llm_config_hint():
    console.print(
        "[dim]Configure with env vars: LOGLENS_LLM_PROVIDER (openai|azure|groq), "
        "LOGLENS_LLM_API_KEY, LOGLENS_LLM_MODEL — or flags --provider/--api-key/--llm-model.[/dim]"
    )


def _do_rca(rca_input, scores, reasons, source, provider, llm_model, api_key, rca_out=""):
    try:
        cfg = LLMConfig.from_env(provider=provider, model=llm_model, api_key=api_key)
        console.print(
            f"\n🤖 Running AI root-cause analysis via "
            f"[bold]{cfg.provider}[/bold] ([dim]{cfg.model}[/dim])..."
        )
        result = run_rca(rca_input, cfg, scores=scores, reasons=reasons, source_name=source)
        console.print()
        console.print(
            Panel(
                _markdown(result.report),
                title=f"🧠 AI Root-Cause Analysis ({result.provider} / {result.model})",
                border_style="cyan",
            )
        )
        u = result.usage
        console.print(
            f"[dim]Privacy: sent {result.anomalies_sent} anomaly summaries to the LLM — "
            f"never the full log file. "
            f"Tokens: {u.total_tokens:,} (prompt {u.prompt_tokens:,} / completion {u.completion_tokens:,})[/dim]"
        )
        if rca_out:
            save_report(result, rca_out, source_name=source)
            console.print(f"RCA report saved: [green]{rca_out}[/green]")
        return result
    except LLMError as e:
        console.print(f"[bold red][LogLens][/bold red] RCA failed: {e}")
        _print_llm_config_hint()
        return None


def _write_html(
    html_out, source, total_lines, problems, rca_result=None, *, usual=(), note="", span=None,
    days=False,
):  # fmt: skip
    from loglens.application.words import clean, essence, rows_for_page

    rca_md = rca_result.report if rca_result else None
    rca_meta = (
        {
            "provider": rca_result.provider,
            "model": rca_result.model,
            "tokens": rca_result.usage.total_tokens,
        }
        if rca_result
        else None
    )
    html_doc = render_html_report(
        source=source,
        total_lines=total_lines,
        rca_markdown=rca_md,
        rca_meta=rca_meta,
        problems=rows_for_page(problems, days),
        usual=[
            (
                p.count,
                " ".join(
                    x
                    for x in ("" if p.service == "unknown" else p.service, essence(clean(p.text)))
                    if x
                ),
            )
            for p in usual
        ],
        note=note,
        span=span,
    )
    with open(html_out, "w", encoding="utf-8") as f:
        f.write(html_doc)
    Console(stderr=True).print(f"HTML report saved: [green]{_esc(html_out)}[/green]")


def _build_info() -> dict[str, str]:
    """Version + build provenance. Commit/date are baked at build time via a
    generated ``loglens._build`` module, or the ``LOGLENS_COMMIT`` /
    ``LOGLENS_BUILD_DATE`` env vars; otherwise ``unknown``."""
    import platform

    commit = build_date = ""
    try:
        from loglens import _build as _b  # generated in CI, optional

        commit = getattr(_b, "COMMIT", "") or ""
        build_date = getattr(_b, "BUILD_DATE", "") or ""
    except Exception:  # noqa: BLE001
        pass
    commit = (commit or os.environ.get("LOGLENS_COMMIT", "") or "unknown").strip()
    build_date = (build_date or os.environ.get("LOGLENS_BUILD_DATE", "") or "unknown").strip()
    return {
        "version": __version__,
        "commit": commit,
        "build_date": build_date,
        "python": platform.python_version(),
    }


@app.command()
def version(
    as_json: bool = typer.Option(
        False, "--json", help="Machine-readable version info (version, commit, build date, python)."
    ),
):
    """The version, with --json where it was built from."""
    info = _build_info()
    if as_json:
        print(json.dumps(info))
        return
    console.print(f"[bold cyan]LogLens AI[/bold cyan] version [bold]{info['version']}[/bold]")
    if info["commit"] != "unknown" or info["build_date"] != "unknown":
        console.print(
            f"[dim]commit {info['commit']} · built {info['build_date']} · "
            f"python {info['python']}[/dim]"
        )


_FEEDBACK_URL = "https://github.com/LoglensAI/LogLens-AI/issues/new"


@app.command()
def demo(
    html_out: str = typer.Option(
        "", "--html", help="Also save the offline HTML report, e.g. --html demo.html"
    ),
):
    """See it on an example, without a log of your own."""
    from importlib.resources import as_file, files

    console.print(
        Panel(
            "A web app's log: two quiet minutes of normal traffic, then a payment\n"
            "gateway timeout, a crash loop, a config error and a database running out\n"
            "of memory, buried in 155 lines. Watch LogLens find them.",
            title="[bold cyan]LogLens demo[/bold cyan]",
            border_style="cyan",
        )
    )
    argv = ["analyze", "", "--no-learn"]
    if html_out:
        argv += ["--html", html_out]
    with as_file(files("loglens") / "assets" / "demo_incident.log") as demo_log:
        argv[1] = str(demo_log)
        app(argv, standalone_mode=False)
    console.print(
        Panel(
            "[bold]Now try it on your own logs[/bold]\n"
            "  loglens analyze /path/to/app.log         find what went wrong\n"
            "  loglens explain /path/to/app.log         incident cards with timelines\n"
            '  loglens watch "docker logs -f my-api"    flag problems live\n'
            "  loglens analyze app.log --fail-on error  gate a CI/CD build\n\n"
            "Compressed (.gz) and Windows UTF-16 logs work as-is.\n"
            "[bold]Tell us how it went:[/bold] loglens feedback",
            border_style="green",
        )
    )


@app.command()
def feedback():
    """Report a bug or tell us something (prints the details to paste)."""
    import platform
    from urllib.parse import urlencode

    info = _build_info()
    install = "native binary" if getattr(sys, "frozen", False) else "pip / source"
    env = (
        f"LogLens {info['version']} ({install}, commit {info['commit']})\n"
        f"{platform.system()} {platform.release()} {platform.machine()} · "
        f"Python {platform.python_version()}"
    )
    url = f"{_FEEDBACK_URL}?{urlencode({'template': 'beta_feedback.yml', 'environment': env})}"
    console.print(
        Panel(
            f"[bold]Your setup[/bold] (already filled in on the form):\n{escape_markup(env)}\n\n"
            "[bold]Share feedback or a testimonial:[/bold]\n"
            f"[link={url}]{_FEEDBACK_URL}[/link]  (choose [italic]Beta feedback[/italic])\n\n"
            "[dim]Found a bug? The same page has a bug report form. Please never paste "
            "secrets or private log lines.[/dim]",
            title="[bold cyan]Thanks for testing LogLens[/bold cyan]",
            border_style="cyan",
        )
    )
    print(url)


@app.command("help")
def help_command(ctx: typer.Context):
    """Show the list of commands (same as `loglens --help`)."""
    root = ctx.find_root()
    console.print(root.get_help())


def _is_local_file(source: str) -> bool:
    """True for a readable local file path (not a URL / stdin / command stream),
    so auto-scaling only engages where byte-range splitting is meaningful."""
    if not source or source == "stdin":
        return False
    if source.startswith(("http://", "https://", "cmd:")):
        return False
    return os.path.isfile(source)


def _apply_cap_flags(max_cluster_groups: str, max_synonym_vocab: str) -> None:
    """Apply --max-cluster-groups / --max-synonym-vocab for this run.

    They are passed on as the environment variables the detectors read at call
    time, so they also reach parallel workers. Precedence: flag > env > default.
    """
    from loglens.detection import limits

    for raw, env, flag, allow_auto in (
        (max_cluster_groups, limits.ENV_MAX_CLUSTER_GROUPS, "--max-cluster-groups", True),
        (max_synonym_vocab, limits.ENV_MAX_SYNONYM_VOCAB, "--max-synonym-vocab", False),
    ):
        if not raw:
            continue
        value = limits.parse_cap(raw)
        if value is None or (value == "auto" and not allow_auto):
            expected = "a positive integer or 'auto'" if allow_auto else "a positive integer"
            raise typer.BadParameter(f"expected {expected}, got {raw!r}", param_hint=flag)
        os.environ[env] = str(value)


def _warn_model_found_nothing(model: str, problems: int) -> None:
    if model and not problems:
        console.print(
            "The model found nothing. If you expected something, it may have learned from other "
            "logs: compare without [cyan]--model[/cyan], or train it on logs like these."
        )


def _from_epoch(seconds: float | None) -> datetime | None:
    return None if seconds is None else datetime.fromtimestamp(seconds, timezone.utc)


def _problems_in(result: dict) -> list[Any]:
    return [
        Problem(
            str(f.get("level", "")), str(f.get("sample", "")), int(f.get("count", 1)),
            ", ".join(f.get("services", []))[:24], score=float(f.get("score", 0.0)),
            reasons=list(f.get("reasons", [])),
            first=_from_epoch(f.get("first_epoch")), last=_from_epoch(f.get("last_epoch")),
        )
        for f in result["families"]
    ]  # fmt: skip


def _usual_in(result: dict) -> list[Any]:
    return [Problem(c["level"], c["sample"], c["count"], c["service"]) for c in result["constant"]]


def _items_of(result: dict) -> list[dict[str, Any]]:
    from types import SimpleNamespace

    return [
        _item_without_lines(SimpleNamespace(
            template=f["template"], sample=f["sample"], level=f["level"], score=f["score"], count=f["count"],
            service=", ".join(f["services"]), reasons=f["reasons"],
            first_seen=f["first_ts"] or None, last_seen=f["last_ts"] or None,
        ))
        for f in result["families"]
    ]  # fmt: skip


def _run_parallel(
    source: str,
    *,
    mode: str,
    workers: int | None,
    headroom: int | None,
    limit: int,
    as_json: bool,
    started: float,
    model: str = "",
    sort_by: str = "severity",
    learn: bool = True,
    profile: str = "",
    state_dir: str = "",
    html_out: str = "",
    fail_on: str = "",
    own_format: bool = True,
    alert_budget: float = 5.0,
) -> None:
    """``own_format``: it was asked for with --parallel, so JSON has the form of that. When the size
    of the file alone led here, the output is that of any other analysis."""
    import time as _time

    from rich.progress import (
        BarColumn,
        Progress,
        TextColumn,
        TimeElapsedColumn,
        TimeRemainingColumn,
    )

    from loglens.application.autoscale import mem_capped_workers, worker_budget
    from loglens.application.parallel_scan import parallel_analyze_file

    try:
        size_bytes = os.path.getsize(source)
    except OSError:
        size_bytes = 0
    pw = workers if workers else worker_budget(headroom=headroom)
    pw = mem_capped_workers(pw, size_bytes)

    _detail(f"\nSource: [yellow]{source}[/yellow]", highlight=False)
    _detail(
        f"Mode: [bold magenta]⧉ Parallel "
        f"({mode}, {pw} workers)[/bold magenta] [dim]— full detector per byte-range slice; "
        f"results are per-slice approximate (like --turbo), not a whole-file run[/dim]"
    )

    def _total_failure(r: dict) -> bool:
        # Every slice crashed (workers killed — usually OOM on a very large file).
        return r.get("faulted_slices", 0) > 0 and r.get("lines_parsed", 0) == 0

    def _oom_like(r: dict) -> bool:
        # A worker killed mid-run (OOM) shows up as a crash, not as a Python
        # exception; an exception is a bug or bad input, and halving the
        # workers won't help, so say what it was instead of guessing OOM.
        return not r.get("fault_reason", "").startswith("exception")

    def _scan(nw: int, progress=None) -> dict:
        return parallel_analyze_file(
            source,
            mode=mode,
            workers=nw,
            limit=limit,
            model=model,
            answers=known.taught.answers if known else (),
            proved=known.proved if known else None,
            on_progress=progress,
            on_event=None,
        )

    known = _learned_without_lines(source, profile, state_dir) if learn else None

    # Retry with fewer workers on a total failure: halving concurrency roughly
    # halves peak memory, so an OOM-killed scan usually succeeds on the retry.
    if as_json:
        nw = pw
        while True:
            result = _scan(nw)
            if not _total_failure(result) or nw <= 1 or not _oom_like(result):
                break
            nw = max(1, nw // 2)
        result["elapsed_seconds"] = round(_time.perf_counter() - started, 3)
        if own_format or result["faulted_slices"]:
            typer.echo(json.dumps(result, indent=2, sort_keys=True))
        else:
            _emit_json(source, mode, result["lines_read"], result["lines_parsed"], False, _items_of(result), alert_budget, coverage={"scope": "per_slice_detector", "complete": True, "approximate": True})  # fmt: skip
        if result["faulted_slices"]:
            # The result can still be useful, but must not pass a CI gate.
            raise typer.Exit(code=1)
        if html_out:
            _write_html(html_out, source, result["lines_parsed"], in_order(merge(_problems_in(result)), sort_by), usual=_usual_in(result), note="Per-slice analysis; results are approximate.")  # fmt: skip
        _gate(fail_on, _items_of(result), _usual_in(result))
        return

    nw = pw
    result = {}
    while True:
        bar = Progress(
            TextColumn("[bold cyan]  slices"),
            BarColumn(),
            TextColumn("{task.completed}/{task.total}"),
            TimeElapsedColumn(),
            TextColumn("eta"),
            TimeRemainingColumn(),
            console=console,
            transient=True,
        )
        with bar:
            task = bar.add_task("slices", total=nw)

            def _progress(done: int, total: int, _bar=bar, _task=task) -> None:
                _bar.update(_task, completed=done, total=total)

            result = _scan(nw, _progress)
        if not _total_failure(result) or nw <= 1 or not _oom_like(result):
            break
        nw = max(1, nw // 2)
        console.print(
            f"[yellow]Note:[/yellow] all slices faulted (workers likely out of memory) — "
            f"retrying with [bold]{nw}[/bold] worker(s)…"
        )

    if _total_failure(result) and not _oom_like(result):
        console.print(
            "[bold red][LogLens][/bold red] every slice failed: "
            f"{_esc(result['fault_reason'])}\n"
            "Try [bold]--no-auto-scale[/bold] for the exact single-pass run, and please report "
            "this at https://github.com/LoglensAI/LogLens-AI/issues"
        )
        raise typer.Exit(code=1)
    if _total_failure(result):
        console.print(
            "[bold red][LogLens][/bold red] every slice failed even on a single worker — the "
            "scan workers were terminated before parsing any lines.\n"
            "This is almost always the host running out of memory on a very large file (or a "
            "source that can't be read). Try [bold]--no-auto-scale[/bold] for the exact "
            "single-pass run, analyze a smaller portion of the file, or free up memory."
        )
        raise typer.Exit(code=1)

    _detail(
        f"Slices: [bold]{result['slices']}[/bold] "
        f"· Lines: [bold]{result['lines_parsed']:,}[/bold] parsed"
    )
    if result["faulted_slices"]:
        console.print(
            f"[bold red]{result['faulted_slices']} of {result['slices']} parts of the file could "
            f"not be read[/bold red], so problems may be missing: {_esc(result['fault_reason'])}"
        )
    _warn_model_found_nothing(model, result["family_count"])
    incident, _score, why = _assess_incident(result["families"], result["lines_parsed"])
    problems = _problems_in(result)
    if learn:
        _note_reported(problems)
    shown = show_report(
        console, problems,
        order=sort_by,
        lines=result["lines_parsed"], limit=result.get("display_limit", limit),
        note=f"Incident: {'; '.join(why)}" if incident else "",
        always=_usual_in(result),
    )  # fmt: skip
    if html_out:
        _write_html(
            html_out, source, result["lines_parsed"], shown, usual=_usual_in(result),
            note=" ".join(x for x in (f"Incident: {'; '.join(why)}" if incident else "", "Per-slice analysis; results are approximate.", "Incomplete scan: problems may be missing." if result["faulted_slices"] else "") if x),
        )  # fmt: skip
    _detail("Every part was judged on its own; --no-auto-scale judges the file as a whole.")

    try:
        from loglens.application.results_store import default_results_path, save_results

        out = default_results_path(source)
        save_results(out, result)
        _detail(
            f"results saved → explore them with [bold]loglens explore {out}[/bold]",
            highlight=False,
        )
    except OSError as exc:
        _detail(f"[dim]could not save results: {exc}[/dim]")
    _detail(
        f"✓ completed in [bold]{_time.perf_counter() - started:.2f}s[/bold]",
        highlight=False,
    )
    if result["faulted_slices"]:
        raise typer.Exit(code=1)
    _gate(fail_on, _items_of(result), _usual_in(result))


@app.command()
def analyze(
    path: str = typer.Argument(
        None, help="Log source path, URL, or '-' for stdin. Use this or --source."
    ),
    source: str = typer.Option(
        "",
        "--source",
        help="Another way to name the log.",
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Only read it, and say what it is."),
    verbose: bool = typer.Option(
        False, "--verbose", "-v", help="Also show how the log was read and what was measured."
    ),
    workers: int = typer.Option(
        0,
        "--workers",
        min=0,
        help="How many processes at the same time. 0: as many as leave the computer usable.",
        rich_help_panel="For big or difficult logs",
    ),
    deep: bool = typer.Option(
        False,
        "--deep",
        help="Also compare what lines mean, with a neural network on this computer (slower; needs loglensai\\[deep]).",
        rich_help_panel="For big or difficult logs",
    ),
    limit: int = typer.Option(20, "--limit", min=1, help="Show at most this many problems."),
    sort_by: str = typer.Option(
        "severity",
        "--sort-by",
        help="Order: severity (worst first, default), recent, time or service.",
    ),
    turbo: bool = typer.Option(
        False,
        "--turbo",
        help="A quick look at a huge file: by words, level and how rare a line is. Slow requests, password attacks and jobs that stopped are not looked for.",
        rich_help_panel="For big or difficult logs",
    ),
    parallel: bool = typer.Option(
        False,
        "--parallel",
        help="Look at the file in parts, on several cores. LogLens does this by itself above 500,000 lines.",
        rich_help_panel="For big or difficult logs",
    ),
    auto_scale: bool = typer.Option(
        True,
        "--auto-scale/--no-auto-scale",
        help="A very big file is looked at in parts. --no-auto-scale: always as a whole.",
        rich_help_panel="For big or difficult logs",
    ),
    headroom: int = typer.Option(
        -1,
        "--headroom",
        help="Processor cores to leave free (default: about a quarter, at least 1).",
        rich_help_panel="For big or difficult logs",
    ),
    max_exact_lines: int = typer.Option(
        0,
        "--max-exact-lines",
        help="From so many lines on a file is looked at in parts (0: 500,000).",
        rich_help_panel="For big or difficult logs",
    ),
    explain: bool = typer.Option(
        False,
        "--explain",
        help="Show the lines with the highest scores and why, also those that were not told.",
        rich_help_panel="For big or difficult logs",
    ),
    explain_top: int = typer.Option(
        10,
        "--explain-top",
        min=1,
        help="How many lines --explain shows.",
        rich_help_panel="For big or difficult logs",
    ),
    model: str = typer.Option(
        "",
        "--model",
        help="Use a model of `loglens train`: NAME, NAME@VERSION, a file, or auto (the newest).",
    ),
    no_model: bool = typer.Option(
        False, "--no-model", help="Ignore a model that .loglens.toml names."
    ),
    rca: bool = typer.Option(
        False,
        "--rca",
        help="Let a language model write what the root cause may be. It gets the problems, with secrets masked, and never the log.",
        rich_help_panel="With a language model",
    ),
    provider: str = typer.Option(
        "",
        "--provider",
        help="openai, azure or groq (or LOGLENS_LLM_PROVIDER).",
        rich_help_panel="With a language model",
    ),
    llm_model: str = typer.Option(
        "",
        "--llm-model",
        help="Name of the model, or of the deployment at Azure (or LOGLENS_LLM_MODEL).",
        rich_help_panel="With a language model",
    ),
    api_key: str = typer.Option(
        "",
        "--api-key",
        help="Better: LOGLENS_LLM_API_KEY, so that the key is in no list of processes.",
        rich_help_panel="With a language model",
    ),
    rca_out: str = typer.Option(
        "",
        "--rca-out",
        help="Write what the model said to this Markdown file.",
        rich_help_panel="With a language model",
    ),
    html_out: str = typer.Option(
        "", "--html", help="Write a report to share, as one HTML file.", rich_help_panel="Output"
    ),
    as_json_: bool = typer.Option(
        False, "--json", help="The same as --format json.", rich_help_panel="Output"
    ),
    output_format: str = typer.Option(
        "terminal", "--format", help="terminal, or json for scripts.", rich_help_panel="Output"
    ),
    fail_on: str = typer.Option(
        "",
        "--fail-on",
        help="Exit with code 2 if there is a problem of this level or worse: critical, error, warning or any. For pipelines.",
        rich_help_panel="Output",
    ),
    seed: int = typer.Option(
        0,
        "--seed",
        help="Start of the random numbers. The same log gives the same result in any case.",
        rich_help_panel="For big or difficult logs",
    ),
    learn: bool = typer.Option(
        True,
        "--learn/--no-learn",
        help="Remember what is normal in this log, to tell next time what is new. --no-learn: write nothing.",
    ),
    profile: str = typer.Option(
        "",
        "--profile",
        help="A name for what is remembered (default: the path of the log).",
        rich_help_panel="For big or difficult logs",
    ),
    state_dir: str = typer.Option(
        "",
        "--state-dir",
        help="Folder for what is remembered (default: ~/.loglens/baselines).",
        rich_help_panel="For big or difficult logs",
    ),
    alert_budget: float = typer.Option(
        5.0,
        "--alert-budget",
        help="For JSON: so many alerts a day and program would be fine. Is it more?",
        rich_help_panel="For big or difficult logs",
    ),
    max_cluster_groups: str = typer.Option(
        "",
        "--max-cluster-groups",
        help="Above so many different kinds of lines they are not compared with each other (default 40,000; auto: by memory).",
        rich_help_panel="For big or difficult logs",
    ),
    max_synonym_vocab: str = typer.Option(
        "",
        "--max-synonym-vocab",
        help="How many words are looked at for other words with the same meaning (default 2,000).",
        rich_help_panel="For big or difficult logs",
    ),
):
    """Find what is wrong in a log: every problem once, the worst first.

    Example: loglens analyze app.log
    In a pipeline: loglens analyze build.log --fail-on error
    """
    if as_json_:
        output_format = "json"
    _validate_analyze_options(sort_by, output_format, fail_on)
    if provider:
        from loglens.infrastructure.llm.config import SUPPORTED_PROVIDERS

        _choice(provider, SUPPORTED_PROVIDERS, "--provider")
    _apply_cap_flags(max_cluster_groups, max_synonym_vocab)
    from loglens.application.stored_data import keep_policy

    keep_policy()
    source = source or path or ""
    if not source:
        _report_error(
            "provide a log source using either command form:\n"
            "  `loglens analyze <path>`\n"
            "  `loglens analyze --source <path>`",
            output_format.strip().lower() == "json",
        )
        raise typer.Exit(code=1)
    _run_start = time.perf_counter()
    _load()
    _seed_everything(seed)
    as_json = output_format.strip().lower() == "json"
    _show_details(verbose)
    # Set unconditionally: `console` is a module singleton, so a prior JSON run
    # would otherwise leave it quiet and silence this terminal run.
    console.quiet = as_json
    if as_json:
        pass  # stdout stays clean for the JSON payload

    from loglens.detection.filetype import InvalidSourceError, check_source

    try:
        check_source(source)
    except InvalidSourceError as _e:
        _report_error(str(_e), as_json)
        raise typer.Exit(code=1) from None

    model_path = "" if no_model else model.strip()
    if model_path:
        from loglens.application import models

        if model_path == "auto":
            model_path = models.newest()
            if not model_path:
                console.print("[yellow]No trained model yet.[/yellow] Make one: loglens train FILE")
        elif turbo:
            console.print("[yellow]--turbo does not use a model.[/yellow]")
    if model_path:
        try:
            trained = models.find(model_path)
        except (FileNotFoundError, LogLensError) as exc:
            missing = "there is no such file and no model of that name (`loglens models list`)"
            why = missing if isinstance(exc, FileNotFoundError) else str(exc)
            _report_error(f"Could not load model '{model_path}': {why}", as_json)
            raise typer.Exit(code=1) from None

    # --- self-tuning load distribution -----------------------------------
    # For a plain `analyze <file>`, decide by ourselves whether the file is big
    # enough to warrant the fast parallel scan, and how many workers to use while
    # leaving CPU headroom for the user's other work. Explicit --turbo or
    # --no-auto-scale skip the heuristic; non-file sources (URL/stdin/cmd) too.
    use_turbo = turbo
    use_parallel = parallel
    eff_workers = workers
    # A language model and --explain need the lines, which a scan in parts does not keep.
    if auto_scale and not (turbo or parallel or rca or explain) and _is_local_file(source):
        from loglens.application.autoscale import plan_for_file

        plan = plan_for_file(
            source,
            headroom=(None if headroom < 0 else headroom),
            max_exact_lines=(max_exact_lines or None),
        )
        if plan.strategy == "scan":
            use_parallel = True
            mb = plan.size_bytes / 1e6
            _detail(
                f"large input (~{plan.est_lines:,} lines, "
                f"{mb:,.0f} MB): auto-distributing across cores.",
                highlight=False,
            )

    # Explicit --turbo with no --workers given → use the headroom-aware budget.
    if use_turbo and workers <= 0:
        from loglens.application.autoscale import worker_budget

        eff_workers = worker_budget(headroom=(None if headroom < 0 else headroom))

    if use_parallel and _is_local_file(source):
        _run_parallel(
            source,
            mode=("deep" if deep else "fast"),
            workers=(workers if workers > 0 else None),
            headroom=(None if headroom < 0 else headroom),
            limit=limit,
            as_json=as_json,
            started=_run_start,
            model="" if deep else model_path,
            sort_by=sort_by.strip().lower(),
            learn=learn,
            profile=profile,
            state_dir=state_dir,
            html_out=html_out,
            fail_on=fail_on,
            own_format=parallel,
            alert_budget=alert_budget,
        )
        return

    async def _run():

        if use_turbo:
            _detail(f"\nSource: [yellow]{source}[/yellow]")
            _detail(
                "Mode: [bold magenta]⚡ Turbo (parallel scan)[/bold magenta] "
                "[dim]— template scan, bounded temporal analysis; skips embeddings and trained models[/dim]"
            )
            loop = asyncio.get_running_loop()
            _known = _learned_without_lines(source, profile, state_dir) if learn else None
            copied = "" if _is_local_file(source) else await _as_file(source)
            try:
                with console.status("[magenta]⚡ Turbo scanning…[/magenta]", spinner="dots"):
                    res = await loop.run_in_executor(
                        None,
                        functools.partial(
                            turbo_scan,
                            copied or source,
                            workers=(eff_workers if eff_workers else None),
                            known=_known,
                        ),
                    )
            finally:
                if copied:
                    os.unlink(copied)
            _detail(f"Workers: [bold]{res.workers}[/bold]")
            _detail(
                f"Lines: [bold]{res.parsed_lines:,}[/bold] parsed "
                "[dim](turbo counts parsed lines directly)[/dim]"
            )
            _detail(
                f"Unique templates: [bold]{len(res.templates):,}[/bold]  "
                f"(redundancy [green]{res.redundancy() * 100:.1f}%[/green])"
            )
            anomalies = res.anomalies()
            _assess_items = [
                {"level": a.level, "count": a.count, "score": a.score, "message": a.sample}
                for a in anomalies
            ]
            is_incident, inc_score, inc_reasons = _assess_incident(_assess_items, res.parsed_lines)
            limitations = ["embeddings", "general numeric parameter detection", "trained model"]
            if not res.temporal_checked:
                limitations.append("whole-log temporal signals")
            warning = (
                "Turbo did not evaluate: "
                + ", ".join(limitations)
                + ". Use fast/parallel for comprehensive analysis."
            )

            always = [
                Problem(t.level, t.sample, t.count, program(t.service))
                for t in res.templates
                if not t.is_anomaly() and is_failure(t.level, t.sample, t.template)
                and not any(r.startswith("state printed") for r in t.reasons)
            ]  # fmt: skip
            shown = [
                Problem(SESSION if a.sessions else a.level, a.sample, a.count, program(a.service), reasons=list(a.reasons or []), sessions=a.sessions)
                for a in anomalies
            ]  # fmt: skip
            if as_json:
                shown = in_order(merge(shown))
            else:
                shown = show_report(
                    console, shown, lines=res.parsed_lines, limit=limit,
                    note=f"Incident: {'; '.join(inc_reasons)}" if is_incident else "",
                    always=always, verbose=verbose,
                )  # fmt: skip
                _say_taught(_known, False)
                # Limits remain visible even for a negative result.
                console.print(f"[yellow]{warning}[/yellow]")

            rca_result = None
            rca_entries = []
            if anomalies:
                rca_entries = [
                    LogEntry(
                        level=a.level,
                        service=a.service,
                        message=f"{a.sample} (occurred ×{a.count:,}, score {a.score})",
                        raw=a.sample,
                    )
                    for a in anomalies
                ]

            if rca and rca_entries:
                rca_result = _do_rca(
                    rca_entries, [], [], source, provider, llm_model, api_key, rca_out
                )
            elif rca:
                console.print("[dim]RCA skipped — no anomalies to analyze.[/dim]")

            if html_out:
                _write_html(
                    html_out,
                    source,
                    res.parsed_lines,
                    shown,
                    rca_result,
                    usual=always,
                    note=warning,
                )

            # --- machine-readable output + CI/CD gating ---
            # Turbo is a byte-range/template scan, so it has no per-line numbers;
            # line_numbers[] is intentionally empty here (use fast mode for those).
            turbo_items = [_item_without_lines(a) for a in anomalies]
            if as_json:
                # incident/score/reasons are recomputed from items inside _emit_json.
                _emit_json(
                    source,
                    "turbo",
                    res.total_lines,
                    res.parsed_lines,
                    False,
                    turbo_items,
                    alert_budget,
                    coverage={
                        "scope": "template_scan",
                        "complete": True,
                        "approximate": True,
                        "temporal_checked": res.temporal_checked,
                        "critical_gate_complete": False,
                        "not_evaluated": limitations,
                    },
                )
            _gate(fail_on, turbo_items, always)
            if fail_on.strip().lower() not in ("", "none") and not res.temporal_checked:
                console.print(
                    "[yellow]Incomplete temporal coverage: use fast/parallel for the gate. Exit code 3.[/yellow]"
                )
                raise typer.Exit(code=3)
            return  # turbo done — skip the classic pipeline

        _detail(f"\nSource: [yellow]{source}[/yellow]")
        entries, line_count, fmt, fmt_conf, _layout = await _collect_entries(source)
        sample_entry = entries[0] if entries else None
        _detail(f"Detected format: [yellow]{fmt}[/yellow] [dim](confidence {fmt_conf:.0%})[/dim]")
        _detail(f"Lines: [bold]{line_count:,}[/bold] read → [bold]{len(entries):,}[/bold] parsed")

        if dry_run:
            console.print(
                f"{line_count:,} lines, {len(entries):,} entries, format {fmt} "
                f"({fmt_conf:.0%} sure)", highlight=False,
            )  # fmt: skip
            return

        if not entries:
            if as_json:
                _emit_json(
                    source, "deep" if deep else "fast", line_count, 0, False, [], alert_budget
                )
            else:
                console.print(
                    "[bold yellow][LogLens][/bold yellow] No log entries found "
                    "(the source is empty or has only blank lines)."
                )
            return

        if deep:
            _detail(
                "Mode: [bold magenta]🧠 Deep (neural embeddings)[/bold magenta] "
                "[dim]— signals: neural embeddings + clustering + timing + severity + keywords[/dim]"
            )
        else:
            _detail(
                "Mode: [bold green]⚙ Fast (TF-IDF embeddings)[/bold green] "
                "[dim]— signals: TF-IDF clustering + timing + severity + keywords[/dim]"
            )
        # --- self-learning baseline (zero-touch memory) ---
        # Load what we've learned as "normal" for this source so genuinely new
        # templates score as novel; after detection we fold this run's normal lines
        # back in, so the next run is smarter. No training step, no user action.
        from loglens.application import baseline_store as _bstore

        _bkey = _bstore.baseline_key(source, profile)
        _sdir = state_dir or None
        _baseline, learning = _what_was_learned(_bkey, _sdir) if learn else (None, False)
        _known = _what_is_known(_baseline, entries) if learn else None

        # --- anomaly detection ---
        from loglens.detection.run import RunConfig, run

        doing = "🧠 Reading with the neural model" if deep else "🔍 Detecting anomalies"
        with console.status(f"[bold cyan]{doing}…[/bold cyan]", spinner="dots"):
            _det = run(
                entries, RunConfig(mode="deep" if deep else "fast", seed=seed), baseline=_baseline,
                known=_known,
            )  # fmt: skip
        anomalies, labels = _det.anomalies, _det.labels
        _detail(f"Unique templates: [bold]{_det.meta.get('unique_templates', 0):,}[/bold]")
        summary = cluster_summary(labels)

        if learning:
            _anom_ids = {id(a) for a in anomalies}
            _flagged_mask = [id(e) in _anom_ids for e in entries]
            _updated = _bstore.update_baseline(_baseline, entries, _flagged_mask)
            if _known is not None and _known.endings:
                _updated["endings"] = _known.endings
        else:
            _updated = None

        if model_path:
            import numpy as np

            from loglens.application import models

            keep, sure, new = trained.predict(
                entries, np.array([getattr(e, "anomaly_score", 0.0) for e in entries], dtype=float)
            )
            keep &= ~new | np.array([_keep_info_anomaly(e) for e in entries], dtype=bool)
            for e, kept, s, n in zip(
                entries, keep.tolist(), sure.tolist(), new.tolist(), strict=True
            ):
                e.anomaly_score = s
                if kept:
                    e.anomaly_reasons = [models.reason(s, n), *(e.anomaly_reasons or [])]
            anomalies = [e for e, kept in zip(entries, keep, strict=True) if kept]
            strange = trained.strange(entries)
            if strange > models.STRANGE:
                console.print(
                    f"[yellow]{strange:.0%} of these lines are of kinds that this model never "
                    "saw.[/yellow] Train it again with newer lines."
                )

        if explain:
            ranked = sorted(entries, key=lambda e: getattr(e, "anomaly_score", 0.0), reverse=True)[
                : max(1, explain_top)
            ]
            console.print()
            console.print(
                Panel(
                    "\n".join(
                        f"[bold]{getattr(e, 'anomaly_score', 0.0):.3f}[/bold] "
                        f"[{'red' if getattr(e, 'anomaly_score', 0) >= 0.70 else 'yellow'}]"
                        f"\\[{_esc(e.level)}][/] [cyan]{_esc(e.service)}[/cyan] {_esc(e.message[:70])}\n"
                        f"        [dim]{_esc('; '.join(getattr(e, 'anomaly_reasons', [])) or 'no signals')}[/dim]"
                        for e in ranked
                    ),
                    title=f"[bold cyan]TOP {len(ranked)} SCORED ENTRIES "
                    f"(threshold 0.70)[/bold cyan]",
                    border_style="cyan",
                )
            )

        # --- severity ranking (suppress INFO false positives) ---
        # A trained model has the last word, also about INFO lines.
        filtered_anomalies = [a for a in anomalies if model_path or _keep_info_anomaly(a)]
        filtered_anomalies += _det.facts

        # Sort the *members* (affects which sample/reasons a family shows first).
        if sort_by == "severity":
            filtered_anomalies.sort(key=_severity)
        elif sort_by == "service":
            filtered_anomalies.sort(key=lambda a: a.service)
        # "time" / "recent" = keep original (chronological) member order

        # --- Phase 1: template grouping (families, ×N) ---
        groups = group_anomalies(filtered_anomalies)
        incident, inc_score, inc_reasons = _assess_incident(
            [
                {"level": g.level, "count": g.count, "score": g.max_score, "message": g.sample}
                for g in groups
            ],
            len(entries),
        )
        _detail(
            f"{summary['clusters']} clusters, {len(anomalies):,} unusual lines, "
            f"incident score {inc_score:.2f}"
        )

        # Routineness (D11) — descriptive badge only, never changes a score.
        from loglens.detection.routineness import compute_routineness
        from loglens.detection.timeutil import time_of

        _rmap = compute_routineness(entries, baseline=_baseline)

        problems = problems_of(filtered_anomalies, groups, entries)
        if _updated is not None:
            _updated["problems"] = remember(
                problems, _baseline.get("problems") if _baseline else None, time.time()
            )
            try:
                _bstore.save_baseline(_bkey, _updated, _sdir)
                _detail(
                    f"Learned {_updated['total']:,} normal lines of {len(_updated['templates']):,} "
                    f"kinds in {_updated['learned_runs']} run(s)"
                )
            except OSError as _exc:
                console.print(f"[yellow]What was learned could not be saved:[/yellow] {_esc(_exc)}")
        if learn and problems:
            _note_reported(problems, source)
        note = f"Incident: {'; '.join(inc_reasons)}" if incident else ""
        always = [] if model_path else left_out(entries, anomalies)
        order = sort_by.strip().lower()
        shown = in_order(merge(problems), order) if as_json else problems
        ends = [clock_of(t) for e in (entries[0], entries[-1]) if (t := time_of(e)) is not None] if entries else []  # fmt: skip
        days = len(ends) == 2 and ends[0] // 86_400 != ends[1] // 86_400
        if not as_json:
            shown = show_report(
                console,
                problems,
                days=days,
                lines=max(line_count, len(entries)),
                limit=limit,
                order=order,
                note=note,
                always=always,
                verbose=verbose,
            )
            _say_taught(_known, console.is_terminal and bool(problems))
        _gtimes = {id(g): [time_of(filtered_anomalies[i]) for i in g.indices] for g in groups}
        if groups:
            suppressed = len(anomalies) - len(filtered_anomalies)
            if suppressed:
                _detail(
                    f"[dim]{suppressed} unusual INFO lines without a sign of failure left out[/dim]"
                )

            # --- calibrated alert budget (D14): measured alerts/day vs budget --------
            from loglens.detection.calibration import calibrate

            _bud_dts = [d for gid in _gtimes for d in _gtimes[gid] if d is not None]
            _window = (
                (max(_bud_dts) - min(_bud_dts)).total_seconds() if len(_bud_dts) >= 2 else None
            )
            _budgets = calibrate(
                [(g.service, g.max_score) for g in groups],
                budget_per_day=alert_budget,
                window_seconds=_window,
            )
            _over = [b for b in _budgets if b.within_budget is False]
            # A daily rate extrapolated from under an hour of log is noise, not a
            # signal; stay quiet (the JSON report still carries the numbers).
            if _window is not None and _window < 3600:
                pass
            elif _over:
                parts = [
                    f"[yellow]{b.service}[/yellow] ~{b.measured_per_day:g}/day" for b in _over[:4]
                ]
                basis = _over[0].basis
                _detail(
                    f"[dim]Alert budget (~{alert_budget:g}/day/service): "
                    f"⚠ over for {', '.join(parts)}"
                    + (f" [dim](rate {basis})[/dim]" if basis != "measured" else "")
                    + "[/dim]"
                )
            elif _budgets:
                _detail(f"[dim]Alert budget (~{alert_budget:g}/day/service): ✓ within budget[/dim]")
        else:
            _warn_model_found_nothing(model_path, 0)

        # --- AI root-cause analysis (classic path) ---
        # Phase 1: send ONE representative entry per family (×N in message) — far cheaper tokens
        rca_result = None
        rca_input = []
        if groups:
            rca_input = _groups_to_rca_entries(groups)
        if rca:
            if rca_input:
                scores = [g.max_score for g in groups]
                reasons = ["; ".join(g.reasons) for g in groups]
                rca_result = _do_rca(
                    rca_input, scores, reasons, source, provider, llm_model, api_key, rca_out
                )
            else:
                console.print("[dim]RCA skipped — no anomalies to analyze.[/dim]")

        # --- HTML report (Phase 3: with score distribution) ---
        if html_out:
            _write_html(
                html_out, source, max(line_count, len(entries)), shown, rca_result,
                usual=always, note=note, span=(min(ends), max(ends)) if len(ends) == 2 else None,
                days=days,
            )  # fmt: skip

        # --- machine-readable output + CI/CD gating ---
        # Map each entry's identity to its 1-based line number so families can
        # carry real line_numbers[] (unblocks benchmarking against labels.json).
        line_of = {id(e): i + 1 for i, e in enumerate(entries)}
        classic_items = [
            _family_item(g, [filtered_anomalies[i] for i in g.indices], line_of, _rmap)
            for g in groups
        ]
        if as_json:
            _emit_json(
                source,
                "deep" if deep else "fast",
                line_count,
                len(entries),
                incident,
                classic_items,
                alert_budget,
            )
        _gate(fail_on, classic_items, always)

        if verbose and sample_entry:
            table = Table(title="Sample Parsed Entry")
            table.add_column("Field", style="cyan")
            table.add_column("Value", style="white")
            table.add_row("timestamp", sample_entry.timestamp)
            table.add_row("level", sample_entry.level)
            table.add_row("service", sample_entry.service)
            table.add_row("message", sample_entry.message)
            console.print(table)

    from loglens.detection.run import no_gc

    with no_gc():
        from loglens.detection.run import no_gc

    with no_gc():  # hundreds of thousands of entries are made, and none of them is a cycle
        asyncio.run(_run())
    _elapsed = time.perf_counter() - _run_start
    _detail(
        f"✓ completed in [bold]{_elapsed:.2f}s[/bold]",
        highlight=False,
    )


_IMPACT_STYLE = {
    "blocking": ("⛔ Blocking", "red"),
    "non-blocking": ("⚠ Non-blocking", "yellow"),
    "unknown": ("❓ Unknown", "dim"),
}


def _explain_frames_str(frames: list) -> str:
    """Render a frame chain as ``a.py:10 in f → b.py:20 (lib)``, library frames dimmed."""
    from rich.markup import escape

    parts = []
    for f in frames[:8]:
        loc = escape(f.basename + (f":{f.line}" if f.line is not None else ""))
        if f.func:
            loc += f" in {escape(f.func)}"
        parts.append(f"[dim]{loc} (lib)[/dim]" if f.is_library else loc)
    return " → ".join(parts)


@app.command()
def explain(
    path: str = typer.Argument(
        None, help="Log source path, URL, or '-' for stdin. Use this or --source."
    ),
    source: str = typer.Option("", "--source", help="Log source: file path, URL, or stdin"),
    last: str = typer.Option(
        "24h",
        "--last",
        help="Look back this far from the newest event: 24h, 6h, 2d, 90m (default 24h).",
    ),
    since: str = typer.Option(
        "", "--since", help="Absolute lower bound, e.g. '2024-01-01 00:00:00' (overrides --last)."
    ),
    until: str = typer.Option(
        "", "--until", help="Absolute upper bound (default: the newest event in the log)."
    ),
    now: bool = typer.Option(
        False,
        "--now",
        help="Anchor the window to wall-clock now instead of the log's newest event.",
    ),
    top: int = typer.Option(20, "--top", min=1, help="Show at most this many problems."),
    sort_by: str = typer.Option(
        "severity", "--sort-by", help="Order: severity (worst first, default) or recent."
    ),
    buckets: int = typer.Option(24, "--buckets", help="Sparkline resolution across the window."),
    plain: bool = typer.Option(
        False,
        "--plain",
        help="Non-technical view: show What / Impact / When / File only (hide trace & internals).",
    ),
    impact_filter: str = typer.Option(
        "",
        "--impact",
        help="Only show families with this impact: blocking | non-blocking | unknown.",
    ),
    output_format: str = typer.Option("terminal", "--format", help="terminal (default) | json"),
    seed: int = typer.Option(
        0, "--seed", help="Reproducible runs (same input + seed → identical)."
    ),
    profile: str = typer.Option("", "--profile", help="Baseline name (for novelty/routineness)."),
    state_dir: str = typer.Option("", "--state-dir", help="Where baselines are stored."),
    no_learn: bool = typer.Option(
        False, "--no-learn", help="Ignore the learned baseline (explain reads it, never writes)."
    ),
):
    """The problems of a log with their place in the code, the path there and what followed.

    Without a time range: the last 24 hours of the log.
    """
    source = _require_source(source or path or "", "explain")
    output_format = _choice(output_format, _FORMAT_CHOICES, "--format")
    sort_by = _choice(sort_by, ("severity", "recent"), "--sort-by")
    impact_filter = _choice(impact_filter, _IMPACT_CHOICES, "--impact", allow_empty=True)
    dur = _parse_last(last)
    since_dt = _parse_bound(since, "--since")
    until_dt = _parse_bound(until, "--until")
    if since_dt and until_dt and since_dt > until_dt:
        raise typer.BadParameter(f"{since!r} is after --until {until!r}", param_hint="--since")
    import datetime as _dt

    from loglens.application.api import analyze_entries as _analyze_entries
    from loglens.detection.grouping import group_anomalies as _group
    from loglens.detection.overall import FACT, covered, lasted
    from loglens.detection.routineness import compute_routineness, confidence_label
    from loglens.detection.run import RunConfig
    from loglens.detection.timeutil import (
        bucketize,
        sparkline,
        time_of,
    )
    from loglens.detection.trace import primary_site, raw_block, reconstruct_trace

    _load()
    _seed_everything(seed)
    as_json = output_format.strip().lower() == "json"
    # Unconditional: reset the shared console so a prior JSON run can't silence this one.
    console.quiet = as_json

    from loglens.detection.filetype import InvalidSourceError, check_source

    try:
        check_source(source)
    except InvalidSourceError as _e:
        console.print(f"[bold red][LogLens][/bold red] {_e}")
        raise typer.Exit(code=1) from None

    # Read (never write) the learned baseline so novelty + routineness `age` are informed.
    from loglens.application import baseline_store as _bstore

    _sdir = state_dir or None
    _baseline = None
    if not no_learn:
        _baseline, _ = _what_was_learned(_bstore.baseline_key(source, profile), _sdir)

    # Use the same ingestion as `analyze` (sniffs format + recovers the service
    # column) so cards show real services, then score via the shared engine.
    entries, _line_count, _fmt, _fmt_conf, _layout = asyncio.run(_collect_entries(source))
    res = _analyze_entries(entries, RunConfig(mode="fast"), baseline=_baseline, fmt=_fmt)
    entries = res.entries
    # What `analyze` would not show is not a problem here either.
    told = covered(a.entry for a in res.anomalies)
    anoms = [
        a for a in res.anomalies
        if a.entry is None or (_keep_info_anomaly(a.entry) and id(a.entry) not in told)
    ]  # fmt: skip
    rmap = compute_routineness(entries, baseline=_baseline)

    # --- resolve the time window ------------------------------------------- #
    dated = [(a, time_of(a)) for a in anoms]
    parsed = [(a, d) for a, d in dated if d is not None]
    undated = [a for a, d in dated if d is None]

    times = [d for e in entries[-200:] if (d := time_of(e)) is not None]
    newest = max([d for _, d in parsed] + times, default=None)
    anchor = _dt.datetime.now(_dt.timezone.utc).replace(tzinfo=None) if now else newest
    win_hi = until_dt or anchor
    win_lo = since_dt or (win_hi - dur if win_hi else None)

    if win_lo is not None and win_hi is not None:
        in_window = [(a, d) for a, d in parsed if win_lo <= d <= win_hi]
        windowed = True
    else:  # no usable timestamps — explain everything, and say so
        in_window = dated  # type: ignore[assignment]
        undated, windowed = [], False

    # --- group the in-window anomalies ------------------------------------- #
    win_anoms = [a for a, _ in in_window]
    win_dts = {id(a): d for a, d in in_window if d is not None}
    groups = _group(
        win_anoms,
        scores=[a.score for a in win_anoms],
        reasons=[list(a.reasons) for a in win_anoms],
    )

    def _members(g):
        return [win_anoms[i] for i in g.indices]

    def _g_times(g):
        ds = [win_dts[id(m)] for m in _members(g) if win_dts.get(id(m)) is not None]
        return (min(ds), max(ds)) if ds else (None, None)

    # order newest-first
    _MIN = _dt.datetime.min
    groups.sort(key=lambda g: _g_times(g)[1] or _MIN, reverse=True)

    from loglens.detection.diagnosis import diagnose

    def _recovery_after(idx: int | None, service: str) -> bool:
        """Does a later line from the same service signal recovery? (→ non-blocking)"""
        from loglens.detection.diagnosis import _RECOVERY

        if idx is None:
            return False
        for e in entries[idx + 1 : idx + 400]:
            if getattr(e, "service", "") == service:
                low = (getattr(e, "raw", "") or e.message).lower()
                if any(w in low for w in _RECOVERY):
                    return True
        return False

    def _lines_of(a) -> int:
        """What a whole time of slow requests is about: more than its one line."""
        return int(((a.entry.metadata.get(FACT) or {}).get("count", 0)) if a.entry is not None else 0)  # fmt: skip

    # --- build structured records (used by both terminal + json) ----------- #
    records = []
    for g in groups:
        members = _members(g)
        first_dt, last_dt = _g_times(g)
        rep = max(members, key=lambda m: m.score)  # representative for the trace
        if rep.entry is not None and FACT in rep.entry.metadata:
            first_dt, last_dt = lasted(rep.entry)
        frames = (
            reconstruct_trace(entries, rep.index) if getattr(rep, "index", None) is not None else []
        )
        site = primary_site(frames)
        _ridx = getattr(rep, "index", None)
        diag_text = (
            raw_block(entries, _ridx)
            if _ridx is not None
            else (getattr(rep, "raw", "") or rep.message)
        )
        diag = diagnose(
            diag_text,
            frames,
            level=g.level,
            recovery_follows=_recovery_after(getattr(rep, "index", None), g.service),
        )
        r = rmap.get(g.template)
        conf, conf_adj = confidence_label(g.max_score, r)
        times = [win_dts[id(m)] for m in members if win_dts.get(id(m)) is not None]
        spark = ""
        if windowed and win_lo and win_hi and times:
            spark = sparkline(bucketize(times, win_lo, win_hi, buckets))
        records.append(
            {
                "level": g.level,
                "service": g.service,
                "template": g.template,
                "template_id": _template_id(g.template or g.sample),
                "message": g.sample,
                "score": round(g.max_score, 4),
                "count": _lines_of(rep) or g.count,
                "first_seen": first_dt.isoformat() if first_dt else None,
                "last_seen": last_dt.isoformat() if last_dt else None,
                "frequency": g.count,
                "sparkline": spark,
                "trace_kind": diag.trace_kind,
                "impact": diag.impact,
                "impact_reason": diag.impact_reason,
                "exception_type": diag.exception_type,
                "origin": diag.origin,
                "origin_detail": diag.origin_detail,
                "headline": diag.headline,
                "where": diag.where_human,
                "site": site.location() if site else None,
                "trace": [f.location() for f in frames[:8]],
                "confidence": conf,
                "confidence_value": round(conf_adj, 4),
                "r_value": round(r.r, 4) if r and r.r is not None else None,
                "r_status": r.status if r else "unknown",
                "reasons": list(getattr(g, "reasons", []) or [])
                + ([r.note] if r and r.note else []),
                "_first_dt": first_dt,
                "_last_dt": last_dt,
                "_frames": frames,
                "_site": site,
                "_diag": diag,
            }
        )

    if sort_by == "severity":
        records.sort(key=lambda r: (max(2, get_severity(r["level"])), -r["score"], -r["count"]))
    explain_incidents = _build_incidents(source, records)

    _imp = impact_filter.strip().lower()
    if _imp:
        records = [r for r in records if r["impact"] == _imp]

    if as_json:
        payload = {
            "schema": "loglens.explain.v1",
            "version": __version__,
            "source": source,
            "window": {
                "from": win_lo.isoformat() if win_lo else None,
                "to": win_hi.isoformat() if win_hi else None,
                "anchored_to": "wall-clock" if now else "newest-event",
                "applied": windowed,
            },
            "anomaly_families": len(records),
            "events_in_window": len(win_anoms),
            "undated_events": len(undated),
            "impact_summary": {
                k: sum(1 for r in records if r["impact"] == k)
                for k in ("blocking", "non-blocking", "unknown")
            },
            "incidents": explain_incidents,
            "anomalies": [
                {k: v for k, v in rec.items() if not k.startswith("_")} for rec in records
            ],
        }
        print(json.dumps(payload, indent=2))
        return

    if windowed and win_lo is not None and win_hi is not None:
        where = f"{win_lo:%Y-%m-%d %H:%M} to {win_hi:%Y-%m-%d %H:%M}"
        if not (since or until or now):
            where += f" (the last {last} of this log)"
    else:
        where = "the whole log: its lines have no time"
    show_incident(console, records, where, len(undated), top=top, short=plain)
    if len(records) > top:
        console.print(f"[dim]{len(records) - top:,} more: --top {len(records)}[/dim]")


@app.command()
def ask(
    first: str = typer.Argument(
        ...,
        metavar="[PATH] QUESTION",
        help='Log path then question: loglens ask app.log "why did db degrade?" '
        "(or just the question with --source).",
    ),
    second: str = typer.Argument(None, hidden=True),
    source: str = typer.Option("", "--source", help="Log source: file path"),
    deep: bool = typer.Option(False, "--deep", help="Use neural embeddings for detection"),
    provider: str = typer.Option("", "--provider", help="LLM provider: openai | azure | groq"),
    llm_model: str = typer.Option("", "--llm-model", help="LLM model / Azure deployment name"),
    api_key: str = typer.Option(
        "", "--api-key", help="LLM API key (prefer env LOGLENS_LLM_API_KEY)"
    ),
):
    """Ask a question about a log in your own words (uses an AI model, needs its key)."""
    if second is not None:
        path, question = first, second
    else:
        path, question = "", first
    source = _require_source(source or path, "ask", example='"why did db degrade?"')
    _load()
    try:  # fail fast on a missing LLM setup, before spending time on detection
        LLMConfig.from_env(provider=provider, model=llm_model, api_key=api_key)
    except LLMError as e:
        console.print(f"[bold red][LogLens][/bold red] {e}")
        _print_llm_config_hint()
        raise typer.Exit(code=1) from None

    async def _run():
        console.print(f"\nSource: [yellow]{source}[/yellow]")
        entries, _line_count, _fmt, _fmt_conf, _layout = await _collect_entries(source)
        if not entries:
            console.print("[bold red]No valid log entries found.[/bold red]")
            raise typer.Exit(code=1)

        from loglens.detection.run import RunConfig, run

        console.print(f"Detecting anomalies locally on [bold]{len(entries):,}[/bold] entries...")
        anomalies = run(entries, RunConfig(mode="deep" if deep else "fast")).anomalies
        console.print(f"Anomalies found: [bold red]{len(anomalies):,}[/bold red]")

        try:
            cfg = LLMConfig.from_env(provider=provider, model=llm_model, api_key=api_key)
            console.print(f"🤖 Asking [bold]{cfg.provider}[/bold] ([dim]{cfg.model}[/dim])...")

            groups = group_anomalies(anomalies)
            ranked = [
                LogEntry(
                    level=g.level,
                    service=g.service,
                    message=f"{g.sample} (occurred ×{g.count:,}, score {g.max_score:.2f})",
                    raw=g.sample,
                )
                for g in groups
            ]
            scores = [g.max_score for g in groups]
            reasons = ["; ".join(g.reasons) for g in groups]
            result = run_ask(
                question, ranked, cfg, scores=scores, reasons=reasons, source_name=source
            )
            console.print()
            console.print(
                Panel(
                    _markdown(result.report),
                    title=f"💬 {question[:80]}",
                    border_style="cyan",
                )
            )
            u = result.usage
            console.print(
                f"[dim]Sent {result.anomalies_sent} anomaly summaries. "
                f"Tokens: {u.total_tokens:,} (prompt {u.prompt_tokens:,} / completion {u.completion_tokens:,})[/dim]"
            )
        except LLMError as e:
            console.print(f"[bold red][LogLens][/bold red] Ask failed: {e}")
            _print_llm_config_hint()
            raise typer.Exit(code=1) from None

    asyncio.run(_run())


@app.command()
def benchmark(
    dataset: str = typer.Argument(..., help="Path to labeled log file"),
    fmt: str = typer.Option("bgl", "--format", help="Label format: bgl | jsonl | labeled"),
    limit: int = typer.Option(None, "--limit", help="Max lines to load (default: all)"),
    grid: bool = typer.Option(False, "--grid", help="Grid-search feature_weight x threshold"),
    supervised: bool = typer.Option(
        False, "--supervised", help="Also train a model on the first 70% and test it on the rest."
    ),
    min_f1: float = typer.Option(None, "--min-f1", help="Fail (exit 1) if baseline F1 below this"),
):
    """Measure detection accuracy (precision/recall/F1) on a labeled dataset."""
    fmt = _choice(fmt, _LABEL_FORMAT_CHOICES, "--format")
    from loglens.detection.benchmark import run_benchmark

    _load()
    console.print(f"\nBenchmarking: [yellow]{dataset}[/yellow] ([dim]format={fmt}[/dim])")

    with console.status("[cyan]Parsing, embedding, detecting...[/cyan]"):
        out = cast(
            "dict[str, Any]",
            run_benchmark(dataset, fmt=fmt, limit=limit, do_grid=grid, do_supervised=supervised),
        )

    if out.get("entries", 0) == 0:
        console.print("[bold red]No entries loaded — check path/format.[/bold red]")
        raise typer.Exit(code=1)

    console.print(
        f"Loaded [bold]{out['entries']:,}[/bold] entries, "
        f"[bold red]{out['positives']:,}[/bold red] labeled anomalies\n"
    )

    table = Table(title="Detection Accuracy", show_header=True, header_style="bold cyan")
    table.add_column("Method", style="white")
    table.add_column("Precision", justify="right")
    table.add_column("Recall", justify="right")
    table.add_column("F1", justify="right", style="bold")

    def _row(name, m):
        table.add_row(name, f"{m['precision']:.3f}", f"{m['recall']:.3f}", f"{m['f1']:.3f}")

    baseline = out["baseline"]
    _row("Without training", baseline)
    if "supervised" in out:
        _row("After training (later 30%)", out["supervised"])
    console.print(table)

    if "grid_best_f1" in out:
        p = out["grid_best_params"]
        console.print(
            f"\nGrid-search best F1: "
            f"[bold green]{out['grid_best_f1']:.3f}[/bold green] @ "
            f"feature_weight=[yellow]{p['feature_weight']}[/yellow], "
            f"threshold=[yellow]{p['flag_threshold']}[/yellow]"
        )
        console.print("[dim]  → bake these into embeddings.py / detector.py defaults[/dim]")

    if min_f1 is not None:
        f1 = baseline["f1"]
        if f1 < min_f1:
            console.print(f"\n[bold red]✗ FAIL: F1 {f1:.3f} < required {min_f1:.3f}[/bold red]")
            raise typer.Exit(code=1)
        console.print(f"\n[bold green]✓ PASS: F1 {f1:.3f} >= {min_f1:.3f}[/bold green]")


@app.command()
def bench(
    source: str = typer.Argument(..., help="Log file to benchmark against"),
    modes: str = typer.Option("fast,turbo", "--modes", help="Comma-separated: fast,deep,turbo"),
    workers: int = typer.Option(4, "--workers"),
    out: str = typer.Option(None, "--out", help="Write markdown results to this file"),
):
    """Measure processing speed (throughput) across modes on a log file."""
    mode_list = [_choice(m, _BENCH_MODE_CHOICES, "--modes") for m in modes.split(",") if m.strip()]
    if not mode_list:
        raise typer.BadParameter("give at least one mode", param_hint="--modes")
    from loglens.detection.speedbench import bench_file, to_markdown

    _load()
    console.print(f"\nBenchmarking [yellow]{source}[/yellow] — modes: {mode_list}")
    results = bench_file(source, mode_list, workers=workers)

    table = Table(title="LogLens Speed Benchmark", header_style="bold cyan")
    for col in ["Mode", "Lines", "Time (s)", "Lines/s", "Anomalies", "Peak RAM (MB)"]:
        table.add_column(col, justify="right")
    for r in results:
        table.add_row(
            r.mode,
            f"{r.lines:,}",
            str(r.seconds),
            f"{r.lines_per_s:,}",
            str(r.anomalies),
            str(r.peak_mb),
        )
    console.print(table)

    if out:
        with open(out, "w", encoding="utf-8") as f:
            f.write(to_markdown(results, source))
        console.print(f"Results saved: [green]{out}[/green]")


@app.command("bench-suite")
def bench_suite(
    directory: str = typer.Option(
        "testlogs", "--dir", help="Directory containing log files + a labels.json ground truth"
    ),
    mode: str = typer.Option("fast", "--mode", help="Detection mode: fast | deep"),
    seed: int = typer.Option(0, "--seed", help="Seed for reproducible scoring"),
    exclude: str = typer.Option(
        "", "--exclude", help="Comma-separated filenames to skip (e.g. big.log)"
    ),
    out: str = typer.Option("", "--out", help="Write a JSON report to this path"),
    md_out: str = typer.Option("", "--md", help="Write a markdown report to this path"),
    min_f1: float = typer.Option(
        None, "--min-f1", help="Exit non-zero (code 1) if micro-F1 is below this — a CI gate"
    ),
    window: int = typer.Option(
        100, "--window", help="Window size (lines) for window-level F1 — the BGL/HDFS standard"
    ),
    supervised: bool = typer.Option(
        False, "--supervised", help="Also train a model and test it on later lines."
    ),
    as_json: bool = typer.Option(False, "--json", help="Print the full JSON report to stdout"),
):
    """Score detection accuracy + throughput over a labeled suite (LogLens Bench)."""
    mode = _choice(mode, _MODE_CHOICES, "--mode")
    _load()
    _seed_everything(seed)
    # Unconditional: reset the shared console so a prior JSON run can't silence this one.
    console.quiet = as_json

    from loglens.application.suite_bench import run_suite, to_markdown

    try:
        report = run_suite(
            directory,
            mode=mode,
            seed=seed,
            exclude=[e.strip() for e in exclude.split(",") if e.strip()],
            window=window,
            supervised=supervised,
        )
    except FileNotFoundError as exc:
        console.print(f"[bold red][LogLens][/bold red] {exc}")
        raise typer.Exit(code=1) from None

    if not report.files:
        console.print(f"[bold red][LogLens][/bold red] No labeled files found in {directory!r}.")
        raise typer.Exit(code=1)

    if as_json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        table = Table(title=f"LogLens Bench — {directory}", header_style="bold cyan")
        cols = ["File", "Lines", "Lbl", "Line F1", "Win F1", "Win P", "Tmpl F1"]
        if supervised:
            cols.append("Sup F1")
        cols += ["Compress", "Lines/s"]
        for col in cols:
            table.add_column(col, justify="right")
        for fm in report.files:
            row = [
                fm.name,
                f"{fm.lines:,}",
                str(fm.labeled),
                f"{fm.f1:.3f}",
                f"{fm.window_f1:.3f}",
                f"{fm.window_precision:.3f}",
                f"{fm.template_f1:.3f}",
            ]
            if supervised:
                row.append("—" if fm.sup_f1 is None else f"{fm.sup_f1:.3f}")
            row += [f"{fm.compression:.1f}×", f"{fm.lines_per_sec:,.0f}"]
            table.add_row(*row)
        console.print(table)
        m, ma, tot = report.micro, report.macro, report.totals
        console.print(
            f"\n"
            f"[bold green]Window F1 {ma.get('window_f1', 0):.3f}[/bold green] "
            f"(P {ma.get('window_precision', 0):.3f} R {ma.get('window_recall', 0):.3f}, "
            f"win={window} lines) · Template F1 {ma.get('template_f1', 0):.3f} · "
            f"Line micro-F1 {m.get('f1', 0):.3f}"
        )
        if supervised and "supervised_f1" in ma:
            console.print(
                f"Supervised head (5-fold CV): "
                f"[bold green]F1 {ma['supervised_f1']:.3f}[/bold green] "
                f"(P {ma['supervised_precision']:.3f} R {ma['supervised_recall']:.3f})"
            )
        console.print(
            f"[dim]{tot.get('lines', 0):,} lines @ {tot.get('lines_per_sec', 0):,.0f} lines/s[/dim]"
        )

    if out:
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(report.to_dict(), fh, indent=2)
        console.print(f"JSON report → [green]{out}[/green]")
    if md_out:
        with open(md_out, "w", encoding="utf-8") as fh:
            fh.write(to_markdown(report))
        console.print(f"Markdown report → [green]{md_out}[/green]")

    if min_f1 is not None and report.micro.get("f1", 0.0) < min_f1:
        console.print(
            f"[bold red]✗ FAIL: micro-F1 {report.micro.get('f1', 0):.3f} < {min_f1:.3f}[/bold red]"
        )
        raise typer.Exit(code=1)


def _fetch_with_progress(
    sysname: str, out: str, max_lines: int | None, *, quiet: bool = False
) -> tuple[str, int, int, float]:
    """Fetch a dataset with a live single-line progress read-out (download MB, then
    parse line count) and return ``(name, total, anom, seconds)``. Progress is
    suppressed when ``quiet`` (e.g. JSON output)."""
    import time

    from loglens.application import loghub

    t0 = time.perf_counter()
    if quiet:
        name, total, anom = loghub.fetch_dataset(sysname, out, max_lines=max_lines)
        return name, total, anom, time.perf_counter() - t0

    from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn

    with Progress(
        SpinnerColumn(),
        TextColumn("{task.description}"),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    ) as prog:
        task = prog.add_task("starting…", total=None)

        def on_dl(done: int, total_bytes: int | None) -> None:
            pct = f" ({done / total_bytes:.0%})" if total_bytes else ""
            prog.update(task, description=f"↓ downloading {done / 1e6:,.0f} MB{pct}")

        def on_ln(count: int) -> None:
            prog.update(task, description=f"⚙ parsing {count:,} lines")

        name, total, anom = loghub.fetch_dataset(
            sysname, out, max_lines=max_lines, on_download=on_dl, on_line=on_ln
        )
    return name, total, anom, time.perf_counter() - t0


@app.command("bench-fetch")
def bench_fetch(
    system: str = typer.Option(..., "--system", help="Dataset: bgl | hdfs | thunderbird"),
    out: str = typer.Option("benchdata", "--out", help="Output directory (log + labels.json)"),
    sample: bool = typer.Option(
        False, "--sample", help="BGL only: download the 2k labeled sample from GitHub"
    ),
    src: str = typer.Option(
        "",
        "--from",
        help="Path to a full local dataset log (BGL.log / HDFS.log / Thunderbird.log from Zenodo)",
    ),
    labels: str = typer.Option(
        "", "--labels", help="HDFS only: path to anomaly_label.csv (block → Normal/Anomaly)"
    ),
    download: bool = typer.Option(
        False,
        "--download",
        help="Download the full dataset from LogHub/Zenodo (bgl | thunderbird), then convert.",
    ),
    max_lines: int = typer.Option(0, "--max-lines", help="Cap lines converted (0 = all)"),
):
    """Fetch/convert a LogHub dataset into a bench suite, then run `bench-suite --dir`."""
    _load()
    sysname = system.strip().lower()
    cap = max_lines or None

    from loglens.application import loghub

    try:
        if download and sysname in ("bgl", "thunderbird"):
            archive = loghub.DATASET_ARCHIVES[sysname][0]
            console.print(
                f"Downloading {archive} from LogHub/Zenodo"
                + (f" (first {cap:,} lines)…" if cap else " (full)…")
            )
            name, total, anom, secs = _fetch_with_progress(sysname, out, cap)
            console.print(f"[dim]  fetched in {secs:.1f}s[/dim]")
        elif sysname == "bgl":
            if sample:
                console.print("Downloading BGL 2k sample…")
                name, total, anom = loghub.fetch_bgl_sample(out)
            elif src:
                name, total, anom = loghub.convert_bgl(src, out, max_lines=cap)
            else:
                console.print(
                    "[bold red][LogLens][/bold red] BGL needs --download, --sample or --from <BGL.log>"
                )
                raise typer.Exit(code=1)
        elif sysname == "hdfs":
            if not src or not labels:
                console.print(
                    "[bold red][LogLens][/bold red] HDFS needs --from <HDFS.log> and "
                    "--labels <anomaly_label.csv>"
                )
                raise typer.Exit(code=1)
            name, total, anom = loghub.convert_hdfs(src, labels, out, max_lines=cap)
        elif sysname == "thunderbird":
            if not src:
                console.print(
                    "[bold red][LogLens][/bold red] Thunderbird needs --download or "
                    "--from <Thunderbird.log>"
                )
                raise typer.Exit(code=1)
            name, total, anom = loghub.convert_thunderbird(src, out, max_lines=cap)
        else:
            console.print(
                f"[bold red][LogLens][/bold red] Unknown system {system!r} (bgl | hdfs | thunderbird)"
            )
            raise typer.Exit(code=1)
    except FileNotFoundError as exc:
        console.print(f"[bold red][LogLens][/bold red] {exc}")
        raise typer.Exit(code=1) from None
    except OSError as exc:
        console.print(f"[bold red][LogLens][/bold red] download/convert failed: {exc}")
        raise typer.Exit(code=1) from None

    console.print(
        f"[bold green]✓[/bold green] Wrote [yellow]{out}/{name}[/yellow] — "
        f"[bold]{total:,}[/bold] lines, [bold red]{anom:,}[/bold red] labeled anomalies"
    )
    console.print(f"[dim]  Now run: loglens bench-suite --dir {out}[/dim]")


@app.command("bench-routineness")
def bench_routineness(
    directory: str = typer.Option(
        "", "--dir", help="Labeled suite dir with labels.json (from bench-fetch)."
    ),
    download: str = typer.Option(
        "",
        "--download",
        help="Fetch a dataset (bgl | thunderbird), evaluate, then DELETE it — leaves "
        "nothing on disk. Use instead of --dir.",
    ),
    max_lines: int = typer.Option(
        0, "--max-lines", help="With --download: cap lines fetched (0 = all)."
    ),
    keep: bool = typer.Option(
        False, "--keep", help="With --download: keep the fetched suite instead of deleting it."
    ),
    min_count: int = typer.Option(5, "--min-count", help="Min occurrences before R is measured."),
    n_boot: int = typer.Option(1000, "--boot", help="Bootstrap resamples for the CI."),
    seed: int = typer.Option(0, "--seed", help="Reproducible bootstrap."),
    output_format: str = typer.Option("terminal", "--format", help="terminal | json"),
):
    """Re-test routineness R on labeled data (B3): template-AUC per host-spread variant
    (normal / drop / invert), with a bootstrap CI and a promote-or-keep-badge verdict.
    Promote R to a scored signal only if AUC ≥ 0.65 and the 95% CI excludes 0.5.

    With ``--download bgl|thunderbird`` it fetches the dataset, evaluates, and removes
    everything afterwards (nothing persists on disk) unless ``--keep`` is given."""
    output_format = _choice(output_format, _FORMAT_CHOICES, "--format")
    _load()
    import shutil
    import tempfile

    from loglens.application import loghub

    as_json = output_format.strip().lower() == "json"
    console.quiet = as_json

    # --download: fetch into a temp dir we delete at the end (no permanent footprint).
    _tmp_dir: str | None = None
    if download:
        sysname = download.strip().lower()
        if sysname not in loghub.DATASET_ARCHIVES:
            console.print(
                f"[bold red][LogLens][/bold red] --download takes bgl | thunderbird (got {download!r})"
            )
            raise typer.Exit(code=1)
        _tmp_dir = tempfile.mkdtemp(prefix="loglens_bench_")
        directory = _tmp_dir
        try:
            console.print(
                f"Fetching {sysname} from LogHub/Zenodo "
                f"(ephemeral{', first ' + format(max_lines, ',') + ' lines' if max_lines else ''})…"
            )
            _name, _total, _anom, _secs = _fetch_with_progress(
                sysname, directory, max_lines or None, quiet=as_json
            )
            if not as_json:
                console.print(
                    f"[bold green]✓[/bold green] fetched [bold]{_total:,}[/bold] lines "
                    f"([bold red]{_anom:,}[/bold red] anomalies) in [bold]{_secs:.1f}s[/bold]"
                )
        except Exception as exc:
            shutil.rmtree(_tmp_dir, ignore_errors=True)
            console.print(f"[bold red][LogLens][/bold red] fetch failed: {exc}")
            raise typer.Exit(code=1) from None
    elif not directory:
        console.print(
            "[bold red][LogLens][/bold red] give --dir <suite> or --download bgl|thunderbird."
        )
        raise typer.Exit(code=1)

    try:
        _bench_routineness_eval(
            directory, min_count=min_count, n_boot=n_boot, seed=seed, as_json=as_json
        )
    finally:
        if _tmp_dir and not keep:
            shutil.rmtree(_tmp_dir, ignore_errors=True)
            if not as_json:
                console.print("[dim]fetched data deleted (nothing kept on disk).[/dim]")
        elif _tmp_dir and keep:
            console.print(f"[dim]fetched suite kept at {_tmp_dir}[/dim]")


def _bench_routineness_eval(
    directory: str, *, min_count: int, n_boot: int, seed: int, as_json: bool
) -> None:
    """Score one suite dir (shared by --dir and --download paths)."""
    import json
    import os
    import time

    from loglens.application.routineness_bench import best_variant, evaluate
    from loglens.detection.parser import parse_line, sniff_format

    labels_path = os.path.join(directory, "labels.json")
    if not os.path.isfile(labels_path):
        console.print(
            f"[bold red][LogLens][/bold red] no labels.json in {directory!r} "
            "— build one with `loglens bench-fetch`."
        )
        raise typer.Exit(code=1)
    with open(labels_path, encoding="utf-8") as fh:
        labels = json.load(fh)

    report: dict[str, Any] = {"dir": directory, "files": {}}
    for name in sorted(labels):
        path = os.path.join(directory, name)
        if not os.path.isfile(path):
            continue
        with open(path, encoding="utf-8", errors="replace") as fh:
            raw = fh.readlines()
        # time the engine parse (P1.6: documented parse+template lines/sec)
        _t_parse = time.perf_counter()
        fmt, _conf, layout = sniff_format(raw)
        entries = [e for line in raw if (e := parse_line(line, fmt, layout)) is not None]
        parse_secs = time.perf_counter() - _t_parse
        lps = (len(entries) / parse_secs) if parse_secs > 0 else None
        if not as_json and len(entries) >= 50_000:
            console.print(
                f"[dim]{name}: parsed {len(entries):,} lines in "
                f"{parse_secs:.1f}s ({lps:,.0f} lines/s)[/dim]"
            )
        anom = set(labels[name].get("anomaly_lines", []))
        _t_eval = time.perf_counter()
        res = evaluate(entries, anom, min_count=min_count, n_boot=n_boot, seed=seed)
        eval_secs = time.perf_counter() - _t_eval
        best = best_variant(res)
        report["files"][name] = {
            "best_mode": best.mode,
            "best_auc": best.auc,
            "promotable": best.promotable,
            "parse_seconds": round(parse_secs, 3),
            "parse_lines_per_sec": round(lps) if lps else None,
            "eval_seconds": round(eval_secs, 3),
            "variants": {
                m: {
                    "auc": v.auc,
                    "ci_low": v.ci_low,
                    "ci_high": v.ci_high,
                    "n_benign": v.n_benign,
                    "n_anomalous": v.n_anomalous,
                }
                for m, v in res.items()
            },
        }

    if as_json:
        print(json.dumps(report, indent=2))
        return

    if not report["files"]:
        console.print("[yellow]Note:[/yellow] No labeled files found to score.")
        return

    table = Table(title="Routineness R re-test (template-AUC)", title_style="bold cyan")
    table.add_column("File")
    table.add_column("Variant")
    table.add_column("AUC", justify="right")
    table.add_column("95% CI", justify="center")
    table.add_column("benign/anom", justify="right")
    table.add_column("verdict")
    for name, fr in report["files"].items():
        for i, (m, v) in enumerate(fr["variants"].items()):
            auc = f"{v['auc']:.3f}" if v["auc"] is not None else "—"
            ci = f"[{v['ci_low']:.2f},{v['ci_high']:.2f}]" if v["ci_low"] is not None else "—"
            promotable = (
                v["auc"] is not None
                and v["ci_low"] is not None
                and v["auc"] >= 0.65
                and v["ci_low"] > 0.5
            )
            verdict = "[green]promote[/green]" if promotable else "[dim]keep badge[/dim]"
            table.add_row(
                name if i == 0 else "",
                m,
                auc,
                ci,
                f"{v['n_benign']}/{v['n_anomalous']}",
                verdict,
            )
    console.print(table)
    any_promote = any(fr["promotable"] for fr in report["files"].values())
    if any_promote:
        console.print(
            "\n[bold green]→ R clears the bar on at least one file[/bold green] "
            "[dim](AUC ≥ 0.65, CI excludes 0.5) — consider flipping r_applied=true for that class.[/dim]"
        )
    else:
        console.print(
            "\n[dim]→ R stays badge-only (no variant clears AUC ≥ 0.65 with CI excluding 0.5).[/dim]"
        )


@app.command()
def watch(
    cmd: str = typer.Argument(
        ..., help='Log file to follow, or a command to run and watch, e.g. "docker logs -f my-api"'
    ),  # fmt: skip
    window: int = typer.Option(500, "--window", min=10, help="Lines that are looked at together."),
    mode: str = typer.Option("fast", "--mode", help="fast or deep"),
    sensitivity: str = typer.Option("normal", "--sensitivity", help="low, normal, or high"),
    threshold: float = typer.Option(None, "--threshold", help="Explicit flag threshold"),
    quiet: bool = typer.Option(False, "--quiet", help="Only print anomalies, no status line"),
    alert_to: list[str] = typer.Option(
        [],
        "--alert-to",
        help="Also tell this channel: a webhook address (Slack, Teams, Discord, ...), "
        "telegram:TOKEN:CHAT, pagerduty:KEY or opsgenie:KEY. Repeat for more.",
    ),
    model: str = typer.Option(
        None,
        "--model",
        help="Use this trained model (`loglens train`). A new version is taken over while watching.",
    ),
    save_as: str = typer.Option(
        None, "--save-as", help="Keep what is usual now under this name, to compare with later."
    ),
    compare: str = typer.Option(
        None, "--compare", help="Tell what is different from what was kept under this name."
    ),
    for_: str = typer.Option(None, "--for", help="Stop after this time: 90s, 10m or 2h."),
    fail: bool = typer.Option(
        False, "--fail", help="Exit with 1 if something got worse (for pipelines)."
    ),
    rca: bool = typer.Option(
        False, "--rca", help="After stopping, run AI root-cause analysis on everything caught"
    ),
    rca_out: str = typer.Option(None, "--rca-out", help="Also save the RCA as a markdown file"),
    html_report: str = typer.Option(
        None,
        "--html-report",
        help="After stopping, write a shareable HTML dashboard of the session",
    ),
):
    """Watch a running command or a log file, and tell what is unusual as it happens.

    Is a new version worse? Keep what is usual with [cyan]--save-as good[/cyan] while all is well,
    and after the change run it with [cyan]--compare good --for 10m --fail[/cyan].

    Without a terminal that stays open: loglens agent start --help
    """
    from loglens.interface import compare as cmp

    mode = _choice(mode, _MODE_CHOICES, "--mode")
    sensitivity = _choice(sensitivity, _SENSITIVITY_CHOICES, "--sensitivity")
    _load()

    left = cmp.seconds(for_) if for_ else None
    before = None
    if compare:
        from loglens.application import usual

        before = usual.load(compare)
    if save_as:
        from loglens.application import usual

        usual.check_name(save_as)
    try:
        from loglens.application.live import LiveDetector

        det = LiveDetector(window=window, mode=mode, sensitivity=sensitivity, threshold=threshold, model=model)  # fmt: skip
    except FileNotFoundError:
        console.print(f"[bold red][LogLens][/bold red] There is no model or file {_esc(model)!r}. See: loglens models list")  # fmt: skip
        raise typer.Exit(code=2) from None
    if before is not None:
        det.compare_with(before)
    told: list = []
    tell = None
    if alert_to:
        from loglens.infrastructure.alerts import AlertDispatcher, channel

        try:
            tell = AlertDispatcher([channel(x) for x in alert_to], app=cmd.split()[0])
        except ValueError as exc:
            raise typer.BadParameter(str(exc), param_hint="--alert-to") from None

    def show(a):
        told.append(a)
        show_alert(console, a)
        if tell is not None:
            tell.dispatch(a)

    warned = False

    def _notes() -> None:
        """Another version of the model, or a model that has become too old."""
        nonlocal warned
        if det.models is None:
            return
        for text in det.models.notes:
            console.print(f"[dim]  {_esc(text.lstrip(': '), 300)}[/dim]")
        det.models.notes.clear()
        if not warned and det.judge.strange > 0.2:
            warned = True
            console.print(f"[yellow]  {det.judge.strange:.0%} of the lines are of kinds that this model never saw.[/yellow] Train it again with newer lines.")  # fmt: skip

    stopped_by: list[str] = []
    notices: list[str] = []  # `tail -F` rotation/truncation notes, not log lines
    ended: list[int] = []  # the exit code, when the program ended by itself

    async def _watch():
        # SIGTERM (`kill`, docker stop, systemd, CI timeouts) stops the watch the
        # way Ctrl-C does, so the summary below is still printed. Without this
        # the default action killed the process mid-stream with no summary.
        # Ctrl-C (SIGINT) takes the same route: on Python 3.10 the default
        # KeyboardInterrupt left the watched command running.
        loop = asyncio.get_running_loop()
        main = asyncio.current_task()

        def _on_stop(name: str) -> None:
            stopped_by.append(name)
            if main is not None:
                main.cancel()

        try:
            loop.add_signal_handler(signal.SIGTERM, _on_stop, "SIGTERM")
            loop.add_signal_handler(signal.SIGINT, _on_stop, "SIGINT")
        except (NotImplementedError, RuntimeError, AttributeError):
            pass  # Windows / non-main thread: no POSIX signal handlers

        def _notice(line: str) -> None:
            notices.append(line)
            if not quiet:
                console.print(f"[dim]  ↻ {_esc(line, 300)}[/dim]")

        reader = AsyncCommandReader(_follow_file(cmd) or cmd, on_notice=_notice)
        if not quiet:
            console.print(f"[dim]Watching {_esc(cmd)}. Ctrl-C ends it.[/dim]")
        lines = reader.__aiter__()
        nxt: asyncio.Future | None = None
        end = loop.time() + left if left is not None else math.inf
        try:
            while loop.time() < end:
                _notes()
                if nxt is None:
                    nxt = asyncio.ensure_future(lines.__anext__())
                # Wait without cancelling the read, so a quiet stream can be
                # handled (det.idle) and the same read resumed.
                done, _ = await asyncio.wait({nxt}, timeout=min(_WATCH_IDLE_S, max(0.01, end - loop.time())))  # fmt: skip
                if not done:
                    for a in det.idle():
                        show(a)
                    continue
                try:
                    line = nxt.result()
                except StopAsyncIteration:
                    ended.append(reader.returncode or 0)
                    break
                nxt = None
                for a in det.feed(line):
                    show(a)
        except asyncio.CancelledError:
            if not stopped_by:
                raise
            if main is not None and hasattr(main, "uncancel"):  # Python 3.11+
                main.uncancel()
        finally:
            if nxt is not None and not nxt.done():
                nxt.cancel()
                await asyncio.gather(nxt, return_exceptions=True)
            await lines.aclose()  # stops the watched command
            try:
                loop.remove_signal_handler(signal.SIGTERM)
                loop.remove_signal_handler(signal.SIGINT)
            except (NotImplementedError, RuntimeError, AttributeError):
                pass

    try:
        asyncio.run(_watch())
    except KeyboardInterrupt:
        pass
    except CommandError as exc:
        console.print(f"[bold red][LogLens][/bold red] {exc}")
        raise typer.Exit(code=1) from None

    for a in det.flush():
        show(a)
    if ended and ended[0]:
        show(_died(cmd, ended[0]))
    s = cast("dict[str, Any]", det.summary())
    levels = ", ".join(
        f"{n} {k.lower()}" for k, n in sorted(s["by_level"].items(), key=lambda kv: -kv[1])
    )
    text = f"\n{s['entries']:,} line{'' if s['entries'] == 1 else 's'}, "
    fine = "nothing unusual" if not (ended and ended[0]) else "nothing unusual before its end"
    text += f"{s['anomalies']} told ({levels})" if s["anomalies"] else fine
    if s["repeats"]:
        text += f", {s['repeats']:,} more lines of the same"
    if notices:
        text += f"; the file was rotated or cut {len(notices)} times"
    console.print(text + ".", highlight=False)
    bad = cmp.show(det.judge, compare) if compare else []
    if save_as:
        if bad:
            console.print(f"[yellow]Not kept as {_esc(save_as)}[/yellow], because it is worse.")
        elif not s["entries"]:
            console.print(f"[yellow]Not kept as {_esc(save_as)}[/yellow]: no lines came.")
        else:
            usual.save(det.normal(save_as), save_as)
            console.print(f"Kept as [bold]{_esc(save_as)}[/bold]. Compare later: loglens watch ... --compare {_esc(save_as)}")  # fmt: skip

    rca_result = None
    if rca or rca_out:
        try:
            console.print("running AI root-cause analysis…")
            rca_result = det.rca(source_name=cmd)
            console.print(
                Panel(
                    _markdown(rca_result.report),
                    title=f"🧠 AI Root-Cause Analysis ({rca_result.provider} / {rca_result.model})",
                    border_style="cyan",
                )
            )
            if rca_out:
                save_report(rca_result, rca_out, source_name=cmd)
                console.print(f"RCA saved to [bold]{rca_out}[/bold]")
        except LLMError as exc:
            console.print(f"[bold red][LogLens][/bold red] RCA failed: {exc}")
            console.print(
                "[dim]Set LOGLENS_LLM_PROVIDER / LOGLENS_LLM_MODEL / "
                "LOGLENS_LLM_API_KEY (see `loglens analyze --help`).[/dim]"
            )

    if html_report:
        det.save_html(html_report, rca=rca_result, source_name=cmd)
        console.print(f"HTML report saved to [bold]{html_report}[/bold]")
    if (fail and cmp.worse(bad, told)) or (ended and ended[0]):
        raise typer.Exit(code=1)


_SIGNALS = {
    4: "an illegal instruction", 6: "an abort of its own", 7: "a bus error", 8: "a wrong calculation",
    9: "kill -9; mostly because the memory was full", 11: "a wrong access to memory (segmentation fault)",
    15: "somebody who stopped it",
}  # fmt: skip


def _died(cmd: str, code: int) -> Any:
    """The program that was watched ended, and not well. That is worth more than any of its lines."""
    from loglens.domain.models import Anomaly

    number = -code if code < 0 else code - 128 if 128 < code < 160 else 0
    why = [f"ended by signal {number}" + (f": {_SIGNALS[number]}" if number in _SIGNALS else "")] if number else []  # fmt: skip
    return Anomaly(
        level="CRITICAL" if number != 15 else "WARN", score=0.95, service=cmd.split()[0],
        message=f"the program ended with exit code {code}", reasons=why,
    )  # fmt: skip


@app.command("analyze-multi")
def analyze_multi(
    paths: list[str] = typer.Argument(
        None, help="Log sources (same forms as --source). Use these and/or --source."
    ),
    source: list[str] = typer.Option(
        [],
        "--source",
        help="A log source (repeatable). Forms: PATH, ID=PATH, ID=cmd:CMD, ID=https://URL. "
        "Each source gets its own pipeline; a noisy source can't distort another's baseline.",
    ),
    mode: str = typer.Option("fast", "--mode", help="Detection mode: fast | deep"),
    sensitivity: str = typer.Option("normal", "--sensitivity", help="low | normal | high"),
    workers: int = typer.Option(
        0,
        "--workers",
        help="Worker processes (0 = auto: cgroup/affinity-aware, one core reserved for the "
        "coordinator). Sources are analysed in parallel across workers.",
    ),
    overflow: str = typer.Option(
        "block",
        "--overflow",
        help="Backpressure policy for live sources: block (lossless, default) | drop-oldest | "
        "drop-newest | sample. ERROR and above are never dropped; every shed line is counted.",
    ),
    max_memory: int = typer.Option(
        0,
        "--max-memory",
        help="Soft per-source queue bound in MB (0 = default). Drives backpressure/shedding.",
    ),
    gap: float = typer.Option(
        30.0,
        "--gap",
        help="Seconds within which anomalies from different sources are correlated into one "
        "cross-source incident.",
    ),
    output_format: str = typer.Option(
        "terminal", "--format", help="Output format: terminal (default) | json."
    ),
) -> None:
    """Several logs at once, and what happened in more than one of them."""
    from loglens.application.multisource import analyze_sources
    from loglens.application.pipeline import OverflowPolicy
    from loglens.application.problems import Problem, same_text
    from loglens.application.sources import parse_sources

    source = [*(paths or []), *(source or [])]
    if not source:
        console.print(
            "[bold red][LogLens][/bold red] give at least one source: "
            "`loglens analyze-multi app.log db.log` (or repeat --source)"
        )
        raise typer.Exit(code=1)

    mode = _choice(mode, _MODE_CHOICES, "--mode")
    sensitivity = _choice(sensitivity, _SENSITIVITY_CHOICES, "--sensitivity")
    output_format = _choice(output_format, _FORMAT_CHOICES, "--format")
    as_json = output_format == "json"
    console.quiet = as_json

    # Validate the overflow policy early (even though live streaming shedding is
    # engaged by the pipeline, not the whole-file path) so a typo fails loudly.
    try:
        OverflowPolicy(overflow.lower())
    except ValueError:
        valid = ", ".join(p.value for p in OverflowPolicy)
        raise typer.BadParameter(f"--overflow must be one of: {valid}") from None
    _ = max_memory  # reserved for the streaming pipeline; accepted now for stability

    try:
        specs = parse_sources(list(source))
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from None

    events: list[tuple[str, str]] = []
    result = analyze_sources(
        specs,
        mode=mode,
        sensitivity=sensitivity,
        workers=(workers or None),
        gap_seconds=gap,
        on_event=lambda k, d: events.append((k, d)),
    )

    if as_json:
        payload = result.to_dict()
        payload["overflow_policy"] = overflow.lower()
        typer.echo(json.dumps(payload, indent=2, sort_keys=True))
        return

    from loglens.detection.timeutil import parse_ts
    from loglens.domain.scoring import has_failure

    problems = [
        Problem(
            str(a["level"]), str(a["message"]), 1, str(row["id"]), reasons=list(a.get("reasons", [])),
            score=float(a.get("score", 0.0)), first=parse_ts(a.get("timestamp", "")),
            last=parse_ts(a.get("timestamp", "")),
        )
        for row in result.per_source for a in row.get("anomalies", [])
        if get_severity(str(a["level"])) < 5 or has_failure(str(a["message"]))
    ]  # fmt: skip
    if result.total_lines:
        show_report(console, same_text(problems), lines=result.total_lines)
    for st in result.stats.to_dict()["by_source"]:
        if st["ok"] and st["mode"] != "full":
            console.print(
                f"[yellow]{_esc(st['source'])}: looked at in a simpler way ({st['mode']})[/yellow]"
            )
    for ci in result.cross_incidents:
        d = ci.to_dict()
        console.print(
            f"[bold]At the same time:[/bold] {_esc(', '.join(d['sources']))} "
            f"({d['anomaly_count']} lines within {max(1, round(d['duration_seconds']))} s)",
            highlight=False,
        )
    if result.stats.total_dropped:
        console.print(
            f"[yellow]Note:[/yellow] shed {result.stats.total_dropped:,} line(s) under "
            f"backpressure (policy: {overflow.lower()}; ERROR+ never dropped)."
        )
    for kind, detail in events:
        console.print(f"[dim]{kind}: {detail}[/dim]")

    # Surface why any source FAULTed — a silent FAULT row with exit 0 is a trap.
    by_source = result.stats.to_dict()["by_source"]
    faulted = [st for st in by_source if not st["ok"]]
    if faulted:
        console.print()
        for st in faulted:
            msg = (st.get("error") or "unknown error").strip().splitlines()[0]
            console.print(
                f"[bold red][LogLens][/bold red] source [yellow]{st['source']}[/yellow] "
                f"failed: {msg}"
            )
        # If nothing could be analysed at all, that's a hard failure, not a success.
        if len(faulted) == len(by_source):
            raise typer.Exit(code=1)


def _fmt_count(n: int) -> str:
    return f"{n:,}"


def _explorer_header(result: dict) -> "Panel":
    from rich.panel import Panel

    span = result.get("time_span") or {}
    first, last = span.get("first_ts") or "?", span.get("last_ts") or "?"
    days = ""
    fe, le = span.get("first_epoch"), span.get("last_epoch")
    if fe and le and le > fe:
        days = f"  ·  span {(le - fe) / 86400:.1f} days"
    inc = "  ·  [bold red]⚠ INCIDENT[/bold red]" if result.get("incident") else ""
    body = (
        f"[bold]{result.get('source', '?')}[/bold]\n"
        f"Lines [bold]{_fmt_count(result.get('lines_parsed', 0))}[/bold]  ·  "
        f"Families [bold]{_fmt_count(result.get('family_count', 0))}[/bold]  ·  "
        f"Flagged [bold]{_fmt_count(result.get('anomaly_lines', 0))}[/bold]{inc}\n"
        f"[dim]{first}  →  {last}{days}[/dim]"
    )
    return Panel(body, title="LogLens Explorer", title_align="left", border_style="cyan")


def _render_severity(result: dict, window_seconds: int, window_label: str) -> None:
    from loglens.application.results_store import SEVERITY_MENU, severity_count

    table = Table(
        title=f"Severity counts — {window_label}",
        title_style="bold",
        header_style="bold cyan",
    )
    table.add_column("Severity")
    table.add_column("Count", justify="right")
    for bucket, label in SEVERITY_MENU:
        n = severity_count(result, bucket, window_seconds)
        style = {"CRITICAL": "bold red", "ERROR": "red", "WARN": "yellow"}.get(bucket, "")
        table.add_row(f"[{style}]{label}[/{style}]" if style else label, _fmt_count(n))
    console.print(table)


def _render_families(result: dict, families: list, title: str) -> None:
    if not families:
        console.print("[dim]  no matching families[/dim]")
        return
    table = Table(title=title, title_style="bold", header_style="bold cyan")
    table.add_column("Level")
    table.add_column("Count", justify="right")
    table.add_column("Score", justify="right")
    table.add_column("First seen")
    table.add_column("Template")
    for f in families:
        style = {"CRITICAL": "bold red", "ERROR": "red", "WARN": "yellow"}.get(f.get("level"), "")
        lvl = f"[{style}]{f.get('level', '')}[/{style}]" if style else f.get("level", "")
        table.add_row(
            lvl,
            _fmt_count(int(f.get("count", 0))),
            f"{float(f.get('score', 0.0)):.2f}",
            str(f.get("first_ts", ""))[:23],
            str(f.get("sample", ""))[:70],
        )
    console.print(table)


@app.command()
def explore(
    results: str = typer.Argument(..., help="A results file saved by `analyze` (.loglens.json)."),
) -> None:
    """Look through a saved analysis: levels over time, search in the problems."""
    from rich.panel import Panel  # noqa: F401  (used by header)

    from loglens.application.results_store import (
        SEVERITY_MENU,
        TIME_WINDOWS,
        families_in_window,
        load_results,
    )

    try:
        result = load_results(results)
    except (OSError, ValueError) as exc:
        console.print(f"[bold red][LogLens][/bold red] cannot read results: {exc}")
        raise typer.Exit(code=1) from None

    def _menu() -> str:
        console.print()
        console.print(_explorer_header(result))
        console.print(
            "\n  [bold]1[/bold] Severity counts in a time window"
            "\n  [bold]2[/bold] Browse anomaly families"
            "\n  [bold]3[/bold] Search families"
            "\n  [bold]4[/bold] Top anomaly lines"
            "\n  [bold]0[/bold] Quit\n"
        )
        return console.input("[bold cyan]loglens›[/bold cyan] ").strip()

    def _pick(prompt: str, options: list, fmt) -> int | None:
        for i, opt in enumerate(options, 1):
            console.print(f"  [bold]{i}[/bold]) {fmt(opt)}")
        raw = console.input(f"[bold cyan]{prompt}›[/bold cyan] ").strip()
        if not raw.isdigit():
            return None
        idx = int(raw)
        return idx - 1 if 1 <= idx <= len(options) else None

    while True:
        try:
            choice = _menu()
        except (EOFError, KeyboardInterrupt):
            console.print("\n[dim]bye[/dim]")
            return
        if choice in ("0", "q", "quit", "exit"):
            console.print("[dim]bye[/dim]")
            return
        if choice == "1":
            wi = _pick("window", TIME_WINDOWS, lambda w: w[0])
            if wi is None:
                console.print("[dim]  cancelled[/dim]")
                continue
            label, secs = TIME_WINDOWS[wi]
            _render_severity(result, secs, label)
        elif choice == "2":
            si = _pick("severity (0=all)", [("ALL", "All")] + SEVERITY_MENU, lambda s: s[1])
            lvl = None if (si is None or si == 0) else ([("ALL", "")] + SEVERITY_MENU)[si][0]
            fams = families_in_window(result, level_bucket=lvl, limit=30)
            _render_families(result, fams, f"Families — {lvl or 'all severities'}")
        elif choice == "3":
            q = console.input("[bold cyan]search›[/bold cyan] ").strip()
            fams = families_in_window(result, query=q, limit=30)
            _render_families(result, fams, f"Families matching '{q}'")
        elif choice == "4":
            lines = result.get("top_lines", [])[:30]
            if not lines:
                console.print("[dim]  no lines[/dim]")
                continue
            table = Table(title="Top anomaly lines", header_style="bold cyan")
            table.add_column("Level")
            table.add_column("Score", justify="right")
            table.add_column("Message")
            for a in lines:
                table.add_row(
                    str(a.get("level", "")),
                    f"{float(a.get('score', 0.0)):.2f}",
                    str(a.get("message", ""))[:90],
                )
            console.print(table)
        else:
            console.print("[dim]  pick 1-4 or 0 to quit[/dim]")


# --------------------------------------------------------------------------- #
# Daemon: a process that stays, so that `loglens analyze` does not have to load
# its modules each time (with --deep: PyTorch and the model, which takes seconds).
# See loglens.application.daemon for the transport.
# --------------------------------------------------------------------------- #

daemon_app = typer.Typer(
    name="daemon",
    help="The process that keeps LogLens warm, so that commands start faster.",
    add_completion=False,
)
app.add_typer(daemon_app, name="daemon")
for _module in (
    run_cmd,
    debug_cmd,
    doctor_cmd,
    live_cmd,
    dev_cmd,
    ship_cmd,
    mcp_cmd,
    project_cmd,
    review_cmd,
    ops_cmd,
    fleet_cmd,
    signals_cmd,
    teach_cmd,
    machine_cmd,
    alerts_cmd,
    serve_cmd,
    agent_cmd,
    models_cmd,
    security_cmd,
):
    _module.register(app)
arrange(app)


@daemon_app.command("start")
def daemon_start(
    foreground: bool = typer.Option(
        False,
        "--foreground",
        "-f",
        help="Run the daemon in this terminal (blocks). "
        "Without this, it's started detached in the background.",
    ),
    idle_timeout: int = typer.Option(
        1800, "--idle-timeout", help="Shut down after this many seconds with no requests."
    ),
):
    """Start the LogLens daemon."""
    if foreground:
        from loglens.interface.daemon_server import serve

        raise typer.Exit(code=serve(idle_timeout=float(idle_timeout)))

    from loglens.application import daemon as d

    if d.is_running():
        st = d.status() or {}
        console.print(
            f"daemon already running "
            f"(pid [bold]{st.get('pid', '?')}[/bold], v{st.get('version', '?')})."
        )
        return
    console.print("starting daemon…")
    if d.ensure_running(spawn=True):
        st = d.status() or {}
        console.print(
            f"[bold green][LogLens][/bold green] daemon ready "
            f"(pid [bold]{st.get('pid', '?')}[/bold], {st.get('transport', '?')}). "
            "Your next analyze will be instant."
        )
    else:
        console.print(
            "[bold red][LogLens][/bold red] daemon failed to start; "
            "commands will still work (they'll just run in-process)."
        )
        raise typer.Exit(code=1)


@daemon_app.command("stop")
def daemon_stop():
    """Stop the LogLens daemon."""
    from loglens.application import daemon as d

    if d.stop():
        console.print("daemon stopped.")
    else:
        console.print("[dim]no daemon was running.[/dim]")


@daemon_app.command("status")
def daemon_status(
    repair: bool = typer.Option(
        True,
        "--repair/--no-repair",
        help="Respawn a daemon that is stale (not answering) or from another "
        "LogLens version. --no-repair only reports.",
    ),
):
    """Show the LogLens daemon's health; respawn it if it is stale.

    Exit code: 0 when a healthy daemon is running (including after a repair),
    1 when none is running or it could not be repaired.
    """
    import time as _time

    from loglens.application import daemon as d

    def _print_running(st: dict) -> None:
        uptime = int(_time.time() - float(st.get("started", _time.time())))
        console.print(
            f"[bold green][LogLens][/bold green] daemon: [bold]running[/bold]  "
            f"pid [bold]{st.get('pid', '?')}[/bold] · v{st.get('version', '?')} · "
            f"{st.get('transport', '?')} · up {uptime}s · "
            f"ping {st.get('latency_ms', '?')} ms"
        )

    h = d.health()
    status = h["status"]
    if status == "running":
        _print_running(h)
        return
    if status == "stopped":
        console.print("[dim]daemon: [bold]not running[/bold].[/dim]")
        raise typer.Exit(code=1)

    if status == "stale":
        why = "process is gone" if not h.get("pid_alive") else "process is not answering"
        console.print(
            f"[yellow]Note:[/yellow] daemon: [bold]stale[/bold]  "
            f"pid {h.get('pid', '?')} {why} on its {h.get('transport', '?')} socket."
        )
    else:  # outdated
        console.print(
            f"[yellow]Note:[/yellow] daemon: [bold]outdated[/bold]  "
            f"running v{h.get('version', '?')}, this CLI is v{h.get('expected_version', '?')}."
        )

    if not repair:
        console.print("[dim]run [bold]loglens daemon status[/bold] to respawn it.[/dim]")
        raise typer.Exit(code=1)

    console.print("[dim]respawning daemon…[/dim]")
    if d.repair():
        _print_running(d.health())
        return
    console.print(
        "[bold red][LogLens][/bold red] could not respawn the daemon; "
        "commands will keep running in-process."
    )
    raise typer.Exit(code=1)


@daemon_app.command("restart")
def daemon_restart():
    """Restart the LogLens daemon (picks up a new version)."""
    from loglens.application import daemon as d

    d.stop()
    if d.ensure_running(spawn=True):
        console.print("[bold green][LogLens][/bold green] daemon restarted.")
    else:
        console.print("[bold red][LogLens][/bold red] daemon failed to restart.")
        raise typer.Exit(code=1)


# Commands worth serving from the warm daemon (heavy import cost to amortize).
_DAEMON_COMMANDS = {"analyze"}


def _daemon_enabled() -> bool:
    """Whether to route eligible commands through the daemon.

    ``LOGLENS_DAEMON=1|0`` forces it either way. Otherwise: off for `pip` installs
    (no surprises), and on for installed native binaries (``sys.frozen``) — but
    only where the local IPC socket can actually come up. On WSL and other places
    the daemon can't bind, the default stays in-process, so an installed binary
    behaves exactly like a dev run and never needs ``LOGLENS_DAEMON=0``.
    """
    v = os.environ.get("LOGLENS_DAEMON", "").strip().lower()
    if v in ("0", "off", "false", "no"):
        return False
    if v in ("1", "on", "true", "yes"):
        return True
    if not getattr(sys, "frozen", False):
        return False
    from loglens.application import daemon as _d

    return _d.local_ipc_viable()


def _should_forward(argv: list[str]) -> bool:
    if not argv or not _daemon_enabled():
        return False
    if any(tok in ("--help", "-h", "--version", "-V") for tok in argv):
        return False
    for tok in argv:  # first positional is the subcommand
        if not tok.startswith("-"):
            return tok in _DAEMON_COMMANDS
    return False


_PLAIN = str.maketrans(
    {"→": "->", "↓": "v", "↻": "~", "✓": "ok", "✗": "x", "×": "x", "≥": ">=", "≤": "<=", "−": "-", "›": ">"}
    | dict.fromkeys("—–─╭╮╰╯", "-") | dict.fromkeys("·•●", "*") | {"…": "...", "│": "|"}
    | dict.fromkeys("▁▂▃▄▅▆▇█", "#") | dict.fromkeys("“”", '"') | {"’": "'"}
)  # fmt: skip


def _in_plain(e: UnicodeError) -> tuple[str, int]:
    assert isinstance(e, UnicodeEncodeError)
    plain = e.object[e.start : e.end].translate(_PLAIN)
    return "".join(c if c.isascii() else "?" for c in plain), e.end


def _any_letter() -> None:
    """On Windows a file or a pipe takes only the letters of the old code page. An arrow becomes
    ->, a letter in a log line that is not among them a ?, and neither is a reason to stop."""
    codecs.register_error("loglens", _in_plain)
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper) and "utf" not in (stream.encoding or "").lower():
            stream.reconfigure(errors="loglens")


def _what_is_known(baseline: dict | None, entries: Sequence[LogEntry] = ()) -> Any:
    """What people said about messages, what this log always has, and how requests end."""
    from loglens.application import self_training, teaching
    from loglens.detection.taught import Taught

    try:
        taught = teaching.load()
    except (LogLensError, VaultError, OSError) as exc:
        console.print(f"[yellow]The answers of `loglens teach` can't be used:[/yellow] {_esc(exc)}")
        taught = Taught()
    return self_training.knows(baseline, taught, entries)


def _learned_without_lines(source: str, profile: str, folder: str | None) -> Any:
    """For the fast ways to read a log, which do not keep its lines: what was learned before."""
    from loglens.application import baseline_store

    known = _what_is_known(
        _what_was_learned(baseline_store.baseline_key(source, profile), folder or None)[0]
    )
    known.usual = {}  # "usual" needs a look at how many there are now
    return known


def _say_taught(known: Any, ask: bool) -> None:
    """What the answers did here, or that there is a way to give some."""
    if known is not None and known.harmless:
        lines, kinds = sum(known.harmless.values()), len(known.harmless)
        console.print(
            f"[dim]Quiet because requests with it end well: {lines:,} line{'s' * (lines != 1)} of "
            f"{kinds:,} kind{'s' * (kinds != 1)} (loglens analyze --no-learn shows them)[/dim]", highlight=False,
        )  # fmt: skip
    if known is not None and known.hushed:
        lines, kinds = sum(known.hushed.values()), len(known.hushed)
        console.print(
            f"[dim]Quiet because you said it is fine: {lines:,} line{'s' * (lines != 1)} of "
            f"{kinds:,} kind{'s' * (kinds != 1)} (loglens teach --list)[/dim]", highlight=False,
        )  # fmt: skip
    elif ask:
        console.print("[dim]Is some of this fine here? One key per answer: loglens teach[/dim]")


def _note_reported(problems: list, source: str = "") -> None:
    """`loglens teach` can ask about these."""
    from loglens.application import teaching

    lines = [LogEntry(level=p.level, service=p.service, message=p.text) for p in problems if p.level != SESSION][:50]  # fmt: skip
    try:
        log = os.path.abspath(source) if source and os.path.isfile(source) else ""
        teaching.note(lines, times=[p.count for p in problems if p.level != SESSION][:50], log=log)
    except (LogLensError, VaultError, OSError) as exc:
        _detail(f"What was reported could not be noted: {_esc(exc)}")


def _what_was_learned(key: str, folder: str | None) -> tuple[dict | None, bool]:
    """What earlier runs learned, and whether this run can add to it. A damaged store is no reason
    not to look at the log: the lines are judged without it, and the person is told."""
    from loglens.application import baseline_store

    try:
        learned = baseline_store.load_baseline(key, folder)
        baseline_store.check_key()
        return learned, True
    except (KeyFileError, DamagedError) as exc:
        sys.stderr.write(f"[LogLens] {exc}\nThis time the earlier runs are not used.\n\n")
        return None, False
    except (FolderError, PermissionError) as exc:  # a container with a read-only folder
        _detail(f"Nothing is learned from this log: {_esc(exc)}")
        return None, False


def _follow_file(cmd: str) -> list[str] | None:
    """`loglens watch app.log`: the command that follows this file. None if it is a command."""
    path = os.path.expanduser(cmd)
    if not os.path.isfile(path):
        return None
    if os.name == "nt":
        if path.lower().endswith((".exe", ".bat", ".cmd", ".com")):
            return None
        shown = path.replace("'", "''")
        get = f"Get-Content -LiteralPath '{shown}' -Tail 0 -Wait -Encoding UTF8"
        return ["powershell", "-NoProfile", "-Command", get]
    if os.access(path, os.X_OK):
        return None
    return ["tail", "-n", "0", "-F", "--", path]


def _nobody_reads(exc: OSError) -> bool:
    """`loglens ... | head`: the other program has seen enough. Windows calls it another name."""
    return exc.filename is None and (
        exc.errno == errno.EPIPE or (os.name == "nt" and exc.errno == errno.EINVAL)
    )


def main() -> None:
    """Console-script entry point.

    Eligible commands are forwarded to the warm daemon when it's enabled; if the
    daemon is down, unreachable, or errors, we fall straight through to running
    in-process, so behaviour never regresses.
    """
    argv = sys.argv[1:]
    if argv in (["--version"], ["-V"]):  # what everybody tries first
        argv = sys.argv[1:] = ["version"]
    if argv[:1] == ["__seal__"]:  # the standalone build has no Python to run the helper with
        from loglens.infrastructure.seal import main as seal_main

        raise SystemExit(seal_main(argv[1:]))
    if argv == ["__helper__"]:
        from loglens.application.helper import main as helper_main

        helper_main()
        raise SystemExit(0)
    _any_letter()
    _end_with_the_reader()
    if _should_forward(argv):
        try:
            from loglens.application import daemon as d

            code = d.run_via_daemon(argv, spawn=True)
        except (Exception, KeyboardInterrupt):  # noqa: BLE001 — any daemon issue -> run locally
            code = None
        if code is not None:
            raise SystemExit(code)
    try:
        app()
    except KeyboardInterrupt:
        # Quiet, conventional exit on Ctrl+C — no traceback.
        print("\n[LogLens] cancelled.", file=sys.stderr)
        raise SystemExit(130) from None
    except SystemExit:
        # typer.Exit / argument errors already carry the right code + message.
        raise
    except _CLEAN_ERRORS as exc:
        # Predictable, user-fixable problems → one clean line, no traceback.
        if isinstance(exc, FileNotFoundError) and exc.filename:
            _print_clean_error(f"There is no file {exc.filename}.")
        else:
            _print_clean_error(str(exc) or type(exc).__name__)
        raise SystemExit(1) from None
    except URLError as exc:
        _print_clean_error(f"The address cannot be reached: {exc.reason}")
        raise SystemExit(1) from None
    except Exception as exc:  # noqa: BLE001 — last-resort safety net
        if isinstance(exc, OSError) and _nobody_reads(exc):
            os._exit(0)  # an ordinary end would write once more
        # Something we didn't anticipate. Still no wall-of-text traceback for a
        # demo/end user; set LOGLENS_DEBUG=1 to see the full trace while developing.
        if os.environ.get("LOGLENS_DEBUG"):
            raise
        if isinstance(exc, OSError) and exc.strerror:
            where = f" ({exc.filename})" if exc.filename else ""
            _print_clean_error(f"{exc.strerror}{where}.")
            raise SystemExit(1) from None
        _print_clean_error(
            f"unexpected error: {type(exc).__name__}: {exc}\n"
            "Re-run with LOGLENS_DEBUG=1 for details, or report this at "
            "https://github.com/LoglensAI/LogLens-AI/issues"
        )
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
