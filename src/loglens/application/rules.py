"""Alerts of your own, written in a file: ``loglens-alerts.toml``.

    [[alert]]
    name = "Checkout is slow"
    when = "p99 > 800ms"
    app  = "shop"
    for  = "5m"

What LogLens finds by itself needs no rules. These are for limits that only you know: what you
promised your customers, what a machine may use, a job that must run. Each condition is turned
into PromQL (``loglens alerts check`` shows it), so the measurements in Grafana, in the command
line and in an alert are the same. ``promql = "..."`` takes a query of your own.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import math
import os
import re
import threading
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from loglens import _vault
from loglens.application.settings import parse_duration, tomllib
from loglens.detection.promql import Engine, PromQLError, parse
from loglens.domain.errors import LogLensError
from loglens.domain.models import Anomaly

FILE = "loglens-alerts.toml"
SEVERITIES = {"info": "NOTICE", "warning": "WARN", "error": "ERROR", "critical": "CRITICAL"}
MOST = 200  # alerts in one file
MOST_SERIES = 50  # of one alert, such as one for each route
COVERAGE_SUFFIX = " [measurement unavailable]"


class RulesError(LogLensError):
    """The file can't be used, and why, in one sentence."""


# -- what can be measured --------------------------------------------------------- #


@dataclass(frozen=True)
class Measure:
    query: str  # {s} selects the program, {w} is the window
    unit: str  # percent, seconds, count, bytes or days
    about: str
    window: str = "5m"
    machine: bool = False  # of a computer, not of a program


_LATENCY = (
    "histogram_quantile({q}, sum by (le{by}) (rate(http_request_duration_seconds_bucket{{s}}[{w}])))"
    " or histogram_quantile({q}, sum by (le{by}) (rate(http_server_request_duration_seconds_bucket{{s}}[{w}])))"
    " or histogram_quantile({q}, sum by (le{by}) (rate(http_server_duration_milliseconds_bucket{{s}}[{w}]))) / 1000"
)


def _latency(q: float, about: str) -> Measure:
    text = _LATENCY.replace("{q}", str(q)).replace("{{s}}", "{s}").replace("{by}", "{by,}")
    return Measure(text, "seconds", about)


_ALL = "sum by ({by}) (rate(http_requests_total{s}[{w}]))"
_FAILED = "sum by ({by}) (rate(http_requests_total{s5}[{w}]))"
MEASURES: dict[str, Measure] = {
    "p50": _latency(0.5, "half of the requests are faster than this"),
    "p90": _latency(0.9, "nine of ten requests are faster than this"),
    "p95": _latency(0.95, "95% of the requests are faster than this"),
    "p99": _latency(0.99, "99% of the requests are faster than this"),
    "error_rate": Measure(f"100 * {_FAILED} / {_ALL}", "percent", "requests that failed (status 5xx)"),
    "requests": Measure(_ALL, "count", "requests per second"),
    "failed_requests": Measure("sum by ({by}) (increase(http_requests_total{s5}[{w}]))", "count", "failed requests in the window"),
    "burn_rate": Measure("", "count", "how many times too fast the error budget of `slo` is used up (over 5m and 1h together)"),
    "error_logs": Measure('sum by ({by}) (increase(log_lines_total{sERR}[{w}]))', "count", "log lines with level error or worse in the window"),
    "logs": Measure("sum by ({by}) (increase(log_lines_total{s}[{w}]))", "count", "log lines in the window"),
    "new_errors": Measure("sum by ({by}) (increase(loglens_errors_total{s}[{w}]))", "count", "errors that programs reported, in the window", "10m"),
    "anomalies": Measure("sum by ({by}) (increase(loglens_anomalies_total{s}[{w}]))", "count", "what LogLens told by itself, in the window", "10m"),
    "cpu": Measure("100 * machine_cpu_ratio or 100 * (1 - avg by (instance) (rate(node_cpu_seconds_total{mode=\"idle\"}[{w}])))", "percent", "processor use of the machine; with app: of that program", "5m", True),
    "memory": Measure("100 * machine_memory_ratio or 100 * (1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)", "percent", "memory use of the machine", "5m", True),
    "swap": Measure("100 * machine_swap_ratio or 100 * (1 - node_memory_SwapFree_bytes / (node_memory_SwapTotal_bytes > 0))", "percent", "swap use of the machine", "5m", True),
    "disk": Measure('100 * machine_disk_ratio or 100 * (1 - node_filesystem_avail_bytes{fstype!~"tmpfs|overlay|squashfs"} / node_filesystem_size_bytes{fstype!~"tmpfs|overlay|squashfs"})', "percent", "how full a disk is", "5m", True),
    "disk_full_in": Measure("(machine_disk_free_bytes / (-deriv(machine_disk_free_bytes[{w}]) > 0)) or (node_filesystem_avail_bytes / (-deriv(node_filesystem_avail_bytes[{w}]) > 0))", "seconds", "time until a disk is full, if it goes on like this", "1h", True),
    "load": Measure("machine_load_per_core or node_load5 / count by (instance) (count by (instance, cpu) (node_cpu_seconds_total))", "count", "waiting work for each processor core", "5m", True),
    "open_files": Measure("100 * process_open_fds{s} / process_max_fds{s}", "percent", "open files and connections of a program, of what it may have"),
    "program_memory": Measure("process_resident_memory_bytes{s}", "bytes", "memory of one program"),
    "restarts": Measure('sum by ({by}) (changes(process_start_time_seconds{s}[{w}])) or sum by (namespace, pod) (increase(kube_pod_container_status_restarts_total[{w}]))', "count", "restarts of a program or a pod in the window", "15m"),
    "down": Measure("1 - up{s}", "count", "1 when a /metrics page can't be read"),
    "site_down": Measure("1 - max_over_time(check_up[{w}])", "count", "1 when a [[check]] address gave no good answer in the window", "2m", True),
    "site_time": Measure("check_seconds", "seconds", "how long a [[check]] address takes to answer", "5m", True),
    "certificate": Measure("check_certificate_days", "days", "days until the certificate of a [[check]] address expires", "5m", True),
    "queue": Measure("max by ({by}) (queue_length{s} or queue_messages{s} or rabbitmq_queue_messages{s} or kafka_consumergroup_lag{s})", "count", "waiting messages"),
}  # fmt: skip
_OTHER_NAMES = {
    "latency": "p95", "p99_latency": "p99", "p95_latency": "p95", "p90_latency": "p90", "p50_latency": "p50", "median": "p50",
    "errors": "error_logs", "5xx": "error_rate", "error_ratio": "error_rate", "cpu_usage": "cpu", "memory_usage": "memory", "ram": "memory",
    "disk_usage": "disk", "traffic": "requests", "rps": "requests", "throughput": "requests", "crashes": "restarts", "queue_length": "queue",
    "cert": "certificate", "uptime": "site_down", "response_time": "site_time", "fds": "open_files",
}  # fmt: skip
_UNITS: dict[str, dict[str, float]] = {
    "percent": {"%": 1, "": 1},
    "seconds": {"ms": 0.001, "s": 1, "m": 60, "min": 60, "h": 3600, "d": 86400},
    "count": {"": 1, "x": 1, "k": 1e3, "/s": 1},
    "bytes": {"b": 1, "kb": 1e3, "mb": 1e6, "gb": 1e9, "tb": 1e12, "kib": 1024, "mib": 1024**2, "gib": 1024**3},
    "days": {"d": 1, "days": 1, "day": 1, "": 1},
}  # fmt: skip
_ONE = re.compile(
    r"^\s*(?P<name>[A-Za-z_][\w]{0,60})\s{0,3}(?P<op>>=|<=|==|!=|>|<)\s{0,3}(?P<value>-?\d{1,15}(?:\.\d{1,9})?)\s{0,2}(?P<unit>%|/s|[A-Za-z]{0,4})"
    r"(?:\s{1,3}(?:of|than)\s{1,3}(?P<ago>\d{1,5}[smhd])\s{1,3}(?:ago|before))?\s*$"
)
_LOGS = re.compile(
    r"^\s*logs\((?P<query>[^\n]{1,500})\)\s{0,3}(?P<op>>=|<=|==|!=|>|<)\s{0,3}(?P<value>\d{1,12})(?:\s{1,3}in\s{1,3}(?P<window>\d{1,5}[smhd]))?\s*$"
)
_HEARTBEAT = re.compile(
    r"^\s{0,8}heartbeat\((?P<query>[^\n]{1,500})\)\s{1,3}missing\s{1,3}for\s{1,3}(?P<window>[0-9]{1,5}[smhd])\s{0,8}$"
)
_SILENT = re.compile(r"^\s*silent\s{1,3}for\s{1,3}(?P<window>\d{1,5}[smhd])\s*$")


@dataclass
class Rule:
    name: str
    query: str = ""  # PromQL
    logs: tuple[str, str, float, float] | None = None  # search text, operator, limit, window
    app: str = ""
    wait: float = 0.0  # "for": so long must it be true
    severity: str = "warning"
    channels: list[str] = field(default_factory=list)  # [] for all
    repeat: float = 4 * 3600.0
    say: str = ""
    runbook: str = ""
    when: str = ""
    unit: str = ""
    quiet: tuple[int, int] | None = None  # minutes of the day in which it is not told
    tell_ok: bool = True
    heartbeat: bool = False  # explicit must-arrive signal, including a never-seen app
    require: str = ""  # explicit positive, finite freshness/coverage predicate


@dataclass
class Check:
    url: str
    name: str
    every: float = 60.0
    status: int = 0  # 0: any below 400
    has: str = ""  # a text that must be on the page
    timeout: float = 10.0


@dataclass
class Rules:
    alerts: list[Rule] = field(default_factory=list)
    checks: list[Check] = field(default_factory=list)
    channels: dict[str, str] = field(default_factory=dict)
    path: Path | None = None


def _selector(app: str, more: str = "") -> str:
    parts = []
    if app and app != "*":
        op = "=~" if re.search(r"[*|]", app) else "="
        value = app.replace("*", ".*") if op == "=~" else app
        parts.append(f'job{op}"{_quoted(value)}"')
    if more:
        parts.append(more)
    return "{" + ",".join(parts) + "}" if parts else ""


def _quoted(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"')


def _fill(query: str, app: str, window: str, by: str) -> str:
    return (
        query.replace("{by,}", f", {by}").replace("{by}", by).replace("{w}", window)
        .replace("{s5}", _selector(app, 'status=~"5.."'))
        .replace("{sERR}", _selector(app, 'level=~"(?i)error|fatal|critical|alert|emergency"'))
        .replace("{s}", _selector(app))
    )  # fmt: skip


def _burn(app: str, slo: float, by: str, op: str, limit: str) -> str:
    """Two windows, as in Google's SRE book: the long one says it is serious, the short one that it
    still goes on."""
    budget = round(1 - slo / 100, 10)
    share = "(sum by ({by}) (rate(http_requests_total{s5}[%s])) / sum by ({by}) (rate(http_requests_total{s}[%s]))) / %s %s %s"
    parts = [_fill(share % (w, w, budget, op, limit), app, w, by) for w in ("1h", "5m")]
    return f"({parts[0]}) and ({parts[1]})"


def condition(text: str, app: str = "", window: str = "", by: str = "", slo: float = 0.0, where: str = "") -> tuple[str, str]:  # fmt: skip
    """(PromQL, unit) of "p99 > 800ms and requests > 1"."""
    out, unit = [], ""
    for part in re.split(r"\s+and\s+", text):
        m = _ONE.match(part)
        if m is None:
            raise RulesError(f'{where}: I don\'t understand "{part.strip()}". It has the form: p99 > 800ms')  # fmt: skip
        name = _OTHER_NAMES.get(m["name"].lower(), m["name"].lower())
        labels = by or ("job" if app in ("", "*") or re.search(r"[*|]", app) else "job")
        measure = MEASURES.get(name)
        if measure is None:
            close = difflib.get_close_matches(name, [*MEASURES, *_OTHER_NAMES], 1, 0.5)
            hint = f' Do you mean "{close[0]}"?' if close else ""
            raise RulesError(f'{where}: there is no measurement "{m["name"]}".{hint} See: loglens alerts list')  # fmt: skip
        units = _UNITS["percent" if m["ago"] else measure.unit]
        if m["unit"].lower() not in units:
            some = ", ".join(u for u in units if u) or "a plain number"
            raise RulesError(f'{where}: "{m["value"]}{m["unit"]}" does not fit {name}. It is measured in {some}.')  # fmt: skip
        limit = float(m["value"]) * units[m["unit"].lower()]
        number = repr(limit).removesuffix(".0")
        span = window or measure.window
        if name == "burn_rate":
            if not 50 <= slo < 100:
                raise RulesError(f"{where}: burn_rate needs slo, the share of requests that must succeed, such as slo = 99.9")  # fmt: skip
            out.append(_burn(app, slo, labels, m["op"], number))
            unit = unit or "times"
            continue
        query = measure.query
        if name == "cpu" and app and app != "*":
            query = "100 * rate(process_cpu_seconds_total{s}[{w}])"
        query = _fill(query, app, span, labels)
        if m["ago"]:
            before = _offset(query, m["ago"])
            query, unit = f"100 * ({query}) / ({before})", unit or "percent"
        unit = unit or measure.unit
        out.append(f"({query}) {m['op']} {number}")
    if len(out) == 1:
        return out[0], unit
    return " and on(job) ".join(f"({x})" for x in out) if not by else " and ".join(f"({x})" for x in out), unit  # fmt: skip


_RANGE = re.compile(r"\[[^\]\n]{1,20}\]")
_SELECTOR = re.compile(r'"[^"\n]*"|\b([a-z][a-z0-9]*_\w+)(\{[^}\n]*\})?(?![\w({\[])')


def _offset(query: str, ago: str) -> str:
    """The same query at an earlier time: every selector gets an offset, with a range or without."""

    def later(m: re.Match[str]) -> str:
        return f"{m[0]} offset {ago}" if m[1] else m[0]  # m[1] is empty for a text in quotes

    return _RANGE.sub(lambda m: f"{m[0]} offset {ago}", _SELECTOR.sub(later, query))


# -- the file --------------------------------------------------------------------- #

_KNOWN = {"name", "when", "promql", "app", "for", "severity", "channel", "channels", "repeat", "say", "runbook", "slo", "by", "window", "quiet", "tell_ok", "enabled", "require"}  # fmt: skip


def read_rule_bytes(path: Path) -> bytes:
    """Read one bounded configuration snapshot (including same-timestamp edits)."""
    try:
        with path.open("rb") as handle:
            raw = handle.read((1 << 20) + 1)
    except FileNotFoundError:
        raise RulesError(f"There is no file {path}. Make one: loglens alerts init") from None
    except OSError as exc:
        raise RulesError(f"{path}: {exc}") from None
    if len(raw) > 1 << 20:
        raise RulesError(f"{path}: rules file exceeds 1 MiB")
    return raw


def load(path: str | os.PathLike[str], *, raw: bytes | None = None) -> Rules:
    file = Path(path)
    try:
        data = tomllib.loads((read_rule_bytes(file) if raw is None else raw).decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise RulesError(f"{file}: {exc}") from None
    try:
        return read(data, file)
    except (TypeError, ValueError, AttributeError, OverflowError):
        raise RulesError(f"{file}: invalid rule setting type or value") from None


def read(data: dict[str, Any], path: Path | None = None) -> Rules:
    at = str(path or FILE)
    odd = set(data) - {"alert", "check", "channels", "defaults"}
    if odd:
        raise RulesError(f"{at}: unknown part [{sorted(odd)[0]}]. There are [defaults], [channels], [[alert]] and [[check]].")  # fmt: skip
    defaults = _table(data.get("defaults", {}), f"{at}: [defaults]")
    out = Rules(path=path)
    for name, where in _table(data.get("channels", {}), f"{at}: [channels]").items():
        out.channels[name] = _secret(str(where), f"{at}: channel {name}")
    checks = _list(data.get("check", []), f"{at}: [[check]]")
    if len(checks) > MOST:
        raise RulesError(f"{at}: more than {MOST} checks.")
    for i, raw in enumerate(checks, 1):
        out.checks.append(_check(raw, f"{at}: check {i}"))
    rows = _list(data.get("alert", []), f"{at}: [[alert]]")
    if len(rows) > MOST:
        raise RulesError(f"{at}: more than {MOST} alerts.")
    seen: set[str] = set()
    for i, raw in enumerate(rows, 1):
        where = f'{at}: alert {i} ("{raw.get("name", "")}")' if raw.get("name") else f"{at}: alert {i}"  # fmt: skip
        if raw.get("enabled", True) is False:
            continue
        rule = _rule({**defaults, **raw}, where)
        if rule.name in seen:
            raise RulesError(f"{where}: another alert has this name already.")
        seen.add(rule.name)
        for c in rule.channels:
            if c not in out.channels:
                raise RulesError(f'{where}: there is no channel "{c}". Known: {", ".join(out.channels) or "none; add [channels]"}.')  # fmt: skip
        out.alerts.append(rule)
    return out


def _table(value: Any, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise RulesError(f"{where} must be a table.")
    return value


def _list(value: Any, where: str) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not all(isinstance(x, dict) for x in value):
        raise RulesError(f"{where} needs two brackets on each side.")
    return value


def _secret(text: str, where: str) -> str:
    """ "env:SLACK_URL": an address with a secret in it does not belong into a file."""
    if text.startswith("env:"):
        name = text[4:].strip()
        if not os.environ.get(name):
            raise RulesError(f"{where}: the environment variable {name} is not set.")
        return os.environ[name]
    return text


def _seconds(raw: dict[str, Any], key: str, default: float, where: str) -> float:
    try:
        value = parse_duration(raw[key], key) if key in raw else default
    except LogLensError as exc:
        raise RulesError(f"{where}: {exc}") from None
    if not 0 <= value <= 90 * 86_400:
        raise RulesError(f"{where}: {key} = {raw.get(key)!r} is out of range.")
    return value


def _rule(raw: dict[str, Any], where: str) -> Rule:
    for key in raw:
        if key not in _KNOWN:
            close = difflib.get_close_matches(key, _KNOWN, 1)
            raise RulesError(f'{where}: unknown setting "{key}".' + (f' Do you mean "{close[0]}"?' if close else ""))  # fmt: skip
    if ("when" in raw) == ("promql" in raw):
        raise RulesError(f'{where}: needs either when = "p99 > 800ms" or promql = "...".')
    severity = str(raw.get("severity", "warning")).lower()
    if severity not in SEVERITIES:
        raise RulesError(f"{where}: severity is one of {', '.join(SEVERITIES)}.")
    app = str(raw.get("app", ""))
    text = str(raw.get("when") or raw.get("promql"))
    named = raw.get("channels", raw.get("channel", []))
    rule = Rule(
        name=str(raw.get("name") or text), app=app, when=text, severity=severity,
        wait=_seconds(raw, "for", 0.0, where), repeat=_seconds(raw, "repeat", 4 * 3600.0, where),
        channels=[named] if isinstance(named, str) else [str(c) for c in named],
        say=str(raw.get("say", "")), runbook=str(raw.get("runbook", "")),
        quiet=_quiet(raw.get("quiet"), where), tell_ok=bool(raw.get("tell_ok", True)),
    )  # fmt: skip
    if rule.name.endswith(COVERAGE_SUFFIX):
        raise RulesError(f"{where}: that suffix is reserved for measurement coverage alerts")
    if "require" in raw:
        if not isinstance(raw["require"], str) or not raw["require"].strip():
            raise RulesError(f"{where}: require must be a nonempty PromQL predicate")
        if severity != "critical":
            raise RulesError(f"{where}: require is for critical metric rules")
        rule.require = raw["require"]
        try:
            parse(rule.require)
        except PromQLError as exc:
            raise RulesError(f"{where}: invalid require predicate: {exc}") from None
    window = str(raw.get("window", ""))
    if window:
        _seconds(raw, "window", 0, where)
    if "promql" in raw:
        rule.query = text
    elif m := _HEARTBEAT.match(text):
        if rule.require:
            raise RulesError(f"{where}: heartbeat already has a freshness condition")
        query = m["query"].strip().strip('"').strip("'").strip()
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,80}", app) or app in ("unknown", "other"):
            raise RulesError(f"{where}: heartbeat needs an exact, named app (not a wildcard)")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{2,79}", query) or severity != "critical":
            raise RulesError(
                f"{where}: heartbeat needs a literal 3–80 character marker and severity = critical"
            )
        if rule.wait or rule.quiet is not None:
            raise RulesError(
                f"{where}: heartbeat cannot have an additional delay or quiet interval"
            )
        window_seconds = parse_duration(m["window"], "heartbeat")
        if not 30 <= window_seconds <= 3600:
            raise RulesError(f"{where}: heartbeat window must be between 30s and 1h")
        if "repeat" not in raw:
            rule.repeat = 300.0
        if rule.repeat <= 0 or rule.repeat > 3 * 3600:
            raise RulesError(f"{where}: heartbeat repeat must be greater than zero and at most 3h")
        rule.logs = (query, "<", 1.0, window_seconds)
        rule.heartbeat = True
        return rule
    elif m := _LOGS.match(text):
        if rule.require:
            raise RulesError(f"{where}: log rules do not take a metric require predicate")
        try:
            rule.logs = (m["query"].strip(), m["op"], float(m["value"]), parse_duration(m["window"] or "5m", "in"))  # fmt: skip
        except LogLensError as exc:
            raise RulesError(f"{where}: {exc}") from None
        return rule
    elif m := _SILENT.match(text):
        if not app or app == "*":
            raise RulesError(f'{where}: "silent" needs app = "NAME": whose silence?')
        rule.query = f"(sum(increase(log_lines_total{_selector(app)}[{m['window']}])) or vector(0)) < 1 and on() count(last_over_time(log_lines_total{_selector(app)}[7d] offset {m['window']})) > 0"  # fmt: skip
        return _checked(rule, where)
    else:
        try:
            slo = float(raw.get("slo", 0))
        except (TypeError, ValueError):
            raise RulesError(f"{where}: slo is a number such as 99.9.") from None
        by = raw.get("by", "")
        by = ", ".join(["job", *([by] if isinstance(by, str) else by)]) if by else ""
        if by and not re.fullmatch(r"[A-Za-z_]\w*(?:, [A-Za-z_]\w*){0,5}", by):
            raise RulesError(f'{where}: by is the name of a label, such as by = "route".')
        rule.query, rule.unit = condition(text, app, window, by, slo, where)
    return _checked(rule, where)


def _checked(rule: Rule, where: str) -> Rule:
    try:
        parse(rule.query)
    except PromQLError as exc:
        raise RulesError(f"{where}: {exc}") from None
    return rule


def _quiet(value: Any, where: str) -> tuple[int, int] | None:
    if value in (None, ""):
        return None
    m = re.fullmatch(r"\s*(\d{1,2}):(\d\d)\s*-\s*(\d{1,2}):(\d\d)\s*", str(value))
    if m is None or int(m[1]) > 24 or int(m[3]) > 24 or int(m[2]) > 59 or int(m[4]) > 59:
        raise RulesError(f'{where}: quiet has the form "22:00-07:00".')
    return int(m[1]) * 60 + int(m[2]), int(m[3]) * 60 + int(m[4])


def _check(raw: dict[str, Any], where: str) -> Check:
    odd = set(raw) - {"url", "name", "every", "status", "has", "timeout"}
    if odd:
        raise RulesError(f'{where}: unknown setting "{sorted(odd)[0]}".')
    url = str(raw.get("url", ""))
    if not re.match(r"^https?://[^\s/]+", url):
        raise RulesError(f'{where}: needs url = "https://...".')
    every = max(10.0, _seconds(raw, "every", 60.0, where))
    try:
        status = int(raw.get("status", 0))
    except (TypeError, ValueError):
        raise RulesError(f"{where}: status is a number such as 200.") from None
    return Check(url, str(raw.get("name") or re.sub(r"^https?://", "", url)), every, status, str(raw.get("has", "")), min(60.0, _seconds(raw, "timeout", 10.0, where)))  # fmt: skip


# -- watching --------------------------------------------------------------------- #

Labels = dict[str, str]


@dataclass
class State:
    since: float  # when it began to be true
    value: float
    labels: Labels
    told: float = 0.0  # 0: not yet
    first: float = 0.0  # when it was told for the first time
    pending: dict[str, Any] | None = None  # staged transition, even if the condition clears


def require_heartbeat_coverage(rules: Rules, apps: Sequence[str]) -> None:
    """Reject a critical deployment missing an explicit heartbeat for any declared app."""
    if not apps or any(
        not re.fullmatch(r"[A-Za-z0-9_.:-]{1,80}", a) or a in ("unknown", "other") for a in apps
    ):
        raise RulesError("critical mode needs one or more exact --critical-app names")
    missing = sorted(
        set(apps) - {r.app for r in rules.alerts if r.heartbeat and r.severity == "critical"}
    )
    if missing:
        raise RulesError("missing required critical heartbeat rules for: " + ", ".join(missing))
    unguarded = [
        r.name
        for r in rules.alerts
        if r.severity == "critical" and r.logs is None and not r.require
    ]
    if unguarded:
        raise RulesError(
            "critical metric rules need an explicit require freshness predicate: "
            + ", ".join(unguarded)
        )


def _coverage_rule(rule: Rule) -> Rule:
    return replace(
        rule,
        name=rule.name + COVERAGE_SUFFIX,
        query="",
        logs=None,
        heartbeat=False,
        wait=0,
        quiet=None,
        repeat=60.0,
        tell_ok=True,
        when="required measurement unavailable",
        unit="count",
        require="",
        say="Check telemetry freshness, schema and evaluator health; "
        "do not interpret missing data as recovery.",
    )


def _state_names(rules: Rules) -> set[str]:
    return {r.name for r in rules.alerts} | {
        r.name + COVERAGE_SUFFIX for r in rules.alerts if r.severity == "critical"
    }


def _fits(value: float, op: str, limit: float) -> bool:
    return {">": value > limit, "<": value < limit, ">=": value >= limit, "<=": value <= limit, "==": value == limit, "!=": value != limit}[op]  # fmt: skip


class Watcher:
    """Asks for each rule every few seconds whether it is true, and tells when that changes."""

    def __init__(
        self, rules: Rules, select: Any, tell: Callable[[Rule, Anomaly], None],
        count_logs: Callable[[str, str, float, float], float] | None = None,
        clock: Callable[[], float] = time.time,
        state_path: Path | None = None,
        route_token: Callable[[Rule], str] = lambda _: "",
        count_heartbeat: Callable[[str, str, float, float], float] | None = None,
    ):  # fmt: skip
        self.rules, self._select, self._tell = rules, select, tell
        self._count, self._clock = count_logs, clock
        self._count_heartbeat = count_heartbeat
        self.states: dict[str, dict[tuple, State]] = {}
        self.problems: dict[str, str] = {}  # rule -> why it can't be asked
        self._lock = threading.Lock()
        self._state_path = state_path
        self._route_token = route_token
        self._saved = b""
        if state_path is not None:
            try:
                raw = _vault.load(state_path, "alert rule state")
            except FileNotFoundError:
                pass
            else:
                for name, rows in json.loads(raw).items():
                    if name in _state_names(rules) or any(row.get("pending") for row in rows):
                        self.states[name] = {
                            tuple(sorted(row["labels"].items())): State(**row) for row in rows
                        }
                self._saved = raw

    def _save(self) -> None:
        if self._state_path is None:
            return
        raw = json.dumps(
            {
                name: [asdict(state) for state in series.values()]
                for name, series in self.states.items()
            },
            sort_keys=True,
        ).encode()
        if raw != self._saved:
            _vault.save(self._state_path, raw, "alert rule state")
            self._saved = raw

    def use(self, rules: Rules) -> None:
        """Another version of the file. What goes on already is not told a second time."""
        with self._lock:
            names = _state_names(rules)
            self.rules = rules
            self.states = {
                k: v
                for k, v in self.states.items()
                if k in names or any(s.pending for s in v.values())
            }

    def values(self, rule: Rule, now: float) -> list[tuple[Labels, float]]:
        """For which series is it true, and with which value."""
        if rule.logs is not None:
            query, op, limit, window = rule.logs
            count = self._count_heartbeat if rule.heartbeat else self._count
            if count is None:
                raise RulesError("log rule requires the log store; no measurement is available")
            n = count(query, rule.app if rule.app != "*" else "", now - window, now)
            return [({"job": rule.app} if rule.app else {}, n)] if _fits(n, op, limit) else []
        if rule.require:
            kind, guard = Engine(self._select).instant(rule.require, now)
            if kind == "scalar":
                present = math.isfinite(guard) and guard > 0
            elif kind == "vector":
                present = bool(guard) and all(math.isfinite(v) and v > 0 for _, v in guard)
            else:
                present = False
            if not present:
                raise RulesError("required metric freshness or coverage predicate is false")
        kind, found = Engine(self._select).instant(rule.query, now)
        if kind == "scalar":
            if rule.severity == "critical" and not math.isfinite(found):
                raise RulesError("critical rule returned a non-finite measurement")
            return [({}, float(found))] if found and not math.isnan(found) else []
        if kind != "vector":
            raise PromQLError("the query must give one number for each line")
        if rule.severity == "critical" and any(not math.isfinite(v) for _, v in found):
            raise RulesError("critical rule returned a non-finite measurement")
        result = [
            ({k: v for k, v in la.items() if k != "__name__"}, v)
            for la, v in found
            if not math.isnan(v)
        ]
        if rule.severity == "critical" and len(result) > MOST_SERIES:
            raise RulesError(
                "critical rule matched too many series; aggregate or split it instead of silently dropping coverage"
            )
        return result[:MOST_SERIES]

    def look(self) -> None:
        with self._lock:
            now = self._clock()
            names = _state_names(self.rules)
            for name, states in self.states.items():
                if name not in names and any(s.pending for s in states.values()):
                    self.problems[name] = "restore the removed rule to finish durable acceptance"
            for rule in self.rules.alerts:
                coverage = _coverage_rule(rule) if rule.severity == "critical" else None
                try:
                    # Never discard a pending firing/recovery on a later sample.
                    self._replay(rule)
                    if coverage is not None:
                        self._replay(coverage)
                    try:
                        found = self.values(rule, now)
                    except (PromQLError, LogLensError, ValueError, OSError, _vault.VaultError):
                        if coverage is not None:
                            self._compare(coverage, [({"job": rule.app or "LogLens"}, 1.0)], now)
                        # Keep already firing incidents intact. No data is
                        # not OK; it also cannot prove an uninterrupted
                        # threshold dwell before a first firing.
                        self.states[rule.name] = {
                            key: state
                            for key, state in self.states.get(rule.name, {}).items()
                            if state.told or state.pending
                        }
                        raise
                    if coverage is not None:
                        self._compare(coverage, [], now)
                    self._compare(rule, found, now)
                    self.problems.pop(rule.name, None)
                except (PromQLError, LogLensError, ValueError, OSError, _vault.VaultError) as exc:
                    self.problems[rule.name] = str(exc)
            self._save()

    def _compare(self, rule: Rule, found: list[tuple[Labels, float]], now: float) -> None:
        states = self.states.setdefault(rule.name, {})
        true = {tuple(sorted(la.items())): (la, v) for la, v in found}
        for key, (labels, value) in true.items():
            state = states.get(key)
            if state is None:
                state = states[key] = State(now, value, labels)
            state.value = value
            due = not state.told or now - state.told >= rule.repeat > 0
            if now - state.since >= rule.wait and due and not self._is_quiet(rule, now):
                self._stage(rule, state, self._alert(rule, state, now), now, False)
                self._replay(rule)
        for key in [k for k in states if k not in true]:
            state = states[key]
            if state.told and rule.tell_ok:
                self._stage(rule, state, self._over(rule, state, now), now, True)
                self._replay(rule)
            else:
                del states[key]

    def _stage(self, rule: Rule, state: State, event: Anomaly, now: float, over: bool) -> None:
        state.pending = {
            "event": {**event.to_dict(), "delivery_id": self._delivery_id(rule, state, over)},
            "at": now,
            "over": over,
            "route": self._route_token(rule),
        }
        self._save()

    def _replay(self, rule: Rule) -> None:
        states = self.states.get(rule.name, {})
        for key, state in list(states.items()):
            pending = state.pending
            if pending is None:
                continue
            if pending["route"] != self._route_token(rule):
                raise OSError("restore the original rule destinations to finish durable acceptance")
            # Ensure the pending transition is actually on disk, even after a
            # failed _stage write, before invoking irreversible delivery.
            self._save()
            self._tell(rule, Anomaly(**pending["event"]))
            if pending["over"]:
                del states[key]
            else:
                state.first = state.first or pending["at"]
                state.told = pending["at"]
                state.pending = None
            self._save()

    @staticmethod
    def _delivery_id(rule: Rule, state: State, over: bool) -> str:
        raw = json.dumps([rule.name, state.labels, state.since, state.told, over], sort_keys=True)
        return "rule:" + hashlib.sha256(raw.encode()).hexdigest()

    @staticmethod
    def _is_quiet(rule: Rule, now: float) -> bool:
        if rule.quiet is None or rule.severity == "critical":
            return False
        t = datetime.fromtimestamp(now)
        minute, (a, b) = t.hour * 60 + t.minute, rule.quiet
        return a <= minute < b if a <= b else minute >= a or minute < b

    @staticmethod
    def _who(rule: Rule, labels: Labels) -> str:
        if labels.get("job") == "check":
            return labels.get("name", "check")
        return labels.get("job") or rule.app or labels.get("instance") or "LogLens"

    def _alert(self, rule: Rule, state: State, now: float) -> Anomaly:
        rest = ", ".join(f"{k} {v}" for k, v in sorted(state.labels.items()) if k not in ("job", "instance"))  # fmt: skip
        long = f" for {spoken(now - state.since)}" if now - state.since >= 60 else ""
        details = [f"Now: {number(state.value, rule.unit)}{f' ({rest})' if rest else ''}{long}", f"Rule: {rule.when}"]  # fmt: skip
        details += [rule.say] if rule.say else []
        details += [f"Runbook: {rule.runbook}"] if rule.runbook else []
        again = state.told and " (it goes on)" or ""
        return Anomaly(
            level=SEVERITIES[rule.severity], score=0.95, message=rule.name + again,
            service=self._who(rule, state.labels), reasons=["a rule of yours"], details=details,
            timestamp=_stamp(now),
        )  # fmt: skip

    def _over(self, rule: Rule, state: State, now: float) -> Anomaly:
        return Anomaly(
            level="INFO", score=0.95, message=f"OK again: {rule.name}",
            service=self._who(rule, state.labels), reasons=["a rule of yours"],
            details=[f"It lasted {spoken(now - state.since)}"], timestamp=_stamp(now),
        )  # fmt: skip

    # What Prometheus answers, so that Grafana lists these rules and alerts.
    def as_prometheus(self, path: str) -> dict[str, Any]:
        with self._lock:
            now, rows, alerts = self._clock(), [], []
            visible = [
                *self.rules.alerts,
                *(
                    _coverage_rule(r)
                    for r in self.rules.alerts
                    if r.severity == "critical" and self.states.get(r.name + COVERAGE_SUFFIX)
                ),
            ]
            for r in visible:
                active = [
                    {"labels": {"alertname": r.name, "severity": r.severity, **s.labels},
                     "annotations": {"summary": r.say or r.when, **({"runbook_url": r.runbook} if r.runbook else {})},
                     "state": "firing" if s.first else "pending", "activeAt": _stamp(s.since), "value": f"{s.value:g}"}
                    for s in self.states.get(r.name, {}).values()
                ]  # fmt: skip
                alerts += active
                state = "firing" if any(a["state"] == "firing" for a in active) else "pending" if active else "inactive"  # fmt: skip
                problem = self.problems.get(r.name, "")
                rows.append({
                    "name": r.name, "query": r.query or r.when, "duration": r.wait, "type": "alerting", "state": state,
                    "labels": {"severity": r.severity}, "annotations": {"summary": r.say or r.when, **({"runbook_url": r.runbook} if r.runbook else {})}, "alerts": active,
                    "when": r.when, "app": r.app, "unit": r.unit,
                    "health": "err" if problem else "ok", "lastError": problem, "evaluationTime": 0, "lastEvaluation": _stamp(now),
                })  # fmt: skip
            if path == "alerts":
                return {"alerts": alerts}
            file = str(self.rules.path or FILE)
            return {"groups": [{"name": "loglens", "file": file, "interval": 15, "rules": rows, "evaluationTime": 0, "lastEvaluation": _stamp(now)}] if rows else []}  # fmt: skip


def measures() -> list[dict[str, str]]:
    """What a rule can watch, for programs that help to write one."""
    return [
        {"name": n, "about": m.about, "unit": m.unit, "window": m.window}
        for n, m in MEASURES.items()
    ]


def _stamp(when: float) -> str:
    # UTC arithmetic avoids platform C-runtime localtime/gmtime limits.
    # Rule state must not fail to persist merely because formatting a timestamp failed.
    instant = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=when)
    return instant.isoformat(timespec="seconds")


def spoken(seconds: float) -> str:
    for size, name in ((86_400, "day"), (3_600, "hour"), (60, "minute")):
        if seconds >= size:
            n = round(seconds / size)
            return f"{n} {name}{'s' if n > 1 else ''}"
    return f"{max(1, round(seconds))} seconds"


def number(value: float, unit: str) -> str:
    """A value as a person would say it."""
    if unit == "percent":
        return f"{value:.1f}%"
    if unit == "seconds":
        return f"{value * 1000:.0f} ms" if value < 1 else f"{value:.2f} s" if value < 120 else spoken(value)  # fmt: skip
    if unit == "bytes":
        for size, name in ((1e9, "GB"), (1e6, "MB"), (1e3, "kB")):
            if value >= size:
                return f"{value / size:.1f} {name}"
        return f"{value:.0f} bytes"
    if unit == "days":
        return f"{value:.0f} days"
    if unit == "times":
        return f"{value:.1f} times too fast"
    return f"{value:,.0f}" if value == int(value) or value >= 100 else f"{value:.3g}"


def names(rules: Iterable[Rule]) -> list[str]:
    return [r.name for r in rules]
