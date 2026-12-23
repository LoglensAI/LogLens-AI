"""Metrics, traces and deployments on one time line with the log.

Each source is reduced to the moments at which something changed: a metric that moved
and stayed away from its usual level, a service that began to fail or got slow, a new
version going live. In time order they show what moved first.
"""

from __future__ import annotations

import csv
import io
import json
import math
import re
import statistics
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone

BEFORE = 12  # points that make up the usual level
STAYS = 3  # points in a row that must be away from it
DISTANCE = 6.0  # robust standard deviations
RELATIVE = 0.25  # and at least this part of the usual level


class SignalError(ValueError):
    """A file that could not be understood."""


@dataclass(frozen=True)
class Moment:
    time: float
    kind: str  # "metric" | "trace" | "deploy" | "log"
    source: str
    text: str
    level: str = ""


@dataclass(frozen=True)
class Span:
    time: float
    seconds: float
    service: str
    operation: str
    failed: bool
    trace_id: str


def read_time(value: object) -> float | None:
    """Seconds since 1970 from a number or a date. Dates without a zone are UTC."""
    if isinstance(value, bool) or value is None:
        return None
    text = str(value).strip()
    if re.fullmatch(r"\d+(?:\.\d+)?(?:[eE][+]?\d+)?", text):
        number = float(text)
        for limit, factor in ((1e17, 1e9), (1e14, 1e6), (1e11, 1e3)):  # nano, micro, milli
            if number >= limit:
                return number / factor
        return number if number > 1e8 else None
    text = re.sub(r"(\.\d{6})\d+", r"\1", text.replace("Z", "+00:00"))
    text = re.sub(r"\.(\d{1,5})(?=[+-]|$)", lambda m: "." + m[1].ljust(6, "0"), text)
    try:
        when = datetime.fromisoformat(text)
    except ValueError:
        return None
    return (when if when.tzinfo else when.replace(tzinfo=timezone.utc)).timestamp()


# --------------------------------------------------------------------------- #
# Metrics
# --------------------------------------------------------------------------- #

Series = dict[str, list[tuple[float, float]]]
_PROM_LINE = re.compile(
    r"^([A-Za-z_:][\w:]*)(\{[^}]*\})?\s+([-+0-9.eE]+|[-+]?Inf|NaN)(?:\s+(\d+(?:\.\d+)?))?\s*$"
)


def parse_metrics(text: str) -> Series:
    """Prometheus API answers, Prometheus text with times, CSV, or JSON lines."""
    start = text.lstrip()[:1]
    out: Series = {}
    if start == "{" and '"resultType"' in text[:2000] or '"data"' in text[:200]:
        _prometheus_answer(text, out)
    elif start in ("{", "["):
        _json_points(text, out)
    elif _PROM_LINE.search(
        "\n".join(x for x in text.splitlines()[:50] if not x.startswith("#"))
    ) or (text.startswith("# ") and re.search(r"^# (?:HELP|TYPE) ", text, re.MULTILINE)):
        for line in text.splitlines():
            m = _PROM_LINE.match(line)
            when = read_time(m[4]) if m and m[4] else None
            if m and when is not None:
                _put(out, m[1] + (m[2] or ""), when, m[3])
        if not out:
            raise SignalError(
                "these metrics have no times, so there is nothing to compare over time"
            )
    else:
        _csv_points(text, out)
    if not out:
        raise SignalError("no metrics with a time and a value were found")
    for points in out.values():
        points.sort()
    return _counters_to_rates(out)


def _put(out: Series, name: str, when: float | None, value: object) -> None:
    try:
        number = float(str(value))
    except ValueError:
        return
    if when is not None and math.isfinite(number):
        out.setdefault(name, []).append((when, number))


def _prometheus_answer(text: str, out: Series) -> None:
    try:
        data = json.loads(text)
        if data.get("status") == "error":
            raise SignalError(f"Prometheus: {data.get('error')}")
        rows = data["data"]["result"]
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        if isinstance(exc, SignalError):
            raise
        raise SignalError("this is not an answer of the Prometheus API") from None
    for row in rows:
        labels = dict(row.get("metric", {}))
        name = labels.pop("__name__", "value")
        shown = ",".join(f'{k}="{v}"' for k, v in sorted(labels.items()))
        for when, value in row.get("values") or [row.get("value", (None, None))]:
            _put(out, f"{name}{{{shown}}}" if shown else name, read_time(when), value)


def _json_points(text: str, out: Series) -> None:
    for row in _json_rows(text):
        when = next((t for k in _TIME if (t := read_time(row.get(k))) is not None), None)
        name = row.get("name") or row.get("metric")
        if name and "value" in row:
            _put(out, str(name), when, row["value"])
        else:
            for key, value in row.items():
                if (
                    key not in _TIME
                    and isinstance(value, (int, float))
                    and not isinstance(value, bool)
                ):
                    _put(out, key, when, value)


_TIME = ("time", "timestamp", "ts", "@timestamp", "date", "datetime", "Time", "Timestamp")


def _json_rows(text: str) -> list[dict]:
    try:
        data = json.loads(text)
    except ValueError:
        data = []
        for line in text.splitlines():
            try:
                data.append(json.loads(line))
            except ValueError:
                continue
    data = [data] if isinstance(data, dict) else data
    return [r for r in data if isinstance(r, dict)]


def _csv_points(text: str, out: Series) -> None:
    try:
        rows = list(
            csv.DictReader(io.StringIO(text), dialect=csv.Sniffer().sniff(text[:4096], ",;\t|"))
        )
    except csv.Error:
        rows = list(csv.DictReader(io.StringIO(text)))
    for row in rows:
        clean = {str(k).strip(): v for k, v in row.items() if k}
        column = next((k for k in clean if k.lower() in {t.lower() for t in _TIME}), None)
        if column is None:
            raise SignalError("the first line of the CSV must name a column 'time' or 'timestamp'")
        when = read_time(clean.pop(column))
        lower = {k.lower(): k for k in clean}
        name = lower.get("name") or lower.get("metric")
        if name and "value" in lower:
            _put(out, str(clean[name]), when, clean[lower["value"]])
        else:
            for key, value in clean.items():
                _put(out, key, when, value)


def _counters_to_rates(series: Series) -> Series:
    """A counter only ever grows; what matters is how fast."""
    out: Series = {}
    for name, points in series.items():
        base = name.split("{", 1)[0]
        values = [v for _t, v in points]
        if base.endswith(("_total", "_count", "_sum")) and len(points) > 2:
            rates = []
            for (t0, v0), (t1, v1) in zip(points, points[1:], strict=False):
                if t1 > t0:  # a lower value means that the process started again
                    rates.append((t1, (v1 - v0 if v1 >= v0 else v1) / (t1 - t0)))
            out[f"{name} per second"] = rates
        elif len(values) > 1:
            out[name] = points
    return out


def shifts(
    points: Sequence[tuple[float, float]], higher_only: bool = False
) -> list[tuple[float, float, float]]:
    """(time, usual level, new level) for every move that lasts. One entry per episode."""
    out: list[tuple[float, float, float]] = []
    i = BEFORE
    while i + STAYS <= len(points):
        before = [v for _t, v in points[max(0, i - 60) : i]]
        level = statistics.median(before)
        spread = 1.4826 * statistics.median(abs(v - level) for v in before)
        least = max(DISTANCE * spread, RELATIVE * abs(level), 1e-9)
        if level == 0 and spread == 0:  # always zero so far: anything that stays counts
            least = 1e-9
        after = [v for _t, v in points[i : i + STAYS]]
        up, down = all(v - level > least for v in after), all(level - v > least for v in after)
        if up or (down and not higher_only):
            new = statistics.median(v for _t, v in points[i : i + 2 * STAYS])
            out.append((points[i][0], level, new))
            i += STAYS
            back = 0
            while i < len(points) and back < STAYS:  # wait until it is back to usual
                back = back + 1 if abs(points[i][1] - level) <= least else 0
                i += 1
            i += BEFORE if back >= STAYS else len(points)
        else:
            i += 1
    return out


def metric_moments(series: Series) -> list[Moment]:
    out = []
    for name, points in series.items():
        for when, level, new in shifts(points):
            word = "rose" if new > level else "fell"
            out.append(
                Moment(when, "metric", name, f"{word} from {_short(level)} to {_short(new)}")
            )
    return out


def _short(v: float) -> str:
    for limit, unit in ((1e9, "G"), (1e6, "M"), (1e3, "k")):
        if abs(v) >= limit:
            return f"{v / limit:.3g}{unit}"
    return f"{v:.3g}"


# --------------------------------------------------------------------------- #
# Traces
# --------------------------------------------------------------------------- #


def parse_traces(text: str) -> list[Span]:
    """OpenTelemetry JSON (one object or one per line) or a Jaeger export."""
    out: list[Span] = []
    for row in _json_rows(text):
        for block in row.get("resourceSpans", []):
            service = _attributes(block.get("resource", {})).get("service.name", "unknown")
            for scope in block.get("scopeSpans") or block.get("instrumentationLibrarySpans") or []:
                for s in scope.get("spans", []):
                    begin, end = (
                        read_time(s.get("startTimeUnixNano")),
                        read_time(s.get("endTimeUnixNano")),
                    )
                    if begin is None or end is None:
                        continue
                    code = (s.get("status") or {}).get("code")
                    failed = code in (2, "STATUS_CODE_ERROR")
                    out.append(
                        Span(
                            begin,
                            end - begin,
                            service,
                            s.get("name", ""),
                            failed,
                            s.get("traceId", ""),
                        )
                    )
        for trace in row.get("data") or [] if isinstance(row.get("data"), list) else []:
            names = {k: v.get("serviceName", "") for k, v in (trace.get("processes") or {}).items()}
            for s in trace.get("spans", []):
                tags = {t.get("key"): t.get("value") for t in s.get("tags", [])}
                begin = read_time(s.get("startTime"))
                if begin is None:
                    continue
                failed = (
                    tags.get("error") in (True, "true") or tags.get("otel.status_code") == "ERROR"
                )
                out.append(Span(begin, float(s.get("duration", 0)) / 1e6, names.get(s.get("processID"), "unknown"),
                                s.get("operationName", ""), failed, s.get("traceID", "")))  # fmt: skip
    if not out:
        raise SignalError("no spans were found; OpenTelemetry JSON and Jaeger JSON are understood")
    return sorted(out, key=lambda s: s.time)


def _attributes(resource: dict) -> dict[str, str]:
    out = {}
    for a in resource.get("attributes", []):
        value = a.get("value", {})
        out[a.get("key", "")] = (
            str(next(iter(value.values()), "")) if isinstance(value, dict) else str(value)
        )
    return out


def trace_moments(spans: Sequence[Span]) -> list[Moment]:
    """When each operation began to fail or became slow."""
    groups: dict[tuple[str, str], list[Span]] = {}
    for s in spans:
        groups.setdefault((s.service, s.operation), []).append(s)
    if not spans:
        return []
    step = max((spans[-1].time - spans[0].time) / 120, 1.0)
    out = []
    for (service, operation), mine in groups.items():
        slots: dict[int, list[Span]] = {}
        for s in mine:
            slots.setdefault(int((s.time - spans[0].time) / step), []).append(s)
        times = [(spans[0].time + n * step, slots[n]) for n in sorted(slots)]
        slow = shifts(
            [(t, statistics.median(s.seconds for s in x)) for t, x in times], higher_only=True
        )
        for when, level, new in slow:
            out.append(
                Moment(when, "trace", service, f"{operation} got slow: {_ms(level)} to {_ms(new)}")
            )
        rates = [(t, sum(s.failed for s in x) / len(x)) for t, x in times]
        for when, level, new in shifts(rates, higher_only=True):
            first = next((s.time for s in mine if s.failed and s.time >= when), when)
            text = f"{operation} began to fail: {level:.0%} to {new:.0%} of the calls"
            out.append(Moment(first, "trace", service, text, "ERROR"))
    return out


def _ms(seconds: float) -> str:
    return f"{seconds * 1000:.0f} ms" if seconds < 10 else f"{seconds:.1f} s"


# --------------------------------------------------------------------------- #
# Deployments
# --------------------------------------------------------------------------- #


def parse_deploys(text: str) -> list[Moment]:
    """JSON (also GitHub's deployments), JSON lines or CSV with a time and what went live."""
    if text.lstrip()[:1] in ("{", "["):
        rows = _json_rows(text)
        if len(rows) == 1 and isinstance(rows[0].get("deployments"), list):
            rows = rows[0]["deployments"]
    else:
        rows = [
            {str(k).strip(): v for k, v in r.items() if k}
            for r in csv.DictReader(io.StringIO(text))
        ]
    out = []
    for row in rows:
        when = next((t for k in (*_TIME, "created_at", "deployed_at", "finished_at")
                     if (t := read_time(row.get(k))) is not None), None)  # fmt: skip
        if when is None:
            continue
        service = str(
            row.get("service")
            or row.get("app")
            or row.get("environment")
            or row.get("name")
            or "deploy"
        )
        version = str(
            row.get("version") or row.get("tag") or row.get("ref") or row.get("sha") or ""
        )[:40]
        note = str(row.get("description") or row.get("message") or "")[:120]
        out.append(
            Moment(
                when, "deploy", service, " ".join(x for x in (version, note) if x) or "new version"
            )
        )
    if not out:
        raise SignalError("no deployments with a time were found")
    return sorted(out, key=lambda m: m.time)


# --------------------------------------------------------------------------- #
# Putting them together
# --------------------------------------------------------------------------- #


@dataclass
class Episode:
    moments: list[Moment]  # what went wrong, in time order
    suspects: list[Moment]  # deployments shortly before it, the latest first


def episodes(
    moments: Iterable[Moment], gap: float = 600.0, before: float = 1800.0
) -> list[Episode]:
    """Join what happened close together, and find the deployment before it."""
    ordered = sorted(moments, key=lambda m: m.time)
    deploys = [m for m in ordered if m.kind == "deploy"]
    symptoms = [m for m in ordered if m.kind != "deploy"]
    out: list[Episode] = []
    for m in symptoms:
        if out and m.time - out[-1].moments[-1].time <= gap:
            out[-1].moments.append(m)
        else:
            out.append(Episode([m], []))
    for e in out:
        begin = e.moments[0].time
        e.suspects = [d for d in reversed(deploys) if begin - before <= d.time <= begin]
    return out
