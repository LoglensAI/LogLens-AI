"""The languages in which other programs send logs to LogLens, and in which Grafana asks for them.

* plain lines or JSON lines (``/v1/lines``), Elasticsearch's bulk form (Fluent Bit, Vector,
  Logstash, Filebeat), Loki's push form (Promtail, Alloy, Docker's Loki driver)
* the part of Loki's query API and of LogQL that Grafana's log panel and Explore use
"""

from __future__ import annotations

import json
import math
import re
import time
from collections import defaultdict
from collections.abc import Iterable
from typing import Any

from loglens.detection import otlp
from loglens.detection.snappy import unpack
from loglens.detection.timeutil import epoch
from loglens.domain.pattern import compile_safe
from loglens.infrastructure.log_block import LEVELS
from loglens.infrastructure.log_store import LogStore, Query

_TIME = ("_timestamp", "@timestamp", "timestamp", "time", "ts", "date")
_TEXT = ("log", "message", "msg", "body", "line")
_NAME = ("app", "service", "service.name", "container_name", "kubernetes_container_name", "job")

Batches = dict[str, tuple[list[bytes], list[float]]]


class LogApiError(ValueError):
    pass


def seconds(value: Any, default: float) -> float:
    """A time as a number of any usual unit, or as text."""
    if isinstance(value, str) and not re.fullmatch(r"-?\d+(\.\d+)?", value):
        return epoch(value) or default
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(number):  # 1e999 is a number in JSON; dividing it would never end
        return default
    while number > 1e11:  # milliseconds, microseconds, nanoseconds
        number /= 1000
    return number if number > 0 else default


def record(data: Any, now: float) -> tuple[str, bytes, float]:
    """(program, line, time) of one JSON record."""
    if not isinstance(data, dict):
        return "", _bytes(data if isinstance(data, str) else json.dumps(data)), now
    rest = dict(data)
    when = next((seconds(rest.pop(k), now) for k in _TIME if k in rest), now)
    named = next((k for k in _NAME if isinstance(rest.get(k), str) and rest[k]), "")
    app = rest.pop(named) if named else ""
    kube = rest.get("kubernetes")
    if not app and isinstance(kube, dict):
        app = str(kube.get("container_name") or kube.get("pod_name") or "")
    text = next((k for k in _TEXT if isinstance(rest.get(k), str)), "")
    if text and len(rest) == 1:
        return app, _bytes(rest[text].rstrip("\r\n")), when
    if text:  # what it says first, then its fields
        said = rest.pop(text).rstrip("\r\n")
        level = rest.pop("level", None) or rest.pop("severity", None)
        fields = " ".join(f"{k}={_short(v)}" for k, v in rest.items() if v not in (None, "", {}))
        head = f"{str(level).upper()} " if isinstance(level, str) else ""
        return app, _bytes(f"{head}{said} {fields}".rstrip()), when
    return app, _bytes(json.dumps(rest, separators=(",", ":"), default=str)), when


def _short(value: Any) -> str:
    text = value if isinstance(value, str) else json.dumps(value, separators=(",", ":"))
    return json.dumps(text) if " " in text else text


def _bytes(text: str) -> bytes:
    return text.encode("utf-8", "replace")


def _put(out: Batches, app: str, line: bytes, when: float) -> None:
    lines, times = out[app]
    lines.append(line)
    times.append(when)


def _new() -> Batches:
    return defaultdict(lambda: ([], []))


def plain(body: bytes, app: str, now: float) -> Batches:
    lines = body.replace(b"\r\n", b"\n").split(b"\n")
    if lines and not lines[-1]:
        lines.pop()
    return {app or "logs": (lines, [now] * len(lines))}


def _time_and_text(items: list[Any], now: float) -> tuple[list[bytes], list[float]] | None:
    """The usual case, many records of a time and a text, in one go. None if it is another."""
    if not items or type(items[0]) is not dict or len(items[0]) != 2:
        return None
    keys = items[0].keys()
    when, text = next((k for k in _TIME if k in keys), ""), next((k for k in _TEXT if k in keys), "")  # fmt: skip
    if not when or not text or not all(type(x) is dict and x.keys() == keys for x in items):
        return None
    try:
        lines = [x[text].rstrip("\r\n").encode() for x in items]
    except (AttributeError, UnicodeEncodeError):
        return None
    stamps = [x[when] for x in items]
    unit = next((u for u in (1.0, 1e3, 1e6, 1e9) if type(stamps[0]) is int and 1e8 <= stamps[0] / u <= 1e11), 0)  # fmt: skip
    if unit and all(type(t) is int and 1e8 <= t / unit <= 1e11 for t in stamps):
        return lines, [t / unit for t in stamps]
    return lines, [seconds(t, now) for t in stamps]


def json_records(body: bytes, app: str, now: float) -> Batches:
    """An array, one object, or one object per line."""
    try:
        data = json.loads(body)
        items = data if isinstance(data, list) else [data]
    except ValueError:
        try:
            items = [json.loads(line) for line in body.splitlines() if line.strip()]
        except ValueError:
            raise LogApiError("this is neither JSON nor JSON lines") from None
    alike = _time_and_text(items, now) if app else None
    if alike is not None:
        return {app: alike}
    out = _new()
    for item in items:
        name, line, when = record(item, now)
        _put(out, app or name or "logs", line, when)
    return out


def bulk(body: bytes, app: str, now: float) -> tuple[Batches, int]:
    """Elasticsearch: a line that says what to do, then a line with the record."""
    out, n = _new(), 0
    lines = iter(line for line in body.split(b"\n") if line.strip())
    for line in lines:
        try:
            action = json.loads(line)
            verb, target = next(iter(action.items()))
            if target is not None and not isinstance(target, dict):
                raise ValueError
            if verb == "delete":
                continue
            data = json.loads(next(lines))
        except (ValueError, StopIteration, AttributeError):
            raise LogApiError("this is not Elasticsearch's bulk form") from None
        name, text, when = record(data, now)
        index = str((target or {}).get("_index") or "")
        _put(out, name or app or index or "logs", text, when)
        n += 1
    return out, n


_LABEL = re.compile(r'(\w+)="((?:[^"\\]|\\.)*)"')


def loki_push(body: bytes, now: float, kind: str = "json", limit: int = 1 << 24) -> Batches:
    if "json" not in kind and not body.lstrip()[:1] == b"{":
        return _loki_binary(body, now, limit)
    try:
        streams = json.loads(body)["streams"]
        out = _new()
        for stream in streams:
            labels = stream.get("stream") or {}
            app = next((str(labels[k]) for k in _NAME if labels.get(k)), "logs")
            for entry in stream["values"]:
                _put(out, app, _bytes(str(entry[1]).rstrip("\r\n")), seconds(entry[0], now))
        return out
    except (ValueError, KeyError, TypeError, IndexError, AttributeError):
        raise LogApiError("this is not what Loki takes") from None


def _loki_binary(body: bytes, now: float, limit: int) -> Batches:
    """Protobuf in Snappy: what Promtail, Alloy and most other senders use."""
    try:
        data = otlp.decode(unpack(body, limit), "loki", "")
    except (ValueError, otlp.OtlpError):
        raise LogApiError("this is not what Loki takes") from None
    out = _new()
    for stream in data.get("streams", []):
        labels = dict(_LABEL.findall(stream.get("labels", "")))
        app = next((labels[k] for k in _NAME if labels.get(k)), "logs")
        for entry in stream.get("entries", []):
            when = entry.get("timestamp", {})
            at = when.get("seconds", 0) + when.get("nanos", 0) / 1e9
            _put(out, app, _bytes(entry.get("line", "").rstrip("\r\n")), seconds(at, now))
    return out


# --------------------------------------------------------------------------- #
# LogQL
# --------------------------------------------------------------------------- #

_SELECTOR = re.compile(r'\s*(\w+)\s*(=~|!~|!=|=)\s*(?:"((?:[^"\\]|\\.)*)"|`([^`]*)`)\s*(?:,|$)')
_FILTER = re.compile(r'\s*(\|=|!=|\|~|!~)\s*(?:"((?:[^"\\]|\\.)*)"|`([^`]*)`)')
_COUNT = re.compile(
    r"\s*sum(?:\s+by\s*\(([^)]*)\))?\s*\(\s*(count_over_time|rate)\s*\((.*)\[([^\]]+)\]\s*\)\s*\)"
    r"(?:\s*by\s*\(([^)]*)\))?\s*$",
    re.DOTALL,
)
_UNITS = {"ms": 0.001, "s": 1, "m": 60, "h": 3600, "d": 86_400, "w": 604_800}


def duration(text: str) -> float:
    parts = re.findall(r"(\d+(?:\.\d+)?)(ms|[smhdw])", text)
    if not parts or "".join(a + b for a, b in parts) != text.strip():
        raise LogApiError(f"{text!r} is not a time such as 5m or 1h30m")
    return sum(float(n) * _UNITS[u] for n, u in parts)


def selection(text: str, apps: Iterable[str]) -> tuple[list[str], Query]:
    """``{app="shop", level="error"} |= "timeout" != "retry"``"""
    text = text.strip()
    if not text.startswith("{") or "}" not in text:
        raise LogApiError('a query begins with a selection such as {app="shop"}')
    inside, _, rest = text[1:].partition("}")
    query, chosen, at = Query(ignore_case=False), list(apps), 0
    while inside[at:].strip():
        m = _SELECTOR.match(inside, at)
        if not m:
            raise LogApiError(f"cannot read the selection at {inside[at:][:40]!r}")
        name, how, value = m[1], m[2], _plain(m[3]) if m[3] is not None else m[4]
        fits = _matcher(how, value)
        if name in ("app", "service_name", "job"):
            chosen = [a for a in chosen if fits(a)]
        elif name in ("level", "detected_level"):
            query.levels = {i for i, lv in enumerate(LEVELS) if fits(lv or "unknown")} or {-1}
        elif not fits(""):  # a label that LogLens does not have
            chosen = []
        at = m.end()
    at = 0
    while rest[at:].strip():
        m = _FILTER.match(rest, at)
        if not m:
            if re.match(r"\s*\|\s*(?:json|logfmt|line_format|drop|keep|unpack|decolorize)", rest[at:]):  # fmt: skip
                raise LogApiError("parsing steps such as `| json` are not there; use |= and |~")
            raise LogApiError(f"cannot read the query at {rest[at:][:40]!r}")
        value = _plain(m[2]) if m[2] is not None else m[3]
        if value:
            if m[1] == "|=":
                query.words.append(value)
            elif m[1] == "!=":
                query.without.append(value)
            else:
                (query.regex if m[1] == "|~" else query.without_regex).append(_regex(value))
        at = m.end()
    return chosen, query


def _plain(text: str) -> str:
    try:
        return json.loads(f'"{text}"')
    except ValueError:
        return text


def _regex(pattern: str) -> re.Pattern[bytes]:
    try:
        return compile_safe(pattern)
    except ValueError as exc:
        raise LogApiError(str(exc)) from None


def _matcher(how: str, value: str) -> Any:
    if how == "=":
        return lambda x: x == value
    if how == "!=":
        return lambda x: x != value
    wanted = _regex(value)
    if how == "=~":
        return lambda x: wanted.fullmatch(x.encode()) is not None
    return lambda x: wanted.fullmatch(x.encode()) is None


def loki(store: LogStore, path: str, args: dict[str, list[str]]) -> Any:
    """Answer for ``/loki/api/v1/<path>``; None when there is no such part."""
    one = lambda name, default="": args.get(name, [default])[0]  # noqa: E731
    now = time.time()
    since, until = seconds(one("start"), now - 3600), seconds(one("end"), now)
    if path == "status/buildinfo":
        return {"version": "3.0.0", "revision": "loglens", "goVersion": ""}
    if path in ("labels", "label"):
        return _ok(["app", "level"])
    if path in ("label/app/values", "label/service_name/values", "label/job/values"):
        return _ok(store.apps())
    if path in ("label/level/values", "label/detected_level/values"):
        return _ok(list(LEVELS[1:]))
    if path.startswith("label/"):
        return _ok([])
    if path == "series":
        return _ok([{"app": a} for a in store.apps()])
    if path in ("index/stats", "index/volume", "index/volume_range"):
        rows = store.stats()
        if path != "index/stats":
            kind = "matrix" if path.endswith("range") else "vector"
            return _ok({"resultType": kind, "result": []})
        return {"streams": len(rows), "chunks": len(rows), "entries": sum(r["lines"] for r in rows), "bytes": sum(r["raw"] for r in rows)}  # fmt: skip
    if path not in ("query", "query_range"):
        return None
    text = one("query")
    if re.fullmatch(r"\s*vector\(1\)\s*\+\s*vector\(1\)\s*", text):  # Grafana's test
        return _ok({"resultType": "vector", "result": [{"metric": {}, "value": [now, "2"]}]})
    if path == "query":
        until = seconds(one("time"), now)
    counted = _COUNT.match(text)
    if counted:
        return _counted(store, counted, path, since, until, one("step", "60"))
    apps, query = selection(text, store.apps())
    wanted = one("limit", "100")
    if not re.fullmatch(r"\d{1,9}", wanted):
        raise LogApiError(f"{wanted!r} is not a number of lines")
    limit = min(int(wanted), 5_000)
    found = [
        line
        for app in apps
        for line in store.search(query, app, since=since, until=until, limit=limit)
    ]
    newest_first = one("direction", "backward") != "forward"
    found.sort(key=lambda x: x.time, reverse=newest_first)
    streams: dict[tuple[str, str], list[list[str]]] = {}
    for line in found[:limit]:
        entry = [str(int(line.time * 1000) * 1_000_000), line.text]
        streams.setdefault((line.app, line.level), []).append(entry)
    result = [
        {"stream": {"app": app, **({"level": level} if level else {})}, "values": values}
        for (app, level), values in streams.items()
    ]
    return _ok({"resultType": "streams", "result": result, "stats": {}})


def _counted(
    store: LogStore, m: re.Match[str], path: str, since: float, until: float, step_text: str
) -> Any:
    by = {x.strip() for x in (m[1] or m[5] or "").split(",")} - {""}
    apps, query = selection(m[3], store.apps())
    span = duration(m[4]) if not m[4].startswith("$") else 60.0
    try:
        step = float(step_text)
    except ValueError:
        step = duration(step_text)
    if path == "query":
        since, step = until - span, span
    if not math.isfinite(step):
        raise LogApiError(f"{step_text!r} is not a time")
    step = max(step, 1.0, (until - since) / 11_000)
    per = 1 / span if m[2] == "rate" else 1.0
    level_sets = [{i} for i in range(1, len(LEVELS))] if by & {"level", "detected_level"} else [query.levels]  # fmt: skip
    rows: dict[tuple[tuple[str, str], ...], dict[float, float]] = {}
    for app in apps:
        for levels in level_sets:
            if query.levels and levels and not levels & query.levels:
                continue
            mine = Query(query.words, query.without, levels, query.regex, query.without_regex, False)  # fmt: skip
            labels = ({"app": app} if by & {"app", "service_name"} else {}) | (
                {"level": LEVELS[next(iter(levels))]} if len(level_sets) > 1 else {}
            )
            row = rows.setdefault(tuple(labels.items()), {})
            for at, n in store.count(mine, app, since=since, until=until, step=step).items():
                row[at + step] = row.get(at + step, 0) + n * per * (span / step)
    kind = "vector" if path == "query" else "matrix"
    result = [
        {"metric": dict(k), "values": [[t, str(v)] for t, v in sorted(row.items())]}
        if kind == "matrix"
        else {"metric": dict(k), "value": [until, str(sum(row.values()))]}
        for k, row in rows.items()
        if row
    ]
    return _ok({"resultType": kind, "result": result})


def _ok(data: Any) -> dict[str, Any]:
    return {"status": "success", "data": data}
