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
from loglens.domain.incoming import read_json
from loglens.domain.pattern import Pattern, Together, compile_safe, durations, quoted_end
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
    except (TypeError, ValueError, OverflowError):  # a number of 400 digits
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
    unit = next((u for u in (1, 10**3, 10**6, 10**9) if type(stamps[0]) is int and 10**8 * u <= stamps[0] <= 10**11 * u), 0)  # fmt: skip
    if unit and all(type(t) is int and 10**8 * unit <= t <= 10**11 * unit for t in stamps):
        return lines, [t / unit for t in stamps]
    return lines, [seconds(t, now) for t in stamps]


def json_records(body: bytes, app: str, now: float) -> Batches:
    """An array, one object, or one object per line."""
    try:
        data = read_json(body)
        items = data if isinstance(data, list) else [data]
    except ValueError:
        try:
            items = [read_json(line) for line in body.splitlines() if line.strip()]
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
            action = read_json(line)
            verb, target = next(iter(action.items()))
            if target is not None and not isinstance(target, dict):
                raise ValueError
            if verb == "delete":
                continue
            data = read_json(next(lines))
        except (ValueError, StopIteration, AttributeError):
            raise LogApiError("this is not Elasticsearch's bulk form") from None
        name, text, when = record(data, now)
        index = str((target or {}).get("_index") or "")
        _put(out, name or app or index or "logs", text, when)
        n += 1
    return out, n


def _labels(text: str) -> dict[str, str]:
    """``{app="shop", file="/a"}``, as Promtail writes it."""
    try:
        parts = _tokens(text)
    except LogApiError:
        return {}
    return {
        name: value
        for (kind, name), (_k, how), (last, value) in zip(parts, parts[1:], parts[2:], strict=False)
        if kind == "name" and how == "=" and last == "text"
    }


def loki_push(body: bytes, now: float, kind: str = "json", limit: int = 1 << 24) -> Batches:
    if "json" not in kind and not body.lstrip()[:1] == b"{":
        return _loki_binary(body, now, limit)
    try:
        streams = read_json(body)["streams"]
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
        labels = _labels(stream.get("labels", ""))
        app = next((labels[k] for k in _NAME if labels.get(k)), "logs")
        for entry in stream.get("entries", []):
            when = entry.get("timestamp", {})
            at = when.get("seconds", 0) + when.get("nanos", 0) / 1e9
            _put(out, app, _bytes(entry.get("line", "").rstrip("\r\n")), seconds(at, now))
    return out


# --------------------------------------------------------------------------- #
# LogQL
# --------------------------------------------------------------------------- #

_UNITS = {"ms": 0.001, "s": 1, "m": 60, "h": 3600, "d": 86_400, "w": 604_800}


def _tokens(text: str) -> list[tuple[str, str]]:
    """Names, texts (without their quotes) and signs. Letter by letter, so that no query takes
    longer than it is long."""
    out, at, size = [], 0, len(text)
    while at < size:
        c, start = text[at], at
        if c.isspace():
            at += 1
        elif c in '"`':
            at = quoted_end(text, at)
            if at < 0:
                raise LogApiError(f"cannot read the query at {text[start : start + 40]!r}")
            inside = text[start + 1 : at - 1]
            out.append(("text", inside if c == "`" else _plain(inside)))
        elif c.isalnum() or c in "_$.":
            while at < size and (text[at].isalnum() or text[at] in "_$."):
                at += 1
            out.append(("name", text[start:at]))
        else:
            at += 2 if text[at : at + 2] in ("=~", "!~", "!=", "|=", "|~") else 1
            out.append(("sign", text[start:at]))
    return out


def duration(text: str) -> float:
    found = durations(text, _UNITS)
    if found is None:
        raise LogApiError(f"{text[:40]!r} is not a time such as 5m or 1h30m")
    return found


class _Reader:
    """Goes through the tokens of a query."""

    def __init__(self, text: str):
        self.tokens, self.at = _tokens(text), 0
        self.together = Together()

    def look(self) -> str:
        """The next sign or name; a text in quotes is neither."""
        kind, value = self.tokens[self.at] if self.at < len(self.tokens) else ("", "")
        return value if kind != "text" else ""

    def take(self, *wanted: str) -> str:
        """The next one, if it is one of these."""
        found = self.look()
        if found and found in wanted:
            self.at += 1
            return found
        return ""

    def need(self, *wanted: str) -> str:
        return self.take(*wanted) or self.fail()

    def fail(self) -> Any:
        rest = " ".join(v for _k, v in self.tokens[self.at : self.at + 6])[:40]
        raise LogApiError(f"cannot read the query at {rest or 'its end'!r}")

    def next(self, kind: str) -> str:
        if self.at < len(self.tokens) and self.tokens[self.at][0] == kind:
            self.at += 1
            return self.tokens[self.at - 1][1]
        return self.fail()

    def done(self) -> bool:
        return self.at >= len(self.tokens)

    def by(self) -> set[str]:
        """``by (level, app)``, if it is there."""
        names: set[str] = set()
        if self.take("by"):
            self.need("(")
            while not self.take(")"):
                names.add(self.next("name"))
                self.take(",")
        return names

    def selection(self, apps: Iterable[str]) -> tuple[list[str], Query]:
        """``{app="shop", level="error"} |= "timeout" != "retry"``"""
        if not self.take("{"):
            raise LogApiError('a query begins with a selection such as {app="shop"}')
        query, chosen = Query(ignore_case=False), list(apps)
        while not self.take("}"):
            name = self.next("name")
            fits = _matcher(self.need("=", "!=", "=~", "!~"), self.next("text"), self.together)
            if name in ("app", "service_name", "job"):
                chosen = [a for a in chosen if fits(a)]
            elif name in ("level", "detected_level"):
                query.levels = {i for i, lv in enumerate(LEVELS) if fits(lv or "unknown")} or {-1}
            elif not fits(""):  # a label that LogLens does not have
                chosen = []
            if not self.take(",") and self.look() != "}":
                self.fail()
        while how := self.take("|=", "!=", "|~", "!~", "|"):
            if how == "|":
                raise LogApiError("parsing steps such as `| json` are not there; use |= and |~")
            value = self.next("text")
            if not value:
                continue
            if how == "|=":
                query.words.append(value)
            elif how == "!=":
                query.without.append(value)
            else:
                (query.regex if how == "|~" else query.without_regex).append(
                    _regex(value, self.together)
                )
        return chosen, query


def _plain(text: str) -> str:
    try:
        return json.loads(f'"{text}"')
    except ValueError:
        return text


def _regex(pattern: str, together: Together) -> Pattern:
    try:
        return together.add(compile_safe(pattern))
    except ValueError as exc:
        raise LogApiError(str(exc)) from None


def _matcher(how: str, value: str, together: Together) -> Any:
    if how == "=":
        return lambda x: x == value
    if how == "!=":
        return lambda x: x != value
    wanted = _regex(value, together)
    if how == "=~":
        return lambda x: wanted.fullmatch(x.encode())
    return lambda x: not wanted.fullmatch(x.encode())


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
    if "".join(text.split()) == "vector(1)+vector(1)":  # Grafana's test
        return _ok({"resultType": "vector", "result": [{"metric": {}, "value": [now, "2"]}]})
    if path == "query":
        until = seconds(one("time"), now)
    reader = _Reader(text)
    if reader.take("sum"):
        return _counted(store, reader, path, since, until, one("step", "60"))
    apps, query = reader.selection(store.apps())
    if not reader.done():
        reader.fail()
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
    store: LogStore, reader: _Reader, path: str, since: float, until: float, step_text: str
) -> Any:
    """``sum by (level) (count_over_time({app="shop"} |= "x" [5m]))``"""
    by = reader.by()
    reader.need("(")
    what = reader.need("count_over_time", "rate")
    reader.need("(")
    apps, query = reader.selection(store.apps())
    reader.need("[")
    length = reader.next("name")
    for sign in "]))":
        reader.need(sign)
    by = by or reader.by()
    if not reader.done():
        reader.fail()
    span = 60.0 if length.startswith("$") else duration(length)
    try:
        step = float(step_text)
    except ValueError:
        step = duration(step_text)
    if path == "query":
        since, step = until - span, span
    if not math.isfinite(step):
        raise LogApiError(f"{step_text!r} is not a time")
    step = max(step, 1.0, (until - since) / 11_000)
    if span <= 0:
        raise LogApiError("a range must be longer than 0")
    per = 1 / span if what == "rate" else 1.0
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
