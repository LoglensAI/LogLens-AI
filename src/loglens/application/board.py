"""What is wrong right now: every problem once, with where it broke and what to look at.

The server puts here what it tells (found by itself, by a rule of yours, or sent by a program), and
Grafana, the editor and other programs read it: ``GET /v1/problems`` and ``GET /v1/overview``.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
import time
from collections import OrderedDict
from collections.abc import Iterable
from itertools import chain, repeat
from pathlib import Path
from typing import Any

from loglens import _vault
from loglens.application.explained import facts
from loglens.detection.judge import sort_of
from loglens.detection.parser import parse_line, sniff_format, sounds_bad
from loglens.detection.promql import Engine, PromQLError
from loglens.detection.templates import template_key
from loglens.domain.incident import effective_level
from loglens.domain.invariants import qualified_template
from loglens.domain.models import Anomaly
from loglens.domain.redact import redact
from loglens.domain.severity import get_severity
from loglens.domain.wording import plain

logger = logging.getLogger("loglens.board")
MOST = 2_000
SAVE_EVERY = 30.0
OPEN_FOR = 6 * 3_600.0  # without news a problem is over after this time
_SINCE = re.compile(r"^([\d,]{1,15}) (?:line|session)s?(?: of it)? since the last alert$")
_WHO = {"rule": "a rule of yours"}


def severity_word(level: str) -> str:
    n = get_severity(level)
    return "critical" if n <= 2 else "error" if n == 3 else "warning" if n == 4 else "notice"


class Board:
    def __init__(self, path: Path | None = None) -> None:
        self.path = path or _vault.home() / "problems.board"
        self._rows: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._lock, self._saved, self._changed = threading.RLock(), time.monotonic(), False
        self._last_batch = ""
        self.load_error: Exception | None = None
        try:
            data = json.loads(_vault.load(str(self.path), "problems"))
            if isinstance(data, dict):
                self._last_batch = data["last_batch"]
                data = data["rows"]
            for row in data:
                if isinstance(row, dict) and row.get("id"):
                    self._rows[row["id"]] = row
                elif isinstance(row, dict) and row.get("_last_detection_batch"):
                    self._last_batch = row["_last_detection_batch"]
        except FileNotFoundError:
            pass
        except (OSError, ValueError, KeyError, TypeError, _vault.VaultError) as exc:
            self.load_error = exc
            logger.warning("the problems from before can't be read: %s", exc)

    def add(self, app: str, a: Anomaly, now: float | None = None) -> dict[str, Any]:
        now = time.time() if now is None else now
        why = sort_of(a.reasons)
        rule = "a rule of yours" in a.reasons
        over = rule and a.message.startswith("OK again: ")
        title = a.message.removeprefix("OK again: ").removesuffix(" (it goes on)")
        about = title if rule else qualified_template(template_key(title), title) if why not in ("stopped", "slower") else why + template_key(title)  # fmt: skip
        key = hashlib.sha256(f"{app}|{rule}|{about}".encode()).hexdigest()[:16]
        lines = 1 + sum(int(m[1].replace(",", "")) for r in a.reasons if (m := _SINCE.match(r)))
        with self._lock:
            row = self._rows.get(key)
            if row is None:
                if over:
                    return {}
                text = a.raw or (a.entry.raw if a.entry is not None else "") or a.message
                known = (
                    {"failure": None, "stack": None}
                    if rule
                    else facts(redact(text), redact(title), a.level)
                )
                row = self._rows[key] = {
                    "id": key, "app": app, "title": redact(title)[:500], "first": now, "lines": 0, "told": 0,
                    "by": "rule" if rule else "loglens", "sample": redact(text)[:8_000], **known,
                }  # fmt: skip
                while len(self._rows) > MOST:
                    self._rows.popitem(last=False)
            row["last"], row["over"] = now, over
            if not over:
                rank = effective_level(a.level, a.message)
                row["level"], row["severity"] = a.level, severity_word(rank)
                row["incident_level"] = rank
                row["sort"] = "rule" if rule else why
                row["why"] = (
                    [_WHO["rule"]] if rule else [redact(reason) for reason in plain(a.reasons, 3)]
                )
                row["details"] = [redact(d)[:300] for d in a.details] if rule else []
                row["lines"] += lines
                row["told"] += 1
            self._rows.move_to_end(key)
            self._changed = True
        return row

    def close(self, key: str) -> bool:
        """Somebody says that it is done."""
        with self._lock:
            row = self._rows.get(key)
            if row is not None:
                row["over"], self._changed = True, True
            return row is not None

    def rows(self, app: str = "", since: float = 0.0, open_only: bool = False) -> list[dict[str, Any]]:  # fmt: skip
        """The worst first, and of the same severity the newest."""
        now, order = time.time(), {"critical": 0, "error": 1, "warning": 2, "notice": 3}
        with self._lock:
            found = [
                {**r, "open": not r["over"] and now - r["last"] < OPEN_FOR}
                for r in self._rows.values()
                if (not app or r["app"] == app) and r["last"] >= since
            ]
        found = [r for r in found if r["open"]] if open_only else found
        return sorted(found, key=lambda r: (not r["open"], order.get(r["severity"], 9), -r["last"]))

    def commit_batch(self, ident: str, app: str, anomalies: list[Anomaly]) -> None:
        """Durably publish one detector result. Its ID and incidents have a
        single atomic commit, so a crash cannot increment the same batch twice."""
        with self._lock:
            if self._last_batch != ident:
                if not anomalies:
                    return
                import copy

                before = copy.deepcopy(self._rows)
                try:
                    for a in anomalies:
                        self.add(app, a)
                except BaseException:
                    self._rows = before
                    raise
                self._last_batch = ident
                self._changed = True
            self.save(force=True, strict=True)

    def save(self, force: bool = False, strict: bool = False) -> None:
        # Keep serialization and the atomic write under the same lock. An old
        # periodic snapshot must never overwrite a more recent durable result.
        with self._lock:
            if not self._changed or (not force and time.monotonic() - self._saved < SAVE_EVERY):
                return
            rows = list(self._rows.values())
            # Older servers skip entries without an incident ID, so rollback
            # still sees the incident rows. The marker shares their commit.
            data = (
                [*rows, {"_last_detection_batch": self._last_batch}] if self._last_batch else rows
            )
            try:
                _vault.save(str(self.path), json.dumps(data).encode(), "problems")
            except (OSError, _vault.VaultError) as exc:
                if strict:
                    raise
                logger.warning("the problems can't be saved: %s", exc)
                return
            self._changed, self._saved = False, time.monotonic()


def of_events(entries: Iterable[dict[str, Any]], app: str) -> list[dict[str, Any]]:
    """Errors that programs sent themselves (the SDK, OpenTelemetry), in the same form."""
    out = []
    for e in entries:
        place = e.get("cause") or e.get("broke") or {}
        text = str(e.get("error") or "")
        known = facts(text, text, "ERROR")["failure"]
        stack = {
            "language": e.get("language", ""), "error": e.get("kind", ""), "message": e.get("message", ""),
            "file": place.get("file", ""), "line": place.get("line"), "function": place.get("func", ""), "code": place.get("code", ""),
            "own_code": True, "raised_in": e.get("raised_in", ""), "led_to": [],
            "frames": [{"file": p.get("file", ""), "line": p.get("line"), "function": p.get("func", ""), "own": True} for p in reversed(e.get("stack") or [])][:30],
        } if place else None  # fmt: skip
        last = float(e.get("last") or 0)
        out.append({
            "id": str(e.get("fingerprint", "")), "app": app, "title": text[:500], "level": "ERROR", "severity": "error",
            "first": float(e.get("first") or last), "last": last, "lines": int(e.get("count") or 1), "told": 1, "by": "program",
            "sort": "new", "why": [str(e["why"])] if e.get("why") else [], "details": [], "sample": "", "failure": known, "stack": stack,
            "over": bool(e.get("fixed")), "open": not e.get("fixed") and time.time() - last < OPEN_FOR,
        })  # fmt: skip
    return out


# -- every service on one page ------------------------------------------------------ #

POINTS = 48


def _by_job(engine: Engine, query: str, start: float, end: float, step: float) -> dict[str, list[list[float]]]:  # fmt: skip
    try:
        found = engine.range(query, start, end, step)
    except PromQLError:
        return {}
    return {la.get("job", ""): [[t, round(v, 4)] for t, v in zip(*points, strict=True) if v == v] for la, points in found}  # fmt: skip


def overview(select: Any, apps: Iterable[dict[str, Any]], problems: list[dict[str, Any]], span: float) -> list[dict[str, Any]]:  # fmt: skip
    """For each program: how much it says, how much goes wrong, and what is open."""
    end = time.time()
    step = max(15.0, span / POINTS)
    window = f"{max(60, int(step))}s"
    bad = '{level=~"(?i)error|fatal|critical|alert|emergency"}'
    engine = Engine(select)
    ask = {
        "lines": f"sum by (job) (rate(log_lines_total[{window}])) * 60",
        "errors": f"sum by (job) (rate(log_lines_total{bad}[{window}])) * 60",
        "requests": f"sum by (job) (rate(http_requests_total[{window}]))",
        "failed": f'100 * sum by (job) (rate(http_requests_total{{status=~"5.."}}[{window}])) / sum by (job) (rate(http_requests_total[{window}]))',
        "p95": f"histogram_quantile(0.95, sum by (le, job) (rate(http_request_duration_seconds_bucket[{window}])))",
    }  # fmt: skip
    rows: dict[str, dict[str, Any]] = {}
    for a in apps:
        name = str(a.get("app", ""))
        rows[name] = {"app": name, "last": float(a.get("to") or 0), "stored_lines": int(a.get("lines") or 0)}  # fmt: skip
    for what, query in ask.items():
        for name, points in _by_job(engine, query, end - span, end, step).items():
            if name and name not in ("machine", "check", "loglens"):
                rows.setdefault(name, {"app": name, "last": 0.0, "stored_lines": 0})[what] = points
    for p in problems:
        if p["open"] and (p["by"] != "rule" or p["app"] in rows):  # not "machine" or an address
            row = rows.setdefault(p["app"], {"app": p["app"], "last": p["last"], "stored_lines": 0})
            counts = row.setdefault("open", {})
            counts[p["severity"]] = counts.get(p["severity"], 0) + 1
            row.setdefault("top", p["title"])
    for row in rows.values():
        counts = row.setdefault("open", {})
        row["status"] = next((s for s in ("critical", "error", "warning") if counts.get(s)), "ok")
        for what in ask:
            points = row.setdefault(what, [])
            row[what + "_now"] = points[-1][1] if points else None
    order = {"critical": 0, "error": 1, "warning": 2, "ok": 3}
    return sorted(rows.values(), key=lambda r: (order[r["status"]], r["app"]))


# -- the same lines, once ---------------------------------------------------------- #


def read_patterns(logs: Any, wanted: Any, app: str, since: float, until: float, limit: int) -> dict[str, Any]:  # fmt: skip
    """``patterns`` of a log store. Of more than ``limit`` lines, the same number is read from each
    part of the time, and counted for the others: so nothing looks new only because it was read."""
    step = max(1.0, (until - since) / POINTS)
    steps = logs.count(wanted, app or None, since=since, until=until, step=step)
    total, lines, weights = sum(steps.values()), [], []
    if total <= limit:
        lines = logs.search(wanted, app or None, since=since, until=until, limit=limit)
        weights = [1.0] * len(lines)
    else:
        for begin, n in steps.items():
            some = logs.search(
                wanted, app or None, since=max(since, begin), until=min(until, begin + step - 0.001),
                limit=max(1, limit // len(steps)),
            )  # fmt: skip
            lines += some
            weights += [max(1.0, n / len(some))] * len(some) if some else []
    rows = [(x.time, x.app, x.text) for x in lines]
    return {**patterns(rows, since, until, weights), "total": total, "about": total > len(lines)}


def patterns(lines: Iterable[tuple[float, str, str]], since: float, until: float, weights: Iterable[float] = (), points: int = POINTS) -> dict[str, Any]:  # fmt: skip
    """Ten thousand lines are often forty messages: each once, with how often, when, and whether it
    reads like a problem. ``lines``: (time, program, text)."""
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    by_app: dict[str, list[tuple[float, str, float]]] = {}
    n = 0
    for (when, app, text), weight in zip(lines, chain(weights, repeat(1.0)), strict=False):
        by_app.setdefault(app, []).append((when, text, weight))
        n += 1
    size = max(1e-6, (until - since) / points)
    for app, mine in by_app.items():
        fmt, _sure, layout = sniff_format([t for _w, t, _n in mine[:200]])
        for when, text, weight in mine:
            e = parse_line(text.split("\n", 1)[0], fmt, layout)
            if e is None:
                continue
            key = (e.level.upper(), template_key(e.message))
            row = rows.get(key)
            if row is None:
                row = rows[key] = {
                    "level": e.level.upper(), "severity": severity_word(e.level), "pattern": key[1][:400],
                    "example": redact(e.message)[:600], "count": 0, "apps": [], "first": when, "last": when, "trend": [0] * points,
                }  # fmt: skip
            row["count"] += weight
            row["first"], row["last"] = min(row["first"], when), max(row["last"], when)
            row["trend"][min(points - 1, max(0, int((when - since) / size)))] += weight
            if app not in row["apps"] and len(row["apps"]) < 20:
                row["apps"].append(app)
    out = sorted(rows.values(), key=lambda r: -r["count"])
    for row in out[:500]:
        row["count"], row["trend"] = round(row["count"]), [round(x) for x in row["trend"]]
        row["problem"] = get_severity(row["level"]) <= 3 or sounds_bad(row["pattern"])
    return {"patterns": out[:500], "kinds": len(out), "lines": n}
