"""How long things take, from the lines that say it: "order 7 done in 120 ms"."""

from __future__ import annotations

import math
import re
from collections import deque

from loglens.domain.models import LogEntry

_SPAN = re.compile(
    r"(?<![\w.-])(\d{1,9}(?:\.\d{1,9})?)\s?(ms|msec|milliseconds?|us|µs|ns|s|sec|secs|seconds?|min|minutes?)\b"
)
_NAMED = re.compile(
    r"\b(?:duration|elapsed|latency|took|time)(?:_(ms|s|seconds|us|ns))?[\"']?\s?[=:]\s?[\"']?(\d{1,9}(?:\.\d{1,9})?)(?![\w.:-])"
)
_UNIT = {"n": 1e-9, "u": 1e-6, "µ": 1e-6}
BUCKETS = 96  # four per doubling, from a microsecond on
RECENT = 40
ENOUGH = 150


def duration_of(message: str) -> float | None:
    """The first duration of a line, in seconds."""
    message = message[:2_000]
    found = _SPAN.search(message)
    if found:
        value, unit = float(found[1]), found[2]
    else:
        found = _NAMED.search(message)
        if not found or not found[1]:
            return None
        value, unit = float(found[2]), found[1]
    if unit.startswith("mi") and not unit.startswith("milli"):
        return value * 60
    if unit.startswith("m"):
        return value / 1_000
    return value * _UNIT.get(unit[0], 1.0)


# Fields of structured lines, and what one of them is in seconds.
_FIELD = re.compile(
    r"^(?:(?:http|request|response|db|query|total|upstream|req|res|resp)[_.]?)?(?:took|duration|elapsed|latency|time|response_?time|request_?time|elapsed_?time|exec(?:ution)?_?time|process(?:ing)?_?time|run_?time|rt|cost)"
    r"(?:[_.]?(ns|us|µs|ms|msec|millis|milliseconds?|s|sec|secs|seconds?))?$"
)
_NO_DURATION = frozenset(("time", "request_time", "requesttime"))  # may also say when
_UNITS = {"n": 1e-9, "u": 1e-6, "µ": 1e-6, "m": 1e-3, "s": 1.0}
# At the end of a line of nginx, or named: "... "curl/8" 0.532" and "rt=0.532".
_AT_THE_END = re.compile(
    r"(?:\" (?:\S{1,60} ){0,3}?|\b(?:rt|request_time|urt)=\"?)(\d{1,5}\.\d{3})\b"
)


def seconds_of(entry: LogEntry) -> float | None:
    """How long the thing took that a line is about: from its text, its fields, or the end of an
    access log. A field that does not say its unit counts as seconds; compared are only equals."""
    found = _took(entry)
    return found[0] if found is not None else None


def says_unit(entry: LogEntry) -> bool:
    """Is it certain that these are seconds, or only that it is a duration?"""
    found = _took(entry)
    return found is not None and found[1]


def _took(entry: LogEntry) -> tuple[float, bool] | None:
    fields = entry.metadata
    if "status" in fields and "ip" in fields:  # of a web server: "GET /items/7 200"
        m = _AT_THE_END.search(entry.raw, max(0, len(entry.raw) - 400))
        return (float(m[1]), True) if m else None
    found = duration_of(entry.message)
    if found is not None:
        return found, True
    for name, value in fields.items():
        if isinstance(value, bool) or not isinstance(value, int | float | str):
            continue
        m = _FIELD.match(str(name).lower()) if len(str(name)) <= 40 else None
        if m is None:
            continue
        unit = m[1]
        if isinstance(value, str):
            if (spoken := duration_of(value)) is not None:
                return spoken, True
            if not _PLAIN_NUMBER.match(value):
                continue
            value = float(value)
        if unit is None and (str(name).lower() in _NO_DURATION and value > 1e5):
            continue
        if 0 <= value < 1e15:
            return float(value) * _UNITS.get((unit or "s")[0], 1.0), unit is not None
    return None


_PLAIN_NUMBER = re.compile(r"^\d{1,12}(?:\.\d{1,9})?$")


def _bucket(seconds: float) -> int:
    if seconds <= 1e-6:
        return 0
    return min(BUCKETS - 1, 1 + int(4 * math.log2(seconds / 1e-6)))


def _middle(bucket: int) -> float:
    return 1e-6 * 2 ** ((bucket - 0.5) / 4) if bucket else 0.0


class Spans:
    """What is usual, and the newest values."""

    __slots__ = ("usual", "total", "recent", "fresh", "now", "before", "known")

    def __init__(self, usual: dict[int, int] | None = None):
        """``usual``: how many values were in each bucket, from an earlier time."""
        self.usual = [0] * BUCKETS
        for i, n in (usual or {}).items():
            if 0 <= i < BUCKETS:
                self.usual[i] = max(0, n)
        self.total = self.known = sum(self.usual)
        self.before = (self.at(0.5), self.at(0.95)) if self.total else (0.0, 0.0)
        self.now = [0] * BUCKETS  # all values since then
        self.recent: deque[float] = deque(maxlen=RECENT)
        self.fresh = 0

    def add(self, seconds: float) -> tuple[float, float] | None:
        """(now, usually) when the newest values take much longer than usual."""
        self.recent.append(seconds)
        self.now[_bucket(seconds)] += 1
        self.fresh += 1
        if self.fresh < RECENT // 2 or len(self.recent) < RECENT:
            return None
        self.fresh = 0
        slow = self.slower()
        if slow is None:  # only what is usual changes what is usual
            for value in list(self.recent)[: RECENT // 2]:
                self.usual[_bucket(value)] += 1
                self.total += 1
        return slow

    def at(self, share: float, now: bool = False) -> float:
        values = self.now if now else self.usual
        rest = share * sum(values)
        for i, n in enumerate(values):
            rest -= n
            if rest <= 0:
                return _middle(i)
        return _middle(BUCKETS - 1)

    def slower(self) -> tuple[float, float] | None:
        if self.total < ENOUGH or len(set(self.recent)) < 8:  # one value many times says little
            return None
        now = sorted(self.recent)[len(self.recent) // 2]
        usual, high = self.at(0.5), self.at(0.95)
        # Half of the newest took longer than nearly all before, and it is not about milliseconds.
        if now > 1.5 * usual and now > 1.25 * high and now - usual > 0.01:
            return now, usual
        # Or: one in four takes longer than one in a hundred did.
        some = sorted(self.recent)[-len(self.recent) // 4]
        if some > 2 * high and some > 1.2 * self.at(0.99) and some - high > 0.05:
            return some, usual
        return None

    def extreme(self, seconds: float | None) -> bool:
        """One value alone: only when it is out of all proportion."""
        return seconds is not None and seconds >= 1.0 and seconds > 20 * self.at(0.5)


def in_words(seconds: float) -> str:
    if seconds < 1:
        return f"{seconds * 1000:.0f} ms"
    return (
        f"{seconds:.1f} s"
        if seconds < 120
        else f"{seconds / 60:.0f} min"
        if seconds < 7_200
        else f"{seconds / 3_600:.0f} hours"
    )
