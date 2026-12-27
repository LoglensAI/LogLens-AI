"""What a program usually writes: to know a new version, or a new day, from the one before.

It holds the kinds of lines (their text without numbers and names), how often each came, and how
long things took. No line of the log is in it. ``loglens watch --save-as good`` makes one, and
``--compare good`` finds what is different now. ``serve`` and ``agent`` keep one for each program,
so that they still know it after a restart.
"""

from __future__ import annotations

import math
import re
import time
from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from loglens.detection.pace import Pace
from loglens.detection.spans import ENOUGH, Spans, in_words

if TYPE_CHECKING:
    from loglens.detection.judge import Judge, Kind

VERSION = 1
MOST = 20_000
FORGET = 30 * 86_400.0  # seconds after which a kind that does not come any more is forgotten
_KEPT = ("level", "severity", "service", "failing", "state", "trouble", "rate", "long", "peak",
         "top", "longest", "seen_minutes", "steady", "times")  # fmt: skip
_WORD = re.compile(r"[a-z]{2,}")


class Normal:
    def __init__(self, name: str = "") -> None:
        self.name = name
        self.lines = 0
        self.minutes = 0
        self.made = time.time()
        self.layout: dict[str, Any] | None = None  # how its lines are read
        self.all: dict[str, Any] = {}
        self.kinds: dict[str, dict[str, Any]] = {}
        self.ends: dict[str, Any] | None = None  # how requests ended, and with which messages

    @classmethod
    def silence_of(cls, judge: Judge, name: str = "") -> Normal:
        """Only the aggregate cadence; enough to watch a previously known
        service while no new lines arrive after a server restart."""
        out = cls(name)
        out.lines, out.minutes = judge.all.count, judge.all.seen_minutes
        out.all = _pack(judge.all, judge.clock(), time.time())
        return out

    @classmethod
    def of(cls, judge: Judge, name: str = "") -> Normal:
        """What this judge has seen up to now, with what it knew before."""
        out, now, wall = cls(name), judge.clock(), time.time()
        out.lines, out.minutes = judge.all.count, judge.all.seen_minutes
        out.all = _pack(judge.all, now, wall)
        if judge.sessions is not None and judge.sessions.ends.requests:
            out.ends = judge.sessions.ends.as_dict()
        rows = []
        for key, kind in judge.kinds.items():
            if not kind.count or key != kind.key:  # an alias, or not a line
                continue
            row = _pack(kind, now, wall)
            if wall - row["seen"] < FORGET:
                rows.append((key, row))
        rows.sort(key=lambda r: -r[1]["count"])
        out.kinds = dict(rows[:MOST])
        return out

    def to_dict(self) -> dict[str, Any]:
        return {"version": VERSION, "lines": self.lines, "minutes": self.minutes, "made": self.made,
                "layout": self.layout, "all": self.all, "kinds": self.kinds, "ends": self.ends}  # fmt: skip

    @classmethod
    def from_dict(cls, data: dict[str, Any], name: str = "") -> Normal:
        if data.get("version") != VERSION:
            raise ValueError("made by another version of LogLens")
        out = cls(name)
        out.lines, out.minutes = int(data["lines"]), int(data["minutes"])
        out.made, out.all, out.kinds = float(data["made"]), dict(data["all"]), dict(data["kinds"])
        out.layout = dict(data["layout"]) if data.get("layout") else None
        out.ends = data.get("ends") if isinstance(data.get("ends"), dict) else None
        for row in (*out.kinds.values(), *([out.all] if out.all else [])):
            for k in (*_KEPT, "count", "seen"):
                if isinstance(row[k], str) is not (k in ("level", "service")):
                    raise ValueError(k)
        return out


def _pack(kind: Kind, now: float, wall: float) -> dict[str, Any]:
    row: dict[str, Any] = {k: getattr(kind, k) for k in _KEPT}
    row = {k: round(v, 4) if isinstance(v, float) else v for k, v in row.items()}
    row["peak"] = max(kind.peak, kind.now)
    row["count"], row["seen"] = kind.count, round(wall - (now - kind.last), 1)
    row["hours"], row["gaps"] = kind.hours, kind.gaps
    row["pace"] = kind.pace.as_list()
    if kind.told is not None:
        row["told"] = round(wall - (now - kind.told), 1)
    if kind.spans is not None and kind.spans.total:
        row["spans"] = {str(i): n for i, n in enumerate(kind.spans.usual) if n}
    return row


def unpack(kind: Kind, row: dict[str, Any], now: float, wall: float, same_moment: bool) -> Kind:
    """``same_moment``: as if no time had passed since it was kept."""
    for k in _KEPT:
        setattr(kind, k, row[k])
    kind.count = kind.before = int(row["count"])
    kind.last = now if same_moment else now - max(0.0, wall - row["seen"])
    kind.hours, kind.gaps = int(row.get("hours", 0)), int(row.get("gaps", 0))
    kind.pace = Pace.of(row.get("pace"), kind.last)
    if same_moment:
        kind.times = 0
    elif "told" in row:
        kind.told = now - max(0.0, wall - row["told"])
    if row.get("spans"):
        kind.spans = Spans({int(i): int(n) for i, n in row["spans"].items()})
    return kind


# -- what is different now --------------------------------------------------------- #


@dataclass(frozen=True)
class Change:
    what: str  # new, more, slower, missing or gone
    text: str  # the line that shows it, or its kind
    level: str
    now: str
    before: str

    @property
    def bad(self) -> bool:
        return self.what != "gone"


def alike(a: str, b: str) -> bool:
    """The same line in other words: "job done in 3s" and "job finished in 3s"."""
    x, y = set(_WORD.findall(a)), set(_WORD.findall(b))
    return len(x & y) >= 0.5 * max(len(x), len(y), 1)


def said_otherwise(kind: Kind, kinds: Iterable[Kind], least: float) -> bool:
    """Is there a new kind of line that says what this one said, about as often?"""
    return any(
        k.before == 0 and k.level == kind.level and k.count >= least and alike(k.key, kind.key)
        for k in kinds
    )


def compare(judge: Judge) -> list[Change]:
    """What is different from the normal state that this judge was given, the worst first."""
    lines, before = judge.all.count - judge.all.before, judge.all.before
    if not lines or not before:
        return []
    every = {id(k): k for k in judge.kinds.values() if k.count or k.before}
    kinds = [k for k in every.values() if not k.about]
    out: list[tuple[float, Change]] = []

    def text(k: Kind) -> str:
        return k.entry.message if k.entry is not None else k.text

    for k in kinds:
        n = k.count - k.before
        expected = k.before * lines / before
        rate, was = f"{_share(n, lines)} of the lines", _share(k.before, before)
        if n and not k.before:
            if k.severity <= 3 or k.failing:
                out.append((10 - k.severity + n / lines, Change("new", text(k), k.level, _times(n), "never")))  # fmt: skip
        elif k.trouble and n >= 5 and n > 3 * expected + 4 * math.sqrt(expected + 1):
            out.append((5 - k.severity / 10, Change("more", text(k), k.level, rate, was)))
        elif k.trouble and not n and k.severity <= 3 and expected >= 10:
            out.append((0.0, Change("gone", text(k), k.level, "never", was)))
        elif not k.trouble and expected >= 20 and n < 0.1 * expected - 1:
            if not said_otherwise(k, kinds, 0.3 * expected):
                out.append((3.0, Change("missing", text(k), k.level, _times(n), f"{expected:,.0f} times in as many lines")))  # fmt: skip
        slow = _slower(k)
        if slow:
            out.append((4.0, Change("slower", text(k), k.level, *slow)))
    out.sort(key=lambda c: -c[0])
    return [c for _s, c in out]


def _slower(k: Kind) -> tuple[str, str] | None:
    s = k.spans
    if s is None or s.known < ENOUGH or sum(s.now) < 30:
        return None
    for share, times in ((0.5, 1.4), (0.95, 2.0)):  # half of them, or the slowest
        now, was = s.at(share, now=True), s.before[share > 0.5]
        if now > times * was and now - was > 0.01:
            which = "" if share == 0.5 else "for one in twenty "
            return which + in_words(now), in_words(was)
    return None


def _times(n: int) -> str:
    return "never" if not n else "once" if n == 1 else f"{n:,} times"


def _share(n: float, lines: int) -> str:
    share = 100 * n / max(1, lines)
    return f"{share:.1f}%" if share >= 1 else f"{share:.2f}%"
