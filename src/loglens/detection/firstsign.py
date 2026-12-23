"""Find messages that come before crashes and hardly ever on a normal day.

History is cut into equal pieces of time. The pieces just before a crash are
compared with all the normal ones. A message is a *sign* when it was there
before several crashes far more often than chance allows, after correcting for
the number of different messages looked at. A message seen before one crash only
can be a coincidence, so it is never more than a *hint*.

Coming before a crash is not proof of causing it. Nothing here claims more.
"""

from __future__ import annotations

import bisect
import math
import statistics
from collections.abc import Collection, Sequence
from dataclasses import dataclass, field

MIN_NORMAL_BINS = 10  # less normal history than this cannot tell usual from unusual
MIN_LEAD = 5.0  # seconds; anything later is part of the crash itself
SETTLE = 1800.0  # seconds after a crash that are not a normal time either
MAX_CHANCE = 0.01
MAX_NORMAL = 0.1  # what shows up on this many normal days is no sign, whatever the odds
RARE = 0.02  # a hint appears in at most this share of normal pieces


@dataclass(frozen=True)
class Event:
    time: float
    key: str  # the same for every occurrence of the same message
    source: str
    text: str


@dataclass(frozen=True)
class Crash:
    time: float
    kind: str  # crashes of one kind are compared with each other
    text: str


@dataclass(frozen=True)
class Sign:
    key: str
    source: str
    text: str
    before: int  # crashes it came before
    crashes: int
    normal: float  # share of normal pieces it appears in
    lead: float  # typical seconds from its first appearance to the crash
    strong: bool


@dataclass
class Explanation:
    crash: Crash
    chain: list[tuple[Event, Sign]] = field(default_factory=list)  # oldest first
    normal_bins: int = 0

    @property
    def enough_history(self) -> bool:
        return self.normal_bins >= MIN_NORMAL_BINS


@dataclass
class Backtest:
    """How warnings learned from earlier crashes would have done on later ones."""

    crashes: int = 0  # crashes that came after there was something to learn from
    warned: int = 0
    false_alarms: int = 0
    normal_days: float = 0.0
    leads: list[float] = field(default_factory=list)


def merge_crashes(crashes: Sequence[Crash], gap: float = 600.0) -> list[Crash]:
    """One crash often logs several lines: keep the first of each burst per kind."""
    out: list[Crash] = []
    last: dict[str, float] = {}
    for c in sorted(crashes, key=lambda c: c.time):
        if c.kind not in last or c.time - last[c.kind] > gap:
            out.append(c)
        last[c.kind] = c.time
    return out


class History:
    def __init__(self, events: Sequence[Event], crashes: Sequence[Crash], hours: float = 6.0):
        self.events = sorted(events, key=lambda e: e.time)
        self.times = [e.time for e in self.events]
        self.crashes = merge_crashes(crashes)
        self.width = hours * 3600.0
        self._bins: dict[float, list[set[str]]] = {}

    def between(self, start: float, end: float) -> list[Event]:
        return self.events[
            bisect.bisect_left(self.times, start) : bisect.bisect_left(self.times, end)
        ]

    def lead_up(self, crash: Crash) -> list[Event]:
        """Events before a crash, without those of the crash before it."""
        start = crash.time - self.width
        earlier = [c.time for c in self.crashes if c.time < crash.time - MIN_LEAD]
        if earlier:
            start = max(start, earlier[-1] + 1.0)
        return self.between(start, crash.time - MIN_LEAD)

    def normal_bins(self, until: float = math.inf) -> list[set[str]]:
        """What appears in each piece of normal time. Pieces without events are skipped."""
        if until not in self._bins:
            self._bins[until] = self._find_normal_bins(until)
        return self._bins[until]

    def _find_normal_bins(self, until: float) -> list[set[str]]:
        if not self.events:
            return []
        out = []
        at, end = self.times[0], min(self.times[-1] + 1.0, until)
        blocked = [(c.time - self.width, c.time + SETTLE) for c in self.crashes]
        while at < end:
            stop = at + self.width
            hit = next((b for b in blocked if b[0] < stop and b[1] > at), None)
            if hit:
                at = max(hit[1], at + 1.0)
                continue
            keys = {e.key for e in self.between(at, min(stop, end))}
            if keys:
                out.append(keys)
            at = stop
        return out

    def learn(self, kind: str, until: float = math.inf) -> list[Sign]:
        """Messages linked to crashes of this kind that happened before ``until``."""
        crashes = [c for c in self.crashes if c.kind == kind and c.time < until]
        bins = self.normal_bins(until)
        if not crashes or len(bins) < MIN_NORMAL_BINS:
            return []
        first: dict[str, list[tuple[Event, float]]] = {}
        for crash in crashes:
            seen = set()
            for event in self.lead_up(crash):
                if event.key not in seen:
                    seen.add(event.key)
                    first.setdefault(event.key, []).append((event, crash.time - event.time))
        usual: dict[str, int] = {}
        for keys in bins:
            for key in keys:
                usual[key] = usual.get(key, 0) + 1
        out = []
        for key, found in first.items():
            normal = usual.get(key, 0) / len(bins)
            rate = (usual.get(key, 0) + 0.5) / (len(bins) + 1)
            chance = _at_least(len(found), len(crashes), rate) * len(first)
            strong = (
                len(found) >= 2
                and chance <= MAX_CHANCE
                and normal <= MAX_NORMAL
                and 2 * len(found) >= len(crashes)
            )
            if not strong and normal > RARE:
                continue
            event = found[-1][0]
            lead = statistics.median(lead for _event, lead in found)
            out.append(
                Sign(key, event.source, event.text, len(found), len(crashes), normal, lead, strong)
            )
        return sorted(out, key=lambda s: (not s.strong, -s.before, s.normal, -s.lead))

    def explain(self, crash: Crash) -> Explanation:
        """The unusual messages before one crash, oldest first."""
        out = Explanation(crash, normal_bins=len(self.normal_bins()))
        signs = {s.key: s for s in self.learn(crash.kind)}
        seen = set()
        for event in self.lead_up(crash):
            if event.key in signs and event.key not in seen:
                seen.add(event.key)
                out.chain.append((event, signs[event.key]))
        return out

    def warnings(self, until: float = math.inf, min_lead: float = 60.0) -> dict[str, list[Sign]]:
        """Signs worth a live warning, by message."""
        out: dict[str, list[Sign]] = {}
        for kind in dict.fromkeys(c.kind for c in self.crashes):
            for sign in self.learn(kind, until):
                if sign.strong and sign.lead >= min_lead:
                    out.setdefault(sign.key, []).append(sign)
        return out

    def backtest(self) -> Backtest:
        """Replay the history: learn from the past only, then see what happens next."""
        out = Backtest()
        counts: dict[str, int] = {}
        previous = None
        for crash in self.crashes:
            counts[crash.kind] = counts.get(crash.kind, 0) + 1
            known = self.warnings(until=crash.time - self.width)
            if previous is not None:
                out.false_alarms += self._alarms(known, previous + SETTLE, crash.time - self.width)
            previous = crash.time
            if counts[crash.kind] < 3:  # two are needed to learn from
                continue
            out.crashes += 1
            hits = [
                crash.time - e.time
                for e in self.lead_up(crash)
                if e.key in known and crash.time - e.time >= 60
            ]
            if hits:
                out.warned += 1
                out.leads.append(max(hits))
        if previous is not None and self.times:
            out.false_alarms += self._alarms(self.warnings(), previous + SETTLE, self.times[-1] + 1)
        out.normal_days = len(self.normal_bins()) * self.width / 86400
        return out

    def _alarms(self, known: Collection[str], start: float, end: float) -> int:
        """Warnings in a normal stretch; one message warns once per piece of time."""
        last: dict[str, float] = {}
        count = 0
        for event in self.between(start, end) if known else ():
            if event.key in known and event.time - last.get(event.key, -math.inf) > self.width:
                last[event.key] = event.time
                count += 1
        return count


def _at_least(k: int, n: int, p: float) -> float:
    """Chance of k or more hits in n tries."""
    return sum(math.comb(n, i) * p**i * (1 - p) ** (n - i) for i in range(k, n + 1))
