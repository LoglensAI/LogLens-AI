"""Outages that no line calls an error: a program that starts again and again, an address that always
worked and now answers 404, and far fewer lines than at this time on other days."""

from __future__ import annotations

import re
from collections import OrderedDict
from collections.abc import Mapping

from loglens.domain.models import LogEntry

# -- starts ---------------------------------------------------------------------------- #

STARTS, STARTS_IN = 5, 600.0  # so many starts within these seconds ...
SELDOM = 1.0  # ... of a program that starts at most so often in an hour

_START = re.compile(
    r"^(?:re)?starting\b(?! (?:job|task|step|scan|sync|request|import|export|backup|batch|download|upload|check)\b)"
    r"|\b(?:re)?started\b.{0,60}\b(?:in \d|version|v\d+\.\d|(?<![\d.])\d+\.\d+\.\d+(?!\.\d))|\b(?:server|service|application|app|worker|daemon) (?:has |is )?(?:(?:re)?start(?:ed|ing)|booting|running|ready|up)\b"
    r"|\b(?:now )?listening (?:on|at)\b(?! interface)|\bbooting\b|\bready to accept connections\b",
    re.IGNORECASE,
)


def is_start(message: str) -> bool:
    """Does a program say that it begins?"""
    return _START.search(message[:300]) is not None


# -- addresses of a web server ----------------------------------------------------------- #

WORKED, FAILED = 50, 10  # answers before, and answers in a row now
MOST = 5_000
_NUMBER = re.compile(r"\d+")


def answer_of(entry: LogEntry) -> tuple[str, bool] | None:
    """(address without numbers, was it there). None: it is no request, or says nothing about that."""
    status = str(entry.metadata.get("status", ""))
    if len(status) != 3 or "ip" not in entry.metadata:
        return None
    words = entry.message.split(" ")
    if len(words) != 3 or status in ("401", "429", "499") or status[0] == "5":
        return None  # who asks is the reason, or it is told as an error
    return f"{words[0]} {_NUMBER.sub('#', words[1])[:200]}", status[0] != "4"


class Answers:
    """Counts them as they come."""

    __slots__ = ("_by",)

    def __init__(self) -> None:
        self._by: OrderedDict[str, list[int]] = OrderedDict()  # address -> [worked, not, in a row]

    def add(self, address: str, there: bool) -> bool:
        """True once: this address always worked, and now it does not any more."""
        seen = self._by.setdefault(address, [0, 0, 0])
        self._by.move_to_end(address)
        if len(self._by) > MOST:
            self._by.popitem(last=False)
        if there:
            seen[0], seen[2] = seen[0] + 1, 0
            return False
        seen[1], seen[2] = seen[1] + 1, seen[2] + 1
        before = seen[1] - seen[2]
        return seen[2] == FAILED and seen[0] >= WORKED and before <= 0.05 * seen[0]


# -- fewer lines --------------------------------------------------------------------------- #

SLOT = 600  # seconds
DAY, HALF_AN_HOUR, TWO_HOURS = 144, 3, 12  # slots
LEAST, SHARE = 50, 0.4  # lines in a slot that are usual, and the share that is far less


def usual_then(slots: Mapping[int, int], last: int, begin: int) -> float:
    """What is usual in the three slots up to ``last``, per slot: in the two hours before and at the
    same time of the day before. 0: not known, or too few. ``begin``: the first slot of all."""
    first = last - HALF_AN_HOUR + 1
    if begin > first - TWO_HOURS:
        return 0.0
    history = [slots.get(i, 0) for i in range(first - TWO_HOURS, first)]
    before = sum(history) / TWO_HOURS
    if begin > last - DAY - HALF_AN_HOUR:
        # With no prior-day data, alert only from a stable, high-volume observed reference.
        # Avoid claiming a daily pattern from a few minutes of startup.
        if before < LEAST or min(history) < 0.75 * before or max(history) > 1.25 * before:
            return 0.0
        return before
    days = [
        sum(slots.get(i - d * DAY, 0) for i in range(first, last + 1)) / HALF_AN_HOUR
        for d in (1, 7)
        if d == 1 or begin <= first - d * DAY
    ]
    usual = min(before, *days)
    return usual if usual >= LEAST else 0.0


def is_low(slots: Mapping[int, int], last: int, begin: int) -> tuple[float, float] | None:
    """(lines per slot, usually) when all of the three slots up to ``last`` have far fewer."""
    now = [slots.get(i, 0) for i in range(last - HALF_AN_HOUR + 1, last + 1)]
    if not sum(now):
        return None  # silence is told by itself
    usual = usual_then(slots, last, begin)
    if not usual or max(now) >= SHARE * usual:
        return None
    return sum(now) / HALF_AN_HOUR, usual


class Traffic:
    """How many lines a program writes, for a bit more than a week."""

    def __init__(self) -> None:
        self.slots: dict[int, int] = {}
        self._looked = 0
        self._low = 0.0  # what was usual when it became far less, until it is over

    def add(self, n: int, now: float) -> None:
        slot = int(now // SLOT)
        self.slots[slot] = self.slots.get(slot, 0) + n
        if len(self.slots) > 8 * DAY:
            del self.slots[min(self.slots)]

    def look(self, now: float) -> tuple[float, float] | None:
        """(lines in ten minutes, usually), once, when there are far fewer for half an hour."""
        last = int(now // SLOT) - 1
        if last == self._looked or not self.slots:
            return None
        self._looked = last
        if self._low:
            if self.slots.get(last, 0) > 0.7 * self._low:
                self._low = 0.0
            return None
        found = is_low(self.slots, last, min(self.slots))
        if found is not None:
            self._low = found[1]
        return found


def low_times(slots: Mapping[int, int]) -> list[tuple[int, int, float, float]]:
    """In a whole log: (first slot, last slot, lines per slot then, usually)."""
    out: list[tuple[int, int, float, float]] = []
    if not slots:
        return out
    start = min(slots)
    end = max(slots)  # which is not whole
    for last in sorted({s + d for s in slots for d in range(HALF_AN_HOUR)}):
        if not start + TWO_HOURS + HALF_AN_HOUR <= last < end:
            continue
        found = is_low(slots, last, start)
        if found is None:
            continue
        first = last - HALF_AN_HOUR + 1
        if out and first <= out[-1][1] + 1:
            begin, _end, _now, usual = out[-1]
            n = sum(slots.get(i, 0) for i in range(begin, last + 1)) / (last - begin + 1)
            out[-1] = begin, last, n, usual
        else:
            out.append((first, last, *found))
    return out
