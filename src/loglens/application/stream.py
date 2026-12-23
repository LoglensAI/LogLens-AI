"""Finds what is unusual in a fast stream of lines of one program.

Every line belongs to a *kind*: its text without the numbers. Tens of thousands of lines a
second are only a few hundred kinds, so all lines are counted and only new kinds are read. An
alert means one of these:

* an error or failure of a kind that was not there before, or not for a long time
* a known kind that comes many times more often than usual
* something the full detector finds in a sample of the newest lines: a session that went
  another way, a number far outside of the usual. That look costs more, so it gets at most a
  fifth of one processor core.

A problem that goes on is not told again and again: after five minutes, then half an hour, three
hours and a day, each time with the number of lines since.
"""

from __future__ import annotations

import math
import time
from collections import Counter, OrderedDict, deque
from collections.abc import Callable
from dataclasses import dataclass, field

from loglens.detection.parser import parse_line, sniff_format
from loglens.detection.run import RunConfig, run
from loglens.detection.templates import template_key
from loglens.domain.models import Anomaly, LogEntry, _to_anomaly
from loglens.domain.scoring import has_failure
from loglens.domain.severity import get_severity
from loglens.infrastructure.log_block import DIGITS

MAX_FORMS, MAX_KINDS = 50_000, 20_000
REMIND = (300.0, 1_800.0, 10_800.0, 86_400.0)
SAMPLE = 1_500  # lines of the deeper look
ALIKE = 12  # of one form in the sample, per batch
WARM = 1_000  # lines before a new kind without an error is news


@dataclass(slots=True)
class Kind:
    key: str
    level: str
    count: int = 0
    rate: float = 0.0  # lines per minute, on average
    minute: int = 0
    now: int = 0  # lines in this minute
    told: float | None = None
    times: int = 0  # how often it was told
    since: int = 0  # lines after that
    last: float = 0.0
    failing: bool = False
    seen_minutes: int = field(default=0)


class StreamWatch:
    def __init__(self, clock: Callable[[], float] = time.monotonic, deeper: bool = True):
        self._clock, self._deeper = clock, deeper
        self._forms: OrderedDict[bytes, Kind] = OrderedDict()
        self._kinds: OrderedDict[str, Kind] = OrderedDict()
        self._fmt: str | None = None
        self._layout: dict = {}
        self._sample: deque[LogEntry] = deque(maxlen=SAMPLE)
        self._next_look = 0.0
        self._fresh = 0
        self.total = 0

    # -- counting -------------------------------------------------------------- #

    def feed(self, blob: bytes) -> list[Anomaly]:
        """Lines, separated by line breaks."""
        lines = blob.split(b"\n")
        forms = DIGITS.sub(b"0", blob).split(b"\n")
        if self._fmt is None:
            self._sniff(lines)
        now = self._clock()
        minute = int(now // 60)
        out: list[Anomaly] = []
        first: dict[bytes, list[int]] = {}
        for i, form in enumerate(forms):
            at = first.get(form)
            if at is None:
                first[form] = [i]
            elif len(at) < ALIKE:
                at.append(i)
        picked: list[int] = []
        for form, n in Counter(forms).items():
            if not form.strip():
                continue
            at = first[form]
            kind = self._forms.get(form)
            if kind is None:
                kind = self._new_form(form, lines[at[0]])
            else:
                self._forms.move_to_end(form)
            quiet = now - kind.last if kind.count else math.inf
            self._tick(kind, minute)
            kind.count += n
            kind.now += n
            kind.last = now
            picked += at
            why = self._why(kind, n, quiet)
            if why:
                self._tell(out, kind, self._entry(lines[at[0]]), *why, now)
            elif kind.told is not None:
                kind.since += n
        self.total += len(lines)
        if self._deeper:
            picked.sort()
            for i in picked[-SAMPLE:]:
                e = self._entry(lines[i])
                if e is not None:
                    self._sample.append(e)
            self._fresh += len(picked)
            out += self._look(now)
        return out

    def _sniff(self, lines: list[bytes]) -> None:
        texts = [x.decode("utf-8", "replace") for x in lines[:200] if x.strip()]
        self._fmt, sure, self._layout = sniff_format(texts) if texts else ("PLAINTEXT", 0.0, {})
        if len(texts) < 20 and sure < 0.8:
            self._forms.clear()  # too little to be sure; decided again with the next lines

    def _entry(self, line: bytes) -> LogEntry | None:
        text = line[:20_000].decode("utf-8", "replace")
        return parse_line(text, self._fmt or "PLAINTEXT", self._layout) if text.strip() else None

    def _new_form(self, form: bytes, line: bytes) -> Kind:
        e = self._entry(line)
        message, level = (e.message, e.level.upper()) if e is not None else ("", "INFO")
        key = f"{level} {template_key(message)}"
        kind = self._kinds.get(key)
        if kind is None:
            kind = Kind(key, level, failing=get_severity(level) <= 3 or has_failure(message))
            self._kinds[key] = kind
            if len(self._kinds) > MAX_KINDS:
                self._kinds.popitem(last=False)
        self._forms[form] = kind
        if len(self._forms) > MAX_FORMS:
            self._forms.popitem(last=False)
        return kind

    @staticmethod
    def _tick(kind: Kind, minute: int) -> None:
        if minute == kind.minute:
            return
        if kind.minute:
            gone = minute - kind.minute
            share = 0.3 if kind.seen_minutes < 5 else 0.05
            kind.rate += share * (kind.now - kind.rate)
            kind.rate *= (1 - share) ** min(gone - 1, 200)
            kind.seen_minutes += min(gone, 1_000)
        kind.minute, kind.now = minute, 0

    # -- judging --------------------------------------------------------------- #

    def _why(self, kind: Kind, n: int, quiet: float) -> tuple[float, str] | None:
        """(score, reason) when this is worth an alert by its number alone."""
        severity = get_severity(kind.level)
        if severity <= 3 or (kind.failing and severity <= 4):
            score = 1.0 if severity <= 1 else 0.95 if severity <= 2 else 0.85
            if kind.count == n:
                return score, "new kind of error" if severity <= 3 else "new kind of failure"
            if quiet > 3_600:
                return score, f"back after {quiet / 3600:.0f} h without it"
            if kind.told is not None:
                return score, "it goes on"
        if kind.seen_minutes >= 5:
            usual = max(kind.rate, 0.2)
            # Far more than chance explains, and far more than usual.
            if kind.now > 20 and kind.now > 8 * usual + 6 * math.sqrt(usual):
                times = kind.now / usual
                score = 0.9 if kind.failing else 0.75
                return score, f"{times:,.0f} times more often than usual ({kind.now:,} in a minute)"
        return None

    def _tell(
        self, out: list[Anomaly], kind: Kind, e: LogEntry | None, score: float, why: str, now: float
    ) -> None:  # fmt: skip
        if e is None:
            return
        if kind.told is not None:
            wait = REMIND[min(kind.times - 1, len(REMIND) - 1)]
            if now - kind.told < wait:
                kind.since += 1
                return
            if now - kind.last > 86_400:
                kind.times = 0
        reasons = [why]
        if kind.since:
            reasons.append(f"{kind.since:,} lines of it since the last alert")
        kind.told, kind.since = now, 0
        kind.times += 1
        out.append(_to_anomaly(e, score, reasons, self.total))

    # -- the deeper look ------------------------------------------------------- #

    def _look(self, now: float) -> list[Anomaly]:
        if now < self._next_look or self._fresh < 50 or len(self._sample) < 200:
            return []
        self._fresh = 0
        entries = list(self._sample)
        started = time.perf_counter()
        found = run(entries, RunConfig())
        out: list[Anomaly] = []
        if self.total >= WARM:
            for i in [i for i, hit in enumerate(found.flagged) if hit]:
                e = entries[i]
                key = f"{e.level.upper()} {template_key(e.message)}"
                kind = self._kinds.setdefault(
                    key, Kind(key, e.level.upper(), minute=int(now // 60))
                )
                if get_severity(e.level) >= 5 and found.scores[i] < 0.8 and not kind.failing:
                    continue
                why = "; ".join(found.reasons[i])
                if not why:  # another line of a session that was told already
                    continue
                self._tell(out, kind, e, float(found.scores[i]), why, now)
        self._next_look = now + max(2.0, 4 * (time.perf_counter() - started))
        return out
