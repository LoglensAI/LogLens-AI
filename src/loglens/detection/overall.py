"""What no single line of a log shows: requests that took longer for a while, a job that did not
come any more, an address that tried passwords. Each line of these is harmless by itself.

The log is summed up by minute first. Such sums can be added, so a big log can be read in parts by
several processes, and what is found does not depend on where the parts begin.
"""

from __future__ import annotations

import math
from bisect import bisect_left
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from itertools import accumulate

import numpy as np

from loglens.detection import attacks, shifts
from loglens.detection.grouping import program
from loglens.detection.pace import EXACT, LONG
from loglens.detection.spans import in_words, says_unit, seconds_of
from loglens.detection.templates import key_of
from loglens.detection.timeutil import time_of
from loglens.domain.models import LogEntry
from loglens.domain.scoring import has_failure
from loglens.domain.severity import get_severity

FACT = "fact"  # in the metadata of such a finding: how many lines it is about, from when to when
SCORE = 0.8
WINDOWS, IN_WINDOW, LINES = 96, 15, 300
TIMES, OVER_HIGH, MOST_SLOW = 2.0, 1.4, 0.4
FINER = 10  # minutes that one of these windows covers at most, if there are lines enough
SHORTEST = 5  # minutes that a log must cover to say what is usual
STEADY, SILENT_TIMES, SILENT_SHARE = 0.6, 12, 0.08
SILENT_MINUTES = 15
KNOWN_FOR, NEW_WARNINGS = 3 * 3_600.0, 10  # as in the judge of live lines
MOST_KINDS = 5_000
FINE = 16  # steps per doubling, for durations

Key = tuple[str, str]  # program and kind of line, or program and address


def _step(seconds: float) -> int:
    return round(FINE * math.log2(max(seconds, 1e-6) / 1e-6))


def _seconds(step: float) -> float:
    return float(1e-6 * 2 ** (step / FINE))


@dataclass
class _Steady:
    """How evenly a kind of line came."""

    n: int
    first: float
    last: float
    message: str
    gaps: float = 0.0
    squares: float = 0.0
    worst: float = 0.0

    def come(self, when: float) -> None:
        gap = max(0.0, when - self.last)
        self.n, self.last = self.n + 1, max(self.last, when)
        self.gaps, self.squares, self.worst = self.gaps + gap, self.squares + gap * gap, max(self.worst, gap)  # fmt: skip

    def then(self, later: _Steady) -> None:
        self.come(later.first)
        self.n += later.n - 1
        self.last = max(self.last, later.last)
        self.gaps, self.squares, self.worst = self.gaps + later.gaps, self.squares + later.squares, max(self.worst, later.worst)  # fmt: skip


@dataclass
class Overall:
    first: float = math.inf
    last: float = -math.inf
    lines: dict[int, int] = field(default_factory=dict)  # minute -> how many
    # (program, kind) -> minute -> duration -> how often. "" for the requests of a web server.
    took: dict[Key, dict[int, dict[int, int]]] = field(default_factory=dict)
    said: dict[Key, tuple[str, bool]] = field(default_factory=dict)  # a line, and is its unit known
    refused: dict[Key, dict[int, int]] = field(default_factory=dict)
    steady: dict[Key, _Steady] = field(default_factory=dict)
    warned: dict[Key, tuple[str, dict[int, int]]] = field(default_factory=dict)  # without a failure
    begun: dict[Key, tuple[str, dict[int, int]]] = field(default_factory=dict)  # starts
    failed: dict[Key, tuple[str, dict[int, int]]] = field(default_factory=dict)
    track_surges: bool = False  # turbo only: full detection already checks rates
    # (program, address) -> minute -> how often it was there, and how often not
    answers: dict[Key, dict[int, list[int]]] = field(default_factory=dict)
    asked: dict[Key, str] = field(default_factory=dict)  # one of these requests
    repeated: dict[Key, list[int]] = field(default_factory=dict)  # as refusals
    refusals: dict[Key, list[int]] = field(
        default_factory=dict
    )  # ids of the lines, in this process only

    def read(self, entries: Sequence[LogEntry], times: np.ndarray) -> Overall:
        silent: dict[str, int] = {}  # kinds of lines that have not said a duration so far
        refusal: dict[str, bool] = {}
        begins: dict[str, bool] = {}
        for e, when in zip(entries, times.tolist(), strict=True):
            if when != when:
                continue
            minute, who, kind = int(when // 60), program(e.service), key_of(e)
            self.first, self.last = min(self.first, when), max(self.last, when)
            self.lines[minute] = self.lines.get(minute, 0) + 1
            if silent.get(kind, 0) <= 20:
                self._duration(e, who, kind, minute, silent)
            of = f"{e.level}{kind}"
            if (no := refusal.get(of)) is None:
                no = refusal[of] = attacks.is_refusal(e)
            if no and (address := attacks.client_of(e)):
                by = self.refused.setdefault((who, address), {})
                by[minute] = by.get(minute, 0) + 1
                self.refusals.setdefault((who, address), []).append(id(e))
            if e.level == "WARN" and not no:
                seen = self.warned.get((who, kind))
                if seen is None and len(self.warned) < MOST_KINDS and not has_failure(e.message):
                    seen = self.warned[who, kind] = e.message[:200], {}
                if seen is not None:
                    seen[1][minute] = seen[1].get(minute, 0) + 1
                    self.repeated.setdefault((who, kind), []).append(id(e))
            if self.track_surges and get_severity(e.level) in (3, 4) and not no:
                failed = self.failed.get((who, kind))
                if failed is None and len(self.failed) < MOST_KINDS:
                    failed = self.failed[who, kind] = (e.message[:200], {})
                if failed is not None:
                    failed[1][minute] = failed[1].get(minute, 0) + 1
            if "ip" in e.metadata and (answer := shifts.answer_of(e)) is not None:
                self._answered(who, *answer, minute, e.message)
            if e.level in ("INFO", "NOTICE", "DEBUG") or get_severity(e.level) >= 5:
                if (start := begins.get(kind)) is None:
                    start = begins[kind] = shifts.is_start(e.message)
                if start and len(self.begun) < MOST_KINDS:  # each machine by itself
                    of_it = self.begun.setdefault((who, f"{e.metadata.get('host', '')} {kind}"), (e.message[:200], {}))[1]  # fmt: skip
                    of_it[minute] = of_it.get(minute, 0) + 1
                known = self.steady.get((who, kind))
                if known is not None:
                    known.come(when)
                elif len(self.steady) < MOST_KINDS:
                    self.steady[who, kind] = _Steady(1, when, when, e.message[:200])
        return self

    def _answered(self, who: str, address: str, there: bool, minute: int, message: str) -> None:
        by = self.answers.get((who, address))
        if by is None:
            if len(self.answers) >= MOST_KINDS:
                return
            by = self.answers[who, address] = {}
            self.asked[who, address] = message.rpartition(" ")[0][:200]
        by.setdefault(minute, [0, 0])[not there] += 1

    def _duration(
        self, e: LogEntry, who: str, kind: str, minute: int, silent: dict[str, int]
    ) -> None:
        seconds = seconds_of(e)
        if seconds is None:
            silent[kind] = silent.get(kind, 0) + 1
            return
        # Requests of one server are looked at together: there are too many addresses.
        key = who, "" if "status" in e.metadata and "ip" in e.metadata else kind
        if key not in self.took:
            if len(self.took) >= MOST_KINDS:
                return
            self.took[key], self.said[key] = {}, (e.message[:200], says_unit(e))
        of = self.took[key].setdefault(minute, {})
        step = _step(seconds)
        of[step] = of.get(step, 0) + 1

    def add(self, later: Overall) -> None:
        """The next part of the same log."""
        self.first, self.last = min(self.first, later.first), max(self.last, later.last)
        _sum(self.lines, later.lines)
        for key, minutes in later.took.items():
            mine = self.took.setdefault(key, {})
            self.said.setdefault(key, later.said[key])
            for minute, steps in minutes.items():
                _sum(mine.setdefault(minute, {}), steps)
        for key, by in later.refused.items():
            _sum(self.refused.setdefault(key, {}), by)
        for key, (message, seen) in later.failed.items():
            _sum(self.failed.setdefault(key, (message, {}))[1], seen)
        for key, (message, seen) in later.begun.items():
            _sum(self.begun.setdefault(key, (message, {}))[1], seen)
        for key, by_minute in later.answers.items():
            into = self.answers.setdefault(key, {})
            self.asked.setdefault(key, later.asked[key])
            for minute, (there, not_there) in by_minute.items():
                both = into.setdefault(minute, [0, 0])
                both[0], both[1] = both[0] + there, both[1] + not_there
        for key, (message, seen) in later.warned.items():
            _sum(self.warned.setdefault(key, (message, {}))[1], seen)
        for key, more in later.steady.items():
            if (known := self.steady.get(key)) is not None:
                known.then(more)
            else:
                self.steady[key] = more

    # -- what it shows -------------------------------------------------------------- #

    def findings(self) -> list[LogEntry]:
        if len(self.lines) < 2 or sum(self.lines.values()) < 50:
            return []
        return [
            *self._attacks(), *self._slower(), *self._gone(), *self._silent(), *self._repeats(),
            *self._starts_again(), *self._not_there(), *self._fewer(),
            *(self._failure_surges() if self.track_surges else []),
        ]  # fmt: skip

    def _finding(
        self, who: str, at: float, message: str, reasons: list[str], count: int, first: float,
        last: float, template: str,
    ) -> LogEntry:  # fmt: skip
        return LogEntry(
            timestamp=_stamp(at), level="WARN", service=who, message=message, raw=message,
            metadata={FACT: {"count": count, "first": _stamp(first), "last": _stamp(last), "template": template}},
            anomaly_score=SCORE, anomaly_reasons=reasons,
        )  # fmt: skip

    def _slower(self) -> list[LogEntry]:
        out: dict[str, tuple[int, LogEntry]] = {}
        for (who, kind), minutes in self.took.items():
            total = sum(sum(steps.values()) for steps in minutes.values())
            if total < LINES or (found := _slow_time(minutes, total)) is None:
                continue
            begin, end, now, usual, more = found
            message, sure = self.said[who, kind]
            if kind and has_failure(message):  # "3 errors within 40 seconds" is no duration
                continue
            what = "requests" if not kind else f"“{message[:80]}”"
            count = sum(sum(s.values()) for m, s in minutes.items() if begin <= m <= end)
            again = f", and {more} more time{'s' if more > 1 else ''}" if more else ""
            reasons = [
                f"slower: {in_words(now)}, usually {in_words(usual)}" if sure
                else f"slower: {now:,.4g}, usually {usual:,.4g}",
                f"from {self._clock(60 * begin)} to {self._clock(60 * (end + 1))}{again}",
            ]  # fmt: skip
            ratio = now / max(usual, 1e-9)
            finding = self._finding(
                who, 60 * begin,
                f"{what} took {ratio:,.0f} times as long" if ratio >= 2.5 else f"{what} took much longer",
                reasons, count, 60 * begin, 60 * end + 59, f"slower {kind or 'requests'}",
            )  # fmt: skip
            # One program that is slow says so in several kinds of lines.
            if who not in out or total > out[who][0]:
                out[who] = total, finding
        return [finding for _n, finding in out.values()]

    def _gone(self) -> list[LogEntry]:
        """A kind of line that came at an even pace, and then not once more while the rest went on."""
        length = self.last - self.first
        out: list[tuple[int, LogEntry]] = []
        for (who, kind), s in self.steady.items():
            if s.n < 4:
                continue
            silence, mean = self.last - s.last, s.gaps / (s.n - 1)
            nightly = s.n < 30 and mean >= LONG and s.worst <= (1 + EXACT) * mean
            if s.n < 30 and not nightly:
                continue
            if silence < max(300.0, SILENT_SHARE * length) or s.last - s.first < 0.3 * length:
                continue
            off = math.sqrt(max(0.0, s.squares / (s.n - 1) - mean * mean))
            if nightly:
                if silence < 1.2 * mean:
                    continue
            elif silence < SILENT_TIMES * mean or silence < 3 * s.worst or off > STEADY * mean:
                continue
            # Another line that began then says the same in other words, or a new version does.
            if any(k[0] == who and o.first >= s.last - mean and o.n > 5 for k, o in self.steady.items()):  # fmt: skip
                continue
            after = sum(n for minute, n in self.lines.items() if 60 * minute > s.last + mean)
            if after < 5:
                continue
            why = [
                f"stopped: usually one every {in_words(mean)}, none after {self._clock(s.last)}",
                f"nothing for {in_words(silence)}, while other lines still came",
            ]
            out.append((s.n, self._finding(who, s.last, f"“{s.message[:80]}” did not come any more", why, s.n, s.first, s.last, f"stopped {kind}")))  # fmt: skip
        out.sort(key=lambda x: -x[0])
        kept: list[LogEntry] = []
        for _n, finding in out:  # "backup started" and "backup finished" are one job
            last = time_of(finding)
            assert last is not None
            near = [k for k in kept if k.service == finding.service and (t := time_of(k)) is not None and abs((t - last).total_seconds()) < 3_600]  # fmt: skip
            if near:
                near[0].anomaly_reasons.append(f"nor did {finding.message.removesuffix(' did not come any more')}")  # fmt: skip
            else:
                kept.append(finding)
        return kept[:3]

    def _silent(self) -> list[LogEntry]:
        """Nothing at all, in hours in which there were lines on all the other days."""
        begin, end = min(self.lines), max(self.lines)
        if end - begin < 3 * 1_440:
            return []
        at = np.array(sorted(self.lines))
        gaps = np.diff(at) - 1
        order = np.argsort(-gaps)
        longest, second = int(gaps[order[0]]), int(gaps[order[1]])
        if longest < SILENT_MINUTES or longest < 3 * second:
            return []
        first = int(at[order[0]]) + 1
        shifts = [d * 1_440 for d in range(-31, 32) if d and begin <= first + d * 1_440 and first + longest + d * 1_440 <= end]  # fmt: skip
        other = [sum(self.lines.get(m + s, 0) for m in range(first, first + longest)) for s in shifts]  # fmt: skip
        if len(other) < 2 or min(other) < 20:
            return []
        usual = sorted(other)[len(other) // 2]
        since, until = 60.0 * first, 60.0 * (first + longest)
        why = [f"stopped: on other days about {usual:,} lines came in these hours"]
        return [self._finding("", since, f"No line from {self._clock(since)} to {self._clock(until)}", why, 0, since, until, "silent")]  # fmt: skip

    def _repeats(self) -> list[LogEntry]:
        """A warning that nobody saw for a long time, and then it comes again and again."""
        out = []
        start, length = self.first / 60, (self.last - self.first) / 60
        if sum(self.lines.values()) < 2_000:
            return []
        for (who, kind), (message, minutes) in self.warned.items():
            first = min(minutes)
            if first - start < max(KNOWN_FOR / 60, 0.2 * length):
                continue
            most = max(sum(minutes.get(m + i, 0) for i in range(10)) for m in minutes)
            if most < NEW_WARNINGS:
                continue
            n, last = sum(minutes.values()), max(minutes)
            why = [f"new: this warning did not come before {self._clock(60 * first)}", f"up to {most:,} times in ten minutes"]  # fmt: skip
            out.append((n, self._finding(who, 60 * first, message, why, n, 60 * first, 60 * last + 59, f"new {kind}")))  # fmt: skip
            out[-1][1].metadata[FACT]["lines"] = frozenset(self.repeated.get((who, kind), ()))
        out.sort(key=lambda x: -x[0])
        return [finding for _n, finding in out[:3]]

    def _failure_surges(self) -> list[LogEntry]:
        """Known warnings or errors suddenly becoming much more common, normalized by log volume."""
        out = []
        log_minutes = sorted(self.lines)
        log_prefix = [0, *accumulate(self.lines[m] for m in log_minutes)]
        for (who, kind), (message, minutes) in self.failed.items():
            if sum(minutes.values()) < 20:
                continue
            ordered = sorted(minutes)
            prefix = [0, *accumulate(minutes[m] for m in ordered)]
            for last in ordered:
                first = last - 4
                if first < self.first / 60 + 30:
                    continue
                before = prefix[bisect_left(ordered, first)]
                if not before:
                    continue  # new errors have their own detector
                count = sum(minutes.get(m, 0) for m in range(first, last + 1))
                if count < 20:
                    continue
                typical = log_prefix[bisect_left(log_minutes, first)]
                current = sum(self.lines.get(m, 0) for m in range(first, last + 1))
                expected = before * current / max(typical, 1)
                if count < 5 * max(expected, 1):
                    continue
                why = [
                    f"more: {count} occurrences in five minutes, normally about {expected:.1f} at this volume"
                ]
                out.append(
                    self._finding(
                        who,
                        60 * first,
                        message,
                        why,
                        count,
                        60 * first,
                        60 * last + 59,
                        f"surge {kind}",
                    )
                )
                break
        return out[:10]

    def _starts_again(self) -> list[LogEntry]:
        """A program that dies right after its start may never write an error."""
        out = []
        for (who, kind), (message, minutes) in self.begun.items():
            total = sum(minutes.values())
            crowd = {m for m in minutes if sum(minutes.get(m + i, 0) for i in range(10)) >= shifts.STARTS}  # fmt: skip
            if not crowd:
                continue
            times: list[list[int]] = []
            for m in sorted(m for m in minutes if any(b <= m < b + 10 for b in crowd)):
                if times and m - times[-1][-1] <= 10:
                    times[-1].append(m)
                else:
                    times.append([m])
            longest = max(times, key=lambda t: sum(minutes[m] for m in t))
            n, begin, end = sum(minutes[m] for m in longest), longest[0], longest[-1]
            rest = (self.last - self.first) / 3_600 - (end - begin) / 60
            if rest < 1 or total - n > shifts.SELDOM * rest:
                continue
            why = [f"starts again and again from {self._clock(60 * begin)} to {self._clock(60 * end + 59)}"]  # fmt: skip
            out.append((n, self._finding(who, 60 * begin, message, why, n, 60 * begin, 60 * end + 59, f"starts {kind.partition(' ')[2]}")))  # fmt: skip
        out.sort(key=lambda x: -x[0])
        return [finding for _n, finding in out[:1]]  # it says several things when it starts

    def _not_there(self) -> list[LogEntry]:
        """An address that always worked, and then for a while did not once."""
        out = []
        for (who, address), minutes in self.answers.items():
            worked = sum(m[0] for m in minutes.values())
            failed = sum(m[1] for m in minutes.values())
            if worked < shifts.WORKED or failed < shifts.FAILED:
                continue
            best, run = (0, 0, 0), (0, 0, 0)
            for m in sorted(minutes):
                there, not_there = minutes[m]
                if there and not (not_there > 3 * there):  # the minute in which it began or ended
                    run = (0, 0, 0)
                elif not_there:
                    run = (run[0] + not_there, run[1] or m, m)
                    best = max(best, run)
            n, begin, end = best
            if n < 2 * shifts.FAILED or failed - n > 0.05 * worked:
                continue
            why = ["gone: this address always worked before", f"from {self._clock(60 * begin)} to {self._clock(60 * end + 59)}"]  # fmt: skip
            out.append((n, self._finding(who, 60 * begin, f"{self.asked[who, address]} is not found any more", why, n, 60 * begin, 60 * end + 59, f"gone {address}")))  # fmt: skip
        out.sort(key=lambda x: -x[0])
        return [finding for _n, finding in out[:3]]

    def _fewer(self) -> list[LogEntry]:
        slots: dict[int, int] = {}
        for minute, n in self.lines.items():
            slots[minute // 10] = slots.get(minute // 10, 0) + n
        out = []
        for first, last, now, usual in shifts.low_times(slots)[:3]:
            since, until = 600.0 * first, 600.0 * (last + 1)
            why = [f"fewer: about {now:,.0f} in ten minutes, usually {usual:,.0f} at this time"]
            out.append(self._finding("", since, f"Far fewer lines from {self._clock(since)} to {self._clock(until)}", why, 0, since, until - 1, "fewer"))  # fmt: skip
        return out

    def _attacks(self) -> list[LogEntry]:
        by: dict[str, list[tuple[int, int, str, dict[int, int]]]] = defaultdict(list)
        for (who, address), minutes in self.refused.items():
            if (most := max(minutes.values())) >= attacks.MANY:
                by[who].append((sum(minutes.values()), most, address, minutes))
        out = []
        for who, found in by.items():
            found.sort(key=lambda x: (-x[0], x[2]))
            total, most = sum(f[0] for f in found), max(f[1] for f in found)
            begin, end = min(min(f[3]) for f in found), max(max(f[3]) for f in found)
            source = f"one address, {found[0][2]}" if len(found) == 1 else f"{len(found):,} addresses, most from {found[0][2]}"  # fmt: skip
            out.append(self._finding(who, 60 * begin, f"{total:,} refused logins from {source}", [attacks.ADVICE, f"{most:,} of them within a minute"], total, 60 * begin, 60 * end + 59, "refused logins from one address"))  # fmt: skip
            out[-1].metadata[FACT]["lines"] = frozenset(
                i for f in found for i in self.refusals.get((who, f[2]), ())
            )
        return out

    def _clock(self, seconds: float) -> str:
        how = "%d %b %H:%M" if self.last - self.first > 86_400 else "%H:%M"
        return datetime.fromtimestamp(seconds, timezone.utc).strftime(how)


def _sum(into: dict[int, int], more: dict[int, int]) -> None:
    for k, n in more.items():
        into[k] = into.get(k, 0) + n


def _stamp(seconds: float) -> str:
    return f"{datetime.fromtimestamp(seconds, timezone.utc):%Y-%m-%d %H:%M:%S}"


def _quantile(steps: dict[int, int], share: float) -> float:
    rest = share * sum(steps.values())
    for step in sorted(steps):
        rest -= steps[step]
        if rest <= 0:
            return _seconds(step)
    return _seconds(max(steps))


def _slow_time(
    minutes: dict[int, dict[int, int]], total: int
) -> tuple[int, int, float, float, int] | None:
    """(first minute, last minute, middle then, middle else, how often again) of the slow time."""
    begin, end = min(minutes), max(minutes)
    span = end - begin + 1
    if span < SHORTEST:
        return None
    n = min(max(WINDOWS, span // FINER), total // IN_WINDOW, span)
    enough = IN_WINDOW // 2 if n <= WINDOWS else IN_WINDOW
    windows: list[dict[int, int]] = [{} for _ in range(n)]
    for minute, steps in minutes.items():
        _sum(windows[(minute - begin) * n // span], steps)
    middle, high = np.full(n, np.nan), np.full(n, np.nan)
    for i, w in enumerate(windows):
        if sum(w.values()) >= enough:
            middle[i], high[i] = _quantile(w, 0.5), _quantile(w, 0.95)
    if np.isnan(middle).all():
        return None
    usual, limit = float(np.nanmedian(middle)), float(np.nanmedian(high))
    slow = (middle > TIMES * usual) & (middle > OVER_HIGH * limit) & (middle - usual > 0.01)
    if not slow.any() or slow.sum() > MOST_SLOW * (~np.isnan(middle)).sum():
        return None
    runs, i = [], 0
    while i < n:
        if slow[i]:
            j = i
            while j + 1 < n and (slow[j + 1] or (j + 2 < n and slow[j + 2])):
                j += 1
            runs.append((i, j))
            i = j
        i += 1
    i, j = max(runs, key=lambda r: r[1] - r[0])
    # The windows are wide: which minutes were slow, also of the ones beside them?
    near = [
        m for m, steps in minutes.items()
        if i - 1 <= (m - begin) * n // span <= j + 1 and _quantile(steps, 0.5) > TIMES * usual
    ]  # fmt: skip
    if not near:
        return None
    then: dict[int, int] = {}
    for m in near:
        _sum(then, minutes[m])
    return min(near), max(near), _quantile(then, 0.5), usual, len(runs) - 1


def look_over(entries: Sequence[LogEntry], times: np.ndarray) -> list[LogEntry]:
    """``times``: seconds since 1970 of each line, NaN where it says none."""
    if len(entries) < 50 or np.isnan(times).mean() > 0.5:
        return []
    return Overall().read(entries, times).findings()


def lasted(finding: LogEntry) -> tuple[datetime | None, datetime | None]:
    """From when to when the lines of a finding came."""
    fact = finding.metadata[FACT]
    return time_of(LogEntry(timestamp=fact["first"])), time_of(LogEntry(timestamp=fact["last"]))


def covered(findings: Iterable[LogEntry | None]) -> set[int]:
    """The lines (their ``id``) that need not be told by themselves any more."""
    out: set[int] = set()
    for f in findings:
        if f is not None and FACT in f.metadata:
            out |= f.metadata[FACT].get("lines", frozenset())
    return out
