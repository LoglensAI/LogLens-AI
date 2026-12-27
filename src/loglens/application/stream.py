"""Finds what is unusual in a fast stream of lines of one program: ``serve`` and ``agent``.

Every line belongs to a *form*: its text without the numbers. Tens of thousands of lines a second
are only a few hundred forms, so all lines are counted and only a few of each form are read. What
is worth an alert is decided in :mod:`loglens.detection.judge`, as for ``loglens watch``. The
closer look at a sample of the newest lines gets at most a fifth of one processor core.
"""

from __future__ import annotations

import math
import re
import time
from collections import Counter, OrderedDict, deque
from collections.abc import Callable
from typing import TYPE_CHECKING

from loglens.application import teaching
from loglens.application.explained import explain_alert, fold
from loglens.detection.forms import with_levels_as_letters
from loglens.detection.judge import Judge, Kind, base_score
from loglens.detection.normal import Normal
from loglens.detection.parser import LAYOUT_LINES, parse_line, sniff_format
from loglens.detection.run import RunConfig
from loglens.detection.taught import Taught
from loglens.detection.templates import template_key
from loglens.domain.invariants import candidate, invariant_issue
from loglens.domain.models import Anomaly, LogEntry

if TYPE_CHECKING:
    from loglens.detection.log_model import LogModel

_IDS = re.compile(rb"\d[\da-f-]*")  # numbers, dates and most of an id such as 7f3a-91bc
MAX_FORMS = 50_000
SAMPLE = 1_500  # lines of the closer look
ALIKE = 12  # of one form in the sample, per batch

ENOUGH = SAMPLE // 4  # lines that are worth a look even if all of them are of known kinds
ALL_SAMPLES, LEAST = 60_000, 200  # lines of all programs together, and of each
MOST_REFUSED = 2_000  # refused logins of one batch that are looked at one by one
AGAIN = 300.0  # seconds, for the few lines of a quiet program

_NO_MESSAGE = re.compile(
    rb"^(?:\d{4}-\S{5} \S{8,24} )?(?:trce|dbug|info|warn|fail|crit): [\w.+`]{1,200}\[\d{1,9}\]\s*$"
)
_OUR_ALERT = b'"reasons": ['


class Turns:
    """The closer looks of all programs together get a quarter of one processor core. With hundreds of
    programs each waits for its turn, and who has waited longest is next."""

    def __init__(self, share: float = 0.25) -> None:
        self._rest = 1 / share - 1
        self._free_at = 0.0
        self._waiting: OrderedDict[int, float] = OrderedDict()  # who -> when it asked last

    def mine(self, who: int) -> bool:
        now = time.monotonic()
        self._waiting[who] = now  # keeps its place
        while (first := next(iter(self._waiting))) != who and now - self._waiting[first] > 10:
            del self._waiting[first]  # it has nothing to look at any more
        return now >= self._free_at and first == who

    def done(self, who: int, took: float) -> None:
        self._waiting.pop(who, None)
        self._free_at = time.monotonic() + self._rest * took


class StreamWatch:
    def __init__(
        self, clock: Callable[[], float] = time.monotonic, deeper: bool = True,
        model: LogModel | None = None, normal: Normal | None = None,
        taught: Callable[[], Taught] | None = teaching.current, app: str = "",
        turns: Turns | None = None,
    ):  # fmt: skip
        self._turns, self._news = turns, False
        self._clock, self._deeper = clock, deeper
        self.judge = Judge(clock, model=model, normal=normal, taught=taught, app=app)
        self.judge.each_refused = False
        self._forms: OrderedDict[bytes, Kind] = OrderedDict()
        self._fmt: str | None = None
        self._layout: dict = {}
        self._first: list[str] | None = []  # the first lines, until the format is clear
        self._known = normal.layout if normal is not None else None
        self._remembers = normal is not None and bool(normal.kinds)
        self._sample: deque[tuple[LogEntry, Kind]] = deque(maxlen=SAMPLE)
        self._next_look, self._looked = 0.0, -math.inf
        self._fresh = 0
        self.total = 0

    def feed(self, blob: bytes) -> list[Anomaly]:
        """Lines, separated by line breaks."""
        if _OUR_ALERT in blob:
            # A program that prints the alerts it gets from LogLens: telling these again would
            # make more of them for ever.
            blob = b"\n".join(b"" if _OUR_ALERT in x and b'"score": ' in x else x for x in blob.split(b"\n"))  # fmt: skip
        lines = blob.split(b"\n")
        if self._first is not None:
            self._sniff(lines)
        if self._fmt == "DOTNET":  # the message is below the line with the level
            blob, lines = _with_messages(lines)
        traces: dict[int, str] = {}
        for one, (begin, end) in fold(blob, lines).items():  # one error, not sixty lines
            traces[one] = b"\n".join(lines[begin:end]).decode("utf-8", "replace")
            lines[begin:one] = [b""] * (one - begin)
            lines[one + 1 : end] = [b""] * (end - one - 1)
        if traces:
            blob = b"\n".join(lines)
        forms = _IDS.sub(b"0", with_levels_as_letters(blob)).split(b"\n")
        now, judge = self._clock(), self.judge
        out: list[Anomaly] = []
        # Values in an explicit invariant are significant even when the
        # canonical form strips every digit. Check *all* candidate records,
        # not merely the first ALIKE samples of a form.
        checked: dict[int, LogEntry] = {}
        for i, line in enumerate(lines):
            if candidate(line) and (entry := self._entry(line)) is not None:
                if issue := invariant_issue(entry.message):
                    forms[i] += b"\x01" + issue.encode("ascii")
                    checked[i] = entry
        places: dict[bytes, list[int]] = {}
        for i, form in enumerate(forms):
            at = places.get(form)
            if at is None:
                places[form] = [i]
            elif len(at) < ALIKE:
                at.append(i)
        read: dict[int, tuple[LogEntry, Kind]] = {}
        for form, n in Counter(forms).items():
            if not form.strip():
                continue
            kind = self._forms.get(form)
            for i in places[form]:
                e = checked.get(i) or self._entry(lines[i])
                if e is None:
                    continue
                if kind is None:
                    kind = judge.kind(e)
                    self._news |= not kind.count
                    self._forms[form] = kind
                    if len(self._forms) > MAX_FORMS:
                        self._forms.popitem(last=False)
                read[i] = (e, kind)
            if kind is None:
                continue
            self._forms.move_to_end(form)
            judge.count(kind, n, read[places[form][0]][0], now, out)
        self.total += len(lines)
        self._refused(lines, forms, read, now, out)
        for i in sorted(read):
            judge.measure(read[i][1], read[i][0], now, out)
        self._sessions(lines, forms, read, now)
        if self._deeper:
            newest = [read[i] for i in sorted(read)[-SAMPLE:]]
            self._sample.extend(newest)
            self._fresh += len(newest)
            self._look(now, out)
        judge.look_at_sessions(now, out)
        judge.tick(now, out)
        place = {id(e): i for i, (e, _k) in read.items()} if out else {}
        for a in out:
            i = place.get(id(a.entry), -1)
            explain_alert(a, traces[i] if i in traces else "")
        return out

    def _refused(
        self, lines: list[bytes], forms: list[bytes], read: dict[int, tuple[LogEntry, Kind]],
        now: float, out: list[Anomaly],
    ) -> None:  # fmt: skip
        """Refused logins are counted by address, so a sample of them is not enough."""
        which = {f for f in set(forms) if (kind := self._forms.get(f)) is not None and kind.refused}
        if not which:
            return
        left = MOST_REFUSED
        for i, form in enumerate(forms):
            if form in which and left:
                left -= 1
                e = read[i][0] if i in read else self._entry(lines[i])
                if e is not None:
                    self.judge.refuse(e, now, out)

    def keep(self, lines: int) -> None:
        """For the closer look, so many of the newest lines."""
        if self._sample.maxlen != lines:
            self._sample = deque(self._sample, maxlen=lines)

    def normal(self, name: str = "") -> Normal:
        out = Normal.of(self.judge, name)
        out.layout = self._layout if self._fmt == "GENERIC" else self._known
        return out

    def idle(self) -> list[Anomaly]:
        """Call this now and then when nothing comes."""
        out: list[Anomaly] = []
        now = self._clock()
        self._look(now, out)
        self.judge.look_at_sessions(now, out)
        self.judge.tick(now, out)
        return out

    def _sessions(
        self, lines: list[bytes], forms: list[bytes], read: dict[int, tuple[LogEntry, Kind]], now: float
    ) -> None:  # fmt: skip
        """A session needs all of its lines, not a sample of them."""
        watch = self.judge.sessions
        if watch is None:
            return
        for i, form in enumerate(forms):
            kind = self._forms.get(form)
            if kind is None:
                continue
            if watch.skips():
                continue
            e = read[i][0] if i in read else self._entry(lines[i])
            if e is not None:
                weight = base_score(kind.severity) if kind.severity <= 3 or kind.failing else 0.0
                watch.add(e, template_key(e.message), now, weight)

    def _sniff(self, lines: list[bytes]) -> None:
        """A program that says little shows its format only after a while."""
        assert self._first is not None
        before = self._fmt, self._layout
        self._first += [x.decode("utf-8", "replace") for x in lines[:200] if x.strip()]
        texts = self._first
        if not texts:
            return
        self._fmt, sure, self._layout = sniff_format(texts)
        if self._fmt == "GENERIC" and self._known is not None:
            self._layout = self._known  # as before the restart, or old kinds would look new
        elif self._remembers and self._layout.get("line"):
            self._fmt, sure, self._layout = sniff_format(texts, learn=False)
        if len(texts) >= LAYOUT_LINES:
            self._first = None
        if before[0] is not None and before != (self._fmt, self._layout):
            self._forms.clear()
            fmt, layout = self._fmt, self._layout
            self.judge.read_again(lambda raw: parse_line(raw, fmt, layout))

    def _entry(self, line: bytes) -> LogEntry | None:
        text = line[:20_000].decode("utf-8", "replace")
        return parse_line(text, self._fmt or "PLAINTEXT", self._layout) if text.strip() else None

    def _look(self, now: float, out: list[Anomaly]) -> None:
        if now < self._next_look or not self._fresh or len(self._sample) < 20:
            return
        few = self._fresh < 50  # a quiet program: look less often, and at less
        if few and now - self._looked < 15:
            return
        if not self._news and self._fresh < ENOUGH and now - self._looked < AGAIN:
            return  # more of the same
        if self._turns is not None and not self._turns.mine(id(self)):
            return
        self._news = False
        fresh, self._fresh, self._looked = min(self._fresh, len(self._sample)), 0, now
        started = time.perf_counter()
        newest = list(self._sample)[-300 if few else 0 :]
        self.judge.look(
            [e for e, _k in newest],
            [k for _e, k in newest],
            fresh,
            RunConfig(),
            now,
            out,
        )
        took = time.perf_counter() - started
        self._next_look = now + max(2.0, 4 * took)
        if self._turns is not None:
            self._turns.done(id(self), took)


def _with_messages(lines: list[bytes]) -> tuple[bytes, list[bytes]]:
    """ "info: Shop.Orders[0]" and below it "      Order 7 saved" are one line."""
    out = list(lines)
    for i in range(len(out) - 1):
        if _NO_MESSAGE.match(out[i]) and out[i + 1][:4] == b"    ":
            out[i], out[i + 1] = out[i].rstrip() + b" " + out[i + 1].strip(), b""
    return b"\n".join(out), out
