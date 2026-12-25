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
from loglens.detection.forms import with_levels_as_letters
from loglens.detection.judge import Judge, Kind, base_score
from loglens.detection.normal import Normal
from loglens.detection.parser import parse_line, sniff_format
from loglens.detection.run import RunConfig
from loglens.detection.taught import Taught
from loglens.detection.templates import template_key
from loglens.domain.models import Anomaly, LogEntry

if TYPE_CHECKING:
    from loglens.detection.log_model import LogModel

_IDS = re.compile(rb"\d[\da-f-]*")  # numbers, dates and most of an id such as 7f3a-91bc
MAX_FORMS = 50_000
SAMPLE = 1_500  # lines of the closer look
ALIKE = 12  # of one form in the sample, per batch

_OUR_ALERT = b'"reasons": ['


class StreamWatch:
    def __init__(
        self, clock: Callable[[], float] = time.monotonic, deeper: bool = True,
        model: LogModel | None = None, normal: Normal | None = None,
        taught: Callable[[], Taught] | None = teaching.current, app: str = "",
    ):  # fmt: skip
        self._clock, self._deeper = clock, deeper
        self.judge = Judge(clock, model=model, normal=normal, taught=taught, app=app)
        self._forms: OrderedDict[bytes, Kind] = OrderedDict()
        self._fmt: str | None = None
        self._layout: dict = {}
        self._known = normal.layout if normal is not None else None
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
        forms = _IDS.sub(b"0", with_levels_as_letters(blob)).split(b"\n")
        if self._fmt is None:
            self._sniff(lines)
        now, judge = self._clock(), self.judge
        out: list[Anomaly] = []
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
                e = self._entry(lines[i])
                if e is None:
                    continue
                if kind is None:
                    kind = judge.kind(e)
                    self._forms[form] = kind
                    if len(self._forms) > MAX_FORMS:
                        self._forms.popitem(last=False)
                read[i] = (e, kind)
            if kind is None:
                continue
            self._forms.move_to_end(form)
            judge.count(kind, n, read[places[form][0]][0], now, out)
        self.total += len(lines)
        for i in sorted(read):
            judge.measure(read[i][1], read[i][0], now, out)
        self._sessions(lines, forms, now)
        if self._deeper:
            newest = [read[i] for i in sorted(read)[-SAMPLE:]]
            self._sample.extend(newest)
            self._fresh += len(newest)
            self._look(now, out)
        judge.look_at_sessions(now, out)
        judge.tick(now, out)
        return out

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

    def _sessions(self, lines: list[bytes], forms: list[bytes], now: float) -> None:
        """A session needs all of its lines, not a sample of them."""
        watch = self.judge.sessions
        if watch is None:
            return
        for line, form in zip(lines, forms, strict=True):
            kind = self._forms.get(form)
            if kind is None:
                continue
            if watch.skips():
                continue
            e = self._entry(line)
            if e is not None:
                weight = base_score(kind.severity) if kind.severity <= 3 or kind.failing else 0.0
                watch.add(e, template_key(e.message), now, weight)

    def _sniff(self, lines: list[bytes]) -> None:
        texts = [x.decode("utf-8", "replace") for x in lines[:200] if x.strip()]
        self._fmt, sure, self._layout = sniff_format(texts) if texts else ("PLAINTEXT", 0.0, {})
        if self._fmt == "GENERIC" and self._known is not None:
            self._layout = self._known  # as before the restart, or old kinds would look new
        if len(texts) < 20 and sure < 0.8:
            self._forms.clear()  # too little to be sure; decided again with the next lines

    def _entry(self, line: bytes) -> LogEntry | None:
        text = line[:20_000].decode("utf-8", "replace")
        return parse_line(text, self._fmt or "PLAINTEXT", self._layout) if text.strip() else None

    def _look(self, now: float, out: list[Anomaly]) -> None:
        if now < self._next_look or not self._fresh or len(self._sample) < 20:
            return
        few = self._fresh < 50  # a quiet program: look less often, and at less
        if few and now - self._looked < 15:
            return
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
        self._next_look = now + max(2.0, 4 * (time.perf_counter() - started))
