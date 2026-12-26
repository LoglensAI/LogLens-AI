"""Whole requests, jobs and blocks in a running stream.

Lines that belong together come far apart when many requests run at the same time, so a window of
the last lines only sees pieces of them. Here the steps of each session are kept until it is old,
and sessions are compared with all others of the last hours.
"""

from __future__ import annotations

import time
from collections import OrderedDict
from itertools import pairwise
from typing import TYPE_CHECKING

import numpy as np

from loglens.detection.outcome import Evidence, status_of
from loglens.detection.sequence import Limits, OddSession, odd_sessions, session_of
from loglens.domain.models import LogEntry

if TYPE_CHECKING:
    from loglens.detection.log_model import LogModel

MAX_SESSIONS, MAX_STEPS, MAX_TOTAL = 10_000, 200, 300_000
OVER = 20.0  # seconds without a line, and a request has ended
ENOUGH = 50  # sessions, before one can stand out
# In a finished log only the last sessions may still go on; in a stream every one may. So wait
# much longer before a missing step counts as missing. Lines of several machines reach a stream in
# any order, so the order of two steps says next to nothing.
LIVE = Limits(patience=99.0, stretch=3.0, min_rare=200, min_order=10_000)


class Session:
    __slots__ = (
        "key",
        "steps",
        "last",
        "entry",
        "told",
        "judged",
        "score",
        "kinds",
        "code",
        "counted",
    )

    def __init__(self, key: str, entry: LogEntry):
        self.key = key
        self.steps: list[tuple[int, str]] = []
        self.last = 0.0
        self.entry = entry  # the newest line, to show
        self.told = self.judged = False
        self.score = 0.0  # the most that one of its lines had by itself
        self.kinds: dict[str, float] = {}  # LEVEL|template -> when
        self.code = 0  # the last status that one of its lines told
        self.counted = False


class SessionWatch:
    def __init__(self, share: float = 0.1) -> None:
        self.share = share  # of the time of one processor core
        self.open: OrderedDict[str, Session] = OrderedDict()
        self.lines = self.keyed = self.kept = 0
        self._next, self._looked, self._fresh, self._rest = 0.0, 0.0, 0, 0
        self.ends = Evidence()  # how the requests ended, and with which messages
        self.news = 0  # requests counted since somebody asked

    def skips(self) -> bool:
        """Most programs write no ids. Then one line in a hundred is enough to see when they do.
        Others write one line for each id. Then there is nothing to compare; look again later."""
        if self._rest:
            self._rest -= 1
            self.lines += 1
            return True
        if self.lines < 2_000 or not self.lines % 100:
            return False
        if self.keyed * 20 < self.lines:
            self.lines += 1
            return True
        if len(self.open) >= 2_000 and self.kept < 1.2 * len(self.open):
            self.open.clear()
            self.kept, self._rest = 0, 50_000
        return False

    def add(self, entry: LogEntry, step: str, now: float, score: float = 0.0) -> None:
        self.lines += 1
        key = session_of(entry)
        if key is None:
            return
        self.keyed += 1
        self._fresh += 1
        session = self.open.get(key)
        if session is None:
            session = self.open[key] = Session(key, entry)
        else:
            self.open.move_to_end(key)
        if len(session.kinds) < MAX_STEPS:
            session.kinds.setdefault(f"{entry.level.upper()}|{step}", now)
        if (code := status_of(entry)) is not None:
            session.code = code
        if len(session.steps) < MAX_STEPS:
            if key.lower() in step:  # an id of letters only looks like a word
                step = step.replace(key.lower(), "<id>")
            session.steps.append((self.lines, step))
            self.kept += 1
        session.last, session.entry, session.score = now, entry, max(session.score, score)
        while len(self.open) > MAX_SESSIONS or self.kept > MAX_TOTAL:
            _key, old = self.open.popitem(last=False)
            self.kept -= len(old.steps)
            self._count(old)

    def _count(self, session: Session) -> None:
        if session.counted:
            return
        session.counted = True
        if session.code >= 500 or 200 <= session.code < 400:
            self.ends.note(session.kinds, session.code >= 500)
            self.news += 1

    def finish(self, now: float) -> bool:
        """Counts the requests that are over. True if there is something new to learn from."""
        for session in self.open.values():
            if now - session.last < OVER:
                break  # the rest is newer
            self._count(session)
        if self.news < 20 and not (self.news and self.ends.requests < 50):
            return False
        self.news = 0
        self.ends.fade()
        return True

    @property
    def useful(self) -> bool:
        """Are the lines of this program about sessions, with more than one line for each?"""
        n = len(self.open)
        return n >= ENOUGH and self.kept >= 2 * n and self.keyed >= 0.5 * self.lines

    def due(self, now: float) -> bool:
        if self._fresh < 100 or now < self._next or not self.useful:
            return False
        return self._fresh * 50 >= self.kept or now - self._looked >= 60

    def look(self, now: float) -> list[tuple[OddSession, Session]]:
        """Sessions that did not go like the others and were not told yet."""
        started = time.perf_counter()
        self._fresh, self._looked = 0, now
        found, _note, _varied = odd_sessions(
            {k: s.steps for k, s in self.open.items()}, 0, self.lines, LIVE
        )
        out = []
        for one in found:
            session = self.open[one.key]
            if not session.told:
                session.told = True
                out.append((one, session))
        self._next = now + max(5.0, (time.perf_counter() - started) / self.share)
        return out

    def ask(self, model: LogModel) -> list[tuple[float, Session]]:
        """What a trained model says about the sessions that are over."""
        self._fresh = 0
        gaps = [b[0] - a[0] for s in self.open.values() for a, b in pairwise(s.steps)]
        wait = 3 * int(np.percentile(gaps, 99)) if gaps else 0
        over = [
            s for s in self.open.values() if not s.judged and self.lines - s.steps[-1][0] > wait
        ]
        if not over:
            return []
        for s in over:
            s.judged = True
        sure = model.judge_sessions([[t for _i, t in s.steps] for s in over], [s.score for s in over])  # fmt: skip
        found = [(p, s) for p, s in zip(sure.tolist(), over, strict=True) if p >= model.info.threshold]  # fmt: skip
        for _p, s in found:
            s.told = True
        return found
