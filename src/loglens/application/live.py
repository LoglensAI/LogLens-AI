"""Finds what is unusual in a stream of lines, one by one: ``loglens watch`` and the SDK."""

from __future__ import annotations

import logging
import time
from collections import deque
from collections.abc import Callable, Sequence
from typing import TYPE_CHECKING

from loglens.application import teaching
from loglens.application.explained import explain_alert
from loglens.application.models import Follower
from loglens.application.reporting import ask_about_anomalies, html_for_anomalies, rca_for_anomalies
from loglens.detection.detector import get_severity
from loglens.detection.joined import JOINED
from loglens.detection.judge import REMIND, Judge, Kind, base_score
from loglens.detection.normal import Normal
from loglens.detection.parser import StreamParser, parse_line
from loglens.detection.run import RunConfig
from loglens.detection.taught import Taught
from loglens.detection.templates import template_key
from loglens.domain.models import Anomaly, LogEntry

if TYPE_CHECKING:
    from loglens.detection.log_model import LogModel

logger = logging.getLogger("loglens.application.live")


class LiveDetector:
    """Finds what is unusual in a stream, and says it once.

    A problem that repeats is reported when it begins. While it goes on, it is counted, and
    reported again after five minutes, half an hour, three hours and a day (``remind``) with that
    number. Ten thousand lines of one error are one alert, not ten thousand.

    ``model``: a model from ``loglens train``, by name (then a new version or a rollback is taken
    without a restart) or as an object. ``normal``: what was usual before. ``taught``: gives what
    people said about kinds of messages (``loglens teach``); None to leave that out.
    """

    def __init__(
        self,
        window: int = 500,
        *,
        rescore_every: int = 50,
        rescore_seconds: float = 3.0,
        min_window: int = 10,
        mode: str = "fast",
        sensitivity: str = "normal",
        threshold: float | None = None,
        fmt: str | None = None,
        suppress_info: bool = True,
        config: RunConfig | None = None,
        remind: float | Sequence[float] = REMIND,
        model: LogModel | Follower | str | None = None,
        app: str = "",
        normal: Normal | None = None,
        clock: Callable[[], float] = time.monotonic,
        taught: Callable[[], Taught] | None = teaching.current,
    ):
        self.window = window
        self.rescore_every = max(1, rescore_every)
        self.rescore_seconds = rescore_seconds
        self.min_window = min_window
        self.suppress_info = suppress_info
        self.config = config or RunConfig(mode=mode, sensitivity=sensitivity, threshold=threshold)
        self.clock = clock
        waits = (remind,) if isinstance(remind, (int, float)) else tuple(remind)
        self.judge = Judge(clock, remind=waits, normal=normal, taught=taught, app=app)
        self._parser = StreamParser(fmt=fmt, learn_layout=True)
        if normal is not None:
            self._parser.layout = normal.layout
            self._parser.may_learn = not normal.kinds  # or all that is known would look new
        # A name follows the version in use; a model that is given stays as it is.
        self.app, self.models = app, None  # type: str, Follower | None
        if isinstance(model, str):
            self.models = Follower([model], by_name=False)
            self.models.check()
        elif isinstance(model, Follower):
            self.models = model
        else:
            self.judge.use(model)
        self._follow()
        self._win: deque[tuple[LogEntry, Kind]] = deque(maxlen=max(1, window))
        self._since = 0
        self._news = False
        self._last, self._took = clock(), 0.0
        self._total = 0
        self._levels: dict[str, int] = {}
        self._hits = 0
        self._hit_levels: dict[str, int] = {}
        self._rescore_errors = 0
        self.anomalies: list[Anomaly] = []
        self.max_kept = 5000

    @property
    def repeats(self) -> int:
        """Lines that were only counted, because their problem was told already."""
        return self.judge.repeats + self.judge.folded

    def compare_with(self, normal: Normal) -> None:
        """Take this as what is usual, as if it had been a moment ago."""
        self._parser.layout = normal.layout
        self.judge.learn(normal, same_moment=True)

    def normal(self, name: str = "") -> Normal:
        """What is usual, from all that was seen: to keep, and to compare with later."""
        out = Normal.of(self.judge, name)
        out.layout = self._parser.layout
        return out

    def _follow(self) -> None:
        if self.models is not None:
            model = self.models.get(self.app)
            if model is not self.judge.model:
                self.judge.use(model)

    def feed(self, line: str) -> list[Anomaly]:
        before = self._parser.layout
        e = self._parser.feed(line)
        if self._parser.layout is not before and self._parser.sticky != JOINED:
            self.judge.read_again(lambda raw: parse_line(raw, "GENERIC", self._parser.layout))
        return self.feed_entry(e) if e is not None else []

    def feed_entry(self, entry: LogEntry) -> list[Anomaly]:
        self._follow()
        self._total += 1
        lvl = entry.level.upper()
        self._levels[lvl] = self._levels.get(lvl, 0) + 1
        now, judge = self.clock(), self.judge
        out: list[Anomaly] = []
        template = template_key(entry.message)
        kind = judge.kind(entry, template)
        self._news |= not kind.count
        judge.count(kind, 1, entry, now, out)
        judge.measure(kind, entry, now, out)
        if judge.sessions is not None and not judge.sessions.skips():
            weight = base_score(kind.severity) if kind.severity <= 3 or kind.failing else 0.0
            judge.sessions.add(entry, template, now, weight)
        self._win.append((entry, kind))
        self._since += 1
        if self._due(now):
            self._rescore(now, out)
        judge.look_at_sessions(now, out)
        judge.tick(now, out)
        return self._told(out)

    def idle(self) -> list[Anomaly]:
        """Call when the stream has gone quiet for a moment.

        The parser holds the newest line back until the next one arrives (so a
        stack trace's continuation lines can join it). On a live stream that
        hid the last line before a silence - typically the crash itself - until
        more output came or the stream ended. This releases it, and runs a
        rescore that is due by time.
        """
        self._follow()
        out = self._held()
        now, more = self.clock(), []  # type: float, list[Anomaly]
        if self._since and self._due(now):
            self._rescore(now, more)
        self.judge.look_at_sessions(now, more)
        self.judge.tick(now, more)
        return out + self._told(more)

    def _held(self) -> list[Anomaly]:
        out: list[Anomaly] = []
        while (entry := self._parser.flush()) is not None:
            out += self.feed_entry(entry)
        return out

    def flush(self) -> list[Anomaly]:
        out = self._held()
        now, more = self.clock(), []  # type: float, list[Anomaly]
        self.judge.settle(now, more, force=True)
        if self._since:
            self._rescore(now, more)
        self.judge.look_at_sessions(now, more, force=True)
        return out + self._told(more)

    def _due(self, now: float) -> bool:
        if len(self._win) < self.min_window:
            return False
        if self._since >= self.window // 2:  # every line is looked at together with others
            return True
        if self._took > 0.1 and now - self._last < 20 * self._took:
            return False  # all lines are different: looking again and again takes too long
        return self._news and (
            self._since >= self.rescore_every or now - self._last >= self.rescore_seconds
        )

    def _rescore(self, now: float, out: list[Anomaly]) -> None:
        fresh, self._since, self._news, self._last = self._since, 0, False, now
        entries, began = [e for e, _k in self._win], time.perf_counter()
        try:
            self.judge.look(
                entries, [k for _e, k in self._win], min(fresh, len(entries)), self.config, now, out
            )
        except Exception as exc:  # noqa: BLE001 - one odd line must not end the watching
            self._rescore_errors += 1
            logger.debug("rescore failed (%s: %s)", type(exc).__name__, exc)
        self._took = time.perf_counter() - began

    def _told(self, found: list[Anomaly]) -> list[Anomaly]:
        for a in found:
            explain_alert(a)
            a.index = self._hits
            self._hits += 1
            if len(self.anomalies) < self.max_kept:
                self.anomalies.append(a)
            lvl = a.level.upper()
            self._hit_levels[lvl] = self._hit_levels.get(lvl, 0) + 1
        return found

    @property
    def total(self) -> int:
        return self._total

    @property
    def anomaly_count(self) -> int:
        return self._hits

    def incident(self) -> bool:
        if not self._total:
            return False
        severe = sum(c for lv, c in self._levels.items() if get_severity(lv) <= 3)
        return severe / self._total >= 0.30

    def summary(self) -> dict[str, object]:
        return {
            "entries": self._total,
            "anomalies": self._hits,
            "incident": self.incident(),
            "by_level": dict(self._hit_levels),
            "repeats": self.repeats,
            "rescore_errors": self._rescore_errors,
            "window": len(self._win),
        }

    def rca(self, *, source_name: str = "live watch", **kw):

        return rca_for_anomalies(self.anomalies, source_name=source_name, **kw)

    def ask(self, question: str, *, source_name: str = "live watch", **kw):

        return ask_about_anomalies(question, self.anomalies, source_name=source_name, **kw)

    def save_html(self, path: str, *, rca=None, source_name: str = "live watch") -> str:

        html = html_for_anomalies(
            self.anomalies, total_lines=self._total, source_name=source_name, rca=rca
        )
        with open(path, "w", encoding="utf-8") as f:
            f.write(html)
        return path
