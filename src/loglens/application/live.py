from __future__ import annotations

import logging
import time
from collections import OrderedDict, deque
from dataclasses import dataclass

from loglens.application.reporting import ask_about_anomalies, html_for_anomalies, rca_for_anomalies
from loglens.detection.detector import HARD_FLAG_SEVERITY, get_severity
from loglens.detection.parser import StreamParser
from loglens.detection.run import RunConfig, run
from loglens.detection.templates import template_key
from loglens.domain.models import Anomaly, LogEntry, _to_anomaly

logger = logging.getLogger("loglens.application.live")

MAX_KNOWN = 20_000  # kinds of lines that are remembered


@dataclass(slots=True)
class _Kind:
    """What is known about one kind of line (its text without numbers and names)."""

    count: int = 0
    in_window: int = 0
    usual: float = 0.0  # lines per window, on average
    told: float | None = None  # when it was last reported
    since: int = 0  # how often it came after that


class LiveDetector:
    """Finds what is unusual in a stream, and says it once.

    A problem that repeats is reported when it begins. While it goes on, it is counted, and
    reported again every ``remind`` seconds with that number. Ten thousand lines of one error
    are one alert, not ten thousand.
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
        remind: float = 300.0,
    ):
        self.window = window
        self.rescore_every = max(1, rescore_every)
        self.rescore_seconds = rescore_seconds
        self.min_window = min_window
        self.suppress_info = suppress_info
        self.config = config or RunConfig(mode=mode, sensitivity=sensitivity, threshold=threshold)
        self.remind = remind
        self._parser = StreamParser(fmt=fmt)
        self._kinds: OrderedDict[str, _Kind] = OrderedDict()
        self._news = False  # something came that the last look at the window did not know
        self.repeats = 0  # lines that were only counted
        self._win: deque[tuple[int, LogEntry, str]] = deque()
        self._reported: set[int] = set()
        self._seq = 0
        self._since = 0
        self._last = time.monotonic()
        # cumulative stream stats
        self._total = 0
        self._levels: dict[str, int] = {}
        self._hits = 0
        self._hit_levels: dict[str, int] = {}
        self._rescore_errors = 0
        self.anomalies: list[Anomaly] = []
        self.max_kept = 5000

    def feed(self, line: str) -> list[Anomaly]:
        e = self._parser.feed(line)
        return self.feed_entry(e) if e is not None else []

    def feed_entry(self, entry: LogEntry) -> list[Anomaly]:
        seq = self._seq
        self._seq += 1
        key = template_key(entry.message)
        kind = self._kinds.get(key)
        if kind is None:
            kind = self._kinds[key] = _Kind()
            self._news = True
            if len(self._kinds) > MAX_KNOWN:
                self._kinds.popitem(last=False)
        else:
            self._kinds.move_to_end(key)
        kind.count += 1
        kind.in_window += 1
        if kind.in_window == max(10, int(4 * kind.usual)):
            self._news = True  # many more than usual
        self._win.append((seq, entry, key))
        while len(self._win) > self.window:
            old_seq, _, old_key = self._win.popleft()
            self._reported.discard(old_seq)
            old = self._kinds.get(old_key)
            if old is not None:
                old.in_window -= 1
                old.usual += 0.02 * (old.in_window - old.usual)

        self._total += 1
        lvl = entry.level.upper()
        self._levels[lvl] = self._levels.get(lvl, 0) + 1

        out: list[Anomaly] = []

        sev = get_severity(entry.level)
        if sev <= 2:
            score = 1.0 if sev <= HARD_FLAG_SEVERITY else 0.95
            self._tell(out, entry, score, [f"level {lvl}"], seq, key)

        self._since += 1
        if self._due():
            out.extend(self._rescore())
        return out

    def idle(self) -> list[Anomaly]:
        """Call when the stream has gone quiet for a moment.

        The parser holds the newest line back until the next one arrives (so a
        stack trace's continuation lines can join it). On a live stream that
        hid the last line before a silence - typically the crash itself - until
        more output came or the stream ended. This releases it, and runs a
        rescore that is due by time.
        """
        tail = self._parser.flush()
        if tail is not None:
            return self.feed_entry(tail)
        if self._since and self._due():
            return self._rescore()
        return []

    def flush(self) -> list[Anomaly]:
        tail = self._parser.flush()
        out: list[Anomaly] = []
        if tail is not None:
            out.extend(self.feed_entry(tail))
        out.extend(self._rescore(force=True))
        return out

    def _due(self) -> bool:
        if len(self._win) < self.min_window:
            return False
        if self._since >= self.window // 2:  # every line is looked at together with others
            return True
        return self._news and (
            self._since >= self.rescore_every
            or (time.monotonic() - self._last) >= self.rescore_seconds
        )

    def _rescore(self, force: bool = False) -> list[Anomaly]:
        self._since = 0
        self._news = False
        self._last = time.monotonic()
        if not self._win or (not force and len(self._win) < self.min_window):
            return []
        seqs = [s for s, _, _ in self._win]
        entries = [e for _, e, _ in self._win]
        keys = [k for _, _, k in self._win]
        try:
            det = run(entries, self.config)
        except Exception as exc:
            self._rescore_errors += 1
            logger.debug("rescore failed (%s: %s)", type(exc).__name__, exc)
            return []
        new: list[Anomaly] = []
        for i in range(len(entries)):
            if not det.flagged[i] or seqs[i] in self._reported:
                continue
            if self.suppress_info and self._benign_info(entries[i]):
                self._reported.add(seqs[i])
                continue
            self._tell(new, entries[i], det.scores[i], det.reasons[i], seqs[i], keys[i])
        new.sort(key=lambda a: -a.score)
        return new

    _FAILURE_WORDS = (
        "error",
        "fail",
        "timeout",
        "refused",
        "crash",
        "panic",
        "oom",
        "kill",
        "exception",
        "denied",
        "unavailable",
        "corrupt",
        "fatal",
    )

    def _benign_info(self, e: LogEntry) -> bool:
        if get_severity(e.level) < 5:  # NOTICE and worse pass through
            return False
        low = e.message.lower()
        return not any(w in low for w in self._FAILURE_WORDS)

    def _tell(
        self, out: list[Anomaly], entry: LogEntry, score: float, reasons: list[str], seq: int, key: str
    ) -> None:  # fmt: skip
        self._reported.add(seq)
        kind, now = self._kinds.setdefault(key, _Kind()), time.monotonic()
        if kind.told is not None and now - kind.told < self.remind:
            kind.since += 1
            self.repeats += 1
            return
        if kind.since:
            reasons = [f"{kind.since:,} more times since the last alert", *reasons]
        kind.told, kind.since = now, 0
        a = _to_anomaly(entry, score, reasons, seq)
        self._mark(a)
        out.append(a)

    def _mark(self, a: Anomaly) -> None:
        self._hits += 1
        if len(self.anomalies) < self.max_kept:
            self.anomalies.append(a)
        lvl = a.level.upper()
        self._hit_levels[lvl] = self._hit_levels.get(lvl, 0) + 1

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
