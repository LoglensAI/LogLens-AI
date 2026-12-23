from __future__ import annotations

import logging
import os
import threading
from collections import deque
from collections.abc import Callable
from datetime import datetime, timezone

from loglens.application.live import LiveDetector
from loglens.domain.models import Anomaly, LogEntry
from loglens.domain.severity import canonical_level

logger = logging.getLogger("loglens.interface.handler")
MOST = 20_000  # records that may wait; more than that are counted and left out


class LogLensHandler(logging.Handler):
    """Finds unusual log lines of this program.

    With ``background=True`` a log call only puts its record into a list. A thread does the
    rest, so the program never waits for LogLens. ``on_lines`` gets every line in batches, as
    (seconds, text), and may raise OSError to get them again.
    """

    def __init__(
        self,
        on_anomaly: Callable[[Anomaly], None] | None = None,
        *,
        level: int = logging.NOTSET,
        detector: LiveDetector | None = None,
        background: bool = False,
        on_lines: Callable[[list[tuple[float, str]]], None] | None = None,
        **detector_kwargs,
    ):
        super().__init__(level)
        self.on_lines = on_lines
        self._waiting: deque[tuple[LogEntry, float, bool]] = deque()
        self._unsent: list[tuple[float, str]] = []
        self._wake, self._ended = threading.Event(), False
        self.dropped = 0
        self._one = threading.Lock()
        self._pid = 0  # of the process whose thread works; a fork does not take it along
        self._background = background
        self.on_anomaly = on_anomaly
        self.detector = detector or LiveDetector(**detector_kwargs)
        self._max_anomalies = 5000
        self.anomalies: list[Anomaly] = []
        self._lock = threading.Lock()  # detector isn't thread-safe
        self._reentry = threading.local()

    def _to_entry(self, record: logging.LogRecord) -> LogEntry:
        lvl = canonical_level(record.levelname)
        try:
            msg = record.getMessage()
        except Exception:
            # Bad %-format args in the log call; degrade to the raw template.
            logger.debug("record.getMessage() failed for %r", record.msg, exc_info=True)
            msg = str(record.msg)
        ts = datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat()
        return LogEntry(
            timestamp=ts,
            level=lvl,
            service=record.name or "unknown",
            message=msg,
            raw=msg,
            metadata={"logger": record.name, "pid": record.process},
        )

    def emit(self, record: logging.LogRecord) -> None:
        if getattr(self._reentry, "active", False):
            return
        self._reentry.active = True
        try:
            entry = self._to_entry(record)
            reported = getattr(record, "loglens_captured", False)
            if self._background and not self._ended:
                if self._pid != os.getpid():
                    self._begin()
                if len(self._waiting) >= MOST:
                    self.dropped += 1
                    return
                self._waiting.append((entry, record.created, reported))
                if record.levelno >= logging.ERROR:
                    self._wake.set()
                return
            with self._lock:
                hits = self.detector.feed_entry(entry)
            for a in hits:
                self._dispatch(a, record, tell=not (reported and a.entry is entry))
        except Exception:
            self.handleError(record)
        finally:
            self._reentry.active = False

    def _begin(self) -> None:
        self._pid = os.getpid()
        self._waiting, self._unsent = deque(), []
        self._lock, self._wake = threading.Lock(), threading.Event()
        self._one = threading.Lock()
        threading.Thread(target=self._work, daemon=True, name="loglens-look").start()

    def _work(self) -> None:
        self._reentry.active = True  # what LogLens itself logs in here is not looked at
        while not self._ended:
            self._wake.wait(0.5)
            self._wake.clear()
            self._drain()

    def _drain(self) -> None:
        with self._one:  # the thread, and the program when it ends
            self._drain_now()

    def _drain_now(self) -> None:
        lines = self._unsent
        with self._lock:
            while self._waiting:
                entry, when, reported = self._waiting.popleft()
                if self.on_lines is not None:
                    lines.append((when, f"{entry.level} {entry.service} {entry.message}"))
                try:
                    hits = self.detector.feed_entry(entry)
                except Exception:  # noqa: BLE001 — the next record may be fine
                    logger.debug("a record could not be looked at", exc_info=True)
                    continue
                for a in hits:
                    self._dispatch(a, None, tell=not (reported and a.entry is entry))
        if lines and self.on_lines is not None:
            self._unsent = []
            try:
                self.on_lines(lines)
            except OSError as exc:  # the server is away: try again with the next batch
                logger.debug("log lines wait: %s", exc)
                self.dropped += max(0, len(lines) - MOST)
                self._unsent = lines[-MOST:]

    def _dispatch(
        self, anomaly: Anomaly, record: logging.LogRecord | None, tell: bool = True
    ) -> None:
        self.anomalies.append(anomaly)
        if len(self.anomalies) > self._max_anomalies:
            del self.anomalies[: -self._max_anomalies]
        if self.on_anomaly is not None and tell:
            try:
                self.on_anomaly(anomaly)
            except Exception:
                if record is not None:
                    self.handleError(record)
                else:
                    # Flush path has no record to route through handleError.
                    logger.debug("on_anomaly callback failed during flush", exc_info=True)

    def flush(self) -> None:
        if getattr(self._reentry, "active", False):
            return
        self._reentry.active = True
        try:
            if self._pid == os.getpid():
                self._drain()
            with self._lock:
                hits = self.detector.flush()
            for a in hits:
                self._dispatch(a, None)
        finally:
            self._reentry.active = False

    def summary(self) -> dict:
        return {**self.detector.summary(), "dropped": self.dropped}

    def close(self) -> None:
        try:
            self.flush()
            self._ended = True
            self._wake.set()
        finally:
            super().close()
