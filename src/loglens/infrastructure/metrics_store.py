"""Metric samples in one SQLite file.

Several programs on one computer may write at the same time (WAL). A series is a metric name
with its labels; samples are (milliseconds, value).
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
import weakref
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path

from loglens import _vault
from loglens.domain.pattern import Pattern, compile_text

Labels = dict[str, str]
Sample = tuple[str, Labels, float, float]  # name, labels, seconds, value
Matcher = tuple[str, str, str]  # label, one of = != =~ !~, value

_SCHEMA = """
CREATE TABLE IF NOT EXISTS series(id INTEGER PRIMARY KEY, name TEXT NOT NULL,
    labels TEXT NOT NULL, UNIQUE(name, labels));
CREATE TABLE IF NOT EXISTS samples(series INTEGER NOT NULL, ts INTEGER NOT NULL,
    value REAL, PRIMARY KEY(series, ts)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS samples_ts ON samples(ts);
"""
MAX_SERIES = 200_000


class _Db(sqlite3.Connection):
    """One that can be known to its store without being kept alive by it."""

    __slots__ = ("__weakref__",)


def default_path() -> Path:
    named = os.environ.get("LOGLENS_METRICS_DB")
    return Path(named) if named else _vault.home() / "metrics.db"


class MetricsStore:
    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else default_path()
        _vault.private_dir(self.path.parent)
        self._local = threading.local()
        self._all: weakref.WeakSet[_Db] = weakref.WeakSet()  # of all threads
        self._ids: dict[tuple[str, str], int] = {}
        self._lock = threading.Lock()
        # A connection is leased for the entire SQL operation. Closing must
        # wait for both readers and writers, not merely for the write lock.
        self._lifecycle = threading.Condition()
        self._active = 0
        self._closing = False
        self.dropped = 0  # samples of new series after MAX_SERIES
        first = not self.path.exists()
        with self._connection() as db:
            db.executescript(_SCHEMA)
        if first and os.name != "nt":
            os.chmod(self.path, 0o600)

    def _db(self) -> sqlite3.Connection:
        db = getattr(self._local, "db", None)
        if db is None:
            db = sqlite3.connect(
                self.path, timeout=30, isolation_level=None, factory=_Db, check_same_thread=False
            )
            try:
                db.execute("PRAGMA journal_mode=WAL")
                db.execute("PRAGMA synchronous=FULL")
            except BaseException:
                db.close()
                raise
            with self._lifecycle:
                self._all.add(db)
            self._local.db = db
        return db

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        # Admit the operation before it opens or retrieves its connection.
        # The condition is not held during SQL, so WAL readers can still run
        # concurrently with a writer.
        with self._lifecycle:
            self._lifecycle.wait_for(lambda: not self._closing)
            self._active += 1
        try:
            yield self._db()
        finally:
            with self._lifecycle:
                self._active -= 1
                if not self._active:
                    self._lifecycle.notify_all()

    def close(self) -> None:
        """Drain active SQL, close all handles; a later operation may reopen."""
        with self._lifecycle:
            self._lifecycle.wait_for(lambda: not self._closing)
            self._closing = True
            try:
                self._lifecycle.wait_for(lambda: self._active == 0)
                for db in list(self._all):
                    db.close()
                self._all.clear()
                self._local = threading.local()
                self._ids.clear()
            finally:
                self._closing = False
                self._lifecycle.notify_all()

    # -- writing ---------------------------------------------------------------

    def append(self, samples: Iterable[Sample]) -> int:
        rows = []
        with self._connection() as db, self._lock:
            db.execute("BEGIN IMMEDIATE")
            try:
                for name, labels, when, value in samples:
                    if not 0 <= when < 1e11:  # also not a number
                        continue
                    key = (name, json.dumps(labels, sort_keys=True, ensure_ascii=False))
                    series = self._ids.get(key)
                    if series is None:
                        series = self._series(db, key)
                        if series is None:
                            self.dropped += 1
                            continue
                        self._ids[key] = series
                    rows.append((series, int(when * 1000), float(value)))
                db.executemany("INSERT OR REPLACE INTO samples VALUES (?, ?, ?)", rows)
                db.execute("COMMIT")
            except BaseException:
                if db.in_transaction:  # when the disk is full, SQLite has done it already
                    db.execute("ROLLBACK")
                self._ids.clear()
                raise
        return len(rows)

    def _series(self, db: sqlite3.Connection, key: tuple[str, str]) -> int | None:
        row = db.execute("SELECT id FROM series WHERE name = ? AND labels = ?", key).fetchone()
        if row:
            return row[0]
        if db.execute("SELECT count(*) FROM series").fetchone()[0] >= MAX_SERIES:
            return None
        return db.execute("INSERT INTO series(name, labels) VALUES (?, ?)", key).lastrowid

    def purge(self, days: float) -> int:
        """Delete samples older than this, and series without samples."""
        cut = int((time.time() - days * 86_400) * 1000)
        with self._connection() as db, self._lock:
            gone = db.execute("DELETE FROM samples WHERE ts < ?", (cut,)).rowcount
            if gone:
                db.execute(
                    "DELETE FROM series WHERE id NOT IN (SELECT DISTINCT series FROM samples)"
                )
                self._ids.clear()
        return gone

    # -- reading ---------------------------------------------------------------

    def _matching(
        self, db: sqlite3.Connection, matchers: list[Matcher]
    ) -> list[tuple[int, Labels]]:
        name = next((v for label, op, v in matchers if label == "__name__" and op == "="), None)
        rows = (
            db.execute("SELECT id, name, labels FROM series WHERE name = ?", (name,))
            if name is not None
            else db.execute("SELECT id, name, labels FROM series")
        )
        tests = [
            (label, op, compile_text(value) if op in ("=~", "!~") else value)
            for label, op, value in matchers
        ]
        found = []
        for series, metric, text in rows:
            labels = {"__name__": metric, **json.loads(text)}
            if all(_fits(labels.get(label, ""), op, want) for label, op, want in tests):
                found.append((series, labels))
        return found

    def select(
        self, matchers: list[Matcher], start: float, end: float
    ) -> list[tuple[Labels, list[float], list[float]]]:
        """(labels, times in seconds, values) of each series with samples in the interval."""
        out = []
        with self._connection() as db:
            for series, labels in self._matching(db, matchers):
                rows = db.execute(
                    "SELECT ts, value FROM samples WHERE series = ? AND ts BETWEEN ? AND ? ORDER BY ts",
                    (series, int(start * 1000), int(end * 1000)),
                ).fetchall()  # fmt: skip
                if rows:
                    values = [float("nan") if v is None else v for _t, v in rows]
                    out.append((labels, [t / 1000 for t, _v in rows], values))
        return out

    def series(self, matchers: list[Matcher], start: float = 0, end: float = 1e11) -> list[Labels]:
        seen = "SELECT 1 FROM samples WHERE series = ? AND ts BETWEEN ? AND ? LIMIT 1"
        span = (int(start * 1000), int(end * 1000))
        with self._connection() as db:
            return [
                labels
                for series, labels in self._matching(db, matchers)
                if db.execute(seen, (series, *span)).fetchone()
            ]

    def oldest(self) -> float | None:
        """The time of the oldest sample."""
        with self._connection() as db:
            row = db.execute("SELECT min(ts) FROM samples").fetchone()
            return row[0] / 1000 if row and row[0] is not None else None

    def stats(self) -> dict[str, float]:
        with self._connection() as db:
            return {
                "series": db.execute("SELECT count(*) FROM series").fetchone()[0],
                "samples": db.execute("SELECT count(*) FROM samples").fetchone()[0],
                "bytes": self.path.stat().st_size,
            }


def _fits(value: str, op: str, want: str | Pattern) -> bool:
    if op == "=":
        return value == want
    if op == "!=":
        return value != want
    assert isinstance(want, Pattern)
    return want.fullmatch(value) == (op == "=~")
