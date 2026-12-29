"""Regression tests for closing SQLite while a worker is using its connection."""

from __future__ import annotations

import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from loglens.infrastructure.metrics_store import MetricsStore


def test_close_waits_for_connection_setup(tmp_path, monkeypatch):
    store = MetricsStore(tmp_path / "metrics.db")
    entered, release, closing, closed = (threading.Event() for _ in range(4))
    original = store._db
    connections = []

    def paused_connect():
        entered.set()
        assert release.wait(10)
        db = original()
        connections.append(db)
        return db

    def close():
        closing.set()
        store.close()
        closed.set()

    monkeypatch.setattr(store, "_db", paused_connect)
    with ThreadPoolExecutor(2) as pool:
        writer = pool.submit(store.append, [("requests", {}, 1.0, 1.0)])
        try:
            assert entered.wait(5)
            closer = pool.submit(close)
            assert closing.wait(5)
            # The native connection has not been opened yet; close must wait
            # for the admitted operation rather than close an earlier snapshot.
            assert not closed.wait(0.15)
        finally:
            release.set()
        assert writer.result(timeout=10) == 1
        closer.result(timeout=10)
    assert len(connections) == 1
    with pytest.raises(sqlite3.ProgrammingError):
        connections[0].execute("SELECT 1")
    monkeypatch.setattr(store, "_db", original)
    assert store.stats()["samples"] == 1
    store.close()


@pytest.mark.parametrize("method", ["select", "series"])
def test_close_waits_for_active_reader(tmp_path, monkeypatch, method):
    store = MetricsStore(tmp_path / "metrics.db")
    store.append([("requests", {}, 1.0, 1.0)])
    entered, release, closing, closed = (threading.Event() for _ in range(4))
    original = store._matching

    def paused_matching(*args):
        result = original(*args)
        entered.set()
        assert release.wait(10)
        return result

    def close():
        closing.set()
        store.close()
        closed.set()

    monkeypatch.setattr(store, "_matching", paused_matching)
    with ThreadPoolExecutor(2) as pool:
        reader = pool.submit(getattr(store, method), [], 0, 2)
        try:
            assert entered.wait(5)
            closer = pool.submit(close)
            assert closing.wait(5)
            assert not closed.wait(0.15)
        finally:
            release.set()
        assert len(reader.result(timeout=10)) == 1
        closer.result(timeout=10)
    assert store.stats()["samples"] == 1
    store.close()


def test_wal_reader_remains_independent_of_active_writer(tmp_path):
    store = MetricsStore(tmp_path / "metrics.db")
    store.append([("requests", {}, 1.0, 1.0)])
    entered, release = threading.Event(), threading.Event()

    def samples():
        entered.set()
        assert release.wait(10)
        yield "requests", {}, 2.0, 1.0

    with ThreadPoolExecutor(2) as pool:
        writer = pool.submit(store.append, samples())
        try:
            assert entered.wait(5)
            # WAL still allows a separate reader during an uncommitted write.
            reader = pool.submit(store.select, [], 0, 3)
            assert reader.result(timeout=5)[0][1] == [1.0]
        finally:
            release.set()
        assert writer.result(timeout=10) == 1
    assert store.select([], 0, 3)[0][1] == [1.0, 2.0]
    store.close()
