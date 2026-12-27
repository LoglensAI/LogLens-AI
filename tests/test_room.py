"""A full disk: nothing that was said to be kept is lost, and problems are still told."""

import errno
import json
import shutil
import sqlite3
import threading
import time
import urllib.error
import urllib.request

import pytest

from loglens.application.collector import Collector, NotKept, make_server
from loglens.application.room import Room, _size, reason
from loglens.infrastructure.log_store import LogStore
from loglens.infrastructure.metrics_store import MetricsStore

FULL = OSError(errno.ENOSPC, "No space left on device")


@pytest.fixture
def server(tmp_path, monkeypatch):
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path))
    said, told = [], []
    logs = LogStore()
    c = Collector(
        MetricsStore(None), None, logs, lambda app, a: told.append((app, a.message)),
        on_note=said.append,
    )  # fmt: skip
    c.room.alarm = said.append
    http = make_server(c, "127.0.0.1", 0)
    threading.Thread(target=http.serve_forever, daemon=True).start()
    yield c, logs, f"http://127.0.0.1:{http.server_address[1]}", said, told
    http.shutdown()
    http.server_close()


def ask(url, body=None):
    q = urllib.request.Request(url, body, {"Content-Type": "text/plain"} if body else {})
    try:
        with urllib.request.urlopen(q, timeout=10) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def look(c):
    while job := c._waiting.get(0.01):
        c.look(*job)


def test_a_full_disk(server, monkeypatch):
    c, logs, url, said, told = server
    line = b"ERROR payment failed: the bank does not answer"
    assert ask(f"{url}/v1/lines?app=shop", b"INFO order 1 saved")[0] == 200
    real = logs.append

    def full(*a):
        raise FULL

    monkeypatch.setattr(logs, "append", full)
    for _ in range(5):  # the sender tries again and again
        code, text = ask(f"{url}/v1/lines?app=shop", line)
        assert code == 503 and "the disk is full" in text
    look(c)
    assert told == [("shop", line.decode())], "it is told also now, but once"
    assert len(said) == 1 and "the disk is full" in said[0]
    assert ask(f"{url}/healthz")[0] == 200 and "can't keep" in ask(f"{url}/healthz")[1]
    assert ask(f"{url}/-/ready")[0] == 503
    monkeypatch.setattr(logs, "append", real)
    c.flush()
    assert "again" in said[-1] and ask(f"{url}/-/ready") == (200, "LogLens is healthy.\n")
    assert ask(f"{url}/v1/lines?app=shop", line)[0] == 200
    look(c)
    assert len(told) == 1
    assert [x.text for x in logs.search("", limit=9)] == ["INFO order 1 saved", line.decode()]


def test_the_followers_of_files_wait_too(server, monkeypatch):
    c, logs, _url, _said, _told = server
    monkeypatch.setattr(logs, "append", lambda *a: (_ for _ in ()).throw(FULL))
    with pytest.raises(ConnectionError):  # a follower goes back to the last line that was kept
        c.followed("shop", [b"INFO a"], [time.time()])
    with pytest.raises(NotKept):
        c.lines("shop", [b"INFO a"], [time.time()])


def test_metrics_on_a_full_disk(server, monkeypatch):
    c, _logs, url, said, _told = server

    def full(_samples):
        raise sqlite3.OperationalError("database or disk is full")

    monkeypatch.setattr(c.store, "append", full)
    c.flush()
    body = json.dumps([{"name": "a", "value": 1}]).encode()
    assert ask(f"{url}/v1/samples?app=shop", body)[0] in (503, 200, 400)
    assert len([x for x in said if "full" in x]) == 1


def test_what_is_about_the_disk():
    assert reason(FULL) == "the disk is full"
    assert reason(RuntimeError("OSError: [Errno 28] No space left on device")) == "the disk is full"
    assert reason(OSError(errno.EROFS, "Read-only file system")) == "read-only file system"
    assert reason(ValueError("no")) == "" == reason(ConnectionResetError(errno.ECONNRESET, "x"))
    assert [_size(n) for n in (5, 1500, 24e6, 3.2e9)] == ["5 bytes", "1.5 KB", "24 MB", "3.2 GB"]


def test_little_room(tmp_path, monkeypatch):
    said = []
    room = Room(tmp_path, said.append, said.append)
    usage = lambda total, used: lambda _p: shutil._ntuple_diskusage(total, used, total - used)  # noqa: E731
    monkeypatch.setattr(shutil, "disk_usage", usage(1000, 500))
    assert room.free() == 500 and room.most(10_000) == 10_000 and not said
    monkeypatch.setattr(shutil, "disk_usage", usage(1000, 980))
    room.free()
    room.free()
    assert len(said) == 1 and "nearly full" in said[0]
    assert room.most(10_000) == 10_000, "others fill it: nothing is deleted for them"
    (tmp_path / "log-1.block").write_bytes(b"x" * 900)
    assert room.most(10_000) == 860, "its own logs fill it: the oldest go earlier"
    assert "deleted" in said[-1] and room.most(10_000) == 860 and len(said) == 2


def test_keys_and_tokens_are_packed_quickly():
    import random

    from loglens.infrastructure.log_block import pack, unpack

    r = random.Random(1)
    keys = bytes(r.choices(range(33, 126), k=400_000))
    plain = b"".join(b"INFO order %d saved\n" % i for i in range(30_000))
    for data in (keys, plain, b"", b"a"):
        assert unpack(pack(data)) == data
    assert (pack(keys)[:1], pack(plain)[:1]) == (b"z", b"x")
