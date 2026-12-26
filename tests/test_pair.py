"""Two servers that keep the same."""

from __future__ import annotations

import json
import threading
import time

import pytest

from loglens import _net
from loglens.application import pair as pairs
from loglens.application.collector import Collector, make_server
from loglens.application.pair import Outbox, Pair, Record, unpacked
from loglens.domain.models import Anomaly
from loglens.infrastructure.log_store import LogStore
from loglens.infrastructure.metrics_store import MetricsStore
from loglens.interface.serve_cmd import _sender

TOKEN = "0123456789abcdef-token"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "home"))
    monkeypatch.setenv("LOGLENS_TOKEN", TOKEN)
    monkeypatch.setattr(pairs, "BEAT", 0.2)


class Server:
    """One of the two, in this process."""

    def __init__(self, folder, port=0):
        self.folder, self.told, self.notes = folder, [], []
        folder.mkdir(exist_ok=True)
        self.logs = LogStore(folder / "logs")
        self.store = MetricsStore(folder / "m.db")
        self.collector = Collector(
            self.store, logs=self.logs, on_anomaly=lambda app, a: self.told.append((app, a.message))
        )
        self.http = make_server(self.collector, "127.0.0.1", port, TOKEN)
        self.port = self.http.server_address[1]
        self.address = f"http://127.0.0.1:{self.port}"
        self.stop = threading.Event()
        self.threads = [
            threading.Thread(target=self.http.serve_forever, kwargs={"poll_interval": 0.05})
        ]
        self.pair = None
        self.threads[0].start()

    def join(self, address):
        self.pair = Pair(
            address, TOKEN, self.logs, self.store, self.notes.append, self.folder / "pair"
        )
        self.collector.pair = self.pair
        self.threads.append(threading.Thread(target=self.pair.run, args=(self.stop,)))
        self.threads[-1].start()
        return self

    def end(self):
        self.stop.set()
        self.http.shutdown()
        self.http.server_close()
        for t in self.threads:
            t.join(10)
        self.store.close()

    def lines(self):
        return {
            a: [x.text for x in self.logs.search("", a, limit=100_000)] for a in self.logs.apps()
        }


@pytest.fixture
def servers(tmp_path):
    made = []

    def make(name, port=0):
        made.append(Server(tmp_path / name, port))
        return made[-1]

    yield make
    for s in made:
        if not s.stop.is_set():
            s.end()


def until(true, limit=20.0):
    end = time.monotonic() + limit
    while not true():
        assert time.monotonic() < end, "it took too long"
        time.sleep(0.02)


def even(*both):
    until(lambda: all(s.pair.status()["answers"] and not s.pair.status()["behind_records"] and not s.pair.pieces_left for s in both))  # fmt: skip


def post(server, path, data):
    import urllib.request

    headers = {"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"}
    body = json.dumps(data).encode()
    request = urllib.request.Request(server.address + path, body, headers)
    with _net.urlopen(request, timeout=10) as answer:
        return answer.status


def two(servers):
    a, b = servers("a"), servers("b")
    a.join(b.address)
    b.join(a.address)
    even(a, b)
    return a, b


def test_what_one_takes_in_both_have(servers):
    a, b = two(servers)
    now = time.time()
    _sender(a.address)("shop", [b"INFO one", b"INFO two\nof two lines"], [now, now + 1])
    _sender(b.address)("shop", [b"INFO three"], [now + 2])
    post(b, "/v1/samples", {"samples": [["orders", {"job": "shop"}, now, 7]]})
    post(a, "/v1/events", {"app": "shop", "error": "ValueError: x", "trace": ""})
    b.collector.followed("file", [b"INFO from a file"], [now])
    even(a, b)
    want = {
        "shop": ["INFO one", "INFO two\nof two lines", "INFO three"],
        "file": ["INFO from a file"],
    }
    assert a.lines() == b.lines() == want
    for s in (a, b):
        ((labels, times, values),) = s.store.select([("__name__", "=", "orders")], now - 5, now + 5)
        assert values == [7.0] and labels["job"] == "shop" and abs(times[0] - now) < 0.01


def test_a_sender_hears_that_it_was_taken_when_both_have_it(servers):
    a, b = two(servers)
    for i in range(20):
        _sender(a.address)("shop", [b"INFO %d" % i], [time.time()])
        assert len(b.lines()["shop"]) == i + 1  # without waiting


def test_one_that_was_away_gets_what_it_missed(servers):
    a, b = two(servers)
    send = _sender(f"{b.address},{a.address}")
    send("shop", [b"INFO 0"], [time.time()])
    b.end()
    for i in range(1, 30):  # the sender goes on with the other one by itself
        send("shop", [b"INFO %d" % i], [time.time()])
    again = servers("b", b.port).join(a.address)
    even(a, again)
    assert a.lines() == again.lines() == {"shop": [f"INFO {i}" for i in range(30)]}


def test_a_new_server_gets_what_was_there_before_and_nothing_twice(servers):
    a = servers("a")
    now = time.time()
    _sender(a.address)(
        "old", [b"INFO before %d" % i for i in range(300)], [now - 900 + i for i in range(300)]
    )
    a.store.append(
        [("orders", {"job": "old"}, now - 40_000, 5.0), ("orders", {"job": "old"}, now, 6.0)]
    )
    b = servers("b")
    a.join(b.address)
    b.join(a.address)
    even(a, b)
    _sender(b.address)("old", [b"INFO after"], [now + 1])
    even(a, b)
    port = b.port
    b.end()  # with its disk
    _sender(a.address)("old", [b"INFO alone"], [now + 2])
    new = servers("new", port).join(a.address)
    even(a, new)
    assert a.lines() == new.lines() and len(a.lines()["old"]) == 302
    assert [v for _l, _t, v in new.store.select([("__name__", "=", "orders")], 0, now + 9)] == [
        [5.0, 6.0]
    ]


def test_the_wrong_token_and_itself_are_said(servers):
    a, b = servers("a"), servers("b")
    b.join(a.address)
    a.join(a.address)
    until(lambda: a.pair.trouble)
    assert "this server itself" in a.pair.trouble
    b.pair.token = "another-token-of-16"
    until(lambda: b.pair.trouble)
    assert "LOGLENS_TOKEN" in b.pair.trouble


class Clock:
    now = 1_000.0

    def __call__(self):
        return self.now


def lonely(tmp_path, my_id, peer_id="m" * 16):
    folder = tmp_path / my_id[:3]
    folder.mkdir()
    state = {
        "id": my_id,
        "sent": 0,
        "plan": [],
        "done": 0,
        "plan_id": "",
        "peer": peer_id,
        "mark": 0,
    }
    (folder / "state.json").write_text(json.dumps(state))
    clock = Clock()
    store = MetricsStore(tmp_path / f"{my_id[:3]}.db")
    return Pair("http://127.0.0.1:9", "", None, store, lambda _t: None, folder, clock=clock), clock


def test_only_one_tells_and_the_other_steps_in(tmp_path):
    first, _clock = lonely(tmp_path, "a" * 16)
    said = []
    first.tell(lambda: said.append(1))
    assert said == [1]  # the smaller number tells at once

    second, clock = lonely(tmp_path, "z" * 16)
    second.keep({"path": "nothing"}, b"")
    second.tell(lambda: said.append(2))
    clock.now += 12
    second.last_ok = clock.now
    second.tick()
    assert len(second._held) == 1  # the other one does not have all of it yet
    second.sent = 1
    second.tick()
    assert said == [1] and not second._held  # it was alive after that: it has told it

    away = []
    second.on_away = away.append
    clock.now += 25
    second.tell(lambda: said.append(3))
    second.tick()
    assert said == [1] and not away
    clock.now += 6
    second.tick()  # 31 seconds without an answer: what was held back is told now
    assert said == [1, 3] and len(away) == 1
    second.tell(lambda: said.append(4))
    assert said == [1, 3, 4]


def test_old_copies_are_kept_but_not_told_again(servers):
    a = servers("a").join("http://127.0.0.1:9")
    a.pair.is_away = True
    line = pairs.pack_lines([b"ERROR no price"], [time.time() - 900])
    head = {"path": "lines", "app": "shop", "n": 1}
    a.collector.apply(Record(1, time.time() - 900, head, line), lambda r: None)
    assert a.lines() == {"shop": ["ERROR no price"]} and a.collector._waiting.empty()
    a.collector.apply(Record(2, time.time(), head, line), lambda r: None)
    assert not a.collector._waiting.empty()


def test_the_outbox_survives_a_crash_and_damage(tmp_path, monkeypatch):
    monkeypatch.setattr(pairs, "SEGMENT", 2_000)
    box = Outbox(tmp_path / "o", 1 << 30)
    for i in range(50):
        assert box.put({"path": "x", "i": i}, b"b" * 200) == i + 1
    files = box._files()
    assert len(files) > 5
    with open(files[-1], "ab") as fh:
        fh.write(b"half a record")
    again = Outbox(tmp_path / "o", 1 << 30)
    assert again.last == 50
    assert again.put({"path": "x"}, b"new") == 51
    assert [r.number for r in again.after(0, 1 << 30)] == list(range(1, 52))
    assert [r.number for r in again.after(44)] == [45, 46, 47, 48, 49, 50, 51]
    again.forget(40)
    assert len(again._files()) < len(files) and again.after(40)[0].number == 41
    assert b"bbbb" not in files[-1].read_bytes()  # encrypted


def test_a_full_outbox_drops_the_oldest_and_counts_them(tmp_path, monkeypatch):
    monkeypatch.setattr(pairs, "SEGMENT", 2_000)
    monkeypatch.setattr(pairs, "IN_MEMORY", 1_000)
    box = Outbox(tmp_path / "o", 10_000)
    for _ in range(200):
        box.put({"path": "x"}, b"b" * 300)
    assert box.bytes < 14_000 and box.lost > 100
    left = box.after(0, 1 << 30)
    assert left[0].number == box.lost + 1 and left[-1].number == 200


@pytest.mark.parametrize(
    "data", [b"x", b"\0" * 24, Record(1, 5.0, {"path": "a"}, b"abc").packed()[:-1]]
)
def test_damaged_copies_are_refused(data):
    with pytest.raises(ValueError):
        list(unpacked(data))


def test_only_what_senders_may_do_can_be_copied(servers):
    a = servers("a").join("http://127.0.0.1:9")
    seen = []
    handler = a.http.RequestHandlerClass
    twin = object.__new__(handler)
    twin.collector = a.collector
    twin._again(Record(1, time.time(), {"path": "/v1/search"}, b""))
    twin._again(Record(2, time.time(), {"path": "/v1/lines", "query": "app=x"}, b"INFO a"))
    assert a.lines() == {"x": ["INFO a"]} and not seen


def test_the_name_of_the_other_one_in_kubernetes(monkeypatch):
    monkeypatch.setattr("socket.gethostname", lambda: "loglens-1")
    assert pairs.other_address("http://loglens-{other}.pair:9464") == "http://loglens-0.pair:9464"
    monkeypatch.setattr("socket.gethostname", lambda: "web")
    with pytest.raises(ValueError, match="host name"):
        pairs.other_address("http://loglens-{other}:9464")


def test_an_alert_of_a_follower_waits(servers):
    a, b = two(servers)
    first, second = sorted((a, b), key=lambda s: s.pair.id)
    for s in (first, second):
        s.collector._tell("shop", s.collector.app("shop")[1], [Anomaly("ERROR", 0.9, "x", "shop", ["new"])])  # fmt: skip
    assert first.told == [("shop", "x")] and second.told == []
