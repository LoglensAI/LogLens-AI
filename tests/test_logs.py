"""Log lines: kept small, found again exactly, taken in from others, followed for months."""

from __future__ import annotations

import gzip
import json
import random
import re
import socket
import struct
import threading
import time
from urllib.parse import quote

import numpy as np
import pytest
from typer.testing import CliRunner

from loglens import _vault
from loglens.application import log_api
from loglens.application.collector import Collector, make_server
from loglens.application.followers import DockerFollower, FileFollower, Places
from loglens.application.helper import Helper
from loglens.application.stream import StreamWatch
from loglens.detection.snappy import unpack
from loglens.infrastructure import log_store
from loglens.infrastructure.log_block import Block, build, level_of, levels_of
from loglens.infrastructure.log_store import LogStore, Query
from loglens.infrastructure.metrics_store import MetricsStore
from loglens.interface import serve_cmd
from loglens.interface.cli import app
from tests.test_collector import TOKEN, ask

SEND = "only-for-sending-0123"


def some_lines(n: int, seed: int = 0) -> list[bytes]:
    """Lines as programs write them, with a few that nobody expects."""
    rng = random.Random(seed)
    odd = [b"", b" ", b"no digits", b"\xff\xfe broken \x80", "Zeile mit ä und 漢字 42".encode(), b"tab\tand 007",
           b"-5 +5 0005 1e10", b"9" * 40, b"trace <NUL> \\0", b"a=1,b=2,c=3", b"  at foo(bar.py:12)"]  # fmt: skip
    kinds = [
        lambda: b"2026-01-02 10:%02d:%02d INFO web GET /user/%d 200 in %d ms" % (rng.randrange(60), rng.randrange(60), rng.randrange(9999), rng.randrange(900)),
        lambda: b"ERROR db connection to 10.0.%d.%d:5432 refused" % (rng.randrange(256), rng.randrange(256)),
        lambda: b"WARN cache miss key=%016x" % rng.getrandbits(64),
        lambda: rng.choice(odd),
    ]  # fmt: skip
    return [rng.choices(kinds, (70, 10, 15, 5))[0]() for _ in range(n)]


def test_a_block_gives_back_every_line_and_finds_what_a_plain_search_finds():
    lines = some_lines(5_000)
    head, parts = build(b"\n".join(lines) + b"\n", np.arange(len(lines), dtype=np.int64))
    block = Block({**head, "parts": [len(p) for p in parts]}, parts.__getitem__)
    assert block.lines(np.arange(len(lines))) == lines
    assert sum(map(len, parts)) < 0.35 * sum(map(len, lines))
    for needle in (b"refused", b"10.0.7", b"0", b"2 in 4", b"ms", b" ", b"zz", b"GET /user/12", b"\xff", b"INFO", b"999"):  # fmt: skip
        assert np.flatnonzero(block.find(needle)).tolist() == [i for i, x in enumerate(lines) if needle in x]  # fmt: skip
    assert np.flatnonzero(block.find(b"error DB", True)).tolist() == [i for i, x in enumerate(lines) if b"error db" in x.lower()]  # fmt: skip


@pytest.mark.parametrize("sealed", [False, True], ids=["journal", "block"])
def test_searches_of_the_store(sealed, tmp_path):
    store, lines = LogStore(tmp_path), some_lines(3_000, 1)
    for at in range(0, 3_000, 500):
        store.append("shop", lines[at : at + 500], [1_000.0 + i for i in range(at, at + 500)])
    if sealed:
        store._full("shop", store._journals["shop"])
        assert store.seal() == 1
    store = LogStore(tmp_path)  # as another process sees it
    for q in ("refused", "level:error", "GET -200", '"ms"', r"/user\/\d+ 2/", "level:warn,error miss", "-e"):  # fmt: skip
        query = Query.parse(q)
        wanted = [x.decode("utf-8", "replace") for x in lines if query.on_line(x)]
        assert [x.text for x in store.search(q, "shop", limit=5_000)] == wanted, q
        assert sum(store.count(q, "shop").values()) == len(wanted)
    assert len(store.search("", "shop", since=1_100, until=1_199.5, limit=5_000)) == 100
    assert store.search("", "shop", limit=1)[0].time == 1_000 + 2_999


def test_nothing_of_a_line_can_be_read_on_the_disk(tmp_path):
    store = LogStore(tmp_path)
    store.append("shop", [b"card of Ada Lovelace declined"] * 50, 5.0)
    store._full("shop", store._journals["shop"])
    store.seal()
    store.append("shop", [b"Ada Lovelace again"], 6.0)
    for path in tmp_path.rglob("*"):
        if path.is_file():
            assert b"Lovelace" not in path.read_bytes()


def test_after_a_crash_only_the_cut_batch_is_missing(tmp_path):
    store = LogStore(tmp_path)
    for i in range(3):
        store.append("shop", [b"batch %d" % i], i + 1.0)
    journal = next(tmp_path.rglob("*.journal"))
    journal.write_bytes(journal.read_bytes()[:-7])
    store = LogStore(tmp_path)
    store.append("shop", [b"after"], 9.0)
    assert [x.text for x in LogStore(tmp_path).search("")] == ["batch 0", "batch 1", "after"]


def test_a_missing_key_never_costs_data(tmp_path, monkeypatch):
    monkeypatch.setenv("LOGLENS_KEY", "the first key, long enough")
    LogStore(tmp_path).append("shop", [b"important"], 1.0)
    monkeypatch.setenv("LOGLENS_KEY", "another key, long enough")
    store = LogStore(tmp_path)
    with pytest.raises(_vault.VaultError):
        store.append("shop", [b"more"], 2.0)
    monkeypatch.setenv("LOGLENS_KEY", "the first key, long enough")
    assert [x.text for x in LogStore(tmp_path).search("")] == ["important"]


def test_names_that_look_alike_do_not_mix(tmp_path):
    store, names = LogStore(tmp_path), ["a/b", "a_b", "App", "app", "../x", "ä", "x" * 200]
    for n in names:
        store.append(n, [n.encode()], 1.0)
    assert sorted(LogStore(tmp_path).apps()) == sorted(names)
    assert all([x.text for x in store.search("", n)] == [n] for n in names)
    assert all(p.resolve().is_relative_to(tmp_path) for p in tmp_path.rglob("*"))


def test_old_and_too_much_is_deleted(tmp_path, monkeypatch):
    monkeypatch.setattr(log_store, "BLOCK_LINES", 100)
    store, now = LogStore(tmp_path), time.time()
    for day in range(10, 0, -1):
        store.append("shop", some_lines(100, day), now - day * 86_400)
    assert store.seal() == 10
    assert store.purge(keep_days=5.5) == 5
    size = sum(p.stat().st_size for p in tmp_path.rglob("*.block"))
    store.purge(max_bytes=size // 2)
    left = [x.time for x in store.search("", limit=10_000)]
    assert left and min(left) > now - 4 * 86_400


def test_levels_line_by_line_and_all_at_once():
    lines = some_lines(2_000, 3) + [b"[error] x", b'{"level":"warn"}', b"E0102 x", b"errors=0 ok"]
    clean = [x for x in lines if b"\n" not in x]
    assert levels_of(b"\n".join(clean)) == [level_of(x) for x in clean]


# -- finding what is unusual in a stream --------------------------------------------


class Clock:
    now = 1_000_000.0

    def __call__(self) -> float:
        return self.now


def usual(n: int, at: int = 0) -> bytes:
    return b"\n".join(b"INFO web request %d done in %d ms" % (at + i, i % 9) for i in range(n))


def test_a_storm_is_one_alert_and_a_reminder_later():
    clock = Clock()
    watch, alerts = StreamWatch(clock), []
    for minute in range(120):
        clock.now += 60
        alerts += watch.feed(usual(100, minute * 100))
        if minute >= 60:
            alerts += watch.feed(b"\n".join([b"ERROR db connection %d refused" % minute] * 500))
    assert {a.level for a in alerts} == {"ERROR"}
    assert 2 <= len(alerts) <= 5
    assert "new kind of error" in alerts[0].reasons
    assert any("since the last alert" in r for a in alerts[1:] for r in a.reasons)


def test_quiet_streams_stay_quiet():
    clock = Clock()
    watch, alerts = StreamWatch(clock), []
    for minute in range(200):
        clock.now += 60
        alerts += watch.feed(usual(100 + minute % 30, minute * 200))
    assert alerts == []


def test_much_more_than_usual_is_told():
    clock = Clock()
    watch, alerts = StreamWatch(clock), []
    for minute in range(60):
        clock.now += 60
        text = (
            usual(100) + b"\n" + b"\n".join([b"WARN queue is slow"] * (2 if minute < 50 else 400))
        )
        alerts += watch.feed(text)
    assert any("more often than usual" in r for a in alerts for r in a.reasons)


def test_the_second_process_answers_as_the_first_and_survives_its_death():
    helper = Helper()
    try:
        levels, found = helper.look("shop", usual(50) + b"\nERROR db is down")
        assert sum(levels.values()) == 51 and found[0].message.endswith("db is down")
        helper._p.kill()
        helper._p.wait()
        assert helper.look("shop", usual(5))[0]
    finally:
        helper.close()


# -- other programs ------------------------------------------------------------------


@pytest.fixture
def server(tmp_path, monkeypatch):
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "state"))
    collector = Collector(MetricsStore(tmp_path / "m.db"), logs=LogStore())
    httpd = make_server(collector, "127.0.0.1", 0, TOKEN, send_token=SEND)
    stop = threading.Event()
    worker = threading.Thread(target=collector.work, args=(stop, False))
    worker.start()
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    httpd.collector = collector
    yield httpd
    stop.set()
    httpd.shutdown()
    httpd.server_close()
    worker.join()


def texts(server, q: str = "", name: str = "") -> list[str]:
    return [x.text for x in server.collector.logs.search(q, name or None, limit=1_000)]


def test_every_way_to_send_lines(server):
    js = {"Content_Type": "application/json"}
    sent = [
        ("/v1/lines?app=plain", b"one\r\ntwo\n", {}),
        ("/v1/lines?app=zip", gzip.compress(b"three"), {"Content_Encoding": "gzip"}),
        ("/v1/lines", b'{"service":"json","message":"four","level":"error"}\n{"app":"json","log":"five\\n"}', js),
        ("/_bulk", b'{"index":{"_index":"es"}}\n{"@timestamp":"2026-01-02T03:04:05Z","message":"six"}\n', js),
        ("/api/default/oo/_json", b'[{"_timestamp":1767323045000000,"log":"seven"}]', js),
        ("/loki/api/v1/push", b'{"streams":[{"stream":{"job":"loki"},"values":[["1767323045000000000","eight"]]}]}', js),
    ]  # fmt: skip
    for path, body, headers in sent:
        code, answer = ask(server, "POST", path, body, SEND, **headers)
        assert code in (200, 204), (path, answer)
    assert {a: texts(server, "", a) for a in server.collector.logs.apps()} == {
        "plain": ["one", "two"], "zip": ["three"], "json": ["ERROR four", "five"],
        "es": ["six"], "oo": ["seven"], "loki": ["eight"],
    }  # fmt: skip
    assert server.collector.logs.search("", "es")[0].time == 1767323045.0


def test_who_may_send_may_not_read(server):
    ask(server, "POST", "/v1/lines?app=a", b"secret", SEND)
    for path in ("/v1/search", "/v1/count", "/v1/apps", "/loki/api/v1/labels", "/metrics"):
        assert ask(server, "GET", path, token=SEND)[0] == 401
        assert ask(server, "GET", path, token="")[0] == 401
    assert ask(server, "GET", "/v1/search?q=secret")[0] == 200


@pytest.mark.parametrize("body", [b"{", b"[1", b"\xff\xfe", b'{"streams":5}', b"[" * 50_000, b'{"index":1}\n'])  # fmt: skip
def test_broken_bodies_are_the_senders_mistake(server, body):
    for path in ("/v1/lines", "/_bulk", "/loki/api/v1/push", "/api/a/b/_json"):
        code, _ = ask(server, "POST", path, body, SEND, Content_Type="application/json")
        assert code in (200, 204, 400), path
    assert ask(server, "GET", "/healthz")[0] == 200


def test_grafana_can_read_the_logs(server):

    now = time.time()
    server.collector.logs.append("shop", [b"INFO fine", b"ERROR bad 1", b"ERROR bad 2"], now - 5)
    get = lambda path: json.loads(ask(server, "GET", "/loki/api/v1/" + path)[1])  # noqa: E731
    assert get("label/app/values")["data"] == ["shop"]
    found = get("query_range?query=" + quote('{app=~"sh.*", level="error"} |= "bad" != "2"'))
    assert [v[1] for s in found["data"]["result"] for v in s["values"]] == ["ERROR bad 1"]
    counted = get(
        f"query_range?start={now - 60}&end={now}&step=60&query="
        + quote('sum by (level) (count_over_time({app="shop"}[1m]))')
    )["data"]["result"]
    by_level = {r["metric"]["level"]: sum(float(v) for _t, v in r["values"]) for r in counted}
    assert by_level == {"info": 1, "error": 2}
    code, answer = ask(server, "GET", "/loki/api/v1/query_range?query=" + quote('{app="x"} | json'))
    assert code == 400 and b"use |=" in answer
    for hard, code in (("(a+)+b", 200), ("(?=a)", 400), ("[", 400)):
        path = "/loki/api/v1/query_range?query=" + quote('{app="x"} |~ "' + hard + '"')
        assert ask(server, "GET", path)[0] == code


def test_unusual_lines_reach_the_channel(tmp_path):
    told = []
    collector = Collector(MetricsStore(tmp_path / "m.db"), on_anomaly=lambda n, a: told.append((n, a.message)))  # fmt: skip
    for i in range(20):
        collector.look("shop", usual(100, i * 100))
        collector.look("shop", b"ERROR payment gateway does not answer")
    assert [n for n, _ in told] == ["shop"]


def test_without_a_token_no_web_page_can_ask(tmp_path):
    httpd = make_server(Collector(MetricsStore(tmp_path / "m.db")), "127.0.0.1", 0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        assert ask(httpd, "GET", "/", token="")[0] == 200
        assert ask(httpd, "GET", "/", token="", Host="evil.example")[0] == 403
        assert ask(httpd, "POST", "/v1/lines", b"x", token="", Origin="https://evil.example")[0] == 403  # fmt: skip
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_lines_go_on_to_another_server(server, monkeypatch):
    monkeypatch.setenv("LOGLENS_SEND_TOKEN", SEND)
    url = f"http://127.0.0.1:{server.server_address[1]}"
    lines = [b"line %d" % i for i in range(12_000)]
    serve_cmd._sender(url)("far", lines, [float(i + 1) for i in range(12_000)])
    assert sum(server.collector.logs.count("", "far").values()) == 12_000
    monkeypatch.setenv("LOGLENS_SEND_TOKEN", "a wrong token, long enough")
    with pytest.raises(ConnectionError, match="refuses the token"):
        serve_cmd._sender(url)("far", [b"x"], [1.0])
    big = [b"x" * 3_000_000] * 3
    assert list(serve_cmd._portions(big)) == [(0, 1), (1, 2), (2, 3)]


# -- following ------------------------------------------------------------------------


class Sink:
    def __init__(self) -> None:
        self.got: list[tuple[str, bytes]] = []
        self.away = False

    def __call__(self, name, lines, times):
        if self.away:
            raise ConnectionError("away")
        self.got += [(name, line) for line in lines]


def follower(tmp_path, *patterns, **more) -> FileFollower:
    f = FileFollower(list(patterns), Places(tmp_path / "places.json"), **more)
    f._look_every = 0
    return f


def poll(f: FileFollower, sink: Sink) -> None:
    f._next_look = 0
    f.poll(sink)


def test_files_are_followed_over_rotation_and_restart(tmp_path):
    log, sink = tmp_path / "a.log", Sink()
    log.write_bytes(b"old\n")
    f = follower(tmp_path, f"shop={tmp_path}/*.log")
    poll(f, sink)
    with open(log, "ab") as fh:
        fh.write(b"one\ntw")
        fh.flush()
        poll(f, sink)
        fh.write(b"o\n")
        fh.flush()
        poll(f, sink)
        fh.write(b"last words")  # written after the last look, before the file is renamed
    log.rename(tmp_path / "a.log.1")
    log.write_bytes(b"three\n")
    poll(f, sink)
    poll(f, sink)
    (tmp_path / "new.log").write_bytes(b"four\n")
    poll(f, sink)
    f.places.save()
    with open(log, "ab") as fh:
        fh.write(b"while away\n")
    poll(follower(tmp_path, f"shop={tmp_path}/*.log"), sink)
    assert [x for _n, x in sink.got] == [b"one", b"two", b"last words", b"three", b"four", b"while away"]  # fmt: skip


def test_a_file_renamed_while_nobody_looked(tmp_path):
    log, sink = tmp_path / "a.log", Sink()
    log.write_bytes(b"1\n")
    f = follower(tmp_path, f"{log}", from_start=True)
    poll(f, sink)
    f.places.save()
    with open(log, "ab") as fh:
        fh.write(b"2\n3")
    log.rename(tmp_path / "a.log.1")
    log.write_bytes(b"4\n")
    sink.away = True
    again = follower(tmp_path, f"{log}")
    with pytest.raises(ConnectionError):
        poll(again, sink)
    sink.away = False
    poll(again, sink)
    poll(again, sink)
    assert [x for _n, x in sink.got] == [b"1", b"2", b"3", b"4"]


def test_lines_wait_until_the_receiver_is_back(tmp_path):
    (tmp_path / "a.log").write_bytes(b"1\n2\n")
    (tmp_path / "b.log").write_bytes(b"3\n")
    f, sink = follower(tmp_path, f"{tmp_path}/*.log", from_start=True), Sink()
    sink.away = True
    for _ in range(3):
        with pytest.raises(ConnectionError):
            poll(f, sink)
    sink.away = False
    poll(f, sink)
    poll(f, sink)
    assert sorted(sink.got) == [("a", b"1"), ("a", b"2"), ("b", b"3")]


def test_log_files_of_kubernetes(tmp_path):
    pod = tmp_path / "pods/default_shop-1_uid/web"
    pod.mkdir(parents=True)
    (pod / "0.log").write_bytes(
        b"2026-01-02T03:04:05.5Z stdout P half a \n2026-01-02T03:04:05.6Z stdout F line\n"
    )
    got = []
    f = follower(tmp_path, f"{tmp_path}/pods/*/*/*.log", from_start=True)
    f._look()
    f.poll(lambda *batch: got.append(batch))
    (name, lines, times) = got[0]
    assert (name, lines) == ("default/web", [b"half a line"])
    assert times == [pytest.approx(1767323045.6)]


def test_log_files_of_kubernetes_nodes_with_docker(tmp_path):
    (tmp_path / "docker").mkdir()
    (tmp_path / "docker/abc-json.log").write_bytes(
        b'{"log":"half a ","stream":"stdout","time":"2026-01-02T03:04:05.5Z"}\n'
        b'{"log":"line\\n","stream":"stdout","time":"2026-01-02T03:04:05.6Z"}\n'
        b"not json\n"
    )
    pod = tmp_path / "pods/default_shop-1_uid/web"
    pod.mkdir(parents=True)
    try:
        (pod / "0.log").symlink_to(tmp_path / "docker/abc-json.log")
    except OSError:
        pytest.skip("no links here")
    got = []
    f = follower(tmp_path, f"{tmp_path}/pods/*/*/*.log", from_start=True)
    # As on a node, where the lines are read as those of a pod.
    f._look()
    f.poll(lambda *batch: got.append(batch))
    (name, lines, times) = got[0]
    assert (name, lines) == ("default/web", [b"half a line", b"not json"])
    assert times[0] == pytest.approx(1767323045.6)


# -- commands --------------------------------------------------------------------------


def test_logs_command(tmp_path, monkeypatch):
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path))
    monkeypatch.delenv("LOGLENS_URL", raising=False)
    LogStore().append("shop", [b"INFO ok", b"ERROR no money"], time.time())
    run = lambda *a: CliRunner().invoke(app, ["logs", *a])  # noqa: E731
    assert "no money" in run("level:error").output and "INFO ok" not in run("level:error").output
    rows = [json.loads(x) for x in run("", "--json").output.splitlines()]
    assert [r["text"] for r in rows] == ["INFO ok", "ERROR no money"]
    assert run("--count", "money").output.strip().startswith("1")
    for words in (["-money"], ["--app", "shop", "-money"], ["-no money"], ["-/mon.y/", "-n5"]):
        assert "INFO ok" in run(*words).output and "money" not in run(*words[-2:]).output, words
    assert "INFO ok" not in run("-ok", "--level", "error").output
    assert run("level:loud").exit_code == 2
    assert run("nothing like it").exit_code == 1


def test_agent_service_files(tmp_path, monkeypatch):
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path))
    from loglens.interface import agent_cmd

    unit = agent_cmd._unit(["--log", "/var/log/my app/100%.log"])
    assert "NoNewPrivileges=true" in unit and "'/var/log/my app/100%%.log'" in unit
    assert "&lt;x&gt;" in agent_cmd._plist(["--log", "<x>"])
    assert CliRunner().invoke(app, ["agent", "status"]).exit_code == 1
    assert CliRunner().invoke(app, ["agent", "start", "--no-such-option"]).exit_code == 2


def test_no_module_of_the_current_folder_is_loaded(tmp_path, monkeypatch):
    import subprocess

    from loglens import _me

    (tmp_path / "json.py").write_text("raise SystemExit('planted')")
    done = subprocess.run(_me.command("version"), cwd=tmp_path, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


def test_every_kind_of_time():
    for value in (1767323045, "1767323045000", 1767323045000000, "1767323045000000000", "2026-01-02T03:04:05Z"):  # fmt: skip
        assert log_api.seconds(value, 0) == 1767323045
    assert log_api.seconds("soon", 7) == 7
    assert re.fullmatch(r"\d+(\.\d+)?", str(log_api.duration("1h30m")))


# -- inside a program ------------------------------------------------------------------


def test_the_sdk_needs_no_other_terminal(server, monkeypatch, tmp_path):
    import logging

    import loglens
    from loglens.infrastructure import alerts

    told = []
    monkeypatch.setattr(alerts, "_post_json", lambda url, data, *a, **k: told.append((url, data)))
    url = f"http://127.0.0.1:{server.server_address[1]}"
    m = loglens.init(
        "shop", url=url, token=SEND, dotenv="/none", rca=False, capture_crashes=False,
        alert_to=["https://hooks.slack.com/x", "telegram:1:a:77"],
    )  # fmt: skip
    log = logging.getLogger("shop.pay")
    log.setLevel(logging.INFO)
    try:
        for i in range(300):
            log.info("request %d done", i)
        log.error("payment gateway refused order 17")
    finally:
        m.stop()
    lines = texts(server, "", "shop")
    assert len(lines) == 301 and lines[-1] == "ERROR shop.pay payment gateway refused order 17"
    assert sorted({u.split("/")[2] for u, _ in told}) == ["api.telegram.org", "hooks.slack.com"]
    assert m.stats()["dropped"] == 0


def test_lines_of_a_program_wait_for_the_server():
    import logging

    from loglens.interface.handler import LogLensHandler

    got, away = [], [True]

    def send(lines):
        if away[0]:
            raise OSError("away")
        got.extend(lines)

    h = LogLensHandler(background=True, on_lines=send)
    for i in range(5):
        h.emit(logging.LogRecord("x", logging.INFO, "", 1, "line %d", (i,), None))
    h.flush()
    away[0] = False
    h.close()
    assert [t for _w, t in got] == [f"INFO x line {i}" for i in range(5)]


@pytest.mark.skipif(not hasattr(__import__("os"), "fork"), reason="needs fork")
def test_a_forked_worker_is_watched_too(server):
    import subprocess
    import sys

    code = f"""
import logging, os, loglens
m = loglens.init("forked", url="http://127.0.0.1:{server.server_address[1]}", token="{SEND}", dotenv="/none", alerters=[])
logging.getLogger("a").error("before")
if os.fork() == 0:
    logging.getLogger("a").error("in the child")
    m.stop()
    os._exit(0)
os.wait()
"""
    subprocess.run([sys.executable, "-W", "ignore", "-c", code], check=True, timeout=60)
    assert sorted(texts(server, "", "forked")) == ["ERROR a before", "ERROR a in the child"]


@pytest.mark.parametrize(
    ("where", "kind"),
    [("https://hooks.slack.com/x", "slack"), ("https://x.webhook.office.com/y", "teams"),
     ("https://discord.com/api/webhooks/1/x", "discord"), ("https://chat.googleapis.com/v1/x", "google-chat"),
     ("telegram:12:ab:-100", "telegram"), ("pagerduty:k", "pagerduty"), ("opsgenie:k", "opsgenie"),
     ("https://ops.example/slack.com", "webhook"), ("https://evilslack.com/x", "webhook")],
)  # fmt: skip
def test_a_channel_from_one_text(where, kind):
    from loglens.infrastructure.alerts import channel

    assert channel(where).name == kind


@pytest.mark.parametrize("where", ["", "slack", "telegram:x", "mailto:me@x", "ftp://x/y"])
def test_no_channel(where):
    from loglens.infrastructure.alerts import channel

    with pytest.raises(ValueError):
        channel(where)


def test_many_alike_records_are_read_as_one_by_one():
    stamps = [1767323045, 1767323045000, 1767323045000000, "2026-01-02T03:04:05Z", None, 5.5, 1767323045000000000]  # fmt: skip
    for one in stamps:
        for two in stamps:
            items = [{"_timestamp": one, "log": "a\n"}, {"_timestamp": two, "log": "ä \ud800"}]
            body = json.dumps(items).encode()
            wanted = [log_api.record(x, 7.0)[1:] for x in json.loads(body)]
            lines, times = log_api.json_records(body, "x", 7.0)["x"]
            assert list(zip(lines, times, strict=True)) == wanted


@pytest.mark.parametrize(
    "target", ["lines", "server", "query", "logql", "promql", "model", "block"]
)
def test_damaged_input_is_refused_and_never_breaks_anything(target, monkeypatch, tmp_path):
    import importlib.util
    from pathlib import Path

    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path))
    place = Path(__file__).parents[1] / "fuzz" / "fuzz_input.py"
    spec = importlib.util.spec_from_file_location("fuzz_input", place)
    fuzz = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fuzz)
    fuzz.plain(target, 30 if target == "lines" else 150, seed=7)


def test_searching_while_lines_come_in(tmp_path):
    store, stop, wrong = LogStore(tmp_path), threading.Event(), []

    def search():
        while not stop.is_set():
            try:
                store.search("level:error 7", "shop", limit=20)
                store.count("7", "shop")
            except Exception as exc:  # noqa: BLE001
                wrong.append(exc)
                return

    threads = [threading.Thread(target=search) for _ in range(3)]
    [t.start() for t in threads]
    for i in range(600):
        store.append("shop", [b"ERROR job %d" % i] * 20, float(i))
    stop.set()
    [t.join() for t in threads]
    assert not wrong
    assert sum(store.count("", "shop").values()) == 12_000


def _field(number: int, data: bytes | int | float) -> bytes:
    """One field of a protobuf message."""
    if isinstance(data, float):
        return bytes([number << 3 | 1]) + struct.pack("<d", data)
    if isinstance(data, int):
        out = [number << 3]
        while data > 127:
            out.append(data & 127 | 128)
            data >>= 7
        return bytes([*out, data])
    return bytes([number << 3 | 2, len(data) & 127 | 128, len(data) >> 7]) + data


def _packed(data: bytes) -> bytes:
    """Snappy without any saving: sizes, then the bytes as they are."""
    size = bytes([len(data) & 127 | 128, len(data) >> 7])
    return size + bytes([61 << 2]) + (len(data) - 1).to_bytes(2, "little") + data


def test_snappy():
    # "ab", then 8 bytes that begin 2 places back
    assert unpack(b"\x0a\x04ab" + bytes([(8 - 4) << 2 | 1, 2]), 99) == b"ab" * 5
    assert unpack(b"\x0a\x04ab" + bytes([(8 - 1) << 2 | 2, 2, 0]), 99) == b"ab" * 5
    assert unpack(_packed(b"x" * 300), 300) == b"x" * 300
    for bad in (b"", b"\xff", b"\x0a\x04ab", b"\x0a\x04ab" + bytes([17, 9]), _packed(b"x" * 300)):
        with pytest.raises(ValueError):
            unpack(bad, 299)


def test_what_promtail_and_prometheus_send(server):
    """Seen with Promtail 3.3.2 and Prometheus 3.1.0."""
    entry = _field(1, _field(1, 1767323045) + _field(2, 500_000_000)) + _field(2, b"one line")
    push = _field(1, _field(1, b'{app="shop", filename="/a"}') + _field(2, entry))
    form = {"Content_Type": "application/x-protobuf"}
    assert ask(server, "POST", "/loki/api/v1/push", _packed(push), SEND, **form)[0] == 204
    assert [(x.time, x.text) for x in server.collector.logs.search("", "shop")] == [(1767323045.5, "one line")]  # fmt: skip

    labels = b"".join(
        _field(1, _field(1, k) + _field(2, v)) for k, v in ((b"__name__", b"up"), (b"job", b"a"))
    )
    now = int(time.time() * 1000)
    write = _field(1, labels + _field(2, _field(1, 1.5) + _field(2, now)))
    form["Content_Encoding"] = "snappy"
    assert ask(server, "POST", "/api/v1/write", _packed(write), SEND, **form)[0] == 204
    code, answer = ask(server, "GET", "/api/v1/query?query=up")
    assert code == 200 and b'"1.5"' in answer and b'"job":"a"' in answer.replace(b" ", b"")
    assert ask(server, "GET", "/api/v1/query?query=up", token=SEND)[0] == 401
    for path in ("/api/v1/write", "/loki/api/v1/push"):
        for body in (b"", b"\x05abc", _packed(b"abc" * 9), _packed(_field(1, 5)), _packed(_field(1, _field(1, 5)))):  # fmt: skip
            assert ask(server, "POST", path, body, SEND, **form)[0] in (204, 400)


def test_a_body_in_pieces(server):
    def send(*pieces: bytes, more: str = "") -> bytes:
        with socket.create_connection(server.server_address[:2], timeout=5) as s:
            s.sendall(
                f"POST /v1/lines?app=pieces HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{more}"
                f"Authorization: Bearer {SEND}\r\nTransfer-Encoding: chunked\r\n\r\n".encode()
                + b"".join(pieces)
            )
            return s.recv(4096)

    assert b" 200 " in send(b"4\r\none\n\r\n", b"3;x=1\r\ntwo\r\n", b"0\r\n\r\n")
    assert texts(server, "", "pieces") == ["one", "two"]
    assert b" 413 " in send(b"fffffff\r\n")
    assert b" 400 " in send(b"-5\r\n") and b" 400 " in send(b"4\r\nabcdXX\r\n")
    assert b" 400 " in send(b"0\r\n\r\n", more="Content-Length: 5\r\n")


@pytest.mark.parametrize("odd", ["1e999", "-1e999", "NaN", "-1", "9" * 23, "null", "[]", '"x"'])
def test_numbers_out_of_range(server, odd):
    """1e999 is a number in JSON. As a time of a line it once kept a thread busy for ever."""
    js = {"Content_Type": "application/json"}
    q = quote(odd.strip('"'))
    posts = {
        "/v1/lines": '{"app":"a","time":%s,"message":"x"}',
        "/loki/api/v1/push": '{"streams":[{"stream":{"job":"l"},"values":[[%s,"e"]]}]}',
        "/v1/samples": '{"samples":[["a",{},%s,1]]}',
        "/v1/events": '{"error":"E: x","app":"a","time":%s,"cause":{"file":"a.py","line":1e999}}',
        "/v1/logs": '{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"timeUnixNano":%s,"severityNumber":1e999}]}]}]}',
    }  # fmt: skip
    for path, body in posts.items():
        code, _ = ask(server, "POST", path, (body % odd).encode(), SEND, **js)
        assert code < 500, path
    for path in (
        "/v1/search?since=", "/v1/search?limit=", "/v1/count?step=", "/api/v1/query?query=a&time=",
        "/api/v1/query_range?query=a&start=0&end=5&step=", '/loki/api/v1/query_range?query={app="a"}&limit=',
        '/loki/api/v1/query_range?query=sum(count_over_time({app="a"}[1m]))&step=',
    ):  # fmt: skip
        assert ask(server, "GET", quote(path, safe="/?&=") + q)[0] < 500, path


def test_a_stop_loses_no_line_of_a_container(tmp_path):
    """The lines that were on their way when LogLens was stopped once counted as read."""
    import io

    lines = [f"2099-01-02T03:04:0{i}.5Z line {i}\n".encode() for i in range(6)]

    class OneByOne(io.BytesIO):
        def read1(self, n=-1):
            return self.readline()

    class Docker(DockerFollower):
        def containers(self):
            return [{"Id": "c" * 64, "Names": ["/shop"], "Created": time.time()}]

        def _ask(self, path, timeout=10):
            if path.endswith("/json"):
                return io.BytesIO(b'{"Config": {"Tty": true}}')
            return OneByOne(b"".join(lines))

    got, stop = [], threading.Event()
    places = Places(tmp_path / "p.json")

    def away(name, texts, times):
        stop.set()
        raise ConnectionError

    Docker(places).run(away, stop)
    assert not places.known
    stop = threading.Event()

    def take(name, texts, times):
        got.extend(texts)
        stop.set()

    Docker(places).run(take, stop)
    assert got == [f"line {i}".encode() for i in range(6)] and places.known


def test_sizes_are_those_of_stats(tmp_path):
    store = LogStore(tmp_path)
    now = time.time()
    for i in range(3):
        store.append("a", [b"INFO %d" % i] * 10, now + i)
    store.append("b", [b"ERROR x"], now)
    whole = {r["app"]: (r["lines"], r["to"]) for r in store.stats()}
    assert {r["app"]: (r["lines"], r["to"]) for r in store.sizes()} == whole
