"""Alert rules of your own: how the file is read, when a rule is true, and what is told."""

import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from typer.testing import CliRunner

from loglens.application.rules import MEASURES, Rules, RulesError, Watcher, load, measures, read
from loglens.application.watching import Watching, ask
from loglens.infrastructure.host_metrics import Host
from loglens.infrastructure.metrics_store import MetricsStore
from loglens.interface.alerts_cmd import EXAMPLE
from loglens.interface.cli import app


def rule(**raw):
    return read({"alert": [raw]}).alerts[0]


@pytest.mark.parametrize("name", MEASURES)
def test_every_measure_makes_a_query(name, tmp_path):
    limit = {"seconds": "800ms", "percent": "5%", "bytes": "2GB", "days": "14d"}.get(MEASURES[name].unit, "5")  # fmt: skip
    store = MetricsStore(tmp_path / "m.db")
    for program in ("", "shop"):
        r = rule(when=f"{name} > {limit}", app=program, slo=99.9 if name == "burn_rate" else 0)
        assert Watcher(Rules([r], [], {}), store.select, lambda *_: None).values(r, time.time()) == []  # fmt: skip


@pytest.mark.parametrize(
    ("raw", "said"),
    [
        ({"when": "p9 > 800ms"}, 'Do you mean "p9'),
        ({"when": "cpu > 80ms"}, "measured in"),
        ({"when": "is slow"}, "alert"),
        ({"when": "burn_rate > 14"}, "slo"),
        ({"when": "cpu > 1%", "sevrity": "x"}, "sevrity"),
        ({"promql": "sum("}, "alert"),
        ({"when": "silent for 10m"}, "app"),
        ({"when": "cpu > 80%", "channel": "ops"}, "ops"),
        ({"when": "cpu > 80%", "quiet": "25"}, "quiet"),
        ({"when": "cpu > 80%", "for": "soon"}, "for"),
        ({}, "alert"),
    ],
)
def test_mistakes_are_named(raw, said):
    with pytest.raises(RulesError) as exc:
        rule(**raw)
    assert said in str(exc.value)


def test_the_example_is_right(tmp_path):
    path = tmp_path / "loglens-alerts.toml"
    path.write_text(EXAMPLE, encoding="utf-8")
    assert len(load(path).alerts) >= 6


class Clock:
    def __init__(self):
        self.now = 1_800_000_000.0

    def __call__(self):
        return self.now


@pytest.fixture
def world(tmp_path):
    clock, told = Clock(), []
    store = MetricsStore(tmp_path / "m.db")

    def watcher(*raw, count=None):
        rules = read({"alert": list(raw)})
        return Watcher(rules, store.select, lambda r, a: told.append(a), count, clock)

    def push(name, labels, value):
        store.append([(name, labels, clock.now, value)])

    return clock, told, watcher, push


def test_a_rule_waits_tells_once_and_says_when_it_is_over(world):
    clock, told, watcher, push = world
    w = watcher({"name": "Busy", "when": "cpu > 80%", "for": "1m", "severity": "critical", "say": "Look at top.", "runbook": "https://x/y"})  # fmt: skip
    for step in range(12):
        push("machine_cpu_ratio", {"job": "machine", "instance": "a"}, 0.95 if step < 8 else 0.1)
        w.look()
        if step == 2:
            assert not told and w.as_prometheus("alerts")["alerts"][0]["state"] == "pending"
        if step == 6:
            row = w.as_prometheus("rules")["groups"][0]["rules"][0]
            assert (row["state"], row["unit"], row["when"]) == ("firing", "percent", "cpu > 80%")
            assert row["annotations"]["runbook_url"] == "https://x/y"
        clock.now += 15
    assert [a.message for a in told] == ["Busy", "OK again: Busy"]
    assert told[0].level == "CRITICAL" and told[0].details[0].startswith("Now: 95.0%")
    assert "Look at top." in told[0].details and w.as_prometheus("alerts")["alerts"] == []


def test_it_is_told_again_while_it_goes_on(world):
    clock, told, watcher, push = world
    w = watcher({"name": "Busy", "when": "cpu > 80%", "repeat": "10m"})
    for _ in range(100):
        push("machine_cpu_ratio", {"job": "machine"}, 0.95)
        w.look()
        clock.now += 15
    assert len(told) == 3 and told[1].message == "Busy (it goes on)"


def test_requests_that_fail(world):
    clock, told, watcher, push = world
    w = watcher({"name": "Fails", "when": "error_rate > 2% and requests > 0.1"}, {"name": "Budget", "when": "burn_rate > 14.4", "slo": 99.9})  # fmt: skip
    good = bad = 0
    for step in range(60):
        good, bad = good + 10, bad + (3 if step > 30 else 0)
        push("http_requests_total", {"job": "shop", "status": "200"}, good)
        push("http_requests_total", {"job": "shop", "status": "500"}, bad)
        w.look()
        if step == 30:
            assert not told
        clock.now += 15
    assert {a.message for a in told} == {"Fails", "Budget"} and {a.service for a in told} == {
        "shop"
    }


def test_log_lines_and_silence(world):
    clock, told, watcher, push = world
    push("log_lines_total", {"job": "backup", "level": "INFO"}, 5)
    lines = [clock.now - 5 * i for i in range(30)]
    asked = []

    def count(query, app, since, until):
        asked.append((query, app))
        return sum(since <= t <= until for t in lines)

    w = watcher({"name": "Declined", "when": 'logs("card declined") > 5 in 10m', "app": "shop"}, {"name": "Silent", "when": "silent for 25m", "app": "backup"}, count=count)  # fmt: skip
    w.look()
    assert [a.message for a in told] == ["Declined"] and ("card declined" in asked[0][0])
    clock.now += 3_600
    w.look()
    assert [a.message for a in told] == ["Declined", "OK again: Declined", "Silent"]


def test_the_time_of_rest(world):
    clock, told, watcher, push = world
    t = time.localtime(clock.now)
    now = t.tm_hour * 60 + t.tm_min
    quiet = f"{(now - 5) % 1440 // 60:02d}:{(now - 5) % 60:02d}-{(now + 5) % 1440 // 60:02d}:{(now + 5) % 60:02d}"  # fmt: skip
    w = watcher(
        {"name": "Small", "when": "cpu > 80%", "quiet": quiet},
        {"name": "Big", "when": "cpu > 80%", "quiet": quiet, "severity": "critical"},
    )
    push("machine_cpu_ratio", {"job": "machine"}, 0.95)
    w.look()
    assert [a.message for a in told] == ["Big"]


def test_an_address_is_checked():
    class Site(BaseHTTPRequestHandler):
        up = True

        def do_GET(self):
            self.send_response(200 if Site.up else 503)
            self.end_headers()
            self.wfile.write(b"all fine")

        def log_message(self, *_):
            pass

    site = HTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=site.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{site.server_address[1]}/"

    def up(**raw):
        found = ask(read({"check": [{"url": url, **raw}]}).checks[0])
        return next(value for name, _labels, _when, value in found if name == "check_up")

    assert (up(), up(has="fine"), up(has="broken"), up(status=204)) == (1, 1, 0, 0)
    Site.up = False
    assert up() == 0
    site.shutdown()
    site.server_close()
    assert up() == 0


def test_a_changed_file_is_taken_over_and_a_broken_one_is_not(tmp_path):
    path = tmp_path / "a.toml"
    path.write_text('[[alert]]\nname = "One"\nwhen = "cpu > 80%"\n')
    store = MetricsStore(tmp_path / "m.db")
    w = Watching(store, None, path, lambda *_: None, note=lambda _: None)
    names = lambda: [r.name for r in w.watcher.rules.alerts]  # noqa: E731
    assert names() == ["One"]
    for text, there in (('[[alert]]\nname = "Two"\nwhen = "cpu > 80%"\n', ["Two"]), ("[[alert]]\nwhen = 5 >", ["Two"])):  # fmt: skip
        path.write_text(text)
        later = time.time() + 10 * (1 + len(text))
        os.utime(path, (later, later))
        w.reload()
        assert names() == there


def test_this_computer_is_measured():
    host = Host()
    host.samples()
    time.sleep(0.05)
    found = {name: value for name, _labels, _when, value in host.samples()}
    assert 0 <= found["machine_memory_ratio"] <= 1 and 0 <= found["machine_disk_ratio"] <= 1
    assert 0 <= found.get("machine_cpu_ratio", 0) <= 1


def test_the_command(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "state"))
    run = CliRunner().invoke
    assert run(app, ["alerts", "init"]).exit_code == 0
    assert run(app, ["alerts", "init"]).exit_code == 1  # it does not replace a file
    assert run(app, ["alerts", "check"]).exit_code == 0
    said = run(app, ["alerts", "list"]).output
    assert "burn_rate" in said and "certificate" in said
    (tmp_path / "loglens-alerts.toml").write_text('[[alert]]\nwhen = "p9 > 1s"\n')
    bad = run(app, ["alerts", "check"])
    assert bad.exit_code and "p9" in f"{bad.output}{bad.exception}"


def test_measures_for_the_form_in_grafana():
    assert json.dumps(measures()) and {"name", "about", "unit", "window"} == set(measures()[0])


def test_compared_with_before():
    assert "offset 1d" in rule(when="requests < 30% of 1d ago").query
    memory = rule(when="memory > 120% of 1h ago").query
    assert "machine_memory_ratio offset 1h" in memory
    assert "node_memory_MemTotal_bytes offset 1h" in memory
    assert "machine_cpu_ratio offset 1d" in rule(when="cpu > 150% of 1d ago").query
    quoted = rule(when="requests < 30% of 1d ago", app="my_big_app").query
    assert quoted.count('job="my_big_app"') == 2 and quoted.count("offset") == 1
