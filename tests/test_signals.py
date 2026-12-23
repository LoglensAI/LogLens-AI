"""Metrics (#13), traces and deployments (#14) on one time line."""

import json
import random
import time

import pytest
from typer.testing import CliRunner

from loglens.detection import signals
from loglens.interface.cli import app

T0 = 1_797_900_000


def iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def test_times_of_every_kind():
    for value in (T0, str(T0), T0 * 1000, T0 * 10**6, str(T0 * 10**9), iso(T0), float(T0)):
        assert signals.read_time(value) == T0
    assert signals.read_time("2026-12-22T00:40:00.123456789Z") == pytest.approx(T0, abs=1e9)
    assert signals.read_time("2026-01-01T05:30:00+05:30") == signals.read_time(
        "2026-01-01T00:00:00Z"
    )
    for bad in ("soon", None, True, 12, ""):
        assert signals.read_time(bad) is None


def test_a_lasting_move_is_found_and_noise_is_not():
    rnd = random.Random(1)
    calm = [[(i * 60.0, rnd.gauss(50, 8)) for i in range(300)] for _ in range(200)]
    assert not any(signals.shifts(points) for points in calm)
    for points in calm[:50]:
        moved = [(t, v + 90 if i >= 200 else v) for i, (t, v) in enumerate(points)]
        ((when, _usual, _new),) = signals.shifts(moved)
        assert abs(when - 200 * 60) <= 180
    spike = [(i * 60.0, 500.0 if i == 100 else 50.0 + i % 3) for i in range(300)]
    assert signals.shifts(spike) == []  # one point does not last


def test_two_episodes_are_two():
    points = [
        (i * 60.0, 200.0 if 100 <= i < 130 or 220 <= i < 240 else 50.0 + i % 3) for i in range(300)
    ]
    assert [round(s[0] / 60) for s in signals.shifts(points)] == [100, 220]


def test_metric_formats():
    wide = "time,cpu,note\n" + "\n".join(f"{iso(T0 + i)},{i},x" for i in range(3))
    long = "timestamp;name;value\n" + "\n".join(f"{T0 + i};cpu;{i}" for i in range(3))
    lines = "\n".join(json.dumps({"ts": T0 + i, "name": "cpu", "value": i}) for i in range(3))
    prom = json.dumps({"status": "success", "data": {"resultType": "matrix", "result": [
        {"metric": {"__name__": "cpu"}, "values": [[T0 + i, str(i)] for i in range(3)]}]}})  # fmt: skip
    text = "# TYPE cpu gauge\n" + "\n".join(f"cpu {i} {(T0 + i) * 1000}" for i in range(3))
    want = {"cpu": [(T0 + i, float(i)) for i in range(3)]}
    for source in (wide, long, lines, prom, text):
        assert signals.parse_metrics(source) == want


def test_counters_become_rates_and_survive_a_restart():
    rows = "time,hits_total\n" + "\n".join(
        f"{T0 + i * 10},{v}" for i, v in enumerate([100, 200, 300, 50])
    )
    ((name, points),) = signals.parse_metrics(rows).items()
    assert name == "hits_total per second"
    assert [v for _t, v in points] == [10, 10, 5]


@pytest.mark.parametrize(
    "text",
    ["", "hello\nworld\n", '{"data": 3}', '{"status":"error","error":"bad query","data":{}}'],
)
def test_bad_metrics_are_reported(text):
    with pytest.raises(signals.SignalError):
        signals.parse_metrics(text)


def otlp(spans):
    return json.dumps({"resourceSpans": [{
        "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "pay"}}]},
        "scopeSpans": [{"spans": spans}]}]})  # fmt: skip


def span(t, seconds, failed=False):
    return {"traceId": "a", "name": "GET /pay", "startTimeUnixNano": str(int(t * 1e9)),
            "endTimeUnixNano": str(int((t + seconds) * 1e9)), "status": {"code": 2 if failed else 0}}  # fmt: skip


def test_traces_slow_and_failing():
    rows = [
        span(T0 + i * 10, 1.0 if i > 600 else 0.1, failed=i > 800 and i % 2 == 0)
        for i in range(1000)
    ]
    found = signals.trace_moments(signals.parse_traces(otlp(rows)))
    slow, failing = sorted(found, key=lambda m: m.time)
    assert "got slow: 100 ms to 1000 ms" in slow.text
    assert abs(slow.time - (T0 + 6000)) < 300
    assert "began to fail" in failing.text
    assert abs(failing.time - (T0 + 8000)) < 300
    calm = [span(T0 + i * 10, 0.1 + (i % 7) / 100) for i in range(1000)]
    assert signals.trace_moments(signals.parse_traces(otlp(calm))) == []


def test_jaeger_traces():
    text = json.dumps({"data": [{"processes": {"p1": {"serviceName": "web"}}, "spans": [
        {"traceID": "x", "processID": "p1", "operationName": "GET /", "startTime": T0 * 10**6,
         "duration": 250000, "tags": [{"key": "error", "value": True}]}]}]})  # fmt: skip
    (one,) = signals.parse_traces(text)
    assert (one.service, one.seconds, one.failed, one.time) == ("web", 0.25, True, T0)


def test_deployment_formats():
    github = json.dumps(
        [{"created_at": iso(T0), "environment": "prod", "sha": "abc123", "ref": "v2"}]
    )
    plain = f"time,service,version\n{iso(T0)},web,v2\n"
    assert [(m.source, m.text) for m in signals.parse_deploys(github)] == [("prod", "v2")]
    assert [(m.time, m.source, m.text) for m in signals.parse_deploys(plain)] == [(T0, "web", "v2")]


def test_the_deployment_just_before_is_named():
    moment = signals.Moment
    found = signals.episodes([
        moment(0, "deploy", "web", "v1"), moment(9000, "deploy", "pay", "v2"),
        moment(9100, "metric", "cpu", "rose"), moment(9200, "log", "db", "ERROR"),
        moment(9300, "deploy", "web", "v3"), moment(50000, "log", "db", "ERROR"),
    ])  # fmt: skip
    assert [[m.source for m in e.moments] for e in found] == [["cpu", "db"], ["db"]]
    assert [[d.text for d in e.suspects] for e in found] == [["v2"], []]


def test_everything_together(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    bad = T0 + 7200
    rnd = random.Random(2)
    rows = [
        f"{iso(T0 + i)},{rnd.gauss(20, 1) + (60 if T0 + i >= bad + 60 else 0):.1f}"
        for i in range(0, 14400, 60)
    ]
    (tmp_path / "m.csv").write_text("time,connections\n" + "\n".join(rows))
    (tmp_path / "d.json").write_text(
        json.dumps([{"time": iso(bad - 60), "service": "pay", "version": "v42"}])
    )
    lines = []
    for i in range(0, 14400, 10):  # written in Indian time
        stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(T0 + i + 19800))
        lines.append(f"{stamp} INFO api: ok {i}")
        if T0 + i > bad + 300 and i % 600 == 0:
            lines.append(f"{stamp} ERROR db: pool exhausted")
    (tmp_path / "a.log").write_text("\n".join(lines) + "\n")
    result = CliRunner().invoke(
        app,
        [
            "timeline",
            "a.log",
            "--metrics",
            "m.csv",
            "--deploys",
            "d.json",
            "--log-zone",
            "+05:30",
            "--json",
        ],
    )
    (episode, *_rest) = json.loads(result.stdout)["episodes"]
    assert episode["first"]["source"] == "connections"
    assert [m["kind"] for m in episode["moments"]][:2] == ["metric", "log"]
    assert episode["deployed_before"][0]["text"] == "v42"
    assert CliRunner().invoke(app, ["timeline"]).exit_code == 2
    assert CliRunner().invoke(app, ["timeline", "nope.log"]).exit_code == 1
