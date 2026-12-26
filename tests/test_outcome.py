"""Training without labels: how requests ended tells which messages matter."""

import json
import random

import pytest
from typer.testing import CliRunner

from loglens.application import self_training
from loglens.detection.outcome import Evidence, endings, status_of
from loglens.detection.parser import parse_line, sniff_format
from loglens.detection.taught import HARMLESS, SIGN
from loglens.interface.cli import app


def shop(requests=1500, hours=30, fail=0.04, seed=1, new_from=None, often=0.12):
    """A shop: a harmless error in some requests, and a quiet sign that goes with failures."""
    rng, out = random.Random(seed), []
    for i in range(requests):
        t = 1_766_620_800 + i * hours * 3600 / requests
        rid = f"{rng.getrandbits(64):016x}"
        bad = rng.random() < fail

        def say(level, text, t=t, rid=rid):
            out.append(json.dumps({"timestamp": t, "level": level, "service": "shop", "request_id": rid, "message": text}))  # fmt: skip

        say("INFO", f"order {i} received")
        say("INFO", f"stock of item {i % 50} checked")
        if rng.random() < often:
            say("ERROR", f"could not send greeting mail to customer {i}")
        if new_from is not None and i >= new_from:
            say("ERROR", f"loyalty points of customer {i} were not booked")
        if bad:
            say("WARN", f"payment of order {i} answered with an empty body")
        out.append(json.dumps({"timestamp": t + 1, "level": "INFO", "service": "gate", "request_id": rid, "message": "request completed", "status": 500 if bad else 200}))  # fmt: skip
    return out


def read(lines):
    fmt, _sure, layout = sniff_format(lines[:300])
    return [parse_line(x, fmt, layout) for x in lines]


@pytest.mark.parametrize(
    ("line", "code"),
    [
        ('{"level":"info","msg":"done","status":503}', 503),
        ('{"level":"info","msg":"done","http.status_code":"200"}', 200),
        ('{"level":"info","msg":"done","response":{"status":404}}', 404),
        ("2026-12-25 10:00:00 INFO gate request done, status=500 in 12 ms", 500),
        ("2026-12-25 10:00:00 INFO gate completed 201 Created", 201),
        ("2026-12-25 10:00:00 INFO gate read 500 rows", None),
        ("2026-12-25 10:00:00 INFO gate status of order 9512345", None),
    ],
)
def test_the_status_of_a_line(line, code):
    fmt, _sure, layout = sniff_format([line] * 5)
    assert status_of(parse_line(line, fmt, layout)) == code


def test_the_last_status_counts():
    def line(rid, status):
        return json.dumps({"level": "INFO", "trace_id": rid * 16, "message": "answer", "status": status})  # fmt: skip

    said = endings(read([line("a1", 503), line("a1", 200), line("b2", 500), line("c3", 404)]))
    assert said == {"a1" * 16: False, "b2" * 16: True}


def test_it_learns_what_is_harmless_and_what_is_a_sign():
    evidence = Evidence()
    evidence.learn(read(shop()))
    said = {kind: bad for kind, (bad, _why) in evidence.verdicts().items()}
    assert [bad for k, bad in said.items() if "greeting mail" in k] == [False]
    assert [bad for k, bad in said.items() if "empty body" in k] == [True]
    assert not any("order" in k and "received" in k for k in said)


def test_a_new_error_is_not_harmless_because_requests_still_succeed():
    evidence = Evidence()
    evidence.learn(read(shop(new_from=900)))
    assert not any("loyalty" in k for k in evidence.verdicts())
    assert any("greeting mail" in k for k in evidence.verdicts())


def test_a_short_log_proves_nothing_harmless():
    evidence = Evidence()
    evidence.learn(read(shop(hours=1)))
    assert all(bad for bad, _why in evidence.verdicts().values())


def test_a_full_disk_is_never_harmless():
    lines = [x.replace("could not send greeting mail to customer", "no space left on device for order") for x in shop()]  # fmt: skip
    evidence = Evidence()
    evidence.learn(read(lines))
    assert not any("no space" in k for k in evidence.verdicts())


def test_the_same_log_again_teaches_nothing():
    evidence, entries = Evidence(), read(shop())
    assert evidence.learn(entries) == 1500
    before = evidence.as_dict()
    again = Evidence.of(json.loads(json.dumps(before)))
    assert again.learn(entries) == 0
    assert again.as_dict() == before


@pytest.mark.parametrize("bad", [None, [], {"kinds": 3}, {"kinds": {"x": 1, "INFO|a": [1]}}])
def test_damaged_evidence_is_no_evidence(bad):
    assert Evidence.of(bad).verdicts() == {}


def test_training_without_labels_proves_its_effect():
    done = self_training.train(read(shop(requests=3000, often=0.03)))
    assert done.helps and done.before and done.after
    assert done.after.in_good < 0.1 * done.before.in_good
    assert done.after.found == done.after.failed > 5
    assert any(why.startswith(SIGN) for _t, why in done.signs)
    assert any(why.startswith(HARMLESS) for _t, why in done.harmless)


def test_it_says_what_is_missing():
    lines = [f"2026-12-25 10:00:{i % 60:02d} INFO shop tick {i}" for i in range(400)]
    done = self_training.train(read(lines))
    assert not done.helps and "status=500" in done.why


@pytest.mark.parametrize(
    ("text", "said"),
    [
        ("TraceId,IsError\na,True\nb,False\na,False\n", {"a": True, "b": False}),
        ('{"trace_id":"a","status_code":"STATUS_CODE_ERROR"}\n{"trace_id":"b","http.status_code":200}\n', {"a": True, "b": False}),
        ("name,age\nx,3\n", {}),
    ],
)  # fmt: skip
def test_endings_from_an_export_of_traces(tmp_path, text, said):
    file = tmp_path / "traces"
    file.write_text(text)
    assert self_training.read_endings(file) == said


def test_the_command_and_what_analyze_does_with_it(tmp_path, monkeypatch):
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("LOGLENS_HOME", str(tmp_path / "home"))
    log = tmp_path / "shop.log"
    log.write_text("\n".join(shop(requests=3000, often=0.03)) + "\n")
    run = CliRunner().invoke
    plain = run(app, ["analyze", str(log), "--no-learn"]).output
    assert "greeting mail" in plain
    said = run(app, ["train", str(log)])
    assert said.exit_code == 0, said.output
    assert "without labels" in said.output and "switched on" in said.output
    after = run(app, ["analyze", str(log)]).output
    assert "status 500" in after
    assert "greeting mail" not in after and "requests with it end well" in after
    facts = json.loads(run(app, ["train", str(log), "--auto", "--json"]).stdout)
    assert facts["in_use"] and facts["after"]["found"] == facts["after"]["failed"]


def test_much_more_of_a_harmless_error_is_news():
    evidence = Evidence()
    evidence.learn(read(shop(requests=800)))
    later = Evidence()
    later.learn(read(shop(requests=800, seed=2)))
    kind = next(k for k in evidence.kinds if "greeting mail" in k)
    assert kind in evidence.steady(later)
    flood = Evidence()
    flood.learn(read(shop(requests=3000, seed=3)))
    flood.kinds[kind][0] = flood.requests
    assert kind not in evidence.steady(flood)
