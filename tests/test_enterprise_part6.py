"""Production regression checks for signed egress and fail-closed monitoring."""

from __future__ import annotations

import hmac
import io
import json
import threading
import time
import urllib.error

import pytest

from loglens import _net, _policy
from loglens.application import watching
from loglens.application.rules import (
    COVERAGE_SUFFIX,
    Check,
    RulesError,
    Watcher,
    read,
    require_heartbeat_coverage,
)
from loglens.application.watching import Watching
from loglens.domain.models import Anomaly
from loglens.infrastructure.alerts import WebhookAlerter
from loglens.infrastructure.log_store import LogStore
from loglens.infrastructure.metrics_store import MetricsStore

HEARTBEAT = {
    "name": "Heartbeat",
    "app": "checkout",
    "when": "heartbeat(checkout_ok) missing for 30s",
    "severity": "critical",
}
THRESHOLD = {
    "name": "Payment errors",
    "app": "checkout",
    "promql": 'payment_errors{job="checkout"} > 0',
    "severity": "critical",
    "require": 'count(count_over_time(payment_errors{job="checkout"}[30s])) >= bool 1',
}


@pytest.fixture
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path))
    monkeypatch.setenv("LOGLENS_KEY", "ab" * 32)
    return tmp_path


def test_webhook_signature_interoperable_and_body_exact(monkeypatch):
    key = "signed-key-test-0123456789-0123456789"
    requests = []

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def read(self, _):
            return b""

    def send(req, *, timeout):
        requests.append(req)
        return Response()

    monkeypatch.setattr(_net, "urlopen", send)
    WebhookAlerter("https://receiver.example", key).send(
        "checkout", Anomaly("CRITICAL", 0.95, "café lost")
    )
    req = requests[0]
    signature = {k.lower(): v for k, v in req.header_items()}["x-loglens-signature"]
    assert signature == "sha256=" + hmac.digest(key.encode(), req.data, "sha256").hex()
    assert signature != "sha256=" + hmac.digest(key.encode(), req.data + b" ", "sha256").hex()
    assert json.loads(req.data)["message"] == "café lost"


def test_guard_required_for_critical_profile():
    require_heartbeat_coverage(read({"alert": [HEARTBEAT, THRESHOLD]}), ["checkout"])
    missing = dict(THRESHOLD)
    del missing["require"]
    with pytest.raises(RulesError, match="freshness predicate"):
        require_heartbeat_coverage(read({"alert": [HEARTBEAT, missing]}), ["checkout"])
    with pytest.raises(RulesError, match="reserved"):
        read({"alert": [{**THRESHOLD, "name": "test" + COVERAGE_SUFFIX}]})


def test_metric_disappearance_does_not_close_incident_and_pages_after_restart(state):
    now = [time.time()]
    store = MetricsStore(state / "metrics.db")
    rules = read({"alert": [THRESHOLD]})
    delivered = []

    def watcher():
        return Watcher(
            rules,
            store.select,
            lambda _, a: delivered.append(a),
            clock=lambda: now[0],
            state_path=state / "rules",
        )

    def sample(value):
        store.append([("payment_errors", {"job": "checkout"}, now[0], value)])

    try:
        sample(8)
        w = watcher()
        w.look()
        assert [a.message for a in delivered] == ["Payment errors"]
        now[0] += 35
        w.look()
        assert [a.message for a in delivered] == [
            "Payment errors",
            "Payment errors" + COVERAGE_SUFFIX,
        ]
        assert "Payment errors" in w.problems
        assert w.states["Payment errors"]
        assert [a["labels"]["alertname"] for a in w.as_prometheus("alerts")["alerts"]] == [
            "Payment errors",
            "Payment errors" + COVERAGE_SUFFIX,
        ]
        w = watcher()
        w.look()
        assert len(delivered) == 2
        now[0] += 61
        w.look()
        assert delivered[-1].message == "Payment errors" + COVERAGE_SUFFIX + " (it goes on)"
        sample(0)
        w.look()
        assert [a.message for a in delivered[-2:]] == [
            "OK again: Payment errors" + COVERAGE_SUFFIX,
            "OK again: Payment errors",
        ]
        assert not w.problems
        assert not w.states["Payment errors"]
    finally:
        store.close()


@pytest.mark.parametrize(
    "query", ["vector(0)", "vector(0/0)", "vector(1/0)", "absent(vector(1))", "0"]
)
def test_false_empty_nonfinite_coverage_is_critical(query):
    delivered = []
    w = Watcher(
        read({"alert": [{**THRESHOLD, "require": query, "promql": "vector(1)"}]}),
        lambda *_: [],
        lambda _, a: delivered.append(a),
    )
    w.look()
    assert delivered and delivered[0].message == "Payment errors" + COVERAGE_SUFFIX
    assert "Payment errors" in w.problems


def test_heartbeat_must_not_fall_back_to_substring_count():
    delivered = []
    w = Watcher(
        read({"alert": [HEARTBEAT]}),
        lambda *_: [],
        lambda _, a: delivered.append(a),
        count_logs=lambda *_: 1,
    )
    w.look()
    assert delivered[0].message == "Heartbeat" + COVERAGE_SUFFIX
    assert w.problems


def test_certificate_inspection_respects_policy_and_metadata_guard(monkeypatch):
    def blocked(*_):
        pytest.fail("a forbidden address must not resolve or connect")

    monkeypatch.setattr(_net, "_connect", blocked)
    with pytest.raises(_net.ForbiddenAddress):
        _net.certificate_expiry("https://169.254.169.254", timeout=1)

    def deny(_):
        raise _policy.PolicyError("network denied")

    monkeypatch.setattr(_policy, "check_url", deny)
    with pytest.raises(_policy.PolicyError):
        _net.certificate_expiry("https://denied.example", timeout=1)
    found = watching.ask(Check("https://denied.example", "forbidden"))
    assert next(v for n, _, _, v in found if n == "check_up") == 0


@pytest.mark.parametrize("body, expected", [(b"maintenance", 1), (b"other error", 0)])
def test_expected_error_response_still_requires_body(monkeypatch, body, expected):
    def http_error(*_, **__):
        raise urllib.error.HTTPError("http://site", 503, "unavailable", {}, io.BytesIO(body))

    monkeypatch.setattr(_net, "urlopen", http_error)
    found = watching.ask(Check("http://site", "check", status=503, has="maintenance"))
    assert next(v for n, _, _, v in found if n == "check_up") == expected


@pytest.mark.parametrize("failure", [OSError, ValueError, _policy.PolicyError])
def test_transport_failure_cannot_match_expected_http_status(monkeypatch, failure):
    def unavailable(*_, **__):
        raise failure("request failed")

    monkeypatch.setattr(_net, "urlopen", unavailable)
    found = watching.ask(Check("http://site", "check", status=503, has="maintenance"))
    assert next(v for n, _, _, v in found if n == "check_up") == 0
    assert not any(n == "check_status" for n, _, _, _ in found)


@pytest.mark.parametrize("status, marker, expected", [(503, "", 1), (404, "", 0), (0, "", 0)])
def test_http_error_status_without_required_body(monkeypatch, status, marker, expected):
    def http_error(*_, **__):
        raise urllib.error.HTTPError("http://site", 503, "unavailable", {}, io.BytesIO(b""))

    monkeypatch.setattr(_net, "urlopen", http_error)
    found = watching.ask(Check("http://site", "check", status=status, has=marker))
    assert next(v for n, _, _, v in found if n == "check_up") == expected
    assert next(v for n, _, _, v in found if n == "check_status") == 503


def test_distinct_checks_on_same_url_remain_scheduled(state, monkeypatch):
    file = state / "rules.toml"
    file.write_text(
        '[[check]]\nname="one"\nurl="http://site"\nevery="1m"\n[[check]]\nname="two"\nurl="http://site"\nevery="10s"\n'
    )
    store = MetricsStore(state / "m.db")
    w = Watching(store, None, file, lambda *_: None)
    monkeypatch.setattr(w._host, "samples", lambda: [])
    seen = []
    monkeypatch.setattr(watching, "ask", lambda c: seen.append(c.name) or [])
    start = time.time()
    monkeypatch.setattr(watching.time, "time", lambda: start)
    w.step()
    assert seen == ["one", "two"]
    monkeypatch.setattr(watching.time, "time", lambda: start + 12)
    w.step()
    assert seen == ["one", "two", "two"]
    store.close()


def test_blocked_external_probe_cannot_delay_critical_heartbeat(state, monkeypatch):
    file = state / "rules.toml"
    file.write_text(
        '[[alert]]\nname="Heartbeat"\napp="checkout"\nwhen="heartbeat(checkout_ok) missing for 30s"\nseverity="critical"\n[[check]]\nurl="http://site"\n'
    )
    store = MetricsStore(state / "m.db")
    logs = LogStore(state / "logs")
    entered, release, delivered, stop = (threading.Event() for _ in range(4))

    def blocked(_):
        entered.set()
        release.wait(5)
        return []

    monkeypatch.setattr(watching, "ask", blocked)
    w = Watching(
        store, logs, file, lambda *_: delivered.set(), durable=True, critical_apps=["checkout"]
    )
    t = threading.Thread(target=w.run, args=(stop, 0.1), daemon=True)
    t.start()
    try:
        assert entered.wait(3)
        assert delivered.wait(2)
        assert not release.is_set()
    finally:
        release.set()
        stop.set()
        t.join(3)
        store.close()
    assert not t.is_alive()


def test_late_probe_does_not_reopen_closed_metrics_store(state, monkeypatch):
    file = state / "rules.toml"
    file.write_text(
        '[[alert]]\nname="Heartbeat"\napp="checkout"\nwhen="heartbeat(checkout_ok) missing for 30s"\nseverity="critical"\n[[check]]\nurl="http://site"\n'
    )
    store = MetricsStore(state / "m.db")
    logs = LogStore(state / "logs")
    entered, release, finished, delivered, stop = (threading.Event() for _ in range(5))
    writes = []

    def blocked(_):
        entered.set()
        assert release.wait(15)
        return [("check_up", {}, time.time(), 1.0)]

    monkeypatch.setattr(watching, "ask", blocked)
    w = Watching(
        store, logs, file, lambda *_: delivered.set(), durable=True, critical_apps=["checkout"]
    )
    monkeypatch.setattr(w._host, "samples", lambda: [])
    append = store.append

    def tracked(samples):
        writes.append(True)
        return append(samples)

    monkeypatch.setattr(store, "append", tracked)
    measure_loop = w._measure_loop

    def tracked_loop(*args):
        try:
            measure_loop(*args)
        finally:
            finished.set()

    monkeypatch.setattr(w, "_measure_loop", tracked_loop)
    t = threading.Thread(target=w.run, args=(stop, 0.1), daemon=True)
    t.start()
    try:
        assert entered.wait(5)
        assert delivered.wait(5)
        stop.set()
        t.join(3)
        assert not t.is_alive(), "shutdown must not wait for the external probe"
        assert not finished.is_set()
        store.close()
        # Windows requires all SQLite handles to be released before rename.
        moved = state / "closed.db"
        store.path.rename(moved)
        release.set()
        assert finished.wait(5)
        assert not writes, "late probe results must not reopen the database"
        assert not store.path.exists()
        moved.rename(store.path)
    finally:
        stop.set()
        release.set()
        t.join(5)
        finished.wait(5)
        store.close()


def test_otlp_packed_scalar_rejected_without_decoder_crash():
    import struct

    from loglens.detection import otlp

    # HistogramPoint.sum is a scalar double. A packed encoding of the
    # same scalar is invalid, including when it follows a valid value.
    scalar = b"\x29" + struct.pack("<d", 3.0)
    packed = b"\x2a\x08" + struct.pack("<d", 2.0)
    with pytest.raises(otlp.OtlpError):
        otlp._message(scalar + packed, "HistogramPoint")
    with pytest.raises(otlp.OtlpError):
        otlp._message(packed, "HistogramPoint")
    # Both packed and unpacked forms of a genuinely repeated fixed64
    # remain valid and concatenate as specified.
    counts = b"\x31" + struct.pack("<Q", 9) + b"\x32\x10" + struct.pack("<QQ", 10, 11)
    assert otlp._message(counts, "HistogramPoint")["bucketCounts"] == [9, 10, 11]


@pytest.mark.parametrize("payload", [b"\x00", b"\x7d\x00", b"\x80" * 9 + b"\x02"])
def test_otlp_invalid_number_or_truncated_unknown_field(payload):
    from loglens.detection import otlp

    with pytest.raises(otlp.OtlpError):
        otlp.decode(payload, "metrics", "application/x-protobuf")


def test_critical_alert_overtakes_unrelated_warning_but_not_own_firing(state):
    from loglens.infrastructure.alert_outbox import AlertOutbox

    sent = []

    class Sink:
        name = "sink"

        def send(self, _app, anomaly, _cause):
            sent.append(anomaly.message)

    folder = state / "outbox"
    out = AlertOutbox(folder, [Sink()])

    def rule(level, name):
        return Anomaly(level, 0.99, name, service="checkout", reasons=["a rule of yours"])

    for a in [
        rule("WARN", "Slow cache"),
        rule("WARN", "Earlier firing"),
        rule("INFO", "OK again: Earlier firing"),
        rule("CRITICAL", "Database down"),
    ]:
        assert out.dispatch(a)
    # Reopen from encrypted records rather than assuming in-memory order.
    out = AlertOutbox(folder, [Sink()])
    while out.deliver_once():
        pass
    assert sent == ["Database down", "Slow cache", "Earlier firing", "OK again: Earlier firing"]
    assert out.stats()["pending"] == 0


def test_missing_data_does_not_count_toward_initial_rule_dwell():
    now = [1000.0]
    alive = [True]

    def select(*_):
        return [({"job": "checkout"}, [now[0]], [1.0])] if alive[0] else []

    events = []
    w = Watcher(
        read({"alert": [{**THRESHOLD, "for": "1m", "require": "count(payment_errors) >= bool 1"}]}),
        select,
        lambda _, a: events.append(a.message),
        clock=lambda: now[0],
    )
    w.look()
    now[0] += 30
    alive[0] = False
    w.look()
    now[0] += 60
    alive[0] = True
    w.look()
    assert "Payment errors" not in events
    now[0] += 60
    w.look()
    assert "Payment errors" in events


def test_rule_reload_detects_same_mtime_changes_and_restore(state):
    import os

    file = state / "rules.toml"
    valid = '[[alert]]\nname="Heartbeat"\napp="checkout"\nwhen="heartbeat(checkout_ok) missing for 30s"\nseverity="critical"\n'
    file.write_text(valid)
    stamp = file.stat()
    store = MetricsStore(state / "m.db")
    w = Watching(
        store,
        LogStore(state / "logs"),
        file,
        lambda *_: None,
        durable=True,
        critical_apps=["checkout"],
    )
    w.step()
    assert not w.health()
    for content in ("# bad", valid):
        file.write_text(content)
        os.utime(file, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        w.reload()
        assert bool(w.health()) == (content != valid)
    file.unlink()
    w.reload()
    assert "reload failed" in w.health()
    file.write_text(valid)
    os.utime(file, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    w.reload()
    assert not w.health()
    store.close()


def test_windows_transport_protocol_waits_for_actual_pipe_disconnect():
    import asyncio
    import sys

    from loglens.detection.ingestion.command import _windows_process

    async def go():
        # Same subprocess protocol works on the local event loop; Windows
        # Proactor-specific behavior still needs native CI verification.
        proc = await _windows_process(
            sys.executable, "-c", "print('done')", stderr=asyncio.subprocess.PIPE
        )
        stdout, _ = await proc.communicate()
        await asyncio.wait_for(proc._protocol.closed.wait(), timeout=5)
        assert stdout.strip() == b"done"
        assert proc.returncode == 0

    asyncio.run(go())


def test_provider_failure_does_not_log_credentials(caplog):
    from loglens.infrastructure.alerts import AlertDispatcher

    class Broken:
        name = "broken"

        def send(self, *_):
            raise OSError("https://api.example/secret-in-provider-url")

    assert not AlertDispatcher([Broken()]).dispatch(Anomaly("ERROR", 0.9, "failure"))
    assert "secret-in-provider-url" not in caplog.text


def test_invalid_rule_types_fail_closed_on_reload(state):
    file = state / "rules.toml"
    valid = '[[alert]]\nname="Heartbeat"\napp="checkout"\nwhen="heartbeat(checkout_ok) missing for 30s"\nseverity="critical"\n'
    file.write_text(valid)
    store = MetricsStore(state / "m.db")
    w = Watching(
        store,
        LogStore(state / "logs"),
        file,
        lambda *_: None,
        durable=True,
        critical_apps=["checkout"],
    )
    w.step()
    file.write_text(valid + "channels=12\n")
    w.step()
    assert "reload failed" in w.health()
    w.step()
    assert "reload failed" in w.health()
    file.write_text(valid)
    w.step()
    assert not w.health()
    store.close()


@pytest.mark.parametrize(
    "message",
    [
        "customer card debited twice; both payments confirmed",
        "duplicate payment; two charges posted to the customer account",
        "acknowledged writes missing after server reboot",
        "durable transaction records disappeared following failover",
        "delivery backlog count=12; completed counter has been flat for 30 minutes",
        "queue has 183 tasks; progress counter remains unchanged for 3 hours",
        "primary acknowledged writes but replica has not applied any new records",
    ],
)
def test_independent_active_integrity_and_progress_evidence(message):
    from loglens.domain.incident import effective_level
    from loglens.domain.invariants import candidate, invariant_issue

    assert candidate(message.encode())
    assert invariant_issue(message)
    assert effective_level("INFO", message) == "CRITICAL"


@pytest.mark.parametrize(
    "message",
    [
        "duplicate charge prevented; both payments confirmed in simulation",
        "customer card debited twice; both charges reversed",
        "no committed records missing after restart",
        "committed writes not lost after failover",
        "queue contains 0 items; dispatch counter has not changed since yesterday",
        "queue has 30 items; dispatch counter unchanged for 2 seconds",
        "lease owner reports success while follower has never received another record",
        "replica caught up after primary acknowledged writes",
    ],
)
def test_no_authoritative_active_integrity_or_progress_evidence(message):
    from loglens.domain.invariants import invariant_issue

    assert not invariant_issue(message)
