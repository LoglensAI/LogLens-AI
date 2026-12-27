"""Regression gates for durable detection, worker readiness and secret scanning."""

from __future__ import annotations

import os
import signal
import time

import pytest

from loglens import _vault
from loglens.application.board import Board
from loglens.application.collector import Collector
from loglens.application.helper import Helper, Looker, _rows
from loglens.domain.models import Anomaly
from loglens.domain.redact import redact
from loglens.domain.scoring import operation_degraded
from loglens.infrastructure.detection_spool import DetectionSpool
from loglens.infrastructure.log_store import LogStore
from loglens.infrastructure.metrics_store import MetricsStore


@pytest.fixture
def state(tmp_path, monkeypatch):
    path = tmp_path / "state"
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(path))
    monkeypatch.setenv("LOGLENS_RESULTS_DIR", str(path / "results"))
    monkeypatch.setenv("LOGLENS_KEY", "ab" * 32)
    return path


def test_durable_ticket_and_outcome_are_recovered(state):
    folder = state / "detection-pending"
    spool = DetectionSpool(folder, 64)
    spool.put("shop", b"FATAL secret-canary")
    ticket = spool.get(0)
    assert ticket and not spool.wait_for_capacity(64, 0)
    assert b"secret-canary" not in next(folder.glob("*.job")).read_bytes()
    spool.stage(ticket, {"levels": [[1, 1]], "found": []})
    with pytest.raises(OSError, match="owner"):
        DetectionSpool(folder, 64)
    spool.close()
    restored = DetectionSpool(folder, 64)
    assert restored.get(0) == ticket
    assert restored.outcome(ticket) == {"levels": [[1, 1]], "found": []}
    restored.complete(ticket)
    restored.close()
    final = DetectionSpool(folder, 64)
    assert final.empty()
    final.close()


def _collector(state):
    c = Collector(MetricsStore(state / "metrics.db"), logs=LogStore(state / "logs"))
    c.enable_durable_detection()
    c.require_worker = True
    c.looking = True
    return c


def test_acknowledged_critical_log_recovers_before_examination(state):
    c = _collector(state)
    assert c.lines("shop", [b"FATAL kernel panic: replay canary"], [time.time()]) == 1
    assert c.logs is not None and sum(c.logs.count(app="shop").values()) == 1
    c.close_detection()
    c.store.close()  # simulate loss of all in-memory detector state
    restarted = _collector(state)
    assert restarted._spool is not None
    ticket = restarted._spool.get(0)
    assert ticket
    restarted._work_ticket(ticket, None)
    assert restarted._spool.empty()
    rows = Board().rows()
    assert len(rows) == 1 and "replay canary" in rows[0]["title"]
    assert rows[0]["severity"] == "critical" and rows[0]["told"] == 1
    restarted.close_detection()
    restarted.store.close()


def test_crash_after_incident_commit_does_not_count_twice(state):
    c = _collector(state)
    assert c.lines("shop", [b"FATAL kernel panic: commit canary"], [time.time()]) == 1
    assert c._spool is not None
    ticket = c._spool.get(0)
    assert ticket
    levels, found = Looker().look(ticket.app, ticket.blob, durable=True)
    c._spool.stage(ticket, {"levels": list(levels.items()), "found": _rows(found)})
    c.board.commit_batch(ticket.id, ticket.app, found)
    c.close_detection()
    c.store.close()  # crash before acknowledging the ticket
    restarted = _collector(state)
    assert restarted._spool is not None
    ticket = restarted._spool.get(0)
    assert ticket
    restarted._work_ticket(ticket, None)
    assert restarted._spool.empty()
    (row,) = Board().rows()
    assert row["told"] == 1 and "commit canary" in row["title"]
    restarted.close_detection()
    restarted.store.close()


def test_failed_board_write_keeps_durable_work(state, monkeypatch):
    c = _collector(state)
    assert c.lines("shop", [b"FATAL kernel panic: board write canary"], [time.time()]) == 1
    assert c._spool is not None
    ticket = c._spool.get(0)
    assert ticket
    original = _vault.save

    def fail_board(path, data, name):
        if name == "problems":
            raise OSError("simulated failed incident commit")
        original(path, data, name)

    monkeypatch.setattr(_vault, "save", fail_board)
    with pytest.raises(OSError, match="incident commit"):
        c._work_ticket(ticket, None)
    assert c._spool.get(0) == ticket and c._spool.outcome(ticket)
    monkeypatch.setattr(_vault, "save", original)
    c._work_ticket(ticket, None)
    assert c._spool.empty() and Board().rows()[0]["told"] == 1
    c.close_detection()
    c.store.close()


def test_wrong_key_prevents_managed_admission(state, monkeypatch):
    c = _collector(state)
    assert c.lines("shop", [b"INFO confidential"], [time.time()]) == 1
    c.close_detection()
    c.store.close()
    monkeypatch.setenv("LOGLENS_KEY", "cd" * 32)
    with pytest.raises(_vault.VaultError):
        _collector(state)


def test_queue_full_rejects_before_storage(state, monkeypatch):
    from loglens.application import collector

    monkeypatch.setattr(collector, "WAITING", 64)
    monkeypatch.setattr(collector, "PAUSE", 0.01)
    c = _collector(state)
    c.lines("one", [b"x" * 64], [time.time()])
    with pytest.raises(collector.Busy):
        c.lines("two", [b"y"], [time.time()])
    assert c.logs is not None and sum(c.logs.count(app="two").values()) == 0
    c.close_detection()
    c.store.close()


def test_worker_readiness_checks_progress(state, monkeypatch):
    from loglens.application import collector

    c = _collector(state)
    monkeypatch.setattr(collector, "WORKER_STALL", 0.01)
    c._worker_started = time.monotonic() - 1
    assert "progress" in c.detection_health()
    with pytest.raises(collector.Busy):
        c.lines("a", [b"FATAL one"], [time.time()])
    c._worker_started = 0
    assert not c.detection_health()
    c.close_detection()
    c.store.close()


@pytest.mark.skipif(not hasattr(signal, "SIGSTOP"), reason="POSIX process suspension")
def test_stalled_helper_times_out_and_restarts(state, monkeypatch):
    from loglens.application import helper

    pool = Helper()
    try:
        pool.idle()
        assert pool._p is not None
        os.kill(pool._p.pid, signal.SIGSTOP)
        monkeypatch.setattr(helper, "HELPER_TIMEOUT", 0.3)
        began = time.monotonic()
        with pytest.raises(TimeoutError):
            pool.look("shop", b"FATAL panic")
        assert time.monotonic() - began < 5
        monkeypatch.setattr(helper, "HELPER_TIMEOUT", 10)
        levels, found = pool.look("shop", b"FATAL kernel panic: restarted", durable=True)
        assert sum(levels.values()) == 1 and found
    finally:
        pool.close()


@pytest.mark.parametrize(
    "header",
    [
        'Authorization: Digest username="alice", realm="local", response="SECRET-R"',
        "Proxy-Authorization: Basic SECRET-R",
        "Authorization: Digest username=alice,\r\n\tresponse=SECRET-R",
        "Cookie: theme=dark; app=SECRET-R",
        "cookie=theme=dark; app=SECRET-R",
    ],
)
def test_complete_sensitive_header_is_redacted(header):
    assert "SECRET-R" not in redact(header + "\nINFO normal operation")


def test_tab_runs_do_not_exhibit_polynomial_redaction():
    # Failed assignment lookahead after many tabs was the CodeQL finding.
    # Use a large enough input to distinguish linear from quadratic time;
    # keep the limit generous for heavily loaded CI workers.
    began = time.monotonic()
    text = "password=CANARY" + "\t" * 250_000 + "not_a_key" + "\t" * 250_000
    assert "CANARY" not in redact(text)
    assert time.monotonic() - began < 5


@pytest.mark.parametrize(
    "message",
    [
        "subscriber is suspended; pending backlog is accumulating",
        "store write-protected, new mutations are not persisted",
        "mirror synchronization halted, clients receive outdated versions",
        "every request uses the secondary path permanently",
        "primary recovered but commits remain blocked indefinitely",
    ],
)
def test_degraded_capability_with_independent_evidence(message):
    assert operation_degraded(message)


@pytest.mark.parametrize(
    "message",
    [
        "worker paused; queue has no backlog",
        "read-only replica is configured; reads continue",
        "replication snapshot refreshed; old data removed",
        "fallback path tested by one request",
        "never stopped accepting writes",
        "stopped accepting writes but recovered and resumed",
    ],
)
def test_ordinary_operation_does_not_sound_degraded(message):
    assert not operation_degraded(message)


def test_operational_severity_is_not_hidden_by_info_level(state):
    from loglens.domain.incident import assess_incident, item_level

    message = "ledger is read-only; incoming updates are discarded"
    item = {"level": "INFO", "message": message, "count": 1, "score": 0.7}
    assert item_level(item) == "ERROR"
    assert assess_incident([item], 1000)[0]
    assert item["level"] == "INFO"
    board = Board()
    row = board.add("ledger", Anomaly(level="INFO", message=message, score=0.7))
    assert row["level"] == "INFO" and row["severity"] == "error"
    assert row["incident_level"] == "ERROR"


class _Channel:
    name = "synthetic"
    deliveries: list = []
    broken: set[str] = set()

    def __init__(self, endpoint: str):
        self.endpoint = endpoint

    def send(self, app, anomaly, rca):
        if self.endpoint in self.broken:
            raise ConnectionError("controlled failure")
        self.deliveries.append((self.endpoint, app, anomaly.message, anomaly.level))


def test_alert_delivery_survives_restart_and_retries_per_channel(state):
    from loglens.infrastructure.alert_outbox import AlertOutbox

    _Channel.deliveries.clear()
    _Channel.broken = {"a"}
    folder = state / "alert-pending"
    outbox = AlertOutbox(folder, [_Channel("a"), _Channel("b")])
    a = Anomaly("ERROR", 0.9, "Authorization: Digest response=CANARY")
    a.delivery_id = "stable-ticket-1"
    assert outbox.dispatch(a, app="shop")
    assert outbox.dispatch(a, app="shop")  # repeated before delivery is idempotent
    assert outbox.stats()["pending"] == 2
    assert all(b"CANARY" not in p.read_bytes() for p in folder.glob("*.alert"))
    assert outbox.deliver_once() and outbox.deliver_once()
    assert _Channel.deliveries == [("b", "shop", "Authorization: <redacted>", "ERROR")]
    assert outbox.stats()["pending"] == 1
    _Channel.broken.clear()
    restarted = AlertOutbox(folder, [_Channel("a"), _Channel("b")])
    assert restarted.deliver_once()
    assert restarted.stats()["pending"] == 0
    assert _Channel.deliveries[-1][0] == "a"


def test_pending_alert_cannot_be_rerouted_by_config_change(state):
    from loglens.infrastructure.alert_outbox import AlertOutbox

    folder = state / "alert-pending"
    outbox = AlertOutbox(folder, [_Channel("original")])
    outbox.dispatch(Anomaly("FATAL", 0.99, "kernel panic"))
    changed = AlertOutbox(folder, [_Channel("different")])
    assert "no matching" in changed.health()
    assert not changed.deliver_once() and changed.stats()["pending"] == 1


def test_turbo_partial_temporal_scan_cannot_pass_critical_gate(state, monkeypatch):
    import json

    from typer.testing import CliRunner

    from loglens.detection import turbo
    from loglens.interface.cli import app

    state.mkdir(exist_ok=True)
    path = state / "healthy.log"
    path.write_text("INFO healthy\n" * 5)
    monkeypatch.setattr(turbo, "TEMPORAL_MAX_LINES", 1)
    result = CliRunner().invoke(
        app,
        [
            "analyze",
            str(path),
            "--turbo",
            "--workers",
            "1",
            "--fail-on",
            "error",
            "--format",
            "json",
            "--no-learn",
        ],
    )
    assert result.exit_code == 3, result.output
    assert json.loads(result.stdout)["coverage"]["temporal_checked"] is False


def test_silence_checkpoint_reloads_without_new_log(state):
    from loglens.application.stream import StreamWatch

    now = [time.monotonic()]
    watch = StreamWatch(clock=lambda: now[0], app="expected-service", deeper=False)
    for minute in range(65):
        watch.feed(b"INFO successful work\n" * 9 + b"INFO successful work")
        now[0] += 60
    looker = Looker(remember=True, durable=True)
    looker.streams["expected-service"] = watch
    looker._save_silence()

    restarted = Looker(remember=True, durable=True)
    quiet = restarted._quiet["expected-service"]
    quiet._clock = lambda: quiet.judge._since + 1800
    quiet.judge.clock = quiet._clock
    assert any("No lines received" in a.message for a in restarted.idle()["expected-service"])


def test_pending_data_is_in_key_rotation_not_automatic_expiry(state, monkeypatch):
    from loglens.application import stored_data
    from loglens.infrastructure.alert_outbox import AlertOutbox

    folder = state / "detection-pending"
    spool = DetectionSpool(folder, 100)
    spool.put("app", b"ERROR pending")
    ticket = spool.get(0)
    assert ticket
    spool.stage(ticket, {"levels": [[1, 1]], "found": []})
    spool.close()
    AlertOutbox(state / "alert-pending", [_Channel("one")]).dispatch(
        Anomaly("ERROR", 0.9, "pending")
    )
    items = [i for i in stored_data.stored() if i.pending]
    assert len(items) == 3
    for item in items:
        os.utime(item.path, (0, 0))
    assert not {i.path for i in items} & set(stored_data.purge(1))
    monkeypatch.setenv("LOGLENS_KEY", "cd" * 32 + "\n" + "ab" * 32)
    done, errors = stored_data.encrypt_again()
    assert done >= 3 and not errors
    monkeypatch.setenv("LOGLENS_KEY", "cd" * 32)
    for item in items:
        stored_data.check(item)


def test_active_writer_prevents_pending_purge_and_rotation(state):
    from loglens.application import stored_data

    spool = DetectionSpool(state / "detection-pending", 100)
    try:
        spool.put("app", b"ERROR pending")
        with pytest.raises(OSError, match="owner"):
            stored_data.purge(0)
        done, errors = stored_data.encrypt_again()
        assert done == 0 and errors and spool.get(0)
    finally:
        spool.close()
