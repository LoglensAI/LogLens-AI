"""Acceptance tests for critical telemetry, secure release, and route isolation."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

import numpy as np
import pytest
from typer.testing import CliRunner

from loglens.application.api import analyze_entries, apply_model
from loglens.application.board import Board
from loglens.application.rules import Rules, RulesError, Watcher, read, require_heartbeat_coverage
from loglens.application.stream import StreamWatch
from loglens.application.watching import Watching
from loglens.detection.taught import Answer, Known, Taught
from loglens.detection.templates import template_key
from loglens.detection.turbo import scan_file
from loglens.domain.incident import effective_level
from loglens.domain.invariants import invariant_issue, qualified_template
from loglens.domain.models import Anomaly, LogEntry
from loglens.domain.redact import redact
from loglens.domain.scoring import benign_assertion
from loglens.infrastructure.alert_outbox import AlertOutbox
from loglens.infrastructure.log_store import LogStore
from loglens.infrastructure.metrics_store import MetricsStore
from loglens.interface.cli import app

HEALTHY = "invariant=conservation expected=100 observed=100"
VIOLATION = "invariant=conservation expected=100 observed=101"
HEARTBEAT = """
[[alert]]
name = "Payments heartbeat"
when = 'heartbeat("payment_heartbeat_ok") missing for 30s'
app = "payments"
severity = "critical"
repeat = "1m"
"""


@pytest.fixture
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path))
    monkeypatch.setenv("LOGLENS_RESULTS_DIR", str(tmp_path / "results"))
    monkeypatch.setenv("LOGLENS_KEY", "bc" * 32)
    return tmp_path


@pytest.mark.parametrize(
    "message",
    [
        VIOLATION,
        "invariant=conservation expected=9 actual=4",
        "invariant=conservation expected=-12.45 actual=-12.47 tolerance=0.01",
        "invariant=conservation expected=999999999999999999 observed=999999999999999998",
        '{"invariant":"conservation","expected":15,"observed":12}',
        "invariant=progress pending=18 attempts=7 completed_delta=0",
        "balance on disk is 5260 but the end-of-day report shows 0; customer credits have disappeared",
        "invoice items return to the head of the work list after each attempt; completed counter is always zero",
        "settlement reconciliation expected count=125 actual count=124; one record missing",
        "audit migration finished; source records=250 destination records=249; discrepancy",
        "workers repeatedly requeue jobs with zero progress",
        "messages are redelivered every attempt; delivered total remains zero",
    ],
)
def test_explicit_or_conjunctive_evidence(message):
    assert invariant_issue(message), message
    assert effective_level("DEBUG", message) == "CRITICAL"


@pytest.mark.parametrize(
    "message",
    [
        HEALTHY,
        "invariant=conservation expected=10 observed=9 tolerance=1",
        "invariant=conservation expected=100 observed=99 tolerance=2",
        "invariant=conservation expected=NaN observed=100",
        "invariant=conservation expected=2 observed=1 expected=3",
        "invariant=conservation expected=2 observed=1 expected=unknown",
        "invariant=conservation expected=2 observed=1 actual=1",
        "invariant=conservation expected=2 observed=1 tolerance=unknown",
        "invariant=conservation expected=2 observed=1 tolerance=-1",
        "invariant=conservation expected=2 observed=1kg",
        "invariant=conservation expected=2 observed=1%",
        "invariant=progress pending=0 attempts=10 completed_delta=0",
        "invariant=progress pending=3 attempts=2 completed_delta=0",
        "invariant=progress pending=3 attempts=3 completed_delta=1",
        "invariant=progress pending=3.1 attempts=3 completed_delta=0",
        "expected response time=100 actual=200",
        "source count=250 destination count=249; migration in progress; record pending replication",
        "audit expected total=100 observed total=99; within tolerance; no mismatch",
        "one item requeued; no completions yet",
        "jobs retry repeatedly; completed counter is 11",
        "workers never requeued; no jobs complete because queue empty",
        "work requeued repeatedly; no progress but processing resumed",
    ],
)
def test_ambiguous_or_healthy_observations_do_not_escalate(message):
    assert not invariant_issue(message), message


@pytest.mark.parametrize(
    "message",
    [
        "single customer request returned HTTP 429; other customers served normally",
        "expired security audit records purged according to the scheduled retention policy",
    ],
)
def test_scoped_benign_observation(message):
    assert benign_assertion(message)
    assert effective_level("INFO", message) == "INFO"


def test_grouping_one_late_invariant_not_lost_or_misattributed(state):
    messages = [HEALTHY] * 100 + [VIOLATION] + [HEALTHY] * 100
    assert template_key(HEALTHY) == template_key(VIOLATION)
    assert qualified_template(template_key(HEALTHY), HEALTHY) != qualified_template(
        template_key(VIOLATION), VIOLATION
    )
    data = "\n".join(
        json.dumps({"level": "INFO", "service": "payments", "message": m}) for m in messages
    )
    path = state / "mixed.jsonl"
    path.write_text(data + "\n")
    watch = StreamWatch(taught=None, app="payments")
    alerts = watch.feed(data.encode())
    assert any(
        a.message == VIOLATION and effective_level(a.level, a.message) == "CRITICAL" for a in alerts
    )
    assert not any(
        a.message == HEALTHY and effective_level(a.level, a.message) == "CRITICAL" for a in alerts
    )
    entries = [LogEntry(level="INFO", message=m, service="payments") for m in messages]
    answer = Answer("invariant=conservation", False, part=True)
    res = analyze_entries(entries, known=Known(Taught([answer])))
    assert any(a.message == VIOLATION for a in res.anomalies)
    assert not any(
        a.message == HEALTHY and effective_level(a.level, a.message) == "CRITICAL"
        for a in res.anomalies
    )
    turbo = scan_file(str(path), workers=1)
    assert turbo.parsed_lines == len(messages)
    assert any(a.sample == VIOLATION and a.count == 1 for a in turbo.anomalies())
    for opts in ([], ["--turbo", "--workers", "1"], ["--parallel", "--workers", "1"]):
        r = CliRunner().invoke(
            app,
            ["analyze", str(path), "--format", "json", "--no-learn", "--fail-on", "error", *opts],
        )
        assert r.exit_code == 2, r.output
        assert VIOLATION in r.output


def test_models_and_taught_cannot_hide_a_measured_violation(state, monkeypatch):
    taught = Taught([Answer("invariant=conservation", False, part=True)])
    watch = StreamWatch(taught=lambda: taught, app="payments")
    payload = json.dumps({"level": "INFO", "message": VIOLATION, "service": "payments"}).encode()
    assert any(a.message == VIOLATION for a in watch.feed(payload))
    res = analyze_entries([LogEntry(level="INFO", message=VIOLATION)])
    from loglens.application import models

    class Model:
        def predict(self, entries, scores):
            return (
                np.zeros(len(entries), dtype=bool),
                np.zeros(len(entries)),
                np.zeros(len(entries), dtype=bool),
            )

    monkeypatch.setattr(models, "find", lambda path: Model())
    repaired = apply_model(res, "dummy")
    assert repaired.detection.flagged[0] and repaired.anomalies[0].message == VIOLATION


def test_board_does_not_reuse_healthy_sample(state):
    board = Board(state / "board")
    good = board.add("payments", Anomaly("INFO", 0.8, HEALTHY))
    bad = board.add("payments", Anomaly("INFO", 0.95, VIOLATION))
    assert good["id"] != bad["id"]
    assert bad["incident_level"] == "CRITICAL" and bad["sample"] == VIOLATION


def test_required_heartbeat_never_seen_restart_and_long_absence(state):
    path = state / "rule-state"
    rule = read(
        {
            "alert": [
                {
                    "name": "HB",
                    "app": "payments",
                    "when": 'heartbeat("payment_heartbeat_ok") missing for 30s',
                    "severity": "critical",
                    "repeat": "1m",
                }
            ]
        }
    ).alerts[0]
    require_heartbeat_coverage(Rules([rule]), ["payments"])
    with pytest.raises(RulesError, match="inventory"):
        require_heartbeat_coverage(Rules([rule]), ["payments", "inventory"])
    now, values, told = [1_800_000_000.0], [], []

    def count(query, app_name, since, until):
        assert query == "payment_heartbeat_ok" and app_name == "payments"
        return sum(since <= value <= until for value in values)

    def watcher():
        return Watcher(
            Rules([rule]),
            lambda *_: [],
            lambda _r, a: told.append(a),
            count,
            lambda: now[0],
            path,
            count_heartbeat=count,
        )

    w = watcher()
    w.look()
    assert told[-1].level == "CRITICAL"
    w = watcher()
    w.look()
    assert len(told) == 1
    now[0] += 8 * 86_400
    w.look()
    assert len(told) == 2 and "goes on" in told[-1].message
    values.append(now[0])
    w.look()
    assert told[-1].message == "OK again: HB"
    now[0] += 31
    w.look()
    assert told[-1].message == "HB"
    with pytest.raises(RulesError, match="log store"):
        Watcher(Rules([rule]), lambda *_: [], lambda *_: None).values(rule, now[0])


def test_critical_profile_reload_rejects_missing_heartbeat(state):
    file = state / "rules.toml"
    file.write_text(HEARTBEAT)
    store = MetricsStore(state / "metrics.db")
    logs = LogStore()
    w = Watching(store, logs, file, lambda *_: None, durable=True, critical_apps=["payments"])
    assert "recent evaluation" in w.health()
    w.step()
    assert not w.health()
    file.write_text("# removed required heartbeat\n")
    w.reload()
    assert "reload failed" in w.health() and w.watcher.rules.alerts[0].heartbeat
    file.write_text(HEARTBEAT + "\n# fixed\n")
    w.reload()
    assert not w.health()
    w._last_success = time.monotonic() - 46
    assert "recent evaluation" in w.health()
    store.close()


def test_critical_rule_series_overflow_is_visible(state):
    now = time.time()
    store = MetricsStore(state / "m.db")
    rule = read(
        {"alert": [{"name": "Many", "promql": "some_metric > 0", "severity": "critical"}]}
    ).alerts[0]
    store.append([("some_metric", {"job": f"job{i}"}, now, 1.0) for i in range(51)])
    delivered = []
    w = Watcher(Rules([rule]), store.select, lambda _, a: delivered.append(a), clock=lambda: now)
    w.look()
    assert "too many series" in w.problems["Many"]
    assert [a.message for a in delivered] == ["Many [measurement unavailable]"]
    assert delivered[0].level == "CRITICAL"
    store.close()


def test_critical_mode_refuses_unsafe_flags():
    r = CliRunner().invoke(app, ["serve", "--critical-mode", "--no-logs"])
    assert r.exit_code == 2 and "durable detector" in r.output
    r = CliRunner().invoke(app, ["serve", "--critical-app", "payments"])
    assert r.exit_code == 2 and "requires --critical-mode" in r.output


def test_slow_destination_does_not_hold_healthy_route_or_reorder(state):
    blocked, release, fast_done = threading.Event(), threading.Event(), threading.Event()
    fast, slow = [], []

    class Slow:
        name = "slow"

        def send(self, app_name, alert, rca):
            blocked.set()
            assert release.wait(5)
            slow.append(alert.message)

    class Fast:
        name = "fast"

        def send(self, app_name, alert, rca):
            fast.append(alert.message)
            if len(fast) == 2:
                fast_done.set()

    outbox = AlertOutbox(state / "pending", [Slow(), Fast()])
    for message in ("one", "two"):
        assert outbox.dispatch(Anomaly("CRITICAL", 0.95, message), None, "payments")
    stop = threading.Event()
    runner = threading.Thread(target=outbox.run, args=(stop,), daemon=True)
    runner.start()
    try:
        assert blocked.wait(2)
        assert fast_done.wait(2)
        assert fast == ["one", "two"] and not slow
        release.set()
        deadline = time.monotonic() + 3
        while outbox.stats()["pending"] and time.monotonic() < deadline:
            time.sleep(0.02)
        assert slow == ["one", "two"] and outbox.stats()["pending"] == 0
    finally:
        release.set()
        stop.set()
        runner.join(3)


def test_release_never_downgrades_crypto_or_uses_unpinned_fallback():
    root = Path(__file__).resolve().parents[1]
    assert '"cryptography>=50.0.0"' in (root / "pyproject.toml").read_text()
    for lock in (root / "ci/requirements").glob("*.txt"):
        assert "\ncryptography==51.0.1 " in lock.read_text(), lock
    assert not (root / "ci/requirements/mac-intel.in").exists()
    assert not (root / "ci/requirements/mac-intel.txt").exists()
    assert "mac-intel" not in (root / ".github/workflows/platforms.yml").read_text()
    release = (root / ".github/workflows/release-binaries.yml").read_text()
    assert "pip install . pyinstaller" not in release
    assert "pip install --require-hashes -r ci/requirements/release.txt" in release
    assert "FROM ubuntu:24.04@sha256:" in (root / "scripts/server_logs/Dockerfile").read_text()


@pytest.mark.parametrize(
    "message",
    [
        "session reference alphaexample",
        '{"sessionReference":"alphaexample"}',
        "session_ref=alphaexample",
    ],
)
def test_session_reference_privacy(message):
    assert "alphaexample" not in redact(message)


@pytest.mark.parametrize("marker", ["*", "-error", "level:info", "foo bar", "/foo/"])
def test_heartbeat_requires_literal_success_marker(marker):
    with pytest.raises(RulesError, match="literal"):
        read(
            {
                "alert": [
                    {
                        "name": "HB",
                        "app": "payments",
                        "severity": "critical",
                        "when": f'heartbeat("{marker}") missing for 30s',
                    }
                ]
            }
        )


def test_heartbeat_lookalikes_never_satisfy_success(state):
    log = LogStore(state / "logs")
    store = MetricsStore(state / "metrics.db")
    path = state / "rules.toml"
    path.write_text(HEARTBEAT)
    watch = Watching(store, log, path, lambda *_: None, durable=True, critical_apps=["payments"])
    now = time.time()
    # Stub only the storage retrieval boundary; the actual lookup is also
    # exercised by the managed-process drill with real ingestion.
    from loglens.infrastructure.log_store import Line

    samples = [
        Line(now, "payments", "ERROR payment_heartbeat_ok failed"),
        Line(now, "payments", '{"level":"ERROR","message":"payment_heartbeat_ok"}'),
        Line(now, "payments", "INFO payment_heartbeat_ok=false"),
    ]
    watch.logs.search = lambda *_a, **_k: samples
    assert watch._count_heartbeat("payment_heartbeat_ok", "payments", now - 30, now) == 0
    samples.append(Line(now, "payments", '{"level":"INFO","message":"payment_heartbeat_ok"}'))
    assert watch._count_heartbeat("payment_heartbeat_ok", "payments", now - 30, now) == 1


@pytest.mark.parametrize(
    "message",
    [
        "daily settlement audit expected amount=729.35 observed amount=729.35; no mismatch",
        "backup integrity check passed, no corrupt records found",
        "verification completed without discrepancies",
    ],
)
def test_negated_integrity_failure_does_not_page(message):
    from loglens.domain.scoring import tells_of_none

    assert tells_of_none(message)
    assert not tells_of_none(message + "; backup failed")
    assert not invariant_issue(message)


@pytest.mark.parametrize(
    "message",
    [
        "every user authentication request is rejected; no users can sign in",
        "replication stream has diverged; replica writes conflicting values to primary database",
        "all portal authentication requests are denied; users cannot log in",
        "replica stream diverged and commits inconsistent versions to the primary",
    ],
)
def test_detected_quiet_critical_incident_has_error_gate_severity(message):
    assert effective_level("INFO", message) == "CRITICAL"


@pytest.mark.parametrize(
    "message",
    [
        "single authentication request rejected; other users signed in normally",
        "replication stream has diverged but no conflicting values were written to primary",
        "simulation verified replica diverged and commits conflicting values to primary; test passed",
    ],
)
def test_critical_escalation_controls(message):
    assert effective_level("INFO", message) == "INFO"


def test_rule_alerts_survive_windows_epoch_conversion_failure(state, monkeypatch):
    """Model the Windows C-runtime local-time conversion failure from CI."""
    from datetime import datetime

    from loglens.application import rules as rule_module

    class WindowsEpoch(datetime):
        @classmethod
        def fromtimestamp(cls, when, tz=None):
            if when < 86400:
                raise OSError(22, "Invalid argument")
            return super().fromtimestamp(when, tz)

    monkeypatch.setattr(rule_module, "datetime", WindowsEpoch)
    rules = Rules([rule_module.Rule("critical", query="vector(1)", severity="critical")])
    path = state / "rule-state"
    now = [100.0]
    attempted = []

    def fail(_rule, event):
        attempted.append(event)
        raise OSError("simulated delivery failure")

    first = Watcher(rules, lambda *_: [], fail, clock=lambda: now[0], state_path=path)
    first.look()
    assert attempted and first.states["critical"][()].pending
    assert attempted[0].timestamp == "1970-01-01T00:01:40+00:00"
    assert first.as_prometheus("alerts")["alerts"][0]["activeAt"] == attempted[0].timestamp

    now[0] += 15
    delivered = []
    second = Watcher(
        rules,
        lambda *_: [],
        lambda _, event: delivered.append(event),
        clock=lambda: now[0],
        state_path=path,
    )
    second.values = lambda *_: []  # type: ignore[method-assign]
    second.look()
    assert [a.message for a in delivered] == ["critical", "OK again: critical"]
    assert delivered[0].delivery_id == attempted[0].delivery_id
    assert delivered[0].timestamp == attempted[0].timestamp
    assert delivered[1].timestamp == "1970-01-01T00:01:55+00:00"
    assert not second.problems
