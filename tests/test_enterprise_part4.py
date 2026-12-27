"""Critical detection, durable rule transition and logical record regression gates."""

from __future__ import annotations

import json
import time

import pytest

from loglens import _vault
from loglens.application.collector import Pile, clean_event
from loglens.application.rules import Rule, Rules, Watcher
from loglens.application.stream import StreamWatch
from loglens.domain.incident import effective_level
from loglens.domain.models import Anomaly
from loglens.domain.redact import redact
from loglens.domain.scoring import critical_impact
from loglens.infrastructure.alert_outbox import AlertOutbox
from loglens.infrastructure.detection_spool import DetectionSpool


@pytest.fixture
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path))
    monkeypatch.setenv("LOGLENS_RESULTS_DIR", str(tmp_path / "results"))
    monkeypatch.setenv("LOGLENS_KEY", "ab" * 32)
    return tmp_path


@pytest.mark.parametrize(
    ("message", "impact"),
    [
        ("two primaries elected for one shard; divergent state served", "replica consistency"),
        ("pending queue messages accumulate; acknowledgements ceased", "delivery stalled"),
        ("all login attempts redirect repeatedly; no session issued", "authentication unavailable"),
        ("fsync disabled; committed writes survive only in memory", "durability loss"),
        ("every executor waits on a lock; no jobs complete", "execution stalled"),
        ("zero healthy backend targets; dropping requests", "route or dependency unavailable"),
        ("acknowledged database mutations are not on disk", "acknowledged data not durable"),
        (
            "consumer offsets frozen while broker high watermark advances",
            "pipeline progress stalled",
        ),
        ("100% requests returned HTTP 503", "complete request failure"),
        ("every audit record removed unexpectedly", "unexpected audit data removal"),
        (
            "card charged successfully; order record absent; cannot reconcile",
            "transaction inconsistency",
        ),
    ],
)
def test_critical_assertions_are_not_hidden_by_info(message, impact):
    assert critical_impact(message) == impact
    assert effective_level("INFO", message) == "CRITICAL"
    # First log, no training or healthy warmup.
    clock = lambda: 1_800_000_000.0  # noqa: E731
    watch = StreamWatch(clock=clock, app="shop", taught=None)
    blob = json.dumps({"level": "INFO", "message": message, "service": "shop"}).encode()
    found = watch.feed(blob)
    assert any(
        a.message == message and effective_level(a.level, a.message) == "CRITICAL" for a in found
    )


@pytest.mark.parametrize(
    "message",
    [
        "all backends unavailable earlier but connectivity restored and requests succeeded",
        "no customer transactions were dropped during failover",
        "two leaders elected; no divergent data detected",
        "integration test verified that rejected transactions are rolled back",
        "user entered an invalid coupon; checkout accepted after correction",
        "all requests served during planned switchover",
        "one login denied for invalid password; other users signed in normally",
    ],
)
def test_benign_context_does_not_escalate(message):
    assert not critical_impact(message)
    assert effective_level("INFO", message) == "INFO"


@pytest.mark.parametrize(
    "key", ["credentials", "clientCredentials", "apiKeys", "refresh_tokens", "private-keys"]
)
def test_explicit_plural_secret_containers_are_redacted(key):
    message = json.dumps({key: {"value": "SYNTHETIC_AUDIT_VALUE"}, "status": "ok"})
    output = redact(message)
    assert "SYNTHETIC_AUDIT_VALUE" not in output
    assert '"status": "ok"' in output
    event = clean_event(
        {"error": "failed", "context": {key: {"value": "SYNTHETIC_AUDIT_VALUE"}}}, time.time()
    )
    assert "SYNTHETIC_AUDIT_VALUE" not in str(event)


def test_multiline_ticket_counts_survive_restart_and_old_ticket(state):
    folder = state / "queue"
    spool = DetectionSpool(folder, 1000)
    spool.put("app", b"ERROR failed\nFATAL panic\nINFO another record", 2)
    ticket = spool.get(0)
    assert ticket is not None and ticket.lines == 2 and ticket.physical_lines == 3
    spool.close()
    spool = DetectionSpool(folder, 1000)
    assert spool.get(0) == ticket and spool.snapshot()[1] == 2
    spool.complete(ticket)
    spool.close()


def test_pile_preserves_logical_records_while_coalescing():
    p = Pile()
    assert p.put("app", b"ERROR failed\nFATAL panic", records=1)
    assert p.put("app", b"INFO another record", records=1)
    assert p.snapshot()[1] == 2
    assert p.get_counted(0) == ("app", b"ERROR failed\nFATAL panic\nINFO another record", 2)


class Channel:
    name = "synthetic"
    deliveries = []

    def __init__(self, endpoint):
        self.endpoint = endpoint

    def send(self, app, a, rca):
        self.deliveries.append((self.endpoint, a.message))


def test_named_route_selection_reload_and_restart(state):
    a, b = Channel("a"), Channel("b")
    out = AlertOutbox(state / "rule-alert-pending", [a, b])
    event = Anomaly("CRITICAL", 0.95, "critical rule")
    event.delivery_id = "rule:stable"
    out.dispatch(event, channels=[b])
    assert out.stats()["pending"] == 1
    out.configure([a])
    assert "no matching" in out.health() and not out.deliver_once()
    restarted = AlertOutbox(state / "rule-alert-pending", [a, b])
    Channel.deliveries.clear()
    assert restarted.deliver_once()
    assert Channel.deliveries == [("b", "critical rule")]


def test_failed_rule_acceptance_replayed_even_after_condition_clears(state):
    rules = Rules([Rule("critical", query="vector(1)", severity="critical")])
    path = state / "rule-state"
    now = [100.0]
    attempted = []

    def fail(rule, event):
        attempted.append(event.delivery_id)
        raise OSError("simulated failure")

    first = Watcher(rules, lambda *_: [], fail, clock=lambda: now[0], state_path=path)
    first.look()
    assert first.problems and first.states["critical"][()].pending
    assert attempted and _vault.is_encrypted(path.read_bytes())
    now[0] += 15
    done = []
    # Rule no longer true after the restart. The prior transition is replayed first.
    second = Watcher(
        rules, lambda *_: [], lambda _, a: done.append(a), clock=lambda: now[0], state_path=path
    )
    second.values = lambda *_: []  # type: ignore[method-assign]
    second.look()
    assert [(a.message, a.delivery_id) for a in done][0] == ("critical", attempted[0])
    assert [a.message for a in done] == ["critical", "OK again: critical"]
    assert not second.problems


def test_repeat_timer_survives_restart_and_changed_route_is_not_used(state):
    rules = Rules([Rule("critical", query="vector(1)", severity="critical", repeat=3600)])
    path = state / "rule-state"
    now = [100.0]
    delivered = []
    fail = lambda *_: (_ for _ in ()).throw(OSError("failed"))  # noqa: E731
    watcher = Watcher(
        rules,
        lambda *_: [],
        fail,
        clock=lambda: now[0],
        state_path=path,
        route_token=lambda _: "original",
    )
    watcher.look()
    now[0] += 15
    changed = Watcher(
        rules,
        lambda *_: [],
        lambda _, a: delivered.append(a),
        clock=lambda: now[0],
        state_path=path,
        route_token=lambda _: "different",
    )
    changed.look()
    assert not delivered and changed.problems
    restored = Watcher(
        rules,
        lambda *_: [],
        lambda _, a: delivered.append(a),
        clock=lambda: now[0],
        state_path=path,
        route_token=lambda _: "original",
    )
    restored.look()
    assert len(delivered) == 1
    now[0] += 30
    again = Watcher(
        rules,
        lambda *_: [],
        lambda _, a: delivered.append(a),
        clock=lambda: now[0],
        state_path=path,
        route_token=lambda _: "original",
    )
    again.look()
    assert len(delivered) == 1


def test_rule_state_and_outbox_rotate_together(state, monkeypatch):
    from loglens.application.stored_data import encrypt_again, purge

    path = state / "rule-state"
    _vault.save(path, b"{}", "alert rule state")
    out = AlertOutbox(state / "rule-alert-pending", [Channel("a")])
    out.dispatch(Anomaly("CRITICAL", 0.95, "test"))
    monkeypatch.setenv("LOGLENS_KEY", "cd" * 32 + "\n" + "ab" * 32)
    done, errors = encrypt_again()
    assert done == 2 and not errors
    monkeypatch.setenv("LOGLENS_KEY", "cd" * 32)
    assert _vault.load(path, "alert rule state") == b"{}"
    assert AlertOutbox(state / "rule-alert-pending", [Channel("a")]).stats()["pending"] == 1
    assert not purge(1)
