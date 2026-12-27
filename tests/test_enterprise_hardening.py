"""Independent buyer regressions. All endpoints/data are local and synthetic."""

import socket
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from loglens import _net


def test_redirect_does_not_forward_credentials_across_ports():
    seen = []

    class Target(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.headers.get("Authorization"))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    target = HTTPServer(("127.0.0.1", 0), Target)

    class Redirect(Target):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{target.server_port}/")
            self.end_headers()

    source = HTTPServer(("127.0.0.1", 0), Redirect)
    for server in (source, target):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{source.server_port}/",
            headers={"Authorization": "Bearer synthetic-test"},
        )
        with pytest.raises(urllib.error.HTTPError, match="was not followed"):
            _net.urlopen(req, timeout=3)
        assert seen == []
    finally:
        for server in (source, target):
            server.shutdown()
            server.server_close()


@pytest.mark.parametrize(
    "dest",
    [
        "https://example.test/a",
        "http://example.test:81/a",
        "http://other.test/a",
        "http://user@example.test/a",
    ],
)
def test_cross_origin_redirects_are_rejected(dest):
    handler = _net._SameHostOnly()
    with pytest.raises(urllib.error.HTTPError):
        handler.redirect_request(
            urllib.request.Request("http://example.test/x"), None, 302, "redirect", {}, dest
        )


def test_resolved_metadata_is_rejected_before_connect(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 80))],
    )
    with pytest.raises(_net.ForbiddenAddress):
        _net._connect(("synthetic.test", 80), 1)


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ('password="FAKE pass phrase" next=ok', "FAKE pass phrase"),
        ("password: FAKE pass phrase", "FAKE pass phrase"),
        ('{"client_secret":"foo bar \\"escaped\\" baz","status":"ok"}', "foo bar"),
        ("api_key='ab cd'", "ab cd"),
        ('password="' + "very-long-secret " * 400, "very-long-secret"),
        ("Authorization: Bearer test-token", "test-token"),
    ],
)
def test_explicit_secret_values_are_redacted(text, secret):
    from loglens.domain.redact import redact

    result = redact(text)
    assert secret not in result
    assert "<redacted>" in result


@pytest.mark.parametrize("stamp", ["2026-12-26T15:30:00.125+05:30", "2026-12-26 05:00:00.125-0500"])
def test_offline_timestamp_normalizes_explicit_offset(stamp):
    from loglens.application.results_store import to_epoch
    from loglens.detection.templates import parse_timestamp
    from loglens.detection.timeutil import parse_ts

    utc = "2026-12-26T10:00:00.125Z"
    assert parse_ts(stamp) == parse_ts(utc)
    assert parse_timestamp(stamp) == parse_timestamp(utc)
    assert to_epoch(stamp) == to_epoch(utc)


def test_parallel_incident_matches_canonical_classification():
    from pathlib import Path

    from loglens.application.parallel_scan import parallel_analyze_file

    fixture = str(Path(__file__).parents[1] / "testlogs/point_fatal.log")
    report = parallel_analyze_file(fixture, workers=1)
    assert report["incident"] is True
    assert report["complete"] is True


def test_pool_unavailable_never_runs_task_in_parent(monkeypatch):
    from loglens.infrastructure import workerpool

    def unavailable(*args, **kwargs):
        raise PermissionError("synthetic restricted IPC")

    def impossible(_):
        pytest.fail("task executed without process isolation")

    monkeypatch.setattr(workerpool, "_run_batch", unavailable)
    result = workerpool.run_pool(impossible, [1, 2], workers=2)
    assert all(isinstance(x, workerpool.TaskError) for x in result)


def test_running_detector_backpressure_rejects_before_storage(tmp_path, monkeypatch):
    from loglens.application import collector
    from loglens.infrastructure.log_store import LogStore
    from loglens.infrastructure.metrics_store import MetricsStore

    monkeypatch.setattr(collector, "WAITING", 64)
    monkeypatch.setattr(collector, "PAUSE", 0.01)
    logs = LogStore(tmp_path / "logs")
    receiver = collector.Collector(MetricsStore(tmp_path / "m.db"), logs=logs)
    receiver.looking = True
    receiver.lines("one", [b"INFO " + b"a" * 48], [1.0])
    with pytest.raises(collector.Busy):
        receiver.keep_batches(
            {"two": ([b"INFO " + b"b" * 32], [2.0]), "three": ([b"FATAL test"], [3.0])}
        )
    assert logs.count(app="two")[0] == logs.count(app="three")[0] == 0
    assert receiver.skipped == 0
    receiver.detection_metrics()
    assert "loglens_detection_queue_lines" in receiver.metrics.text()


def test_fsync_failure_prevents_ack_and_retry_rewinds(tmp_path, monkeypatch):
    import os

    from loglens.infrastructure.log_store import LogStore

    logs = LogStore(tmp_path / "logs")
    logs.append("shop", [b"INFO first"], [1.0])
    real = os.fsync

    def failed(_fd):
        raise OSError("simulated fsync failure")

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", failed)
        with pytest.raises(OSError, match="simulated"):
            logs.append("shop", [b"INFO second"], [2.0])
    assert os.fsync is real
    logs.append("shop", [b"INFO second"], [2.0])
    assert LogStore(tmp_path / "logs").count(app="shop")[0] == 2


def test_event_secret_values_are_masked_by_key():
    from loglens.application.collector import clean_event

    event = clean_event(
        {
            "values": {"password": "synthetic phrase", "order": "123"},
            "context": {"client_secret": "synthetic secret"},
        },
        1.0,
    )
    assert event["values"]["password"] == event["context"]["client_secret"] == "<redacted>"
    assert event["values"]["order"] == "123"


def test_structured_and_camelcase_secret_fields():
    from loglens.domain.redact import redact

    for text in (
        '{"clientSecret":{"part":"fake-first","more":"fake-second"}}',
        '{"accessToken":["fake-first","fake-second"]}',
    ):
        result = redact(text)
        assert "fake-first" not in result and "fake-second" not in result


def test_server_read_role_does_not_ingest_or_mutate(tmp_path):
    import http.client

    from loglens.application.collector import Collector, make_server
    from loglens.infrastructure.log_store import LogStore
    from loglens.infrastructure.metrics_store import MetricsStore

    read = "test-read-token-0001"
    admin = "test-admin-token-0001"
    server = make_server(
        Collector(MetricsStore(tmp_path / "m.db"), logs=LogStore(tmp_path / "logs")),
        "127.0.0.1",
        0,
        admin,
        read_token=read,
    )
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def request(method, path, token, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
        try:
            conn.request(method, path, body=body, headers={"Authorization": f"Bearer {token}"})
            response = conn.getresponse()
            response.read()
            return response.status
        finally:
            conn.close()

    try:
        assert request("GET", "/v1/count", read) == 200
        assert request("POST", "/api/v1/query", read, "query=up") == 200
        assert request("POST", "/v1/lines", read, "INFO test") == 401
        assert request("POST", "/v1/problems/done", read, "{}") == 401
        assert request("POST", "/api/v1/write", read, "") == 401
        assert request("GET", "/v1/peer", read) == 401
        assert request("POST", "/v1/lines", admin, "INFO test") == 200
    finally:
        server.shutdown()
        server.server_close()


def test_managed_server_rejects_ingest_while_detector_is_unavailable(tmp_path):
    from loglens.application.collector import Busy, Collector
    from loglens.infrastructure.log_store import LogStore
    from loglens.infrastructure.metrics_store import MetricsStore

    logs = LogStore(tmp_path / "logs")
    receiver = Collector(MetricsStore(tmp_path / "m.db"), logs=logs)
    receiver.require_worker = True
    with pytest.raises(Busy, match="detection is unavailable"):
        receiver.lines("one", [b"INFO stored only when ready"], [1.0])
    assert logs.count(app="one")[0] == 0
    receiver.looking = True
    assert receiver.lines("one", [b"INFO healthy"], [2.0]) == 1


def test_turbo_temporal_surge_and_degraded_info(tmp_path):
    import json
    from datetime import datetime, timedelta, timezone

    from loglens.detection.turbo import scan_file

    path = tmp_path / "timeline.log"
    start = datetime(2026, 12, 1, tzinfo=timezone.utc)
    rows = []
    for minute in range(120):
        values = [("INFO", "work item completed")] * 10
        if minute in (0, 30, 60):
            values.append(("WARN", "connection reset by upstream partner"))
        if 90 <= minute < 95:
            values.extend([("WARN", "connection reset by upstream partner")] * 12)
        if minute == 100:
            values.append(("INFO", "replica stopped accepting writes"))
        for level, message in values:
            rows.append(
                json.dumps(
                    {
                        "timestamp": (start + timedelta(minutes=minute)).isoformat(),
                        "level": level,
                        "service": "storage",
                        "message": message,
                    }
                )
            )
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    result = scan_file(str(path), workers=1)
    assert result.temporal_checked
    assert result.total_lines == len(rows)
    findings = result.anomalies()
    assert any("stopped accepting writes" in x.sample for x in findings)
    assert any(
        "connection reset" in x.sample and any("more:" in why for why in x.reasons)
        for x in findings
    )


def test_turbo_reports_temporal_scope_limit(tmp_path, monkeypatch):
    from loglens.detection import turbo

    path = tmp_path / "large.log"
    path.write_text("2026-12-01 00:00:00 INFO work completed\n" * 50, encoding="utf-8")
    monkeypatch.setattr(turbo, "TEMPORAL_MAX_LINES", 1)
    result = turbo.scan_file(str(path), workers=1)
    assert result.total_lines == 50
    assert not result.temporal_checked


def test_partial_parallel_output_cannot_pass_ci(tmp_path, monkeypatch, capsys):
    import json

    import typer

    from loglens.application import parallel_scan
    from loglens.interface.cli import _run_parallel

    path = tmp_path / "partial.log"
    path.write_text("INFO running\n" * 100, encoding="utf-8")
    monkeypatch.setattr(
        parallel_scan,
        "parallel_analyze_file",
        lambda *a, **kw: {
            "schema": "loglens.parallel.v2",
            "lines_parsed": 50,
            "lines_read": 50,
            "faulted_slices": 1,
            "complete": False,
            "fault_reason": "crashed: worker",
            "incident": False,
            "families": [],
            "top_lines": [],
        },
    )
    with pytest.raises(typer.Exit) as err:
        _run_parallel(
            str(path),
            mode="fast",
            workers=2,
            headroom=None,
            limit=20,
            as_json=True,
            own_format=False,
            started=0.0,
            learn=False,
        )
    assert err.value.exit_code == 1
    report = json.loads(capsys.readouterr().out)
    assert report["complete"] is False and report["faulted_slices"] == 1


def test_machine_tls_policy_rejects_plaintext_listener(tmp_path, monkeypatch):
    from loglens import _policy
    from loglens.application.collector import Collector, make_server
    from loglens.infrastructure.metrics_store import MetricsStore

    policy = tmp_path / "policy.toml"
    policy.write_text("[server]\nrequire-tls = true\n", encoding="utf-8")
    monkeypatch.setattr(_policy, "system_path", lambda: policy)
    assert _policy.load().require_tls
    with pytest.raises(ValueError, match="requires native TLS"):
        make_server(Collector(MetricsStore(tmp_path / "m.db")), "127.0.0.1", 0)


def test_turbo_html_carries_coverage_and_preserves_json(tmp_path):
    import json

    from typer.testing import CliRunner

    from loglens.interface.cli import app

    path = tmp_path / "logs.txt"
    path.write_text("INFO healthy\n" * 10, encoding="utf-8")
    html = tmp_path / "result.html"
    result = CliRunner().invoke(
        app,
        [
            "analyze",
            str(path),
            "--turbo",
            "--workers",
            "1",
            "--format",
            "json",
            "--no-learn",
            "--html",
            str(html),
        ],
    )
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["coverage"]["approximate"] is True
    assert "Turbo did not evaluate" in html.read_text(encoding="utf-8")
