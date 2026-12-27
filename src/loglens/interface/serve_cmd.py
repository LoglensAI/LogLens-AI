"""``loglens serve`` and ``loglens grafana``: errors and metrics of all your programs."""

from __future__ import annotations

import json
import logging
import os
import shutil
import signal
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Iterator
from functools import partial
from pathlib import Path
from typing import Any

import typer
from rich.markup import escape

from loglens.interface import ui
from loglens.interface.alerts_cmd import EXAMPLE

DEFAULT_PORT = 9464
# Early signs come in harmless lines too: these reasons are told whatever the level is.


def serve(
    host: str = typer.Option(
        "127.0.0.1", "--host", help="Address to listen on. 0.0.0.0 needs a token."
    ),
    port: int = typer.Option(
        DEFAULT_PORT, "--port", "-p", min=0, max=65535, help="Port to listen on."
    ),
    otel: bool = typer.Option(
        True,
        "--otel/--no-otel",
        help="Also listen on 4317 (gRPC) and 4318 (HTTP), where OpenTelemetry sends by itself.",
    ),
    log: list[str] = typer.Option(
        [], "--log", help="Log files to follow, as path, pattern or name=path. Repeat for more."
    ),
    docker: bool = typer.Option(False, "--docker", help="Follow all containers of this computer."),
    kubernetes: bool = typer.Option(
        False, "--kubernetes", help="Follow all pods of this node (needs /var/log/pods)."
    ),
    journal: bool = typer.Option(False, "--journal", help="Follow the system journal (Linux)."),
    from_start: bool = typer.Option(
        False, "--from-start", help="Also read what is in the files already."
    ),
    to: str = typer.Option(
        "",
        "--to",
        help="Only collect here, and send everything to this LogLens server. Two that keep the same: A,B.",
    ),
    peer: str = typer.Option(
        "",
        "--peer",
        help="Address of a second LogLens server that also has --peer with the address of this one. "
        "Both keep everything, and one tells when the other is away.",
    ),
    scrape: list[str] = typer.Option(
        [], "--scrape", help="A /metrics page to read regularly. Repeat for more."
    ),
    every: int = typer.Option(15, "--every", min=1, max=3600, help="Seconds between two readings."),
    keep_days: int = typer.Option(
        15, "--keep-days", min=1, help="Delete logs and metrics that are older."
    ),
    max_gb: float = typer.Option(
        10.0, "--max-gb", min=0.01, help="Delete the oldest logs beyond this size on disk."
    ),
    no_logs: bool = typer.Option(
        False, "--no-logs", help="Look at log lines, but do not keep them."
    ),
    forward: str = typer.Option(
        "", "--forward", help="Also send metrics here, for example Grafana Cloud's OTLP address."
    ),
    allow_origin: list[str] = typer.Option(
        [],
        "--allow-origin",
        help="Web page that may send errors, such as https://shop.example.com.",
    ),
    cert: str = typer.Option("", "--cert", help="Certificate file, for https."),
    key: str = typer.Option("", "--key", help="Key file of the certificate."),
    db: str = typer.Option("", "--db", help="Metrics file (default: ~/.loglens/metrics.db)."),
    model: list[str] = typer.Option(
        [],
        "--model",
        help="Use this trained model (`loglens train`): NAME for all programs, or APP=NAME for one. "
        "Repeat for more. A model with the name of a program is used without this.",
    ),
    no_model: bool = typer.Option(False, "--no-model", help="Use no trained models."),
    forget: bool = typer.Option(
        False, "--forget", help="Do not remember what is usual over a restart."
    ),
    rules: Path = typer.Option(
        None, "--rules", help="Alerts of your own, in a file (see: loglens alerts init)."
    ),
    critical_mode: bool = typer.Option(
        False,
        "--critical-mode",
        help="Require durable detection, scoped tokens, key, delivery and heartbeat coverage.",
    ),
    critical_app: list[str] = typer.Option(
        [],
        "--critical-app",
        help="Required app identity for critical heartbeat coverage. Repeat.",
    ),
    alert: bool = typer.Option(
        False, "--alert", help="Tell the channels of the LOGLENS_* settings what is unusual."
    ),
    alert_to: list[str] = typer.Option(
        [],
        "--alert-to",
        help="Tell this channel: a webhook address (Slack, Teams, Discord, ...), "
        "telegram:TOKEN:CHAT, pagerduty:KEY or opsgenie:KEY. Repeat for more.",
    ),
) -> None:
    """Take in logs, errors and metrics; find what is unusual; answer Grafana.

    Follows files, containers or pods by itself, and takes what programs, OpenTelemetry, Fluent
    Bit, Vector and others send. Search with [cyan]loglens logs[/cyan]. For the background, see
    [cyan]loglens agent[/cyan].

    Example: [cyan]loglens serve --docker --alert[/cyan]
    """
    from loglens import _vault
    from loglens.application.collector import OTEL_PORTS, Collector, also_on, make_server
    from loglens.application.followers import (
        DockerFollower,
        FileFollower,
        JournalFollower,
        Places,
    )
    from loglens.application.helper import small
    from loglens.infrastructure.log_store import LogStore
    from loglens.infrastructure.metrics_store import MetricsStore

    if critical_mode:
        from loglens.application.rules import RulesError, load, require_heartbeat_coverage

        if to or no_logs or forget:
            ui.stop(
                "Critical mode requires the local durable detector, stored logs and remembered state.",
                2,
            )
        if not (alert or alert_to) or rules is None:
            ui.stop("Critical mode requires default --alert/--alert-to delivery and --rules.", 2)
        if _vault.key_source() not in ("LOGLENS_KEY", "LOGLENS_KEY_FILE", "LOGLENS_KEY_COMMAND"):
            ui.stop("Critical mode requires an explicitly managed encryption key.", 2)
        tokens = [
            os.environ.get(name, "")
            for name in ("LOGLENS_TOKEN", "LOGLENS_SEND_TOKEN", "LOGLENS_READ_TOKEN")
        ]
        if min(map(len, tokens)) < 16 or len(set(tokens)) != 3:
            ui.stop(
                "Critical mode requires distinct admin, send and read tokens of at least 16 characters.",
                2,
            )
        if host not in ("127.0.0.1", "localhost", "::1") and not (cert and key):
            ui.stop("Critical mode requires TLS on non-loopback listeners.", 2)
        try:
            require_heartbeat_coverage(load(rules), critical_app)
        except RulesError as exc:
            ui.stop(str(exc), 2)
    elif critical_app:
        ui.stop("--critical-app requires --critical-mode.", 2)

    logging.basicConfig(format="[LogLens] %(message)s", level=logging.WARNING)
    stop = threading.Event()
    for name in ("SIGTERM", "SIGINT"):
        signal.signal(getattr(signal, name), lambda *_: stop.set())

    places = Places()
    followers: list[Any] = []
    if log or kubernetes:
        followers.append(FileFollower(log, places, from_start=from_start, kubernetes=kubernetes))
    if docker:
        followers.append(DockerFollower(places))
    if journal:
        followers.append(JournalFollower(places))
    if to:
        if not followers:
            ui.stop("Say what to collect: --log, --docker, --kubernetes or --journal.", 2)
        _collect(followers, _sender(to), stop, f"Sending to {to}")
        places.save()
        return

    if alert or alert_to:
        told = _alerting(alert, alert_to)
    else:
        # Removing the default destinations cannot hide a pending delivery.
        from loglens.infrastructure.alert_outbox import AlertOutbox

        try:
            pending = _vault.home() / "alert-pending"
            told = (
                (None, None, AlertOutbox(pending, [])) if pending.exists() else (None, None, None)
            )
        except (OSError, ValueError, _vault.VaultError) as exc:
            ui.stop(f"Cannot open durable alert delivery state: {exc}", 2)
    on_error, on_anomaly = _aloud(told[0], told[1])
    store = MetricsStore(db or None)
    logs = None if no_logs else LogStore()
    if model and no_model:
        ui.stop("--model and --no-model together make no sense.", 2)
    if model:
        from loglens.application.models import Follower

        try:
            Follower(model).check()
        except FileNotFoundError as exc:
            ui.stop(f"There is no model or file {str(exc)!r}. See: loglens models list", 2)
    collector = Collector(
        store, on_error, logs, on_anomaly, model, by_name=not no_model, remember=not forget,
        on_note=lambda text: ui.out.print(f"[LogLens] {text}", markup=False),
    )  # fmt: skip
    collector.require_worker = True
    if told[2] is not None:
        collector.alert_health = told[2].health
    try:
        collector.enable_durable_detection()
    except (OSError, ValueError, _vault.VaultError) as exc:
        ui.stop(f"Cannot open durable detection state: {exc}", 2)
    if no_logs:
        ui.err.print(
            "[LogLens] --no-logs disables durable log detection; not for critical production monitoring.",
            markup=False,
        )
    from loglens.application.rules import RulesError
    from loglens.application.watching import Watching

    aloud = _aloud(None, None)[1]

    def of_a_rule(app: str, a: Any) -> None:
        aloud(app, a)
        collector.board.add(app, a)
        collector.board.save(force=True, strict=True)

    try:
        watching = Watching(
            store, logs, rules, of_a_rule, [told[2]] if told[2] else [],
            note=lambda text: ui.out.print(f"[LogLens] {text}", markup=False), durable=True,
            critical_apps=critical_app if critical_mode else (),
        )  # fmt: skip
    except (RulesError, OSError, ValueError, _vault.VaultError) as exc:
        ui.stop(str(exc), 2)
    collector.rules = watching.watcher.as_prometheus
    collector.alert_health = lambda: watching.health() or (told[2].health() if told[2] else "")
    collector.room.alarm = lambda text: on_anomaly("loglens", _serious(text))
    pair = None
    if peer:
        from loglens.application.pair import Pair

        try:
            pair = Pair(
                peer, os.environ.get("LOGLENS_TOKEN", ""), logs, store,
                note=lambda text: ui.out.print(f"[LogLens] {text}", markup=False),
                most=int(max_gb * 2e8),
            )  # fmt: skip
        except (ValueError, OSError) as exc:
            ui.stop(f"--peer: {exc}", 2)
        collector.pair, watching.gate = pair, pair.tell
        pair.on_away = lambda text: on_anomaly("loglens", _serious(text))
    try:
        server = make_server(
            collector, host, port, os.environ.get("LOGLENS_TOKEN", ""), tuple(allow_origin), cert,
            key, os.environ.get("LOGLENS_SEND_TOKEN", ""), os.environ.get("LOGLENS_READ_TOKEN", ""),
        )  # fmt: skip
    except (ValueError, OSError) as exc:
        ui.stop(str(exc), 2)
    servers = [server]
    for number, speaks in OTEL_PORTS.items() if otel else ():
        try:
            servers.append(also_on(server, number, speaks == "gRPC", cert, key))
        except OSError:  # an OpenTelemetry collector may run here already
            ui.out.print(f"[LogLens] Port {number} is in use, so OpenTelemetry over {speaks} has to be sent to port {server.server_address[1]}.", markup=False)  # fmt: skip

    small()

    def regular() -> None:
        next_purge, said = 0.0, ("", 0.0)
        while not stop.wait(every):
            try:
                for url in scrape:
                    collector.scrape(url)
                collector.flush()
                outboxes = [x for x in (told[2], watching.outbox) if x is not None]
                if outboxes:
                    rows = [x.stats() for x in outboxes]
                    stats = {k: sum(row[k] for row in rows) for k in ("pending", "sent", "errors")}
                    stats["oldest_seconds"] = max(row["oldest_seconds"] for row in rows)
                    collector.metrics.gauge("loglens_alert_delivery_pending", stats["pending"])
                    collector.metrics.gauge(
                        "loglens_alert_delivery_oldest_seconds", stats["oldest_seconds"]
                    )
                    collector.metrics.gauge("loglens_alert_delivery_errors", stats["errors"])
                    collector.metrics.gauge("loglens_alert_delivery_sent", stats["sent"])
                if pair is not None:
                    now = pair.status()
                    collector.metrics.gauge("loglens_copy_behind_seconds", now["behind_seconds"])
                    collector.metrics.gauge("loglens_peer_answers", float(now["answers"]))
                small(again=True)
                if forward:
                    _forward(forward, store, every)
                most = int(max_gb * 1e9)
                fits = collector.room.most(most) if logs is not None else most
                if time.monotonic() > next_purge or fits < most:
                    if logs is not None:  # first: it can make the room that the others need
                        logs.purge(keep_days, fits)
                    store.purge(keep_days)
                    next_purge = time.monotonic() + 300
            except Exception as exc:  # noqa: BLE001 — keep going; the next round may work
                if not collector.room.lost(exc) and (said[0] != str(exc) or time.monotonic() > said[1]):  # fmt: skip
                    said = (str(exc), time.monotonic() + 300)
                    ui.err.print(f"[LogLens] {exc}", markup=False)

    worker = threading.Thread(target=collector.work, args=(stop,), daemon=True, name="loglens-look")
    worker.start()
    delivery = (
        threading.Thread(
            target=told[2].run, args=(stop,), daemon=True, name="loglens-alert-delivery"
        )
        if told[2] is not None
        else None
    )
    if delivery is not None:
        delivery.start()
    rule_delivery = (
        threading.Thread(
            target=watching.outbox.run, args=(stop,), daemon=True, name="loglens-rule-delivery"
        )
        if watching.outbox is not None
        else None
    )
    if rule_delivery is not None:
        rule_delivery.start()
    threading.Thread(target=regular, daemon=True, name="loglens-regular").start()
    copying = threading.Thread(target=pair.run, args=(stop,), daemon=True) if pair else None
    if copying:
        copying.start()
    rule_worker = threading.Thread(
        target=watching.run, args=(stop,), daemon=True, name="loglens-rules"
    )
    rule_worker.start()
    for one in servers:
        threading.Thread(
            target=one.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True
        ).start()
    address = f"{'https' if cert else 'http'}://{host}:{server.server_address[1]}"
    try:
        _collect(followers, collector.followed, stop, f"LogLens listens on {address}")
    finally:
        stop.set()
        for one in servers:
            one.shutdown()
            one.server_close()
        worker.join(40)
        rule_worker.join(5)
        if not worker.is_alive() and not rule_worker.is_alive():
            collector.close_detection()
        if delivery is not None:
            delivery.join(2)
        if rule_delivery is not None:
            rule_delivery.join(2)
        if copying:
            copying.join(5)
        places.save()
        collector.flush()
        collector.board.save(force=True)
        store.close()


def _serious(text: str) -> Any:
    from loglens.domain.models import Anomaly

    return Anomaly(
        level="ERROR", score=0.95, message=text, service="loglens", reasons=["level ERROR"]
    )


def _collect(followers: list[Any], sink: Any, stop: threading.Event, said: str) -> None:
    """Run the followers until somebody stops LogLens."""
    threads = [threading.Thread(target=f.run, args=(sink, stop), name=type(f).__name__, daemon=True) for f in followers]  # fmt: skip
    for t in threads:
        t.start()
    ui.out.print(said, markup=False)
    while not stop.wait(1.0):
        pass
    until = time.monotonic() + 10
    for t in threads:  # what they have taken must be kept and remembered
        t.join(max(0.0, until - time.monotonic()))


def _sender(url: str) -> Any:
    """A sink that sends lines to another LogLens, or raises ConnectionError."""
    import gzip

    from loglens import _net

    token = os.environ.get("LOGLENS_SEND_TOKEN") or os.environ.get("LOGLENS_TOKEN", "")
    servers = _net.Servers(url)
    wheres = [urllib.parse.urlsplit(one) for one in servers.all]
    if token and any(w.scheme != "https" and w.hostname not in ("localhost", "127.0.0.1", "::1") for w in wheres):  # fmt: skip
        ui.err.print("[yellow]The token and your logs travel readable to all in between. Use https outside of a private network.[/yellow]")  # fmt: skip
    headers = {"Content-Type": "application/json", "Content-Encoding": "gzip"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    def send(app: str, lines: list[bytes], times: list[float]) -> None:
        for a, b in _portions(lines):
            rows = [
                {"time": t, "log": line.decode("utf-8", "replace")}
                for line, t in zip(lines[a:b], times[a:b], strict=True)
            ]
            body = gzip.compress(json.dumps(rows).encode(), 1)
            request = partial(_lines_to, app=app, body=body, headers=headers)
            try:
                with servers.ask(request, timeout=30) as answer:
                    answer.read(1_000)
            except urllib.error.HTTPError as exc:
                if exc.code in (401, 403):
                    raise ConnectionError(f"{url} refuses the token (LOGLENS_SEND_TOKEN)") from None
                if exc.code in (400, 413, 415):  # it will not be better next time
                    logging.warning("%s did not take %d lines of %s: %s", url, b - a, app, exc)
                    continue
                raise ConnectionError(f"{url}: {exc}") from None
            except OSError as exc:
                raise ConnectionError(f"{url}: {exc}") from None

    return send


def _lines_to(url: str, app: str, body: bytes, headers: dict[str, str]) -> urllib.request.Request:
    return urllib.request.Request(f"{url}/v1/lines?app={urllib.parse.quote(app)}", body, headers)


def _portions(lines: list[bytes], many: int = 5_000, large: int = 4_000_000) -> Iterator[tuple[int, int]]:  # fmt: skip
    begin = size = 0
    for i, line in enumerate(lines):
        if i > begin and (i - begin >= many or size + len(line) > large):
            yield begin, i
            begin, size = i, 0
        size += len(line)
    if begin < len(lines):
        yield begin, len(lines)


def _aloud(on_error: Any, on_anomaly: Any) -> tuple[Any, Any]:
    """What is found is also a line of the server's own output, so that it can be seen without any
    channel: in the terminal, or with `docker logs` and `kubectl logs`."""
    from loglens.detection.judge import TOLD_ANYWAY, sort_of
    from loglens.domain.incident import effective_level
    from loglens.domain.models import Anomaly
    from loglens.domain.redact import redact
    from loglens.domain.severity import get_severity
    from loglens.interface.report import clean, essence, plain

    def say(app: str, level: str, text: str, why: str) -> None:
        line = essence(clean(redact(text)))[:500]
        ui.out.print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {app}: {level.upper()} {line}{f' ({why})' if why else ''}",
                     markup=False, highlight=False, soft_wrap=True)  # fmt: skip

    def error(app: str, entry: dict[str, Any]) -> None:
        say(app, "ERROR", entry["error"], "came back" if entry.get("came_back") else "")
        if on_error is not None:
            on_error(app, entry)

    def unusual(app: str, a: Anomaly) -> None:
        if get_severity(a.level) <= 4 or sort_of(a.reasons) in TOLD_ANYWAY:
            rank = effective_level(a.level, a.message)
            reason = "; ".join(plain(a.reasons))
            if rank != a.level:
                reason = f"source level {a.level}; {reason}".rstrip("; ")
            say(app, rank, a.message, reason)
            for d in a.details[:4]:
                ui.out.print(f"    {clean(redact(d))[:200]}", markup=False, highlight=False, soft_wrap=True)  # fmt: skip
        if on_anomaly is not None:
            on_anomaly(app, a)

    return error, unusual


def _alerting(from_settings: bool, named: list[str]) -> tuple[Any, Any, Any]:
    from loglens import _vault
    from loglens.detection.judge import TOLD_ANYWAY, sort_of
    from loglens.domain.models import Anomaly
    from loglens.domain.severity import get_severity
    from loglens.infrastructure.alert_outbox import AlertOutbox
    from loglens.infrastructure.alerts import alerters_from_env, channel

    try:
        channels = [*(alerters_from_env() if from_settings else []), *map(channel, named)]
    except ValueError as exc:
        ui.stop(str(exc), 2)
    if not channels:
        ui.stop(
            "No channel is set up. Add --alert-to ADDRESS, or set LOGLENS_SLACK_WEBHOOK or another.",
            2,
        )
    try:
        dispatcher = AlertOutbox(_vault.home() / "alert-pending", channels)
    except (OSError, ValueError, _vault.VaultError) as exc:
        ui.stop(f"Cannot open durable alert delivery state: {exc}", 2)

    def tell(app: str, entry: dict[str, Any]) -> None:
        place = entry.get("cause") or entry.get("broke")
        where = f" ({place['file']}:{place['line']})" if place else ""
        news = "came back: " if entry.get("came_back") else ""
        a = Anomaly(
            level="ERROR", score=0.95, message=f"{news}{entry['error']}{where}", service=app
        )
        dispatcher.dispatch(a, entry.get("why") or None, app)

    def unusual(app: str, a: Anomaly) -> None:
        if get_severity(a.level) <= 4 or sort_of(a.reasons) in TOLD_ANYWAY:
            dispatcher.dispatch(a, None, app)

    return tell, unusual, dispatcher


_sent_until = 0.0


def _forward(url: str, store: Any, every: int) -> None:
    """The newest samples as OTLP, for Grafana Cloud or another collector."""
    global _sent_until
    from loglens import _net

    now = time.time()
    start = _sent_until or now - every * 2
    metrics = []
    for labels, times, values in store.select([("__name__", "=~", ".+")], start + 0.001, now):
        labels = dict(labels)
        name = labels.pop("__name__")
        job, instance = labels.pop("job", "loglens"), labels.pop("instance", "")
        rising = name.endswith(("_total", "_bucket", "_count", "_sum"))
        points = [
            {"timeUnixNano": str(int(t * 1e9)), "asDouble": v, "attributes": _pairs(labels)}
            for t, v in zip(times, values, strict=True) if v == v
        ]  # fmt: skip
        body = {"dataPoints": points}
        kind = (
            {"sum": {**body, "aggregationTemporality": 2, "isMonotonic": True}}
            if rising
            else {"gauge": body}
        )
        resource = {"attributes": _pairs({"service.name": job, "service.instance.id": instance})}
        metrics.append(
            {"resource": resource, "scopeMetrics": [{"metrics": [{"name": name, **kind}]}]}
        )
    if not metrics:
        return
    headers = {"Content-Type": "application/json"}
    if os.environ.get("LOGLENS_FORWARD_AUTH"):
        headers["Authorization"] = os.environ["LOGLENS_FORWARD_AUTH"]
    target = url.rstrip("/")
    target = target if target.endswith("/v1/metrics") else f"{target}/v1/metrics"
    body_bytes = json.dumps({"resourceMetrics": metrics}).encode()
    with _net.urlopen(urllib.request.Request(target, data=body_bytes, headers=headers), timeout=20):
        _sent_until = now


def _pairs(values: dict[str, str]) -> list[dict[str, Any]]:
    return [{"key": k, "value": {"stringValue": v}} for k, v in values.items() if v]


# --------------------------------------------------------------------------- #
# Grafana
# --------------------------------------------------------------------------- #


def _panel(
    n: int,
    title: str,
    kind: str,
    x: int,
    y: int,
    w: int,
    h: int,
    queries: list[tuple[str, str]],
    unit: str = "short",
    **more: Any,
) -> dict[str, Any]:
    source = {"type": "prometheus", "uid": "loglens"}
    table = kind == "table"
    return {
        "id": n, "title": title, "type": kind, "datasource": source,
        "gridPos": {"x": x, "y": y, "w": w, "h": h},
        "fieldConfig": {"defaults": {"unit": unit, **more}, "overrides": []},
        "options": {"reduceOptions": {"calcs": ["lastNotNull"]}} if kind == "stat" else {},
        "transformations": [{"id": "organize", "options": {"excludeByName": {"Time": True}}}] if table else [],
        "targets": [
            {"refId": chr(65 + i), "expr": q, "legendFormat": legend, "datasource": source,
             **({"instant": True, "format": "table"} if table else {})}
            for i, (q, legend) in enumerate(queries)
        ],
    }  # fmt: skip


def dashboard() -> dict[str, Any]:
    """The dashboard for every program that reports to LogLens."""
    j = '{job=~"$job"}'
    bad = '{job=~"$job",status=~"5.."}'
    latency = (
        "histogram_quantile({q}, sum by (le) (rate(http_request_duration_seconds_bucket"
        + j
        + "[$__rate_interval])))"
    )
    red: Any = {
        "thresholds": {
            "mode": "absolute",
            "steps": [{"color": "green", "value": None}, {"color": "red", "value": 1}],
        }
    }
    panels = [
        _panel(1, "New errors in the last hour", "stat", 0, 0, 6, 4, [(f"sum(increase(loglens_errors_total{j}[1h])) or vector(0)", "")], decimals=0, **red),
        _panel(2, "Requests per second", "stat", 6, 0, 6, 4, [(f"sum(rate(http_requests_total{j}[5m]))", "")], "reqps"),
        _panel(3, "Failed requests", "stat", 12, 0, 6, 4, [(f"sum(rate(http_requests_total{bad}[5m])) / sum(rate(http_requests_total{j}[5m])) or vector(0)", "")], "percentunit"),
        _panel(4, "Unusual log lines in the last hour", "stat", 18, 0, 6, 4, [(f"sum(increase(loglens_anomalies_total{j}[1h])) or vector(0)", "")], decimals=0),
        _panel(5, "Errors, with the line that causes them", "table", 0, 4, 24, 8, [(f"topk(20, sum by (job, error, where) (increase(loglens_errors_total{j}[$__range])) > 0)", "")]),
        _panel(6, "Requests by status", "timeseries", 0, 12, 12, 8, [(f"sum by (status) (rate(http_requests_total{j}[$__rate_interval]))", "{{status}}")], "reqps"),
        _panel(7, "How long requests take", "timeseries", 12, 12, 12, 8, [(latency.replace("{q}", q), name) for q, name in (("0.5", "half"), ("0.95", "95%"), ("0.99", "99%"))], "s"),
        _panel(8, "Slowest routes (95%)", "timeseries", 0, 20, 12, 8, [(f"topk(5, histogram_quantile(0.95, sum by (le, route) (rate(http_request_duration_seconds_bucket{j}[$__rate_interval]))))", "{{route}}")], "s"),
        _panel(9, "Steps of the work (95%)", "timeseries", 12, 20, 12, 8, [(f"topk(5, histogram_quantile(0.95, sum by (le, operation) (rate(operation_seconds_bucket{j}[$__rate_interval]))))", "{{operation}}")], "s"),
        _panel(10, "Log lines", "timeseries", 0, 28, 12, 8, [(f"sum by (level) (rate(log_lines_total{j}[$__rate_interval]))", "{{level}}")], "ops"),
        _panel(11, "Errors over time", "timeseries", 12, 28, 12, 8, [(f"sum by (error) (rate(loglens_errors_total{j}[$__rate_interval]))", "{{error}}")], "ops"),
        _log_panel(12, "Errors in the logs", 36, '{app=~"$job", level=~"error|fatal"}'),
        _log_panel(13, "All logs", 48, '{app=~"$job"}'),
    ]  # fmt: skip
    return {
        "uid": "loglens-overview", "title": "LogLens", "tags": ["loglens"], "schemaVersion": 39,
        "refresh": "30s", "time": {"from": "now-6h", "to": "now"}, "panels": panels,
        "templating": {"list": [{
            "name": "job", "label": "Program", "type": "query", "multi": True, "includeAll": True,
            "datasource": {"type": "prometheus", "uid": "loglens"}, "refresh": 2, "allValue": ".*",
            "query": {"query": "label_values(job)", "refId": "job"}, "current": {"text": "All", "value": "$__all"},
        }]},
    }  # fmt: skip


def _sources(url: str, with_app: bool = False) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = [
        {"name": "LogLens", "uid": "loglens", "type": "prometheus", "access": "proxy", "url": url,
         "jsonData": {"httpMethod": "POST", "prometheusType": "Prometheus", "timeInterval": "15s"}},
        {"name": "LogLens logs", "uid": "loglens-logs", "type": "loki", "access": "proxy", "url": url,
         "jsonData": {"maxLines": 1000}},
    ]  # fmt: skip
    if with_app:
        out.append({"name": "LogLens app", "uid": "loglens-app", "type": PLUGIN + "-datasource", "access": "proxy", "url": url, "jsonData": {}})  # fmt: skip
    return out


def _log_panel(n: int, title: str, y: int, query: str) -> dict[str, Any]:
    source = {"type": "loki", "uid": "loglens-logs"}
    return {
        "id": n, "title": title, "type": "logs", "datasource": source,
        "gridPos": {"x": 0, "y": y, "w": 24, "h": 12},
        "options": {"showTime": True, "wrapLogMessage": True, "sortOrder": "Descending", "dedupStrategy": "none"},
        "targets": [{"refId": "A", "expr": query, "datasource": source}],
    }  # fmt: skip


PLUGIN = "loglensai-loglens"  # the app for Grafana, a project of its own that is installed by hand
_ALLOW = f"""\
      # The LogLens app is not signed by Grafana, so Grafana has to be told that it is wanted.
      GF_PLUGINS_ALLOW_LOADING_UNSIGNED_PLUGINS: {PLUGIN}-app,{PLUGIN}-datasource
"""
_MOUNT = f"      - ./plugins/{PLUGIN}-app:/var/lib/grafana/plugins/{PLUGIN}-app:ro\n"
COMPOSE = """\
# docker compose up -d, then open http://localhost:3000
services:
  loglens:
    image: loglensai/loglens:latest
    command: ["serve", "--host", "0.0.0.0", "--docker", "--rules", "/rules/loglens-alerts.toml"]
    environment:
      LOGLENS_TOKEN: ${LOGLENS_TOKEN:?set a token of 16 characters or more}
      LOGLENS_KEY: ${LOGLENS_KEY:?set a key, for example from: openssl rand -base64 32}
      LOGLENS_STATE_DIR: /data/state
      DOCKER_HOST: tcp://docker-api:2375
    ports: ["9464:9464"]
    volumes: ["loglens:/data", "./rules:/rules:ro"]
    networks: ["default", "docker-api"]
    depends_on: ["docker-api"]
    read_only: true
    tmpfs: ["/tmp"]
    cap_drop: ["ALL"]
    security_opt: ["no-new-privileges:true"]
    healthcheck:
      test: ["CMD", "python", "-c", "import urllib.request as r; r.urlopen('http://127.0.0.1:9464/healthz', timeout=3)"]
      interval: 15s
    restart: unless-stopped
  docker-api:   # Docker's own socket is as good as root. This lets LogLens read, and nothing else.
    image: tecnativa/docker-socket-proxy:latest
    environment: {CONTAINERS: 1, POST: 0}
    volumes: ["/var/run/docker.sock:/var/run/docker.sock:ro"]
    networks: ["docker-api"]
    read_only: true
    tmpfs: ["/run", "/tmp"]
    restart: unless-stopped
  grafana:
    image: grafana/grafana-oss:latest
    environment:
      LOGLENS_TOKEN: ${LOGLENS_TOKEN}
#ALLOW#
    ports: ["127.0.0.1:3000:3000"]
    volumes:
      - ./provisioning:/etc/grafana/provisioning:ro
      - ./dashboards:/var/lib/grafana/dashboards:ro
#MOUNT#
      - grafana:/var/lib/grafana
    depends_on: ["loglens"]
    restart: unless-stopped
networks:
  docker-api:
    internal: true
volumes:
  loglens:
  grafana:
"""


def grafana(
    folder: Path = typer.Option(Path("monitoring"), "--dir", help="Where to write the files."),
    url: str = typer.Option(
        "http://loglens:9464", "--source", help="Address of LogLens as Grafana sees it."
    ),
    push: str = typer.Option(
        "",
        "--push",
        help="Set up a running Grafana instead, at this address (needs GRAFANA_TOKEN).",
    ),
    plugin: Path | None = typer.Option(
        None,
        "--app",
        help="Also set up the LogLens app for Grafana: its zip file, or the folder with it.",
    ),
    force: bool = typer.Option(False, "--force", help="Replace files that are there."),
) -> None:
    """Set up Grafana with LogLens: data sources for metrics and logs, and a ready dashboard."""
    if push:
        _push(push.rstrip("/"), _sources(url))
        return
    sources = _sources(url, with_app=plugin is not None)
    if os.environ.get("LOGLENS_TOKEN") or url.startswith("http://loglens"):
        for source in sources:
            source["jsonData"]["httpHeaderName1"] = "Authorization"
            source["secureJsonData"] = {"httpHeaderValue1": "Bearer ${LOGLENS_TOKEN}"}
    with_app = plugin is not None
    # JSON is YAML too, so there is no need for a YAML package.
    provider = {
        "name": "LogLens",
        "type": "file",
        "options": {"path": "/var/lib/grafana/dashboards"},
    }
    texts = {
        "docker-compose.yml": COMPOSE.replace("#ALLOW#\n", _ALLOW if with_app else "").replace(
            "#MOUNT#\n", _MOUNT if with_app else ""
        ),
        "provisioning/datasources/loglens.yml": json.dumps(
            {"apiVersion": 1, "datasources": sources}, indent=2
        )
        + "\n",
        "provisioning/dashboards/loglens.yml": json.dumps(
            {"apiVersion": 1, "providers": [provider]}, indent=2
        )
        + "\n",
        "dashboards/loglens.json": json.dumps(dashboard(), indent=2) + "\n",
        "rules/loglens-alerts.toml": EXAMPLE,
    }
    if with_app:
        apps = [{"type": PLUGIN + "-app", "org_id": 1, "disabled": False}]
        texts["provisioning/plugins/loglens.yml"] = (
            json.dumps({"apiVersion": 1, "apps": apps}, indent=2) + "\n"
        )
    there = [n for n in texts if (folder / n).exists()]
    if there and not force:
        ui.stop(f"{folder / there[0]} is there already. Use --force to replace it.")
    if plugin is not None:
        _unpack(plugin, folder / "plugins")
    for name, text in texts.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text(text, encoding="utf-8")
    ui.out.print(
        f"Wrote Grafana{', the LogLens app' if with_app else ', a dashboard'} and your alert rules to [cyan]{escape(str(folder))}[/cyan]. Start with:"
    )
    ui.out.print(
        f"  cd {folder}\n  export LOGLENS_TOKEN=$(openssl rand -hex 24) LOGLENS_KEY=$(openssl rand -base64 32)\n"
        "  docker compose up -d      # then http://localhost:3000, admin / admin", markup=False, soft_wrap=True,
    )  # fmt: skip


def _unpack(app: Path, plugins: Path) -> None:
    """The LogLens app for Grafana from its zip file or its folder."""
    name = f"{PLUGIN}-app"
    where = plugins / name
    with tempfile.TemporaryDirectory() as spare:
        found = app
        if app.is_file():
            try:
                with zipfile.ZipFile(app) as z:  # extractall leaves no file outside of the folder
                    if sum(i.file_size for i in z.infolist()) > 200 << 20:
                        ui.stop(f"{app} is far too big for the LogLens app.")
                    z.extractall(spare)
            except (zipfile.BadZipFile, OSError) as exc:
                ui.stop(f"{app} can't be read: {exc}")
            found = Path(spare)
        if (found / name).is_dir():
            found = found / name
        if not (found / "plugin.json").is_file() or name not in (found / "plugin.json").read_text(
            encoding="utf-8"
        ):
            ui.stop(
                f"{app} is not the LogLens app for Grafana: there is no {name}/plugin.json in it."
            )
        try:
            if where.exists():
                shutil.rmtree(where)
            shutil.copytree(found, where, copy_function=shutil.copyfile)
        except OSError as exc:
            ui.stop(f"{where} can't be written: {exc.strerror or exc}")


def _push(address: str, sources: list[dict[str, Any]]) -> None:
    from loglens import _net

    token = os.environ.get("GRAFANA_TOKEN", "")
    if not token:
        ui.stop("Set GRAFANA_TOKEN to a service account token with the role Admin.", 2)
    if os.environ.get("LOGLENS_TOKEN"):
        for source in sources:
            source["jsonData"]["httpHeaderName1"] = "Authorization"
            source["secureJsonData"] = {"httpHeaderValue1": f"Bearer {os.environ['LOGLENS_TOKEN']}"}

    def send(path: str, data: dict[str, Any]) -> None:
        headers = {"Content-Type": "application/json", "Authorization": f"Bearer {token}"}
        request = urllib.request.Request(
            address + path, data=json.dumps(data).encode(), headers=headers
        )
        with _net.urlopen(request, timeout=20) as answer:
            answer.read()

    try:
        for source in sources:
            try:
                send("/api/datasources", source)
            except urllib.error.HTTPError as exc:
                if exc.code != 409:  # 409: it is there already
                    raise
        send("/api/dashboards/db", {"dashboard": dashboard(), "overwrite": True})
    except (urllib.error.URLError, OSError) as exc:
        ui.stop(f"Grafana said: {exc}")
    ui.out.print(f"Ready: {address}/d/loglens-overview", markup=False)


def register(app: typer.Typer) -> None:
    app.command(rich_help_panel=ui.AUTOMATION)(serve)
    app.command(rich_help_panel=ui.AUTOMATION)(grafana)
