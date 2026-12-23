"""``loglens serve`` and ``loglens grafana``: errors and metrics of all your programs."""

from __future__ import annotations

import json
import os
import signal
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import typer
from rich.markup import escape

from loglens.interface import ui

DEFAULT_PORT = 9464


def serve(
    host: str = typer.Option(
        "127.0.0.1", "--host", help="Address to listen on. 0.0.0.0 needs a token."
    ),
    port: int = typer.Option(
        DEFAULT_PORT, "--port", "-p", min=0, max=65535, help="Port to listen on."
    ),
    scrape: list[str] = typer.Option(
        [], "--scrape", help="A /metrics page to read regularly. Repeat for more."
    ),
    log: list[str] = typer.Option([], "--log", help="A log file to follow, as path or name=path."),
    every: int = typer.Option(15, "--every", min=1, max=3600, help="Seconds between two readings."),
    keep_days: int = typer.Option(15, "--keep-days", min=1, help="Delete metrics that are older."),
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
    alert: bool = typer.Option(
        False, "--alert", help="Tell Slack, Teams or email about new errors."
    ),
) -> None:
    """Take in errors, logs and metrics, and answer Grafana, without a Prometheus server.

    Programs with [cyan]loglens.init()[/cyan] find it through LOGLENS_URL and LOGLENS_TOKEN.
    OpenTelemetry sends to it over HTTP. Grafana uses it as a data source of the type Prometheus.
    [cyan]loglens grafana[/cyan] sets that up.
    """
    from loglens.application.collector import Collector, make_server
    from loglens.infrastructure.metrics_store import MetricsStore

    token = os.environ.get("LOGLENS_TOKEN", "")
    on_error = _alerting() if alert else None
    store = MetricsStore(db or None)
    collector = Collector(store, on_error)
    try:
        server = make_server(
            collector, host, port, token, tuple(allow_origin), cert, key,
            os.environ.get("LOGLENS_SEND_TOKEN", ""),
        )  # fmt: skip
    except (ValueError, OSError) as exc:
        ui.stop(str(exc), 2)
    stop = threading.Event()
    for entry in log:
        name, _, path = entry.rpartition("=")
        threading.Thread(
            target=_follow, args=(collector, name or Path(path).stem, path, stop), daemon=True
        ).start()

    def regular() -> None:
        next_purge = 0.0
        while not stop.wait(every):
            try:
                for url in scrape:
                    collector.scrape(url)
                collector.flush()
                if forward:
                    _forward(forward, store, every)
                if time.monotonic() > next_purge:
                    store.purge(keep_days)
                    next_purge = time.monotonic() + 3600
            except Exception as exc:  # noqa: BLE001 — keep going; the next round may work
                ui.err.print(f"[LogLens] {exc}", markup=False)

    threading.Thread(target=regular, daemon=True, name="loglens-regular").start()
    for name in ("SIGTERM", "SIGINT"):
        signal.signal(
            getattr(signal, name), lambda *_: threading.Thread(target=server.shutdown).start()
        )
    address = f"{'https' if cert else 'http'}://{host}:{server.server_address[1]}"
    ui.out.print(
        f"LogLens listens on [cyan]{address}[/cyan]"
        + ("" if token else " (this computer only, no token)")
    )
    ui.out.print(f"  Grafana data source, type Prometheus: {address}", markup=False)
    ui.out.print(
        f"  OpenTelemetry: OTEL_EXPORTER_OTLP_ENDPOINT={address} OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf",
        markup=False,
        soft_wrap=True,
    )
    ui.out.print(f"  Python SDK:    LOGLENS_URL={address}", markup=False)
    try:
        server.serve_forever(poll_interval=0.2)
    finally:
        stop.set()
        server.server_close()
        collector.flush()
        store.close()


def _alerting() -> Any:
    from loglens.domain.models import Anomaly
    from loglens.infrastructure.alerts import AlertDispatcher, alerters_from_env

    channels = alerters_from_env()
    if not channels:
        ui.stop("No channel is set up. Set LOGLENS_SLACK_WEBHOOK, or see docs/DOCUMENTATION.md.", 2)
    dispatcher = AlertDispatcher(channels, app="LogLens")

    def tell(app: str, entry: dict[str, Any]) -> None:
        place = entry.get("cause") or entry.get("broke")
        where = f" ({place['file']}:{place['line']})" if place else ""
        news = "came back: " if entry.get("came_back") else ""
        a = Anomaly(
            level="ERROR", score=0.95, message=f"{news}{entry['error']}{where}", service=app
        )
        threading.Thread(
            target=dispatcher.dispatch, args=(a, entry.get("why") or None), daemon=True
        ).start()

    return tell


def _follow(collector: Any, app: str, path: str, stop: threading.Event) -> None:
    """Like ``tail -F``: new lines, also after the file was rotated or cut."""
    fh = None
    inode, at, rest, first = -1, 0, b"", True
    while not stop.is_set():
        try:
            if fh is None:
                fh = open(path, "rb")  # noqa: SIM115 — stays open between rounds
                info = os.fstat(fh.fileno())
                if info.st_ino != inode or info.st_size < at:  # another file, or cut
                    inode, rest = info.st_ino, b""
                    at = info.st_size if first else 0
                fh.seek(at)
            first = False
            data = fh.read(1 << 20)
            if data:
                at = fh.tell()
                *lines, rest = (rest + data).split(b"\n")
                for line in lines:
                    collector.line(app, line.decode("utf-8", "replace").rstrip("\r"))
                continue
            if os.name == "nt":  # there, nobody can rename or delete a file that we keep open
                fh.close()
                fh = None
            else:
                now = os.stat(path)
                if now.st_ino != inode or now.st_size < at:
                    fh.close()
                    fh = None
                    continue
        except OSError as exc:
            if fh is not None:
                fh.close()
            fh, first = None, False
            if isinstance(exc, FileNotFoundError):
                inode = -1  # the next file of this name is a new one
        stop.wait(0.5)
    if fh is not None:
        fh.close()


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


def _source(url: str) -> dict[str, Any]:
    return {"name": "LogLens", "uid": "loglens", "type": "prometheus", "access": "proxy", "url": url,
            "jsonData": {"httpMethod": "POST", "prometheusType": "Prometheus", "timeInterval": "15s"}}  # fmt: skip


COMPOSE = """\
# docker compose up -d, then open http://localhost:3000
services:
  loglens:
    image: loglensai/loglens:latest
    command: ["serve", "--host", "0.0.0.0"]
    environment:
      LOGLENS_TOKEN: ${LOGLENS_TOKEN:?set a token of 16 characters or more}
      LOGLENS_KEY: ${LOGLENS_KEY:?set a key, for example from: openssl rand -base64 32}
      LOGLENS_STATE_DIR: /data/state
    ports: ["9464:9464"]
    volumes: ["loglens:/data"]
    read_only: true
    tmpfs: ["/tmp"]
    cap_drop: ["ALL"]
    security_opt: ["no-new-privileges:true"]
    healthcheck:
      test: ["CMD", "python", "-c", "import urllib.request as r; r.urlopen('http://127.0.0.1:9464/healthz', timeout=3)"]
      interval: 15s
    restart: unless-stopped
  grafana:
    image: grafana/grafana-oss:latest
    environment:
      LOGLENS_TOKEN: ${LOGLENS_TOKEN}
    ports: ["127.0.0.1:3000:3000"]
    volumes:
      - ./provisioning:/etc/grafana/provisioning:ro
      - ./dashboards:/var/lib/grafana/dashboards:ro
      - grafana:/var/lib/grafana
    depends_on: ["loglens"]
    restart: unless-stopped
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
    force: bool = typer.Option(False, "--force", help="Replace files that are there."),
) -> None:
    """Set up Grafana with LogLens as its data source and a ready dashboard."""
    source = _source(url)
    if push:
        _push(push.rstrip("/"), source)
        return
    if os.environ.get("LOGLENS_TOKEN") or url.startswith("http://loglens"):
        source["jsonData"]["httpHeaderName1"] = "Authorization"
        source["secureJsonData"] = {"httpHeaderValue1": "Bearer ${LOGLENS_TOKEN}"}
    # JSON is YAML too, so there is no need for a YAML package.
    provider = {
        "name": "LogLens",
        "type": "file",
        "options": {"path": "/var/lib/grafana/dashboards"},
    }
    texts = {
        "docker-compose.yml": COMPOSE,
        "provisioning/datasources/loglens.yml": json.dumps(
            {"apiVersion": 1, "datasources": [source]}, indent=2
        )
        + "\n",
        "provisioning/dashboards/loglens.yml": json.dumps(
            {"apiVersion": 1, "providers": [provider]}, indent=2
        )
        + "\n",
        "dashboards/loglens.json": json.dumps(dashboard(), indent=2) + "\n",
    }
    there = [n for n in texts if (folder / n).exists()]
    if there and not force:
        ui.stop(f"{folder / there[0]} is there already. Use --force to replace it.")
    for name, text in texts.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text(text, encoding="utf-8")
    ui.out.print(f"Wrote {len(texts)} files to [cyan]{escape(str(folder))}[/cyan]. Start with:")
    ui.out.print(
        f"  cd {folder}\n  export LOGLENS_TOKEN=$(openssl rand -hex 24) LOGLENS_KEY=$(openssl rand -base64 32)\n"
        "  docker compose up -d      # then http://localhost:3000, admin / admin", markup=False,
    )  # fmt: skip


def _push(address: str, source: dict[str, Any]) -> None:
    from loglens import _net

    token = os.environ.get("GRAFANA_TOKEN", "")
    if not token:
        ui.stop("Set GRAFANA_TOKEN to a service account token with the role Admin.", 2)
    if os.environ.get("LOGLENS_TOKEN"):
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
