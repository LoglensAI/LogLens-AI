[LogLens AI](../README.md) / [Documentation](README.md)

# Metrics and logs

Collect and query observability signals through supported OpenTelemetry and Prometheus interfaces and log ingestion through Loki-compatible APIs. See [Grafana integration](GRAFANA.md) and [alert rules](ALERTS.md) for dashboards and operational thresholds.

`loglens serve` takes the place of a small Prometheus server, a log store with its agent, and an error tracker. One program, one folder,
no other database.

```bash
loglens grafana            # writes a folder with LogLens, Grafana, a dashboard and alert rules
cd monitoring
export LOGLENS_TOKEN=$(openssl rand -hex 24) LOGLENS_KEY=$(openssl rand -base64 32)
docker compose up -d       # http://localhost:3000, admin / admin
```

The LogLens app for Grafana has a page of its own: [GRAFANA.md](GRAFANA.md). Here is what works in **any** Grafana, without a plugin.

You have a Grafana already: `GRAFANA_TOKEN=... loglens grafana --push https://grafana.example.com --source http://loglens:9464`.
By hand: add a data source of the type **Prometheus** with the address `http://loglens:9464` and the header
`Authorization: Bearer <token>`.

## Sources

| From | How |
|---|---|
| Python | `loglens.init("shop", app=app)` with `LOGLENS_URL` and `LOGLENS_TOKEN` ([SDK.md](SDK.md)) |
| Any language with OpenTelemetry | `OTEL_EXPORTER_OTLP_ENDPOINT=http://loglens:4317` for gRPC, `http://loglens:4318` for HTTP, and `OTEL_EXPORTER_OTLP_HEADERS=Authorization=Bearer%20<token>`. On the same computer without a token: nothing to set |
| An OpenTelemetry collector | `exporters: {otlp: {endpoint: "loglens:4317", headers: {authorization: "Bearer <token>"}, tls: {insecure: true}}}` |
| Programs with a `/metrics` page | `loglens serve --scrape http://node:9100/metrics` |
| Prometheus itself | `remote_write: [{url: "http://loglens:9464/api/v1/write", authorization: {credentials: <token>}}]` |
| Log files, containers, pods, the journal | `--log shop=/var/log/shop.log`, `--docker`, `--kubernetes`, `--journal` ([AGENT.md](AGENT.md)) |
| Promtail, Alloy, Fluent Bit, Vector, Filebeat | [AGENT.md](AGENT.md#sources) |
| JavaScript | [SDK.md](SDK.md#javascript) |

## Logs in Grafana

`loglens grafana` also sets up the data source for logs. By hand: a data source of the type **Loki** with the same address and header.
Explore, the log panel and alerts work with it:

```
{app="shop", level="error"} |= "timeout" != "retry"
sum by (level) (count_over_time({app="shop"}[5m]))
```

LogLens knows this part of LogQL: selection by `app` and `level`, `|=`, `!=`, `|~`, `!~`, and counting over time. Not there: parsers such as `| json`,
labels of your own, and calculations with their values.

## What it adds to Prometheus

* **Logs and errors become metrics by themselves.** `loglens_errors_total{error,where}` counts each mistake with the line
  that caused it, `loglens_anomalies_total{level,why}` counts what the live
  detection tells, with `why` as `new`, `back`, `more`, `slower`, `stopped`, `session`, `sign`, `model` or `on` (it goes on). In Prometheus you would write an exporter.
* **The cause of an error**, not only its number: `loglens errors`, or VS Code.
* **"Is the new version worse?"** `loglens ship watch --app shop --rollback "<command>"` compares the time after a
  deployment with the time before and can take it back.
* **Metrics can be pushed.** Short jobs need no extra gateway.
* A token, TLS (`--cert`, `--key`) and request limits are built in.

## PromQL

Queries, ranges, all aggregations, `rate`, `histogram_quantile`, `label_replace`, joins, subqueries, `offset` and `@`
work. In our tests 556 queries gave the same answers as Prometheus 3.1.0. Not there: native histograms, recording rules
and remote read. Alerts have [a file of their own](ALERTS.md).

## When to stay with Prometheus

| | |
|---|---|
| Size | About 27,000 samples a second on two processor cores, and at most 200,000 time series. That is one team or a few dozen services, not a whole company. |
| More than one server | [Two that keep the same](ENTERPRISE.md#two-servers), but no cluster. Use `--forward` to also send to Grafana Cloud, Mimir or an OpenTelemetry collector (`LOGLENS_FORWARD_AUTH` is its `Authorization` header). |
| Existing rules | Rule files of Prometheus and Alertmanager need Prometheus. Both can run side by side: Prometheus keeps its data, LogLens adds errors and logs. |

Traces are used for request metrics and errors; single traces are not stored.

## Access and storage

On `127.0.0.1` no token is needed; then only programs and pages of this computer are answered. On any other address `serve` refuses to start without `LOGLENS_TOKEN` (16 characters
or more). A second one, `LOGLENS_SEND_TOKEN`, may only send: for programs, web pages and other people's computers. Logs and metrics are kept for
15 days (`--keep-days`), logs up to 10 GB (`--max-gb`). Logs and errors are encrypted; the metrics file is **not**, so don't put personal data into labels. How to run it in production: [ENTERPRISE.md](ENTERPRISE.md).
