# Metrics, errors and logs for Grafana

`loglens serve` takes the place of a small Prometheus server, a log agent and an error tracker. One program, one file, no
other database.

```bash
loglens grafana            # writes a folder with LogLens, Grafana, the data source and a dashboard
cd monitoring
export LOGLENS_TOKEN=$(openssl rand -hex 24) LOGLENS_KEY=$(openssl rand -base64 32)
docker compose up -d       # http://localhost:3000, admin / admin
```

You have a Grafana already: `GRAFANA_TOKEN=... loglens grafana --push https://grafana.example.com --source http://loglens:9464`.
By hand: add a data source of the type **Prometheus** with the address `http://loglens:9464` and the header
`Authorization: Bearer <token>`.

## What goes in

| From | How |
|---|---|
| Python | `loglens.init("shop", app=app)` with `LOGLENS_URL` and `LOGLENS_TOKEN` ([SDK.md](SDK.md)) |
| Any language with OpenTelemetry | `OTEL_EXPORTER_OTLP_ENDPOINT=http://loglens:9464`, `OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf` (or JSON), `OTEL_EXPORTER_OTLP_HEADERS=Authorization=Bearer%20<token>` |
| Programs with a `/metrics` page | `loglens serve --scrape http://node:9100/metrics` |
| Log files | `loglens serve --log shop=/var/log/shop.log` |
| JavaScript | [SDK.md](SDK.md#javascript) |

## What Prometheus does not have

* **Logs and errors become metrics by themselves.** `loglens_errors_total{error,where}` counts each mistake with the line
  that caused it, `loglens_anomalies_total` counts unusual log lines. In Prometheus you would write an exporter.
* **The cause of an error**, not only its number: `loglens errors`, or VS Code.
* **"Is the new version worse?"** `loglens ship watch --app shop --rollback "<command>"` compares the time after a
  deployment with the time before and can take it back.
* **Metrics can be pushed.** Short jobs need no extra gateway.
* A token, TLS (`--cert`, `--key`) and request limits are built in.

## PromQL

Queries, ranges, all aggregations, `rate`, `histogram_quantile`, `label_replace`, joins, subqueries, `offset` and `@`
work. In our tests 556 queries gave the same answers as Prometheus 3.1.0. Not there: native histograms, recording rules and
alert rules (make alerts in Grafana), remote read and remote write.

## When to stay with Prometheus

| | |
|---|---|
| Size | About 27,000 samples a second on two processor cores, and at most 200,000 time series. That is one team or a few dozen services, not a whole company. |
| More than one server | There is no cluster and no second copy. Use `--forward` to also send to Grafana Cloud, Mimir or an OpenTelemetry collector (`LOGLENS_FORWARD_AUTH` is its `Authorization` header). |
| Existing rules | Alertmanager and recording rules need Prometheus. Both can run side by side: Prometheus keeps its data, LogLens adds errors and logs. |

Traces are used for request metrics and errors; single traces are not stored.

## Access and storage

On `127.0.0.1` no token is needed. On any other address `serve` refuses to start without `LOGLENS_TOKEN` (16 characters
or more). A second one, `LOGLENS_SEND_TOKEN`, may only send: for programs, web pages and other people's computers. Metrics are kept for 15 days (`--keep-days`) in `metrics.db`. Errors are encrypted; the metrics file is **not**, so
don't put personal data into labels. How to run it in production: [ENTERPRISE.md](ENTERPRISE.md).
