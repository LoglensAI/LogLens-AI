[LogLens AI](../README.md) / [Documentation](README.md)

# Alert rules

Configure incident alerts and SLO monitoring with p99 latency, error rate, burn rate, resource thresholds and service silence. See [agent setup](AGENT.md) for collection and alert delivery.

LogLens tells new errors, bursts, silence and slow steps **without any rule**. Rules are for the limits that only you know: a p99 latency,
an error budget, a full disk, a job that has to run every night.

```bash
loglens alerts init                          # writes loglens-alerts.toml with examples
loglens alerts check                         # is the file right, and what would it say now?
loglens serve --rules loglens-alerts.toml    # use it (also: loglens agent start --rules ...)
```

The server looks at every rule each 15 seconds. A changed file is taken over by itself. If it has a mistake, the rules from before stay in use and the log says
what is wrong and in which rule.

## A rule

```toml
[[alert]]
name = "Checkout is slow"
when = "p99 > 800ms"
app  = "checkout"         # leave it out for all programs, each for itself
for  = "5m"               # so long must it be true
severity = "critical"     # info, warning, error or critical
```

That is all most rules need. What else there is:

| Setting | What it does |
|---|---|
| `by = "route"` | Each value of a label for itself: every route, every status |
| `window = "10m"` | The time that is measured. Default: 5 minutes |
| `slo = 99.9` | The share of requests that must succeed, for `burn_rate` |
| `channel = "ops"`, `channels = [...]` | Where to tell it. Default: all channels of the file, or those of the `LOGLENS_*` settings |
| `repeat = "4h"` | Tell again while it goes on |
| `quiet = "22:00-07:00"` | Not at this time. Critical ones are told all the same |
| `say`, `runbook` | A sentence and a link that go into the message |
| `tell_ok = false` | No message when it is over |
| `enabled = false` | Keep the rule, don't use it |

`[defaults]` at the top of the file holds settings for all rules.

## What can be measured

`loglens alerts list` shows all of it with an example.

| | |
|---|---|
| **Requests** | `p50`, `p90`, `p95`, `p99`, `requests` (per second), `error_rate`, `failed_requests`, `burn_rate` |
| **Logs** | `error_logs`, `logs`, `logs("card declined") > 5 in 10m` (any [search](AGENT.md)), `silent for 25h` |
| **What LogLens finds** | `new_errors`, `anomalies` |
| **The machine** (Linux, macOS, Windows) | `cpu`, `memory`, `swap`, `disk`, `disk_full_in`, `load` |
| **Programs** | `restarts`, `down`, `open_files`, `program_memory`, `queue` |
| **From outside** | `site_down`, `site_time`, `certificate` (days left), with `[[check]]` |

* **Two things at once:** `when = "error_rate > 2% and requests > 1"`.
* **Compared with before:** `when = "requests < 30% of 1d ago"`.
* **Anything else:** `promql = "max(queue_length) > 500"`. All of [PromQL](METRICS.md#promql) that LogLens knows.

Requests and programs need metrics: from the [SDK](SDK.md), OpenTelemetry or a `/metrics` page. Everything else works at once.

### Error budgets

`burn_rate > 14.4` with `slo = 99.9` means: failed requests come 14.4 times faster than the budget allows, both in the last 5 minutes and in the last hour.
Looking at both keeps a short spike from waking anybody. At this speed the budget of a month is gone in two days.

### An address from outside

```toml
[[check]]
url = "https://shop.example.com/health"
every = "1m"
has = "ok"                 # this text must be on the page

[[alert]]
name = "The shop does not answer"
when = "site_down > 0"
severity = "critical"
```

## Channels

```toml
[channels]
ops  = "env:SLACK_WEBHOOK"            # Slack, Teams, Discord, Google Chat or any https address
mail = "mailto:oncall@example.com"    # also telegram:TOKEN:CHAT, pagerduty:KEY, opsgenie:KEY
```

`env:NAME` reads the value from the environment, so no secret stands in the file. `loglens alerts test` sends a test message to every channel. PagerDuty and Opsgenie alerts are closed by
themselves when the rule is quiet again.

## In containers

`loglens grafana` writes the file into the folder `rules` and gives it to the server. By hand: put the folder into the container (`./rules:/rules:ro`) and add
`--rules /rules/loglens-alerts.toml` to its command. In Kubernetes the same with a ConfigMap; a change of it is taken over by itself.

## See them

In the [LogLens app for Grafana](GRAFANA.md): every rule, its state and its value, and a form that writes new rules. For programs:
`GET /api/v1/rules` and `GET /api/v1/alerts`, in the form of Prometheus.

## What it can't do

No on-call schedule, no escalation, no silence for planned work, and no limits that adjust themselves. Rules are looked at by one server: when it is down, nobody is told, unless you run [two](ENTERPRISE.md#two-servers). Let something
outside of it call `/healthz`.
