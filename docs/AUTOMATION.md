[LogLens AI](../README.md) / [Documentation](README.md)

# Automation: flow, fleet, autopilot, cluster, timeline

Automate repeatable DevOps workflows, CI/CD checks and multi-machine operations with explicit approval boundaries. Start with [project configuration](PROJECT.md) and [security controls](SECURITY_MODEL.md).

## `loglens flow job.toml`

A job of several steps. `loglens flow --example` prints one.

```toml
name = "nightly"

[[step]]
name = "download"
run = "curl -fsS -o data.csv https://example.com/data.csv"
timeout = "5m"

[[step]]
name = "import"
run = "python import.py data.csv"
needs = ["download"]
repair = [{ match = "No space left on device", run = "rm -rf ./cache" }]
```

After a failure:

* **It will pass** (network, rate limit, 502 to 504, a lock): tried again after 2 s, 4 s, 8 s and so on, `retries` times
  (default 3). Add your own with `retry-on = "pattern"`.
* **There is an approved repair:** it runs once, then the step is tried again.
* **It is a real error,** or the step took too long: the job stops, and nothing is wasted on trying again.

`loglens flow job.toml --resume` goes on from there; finished steps whose command is unchanged are not repeated. Steps that
don't need each other run side by side (`parallel = 4`). `always = true` is for cleaning up, `allow-failure = true` for
steps that don't matter. `--alert` tells Slack, Teams or email when a job fails.

A step may run more than once. If that is not safe (a payment, say), set `retries = 0`.

## `loglens fleet`

```bash
loglens fleet --hosts servers.txt --first 2 --max-failures 5 "systemctl is-active nginx; nginx -v"
loglens fleet --pods app=web -n shop "cat /etc/app/version"
```

Runs a command on many machines over your own `ssh`, `docker` or `kubectl`, and groups the answers. Numbers that are
different everywhere, such as the uptime, are no difference. Numbers that most machines agree on, and versions, are.
`--first N` goes on only if the first N worked. `--max-failures P` stops when more than P percent fail.

## `loglens autopilot rules.toml`

Runs a fix you approved when a log shows a known problem. `loglens autopilot --example` prints a rule.

1. `--replay old.log` shows what the rules would have done in the past.
2. Without options it watches and only says what it would do.
3. `--live` really acts.

Every rule needs `verify`, a command that succeeds only when the problem is gone. If the action did not help, the
`rollback` runs, the rule switches itself off, and stays off until you use `--allow-again`. `pause` (10 minutes) and
`per-day` (5) limit how often it acts, also across restarts. Text from the log is never put into a command.

## `loglens cluster`

Reads the logs of all pods of a namespace or label with your own `kubectl` (or `--docker NAME`), and shows each problem
once with the pods it hits. Every pod means the service is broken; one of twenty means that pod is. Pods that restarted are
also read from before the restart.

## `loglens timeline`

```bash
loglens timeline app.log --log-zone +05:30 --metrics cpu.csv --traces spans.json --deploys deploys.json
loglens timeline --metrics "http://prometheus:9090/api/v1/query_range?query=up&start=...&end=...&step=60"
```

Finds the moments when something changed and lists them in order, with the deployment that went live up to 30 minutes
before.

| Source | Understood |
|---|---|
| `--metrics` | Prometheus API answers, Prometheus text with times, CSV, JSON lines. Counters become rates |
| `--traces` | OpenTelemetry JSON, Jaeger JSON. Finds operations that got slow or began to fail |
| `--deploys` | JSON or CSV with a time, service and version; GitHub's list of deployments |

A metric counts as moved when it leaves its usual level clearly and stays away for three points; a single spike does not.
Twelve points are needed first. What moved first is a lead, not proof of the cause. For a link that needs a token, set
`LOGLENS_METRICS_TOKEN`.
