[LogLens AI](../README.md) / [Documentation](README.md)

# Command reference

CLI reference for local log analysis, incident detection, container monitoring, log search, machine learning, alerts and debugging. Install with `pip install loglensai`; each command's help reflects the installed version.

`loglens --help` lists them by what they are for, `loglens COMMAND --help` shows every option. Everything runs on your computer.

| You want to | Commands | Page |
|---|---|---|
| understand a log | `analyze`, `explain`, `watch`, `analyze-multi`, `ask`, `demo` | below |
| watch all the time | `agent`, `serve`, `logs` | [AGENT.md](AGENT.md) |
| see it in Grafana | `grafana`, `serve` | [GRAFANA.md](GRAFANA.md) |
| set limits of your own: p99, error budget, disk | `alerts init`, `alerts check`, `serve --rules` | [ALERTS.md](ALERTS.md) |
| teach it your logs | `teach`, `train`, `models` | [TRAINING.md](TRAINING.md) |
| put it into a program | `setup`, `setup-js`, `loglens.init()` | [SDK.md](SDK.md) |
| find the cause of an error | `debug`, `dev`, `errors` | [DEBUGGING.md](DEBUGGING.md) |
| find what broke a command | `run`, `blame`, `undo`, `fixes` | [BLAME.md](BLAME.md) |
| check a change | `review`, `prove`, `rewind`, `mcp` | [REVIEW.md](REVIEW.md), [AI_CODE.md](AI_CODE.md) |
| walk backwards from an error | `debug --record`, `replay` | [DEBUGGING.md](DEBUGGING.md) |
| see what a change does to the running application | `live`, `load` | [LIVE.md](LIVE.md) |
| check the installation | `doctor` | |
| use it in the editor | `lsp`, VS Code | [EDITOR.md](EDITOR.md) |
| have one standard for a project | `check`, `same`, `logcheck`, `config`, `.loglens.toml` | [PROJECT.md](PROJECT.md) |
| deploy | `ship check`, `ship watch` | [below](#ship) |
| automate | `flow`, `fleet`, `autopilot`, `cluster`, `timeline` | [AUTOMATION.md](AUTOMATION.md) |
| know your computer | `why`, `guard`, `verdict`, `wrapped` | [MACHINE.md](MACHINE.md) |
| protect | `seal`, `audit`, `vault` | [SECURITY_MODEL.md](SECURITY_MODEL.md), [ENTERPRISE.md](ENTERPRISE.md) |
| measure LogLens | `benchmark`, `bench`, `bench-suite` | below, [BENCHMARK.md](BENCHMARK.md) |

---

## `ship`

**`loglens ship check`** answers whether this may go out: is everything committed and pushed, do the checks in `.loglens.toml` pass,
does the review of the change find something serious, are the tools the same as in the lock file, are there open errors. Exit code 1
means wait.

**`loglens ship watch --app NAME`**, right after a deployment, compares new errors, failed requests and response times with the hour
before (`--before`). If it gets clearly worse within 10 minutes (`--minutes`), it runs `--rollback "<command>"` and exits 1. It reads the
metrics of this computer or of the server in `LOGLENS_URL`, so the program has to report there ([SDK.md](SDK.md)). With little traffic
it can only see new errors. If `loglens agent` or `serve` follows the logs of the program under the same name, what the live detection
tells counts too: a new kind of error, far more errors, slower steps, something that stopped. Then the program itself needs no change.

---

## `demo` and `feedback`

`loglens demo` runs `analyze` on a bundled example incident (a web app's log with a
payment-gateway timeout, a crash loop, a config error and a database running out
of memory), then suggests the next commands to try. It needs no log file and
doesn't touch your learned baselines. Add `--html demo.html` to also save the
offline report.

```bash
loglens demo
loglens demo --html demo.html
```

`loglens feedback` prints your LogLens version, install type and OS (never log
content) and a link to the beta feedback form with those details pre-filled. Use
`loglens version` for a quick install check.

---

## `analyze`

```bash
loglens analyze app.log                         # also .gz, .bz2, .xz, UTF-16 from Windows, a URL, or - for stdin
loglens analyze build.log --fail-on error       # in a pipeline: exit 2 if there is an error
docker compose logs | loglens analyze -         # several programs in one text, also kubectl logs --prefix
```

```
6 problems in 155 lines
Incident: 1 fatal problem

1  FATAL db      kernel panic: out of memory, killing process 8123
   once, at 21:06:15; the whole program or machine is affected

2  ERROR api     unhandled exception while processing order 1000
   3 times in 12 minutes, last 21:06:15
```

Each problem is there once: the same message, messages that differ only in a name ("5 variants") and the lines of many machines ("on 20
machines") are one. The second line says how often, when, and what is unusual about it, and nothing if the message says it all. From the second
time on, `NEW` marks what was not there in the runs before. Errors that come all the time are named at the end, the most frequent first.

It also tells what no single line shows, when the lines have times:

| | |
|---|---|
| Requests or steps that took much longer for a while | from when to when, how long, and what is usual |
| Many refused logins from one address | 20 or more within a minute |
| A job that did not run any more | known after 30 runs, or after 4 if it comes every night |
| A warning that nobody saw before, and then again and again | such as a queue over its limit |
| Hours without any line, when other days had lines at that time | in logs of three days or more |
| Far fewer lines than at the same time of the day before | under 40% for half an hour |
| A program that starts again and again | five times in ten minutes, when it seldom starts otherwise |
| An address of a web server that always worked, and then answers 404 | after 20 in a row |
| A program that ended with a crash | also when it wrote only the stack trace, without the word ERROR |

Times are taken as they are written. If two programs log in different time zones, their lines don't line up.

| Option | |
|---|---|
| `--limit 20` | At most this many problems |
| `--sort-by severity` | Or `recent`, `time`, `service` |
| `-v`, `--verbose` | How the log was read, what was measured, and the errors that always come |
| `--turbo` | A quick look by words, level and rarity, on all processor cores. It sees sessions, but no bursts, no unusual numbers and nothing of the table above except crashes. |
| `--deep` | Compares meanings with a neural model (`pip install "loglensai[deep]"`, 2 GB; not in the installers). Most logs don't need it. |
| `--model shop` | A model of [`loglens train`](TRAINING.md); `auto` takes the newest. `--no-model` ignores the one in `.loglens.toml`. |
| `--fail-on error` | Exit 2 for a problem of this level or worse: `fatal`, `critical`, `error`, `warning`, `any`. Errors that are usual in this log count too. |
| `--json` | The same as `--format json`: for programs. An error with a stack trace has `stack` (language, error, file, line, function, frames) and `failure` (kind, what it means, what to look at) |
| `--html report.html` | One file with all of it, works offline |
| `--no-learn` | Don't remember what is normal in this log. By default the next run knows it. |
| `--profile web` | The name under which it is remembered. By default the path of the file. |
| `--explain` | The lines with the highest scores and their reasons, also those under the limit of 0.70 |
| `--rca`, `--rca-out f.md` | A language model explains the cause. It gets the problems, with secrets masked, and not the log. |
| `--dry-run` | Only read it and say what it is |
| `--workers`, `--headroom`, `--no-auto-scale`, `--max-exact-lines` | A log of over 500,000 lines is looked at in parts, on several cores. These change that. |
| `--seed 0` | The same log gives the same result |

### Detection caps

Two steps get expensive on very high-cardinality logs (unique ids, hex addresses,
per-request values), so they are capped. Logs below the caps are unaffected.

| Cap | Default | What happens above it | Raise it when | Lower it when |
|---|---|---|---|---|
| `--max-cluster-groups` / `LOGLENS_MAX_CLUSTER_GROUPS` | 12,000 templates | Template clustering (DBSCAN, O(n²) time and memory) is skipped; each template is scored on its own | You have RAM to spare and want rare-template clusters on huge, varied logs | Runs on huge logs are slow or memory-bound |
| `--max-synonym-vocab` / `LOGLENS_MAX_SYNONYM_VOCAB` | 2,000 tokens | Synonym learning (O(n²) time) only searches the most frequent tokens | You want more typo/abbreviation merges on big vocabularies | Analysis of large logs spends too long learning synonyms |

- **Precedence:** command-line flag > environment variable > default.
- **`auto`** (clustering only): scales the default by √(free RAM ÷ 8 GiB), clamped
  to between 10,000 and 160,000 groups. Synonym learning is bounded by CPU time,
  not memory, so it has no `auto`.

---

## `teach`

```bash
loglens teach app.log                      # one key per answer; shows at once what it changed
loglens teach                              # the same for what was reported lately
loglens teach app.log --web                # in the browser
loglens teach "disk quota" --fine          # do not report this kind of message
loglens teach "refund" --problem --app pay # always report it, for one program. A part of the message is enough
loglens teach --list                       # and --forget 3
```

One answer counts for all messages of that kind, in `analyze`, `watch`, `serve` and the agent. More: [TRAINING.md](TRAINING.md#without-labels).

## Log formats

Level, time, service and message are read from these by themselves. `tests/test_popular_formats.py` checks 101 of them with every change:

| | |
|---|---|
| **Java, Kotlin, Scala** | Log4j, Log4j 2, Logback, Spring Boot, SLF4J simple, `java.util.logging`, Quarkus, Tomcat, Jenkins |
| **Python** | `logging` in its usual forms, Loguru, structlog, Celery, Gunicorn, Uvicorn, Airflow |
| **JavaScript** | winston, pino, bunyan, NestJS |
| **Go, Rust, .NET** | zap, zerolog, logrus, slog, klog, the standard library; tracing, env_logger; Serilog, .NET console |
| **Ruby, PHP, Elixir** | Logger, Sidekiq; Monolog (Laravel, Symfony), PHP, PHP-FPM; Elixir Logger |
| **Servers** | nginx, Apache, lighttpd, IIS, HAProxy, Traefik, Caddy, Envoy, Squid, BIND, AWS load balancers |
| **Databases and queues** | PostgreSQL, PgBouncer, Amazon RDS, MySQL, MariaDB, SQL Server, MongoDB, Redis, Cassandra, ClickHouse, Elasticsearch, Kafka, RabbitMQ, NATS, Mosquitto, ZooKeeper |
| **Platforms** | Kubernetes, Docker, containerd, AWS Lambda, Google Cloud, OpenStack, Consul, Vault, Grafana, Prometheus, etcd, Hadoop, Spark |
| **Systems** | syslog (RFC 3164 and 5424), the journal, the kernel, Postfix, Windows events, Android, supervisord |

Of a format that is not there, LogLens learns the order of the fields from the lines.

JSON lines are read as the common libraries write them: zap, zerolog, logrus, slog, pino, bunyan, winston, structlog, python-json-logger, Logstash, ECS, Serilog, .NET, Rust's tracing,
OpenTelemetry, MongoDB, Docker's log files, and the access logs of nginx, Caddy and Traefik. The level can be a name or a number (`"level":50`), an error field is put behind the
message, and a status of 500 or more counts as an error. The object may stand behind a time or a name, as `kubectl logs --prefix` and `docker compose logs` print it.

Lines that carry the id of a request (`trace_id`, `request_id` and others, also in a JSON field) are compared as sessions.

## `daemon`

A process that stays in memory, so that `loglens analyze` does not have to load its parts each time. Without `--deep` that saves a tenth of a
second, so most people don't need it. With `--deep` it saves the seconds for loading the model.

```bash
loglens daemon start | stop | status | restart
```

It listens on this computer only, runs as you, and ends after 30 minutes without work. If it is not there, LogLens works without it.
`LOGLENS_DAEMON=1` always uses it, `=0` never. The installers turn it on; `pip` does not.

---

## `watch`

Shows what is unusual in a running log, and nothing else, as long as the terminal is open. Without a terminal: [the agent](AGENT.md).

```bash
loglens watch "docker logs -f my-api"
loglens watch "kubectl logs -f deploy/api -n prod"
loglens watch "journalctl -u nginx -f"
loglens watch app.log
loglens watch "Get-Content app.log -Wait"       # Windows: the command runs in PowerShell
```

```
14:30:00  ERROR api  payment gateway timed out after 7381 ms
          new: this error did not come before
14:52:10  INFO  api  GET /api/items 200 163 ms
          slower: 140 ms, usually 51 ms
```

What it tells, each problem once:

| | Told |
|---|---|
| An error of a new kind, or a failure that is only said in a harmless line | at once |
| A known error that comes far more often, measured against the traffic | after 20 lines in a minute, or 10 in ten minutes |
| An error that is back after a long silence | at once |
| Steps or requests that take longer than usual, from times in the lines such as `120 ms`, in a field or at the end of an access log | after 40 lines and half a minute |
| Many refused logins from one address | after 20 in a minute. A single wrong password is not told |
| A line that always came and stopped, or no lines at all | after five minutes |
| A nightly job that did not run | two to three hours after its time, once it ran four times |
| A program that starts again and again, without any error | at the fifth start in ten minutes |
| An address of a web server that always worked, and now answers 404 | after 10 in a row |
| Far fewer lines than in the hours before and at the same time of the day before | after half an hour |
| A warning that was not there for hours, and now repeats | after 10 in ten minutes |
| A call that failed and is tried again | after 3 in five minutes. If the next try works, not at all |
| The program ends with an error | at once, with its exit code and where it broke |
| A request, job or block (lines with an id) that took other steps than the rest | when it is clear, after 200 of them |
| What your trained model calls a problem (`--model`) | at once or after a few seconds |

If it goes on, it is told again after 5 minutes, half an hour, three hours, and then once a day, with the number of lines since. An error that came in five different hours is routine for this program: then once a week, or when there is much more of it. Lines that a crash prints
about its state belong to the crash. How right it is: [BENCHMARK.md](BENCHMARK.md#live-detection).

Ctrl-C (or `kill`) ends it, stops the command, and prints a summary. When the command ends by itself with an error, `watch` ends with exit code 1.

| Option | |
|---|---|
| `--alert-to ADDRESS` | Also tell a channel ([list](AGENT.md#alerts)) |
| `--model shop` | Use [your trained model](TRAINING.md#use-it-live). A new version or a rollback is taken over while it runs |
| `--save-as good`, `--compare good` | Is it worse than before? See below |
| `--for 10m`, `--fail` | Stop after this time; exit with 1 if something got worse |
| `--sensitivity high` | `low`, `normal` or `high`; or a limit of your own with `--threshold 0.85` |
| `--window 500` | Lines that are looked at together |
| `--quiet` | Only the problems |
| `--html-report day.html` | One page about the whole time, written at the end |
| `--rca`, `--rca-out f.md` | At the end a language model explains what happened |
| `--mode deep` | With the neural model |

### Is the new version worse?

Keep what is usual while all is well. After the change, compare with it:

```bash
loglens watch "docker logs -f api" --for 1h --save-as good
# deploy, then:
loglens watch "docker logs -f api" --for 10m --compare good --fail
```

```
Worse than good (3,049 lines now, 8,845 then)
new      33 times, before never                    TypeError: total is undefined in order 9145
slower   85 ms, before 36 ms                       GET /api/items 200 73 ms
missing  never, before 276 times in as many lines  receipt sent to customer <num>
```

It finds new errors, known errors that come more often, slower steps, and lines that are missing: the last ones are the bugs that write no error.
Errors that are gone are shown too, and are no reason to fail. The first problem is shown the moment it comes, not after the ten minutes.

It works with any command, so also with a test run in a pipeline: `loglens watch "npm test" --compare good --fail`. Compare what is alike: ten minutes of
night with an hour of day has other lines missing. `--compare good --save-as good` adds what was seen to it, unless it is worse. What is kept are the forms of
the lines without numbers and names, how often they came and how long they took; no line itself. It is in `~/.loglens/usual`, encrypted.

For services that run all the time, [the agent](AGENT.md) does this by itself, and [`ship watch`](#ship) can take the new version back.

A line of over 1 MB is cut there and marked. Notices of `tail -F` about rotated files are shown as notes, not as problems.

---

## Using LogLens in Python

`loglens.init()`, errors, metrics and web frameworks: [SDK.md](SDK.md). This part is about logs that you have.

```python
from loglens import analyze

result = analyze("app.log")                     # or lines=[...], or cmd="docker logs my-api"
for a in result.anomalies:                      # the worst first
    print(a.level, a.score, a.message, a.service, a.reasons)

result.summary()                                # {'entries': 5000, 'anomalies': 13, 'incident': False, ...}
result.constant                                 # failures that come all the time, with how often: not anomalies
result.save_html("report.html")
```

`mode="turbo"` and `mode="deep"` work as `--turbo` and `--deep`. `await analyze_async(...)` does the same without blocking. `result.incident` is true when a
large part of the log is severe. To act on one fatal line: `any(a.level in ("CRITICAL", "FATAL") for a in result.anomalies)`.

For lines from a queue or a socket:

```python
from loglens import LiveDetector

found = LiveDetector(window=500)
for line in my_source():
    for a in found.feed(line):                  # each problem once
        print(a)
print(found.summary())
```

With a language model set up (below), both have `.rca()`, `.ask("which service failed first?")` and `.save_rca("rca.md")`.

---

## `ask`

```bash
loglens ask "why did the payment service time out?" --source app.log
```

LogLens finds the problems on your computer and sends them, with secrets masked and shortened, to the language model with your question. It
never sends the log. `--deep`, `--provider`, `--llm-model` and `--api-key` as in `analyze`.

---

## `benchmark` and `bench`

```bash
loglens benchmark labelled.log --format bgl     # how many problems are found, how many alarms are right?
loglens benchmark labelled.log --format jsonl --min-f1 0.90      # exit 1 below that, for pipelines
loglens bench app.log --modes fast,turbo        # lines per second and memory on this computer
```

Formats: `bgl` (the first word is `-` for normal lines), `jsonl` (`{"label": 1, "line": "..."}`), `labeled` (`1<TAB>line`). `--supervised` also trains a model on the
first 70% and tests it on the rest; to keep it, use [`loglens train`](TRAINING.md). `--grid` tries settings and shows the best.

---

## AI (LLM) configuration

Only for `ask`, `--rca` and the one-line causes in alerts. Everything else works without.

```bash
export LOGLENS_LLM_PROVIDER=openai      # openai, azure or groq
export LOGLENS_LLM_MODEL=gpt-4o-mini    # with Azure the name of the deployment
export LOGLENS_LLM_API_KEY=sk-...
```

Only the problems are sent (a line of each, how often, its score), with known secrets masked. A rule file can forbid it for a whole computer:
[ENTERPRISE.md](ENTERPRISE.md).

---

## Exit codes

| Code | |
|---|---|
| 0 | It worked. Problems in the log are not a failure, unless you say so with `--fail-on`. |
| 1 | It did not work, the program that `watch` looked at ended with an error, or a limit was not reached (`--min-f1`, `check`, `ship check`) |
| 2 | `--fail-on` found something, or the command was typed wrong |
