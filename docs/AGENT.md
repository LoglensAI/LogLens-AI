[LogLens AI](../README.md) / [Documentation](README.md)

# Agent, containers and alerts

Self-hosted application log monitoring for Docker, Kubernetes, systemd and files: collect events in the background, group incidents, and configure alert delivery. Use [Docker installation](DOCKER.md) or the [enterprise deployment guide](ENTERPRISE.md) to choose how to run it.

`loglens watch "docker logs -f api"` needs a terminal that stays open. The agent does not.

```bash
loglens agent start --docker --alert-to https://hooks.slack.com/services/...
loglens agent status            # does it run, what does it follow, how much has it got?
loglens logs timeout --since 2h
loglens agent stop              # what was read is kept; next time it goes on from there
loglens agent install --docker --alert      # start with the computer (systemd, launchd or Task Scheduler)
```

## Sources

| Option | |
|---|---|
| `--log shop=/var/log/shop/*.log` | Files, also when they are rotated. Repeat it for more. |
| `--docker` | All containers of this computer, also those that start later |
| `--kubernetes` | All pods of this node |
| `--journal` | The system journal (Linux) |

Programs can also send their lines themselves, over HTTP: `loglens.init()`, OpenTelemetry (gRPC on port 4317, HTTP on 4318), Promtail and Grafana Alloy
(`/loki/api/v1/push`), Fluent Bit, Vector, Filebeat and Logstash (`/_bulk`), whatever you have set up for OpenObserve (`/api/default/NAME/_json`), or
plain text:

```bash
curl --data-binary @old.log "http://127.0.0.1:9464/v1/lines?app=shop"
```

After a restart it goes on where it was: no line is missing and none is there twice. After a crash none is missing either, but the lines of the last
moment can be there twice.

## Alerts

It learns what is normal for each program and tells you when that changes: errors of a new kind, errors that come far more often or are back,
steps that take longer, a line or a whole program that has stopped, and requests that take another way than the rest. [What is told, and when](DOCUMENTATION.md#watch).
The same problem comes once, then again after 5 minutes, half an hour, three hours and each day, with the number of lines since then. An error that was there in five different hours belongs to the program: it is told again when there is much more of it, or after a week; at most 30
messages an hour.

What is normal is kept over a restart (encrypted, in `~/.loglens/usual`), so an update of LogLens does not bring all known errors again.
`--forget` starts from nothing each time.

An error with a stack trace also says where: the file and line of your code, and in plain words what went wrong.

**Limits of your own**, such as p99 over 800 ms, a disk over 90% or a backup that did not run: `--rules loglens-alerts.toml` ([ALERTS.md](ALERTS.md)).

## Teach it

What `watch`, `serve` and the agent report can be judged once with `loglens teach`: a problem, or fine here. They take the answer over within a few seconds, without a restart. In a container:
`docker compose exec loglens loglens teach`. More: [TRAINING.md](TRAINING.md#without-labels).

## Your trained models

```bash
loglens agent start --docker --alert --model shop               # one model for all programs
loglens agent start --docker --alert --model web=shop --model db=postgres
```

A model that has the name of a program is used without the option, if it did better in its test than no model. `--no-model` uses none. A new training, an import or
`loglens models rollback` is taken over within ten seconds, without a restart, and `agent.log` says so. If a file can't be read, the version before stays.
When more than 20% of the newest lines are of kinds that the model never saw, `agent.log` says that it should be trained again, and the metric
`loglens_model_unknown_share` shows it ([TRAINING.md](TRAINING.md)).

| Channel | `--alert-to` | or as a setting |
|---|---|---|
| Slack, Teams, Discord, Google Chat | the address of the webhook | `LOGLENS_SLACK_WEBHOOK`, `LOGLENS_TEAMS_WEBHOOK`, `LOGLENS_DISCORD_WEBHOOK`, `LOGLENS_GOOGLE_CHAT_WEBHOOK` |
| Telegram | `telegram:TOKEN:CHAT` | `LOGLENS_TELEGRAM_TOKEN`, `LOGLENS_TELEGRAM_CHAT` |
| PagerDuty | `pagerduty:KEY` | `LOGLENS_PAGERDUTY_KEY` |
| Opsgenie | `opsgenie:KEY` | `LOGLENS_OPSGENIE_KEY` |
| Any other | its address; it gets JSON | `LOGLENS_WEBHOOK_URL`; with `LOGLENS_WEBHOOK_SECRET` each message is signed |
| Email | | `LOGLENS_EMAIL_SMTP_HOST`, `_SMTP_PORT`, `_USER`, `_PASSWORD`, `_TO`, `_FROM` |

`--alert` uses the settings. They can stand in the `.env` of the folder, or for `agent install` on Linux in `~/.loglens/agent.env`. Other people can
see the arguments of a command, so prefer the settings on a shared computer. `loglens agent test-alert` sends a test message.
Passwords and tokens in a log line are masked before it is sent.

## Docker Compose

One service in your compose file, as with an OpenTelemetry collector. Your own services need no change:

```bash
curl -O https://raw.githubusercontent.com/LoglensAI/LogLens-AI/main/docker-compose.yml
export LOGLENS_TOKEN=$(openssl rand -hex 24) LOGLENS_KEY=$(openssl rand -base64 32)
export LOGLENS_SLACK_WEBHOOK=https://hooks.slack.com/services/...
docker compose -f compose.yml -f docker-compose.yml up -d
docker compose exec loglens loglens logs level:error
```

Add `--alert` to its `command` for the messages. A container with the label `loglens.enable=false` is left out, `loglens.name=shop` gives it another name.
LogLens never gets Docker's socket, which is as good as root: a small proxy next to it only lets it list containers and read their logs.

It took 90 MB of memory and 0.1% of a processor in our test with a few containers.

## Kubernetes

| File | |
|---|---|
| [`loglens.yaml`](../deploy/kubernetes/loglens.yaml) | The server: keeps, searches, tells, answers Grafana |
| [`pair.yaml`](../deploy/kubernetes/pair.yaml) | Instead of `loglens.yaml`: two servers that keep the same |
| [`agent.yaml`](../deploy/kubernetes/agent.yaml) | One agent per node, which follows all pods and sends to the server |
| [`sidecar.yaml`](../deploy/kubernetes/sidecar.yaml) | Inside one pod, for a program that writes to a file |

The agents have a token that can only send. If the server is away, they wait and send the lines later, as long as the files are there.
What it finds is also in `kubectl -n loglens logs deploy/loglens`, without any channel. When a container is killed, for example for too much memory, it can't log that itself; the agent sees that
Kubernetes started it again and tells you. It reads nodes with containerd or CRI-O, and those whose containers run in Docker. With `--docker` it tells with which exit code a container ended.

We ran these files in Kubernetes 1.38 with a small shop and broke 16 things in it: [what it found](BENCHMARK.md#a-shop-in-kubernetes-with-broken-programs). `scripts/cluster_check.sh IMAGE`
tries it in your test cluster.

## Several machines

```bash
loglens agent start --docker --to https://logs.example.com     # only collect here, keep it there
```

with `LOGLENS_SEND_TOKEN` of the server. With [two servers](ENTERPRISE.md#two-servers): `--to https://logs-a.example.com,https://logs-b.example.com`. Use https outside of your own network: the token goes with every message.

## Search

```bash
loglens logs timeout -retry --app shop --level error --since 2h
loglens logs '"connection refused"' /user \d+/ --follow
loglens logs timeout --count
loglens logs --apps                 # which programs, and what they take up on disk
```

In Grafana: [GRAFANA.md](GRAFANA.md).

## Storage

All lines, in `~/.loglens/logs`, about 15 times smaller than the text and encrypted with AES-256-GCM. Older than `--keep-days` (15) or over `--max-gb`
(10), the oldest go first. A line that was confirmed is on disk: 10 million lines were sent while the server was killed again and again, and none was
missing. `--no-logs` only looks at the lines and keeps none.

## Limits

One server, or [two that keep the same](ENTERPRISE.md#two-servers). No cluster that shares the work. About 300,000 lines a second on two processor cores. In [ENTERPRISE.md](ENTERPRISE.md) is what that means for you.
