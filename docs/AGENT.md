# Watch logs all the time: the agent, containers and channels

`loglens watch "docker logs -f api"` needs a terminal that stays open. The agent does not.

```bash
loglens agent start --docker --alert-to https://hooks.slack.com/services/...
loglens agent status            # does it run, what does it follow, how much has it got?
loglens logs timeout --since 2h
loglens agent stop              # what was read is kept; next time it goes on from there
loglens agent install --docker --alert      # start with the computer (systemd, launchd or Task Scheduler)
```

## What it follows

| Option | |
|---|---|
| `--log shop=/var/log/shop/*.log` | Files, also when they are rotated. Repeat it for more. |
| `--docker` | All containers of this computer, also those that start later |
| `--kubernetes` | All pods of this node |
| `--journal` | The system journal (Linux) |

Programs can also send their lines themselves, over HTTP: `loglens.init()`, OpenTelemetry (`/v1/logs`), Promtail and Grafana Alloy
(`/loki/api/v1/push`), Fluent Bit, Vector, Filebeat and Logstash (`/_bulk`), whatever you have set up for OpenObserve (`/api/default/NAME/_json`), or
plain text:

```bash
curl --data-binary @old.log "http://127.0.0.1:9464/v1/lines?app=shop"
```

After a restart it goes on where it was: no line is missing and none is there twice. After a crash none is missing either, but the lines of the last
moment can be there twice.

## What it tells you, and how often

It learns in a short time what is normal for each program and tells you about errors of a new kind, errors that come much more often than
before, and errors that are back after a pause. The same problem comes once, then again after 5 minutes at the earliest, with the number of
lines since then; at most 30 messages an hour.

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

## Next to your containers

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
| [`agent.yaml`](../deploy/kubernetes/agent.yaml) | One agent per node, which follows all pods and sends to the server |
| [`sidecar.yaml`](../deploy/kubernetes/sidecar.yaml) | Inside one pod, for a program that writes to a file |

The agents have a token that can only send. If the server is away, they wait and send the lines later, as long as the files are there.
These files were checked for their form, but not yet run on a real cluster by us. Please report what you see.

## Several computers

```bash
loglens agent start --docker --to https://logs.example.com     # only collect here, keep it there
```

with `LOGLENS_SEND_TOKEN` of the server. Use https outside of your own network: the token goes with every message.

## Search

```bash
loglens logs timeout -retry --app shop --level error --since 2h
loglens logs '"connection refused"' /user \d+/ --follow
loglens logs timeout --count
loglens logs --apps                 # which programs, and what they take up on disk
```

In Grafana: [METRICS.md](METRICS.md).

## What it keeps

All lines, in `~/.loglens/logs`, about 15 times smaller than the text and encrypted with AES-256-GCM. Older than `--keep-days` (15) or over `--max-gb`
(10), the oldest go first. A line that was confirmed is on disk: 10 million lines were sent while the server was killed again and again, and none was
missing. `--no-logs` only looks at the lines and keeps none.

## Limits

One server, no cluster, no second copy. About 300,000 lines a second on two processor cores. In [ENTERPRISE.md](ENTERPRISE.md) is what that means for you.
