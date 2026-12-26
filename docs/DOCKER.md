<img src="https://raw.githubusercontent.com/LoglensAI/LogLens-AI/main/images/logo-mark.svg" alt="LogLens AI" width="110">

# LogLens AI

**The self-hosted AI log analyzer and log monitoring server.** Log anomaly detection and root cause analysis for Docker, Kubernetes, nginx and application logs: it reads a hundred thousand
lines and lists the handful of problems in them, each once, in plain words. No account, no cloud, no telemetry, no GPU.

```bash
docker run --rm -v "$PWD:/data" loglensai/loglens analyze app.log
```

[Source and documentation](https://github.com/LoglensAI/LogLens-AI) · [Website](https://loglensai.com) ·
[PyPI](https://pypi.org/project/loglensai/) · [License](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/LICENSING.md): free to use, at work too;
source-available, only competing products are not allowed

## What it is good for

* **Container log monitoring.** Follows the logs of all containers and tells Slack, Teams, Discord or PagerDuty early about new errors, slower steps and jobs that stopped.
* **AI log analysis without the cloud.** Finds rare, new and sudden messages and requests that took an unusual way. No rules to write, and no training needed.
* **Error tracking and incident response.** What broke first, since when, how often, and what followed.
* **The file and line behind an error.** From stack traces of Python, Java, JavaScript, Go, C#, Ruby, PHP, Rust and more, with what went wrong in plain words.
* **Alert rules in one file.** p99 latency, error rate, SLO burn rate, processor, memory, disk, restarts, certificates, a job that did not run.
* **All common logs.** nginx, Apache, syslog, journald, Kubernetes, logfmt, and the JSON of zap, pino, winston, logrus, slog, structlog, Logstash, Serilog and others.
* **Your tools.** Takes in OpenTelemetry, Prometheus, Loki's push API (Promtail, Grafana Alloy), Fluent Bit, Vector and Filebeat, and works with any Grafana.

```bash
docker logs api 2>&1 | docker run --rm -i loglensai/loglens analyze -            # one container
kubectl logs deploy/api | docker run --rm -i loglensai/loglens analyze -         # Kubernetes
docker run --rm -v /var/log/nginx:/data:ro loglensai/loglens analyze access.log --no-learn   # nginx
```

A light, self-hosted alternative to Splunk, Datadog or the ELK stack when the question is "what is wrong here?". It does not replace them for terabytes a day.

## Next to your containers

It follows the logs of all containers on the computer, keeps them small and encrypted, finds what is unusual and tells Slack, Teams, Discord,
PagerDuty and others. Your containers need no change.

```bash
curl -O https://raw.githubusercontent.com/LoglensAI/LogLens-AI/main/docker-compose.yml
export LOGLENS_TOKEN=$(openssl rand -hex 24) LOGLENS_KEY=$(openssl rand -base64 32)
export LOGLENS_SLACK_WEBHOOK=https://hooks.slack.com/services/...
docker compose -f compose.yml -f docker-compose.yml up -d      # compose.yml is your own file

docker compose exec loglens loglens logs level:error --since 2h
```

Add `--alert` to its `command` to be told. The label `loglens.enable=false` leaves a container out. LogLens does not get Docker's socket itself, which is as good as
root; a small proxy only lets it list containers and read their logs. It took 90 MB of memory in our test.

For Kubernetes there is a [DaemonSet, a sidecar and the server](https://github.com/LoglensAI/LogLens-AI/tree/main/deploy/kubernetes). All of it:
[docs/AGENT.md](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/AGENT.md).

## With Grafana

```bash
docker run --rm -u "$(id -u)" -v "$PWD:/data" loglensai/loglens grafana      # writes the folder "monitoring"
cd monitoring && docker compose up -d
```

LogLens, Grafana with a dashboard, and alert rules. There is also a LogLens app for Grafana, as a separate download:
[docs/GRAFANA.md](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/GRAFANA.md).

## Tags

| Tag | |
|---|---|
| `latest`, or a version such as `1.0` | For nearly everybody |

From version 1.0 the same images are also on GitHub, as `ghcr.io/loglensai/loglens`.

For `linux/amd64` and `linux/arm64`. In production write a version, or better its digest. For `--deep`, which needs the
neural model, build your own: `docker build --build-arg INSTALL_DEEP=1 -t loglens-deep .`

## How the image is built

* An ordinary user (`loglens`, 1000), no compiler, no shell scripts at the start. It works with a read-only file system and without capabilities.
* From pinned packages with their hashes and a pinned base image, in a public pipeline.
* `/data` is the folder for your files and for what LogLens keeps. Give it a volume.
* No telemetry.
