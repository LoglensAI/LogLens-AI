<img src="https://raw.githubusercontent.com/LoglensAI/LogLens-AI/main/images/logo-mark.svg" alt="LogLens AI" width="110">

# LogLens AI — AI log analyzer for Docker and Kubernetes

**Self-hosted log analysis, anomaly detection and incident alerts.** Inspect Docker logs, Kubernetes pod logs, nginx access logs and application errors. Group noisy events into incidents and investigate likely causes without a hosted LLM, GPU or account. Configured integrations may send data to their destinations.

```bash
docker pull loglensai/loglens
docker run --rm loglensai/loglens demo
docker run --rm -v "$PWD:/data:ro" loglensai/loglens analyze app.log --no-model --no-learn
```

[Source and documentation](https://github.com/LoglensAI/LogLens-AI) · [Website](https://loglensai.com) ·
[PyPI](https://pypi.org/project/loglensai/) · [License](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/LICENSING.md): free to use, at work too;
source-available, only competing products are not allowed

<a id="what-it-is-good-for"></a>

## Container log analysis and monitoring use cases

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

A lightweight local triage option alongside Splunk, Datadog, Loki or ELK. Evaluate against your own throughput, retention and alerting requirements; it is not a full replacement for every distributed observability workload.

**Measured results:** 0.908 F1 on the previously unseen HDFS session test; 3 seconds for 200,000 BGL lines on the documented two-core setup. See [reproducible accuracy and performance benchmarks](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/BENCHMARK.md) for datasets, limitations and commands.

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

The 1.0 release workflow also publishes images to GitHub Container Registry as `ghcr.io/loglensai/loglens`. Use the actual published tag shown on the registry.

For `linux/amd64` and `linux/arm64`. In production write a version, or better its digest. For `--deep`, which needs the
neural model, build your own: `docker build --build-arg INSTALL_DEEP=1 -t loglens-deep .`

## How the image is built

* An ordinary user (`loglens`, 1000), no compiler, no shell scripts at the start. It works with a read-only file system and without capabilities.
* From pinned packages with their hashes and a pinned base image, in a public pipeline.
* `/data` is the folder for your files and for what LogLens keeps. Give it a volume.
* Core detection runs locally. Review network integrations, keys and retention before exposing any server.

[Production deployment guide](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/ENTERPRISE.md) · [Security model](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/SECURITY_MODEL.md) · [Report a vulnerability](https://github.com/LoglensAI/LogLens-AI/blob/main/SECURITY.md) · [Community reviews](https://www.loglensai.com/reviews)
