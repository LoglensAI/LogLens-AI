<img src="https://raw.githubusercontent.com/LoglensAI/LogLens-AI/main/images/logo-mark.svg" alt="LogLens AI" width="110">

# LogLens AI

**The AI log analyzer that runs on your own machine.** It finds what is wrong in your logs and containers, lists each problem once, and explains it in
plain words. No account, no cloud, no telemetry.

```bash
docker run --rm -v "$PWD:/data" loglensai/loglens analyze app.log
```

[Source and documentation](https://github.com/LoglensAI/LogLens-AI) · [Website](https://loglensai.com) ·
[PyPI](https://pypi.org/project/loglensai/) · [License](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/LICENSING.md): free to use, at work too;
source-available, only competing products are not allowed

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

LogLens, Grafana, the data sources for logs and metrics, and a dashboard:
[docs/METRICS.md](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/METRICS.md).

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
