[LogLens AI](../README.md) / [Documentation](README.md)

# LogLens for companies

What an administrator or security team needs to know: how to install it, where data goes, what can be forbidden, and what
LogLens does **not** give you.

## Summary

* Everything runs on your machines. There is no account, no telemetry and no server of ours.
* What LogLens keeps and learns from your logs is encrypted with your key (AES-256-GCM).
* One rule file, which users can't lift, decides where LogLens may connect, whether a language model may be used, and more.
* Releases are built in public pipelines from pinned actions, with a list of all parts (SBOM) and a signed proof of
  where they were built.

## Rules for a machine

`/etc/loglens/policy.toml`, on Windows `%ProgramData%\LogLens\policy.toml`. Give the file to root.

```toml
[network]
allow = ["hooks.slack.com", "*.example.com"]  # nothing else is contacted; [] = nothing at all

[ai]
enabled = false                 # nothing goes to a language model

[data]
require-encryption = true       # unencrypted models and training data are refused
require-own-key = true          # the key must not lie next to the data
keep-days = 90                  # older learned data, results and logs are deleted

[commands]
require-seal = true             # run, blame, prove, debug and mcp always run without network and secrets (Linux)
autopilot-live = false          # autopilot may only watch
```

A rule file with a typing error stops LogLens instead of being ignored. In a container without that file, `LOGLENS_POLICY`
names one. `loglens vault status` shows which rules apply. The rules bind LogLens, not the user: somebody who may run
programs can also write to the network without LogLens.

## Keys

| Variable | Use |
|---|---|
| `LOGLENS_KEY_FILE` | A mounted secret, for example from Kubernetes or Vault |
| `LOGLENS_KEY_COMMAND` | A command that prints the key, such as `aws secretsmanager get-secret-value ...` |
| `LOGLENS_KEY` | 32 bytes as base64 or hex, or a passphrase of 16 characters or more |

Make one with `openssl rand -base64 32`. Without a key of yours, LogLens makes one in `~/.loglens/key`. That protects
copies of the data, but not against somebody who can read the whole home folder, so use one of the three in production.

**Changing the key:** stop the agent, put the new key on the first line and the old one below it, run `loglens vault rotate`, remove the
old line. **Losing it** means that the learned data is gone; LogLens starts learning again, and kept log lines can't be read any more.

| Encrypted | Not encrypted |
|---|---|
| Log lines, trained models, baselines, results, synonyms, errors, index for the review | `metrics.db` (numbers and labels), the audit log (a change in it is noticed, and secrets are masked), the memory of `run` and `undo` (it contains files of your project, readable by you only) |

For these use an encrypted disk. `loglens vault purge --older-than 30d` deletes what was learned.

## The server

Docker: [`docker-compose.yml`](../docker-compose.yml), or `loglens grafana` for a folder with Grafana ([METRICS.md](METRICS.md)). Kubernetes:
[`loglens.yaml`](../deploy/kubernetes/loglens.yaml) runs as an ordinary user, with a read-only file system, no capabilities, a network
policy, the key from a secret and the rules from above; [`agent.yaml`](../deploy/kubernetes/agent.yaml) collects on every node. How to use them:
[AGENT.md](AGENT.md).

* **Address:** it listens on this computer only, unless you say otherwise; then it needs a token.
* **TLS:** `--cert` and `--key`, or a proxy in front.
* **Two tokens:** `LOGLENS_TOKEN` may do everything, `LOGLENS_SEND_TOKEN` may only send.
* **Limits:** 16 MB per request (after unpacking), 64 requests at the same time, 512 connections, 200,000 time series, 10 GB of logs
  (`--max-gb`), 15 days (`--keep-days`).
* When more comes in than can be stored, the server answers 429 with `Retry-After`, and memory stays level. Collectors
  that follow this, such as the OpenTelemetry Collector, send again; followed files and containers wait.
* **Size:** about 300,000 log lines a second, or 27,000 metric samples a second, and 200 MB of memory on two processor cores.
* **Loss:** a line that was confirmed is on disk. 10 million lines were sent while the server was killed again and again; none was missing.
* **Backup:** copy the state folder while the server is stopped, or use a snapshot of the volume.
* **A full disk:** LogLens tells it on your channels, first when 5% (at most 2 GB) is left. When nothing can be written any more, it answers 503 and senders keep their lines and send them again;
  problems in these lines are still told. It goes on by itself when there is room. On a volume of its own that is smaller than `--max-gb`, the oldest logs are deleted earlier.
* **Health:** `GET /healthz` says that it runs, `GET /-/ready` answers 503 while it can't keep lines.
* Pin a version or a digest of the image instead of `latest`.

## Two servers

A second server as a backup: both keep everything, and when one is away, nothing is lost and the other one tells.

```bash
# on logs-a, and the same on logs-b with --peer https://logs-a.example.com:9464
export LOGLENS_TOKEN=...                 # the same token on both
loglens serve --host 0.0.0.0 --cert c.pem --key k.pem --alert --peer https://logs-b.example.com:9464

# whoever sends names both, and goes on with the other one by itself
loglens agent start --docker --to https://logs-a.example.com:9464,https://logs-b.example.com:9464
export LOGLENS_URL=https://logs-a.example.com:9464,https://logs-b.example.com:9464      # Python SDK and commands
```

In Kubernetes: [`pair.yaml`](../deploy/kubernetes/pair.yaml) instead of `loglens.yaml`. OpenTelemetry, Promtail, Grafana and others know only one address: give them a Kubernetes service, a load balancer or a
DNS name in front of both. Any of the two can answer, for all of the data.

* **Both take in lines.** What one has taken, it sends to the other. The sender hears that it was taken when both have it on disk, or after a second when the other one is slow or away.
* **One was away:** it gets what it missed, in order. The copies wait on disk, encrypted, up to a fifth of `--max-gb`. If that is full, the oldest are deleted, and LogLens says so.
* **One is lost with its disk:** start a new, empty one at the same address. It gets all logs and metrics that the other one has.
* **Only one tells,** or you would hear everything twice. If it does not answer for 30 seconds, the other one tells, also what it found in that time, and that its partner is away. If the two cannot reach
  each other but both run, both tell.
* **How it is now:** `GET /v1/peer`, and the metrics `loglens_peer_answers` and `loglens_copy_behind_seconds`.

What to know:

* Both do all the work, so a second server makes nothing faster. Give both the disk and the processor of a single one.
* These are not copied, so set them up on both: alert rules, channels, trained models, `--scrape`, and the answers of `loglens teach`. A new server does not get the list of problems from before.
* A sender whose server is killed before it could answer sends those lines again, so a few can be there twice.

## Verify what you install

```bash
gh attestation verify loglensai-*.whl --repo LoglensAI/LogLens-AI
pip install --require-hashes -r requirements.txt
```

The SBOM is attached to the build. Dependencies are checked against known vulnerabilities every week, and updates come as
pull requests.

## What is not included

Be aware of this before you decide:

* No contract for support or answer times, unless you agree on one with us.
* No certification (SOC 2, ISO 27001) and no outside security audit or penetration test so far.
* No user accounts, roles or single sign-on. The server knows two tokens. Put it behind your proxy for more.
* No cluster that shares the work of many servers. One server, or [two that keep the same](#two-servers). With only one: when it is down, programs go on, agents wait and send later, and what
  the SDK had to send in that time is lost.
* `loglens seal` works on Linux and WSL only.
* The encryption uses the `cryptography` package (OpenSSL). It was not validated under FIPS 140.

Details and limits of each protection: [SECURITY_MODEL.md](SECURITY_MODEL.md).
Reporting a hole: [SECURITY.md](../SECURITY.md).
