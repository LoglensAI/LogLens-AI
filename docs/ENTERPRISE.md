[LogLens AI](../README.md) / [Documentation](README.md)

# LogLens for companies

What an administrator or security team needs to know: how to install it, where data goes, what can be forbidden, and what
LogLens does **not** give you.

## Summary

* Everything runs on your machines. There is no account, no telemetry and no server of ours.
* Kept log content and learned models are encrypted with your key (AES-256-GCM); some metadata and local project files require an encrypted volume.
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

[server]
require-tls = true              # require native TLS listeners, with --cert and --key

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
* **TLS:** `--cert` and `--key`, or a trusted proxy in front on a protected network. Use the machine policy above to require native TLS, including on ingestion listeners.
* **Three token scopes:** `LOGLENS_TOKEN` administers the instance, optional `LOGLENS_SEND_TOKEN` only sends, and optional
  `LOGLENS_READ_TOKEN` only queries permitted read endpoints (including Grafana queries). Use distinct randomly generated
  tokens of at least 16 characters; never give an ingestion client the administrator token.
* **Limits:** 16 MB per request (after unpacking), 64 requests at the same time, 512 connections, 200,000 time series, 10 GB of logs
  (`--max-gb`), 15 days (`--keep-days`).
* When storage or the detection queue is overloaded, the server rejects the request with 429 and `Retry-After` before
  storing a batch rejected for queue capacity. Configure senders to retry, retain their buffers and alert on exhausted retries.
  A storage error can still interrupt a multi-service request; retries can duplicate records.
* **Capacity:** ingestion and analysis throughput are different. Measure both with your actual record sizes, cardinality,
  hardware, queries, model settings and retention limits; do not size production using repeated-line ingestion alone.
* **Durability:** log journals and replication outboxes are flushed and synced before acknowledgement; SQLite uses FULL
  synchronous mode. Durable acknowledgement assumes the underlying storage honors sync and does not fail. Process-kill
  recovery is covered by tests, not arbitrary host, power or disk failure. Acknowledgement does not mean detection has
  finished: the in-memory detection backlog can be lost on an abrupt restart. Stored logs can be analyzed again.
* **Backup:** copy the state folder while the server is stopped, or use a snapshot of the volume.
* **A full disk:** LogLens tells it on your channels, first when 5% (at most 2 GB) is left. When nothing can be written any more, it answers 503 and senders keep their lines and send them again;
  problems in these lines are still told. It goes on by itself when there is room. On a volume of its own that is smaller than `--max-gb`, the oldest logs are deleted earlier.
* **Health:** `GET /healthz` says that it runs; `GET /-/ready` answers 503 while storage or the managed detector is unavailable.
  A running but overloaded detector uses backpressure; readiness alone does not prove that analysis is caught up.
* Pin a version or a digest of the image instead of `latest`.

## Two servers

A second server can replicate logs and metrics and take over alerts. Replication is asynchronous if a peer is
slow or unavailable; failure of the only node holding a record can lose it. Monitor lag and outbox exhaustion.

```bash
# on logs-a, and the same on logs-b with --peer https://logs-a.example.com:9464
export LOGLENS_TOKEN=...                 # the same token on both
loglens serve --host 0.0.0.0 --cert c.pem --key k.pem --alert --peer https://logs-b.example.com:9464

# whoever sends names both, and goes on with the other one by itself
loglens agent start --docker --to https://logs-a.example.com:9464,https://logs-b.example.com:9464
export LOGLENS_URL=https://logs-a.example.com:9464,https://logs-b.example.com:9464      # Python SDK and commands
```

In Kubernetes: [`pair.yaml`](../deploy/kubernetes/pair.yaml) instead of `loglens.yaml`. OpenTelemetry, Promtail, Grafana and others know only one address: give them a Kubernetes service, a load balancer or a
DNS name in front of both. Either can answer, but results can be stale or incomplete while replication catches up.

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

## Production acceptance and monitoring

Use a dedicated encrypted volume, an externally managed key, least-privileged tokens, a restricted network policy,
native TLS or a secured TLS termination boundary, and an immutable verified release image. The included deployment
templates are examples; replace mutable image tags before deploying. For sensitive logs, keep external AI and alerts
disabled unless egress, redaction and data handling have been approved. Redaction is best effort.

Monitor these Prometheus metrics (counter suffixes are `_total`):

| Metric | Meaning |
|---|---|
| `loglens_log_records_stored_total` | Records durably appended to local storage |
| `loglens_detection_enqueued_total` / `loglens_detection_processed_total` | Physical lines queued / examined by the detector |
| `loglens_detection_skipped_total` / `loglens_detection_failed_total` | Lines discarded from detection / lines whose detection failed |
| `loglens_detection_queue_bytes`, `loglens_detection_queue_lines`, `loglens_detection_oldest_seconds` | Current backlog size and age |
| `loglens_detection_inflight_lines`, `loglens_detection_running` | Lines being examined and whether the worker is active |
| `loglens_ingest_backpressure_total` | Ingest attempts rejected due to detector availability or capacity |

Counters reset when the server restarts; monitor rates and differences over a common interval, including the
backlog and in-flight work. Stored records and physical lines are not interchangeable for multiline logs or old
replica data. Alert on skipped/failed lines, prolonged queue age, repeated backpressure, or a missing detector.
No alerts is not proof of health. Turbo reports which signal families were not evaluated and is not a substitute
for full analysis; use fast/parallel for richer incident analysis and live monitoring for absence after the end of a log.

Before expanding beyond a pilot, run at least 72 hours of representative load with controlled incidents, measure
critical recall, actionable precision and alert delay, reconcile acknowledged records and detector completion, and
exercise backup/restore, abrupt failure, peer lag, retention, and upgrade/rollback on the intended storage platform.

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
* No user accounts, per-service authorization, SSO or tenant isolation. Token scopes restrict operations, not which
  services a reader can see. Use separate instances, network boundaries and keys for separate trust domains; do not
  treat one instance as a multi-tenant system.
* No cluster that shares the work of many servers. One server, or [two that keep the same](#two-servers). With only one: when it is down, programs go on, agents wait and send later, and what
  the SDK had to send in that time is lost.
* `loglens seal` works on Linux and WSL only.
* The encryption uses the `cryptography` package (OpenSSL). It was not validated under FIPS 140.

Details and limits of each protection: [SECURITY_MODEL.md](SECURITY_MODEL.md).
Reporting a hole: [SECURITY.md](../SECURITY.md).
