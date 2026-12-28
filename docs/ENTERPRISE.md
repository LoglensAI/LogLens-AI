[LogLens AI](../README.md) / [Documentation](README.md)

# LogLens for companies

Deployment guidance for self-hosted log monitoring and incident response: service supervision, access controls, encryption keys, alert delivery, backup and operational limits. Validate failure coverage and independent health monitoring before relying on any detector for critical services.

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
  recovery is covered by tests, not arbitrary host, power or disk failure. By default, managed `serve` commits encrypted
  detection tickets after storing logs and **before acknowledging them**; the 64 MiB queue limit includes in-flight data.
  A ticket is retired only after its result and affected incidents have been durably committed. The incident commit includes
  a stable batch identity so a restart between the commit and retirement does not count the same batch twice.
  Detection reconciliation counters count logical ingestion records, including multiline records. The separate
  `loglens_detection_physical_lines_total` counts physical lines submitted to detection. Pre-upgrade queued tickets
  lacking a stored logical count retain their original physical-line accounting.
  Acknowledgement means queued durably, not already examined. If an unacknowledged request is retried, duplicate searchable
  records are possible; do not claim exactly-once ingestion. The encrypted `detection-pending` directory belongs to one
  server only (the server refuses a second queue owner). `--no-logs` opts out of durable log detection; do not use it for
  critical production monitoring. Historical replica snapshot pieces are not re-examined as new traffic.
* **Backup:** copy the complete state folder, including `detection-pending`, `alert-pending`, `rule-alert-pending`, `rule-state`, `silence.state` and the
  incident board, while stopped, or use a consistent storage snapshot. Preserve all needed encryption keys. Stop the
  server before key rotation or manual data purge. Automatic age retention does not delete pending work; an explicit
  purge-everything deletes it and must not be used as a queue recovery mechanism.
* **A full disk:** LogLens warns before storage is exhausted. When a durable write fails it rejects the request, keeps
  previously acknowledged work and retries detection commits. Senders must retain their lines and retry. On a dedicated
  volume smaller than `--max-gb`, old stored logs may be removed earlier. Give the pending queues free disk space too.
* **Health:** `GET /healthz` is liveness; `GET /-/ready` is readiness. Incorrect state keys or unreadable encrypted
  queue/board records prevent startup; a stalled worker (15 s without an operation finishing), failed operation or
  durable backlog older than 120 s makes the server unready. Helper IPC has a 30 s deadline covering both writes and
  reads; a timed-out helper is killed and restarted, and unfinished work is retried. This is not a full data-integrity
  scrub or a hard deadline for every alert. Monitor age and completion separately.
* **Notifications:** default `--alert` / `--alert-to` channels use an encrypted per-destination outbox. An acknowledged
  remote response retires that channel's delivery; failures remain pending with bounded retry delays. No per-hour
  dispatcher throttle silently discards these detector alerts. The queue is bounded at 10,000 deliveries; critical pages and rule recoveries take priority over unrelated ordinary notifications, preserving per-incident order. A changed
  destination or credential does not reroute old work: restore the matching configuration and drain first. Delivery lag
  over 120 s, a failed delivery attempt awaiting retry, or an unmatched route makes readiness fail. Network response
  loss can cause duplicate notifications; use downstream incident deduplication. Named rule channels also have an
  encrypted durable outbox. The rule transition is saved before acceptance and its repeat timer only advances after
  acceptance. Restore the original destination configuration to drain pending alerts; named rules and default routes
  are monitored together. Generic webhooks include a stable per-destination `delivery_id` for retries. In a pair,
  managed rules and severe detector notifications may be sent by both nodes rather than relying on a volatile wait
  list; duplicate pages are possible. The durable incident board is the source of truth.
* **Silence after restart:** with remembering enabled, the server stores a lightweight aggregate cadence checkpoint
  every minute and resumes silence monitoring for previously observed services, even before their next log. It is not a
  serialized model of every temporal/session state; the newest interval and cross-batch context may need relearning.
  Use explicit heartbeat/SLO rules for services that must always report.
* **Impact assessment:** the source level is preserved. Strong evidence of service-wide capability loss or data
  integrity loss can be escalated to `incident_level=CRITICAL` even on a low-severity log. Contextual cues reduce
  some false alerts about tests, recovery and routine validation. These are bounded heuristic patterns, not a
  guarantee of recognizing arbitrary failures. Keep independent health and SLO checks for critical services.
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
| `loglens_detection_queue_bytes`, `loglens_detection_queue_lines`, `loglens_detection_oldest_seconds` | Durable pending work, including in-flight, and oldest ticket age |
| `loglens_detection_inflight_lines`, `loglens_detection_running` | Lines being examined and whether the worker is active |
| `loglens_detection_recovered_total`, `loglens_detection_retries_total` | Physical lines loaded from durable tickets at startup / retry attempts |
| `loglens_detection_ready`, `loglens_detection_durable` | Detector health and durable-mode availability |
| `loglens_alert_delivery_pending`, `loglens_alert_delivery_oldest_seconds`, `loglens_alert_delivery_errors`, `loglens_alert_delivery_sent` | Default notification delivery backlog, age, failed attempts and successful channel deliveries |
| `loglens_ingest_backpressure_total` | Ingest attempts rejected due to detector availability or capacity |

Counters reset when the server restarts; monitor rates and differences over a common interval, including the
backlog and in-flight work. Stored records and physical lines are not interchangeable for multiline logs or old
replica data. Alert on skipped/failed lines, prolonged queue age, repeated backpressure, or a missing detector.
No alerts is not proof of health. Turbo reports which signal families were not evaluated and is not a substitute
for full analysis; use fast/parallel for richer incident analysis and live monitoring for absence after the end of a log.
A Turbo severity gate exits 3 rather than passing if the bounded temporal scan was not run and no already-detected
incident tripped the gate. JSON retains the original log `level` and carries an `incident_level` for explicit evidence of
operational capability loss (for example, discarded writes or stalled replication); a source INFO level does not make
such a finding harmless. An INFO-derived capability loss is ranked ERROR, not automatically FATAL.

Before expanding beyond a pilot, run at least 72 hours of representative load with controlled incidents, measure
critical recall, actionable precision and alert delay, reconcile acknowledged records and detector completion, and
exercise backup/restore, abrupt failure, peer lag, retention, and upgrade/rollback on the intended storage platform.

## Critical incident detection profile

Use this opt-in profile when an instance is responsible for an explicitly defined set of
critical services:

```bash
# Inject LOGLENS_KEY_FILE and three distinct randomly generated tokens
# (LOGLENS_TOKEN, LOGLENS_SEND_TOKEN, LOGLENS_READ_TOKEN) from your secret manager.
# For a non-loopback host, supply --cert and --key.
loglens serve --critical-mode --critical-app payments --critical-app inventory \
  --rules /etc/loglens/critical.toml --alert --every 1
```

Configure at least one durable default alert channel with `--alert` or `--alert-to`.
List every critical application using `--critical-app`. The profile refuses startup
if any declared application lacks a critical heartbeat rule, if scoped tokens are missing
or reused, if the encryption key is unmanaged, or if stored/durable detection is disabled.
An invalid rule-file reload keeps the previous validated rules running and turns readiness
unhealthy. Reload compares a bounded content snapshot rather than only the file timestamp,
so rapid edits are detected on filesystems with coarse timestamp resolution. The rules file
is limited to 1 MiB and 200 checks (as well as 200 alerts). A stalled rule evaluator also turns readiness unhealthy.

Example `critical.toml`:

```toml
[[alert]]
name = "Payment health signal missing"
app = "payments"
when = 'heartbeat("payment_heartbeat_ok") missing for 30s'
severity = "critical"
repeat = "1m"

[[alert]]
name = "Inventory health signal missing"
app = "inventory"
when = 'heartbeat("inventory_heartbeat_ok") missing for 30s'
severity = "critical"
repeat = "1m"
```

Each service emits its dedicated exact success marker as a bare line, INFO line or parsed
INFO/DEBUG/NOTICE message, after completing a meaningful health operation. Do not emit it
when the check fails. Use marker identifiers of 3–80 letters, digits, underscores, dots
or hyphens; no wildcard or search expressions. The window is 30 seconds to one hour;
choose a heartbeat cadence comfortably below it (e.g. 10 seconds). The evaluator runs
every 15 seconds, so notification latency also depends on evaluation and delivery.
Critical rule evaluation is independent of remote HTTP/TLS probes; a delayed probe
does not suspend local heartbeat evaluation. Certificate inspection follows the same
destination allowlist and resolved-address restrictions as HTTP. A check configured
for an error status and a body marker must match both.

The first check detects an app that has never sent a success marker. Recent lookalikes
or failed checks mentioning the same marker do not count as success. A bounded scan of
the latest 256 matching candidates fails toward an absence alert if flooded with lookalikes.
The missing signal and repeat state survive process restart. The rule measures arrival
in the log store, not an independently authenticated proof of health.

### Explicit metric coverage for critical thresholds

In critical mode every critical metric rule must declare a `require` PromQL
predicate, including on reload. This prevents an empty threshold query from being
interpreted as recovery just because its metrics stopped arriving. For example,
a payment-error gauge that should be emitted at least every 10 seconds:

```toml
[[alert]]
name = "Payments errors above zero"
app = "payments"
severity = "critical"
promql = 'payment_errors{job="payments"} > 0'
require = 'count(count_over_time(payment_errors{job="payments"}[30s])) >= bool 1'
repeat = "1m"
```

The coverage predicate must yield a finite positive scalar, or a nonempty vector
whose values are all finite and positive. Use `bool` comparisons or explicit counts
with the expected series inventory and freshness window; a positive constant is
not evidence of fresh measurements. For a deliberate absence query, the query
itself detects missing data; document its separate coverage predicate. A false,
empty, non-finite or failed result creates a distinct durable critical
`[measurement unavailable]` incident, retains the previous threshold state,
and fails readiness. It repeats every minute until measurements return. The
rule evaluator reports a coverage recovery separately from the threshold
recovery, which occurs only when valid measurements actually clear the condition.
This also reports critical evaluation errors (such as too many series) rather
than treating an evaluation failure as healthy. Existing critical-mode metric
rules must be updated with a meaningful predicate before starting this release.
Ordinary and log-based rules do not require one; heartbeat rules use their own
explicit freshness condition.

Instrument high-value business invariants as explicit INFO events, for example:

```text
invariant=conservation expected=100 observed=99
invariant=conservation expected=10.00 actual=9.99 tolerance=0.01
invariant=progress pending=12 attempts=3 completed_delta=0
```

The first and third examples represent critical evidence; the second is within the
inclusive tolerance and is not a breach. Use one event for measurements of the same
scope/window and currency/unit. Numbers use signed decimal notation (up to 18 integer
digits and 9 fractional digits); omit thousands separators, exponents, and units.
Progress requires positive pending work, at least three attempts, and zero completions.
Malformed, ambiguous or duplicate fields are not treated as authoritative comparisons;
validate producers' telemetry schemas and alert on missing or invalid measurements with
application-specific rules. Critical breaches are compared before template deduplication,
bypass learned routine suppression, and keep the source level separate from incident severity.
Conjunctive language checks also recognize duplicate financial operations with evidence
that both settled, acknowledged data loss after restart or failover, nonempty backlogs
with sustained stalled counters, and acknowledged writes that fail to reach replicas.
A successful lease without evidence of expected writes is not proof of replication
failure; use a replica-specific freshness or progress predicate for that situation.
Do not depend on interpreting arbitrary business-language logs as authoritative facts.

Default and named-rule outboxes each have up to four concurrent delivery workers with
one in-flight send per destination. Critical pages and rule recoveries take priority
over unrelated ordinary notices, while notifications belonging to the same incident
retain their original order. A failed destination observes bounded cooldown before
sending again; ordinary notices remain durable and readiness reports an aging backlog.
Slow destinations do not block independent destinations while workers are available. Multiple provider
failures can exhaust workers; queued alerts are retained and readiness reports trouble.
Delivery is at least once, not exactly once. Generic webhook signing uses
HMAC-SHA256 over the exact HTTP body; the wire header stays
`X-LogLens-Signature: sha256=<hex>`. Use a high-entropy signing key (at least
32 random bytes, encoded as a string) separate from user passwords/tokens, then
verify the signature in constant time and deduplicate delivery IDs at the receiver.
Use TLS, and reject stale requests where replay matters.

For a sole **critical incident detector within a declared service boundary**, require
application-specific failure and freshness rules, two nodes in independent failure domains,
redundant alert destinations, and an independent external liveness check that monitors
the detector, its queue, the notification path, and missed producer heartbeats.
A log-only detector cannot infer every incident from absent or misleading telemetry,
or page if all of its own instances are unreachable. Token scopes are not per-app
authorization; isolate separate trust domains. Before relying on the deployment,
complete the 72-hour acceptance test above, including loss of each monitor and
notification destination. A successful installation is not a production SLA.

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

### Critical detection deployment gate

Use durable log storage, explicit send retries, stable per-node state volumes and authenticated TLS. The board and
delivery outbox protect against tested process interruptions, not against loss of the only durable copy or every
possible downstream provider failure. Keep an external health watchdog for the detector itself; a failed detector
cannot reliably page about its own failure. Do not treat the product as the sole source of critical incident evidence
until independently measured recall, alert delivery lag, crash/replay, capacity and a 72-hour representative soak
meet your organization's acceptance criteria. A synthetic replay or a passing unit suite is not such a certification.
