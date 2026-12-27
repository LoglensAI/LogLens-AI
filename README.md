<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/LoglensAI/LogLens-AI/main/images/logo-dark.svg">
  <img src="https://raw.githubusercontent.com/LoglensAI/LogLens-AI/main/images/logo.svg" alt="LogLens AI" width="440">
</picture>

<h3>The AI log analyzer that runs on your own machine</h3>

<p>Log anomaly detection and root cause analysis for application, Docker, Kubernetes, nginx and JSON logs.<br>
A hundred thousand lines in, a handful of problems out, in plain words. No account, no cloud, no telemetry.</p>

<p>
  <a href="https://pypi.org/project/loglensai/"><img src="https://img.shields.io/pypi/v/loglensai?label=PyPI&color=2563eb&logo=pypi&logoColor=white" alt="PyPI version"></a>
  <a href="https://pypi.org/project/loglensai/"><img src="https://img.shields.io/pypi/pyversions/loglensai?color=2563eb&logo=python&logoColor=white" alt="Python versions"></a>
  <a href="https://pepy.tech/project/loglensai"><img src="https://static.pepy.tech/badge/loglensai" alt="Downloads"></a>
  <a href="https://hub.docker.com/r/loglensai/loglens"><img src="https://img.shields.io/docker/pulls/loglensai/loglens?label=Docker%20pulls&color=2563eb&logo=docker&logoColor=white" alt="Docker pulls"></a>
  <a href="https://github.com/LoglensAI/LogLens-AI/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/LoglensAI/LogLens-AI/ci.yml?branch=main&label=CI&logo=githubactions&logoColor=white" alt="CI status"></a>
  <a href="https://github.com/LoglensAI/LogLens-AI/blob/main/docs/LICENSING.md"><img src="https://img.shields.io/badge/license-PolyForm%20Shield-7c3aed" alt="License: PolyForm Shield 1.0.0"></a>
</p>

<p>
  <a href="#quick-start"><b>Quick start</b></a> ·
  <a href="#installation"><b>Installation</b></a> ·
  <a href="https://github.com/LoglensAI/LogLens-AI/blob/main/docs/README.md"><b>Documentation</b></a> ·
  <a href="#accuracy-and-speed"><b>Benchmarks</b></a> ·
  <a href="https://loglensai.com"><b>Website</b></a>
</p>

<img src="https://raw.githubusercontent.com/LoglensAI/LogLens-AI/main/images/terminal.svg" alt="loglens analyze app.log finds 6 problems in 155 lines and lists each once, the worst first" width="820">

</div>

## Why LogLens AI

When something breaks, the answer is usually in the logs, between a hundred thousand lines that don't matter. LogLens reads them for you. It
learns what is normal, finds what is not, and tells you each problem once.

- **Local by design.** The detection runs on your computer, also without internet. Nothing is uploaded and there is no telemetry.
- **Works on the first log.** No rules, no configuration, no training. Level, time and service of 93 loggers, servers and platforms are read automatically and checked with every change: Log4j, Logback, Spring Boot,
  Python logging, Loguru, zap, logrus, slog, pino, winston, Serilog, Laravel, nginx, PostgreSQL, MySQL, Redis, Kafka, Kubernetes, syslog, OpenTelemetry and more. The layout of others is learned from the lines.
- **Knows what a problem reads like.** A small model that is part of the package learned it from 2.5 million different failure
  messages of 4,216 open-source programs, 27 million examples in all, and the logs of real servers that were broken on purpose. No GPU and no download.
- **Shows the file and the line.** From a stack trace in 15 languages it takes the line of *your* code that is responsible, and says in plain words what went wrong and what to look at first.
- **Few answers instead of many alerts.** Repeated messages, stack traces and the same crash on many machines become one problem, with how
  often, since when and why it is unusual.
- **Gets better on your system.** It learns by itself what is always there and, from how requests end, which errors do no harm.
  `loglens train app.log` proves it on your log, without labels. `loglens teach` asks you a few yes-or-no questions.
- **From the log to the code.** It also finds the line that caused an error and the change that broke a build.
- **Light.** One `pip install`, 86 MB with everything it needs, and it starts in under half a second.

## Quick start

```bash
pip install loglensai

loglens demo                     # see it on an example
loglens analyze app.log          # find what is wrong in your own log
```

Then go on from there:

```bash
loglens watch "docker logs -f api"             # problems as they happen
loglens agent start --docker --alert           # all containers, in the background, with alerts
loglens watch "docker logs -f api" --compare good --for 10m --fail     # is the new version worse?
loglens analyze build.log --fail-on error      # stop a pipeline when the log shows an error
loglens analyze app.log --html report.html     # a report to share
```

It reads plain and compressed files (`.gz`, `.bz2`, `.xz`), UTF-16 logs from Windows, URLs and standard input.

### The logs you have

```bash
docker logs api 2>&1 | loglens analyze -                       # a container
docker compose logs | loglens analyze -                        # all of them, each read by itself
kubectl logs deploy/api --all-containers | loglens analyze -   # Kubernetes
loglens analyze /var/log/nginx/access.log                      # nginx, Apache
journalctl -u api --since today | loglens analyze -            # systemd
loglens analyze app.json.log.gz                                # JSON lines, also compressed
loglens analyze huge.log --turbo                               # millions of lines in seconds
```

## Installation

| Platform | Command |
|---|---|
| **Python** (3.10 or newer) | `pip install loglensai` or `pipx install loglensai` |
| **Docker** (amd64, arm64) | `docker run --rm -v "$PWD:/data" loglensai/loglens analyze app.log` |
| **Linux** (x86-64), **macOS** (Apple Silicon) | `curl -fsSL https://raw.githubusercontent.com/LoglensAI/LogLens-AI/main/scripts/install.sh \| sh` |
| **Windows** (x64) | `irm https://raw.githubusercontent.com/LoglensAI/LogLens-AI/main/scripts/install.ps1 \| iex` |

The installers for Linux, macOS and Windows need no Python. An MSI for Windows, a `.deb` for Debian and Ubuntu, and portable archives are on the
[release page](https://github.com/LoglensAI/LogLens-AI/releases/latest). Native Intel macOS is no longer supported; use the Linux Docker image or a Linux VM. More: [installation guide](https://github.com/LoglensAI/LogLens-AI/blob/main/INSTALL.md).

## What you can do with it

### Understand a log

```bash
loglens analyze app.log                    # every problem once, the worst first
loglens explain app.log --last 1h          # with its place in the code, the path there and what followed
loglens ask "why did payments fail?" --source app.log      # with a language model
```

An error with a stack trace is told like this:

```
1  ERROR checkout.orders  order=557 could not price the order
   7 times in 2 minutes, last 15:06:15
   KeyError: 'SKU-415'
   The key “SKU-415” is not there.
   at   /srv/checkout/pricing.py, line 31, in price_cart
        31 │ return sum(item.amount * stock[item.sku].price for item in cart.items)
        called from orders.py:88
   look Print which keys there are. Does this input lack it, or is it spelled in another way?
```

It reads the traces of Python, Java, Kotlin, JavaScript, TypeScript, Go, C#, Ruby, PHP, Rust, C, C++, Elixir, Dart and Perl, and skips the frames of libraries.

Finding problems needs no language model. Only `ask` and `--rca` use one (OpenAI, Azure or Groq, with your key). They send the problems that were
found, with secrets masked, and never the log.

### Watch applications and containers

```bash
loglens agent start --docker --alert-to https://hooks.slack.com/services/...
loglens logs timeout --since 2h
```

The agent follows files, containers, pods and the system journal in the background. It keeps every line, compressed and encrypted, makes it
searchable, and tells you early about new errors, steps that get slower and jobs that stopped, through Slack, Microsoft Teams, Discord, Google Chat, Telegram, PagerDuty, Opsgenie, email or a
webhook. One problem is one message, not five hundred.

It runs next to your containers as [one service in your compose file or a DaemonSet in Kubernetes](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/AGENT.md), and your applications
need no change.

### Set limits of your own

```toml
[[alert]]
name = "Checkout is slow"
when = "p99 > 800ms"        # or error_rate, burn_rate, cpu, disk_full_in, certificate, silent for 25h ...
app  = "checkout"
for  = "5m"
```

`loglens alerts init` writes a file with examples, `loglens serve --rules loglens-alerts.toml` uses it: p99 latency, error budgets, processor, memory, disks, restarts, queues, your
addresses from outside, certificates, any search in the logs and any PromQL. [Alert rules](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/ALERTS.md)

### See it in Grafana

```bash
loglens grafana             # LogLens, Grafana, a dashboard and alert rules, ready to start
```

![The LogLens app in Grafana: all services on one time axis, the one that broke first on top](https://raw.githubusercontent.com/LoglensAI/LogLens-AI/main/images/grafana-now.png)

Metrics and logs work in any Grafana, without a plugin. The **LogLens app for Grafana** is a separate, free download. It opens with what is broken, not with a search box: which service broke first, each problem once with its file and line, log search with a live view, and patterns that turn a hundred
thousand lines into forty. [LogLens in Grafana](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/GRAFANA.md)

### Build it into your application

```python
import loglens

loglens.init("shop", app=app, alert_to="https://hooks.slack.com/services/...")
```

One line for FastAPI, Flask, Django and other Python applications: errors with the line that caused them, crashes, request times and unusual log
lines. Logging stays fast, about 14 microseconds per call, because the work happens in the background. [SDK guide](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/SDK.md)

### Use it with the tools you have

LogLens takes in OpenTelemetry, Prometheus (scraping and remote write), Promtail, Grafana Alloy, Fluent Bit, Vector, Filebeat and Logstash. It
answers PromQL and LogQL, so it also works as a Prometheus and Loki data source. [Metrics and logs](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/METRICS.md)

### Teach it what matters

```bash
loglens teach app.log                      # "Is this a problem?" One key per answer, and you see at once what it changed
loglens teach app.log --web                # the same in the browser
loglens teach "disk quota" --fine          # or say it yourself
```

One answer counts for all messages of that kind, in `analyze`, `watch`, `serve` and the agent. In our test on two cluster
logs, 30 answers raised F1 from 0.83 to 0.92 and from 0.65 to 0.91: 81% fewer false alarms in the second one, and no problem missed because of it.

### Train it on your own logs

```bash
loglens train app.log --problems problems.txt --name shop
loglens analyze new.log --model shop
loglens agent start --docker --alert --model web=shop      # live; new versions are taken over without a restart
```

Every model is tested on lines it has not seen. You see the false alarms and the missed problems before and after, and a model that does not help is not switched on. Models are kept as versions,
encrypted, and can be rolled back. [Training guide](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/TRAINING.md)

### Fix the cause

```bash
loglens debug pytest -q          # the line that caused the error, not only the line where it broke
loglens debug --record run.json pytest -q    # record a run, then walk back from the error: loglens replay run.json
loglens blame pytest -q          # the change that broke it, with proof
loglens undo                     # take out only that change
loglens review                   # mistakes and security holes in what you are about to push
```

### Watch it while you change it

```bash
loglens live "npm run dev" --url http://localhost:3000/    # program, logs, containers: what began after which change?
loglens load http://localhost:3000/ --find-limit           # how many users does it take?
```

### In VS Code

A debugger that goes backwards from the error to its cause, and Live, with the
[extension for VS Code](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/EDITOR.md), a separate, free download that uses this package:

![The LogLens window in VS Code: what is wrong right now, and every tool in the menu](https://raw.githubusercontent.com/LoglensAI/LogLens-AI/main/images/window.png)

![The recorded run in VS Code: the time line, the cause and every value of a variable](https://raw.githubusercontent.com/LoglensAI/LogLens-AI/main/images/replay.png)

## Accuracy and speed

Measured on public logs with known answers from [Loghub](https://github.com/logpai/loghub), with default settings.

| | Precision | Recall | F1 |
|---|---:|---:|---:|
| **Without training** | | | |
| HDFS file system, 5,706 sessions, never used before | 0.832 | 1.000 | **0.908** |
| BGL supercomputer, 50,000 lines | 0.732 | 1.000 | **0.845** |
| Thunderbird cluster, 131,000 lines | 0.750 | 0.997 | **0.856** |
| Thunderbird, 131,000 other lines, the noisiest of our tests | 0.433 | 0.999 | **0.604** |
| 49 formats: servers, phones, computers, clusters *(kinds of problems)* | 0.958 | 0.944 | **0.951** |
| **After training** | | | |
| BGL, tested on 30,000 later lines | 1.000 | 1.000 | **1.000** |
| Thunderbird, the noisiest, tested on the later 30% | 0.980 | 1.000 | **0.989** |

It rarely misses a problem. On some logs it reports harmless messages too, as the fourth row shows; there `--turbo` (0.796), `loglens teach` or training help.
What is a problem in the [49 formats](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/BENCHMARK.md#49-log-formats) was said by an AI assistant that read every kind of line first; in the other rows by those who published the logs.

In a real Kubernetes with a small shop, we broke eight things that LogLens had not been tested with before. It told all eight within 12 seconds, and nothing else, in 220,979 lines.

In the logs of a web shop with ten services, 1.67 million lines of JSON, it lists 9 problems. All nine come from faults that were put in on purpose.

200,000 log lines take 3 seconds on two processor cores, or 1 second with `--turbo`. `loglens serve` takes in and checks 43,000 lines of JSON a second without a pause, and
250,000 short ones for a while.

Your logs are different from these. [The benchmark page](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/BENCHMARK.md) explains how this was measured, where LogLens is weak, and how it compares
with OpenObserve and earlier versions. It also says how to repeat it.

## How it works

1. **Read.** The format is recognized, and stack traces are joined with the line they belong to.
2. **Group.** Numbers, ids and paths are taken out, so a million lines become a few hundred kinds of messages.
3. **Detect.** Machine learning and statistics look for what is rare, new, sudden or out of range, and for sessions that take an unusual way.
4. **Explain.** What belongs together becomes one problem, with the reasons in plain words.

Two more engines are included: `--turbo` for a quick look at huge files, and `--deep`, which compares meanings with a neural network that also runs
locally (`pip install "loglensai[deep]"`). [Architecture](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/SYSTEM_DESIGN.md)

## Questions

**What is LogLens AI?** A log analyzer that runs on your own machine. It reads log files, containers and streams, finds errors and unusual behavior without rules or training, and lists each problem
once, with its cause, its file and line, and what to look at. It is a command line tool, a server that works with Grafana, and a Python library in one package. An extension for VS Code and an app for Grafana come as separate downloads.

**How do I find errors in a log file?** `pip install loglensai`, then `loglens analyze app.log`. For a running container: `loglens watch "docker logs -f api"`.

**Is it free?** Yes, also at work and in production. The code is [source-available](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/LICENSING.md): you may read, change and share it, but not sell a competing
product made from it.

**Do my logs leave my computer?** No. The detection needs no internet. Only alerts, your own LogLens server or a language model send something, and only
after you set them up.

**Does it need ChatGPT or a GPU?** No. A language model is an option for questions in your own words.

**Is it an alternative to Splunk, Datadog, ELK or Loki?** For finding what is wrong on one machine, in a few dozen containers or in a pipeline: yes, without a cluster
to run or a bill by the gigabyte. For terabytes a day, many teams and long archives, keep those, and let LogLens read from the same collectors.

**Can I use it in CI?** Yes: `loglens analyze build.log --fail-on error`. There is also a
[GitHub Action](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/AUTOMATION.md).

## Security and privacy

- **Nothing leaves your machine** unless you set it up: a channel for alerts, your own LogLens server, or a language model.
- **Encrypted storage.** Logs, models and everything that LogLens learns are encrypted with AES-256-GCM.
- **Secrets are masked.** Known kinds of passwords, tokens and card numbers are removed before anything is sent.
- **Control for administrators.** One rule file can forbid network addresses and the use of AI for a whole computer.
- **A checked supply chain.** Our builds use dependencies pinned with their hashes, and the Python package carries a proof of where it was built.

Read [what is protected and what is not](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/SECURITY_MODEL.md), or [how to run it in a company](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/ENTERPRISE.md). Please
[report a vulnerability](https://github.com/LoglensAI/LogLens-AI/blob/main/SECURITY.md) privately.

## Documentation

| | |
|---|---|
| **Start** | [Installation](https://github.com/LoglensAI/LogLens-AI/blob/main/INSTALL.md) · [All commands](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/DOCUMENTATION.md) · [Docker](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/DOCKER.md) |
| **Monitor** | [Agent, containers, alerts](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/AGENT.md) · [SDK](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/SDK.md) · [Alert rules](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/ALERTS.md) · [Grafana](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/GRAFANA.md) · [Metrics](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/METRICS.md) · [Training](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/TRAINING.md) |
| **Develop** | [Debugging](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/DEBUGGING.md) · [Live and load checks](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/LIVE.md) · [Blame and undo](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/BLAME.md) · [Review](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/REVIEW.md) · [AI-written code](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/AI_CODE.md) · [VS Code](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/EDITOR.md) |
| **Operate** | [Companies](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/ENTERPRISE.md) · [Security](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/SECURITY_MODEL.md) · [Automation](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/AUTOMATION.md) · [Benchmarks](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/BENCHMARK.md) |

## Reviews

Did you use LogLens? Tell others how it went, good or bad. Every review is public.

**[Read the reviews](https://github.com/LoglensAI/LogLens-AI/issues?q=is%3Aissue%20label%3Areviews-page)** · **[Write one](https://loglensai.com/reviews)** with only your email address, or [with your GitHub account](https://github.com/LoglensAI/LogLens-AI/issues/new?template=review.yml) · [How reviews work](https://github.com/LoglensAI/LogLens-AI/blob/main/REVIEWS.md)

[Suggest something](https://github.com/LoglensAI/LogLens-AI/issues/new?template=feature_request.yml) · [Offer to contribute](https://github.com/LoglensAI/LogLens-AI/issues/new?template=contribution.yml) · [Report a problem](https://github.com/LoglensAI/LogLens-AI/issues/new?template=bug_report.yml) · [Ask about a paid plan](https://github.com/LoglensAI/LogLens-AI/issues/new?template=premium_request.yml)

## Contributing

Bug reports, ideas, new log formats and pull requests are welcome. Please read the [contribution guide](https://github.com/LoglensAI/LogLens-AI/blob/main/CONTRIBUTING.md) first.

- [Report a bug or suggest a feature](https://github.com/LoglensAI/LogLens-AI/issues/new/choose)
- Tried it on real logs? `loglens feedback` takes two minutes and helps a lot.
- If LogLens saved you time, a star on [GitHub](https://github.com/LoglensAI/LogLens-AI) helps others to find it.

## License

LogLens AI is source-available under the [PolyForm Shield License 1.0.0](https://github.com/LoglensAI/LogLens-AI/blob/main/LICENSE).

You may use it for free, also at work and in production. You may read it, change it, share it and contribute. You may not offer it, or something made
from it, as a competing product. [What that means in practice](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/LICENSING.md)

Versions up to 0.13.1 were released under the MIT License and stay under it.
