<div align="center">

<img src="https://raw.githubusercontent.com/LoglensAI/LogLens-AI/main/images/avatar.png" alt="LogLens AI" width="400">

**The line that caused the error. The change that broke it. The unusual lines in a million. On your own machine.**

<p>
  <a href="https://pypi.org/project/loglensai/">PyPI</a> ·
  <a href="https://loglensai.com/docs">Documentation</a> ·
  <a href="https://loglensai.com">Website</a> ·
  <a href="https://hub.docker.com/r/loglensai/loglens">Docker Hub</a> ·
  <a href="docs/BENCHMARK.md">Benchmarks</a>
</p>

<!-- Release & build -->
<p>
  <a href="https://pypi.org/project/loglensai/"><img src="https://img.shields.io/pypi/v/loglensai?label=PyPI&color=3b82f6&logo=pypi&logoColor=white" alt="PyPI version"></a>
  <a href="https://pypi.org/project/loglensai/"><img src="https://img.shields.io/pypi/pyversions/loglensai?color=3776ab&logo=python&logoColor=white" alt="Python versions"></a>
  <a href="https://github.com/LoglensAI/LogLens-AI/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/LoglensAI/LogLens-AI/ci.yml?branch=main&label=CI&logo=githubactions&logoColor=white" alt="CI status"></a>
  <a href="https://github.com/LoglensAI/LogLens-AI/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-PolyForm%20Shield-3fb950.svg" alt="License: PolyForm Shield 1.0.0"></a>
</p>

<!-- Reach: downloads & impressions -->
<p>
  <a href="https://pypi.org/project/loglensai/"><img src="https://img.shields.io/pypi/dm/loglensai?label=pip%20installs%2Fmonth&color=3b82f6&logo=pypi&logoColor=white" alt="PyPI downloads per month"></a>
  <a href="https://pepy.tech/project/loglensai"><img src="https://static.pepy.tech/badge/loglensai" alt="Total PyPI downloads"></a>
  <a href="https://hub.docker.com/r/loglensai/loglens"><img src="https://img.shields.io/docker/pulls/loglensai/loglens?label=docker%20pulls&color=2496ed&logo=docker&logoColor=white" alt="Docker pulls"></a>
  <a href="https://hub.docker.com/r/loglensai/loglens"><img src="https://img.shields.io/docker/image-size/loglensai/loglens/latest?label=image&color=2496ed&logo=docker&logoColor=white" alt="Docker image size"></a>
  <a href="https://github.com/LoglensAI/LogLens-AI/stargazers"><img src="https://img.shields.io/github/stars/LoglensAI/LogLens-AI?logo=github&color=eac54f" alt="GitHub stars"></a>
  <img src="https://visitor-badge.laobi.icu/badge?page_id=LoglensAI.LogLens-AI&label=views&color=8957e5" alt="Repository views">
</p>

</div>

LogLens reads your logs, tells you what is wrong, and says where in your code it comes from. It runs on your own machine:
no account, no cloud, no AI needed.

```bash
pip install loglensai

loglens demo                     # see it on an example
loglens analyze app.log          # what is wrong in this log?
loglens agent start --docker     # watch all containers in the background, tell Slack
loglens debug pytest -q          # which line caused this error?
loglens blame pytest -q          # which change broke it?
```

```
$ loglens analyze bgl.log

9 problems in 100,000 lines
Incident: 9 fatal problems

1  FATAL app     ciod: failed to read message prefix on control stream (CioStream socket to 172.16.96.116:35517
   2,040 times in 5 hours, last 04 Jun 04:56:22; on 510 machines; comes in bursts

2  FATAL kernel  data TLB error interrupt
   477 times in 8 hours, last 08:32:34; on 466 machines; at the same time as 2 other problems
```

Every problem once, the worst first, in plain words.

| You want to | Start with |
|---|---|
| understand a log | [`analyze`, `explain`, `why`](docs/DOCUMENTATION.md) |
| watch programs and containers | [`agent`, `serve`](docs/AGENT.md), [the SDK](docs/SDK.md), [Grafana](docs/METRICS.md) |
| teach it your own logs | [`train`, `models`](docs/TRAINING.md) |
| fix code | [`debug`, `dev`](docs/DEBUGGING.md), [`blame`](docs/BLAME.md), [VS Code](docs/EDITOR.md) |
| check code, also AI-written | [`review`](docs/REVIEW.md), [`prove`](docs/AI_CODE.md) |
| run it in a company | [rules, keys, limits](docs/ENTERPRISE.md), [what is protected](docs/SECURITY_MODEL.md) |

## Watch logs without a terminal

```bash
loglens agent start --docker --alert-to https://hooks.slack.com/services/...
loglens logs timeout --since 2h          # search what it has kept
```

The agent follows files, containers, pods and the system journal in the background. It keeps every line, small and
encrypted, and tells you what is unusual: an error once, not five hundred times. It goes to Slack, Teams, Discord, Google Chat,
Telegram, PagerDuty, Opsgenie, email or any webhook. `loglens agent install` starts it with the computer.

Next to your containers, as with an OpenTelemetry collector, it is one service in your compose file or one DaemonSet in
Kubernetes. Your programs need no change: [docs/AGENT.md](docs/AGENT.md).

Inside a Python program it is one line, and needs no other process:

```python
import loglens
loglens.init("shop", app=app, alert_to="https://hooks.slack.com/services/...")
```

That gives you errors with the line that caused them, crashes, request times and unusual log lines. A log call takes about 14
microseconds; the rest happens in a thread of its own. `loglens setup` puts the lines in for you. For JavaScript and
everything that speaks OpenTelemetry: [docs/SDK.md](docs/SDK.md).

`loglens serve` is also a data source for **Grafana**, for logs (as Loki) and metrics (as Prometheus). `loglens grafana` writes the
whole setup with a dashboard: [docs/METRICS.md](docs/METRICS.md).

## How good is it?

Without training, default settings, on public logs with known answers:

| | Precision | Recall | F1 | F1 in 0.13.1 |
|---|---:|---:|---:|---:|
| HDFS, 7,940 blocks | 0.928 | 0.492 | **0.643** | 0.076 |
| BGL supercomputer, second half | 0.732 | 1.000 | **0.845** | 0.057 |
| BGL supercomputer, first half | 0.824 | 0.998 | **0.903** | 0.670 |

After `loglens train`, tested on lines that came later:

| | Precision | Recall | F1 |
|---|---:|---:|---:|
| BGL, 30,000 later lines | 1.000 | 1.000 | **1.000** |
| HDFS, the later 30% of 7,940 blocks | 1.000 | 0.455 | **0.625** |
| HDFS, trained on 2,000 blocks, tested on 60,000 others | 0.994 | 0.998 | **0.996** |

In the small HDFS sample 138 of 313 bad blocks look exactly like good ones, so nothing can find more than 56% of them. Your logs
are different from these; [docs/BENCHMARK.md](docs/BENCHMARK.md) says how it was measured and how far to trust it.

**Faster and lighter than 0.13.1** (two processor cores):

| | 0.13.1 | Now |
|---|---:|---:|
| `loglens analyze`, 200,000 lines | 83 s | 6.8 s |
| the same with `--turbo` | 8.5 s | 1.9 s |
| `analyze()` in Python, 200,000 lines | 31 s | 4.8 s |
| a small log | 1.4 s | 0.4 s |
| installed size | 234 MB | 86 MB |

**Next to OpenObserve** (0.14.7, the newest version we could get; the current one is newer), 322,098 lines, same computer, same HTTP
calls:

| | OpenObserve | LogLens |
|---|---:|---:|
| Lines taken in per second | 180,000 to 221,000 | **302,000 to 384,000** |
| Size on disk | 10.2 MB | **3.1 MB** |
| Search, median | 0.035 s | **0.020 s** |
| Memory after all lines | 223 to 267 MB | **190 to 198 MB** |
| Processor time for all of it | **3.5 to 4.1 s** | 8.5 to 9.4 s |
| Tells you what is unusual | by rules you write | by itself |

LogLens needs more processor time because it looks at every line for problems. OpenObserve runs on many servers at once;
LogLens on one. Try it: `python scripts/compare_openobserve.py`.

## Find the line that caused an error

A traceback ends where the program noticed the problem. `loglens debug` follows the wrong value back.

```
$ loglens debug pytest -q

TypeError: 'NoneType' object is not subscriptable

The cause       shop.py:14 in load_user
    13     if user is None:
    14         return None
Where it broke  shop.py:22 in greet
How it got there
  shop.py:14  load_user() returns None here when `user is None`
  shop.py:24  user is None here
  shop.py:26  None is given to greet() as user
```

No breakpoints, no changes to the code, no AI. `loglens dev <command>` does the same under your dev server, `loglens errors`
lists each mistake once, and the [VS Code extension](docs/EDITOR.md) marks both lines. Full analysis for Python; for other
languages the right line of the stack trace. More: [docs/DEBUGGING.md](docs/DEBUGGING.md).

## Find the change that broke it

`git blame` tells you who wrote a line. `loglens blame` tells you which change broke your build, and proves it.

```text
This change broke it, out of 63 changes since the last good run:

  shop/price.py lines 5-8
      -     out = 0
      -     for price, qty in items:
      -         out += price * qty
      -     return out
      +     result = 0
      +     for cost, count in items:
      +         result += cost + count
      +     return result

Proof:
  ✓ the old version plus only this: fails the same way
  ✓ your version without only this: works
```

A change can be a line of code, a package version, an environment variable or a value in `.env`. LogLens runs your command again in
private copies of the project, so your files are not touched. `loglens undo` takes out only that change. Any language:
[docs/BLAME.md](docs/BLAME.md).

## More that is in it

```bash
loglens review                   # mistakes and security holes in what you are about to push
loglens prove pytest -q          # which of these edits do the tests really check?
loglens ship watch --app shop --rollback "./rollback.sh"     # is the new version worse? then take it back
loglens why                      # why did this computer crash? the first unusual sign before it
loglens same                     # "it works on my machine": what is different on yours?
loglens seal npm test            # no network, no keys, no changes outside this project (Linux)
loglens flow nightly.toml        # a job that retries, repairs what you approved, and stops at real errors
```

[AI-written code](docs/AI_CODE.md) · [One standard for a project](docs/PROJECT.md) · [Automation](docs/AUTOMATION.md) ·
[Your computer](docs/MACHINE.md) · [All commands and flags](docs/DOCUMENTATION.md)

## Install

```bash
pipx install loglensai            # or: pip install loglensai   (Python 3.10 or newer)
docker run --rm -v "$PWD:/data" loglensai/loglens analyze app.log
```

Without Python:

| | |
|---|---|
| macOS, Linux | `curl -fsSL https://raw.githubusercontent.com/LoglensAI/LogLens-AI/main/scripts/install.sh \| sh` |
| Windows | `irm https://raw.githubusercontent.com/LoglensAI/LogLens-AI/main/scripts/install.ps1 \| iex` |

Homebrew, winget, Scoop, apt, dnf and the MSI installer are in [INSTALL.md](INSTALL.md). `pip install "loglensai[deep]"` adds a neural model
for `--deep`; it brings PyTorch, about 2 GB, and most logs don't need it.

## In Python

```python
from loglens import analyze

result = analyze("app.log")                 # or lines=[...], cmd="docker logs api"
for a in result.anomalies:
    print(a.level, a.score, a.message, a.reasons)
result.save_html("report.html")             # one file, works offline
```

## Your data stays yours

* Nothing leaves your machine unless you set it up: a channel for alerts, your own LogLens server, or a language model
  for `--rca` and `ask`. No telemetry.
* What LogLens keeps (logs, models, errors, what it learned) is encrypted with AES-256-GCM.
* Passwords, tokens and card numbers are masked before anything is sent anywhere.
* One rule file, which users can't lift, can forbid network addresses and AI use for a whole computer.

What this does and does not protect: [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md). Found a hole? [SECURITY.md](SECURITY.md).

## Contributing

Bug reports, ideas, new log formats and pull requests are welcome: [CONTRIBUTING.md](CONTRIBUTING.md). How the code is built:
[docs/SYSTEM_DESIGN.md](docs/SYSTEM_DESIGN.md). You tried it? `loglens feedback` takes two minutes.

## License

LogLens AI is **source-available** under the [PolyForm Shield License 1.0.0](LICENSE). Use it for free, at work too, read it, change
it, share it and contribute. The one thing you may not do is offer it, or something made from it, as a competing product.
[What that means](docs/LICENSING.md)

Versions up to 0.13.1 were released under the MIT License and stay under it.
