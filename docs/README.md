<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/logo-dark.svg">
    <img src="../images/logo.svg" alt="LogLens AI" width="280">
  </picture>
</p>

# Documentation

LogLens AI is a self-hosted log analyzer, anomaly detector and incident investigation toolkit for developers, DevOps and SRE teams.

**Choose your task:**

- [Analyze a log file or use the CLI](DOCUMENTATION.md)
- [Monitor Docker containers and Kubernetes pods](AGENT.md)
- [Collect OpenTelemetry metrics and visualize them in Grafana](METRICS.md)
- [Find regressions in a CI/CD pipeline](BLAME.md)
- [Integrate Python application logging](SDK.md)
- [Evaluate log anomaly detection accuracy and throughput](BENCHMARK.md)
- [Deploy securely in an enterprise](ENTERPRISE.md)

New here? Install LogLens, run `loglens demo`, then `loglens analyze` on a log of your own. `loglens --help` lists all commands, and
`loglens COMMAND --help` explains each one.

## Get started

| Page | What you find there |
|---|---|
| [Installation](../INSTALL.md) | Every platform, settings, troubleshooting |
| [Command reference](DOCUMENTATION.md) | `analyze`, `watch`, `ask`, `benchmark` and the way to all others |
| [Docker](DOCKER.md) | The image and how to use it |

## Monitor

| Page | What you find there |
|---|---|
| [Agent, containers and alerts](AGENT.md) | Background monitoring of files, Docker, Kubernetes and the journal; alert channels; search |
| [SDK](SDK.md) | One line in a Python application; JavaScript; logging without delay |
| [Alert rules](ALERTS.md) | p99, error budget, processor, disk, silence, certificates: your own limits in a file |
| [LogLens in Grafana](GRAFANA.md) | `loglens grafana`, and the LogLens app: problems with file and line, services, logs, patterns, rules |
| [Metrics and logs](METRICS.md) | PromQL, LogQL, OpenTelemetry, Prometheus, any Grafana without a plugin |
| [Training on your own logs](TRAINING.md) | Your own model: train, test, version, roll back |

## Develop

| Page | What you find there |
|---|---|
| [Debugging](DEBUGGING.md) | The line that caused an error; record a run and walk through it backwards |
| [Live and load checks](LIVE.md) | Your application, its logs and containers while you change it; how many users it takes |
| [Find what broke it](BLAME.md) | The change that broke a command, with proof |
| [Code review](REVIEW.md) | Mistakes and security holes in a change |
| [AI-written code](AI_CODE.md) | What do the tests really check? Going back to a working state; assistants |
| [VS Code and other editors](EDITOR.md) | Causes of errors at the line itself, a debugger that goes backwards, Live |
| [Project standards](PROJECT.md) | `.loglens.toml`, checks, the same tools for everyone |

## Operate

| Page | What you find there |
|---|---|
| [LogLens for companies](ENTERPRISE.md) | Rules, keys, the server, limits |
| [Security model](SECURITY_MODEL.md) | What is protected, how, and what is not |
| [Automation](AUTOMATION.md) | Jobs, many machines, approved fixes, clusters |
| [Machine health](MACHINE.md) | Why did this computer crash? |

## About the project

| Page | What you find there |
|---|---|
| [What is new in 1.0](WHATS_NEW.md) | Everything that changed since 0.13.1 |
| [Benchmarks](BENCHMARK.md) | Accuracy, speed, comparison, and how far to trust them |
| [Architecture](SYSTEM_DESIGN.md) | How it is built and why |
| [Roadmap and known limits](BACKLOG.md) | What is not there yet |
| [Licensing](LICENSING.md) | What you may do, in plain words |
| [Contributing](../CONTRIBUTING.md) · [Development](DEVELOPMENT.md) · [Releasing](../RELEASING.md) | For everyone who works on LogLens |
