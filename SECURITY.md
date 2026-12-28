# Security Policy

LogLens AI processes potentially sensitive logs and incident data. Read the [security model](docs/SECURITY_MODEL.md) and [enterprise deployment guide](docs/ENTERPRISE.md) before configuring external integrations or exposing the ingestion server.

## Supported versions

Security fixes go into the latest version on PyPI and the `main` branch. Older versions are not maintained; please update.

## Reporting a vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Report privately via GitHub's [private vulnerability reporting](https://github.com/LoglensAI/LogLens-AI/security/advisories/new)
(Security → Report a vulnerability), or email the maintainer at
`pr8101999@gmail.com` with the subject line `LogLens AI security`.

Please include:

- a description of the issue and its impact,
- steps to reproduce (a minimal example if possible),
- affected version(s).

We aim to acknowledge reports within 5 business days and to provide a
remediation timeline after triage.

## Running commands you don't fully trust

`loglens seal`, and `--sealed` for `run`, `blame`, `prove`, `debug` and `mcp`, run a command without network, secrets or writes
outside the project. What this covers and what it does not is in [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md). A
way out of a sealed run is a security vulnerability; please report it as described above.

## Data

Detection never leaves your machine. Data leaves it only when you set that up:

- **`--rca` and `ask`** send a shortened digest of unusual log lines to the language model you configure.
- **Alerts** go to the channels you configure.
- **`LOGLENS_URL`** and `--to` send log lines, errors and metrics to your own LogLens server.

Known kinds of secrets are masked first. An administrator can forbid each of these in a rule file. What LogLens stores is
encrypted. All of it, with its limits: [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) and
[docs/ENTERPRISE.md](docs/ENTERPRISE.md).

API keys and passwords are read from environment variables, or from a local `.env`, and are never written to disk by LogLens.
