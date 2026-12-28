[LogLens AI](../README.md) / [Documentation](README.md)

# Security model

Threat model and data protection for local AI log analysis: trust boundaries, encryption, secret masking, network policy and known security limitations. Use the [security policy](../SECURITY.md) for vulnerability reports.

What LogLens protects, how, and where the limits are. How to set it up in a company: [ENTERPRISE.md](ENTERPRISE.md).

## Data on disk

Log lines, trained models, baselines, results, synonyms, errors, open problems and the review index are encrypted with AES-256-GCM. The kind of the
file is part of the encryption: a changed file, or one put in the place of another, is refused. Files are readable by
you alone. The key comes from `LOGLENS_KEY`, `LOGLENS_KEY_FILE` or `LOGLENS_KEY_COMMAND`; without them LogLens makes one in
`~/.loglens/key`, which protects copies of the data but not against somebody who can read all of your files.

Models are plain numbers and hold no code. Models of versions before 1.0 (Python's pickle format) could run code when they are opened, so they
are refused.

Durable detector tickets, staged outcomes, aggregate silence checkpoints, incident commits and outbound alert
payloads are encrypted with the state vault. Pending notification payloads are redacted before being persisted.
Pending items are included in offline key rotation; automatic age retention must not remove acknowledged work.

Not encrypted: `metrics.db`, the memory of `run`, `undo` and `rewind`, and the audit log. Names of programs are visible as names of folders.

## Secrets in logs

Passwords, tokens and keys of common services, private keys, passwords in addresses, fields such as `client_secret` or `pwd` in JSON, cookies and session ids, card numbers, IBANs, US social
security numbers and more are masked before
anything goes to a language model, an alert, a LogLens server or the error list. This works by pattern: a secret in an unusual
form can get through. Explicit Authorization, Proxy-Authorization and Cookie header values are masked as a whole,
including comma-separated parameters and folded continuations. Assignment value boundaries use a forward scanner
instead of backtracking over arbitrary whitespace. Your own log file is never changed.

## Network

LogLens contacts only what you set up: a language model, a channel for alerts, a LogLens server or Grafana. Only http and https are allowed, never the addresses at which cloud
machines get their keys (`169.254.169.254` and its like), and
cross-origin redirects (including scheme or port changes) are refused before credentials are forwarded. Direct DNS results
are checked before connecting; when using a proxy, destination resolution and egress enforcement must also be secured at the proxy. A rule file can limit the addresses. A project's `.env` can't change the key, the rules, the search path or how
Python starts.

## `loglens serve`

A token on every address except this computer, compared in constant time; optional distinct send-only and read-only tokens; limits for the size
of requests, also after unpacking; an own engine for regular expressions whose time grows only
with the length of the text, so that nobody can keep it busy with one (like RE2, it has no look-ahead, look-behind and `\1`); no answer to web pages that you did
not allow, and without a token only to programs of this computer. It never loads code from what it receives. One token for all programs means that a program can send errors in the name of another.

## The app in Grafana

The browser only talks to Grafana. Grafana adds the token and passes the question on, so the token never reaches a browser. The app loads nothing from other places. Everybody who may use the
data source in Grafana sees all logs of that server: use one server for each group of people that must not see each other's logs.

## Code in alerts and reports

A stack trace names files, and a log can name any file. LogLens shows a line of code only from the trace itself or from the folder in which `loglens analyze` was started. Alerts only have
what is in the log.

## `loglens debug`

It loads a small file into the Python program it starts and reads values of variables when an error happens. They are masked,
cut, and stored encrypted. The program runs with your rights, as without LogLens; use `--sealed` for code you don't trust.

## `loglens seal <command>`

For a command you don't fully trust: a package you just installed, a script from the internet, code from an assistant.

| Inside a sealed run | How |
|---|---|
| No network, only a private `localhost` | network namespace |
| Everything is read-only except the project and an empty `/tmp` | mount namespace |
| `~/.ssh`, `~/.aws`, `~/.kube`, tokens, browser profiles and shell history look empty | mounts over them |
| Environment variables that look like secrets are gone | removed before the start |
| Docker's socket and other services in `/run` are gone | mounts over them |
| Other processes can't be seen or used | process namespace |
| It can't get rights back | no capabilities, `no_new_privs` |
| It can't type into your terminal | a session of its own |
| It can't leave a trap for later in `.git/hooks`, `.git/config`, `.husky`, `.envrc`, `.vscode`, `.idea`, `.devcontainer`, `.github/workflows` or `.loglens.toml` | these stay read-only if they exist |

It needs no administrator rights and no container. `loglens seal --check` tells you whether it works here. **If the room
can't be built, the command does not run.** `--net` leaves the network on, `--write DIR` allows one more folder.

`run`, `blame`, `prove`, `debug` and `mcp` have `--sealed`. For `blame` and `prove` this also means that a test can't reach a real
database while it is run again and again.

### What it does not do

* It works on Linux and WSL, not on macOS or Windows itself. Ubuntu 24.04 and newer block it until an administrator allows
  it; the message says how.
* It uses the kernel of your computer. A hole in the kernel is a way out. For software you believe to be hostile, use a
  virtual machine.
* The command can read the project and everything on the computer that is not in the list above, and can change the project's
  files. Look at the changes before you run them unsealed.
* It does not limit processor time, memory or disk space.
* With `--net` it can send away whatever it can read.

## `loglens audit`

`undo` by an assistant, `rewind`, `seal`, `flow`, `fleet`, `autopilot` and every `mcp` call are written to
`~/.loglens/run/audit.jsonl` (or `$LOGLENS_AUDIT_FILE`): when, who, what and the result. Secrets are masked.

Each entry contains the hash of the one before. If one is changed, removed or moved, `loglens audit` finds the place and
exits 1. Somebody who can write the file could rebuild all of it, or cut off its end. To notice that as well:

* set `LOGLENS_AUDIT_KEY` where the commands run, so that entries are signed, or
* note the last hash somewhere else and check it with `loglens audit --expect HASH`.

## How the project is checked

| | |
|---|---|
| Damaged and random input for everything that comes from outside | `python fuzz/fuzz_input.py lines --plain 20000`, and with atheris; a short run is part of the tests |
| Known holes in packages | `pip-audit`, every week and for every change |
| Holes in our code | CodeQL and Bandit for every change |
| Packages that somebody replaced | every package that our pipelines and images install is pinned with its hash |
| Pipelines | actions pinned by commit, each job with the few rights it needs |
| Releases | built in public, with a list of all parts and a proof of where they were built |
| The project as a whole | [OpenSSF Scorecard](https://github.com/ossf/scorecard), every week |

Run on our files, Scorecard gives 9.8 of 10. The License check gives 9, because it only knows licenses of the Open Source Initiative, and the check for
pinned packages 8. The public number also counts the settings of the GitHub project, such as protected branches and reviews, which the code can't
set.

No check proves that there are no holes, and nobody from outside has audited LogLens yet. If you find something: [SECURITY.md](../SECURITY.md).
