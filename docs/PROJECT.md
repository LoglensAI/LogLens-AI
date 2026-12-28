[LogLens AI](../README.md) / [Documentation](README.md)

# Project standards: check, same, logcheck

Define shared project configuration and repeatable logging, debugging and regression checks for development teams. Use these commands with your existing CI/CD workflow.

## `.loglens.toml`

Keeps settings with the code. LogLens uses the nearest file, from the current folder up to the root of the git checkout,
or `[tool.loglens]` in `pyproject.toml`. `loglens config` shows what applies.

```toml
[analyze]              # defaults for `loglens analyze`; works for every command
model = "shop"           # a model of `loglens train`
fail-on = "error"        # exit 2 in a pipeline

[check.tests]
run = "pytest -q"
files = ["src/**", "tests/**"]   # not run again while these are unchanged
max-new-warnings = 0
timeout = "15m"

[check.lint]
run = "ruff check ."

[logcheck]
off = ["not-grouped"]
skip = ["^legacy/"]
```

A flag wins over the file, and the file over the built-in default. For the two options that also have an environment
variable (`LOGLENS_MAX_CLUSTER_GROUPS`, `LOGLENS_MAX_SYNONYM_VOCAB`), the variable wins over the file. A
wrong name or value is an error, never ignored. Options that send data away, act without asking or allow commands (such
as `rca`, `alert`, `yes`, `live`, `allow-any`) are not accepted from the file, because it may come with a project you
just downloaded. `loglens check` does run the commands in it, like `make` or `npm run` would.

## `loglens check`

`loglens check --init` writes checks that fit the project. `loglens check` runs them; it exits 1 if one fails.

* A check that passed with exactly these files, packages and `.env` settings is not run again (`--all` runs everything).
* `max-new-warnings = 0` accepts the warnings of today and fails on new ones. Warnings that were fixed may not come back.
  The list is in `.loglens-warnings.json`; commit it.
* `optional = true` reports a failure without failing.
* `--since origin/main` skips checks whose `files` did not change since then, for pull requests.

When a check fails, `loglens blame` finds the change.

## `loglens same`

Run `loglens same --save` where the project works and commit `loglens.lock.json`. It holds versions of tools and packages,
and the *names* of settings that the code can't do without. Values are never saved. `loglens same` then shows on another
computer what is missing or different, worst first. It exits 1 if something will stop the project, with `--strict` also
for what may matter.

## `loglens logcheck`

| Rule | Finds |
|---|---|
| `secret` | A password, token or key that is written to the log |
| `silent` | `except Exception: pass` and `catch {}` without a word why |
| `no-trace` | `log.error()` for a caught error, without the traceback |
| `not-grouped` | Values glued into the message, so equal messages can't be counted |
| `says-nothing` | `log.error("failed")` |

Python is read as a syntax tree. For JavaScript and TypeScript only `secret` and `silent` are checked. `--serious` limits it
to those two. `--accept` accepts what is there today, so that only new findings fail. `# loglens: ok` allows one line.
