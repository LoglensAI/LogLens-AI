[LogLens AI](../README.md) / [Documentation](README.md)

# AI-written code: prove, rewind, mcp

Verify AI-generated code and catch regressions using test evidence, recorded runs and MCP integration. These commands complement CI checks and human code review.

## `loglens prove <your tests>`

Which of the edits since the last commit do your tests really check?

```bash
loglens prove pytest -q
loglens prove --since main npm test
```

Each edit is taken out again in a private copy. If the tests still pass, nothing checks it: a test is missing, or the
edit is not needed. LogLens looks inside new functions, so an untested `if` in a tested function is found too. Edits of
documents, settings, comments and docstrings are left out.

When test files changed as well, the new tests are first run on the old code. If they pass there, they do not show that
the change works.

| Option | What it does |
|---|---|
| `--since COMMIT` | Check everything after this commit (default: the last one) |
| `--strict` | Exit 1 when an edit is not tested, for CI |
| `--max-runs N`, `--max-minutes N` | Stop after this much (60 runs, 15 minutes) and say what is left |
| `--sealed`, `--yes`, `--json` | As for the other commands |

Your tests must pass before you start. An edit counts as tested when taking it out makes the tests fail in any way,
including code that no longer starts.

## `loglens rewind`

Every time a command works under `loglens run`, the state of the project's files is kept, committed or not. The last 30
are listed.

```bash
loglens rewind            # list them
loglens rewind 1          # go back to the latest
loglens rewind --undo     # bring back what you had
```

Your git history, the staging area and files that git ignores are not touched. Files over 20 MB are not kept.

## `loglens mcp`

Lets AI coding assistants use LogLens through the Model Context Protocol. `loglens mcp --config` prints what to put into
Claude Code, Cursor, VS Code and other clients.

| Tool | What the assistant gets |
|---|---|
| `run_command` | Only the lines that are new since the command last worked, and what changed |
| `find_cause` | The change that broke it, with proof |
| `undo_cause` | That change taken out, everything else kept |
| `prove_changes` | Which edits no test checks |
| `analyze_log` | The unusual lines of a log file in the project, with secrets masked |

An assistant may only run commands that you ran yourself with `loglens run` in this project, those in `[check]` of
`.loglens.toml`, and those you allow with `--allow 'pytest*'`. A pattern never allows a chain such as `a && b`.

This limits which commands are started. It does not limit what a test does once it runs, and an assistant can usually edit
your tests. Use `loglens mcp --sealed` when that matters.
