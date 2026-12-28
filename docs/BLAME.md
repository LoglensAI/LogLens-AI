[LogLens AI](../README.md) / [Documentation](README.md)

# Find what broke it: run, blame, undo

Investigate CI/CD regressions and source-code changes with recorded command output and Git history. Use the evidence to identify a likely regression and review any proposed reversal.

It worked yesterday. Today it fails, and since then you (or an AI assistant) edited forty files, a package was
upgraded and somebody touched a setting. Which one was it?

```bash
loglens run pytest -q     # use it in front of any command
loglens blame             # after a failure: find the exact change
loglens undo              # take out only that change
```

To see it work first, on a small made-up project: `loglens blame --demo`.

## `loglens run <command>`

Runs the command as usual: same output, same exit code. Before it starts, LogLens notes the state of the project.
If the command works, that becomes the "last good run". If it fails, you see what is new in the output and what
changed since it last worked.

Everything after the command belongs to the command, so LogLens options go first: `loglens run --quiet pytest -q`.
For a shell line, use quotes: `loglens run "npm run build && npm test"`.

| Option | What it does |
|---|---|
| `--blame` | If it fails, start `blame` straight away |
| `--quiet`, `-q` | On failure print only the lines that are new since the last good run |
| `--json` | One JSON object instead of the output, for scripts and coding agents |
| `--yes`, `-y` | Do not ask before running the command again |

## `loglens blame`

Takes the last good state and the current state, and runs your command on mixtures of the two until one change is
left. With 200 changes this takes about 8 runs when one change is guilty, and more when several belong together.
It then checks the answer from both sides:

* the old version plus only this change **fails in the same way**
* your version without only this change **works**

With pytest, only the tests that failed are run again, not the whole suite. For other slow commands, put
`loglens run` in front of the smallest part that shows the problem.

What it can single out:

| Kind of change | How it is tested |
|---|---|
| Lines of code, in any language | Each edited place separately; a rewritten block line by line |
| Added, deleted and binary files | As a whole |
| Python package versions | The earlier version is downloaded next to your environment, never into it |
| Environment variables | Set back, unless the old value looked secret |
| Values in `.env` files | Set back, unless the old value looked secret |
| npm packages, newly added Python packages | Listed as changed, not tested |

No good run recorded yet? It looks for a commit that works, up to 50 back. Or name one: `loglens blame --since v1.2`.

| Option | What it does |
|---|---|
| `--since COMMIT` | Compare with this commit |
| `--max-runs N` | Stop after N runs (default 60) and show what it is narrowed down to |
| `--max-minutes N` | Stop after this long (default 15) |
| `--yes`, `--json` | As above |

### When it can't tell

It says so instead of guessing: the command also works in a clean copy (unreliable, or already fixed); the old
version fails now too, so the cause is outside the project; your version fails in another way in a clean copy; or the old state can't be rebuilt in a copy.

### Before you use it on something that is not a test

Your files are safe, because each run gets its own copy. **Everything outside the project is real**: if the command
writes to a database, sends mail or deploys, it does so on every run. `blame` asks before it starts for this reason.

## `loglens undo`

Changes only the guilty lines, package or `.env` value in your project and runs the command again. If it still fails,
everything is put back. If a file was edited after the check, it refuses. An environment variable belongs to your
shell, so LogLens prints the command to run.

## `loglens fixes`

When a command fails and later works, LogLens remembers what changed in between. If the same error appears again, in
any project on this computer, it shows what fixed it. `--forget` deletes all of them.

## What is stored, and where

Everything stays on your computer, in `~/.loglens/run` (or `$LOGLENS_STATE_DIR/run`).

* Project files, in a private git repository. Your own `.git` is only read. Not stored: files your `.gitignore`
  excludes, `.env` files, keys and certificates, and files over 20 MB.
* Output of commands: only hashes of the lines, plus the redacted error message of a failure.
* Settings: the value if neither its name nor its content looks secret, otherwise only a hash.

Delete the folder to forget everything.

## For coding agents

```bash
loglens run --json --blame --yes pytest -q
```

returns the exit code, the new lines and the proven change as JSON.
