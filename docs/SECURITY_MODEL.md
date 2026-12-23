# Sealed runs and the audit log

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

`run`, `blame`, `prove` and `mcp` have `--sealed`. For `blame` and `prove` this also means that a test can't reach a real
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
