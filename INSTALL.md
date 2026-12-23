# Installing LogLens AI

LogLens ships as a **self-contained binary** (no system Python required) for
Linux, macOS and Windows. Neural `--deep` mode is bundled. Pick whichever install path suits you - the one-line
installers are the most reliable because they pull the binary straight from
GitHub Releases and don't depend on any external package registry.

---

## macOS & Linux - one line (recommended)

```bash
curl -fsSL https://raw.githubusercontent.com/LoglensAI/LogLens-AI/main/scripts/install.sh | sh
```

- Detects your OS and CPU (Apple Silicon **and** Intel Macs, Linux x86-64).
- Installs to `~/.local` (no `sudo`); the `loglens` launcher lands in `~/.local/bin`.
- On macOS it clears the Gatekeeper quarantine bit so the unsigned binary runs.

Options:

```bash
# pin a version
LOGLENS_VERSION=0.13.0 sh -c "$(curl -fsSL .../install.sh)"
# or, after downloading install.sh:
sh install.sh --version 0.13.0 --dir /usr/local
```

If `~/.local/bin` isn't on your `PATH`, the installer prints the exact line to add.

---

## Windows - one line (PowerShell)

```powershell
irm https://raw.githubusercontent.com/LoglensAI/LogLens-AI/main/scripts/install.ps1 | iex
```

Installs to `%LOCALAPPDATA%\Programs\LogLens` and adds it to your user `PATH`
(restart the terminal afterward). Pin a version:

```powershell
$env:LOGLENS_VERSION="0.13.0"; irm https://raw.githubusercontent.com/LoglensAI/LogLens-AI/main/scripts/install.ps1 | iex
```

## Windows - MSI installer (machine-wide, double-click)

Download **`loglens-windows-x86_64.msi`** from the
[latest release](https://github.com/LoglensAI/LogLens-AI/releases/latest) and
run it. It installs to `Program Files\LogLens`, adds LogLens to the system
`PATH`, and cleanly uninstalls (and auto-upgrades) via *Add/Remove Programs*.

---

## Package managers

| Tool | Command |
|---|---|
| **Homebrew** (macOS) | `brew install loglensai/tap/loglens` |
| **winget** (Windows) | `winget install LoglensAI.LogLens` |
| **Scoop** (Windows) | `scoop bucket add loglens https://github.com/LoglensAI/scoop-bucket && scoop install loglens` |
| **APT** (Debian/Ubuntu) | `curl -1sLf 'https://dl.cloudsmith.io/public/loglensai/loglensai-363o/setup.deb.sh' \| sudo -E bash && sudo apt install loglens` |
| **DNF/YUM** (Fedora/RHEL) | `curl -1sLf 'https://dl.cloudsmith.io/public/loglensai/loglensai-363o/setup.rpm.sh' \| sudo -E bash && sudo dnf install loglens` |

Updates then arrive through that manager's normal upgrade command.

---

## Python (pip / pipx)

Great for developers and CI. Requires **Python 3.10+**.

```bash
pipx install loglensai            # or: pip install loglensai
pip install "loglensai[deep]"     # add transformer-based semantic detection
```

About 86 MB with everything it needs. `[deep]` adds about 2 GB.

If the `loglens` console script is not on your `PATH`, run it through the same
Python environment instead:

```bash
python -m loglens version
python -m loglens analyze --source app.log
```

---

## Docker

```bash
docker run --rm -v "$PWD:/data" loglensai/loglens analyze --source app.log
```

Multi-arch images for `linux/amd64` and `linux/arm64`.

---

## Portable tarball / zip

Every release attaches standalone archives you can unpack anywhere:

- `loglens-macos-arm64.tar.gz`, `loglens-macos-x86_64.tar.gz`
- `loglens-linux-x86_64.tar.gz`
- `loglens-windows-x86_64.zip`

Unpack and run `loglens/loglens` (or `loglens\loglens.exe`) directly.

---

## Verify

```bash
loglens version            # prints the installed version
loglens version --json     # version + commit + build date
loglens analyze --source /path/to/your.log
```

## Settings

| Variable | |
|---|---|
| `LOGLENS_STATE_DIR` | Where LogLens keeps its data. Default: `~/.loglens` |
| `LOGLENS_DAEMON=1`, `=0` | Always or never use the [daemon](docs/DOCUMENTATION.md#daemon). It matters only for `--deep`. |
| `LOGLENS_MODEL_DIR` | A folder with the neural model, for computers without internet |
| `LOGLENS_WARNINGS=1` | Show the warnings of other packages |

Keys, rules for a whole computer and the server: [docs/ENTERPRISE.md](docs/ENTERPRISE.md). Watch logs from the start of the computer:
`loglens agent install` ([docs/AGENT.md](docs/AGENT.md)).

## If something is in the way

- **`loglens: command not found`**: open a new terminal, or run `python -m loglens`.
- **macOS: "unidentified developer"** after a manual download: `xattr -dr com.apple.quarantine /usr/local/lib/loglens`. Homebrew and the
  one-line installer do this for you.
- **Windows: "Windows protected your PC"**: More info, then Run anyway. The installer is not signed yet.
