# Installation

Install LogLens AI for local log analysis and anomaly detection with Python, Docker or a standalone package. Start with `loglens demo` to see incident grouping before pointing it at your own logs.

LogLens runs on supported 64-bit Linux, Apple Silicon macOS and Windows. Use **pip** if you have Python, **Docker** if you work with containers, and the **installer** if you want
neither.

| Way | Good for | Size |
|---|---|---|
| [pip or pipx](#python) | Developers, pipelines, servers | 86 MB |
| [Docker](#docker) | Containers, monitoring | one image for amd64 and arm64 |
| [Installer](#installer-for-linux-macos-and-windows) | Computers without Python | 44 MB to download, 107 MB on disk; everything except the neural model for `--deep` |

## Python

Needs Python 3.10 or newer.

```bash
pipx install loglensai            # its own environment; or: pip install loglensai
pip install "loglensai[deep]"     # with the neural model for --deep, about 2 GB more
```

Update with `pipx upgrade loglensai` or `pip install --upgrade loglensai`.

## Docker

```bash
docker run --rm -v "$PWD:/data" loglensai/loglens analyze app.log
```

To watch all your containers, see [Agent, containers and alerts](docs/AGENT.md#docker-compose).

## Installer for Linux, macOS and Windows

**Linux (x86-64) and macOS (Apple Silicon)**

```bash
curl -fsSL https://raw.githubusercontent.com/LoglensAI/LogLens-AI/main/scripts/install.sh | sh
```

It installs to `~/.local` and needs no `sudo`. On other supported Linux processors it installs the Python package instead. Native Intel macOS is no longer supported: use the Linux Docker image or a Linux VM.

```bash
sh install.sh --version 1.0.0 --dir /opt/loglens     # a certain version, another folder
```

**Windows (x64), in PowerShell**

```powershell
irm https://raw.githubusercontent.com/LoglensAI/LogLens-AI/main/scripts/install.ps1 | iex
```

It installs to `%LOCALAPPDATA%\Programs\LogLens` and adds LogLens to your `PATH`. Open a new terminal afterwards.

**Packages to download**, from the [latest release](https://github.com/LoglensAI/LogLens-AI/releases/latest)

| File | For |
|---|---|
| `loglens-windows-x86_64.msi` | Windows, for all users of the computer; removed under *Apps* |
| `loglens_<version>_amd64.deb` | Debian and Ubuntu: `sudo apt install ./loglens_<version>_amd64.deb` |
| `loglens-linux-x86_64.tar.gz`, `loglens-macos-arm64.tar.gz`, `loglens-windows-x86_64.zip` | Unpack anywhere and run `loglens/loglens` |

## Check that it works

```bash
loglens version
loglens demo
```

To check that the Python package was built by our public pipeline: `pip download --no-deps loglensai`, then
`gh attestation verify loglensai-*.whl --repo LoglensAI/LogLens-AI`.

## Settings

| Variable | Meaning |
|---|---|
| `LOGLENS_STATE_DIR` | Where LogLens keeps its data. Default: `~/.loglens` |
| `LOGLENS_DAEMON=1`, `=0` | Always or never use the [daemon](docs/DOCUMENTATION.md#daemon). It matters only for `--deep`. |
| `LOGLENS_MODEL_DIR` | A folder with the neural model, for computers without internet |
| `LOGLENS_WARNINGS=1` | Show the warnings of other packages |

Keys, rules for a whole computer and the server: [LogLens for companies](docs/ENTERPRISE.md).

## Troubleshooting

| Problem | What to do |
|---|---|
| Is everything in order? | `loglens doctor` checks it and says what helps |
| `loglens: command not found` | Open a new terminal, or run `python -m loglens` |
| macOS: "unidentified developer" after a manual download | `xattr -dr com.apple.quarantine FOLDER`. The installer does this for you. |
| Windows: "Windows protected your PC" | *More info*, then *Run anyway*. The files are not signed yet. |
| `externally-managed-environment` from pip | Use `pipx install loglensai` |

Something else? [Tell us](https://github.com/LoglensAI/LogLens-AI/issues/new/choose).

## Uninstall

```bash
pipx uninstall loglensai          # or: pip uninstall loglensai
rm -rf ~/.loglens                 # what LogLens has kept and learned
```
