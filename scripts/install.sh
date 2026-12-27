#!/usr/bin/env sh
# LogLens AI installer for Linux and macOS.
#
#   curl -fsSL https://raw.githubusercontent.com/LoglensAI/LogLens-AI/main/scripts/install.sh | sh
#
# Installs the program that needs no Python. If there is none for this computer or this
# release, it installs the package from PyPI instead, with uv, pipx or Python 3.10 or newer.
set -eu

usage() {
  cat <<'TEXT'
Usage: install.sh [--version X.Y.Z] [--dir FOLDER]

  --version  Install this version (or set LOGLENS_VERSION). Default: the latest.
  --dir      Install below this folder (or set LOGLENS_INSTALL_DIR). Default: ~/.local
TEXT
}

REPO="LoglensAI/LogLens-AI"
VERSION="${LOGLENS_VERSION:-}"
PREFIX="${LOGLENS_INSTALL_DIR:-$HOME/.local}"

while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION="${2:-}"; shift 2 ;;
    --dir)     PREFIX="${2:-}"; shift 2 ;;
    -h|--help)
      usage; exit 0 ;;
    *) printf 'Unknown option: %s\n' "$1" >&2; exit 2 ;;
  esac
done

info() { printf '\033[1;36m[LogLens]\033[0m %s\n' "$1"; }
err()  { printf '\033[1;31m[LogLens]\033[0m %s\n' "$1" >&2; }
die()  { err "$1"; exit 1; }

have() { command -v "$1" >/dev/null 2>&1; }

on_path() {
  case ":$PATH:" in
    *":$1:"*) ;;
    *) info "Add it to your PATH:  export PATH=\"$1:\$PATH\"" ;;
  esac
}

# No program for this computer: take the Python package.
from_pypi() {
  info "$1"
  package="loglensai${VERSION:+==${VERSION#v}}"
  if have uv; then
    info "Installing $package with uv"
    uv tool install --force "$package" || die "uv could not install $package."
  elif have pipx; then
    info "Installing $package with pipx"
    pipx install --force "$package" || die "pipx could not install $package."
  else
    python=""
    for p in python3 python3.14 python3.13 python3.12 python3.11 python3.10; do
      if have "$p" && "$p" -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null; then
        python="$p"; break
      fi
    done
    [ -n "$python" ] || die "This needs Python 3.10 or newer. Install it, then run: pip install loglensai"
    home="$PREFIX/libexec/loglens-python"
    info "Installing $package with $python in $home"
    mkdir -p "$PREFIX/libexec" "$PREFIX/bin" || die "Cannot create $PREFIX. Choose another folder with --dir."
    "$python" -m venv --clear "$home" || die "$python cannot make a virtual environment (Debian, Ubuntu: apt install python3-venv)."
    "$home/bin/python" -m pip install --quiet --disable-pip-version-check "$package" || die "pip could not install $package."
    ln -sf "$home/bin/loglens" "$PREFIX/bin/loglens"
    "$PREFIX/bin/loglens" version || die "LogLens was installed but does not start."
    on_path "$PREFIX/bin"
  fi
  info "Done. Try:  loglens demo"
  exit 0
}

os="$(uname -s)"
arch="$(uname -m)"
case "$os" in
  Darwin)
    case "$arch" in
      arm64|aarch64) asset="loglens-macos-arm64.tar.gz" ;;
      x86_64)        die "Native Intel macOS is no longer supported by the secure cryptography dependency. Use LogLens in a Linux VM or Docker container." ;;
      *) from_pypi "There is no ready program for macOS on $arch." ;;
    esac ;;
  Linux)
    case "$arch" in
      x86_64|amd64) asset="loglens-linux-x86_64.tar.gz" ;;
      *) from_pypi "There is no ready program for Linux on $arch." ;;
    esac ;;
  *) die "Unsupported OS '$os'. See https://github.com/${REPO}#installation" ;;
esac

if [ -n "$VERSION" ]; then
  tag="v${VERSION#v}"
  url="https://github.com/${REPO}/releases/download/${tag}/${asset}"
else
  url="https://github.com/${REPO}/releases/latest/download/${asset}"
fi

have curl || have wget || die "Need curl or wget to download LogLens."

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM

info "Downloading ${asset}…"
if have curl; then
  curl -fsSL "$url" -o "$tmp/pkg.tar.gz" \
    || from_pypi "This release has no ready program for your computer ($url)."
else
  wget -qO "$tmp/pkg.tar.gz" "$url" \
    || from_pypi "This release has no ready program for your computer ($url)."
fi

info "Unpacking…"
tar -xzf "$tmp/pkg.tar.gz" -C "$tmp"
[ -d "$tmp/loglens" ] || die "Unexpected archive layout (no loglens/ directory)."

libexec="$PREFIX/libexec"
bindir="$PREFIX/bin"
mkdir -p "$libexec" "$bindir" || die "Cannot create $PREFIX (try: LOGLENS_INSTALL_DIR=\$HOME/.local)"

rm -rf "$libexec/loglens"
mv "$tmp/loglens" "$libexec/loglens"
ln -sf "$libexec/loglens/loglens" "$bindir/loglens"
chmod +x "$libexec/loglens/loglens" 2>/dev/null || true

if [ "$os" = "Darwin" ] && have xattr; then
  xattr -dr com.apple.quarantine "$libexec/loglens" 2>/dev/null || true
fi

ver="$("$bindir/loglens" version 2>/dev/null | sed -n 's/.*version *//p' | head -1 || true)"
info "Installed LogLens ${ver:-} to $libexec/loglens"

case ":$PATH:" in
  *":$bindir:"*) : ;;  # already on PATH
  *)
    err "NOTE: $bindir is not on your PATH. Add it:"
    printf '      echo '\''export PATH="%s:$PATH"'\'' >> ~/.profile && export PATH="%s:$PATH"\n' "$bindir" "$bindir" >&2
    ;;
esac

info "Done. Try:  loglens analyze --source /path/to/your.log"