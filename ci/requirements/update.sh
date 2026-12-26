#!/usr/bin/env bash
# Writes the lock files again, with the newest versions that fit. Needs uv (https://docs.astral.sh/uv).
set -euo pipefail
cd "$(dirname "$0")/../.."
lock() { # NAME PYTHON INPUTS...
  local name=$1 python=$2; shift 2
  uv pip compile --quiet --universal --python-version "$python" --generate-hashes --upgrade \
    --custom-compile-command "bash ci/requirements/update.sh" -o "ci/requirements/$name.txt" "$@"
}
lock runtime 3.10 pyproject.toml
lock dev 3.10 --extra dev pyproject.toml ci/requirements/build.in
# The last version of cryptography that is there for Macs with an Intel chip is 48.
lock mac-intel 3.10 --extra dev --constraint ci/requirements/mac-intel.in pyproject.toml ci/requirements/build.in
lock release 3.12 pyproject.toml ci/requirements/build.in ci/requirements/release.in
lock security 3.12 pyproject.toml ci/requirements/build.in ci/requirements/security.in
