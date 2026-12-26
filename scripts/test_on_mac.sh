#!/usr/bin/env bash
# The whole test suite with two versions of Python, on one machine: test_on_mac.sh NAME, where NAME
# is a lock file in ci/requirements.
set -euo pipefail
cd "$(dirname "$0")/.."
bad=0
for version in 3.10 3.13; do
  echo "::group::Python $version: install"
  "python$version" -m venv "$RUNNER_TEMP/py$version"
  python="$RUNNER_TEMP/py$version/bin/python"
  "$python" -m pip install --quiet --require-hashes -r "ci/requirements/$1.txt"
  "$python" -m pip install --quiet --no-deps --no-build-isolation -e .
  "$python" tests/fixtures/generate_logs.py
  echo "::endgroup::"
  echo "== Python $version"
  # A test that hangs shows where, and ends after 5 minutes.
  "$python" -m pytest -q -rs -o faulthandler_timeout=300 -o faulthandler_exit_on_timeout=true || bad=1
done
exit $bad
