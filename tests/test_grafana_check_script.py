"""Exercise Grafana CI readiness without requiring Docker or network access."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    os.name != "posix" or not shutil.which("bash"),
    reason="the Grafana integration check runs in a Linux Bash job",
)

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "grafana_check.sh"

# Stub only external processes. Run the real shell script, its exit handling,
# response predicates, retry loop and cleanup.
CURL = r"""#!/usr/bin/env bash
set -eu
url="${!#}"
[[ " $* " == *" --max-time 5 "* ]] || exit 2
case "$url" in
  *:19464/healthz) key=server; response='{"status":"ok"}';;
  *:19464/v1/lines*) echo '{"accepted":61}'; exit 0;;
  *:13000/api/health) key=health; response='{"database":"ok"}';;
  */api/dashboards/uid/loglens-overview) key=dashboard; response='{"title":"LogLens"}';;
  */api/v1/query\?*) key=metrics; response='{"status":"success"}';;
  */loki/api/v1/query_range\?*) key=logs; response='{"result":"could not price the order"}';;
  *) echo "unexpected URL $url"; exit 2;;
esac
count=0
if [ -f "$FAKE_STATE/$key" ]; then read -r count < "$FAKE_STATE/$key"; fi
count=$((count+1))
echo "$count" > "$FAKE_STATE/$key"
if [ "$SCENARIO" = "delayed" ] && [ "$count" -eq 1 ]; then
  case "$key" in
    dashboard) echo '{"message":"Dashboard not found"}'; exit 22;;
    metrics) echo '{"status":"error"}'; exit 0;;
    logs) echo '{"result":[]}'; exit 0;;
    health) echo '{"database":"locked"}'; exit 0;;
  esac
fi
if [ "$SCENARIO" = "permanent_dashboard" ] && [ "$key" = "dashboard" ]; then
  # Even a matching body must not turn an HTTP error into a passing check.
  echo "$response"; exit 22
fi
if [ "$SCENARIO" = "permanent_metrics" ] && [ "$key" = "metrics" ]; then
  echo '{"status":"error"}'; exit 0
fi
if [ "$SCENARIO" = "permanent_logs" ] && [ "$key" = "logs" ]; then
  echo '{"result":[]}'; exit 0
fi
echo "$response"
"""

LOGLENS = r"""#!/usr/bin/env bash
set -eu
case "$1" in
  serve) exec sleep 300;;
  grafana)
    mkdir -p "$3/provisioning/dashboards" "$3/provisioning/datasources" "$3/dashboards";;
  *) exit 2;;
esac
"""

DOCKER = r"""#!/usr/bin/env bash
set -eu
case "$1" in
  run)
    for arg in "$@"; do
      if [[ "$arg" == *:/etc/grafana/provisioning:ro ]]; then
        path="${arg%:/etc/grafana/provisioning:ro}"
        test -d "$path/plugins"
        test -d "$path/alerting"
      fi
    done
    ;;
  rm) echo cleanup > "$FAKE_STATE/cleanup";;
  logs) echo "mock Grafana diagnostic";;
  *) exit 2;;
esac
"""


def run_check(tmp_path: Path, scenario: str, tag: str) -> subprocess.CompletedProcess[str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, content in (("curl", CURL), ("loglens", LOGLENS), ("docker", DOCKER)):
        executable = bin_dir / name
        executable.write_text(content)
        executable.chmod(0o755)
    work = tmp_path / "work"
    work.mkdir()
    state = tmp_path / "state"
    state.mkdir()
    env = os.environ.copy()
    env.update(
        PATH=f"{bin_dir}{os.pathsep}{env['PATH']}",
        TMPDIR=str(work),
        FAKE_STATE=str(state),
        SCENARIO=scenario,
        LOGLENS_GRAFANA_CHECK_TIMEOUT_SECONDS="5" if scenario == "delayed" else "1",
    )
    proc = subprocess.run(
        ["bash", str(SCRIPT), tag],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert (state / "cleanup").is_file(), proc.stderr
    assert not list(work.iterdir()), proc.stderr
    return proc


@pytest.mark.parametrize("tag", ["11.6.0", "latest"])
def test_delayed_dashboard_metrics_and_logs(tmp_path, tag):
    proc = run_check(tmp_path, "delayed", tag)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "ok    the dashboard is there" in proc.stdout
    assert "ok    metrics" in proc.stdout
    assert "ok    logs" in proc.stdout
    for key in ("health", "dashboard", "metrics", "logs"):
        assert int((tmp_path / "state" / key).read_text()) >= 2


@pytest.mark.parametrize(
    "scenario,label",
    [
        ("permanent_dashboard", "the dashboard is there"),
        ("permanent_metrics", "metrics"),
        ("permanent_logs", "logs"),
    ],
)
def test_persistent_integration_failure_is_not_ignored(tmp_path, scenario, label):
    proc = run_check(tmp_path, scenario, "11.6.0")
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert f"FAIL  {label}" in proc.stdout
    assert "mock Grafana diagnostic" in proc.stdout
