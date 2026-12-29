"""Test Grafana smoke-test teardown without requiring a Docker daemon."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest


@pytest.mark.skipif(os.name != "posix" or shutil.which("bash") is None, reason="POSIX smoke script")
@pytest.mark.parametrize("failed", [False, True])
def test_grafana_check_waits_for_server_shutdown(tmp_path, failed):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    started = tmp_path / "started"
    stopped = tmp_path / "stopped"
    real_rm = shutil.which("rm")
    assert real_rm is not None

    def executable(name, body):
        path = bin_dir / name
        path.write_text("#!/usr/bin/env bash\nset -eu\n" + body)
        path.chmod(0o755)

    executable(
        "loglens",
        """
if [ "$1" = serve ]; then
  trap 'sleep 0.2; mkdir -p "$LOGLENS_STATE_DIR"; touch "$LOGLENS_STATE_DIR/final-write"; touch "$STOPPED"; exit 0' TERM
  mkdir -p "$LOGLENS_STATE_DIR"
  touch "$STARTED"
  while true; do sleep 0.05; done
else
  mkdir -p "$LOGLENS_STATE_DIR/../files/provisioning" "$LOGLENS_STATE_DIR/../files/dashboards"
fi
""",
    )
    executable(
        "curl",
        """
case "${@: -1}" in
  */healthz) [ -f "$STARTED" ] ;;
  */api/health) echo '{"database":"ok"}' ;;
  */v1/lines*) echo '{"accepted":61}' ;;
  */api/dashboards/*) echo '{"title":"LogLens"}' ;;
  */loki/api/v1/query_range*)
    if [ "$FAILED" = 1 ]; then echo '{}'; else echo 'could not price'; fi ;;
  */api/v1/query*) echo '{"status":"success"}' ;;
esac
""",
    )
    executable("docker", 'if [ "$1" = logs ]; then echo "error: simulated query failure"; fi\n')
    executable(
        "rm",
        """
# Make the shutdown race deterministic: deleting the work directory while the
# server still has its final write pending must be considered a failed cleanup.
if [ ! -f "$STOPPED" ]; then echo "cleanup before server exit" >&2; exit 1; fi
exec "$REAL_RM" "$@"
""",
    )
    env = dict(
        os.environ,
        PATH=str(bin_dir) + os.pathsep + os.environ["PATH"],
        TMPDIR=str(scratch),
        STARTED=str(started),
        STOPPED=str(stopped),
        REAL_RM=real_rm,
        FAILED=str(int(failed)),
        LOGLENS_GRAFANA_CHECK_TIMEOUT_SECONDS="5",
    )
    script = Path(__file__).resolve().parents[1] / "scripts" / "grafana_check.sh"
    result = subprocess.run(
        ["bash", str(script), "latest"], env=env, capture_output=True, text=True, timeout=20
    )
    assert result.returncode == int(failed), result.stdout + result.stderr
    assert stopped.exists()
    assert not list(scratch.iterdir()), result.stderr
    assert ("FAIL  logs" if failed else "ok    logs") in result.stdout
