"""The CI accuracy gate must never evaluate an incomplete or different fixture."""

import hashlib
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest


@pytest.mark.skipif(os.name != "posix" or shutil.which("bash") is None, reason="POSIX fetch script")
@pytest.mark.parametrize(
    ("mode", "cached", "calls", "success"),
    [
        ("unused", "valid", 0, True),
        ("retry", "invalid", 2, True),
        ("wrong_hash", "missing", 3, False),
        ("truncated", "missing", 3, False),
        ("http_error", "missing", 3, False),
    ],
)
def test_bgl_fetch_requires_complete_pinned_fixture(tmp_path, mode, cached, calls, success):
    # Substitute a synthetic fixture's checksum in a private copy of the script
    # so tests need neither network access nor the redistribution of Loghub data.
    good = b"\n".join(f"- sample normal record {i}".encode() for i in range(2000))
    bad = b"\n".join(f"E sample anomalous record {i}".encode() for i in range(17))
    wrong_hash = good.replace(b"normal", b"altered")
    checksum = hashlib.sha256(good).hexdigest()
    source = Path(__file__).resolve().parents[1] / "scripts" / "fetch_benchmark.sh"
    script = tmp_path / "fetch.sh"
    script.write_text(re.sub(r'SHA256="[a-f0-9]{64}"', f'SHA256="{checksum}"', source.read_text()))
    benchmark = tmp_path / "benchmarks" / "BGL_2k.log"
    benchmark.parent.mkdir()
    if cached != "missing":
        benchmark.write_bytes(good if cached == "valid" else bad)

    for name, data in (("good", good), ("bad", bad), ("wrong", wrong_hash)):
        (tmp_path / name).write_bytes(data)

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    curl = bin_dir / "curl"
    curl.write_text(
        """#!/usr/bin/env bash
set -eu
count=0
if [ -f "$CALLS" ]; then count="$(cat "$CALLS")"; fi
count=$((count + 1))
echo "$count" > "$CALLS"
out="${@: -1}"
case "$MODE" in
  retry) if [ "$count" -eq 1 ]; then cp "$PAYLOADS/bad" "$out"; else cp "$PAYLOADS/good" "$out"; fi ;;
  wrong_hash) cp "$PAYLOADS/wrong" "$out" ;;
  truncated) cp "$PAYLOADS/bad" "$out" ;;
  http_error) exit 22 ;;
  *) exit 1 ;;
esac
"""
    )
    curl.chmod(0o755)
    sleep = bin_dir / "sleep"
    sleep.write_text("#!/usr/bin/env bash\nexit 0\n")
    sleep.chmod(0o755)
    call_file = tmp_path / "calls"
    env = dict(
        os.environ,
        PATH=str(bin_dir) + os.pathsep + os.environ["PATH"],
        MODE=mode,
        CALLS=str(call_file),
        PAYLOADS=str(tmp_path),
    )
    result = subprocess.run(
        ["bash", str(script)],
        check=False,
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert (result.returncode == 0) == success, result.stdout + result.stderr
    assert (int(call_file.read_text()) if call_file.exists() else 0) == calls
    assert not list(benchmark.parent.glob("BGL_2k.log.*"))
    if success:
        assert benchmark.read_bytes() == good
    else:
        assert not benchmark.exists()
        assert "accuracy gate cannot run" in result.stderr
