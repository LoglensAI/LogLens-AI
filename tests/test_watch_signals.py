"""`watch` stops cleanly on SIGTERM / SIGINT (Stage 1 re-run F-05).

SIGTERM used to kill `watch` mid-stream with no summary (exit -15), and both
signals left the watched command running: only the shell wrapper was stopped.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time

import pytest

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")


def _alive(marker: str) -> bool:
    try:
        r = subprocess.run(["pgrep", "-f", f"[{marker[0]}]{marker[1:]}"], capture_output=True)
    except FileNotFoundError:
        pytest.skip("pgrep not available")
    return r.returncode == 0


@posix_only
@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGINT], ids=["SIGTERM", "SIGINT"])
def test_watch_prints_summary_and_stops_the_command(sig, tmp_path):
    marker = f"llwatchsig{os.getpid()}x{int(sig)}"
    child = (
        f'"{sys.executable}" -c "import time\n'
        "for i in range(30): print('2024-01-01 00:00:%02d INFO api ok %d' % (i, i), flush=True)\n"
        # built at runtime so the text we wait for is not also in the `watching:` header
        "print('2024-01-01 00:01:00 CRITICAL api kernel ' + 'panic', flush=True)\n"
        f'time.sleep(120)  # {marker}"'
    )
    out_path = tmp_path / "out.txt"
    with open(out_path, "w+", encoding="utf-8") as out:
        proc = subprocess.Popen(
            [sys.executable, "-m", "loglens.interface.cli", "watch", child],
            stdout=out,
            stderr=subprocess.STDOUT,
            env=dict(os.environ, LOGLENS_DAEMON="0", HOME=str(tmp_path)),
        )
        try:
            deadline = time.monotonic() + 90
            while "kernel panic" not in out_path.read_text(encoding="utf-8"):
                assert proc.poll() is None, out_path.read_text(encoding="utf-8")
                assert time.monotonic() < deadline, "watch never showed the anomaly"
                time.sleep(0.2)
            proc.send_signal(sig)
            rc = proc.wait(timeout=30)
            deadline = time.monotonic() + 5
            while _alive(marker) and time.monotonic() < deadline:
                time.sleep(0.1)
            left_running = _alive(marker)
        finally:
            if proc.poll() is None:
                proc.kill()
            subprocess.run(["pkill", "-f", marker], capture_output=True)
    text = out_path.read_text(encoding="utf-8")
    assert rc == 0, text
    assert "WATCH SUMMARY" in text
    assert "lines analyzed: 31" in text
    assert not left_running, "the watched command was left running"


def test_live_detector_idle_releases_the_held_back_line():
    """The parser holds the newest line until the next one; idle() releases it."""
    from loglens.application.live import LiveDetector

    det = LiveDetector(window=50)
    for i in range(20):
        assert not [a for a in det.feed(f"2024-01-01 00:00:{i:02d} INFO api ok {i}") if a]
    assert det.feed("2024-01-01 00:01:00 CRITICAL api kernel panic") == []  # held back
    released = det.idle()
    assert len(released) == 1 and "kernel panic" in released[0].message
    assert det.idle() == []  # nothing left to release
