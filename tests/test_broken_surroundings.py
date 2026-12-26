"""What goes wrong around LogLens: lost connections, full disks, damaged files."""

import gzip
import json
import os
import socket
import subprocess
import sys
import time

import pytest

from loglens.detection.parser import infer_level
from loglens.interface.cli import _follow_file

CLI = [sys.executable, "-m", "loglens.interface.cli"]
TOKEN = "tok-0123456789abcdef"
GOOD = "2026-12-24 10:00:00 INFO request served\n" * 200
BAD = "2026-12-24 10:00:05 ERROR payment gateway exploded\n"
posix = pytest.mark.skipif(os.name != "posix", reason="needs POSIX")


@pytest.fixture
def env(tmp_path):
    return {
        **os.environ,
        "HOME": str(tmp_path),
        "LOGLENS_STATE_DIR": str(tmp_path / "state"),
        "LOGLENS_DAEMON": "0",
        "LOGLENS_TOKEN": TOKEN,
        "NO_COLOR": "1",
        "COLUMNS": "200",
    }


def loglens(env, *args, **more):
    return subprocess.run(
        [*CLI, *map(str, args)], env=env, capture_output=True, text=True, timeout=90, **more
    )


@pytest.fixture
def log(tmp_path):
    path = tmp_path / "app.log"
    path.write_text(GOOD + BAD)
    return path


@posix
def test_a_client_that_hangs_up_does_not_end_the_server(env):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = subprocess.Popen(
        [*CLI, "serve", "--port", str(port)], env=env,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )  # fmt: skip
    try:
        for _ in range(300):
            try:
                socket.create_connection(("127.0.0.1", port), 1).close()
                break
            except OSError:
                time.sleep(0.1)
        for _ in range(10):
            c = socket.create_connection(("127.0.0.1", port), 5)
            c.sendall(
                f"POST /v1/logs HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {TOKEN}\r\n"
                "Content-Length: 100000\r\n\r\nhalf".encode()
            )
            c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\1\0\0\0\0\0\0\0")
            c.close()
        time.sleep(1)
        assert server.poll() is None
        socket.create_connection(("127.0.0.1", port), 5).close()
    finally:
        server.terminate()
        server.wait(20)


@posix
def test_head_ends_a_command_without_a_word(env, log):
    done = subprocess.run(
        f"'{sys.executable}' -m loglens.interface.cli analyze '{log}' --format json | head -c 5",
        shell=True, env=env, capture_output=True, text=True, timeout=90,
    )  # fmt: skip
    assert len(done.stdout) == 5
    assert "rror" not in done.stderr and "Traceback" not in done.stderr


def test_what_a_cut_off_file_still_holds_is_read(env, tmp_path):
    text = "".join(f"2026-12-24 10:00:00 INFO request {i * 7919} served\n" for i in range(20000))
    whole = gzip.compress((BAD + text).encode())
    path = tmp_path / "app.log.gz"
    path.write_bytes(whole[: len(whole) // 2])
    done = loglens(env, "analyze", path)
    assert "is cut off or damaged" in done.stderr
    assert "payment gateway exploded" in done.stdout.replace("  ", " ")
    assert json.loads(loglens(env, "analyze", path, "--format", "json").stdout)


@pytest.mark.skipif(not os.path.exists("/dev/full"), reason="needs /dev/full")
def test_a_full_disk_is_named(env, log):
    done = loglens(env, "analyze", log, "--html", "/dev/full")
    assert done.returncode == 1
    assert "No space left on device" in done.stderr + done.stdout
    assert "unexpected" not in done.stderr + done.stdout


@pytest.mark.parametrize("junk", [b"", b"junk", b"\xff\xfe\x00"])
def test_a_damaged_key_does_not_stop_the_analysis(env, log, junk):
    key = log.parent / "state" / "key"
    key.parent.mkdir()
    key.write_bytes(junk)
    done = loglens(env, "analyze", log)
    assert "gateway exploded" in done.stdout
    assert "vault purge --older-than 0d" in done.stderr
    assert key.read_bytes() == junk  # never replaced without being asked
    # What the message says to do must work.
    assert loglens(env, "vault", "purge", "--older-than", "0d", "--yes").returncode == 0
    assert "damaged" not in loglens(env, "analyze", log).stderr


@pytest.mark.parametrize("part", ["HEAD", "config", "index"])
def test_the_store_of_run_repairs_itself(env, tmp_path, part):
    work = tmp_path / "work"
    work.mkdir()
    (work / "a.py").write_text("print(1)\n")
    command = ["run", "--", sys.executable, "a.py"]
    loglens(env, *command, cwd=work)
    [damaged] = (tmp_path / "state").glob(f"run/*/git/{part}")
    damaged.write_bytes(b"\0\0")
    (work / "a.py").write_text("print(2)\n")
    for _ in range(2):
        assert "not tracking" not in loglens(env, *command, cwd=work).stderr


@posix
def test_watch_follows_a_file(env, log):
    watch = subprocess.Popen(
        [*CLI, "watch", str(log), "--for", "8s"], env=env, stdout=subprocess.PIPE, text=True
    )
    time.sleep(4)
    with log.open("a") as f:
        f.write("2026-12-24 10:00:09 ERROR the queue is stuck\n")
    out = watch.communicate(timeout=60)[0]
    assert "the queue is stuck" in out
    assert "gateway" not in out  # that was there before


@posix
def test_a_program_is_run_and_not_followed(tmp_path):
    script = tmp_path / "serve.sh"
    script.write_text("#!/bin/sh\necho hi\n")
    script.chmod(0o755)
    assert _follow_file(str(script)) is None
    assert _follow_file("docker logs -f api") is None


@pytest.mark.parametrize(
    "line, level",
    [
        ("KeyError: 'user_id'", "ERROR"),
        ("java.lang.NullPointerException: Cannot invoke \"String.length()\"", "ERROR"),
        ("Caused by: org.postgresql.util.PSQLException: no", "ERROR"),
        ("DeprecationWarning: use the other one", "WARN"),
        ("bash: loglens: command not found", "ERROR"),
        ("ssh: connect to host 203.0.113.10 port 22: Connection timed out", "ERROR"),
        ("curl: (6) Could not resolve host: api.example.com", "ERROR"),
        ("ErrorHandler: registered", "INFO"),
        ("TypeErrorCount: 3", "INFO"),
        ("the ValueException class was loaded", "INFO"),
        ("connected to the database", "INFO"),
    ],
)  # fmt: skip
def test_lines_that_only_say_what_went_wrong(line, level):
    assert infer_level(line) == level


def test_the_doctor_finds_what_is_wrong(env, tmp_path):
    well = json.loads(loglens(env, "doctor", "--json").stdout)
    assert well["well"] and {c["check"] for c in well["checks"]} >= {"Encryption", "git", "Docker"}
    assert next(c for c in well["checks"] if c["check"] == "Finding problems")["state"] == "good"
    (tmp_path / "state" / "key").write_bytes(b"junk")
    ill = loglens(env, "doctor")
    assert ill.returncode == 1
    said = " ".join(ill.stdout.split())  # a long path moves the ends of the lines
    assert "vault purge" in said and "Something is wrong" in said
