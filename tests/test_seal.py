"""Sealed runs: what is inside the room, and what is not."""

import json
import os
import subprocess
import sys

import pytest

from loglens.infrastructure import seal

REASON = seal.available()
sealed_only = pytest.mark.skipif(bool(REASON), reason=REASON or "available")


def run(folder, *command, net=False, env=None):
    return subprocess.run(
        seal.wrap(list(command), write=[str(folder)], allow_net=net),
        cwd=folder, capture_output=True, text=True, timeout=60, env=env,
    )  # fmt: skip


@sealed_only
def test_writes_stay_inside(tmp_path):
    inside, outside = tmp_path / "in", tmp_path / "out"
    inside.mkdir()
    outside.mkdir()
    done = run(
        inside,
        "sh",
        "-c",
        f"echo a > ok.txt; echo b > {outside}/no.txt; echo c > /tmp/t && cat /tmp/t",
    )
    assert (inside / "ok.txt").read_text() == "a\n"
    assert not (outside / "no.txt").exists()
    assert done.stdout == "c\n"  # an empty /tmp of its own
    assert not os.path.exists("/tmp/t")


@sealed_only
def test_no_network_but_a_private_localhost(tmp_path):
    code = (
        "import socket\n"
        "try:\n    socket.create_connection(('192.0.2.1', 80), 3); print('out')\n"
        "except OSError: print('blocked')\n"
        "s = socket.create_server(('127.0.0.1', 0))\n"
        "socket.create_connection(s.getsockname(), 3); print('local')\n"
    )
    assert run(tmp_path, sys.executable, "-c", code).stdout.split() == ["blocked", "local"]


@sealed_only
def test_servers_of_the_real_computer_are_out_of_reach(tmp_path):
    import socket

    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
        code = f"import socket; socket.create_connection(('127.0.0.1', {port}), 3)"
        assert run(tmp_path, sys.executable, "-c", code).returncode != 0


@sealed_only
def test_keys_look_empty(tmp_path):
    home, project = tmp_path / "home", tmp_path / "home" / "project"
    (home / ".ssh").mkdir(parents=True)
    project.mkdir()
    (home / ".ssh" / "id_rsa").write_text("PRIVATE")
    (home / ".netrc").write_text("PRIVATE")
    (home / "notes.txt").write_text("fine")
    env = {**os.environ, "HOME": str(home)}
    command = "cat ~/.ssh/id_rsa ~/.netrc ~/notes.txt; ls -A ~/.ssh | wc -l"
    done = subprocess.run(
        seal.wrap(["sh", "-c", command], write=[str(home)]),
        cwd=project, capture_output=True, text=True, timeout=60, env=env,
    )  # fmt: skip
    assert "PRIVATE" not in done.stdout + done.stderr
    assert "fine" in done.stdout
    assert done.stdout.rstrip().endswith("0")


@sealed_only
def test_other_processes_cannot_be_used_to_get_out(tmp_path):
    done = run(
        tmp_path, "sh", "-c", "ls /proc | grep -c '^[0-9]'; cat /proc/1/environ; ls /proc/1/root/"
    )
    assert int(done.stdout.split()[0]) < 8
    assert done.returncode != 0


@sealed_only
def test_nothing_is_planted_for_later(tmp_path):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    (tmp_path / ".envrc").write_text("safe")
    run(
        tmp_path,
        "sh",
        "-c",
        "echo x > .git/hooks/pre-commit; echo x > .envrc; echo x >> .git/config",
    )
    assert not (tmp_path / ".git" / "hooks" / "pre-commit").exists()
    assert (tmp_path / ".envrc").read_text() == "safe"


@sealed_only
def test_mounts_cannot_be_taken_back(tmp_path):
    code = (
        "import ctypes\n"
        "l = ctypes.CDLL(None, use_errno=True)\n"
        "l.unshare(0x10000000 | 0x20000)\n"
        "print(l.umount2(b'/run', 2), l.mount(b'none', b'/', None, 32 | 4096, None))\n"
        "open('/etc/loglens-test', 'w')\n"
    )
    done = run(tmp_path, sys.executable, "-c", code)
    assert done.stdout.split()[0] == "-1"
    assert "Read-only file system" in done.stderr or "Permission denied" in done.stderr


@sealed_only
def test_exit_codes_and_left_over_processes(tmp_path):
    assert run(tmp_path, "sh", "-c", "exit 7").returncode == 7
    assert run(tmp_path, "sh", "-c", "kill -SEGV $$").returncode == 139
    assert run(tmp_path, "no-such-command").returncode == 127
    assert run(tmp_path, "sh", "-c", "sleep 300 & exit 3").returncode == 3


def test_a_room_that_cannot_be_built_runs_nothing(tmp_path):
    if not sys.platform.startswith("linux"):
        pytest.skip("Linux")
    marker = tmp_path / "ran"
    plan = json.dumps({"write": [str(tmp_path)], "net": False, "hide": [], "keep": []})
    code = (
        "import sys, runpy\n"
        f"sys.argv = ['seal', {plan!r}, 'touch', {str(marker)!r}]\n"
        "import loglens.infrastructure.seal as s\n"
        "s._mount = lambda *a, **k: (_ for _ in ()).throw(OSError(1, 'no'))\n"
        "sys.exit(s.main(sys.argv[1:]))\n"
    )
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    assert done.returncode == seal.FAILED
    assert "was not run" in done.stderr
    assert not marker.exists()


def test_secrets_are_taken_out_of_the_environment():
    env = {
        "PATH": "/bin", "LANG": "C", "GITHUB_TOKEN": "x", "AWS_SECRET_ACCESS_KEY": "x",
        "DATABASE_URL": "postgres://me:pw@db/x", "SITE_URL": "https://example.com",
        "SSH_AUTH_SOCK": "/x", "DOCKER_HOST": "unix:///x",
    }  # fmt: skip
    assert set(seal.clean_env(env)) == {"PATH", "LANG", "SITE_URL"}


def test_unavailable_means_not_run(monkeypatch, tmp_path):
    from typer.testing import CliRunner

    from loglens.interface.cli import app

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "s"))
    monkeypatch.setattr(seal, "available", lambda: "No sealing here.")
    result = CliRunner().invoke(app, ["seal", "touch", "ran"])
    assert result.exit_code == 1
    assert "No sealing here" in result.output
    assert not (tmp_path / "ran").exists()


@sealed_only
def test_available_from_a_folder_in_tmp(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    seal.available.cache_clear()
    assert seal.available() == ""
