"""`loglens live` and `loglens load`: an application while somebody works on it."""

import http.server
import json
import os
import socket
import subprocess
import sys
import threading
import time

import pytest

from loglens.application import containers as c
from loglens.application import load_check
from loglens.application.live_app import Check, LiveApp, no_docker

CLI = [sys.executable, "-m", "loglens.interface.cli"]


@pytest.fixture
def env(tmp_path):
    state = tmp_path / "state"
    return {**os.environ, "HOME": str(tmp_path), "LOGLENS_STATE_DIR": str(state), "LOGLENS_DAEMON": "0", "NO_COLOR": "1", "COLUMNS": "200", "DOCKER_HOST": "unix:///nowhere.sock"}  # fmt: skip


class Site(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    wbufsize = -1
    disable_nagle_algorithm = True

    def do_GET(self):
        what = self.path.strip("/")
        if what == "gone":
            self.close_connection = True
            return
        time.sleep(0.3 if what == "slow" else 0.001)
        body = b"x" * 100
        self.send_response(500 if what == "bad" else 200)
        if what == "chunks":
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self.wfile.write(b"32\r\n" + body[:50] + b"\r\n32\r\n" + body[50:] + b"\r\n0\r\n\r\n")
            return
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET

    def log_message(self, *args):
        pass


@pytest.fixture
def site():
    class Server(http.server.ThreadingHTTPServer):
        request_queue_size = 128

        def handle_error(self, request, client_address):
            pass

    server = Server(("127.0.0.1", 0), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


# -- what changed, and what came after it ------------------------------------- #


def live():
    now, told = [1000.0], []
    app = LiveApp(told.append, clock=lambda: now[0])
    return app, now, told


def problems(told):
    return [e for e in told if e["type"] == "problem"]


def test_a_problem_names_the_change_that_came_before_it():
    app, now, told = live()
    app.lines("shop", ["2026-12-24 10:00:00 INFO served in 3 ms"] * 50)
    app.changed("saved", "/w/cart.py")
    now[0] += 2
    app.changed("restarted", "shop")
    now[0] += 2
    app.lines("shop", ["2026-12-24 10:00:04 ERROR cannot read price of None"] * 3)
    app.tick()
    [p] = problems(told)
    # The restart came later, but because of the saved file.
    assert p["after"] == {"what": "saved", "name": "/w/cart.py", "seconds": 4.0}
    tick = told[-1]["apps"][0]
    assert (tick["lines"], tick["errors"]) == (53, 3)


def test_the_whole_sentence_is_told():
    app, _, told = live()
    app.lines(
        "shop",
        ["2026-12-24 10:00:00 INFO served in 3 ms"] * 20
        + ["2026-12-24 10:00:01 ERROR disk is full"],
    )
    app.tick()
    assert problems(told)[0]["text"] == "disk is full"


def test_a_container_that_just_started_did_not_end_because_of_a_saved_file():
    app, now, _ = live()
    app.changed("started", "mail")
    now[0] += 1
    app.changed("saved", "/w/prices.py")
    now[0] += 5
    app.changed("ended", "mail")
    assert app._before("mail", box=True) == {"what": "started", "name": "mail", "seconds": 6.0}
    assert app._before("db", box=True)["what"] == "saved"


def test_no_change_is_blamed_for_what_comes_much_later():
    app, now, told = live()
    app.changed("saved", "/w/cart.py")
    now[0] += 600
    app.lines("shop", ["2026-12-24 10:00:04 ERROR cannot read price of None"])
    app.tick()
    assert problems(told)[0]["after"] is None


def test_the_line_of_a_traceback_comes_with_the_problem():
    app, _, told = live()
    app.lines("shop", [
        "2026-12-24 10:00:04 ERROR request failed", "Traceback (most recent call last):",
        '  File "/w/cart.py", line 8, in total', "    x[1]", "KeyError: 1",
    ])  # fmt: skip
    app.tick()
    [p] = problems(told)
    assert p["places"] == [{"file": "/w/cart.py", "line": 8}]
    assert p["text"].endswith("KeyError: 1") and "Traceback" in p["detail"]


def test_a_flood_of_lines_does_not_stop_the_rest():
    app, _, told = live()
    began = time.monotonic()
    app.lines("noisy", [f"INFO {i} {i * 7919} {'x' * 200}" for i in range(200_000)])
    app.tick()
    assert time.monotonic() - began < 5
    tick = told[-1]["apps"][0]
    assert tick["lines"] == 200_000
    assert [len(e["lines"]) for e in told if e["type"] == "lines"] == [100]


# -- containers --------------------------------------------------------------- #


def box(**state):
    host = {"Memory": state.pop("memory", 0)}
    count = state.pop("restarts", 0)
    return {"State": {"Status": "exited", **state}, "HostConfig": host, "RestartCount": count}


@pytest.mark.parametrize(
    "info, words",
    [
        (box(OOMKilled=True, ExitCode=137, memory=512 << 20), "more memory than its limit of 512 MB"),
        (box(ExitCode=127), "ended with code 127"),
        (box(ExitCode=137), "Killed from outside"),
        (box(Status="created", ExitCode=127, Error="x runc create failed: no such file"), "could not be started: no such file"),
        (box(Status="restarting", ExitCode=1, restarts=7), "over and over (7 times"),
        (box(Status="running", Health={"Status": "unhealthy", "Log": [{"ExitCode": 1, "Output": "a\nrefused\n"}]}), "health check fails: refused"),
        (box(ExitCode=0), ""),
        (box(ExitCode=143), ""),
        (box(Status="running"), ""),
    ],
)  # fmt: skip
def test_why_a_container_ended(info, words):
    problem, advice = c.why(info)
    assert words in problem if words else problem == ""
    assert bool(problem) == bool(advice)


class FakeDocker:
    """Answers as Docker does."""

    def __init__(self):
        self.state, self.cpu = "running", 0

    def _ask(self, path, timeout=10):
        if path.startswith("/containers/json"):
            data = [{"Id": "a" * 64, "Names": ["/web"], "State": self.state, "Status": "x", "Image": "shop:1", "Ports": [{"PublicPort": 80}], "Labels": {}}]  # fmt: skip
        elif path.endswith("one-shot=true"):
            self.cpu += 50
            data = {"cpu_stats": {"cpu_usage": {"total_usage": self.cpu}, "system_cpu_usage": self.cpu * 4, "online_cpus": 2},
                    "memory_stats": {"usage": 95 << 20, "limit": 100 << 20, "stats": {"inactive_file": 0}}}  # fmt: skip
        elif "/logs" in path:
            raise OSError("gone")
        else:
            data = box(Status=self.state, ExitCode=0 if self.state == "running" else 1, memory=100 << 20)  # fmt: skip
        return type("Answer", (), {"read": lambda _s, _n=0: json.dumps(data).encode()})()

    def name_of(self, container):
        return "web"


def test_containers_are_watched(monkeypatch):
    look = c.Containers()
    look.docker = fake = FakeDocker()
    app, _, told = live()
    app.look_at_containers(look)
    app.look_at_containers(look)
    [one] = told[-1]["containers"]
    assert one["cpu"] == 50.0 and one["ports"] == [80]
    assert "95% of its memory limit" in one["problem"]
    fake.state = "exited"
    app.look_at_containers(look)
    assert [e["what"] for e in told if e["type"] == "change"] == ["ended"]
    assert "ended with code 1" in problems(told)[-1]["text"]


def test_without_docker_there_is_a_reason():
    app, _, told = live()
    look = c.Containers("unix:///nowhere.sock")
    app.look_at_containers(look)
    app.look_at_containers(look)
    assert [(e["type"], e["available"]) for e in told] == [("containers", False)]
    assert no_docker(PermissionError(13, "x")).startswith("You may not talk to Docker")


# -- web addresses ------------------------------------------------------------ #


def test_an_address_that_fails_and_one_that_gets_slow(site):
    check = Check(f"{site}/")
    for _ in range(6):
        check.run()
    assert check.state == "ok"
    check.address = f"{site}/slow"
    check.run()
    assert check.state == "slow" and "usual is" in check.said
    check.address = f"{site}/bad"
    check.run()
    assert (check.state, check.code) == ("down", 500)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        check.address = f"http://127.0.0.1:{s.getsockname()[1]}/"
        check.run()
    assert check.state == "down" and "does not answer" in check.said


# -- the command -------------------------------------------------------------- #


def test_live_starts_the_program_and_stops_it(tmp_path, env):
    (tmp_path / "logs").mkdir()
    log = tmp_path / "logs" / "worker.log"
    log.write_text("2026-12-24 10:00:00 INFO old line\n")
    (tmp_path / "web.py").write_text(
        "import os, time, logging\nprint('pid', os.getpid(), flush=True)\ntime.sleep(3)\n"
        "try:\n    {}['user_id']\nexcept KeyError:\n    logging.exception('no user')\ntime.sleep(60)\n"
    )
    p = subprocess.Popen([*CLI, "live", "--json", f'"{sys.executable}" web.py'], cwd=tmp_path, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)  # fmt: skip
    got = []

    def until(fits):
        end = time.monotonic() + 40
        while time.monotonic() < end:
            got.append(json.loads(p.stdout.readline()))
            if fits(got[-1]):
                return got[-1]
        raise AssertionError(got[-5:])

    pid = until(lambda e: e["type"] == "lines" and "pid" in e["lines"][0])["lines"][0].split()[1]
    p.stdin.write(json.dumps({"do": "saved", "file": str(tmp_path / "web.py")}) + "\nnot json\n")
    p.stdin.flush()
    error = until(lambda e: e["type"] == "error")
    assert error["found"]["error"] == "KeyError: 'user_id'"
    assert error["found"]["broke"]["line"] == 5
    assert error["after"]["what"] == "saved"
    with log.open("a") as f:
        f.write("2026-12-24 10:00:09 ERROR worker cannot reach redis\n")
    problem = until(lambda e: e["type"] == "problem" and e["app"] == "worker")
    assert "redis" in problem["text"]
    p.stdin.close()  # the editor is gone: so are the program and all it started
    assert p.wait(20) == 0
    if os.name == "posix":
        end = time.monotonic() + 10
        with pytest.raises(ProcessLookupError):
            while time.monotonic() < end:
                os.kill(int(pid), 0)
                time.sleep(0.1)


# -- how much it takes -------------------------------------------------------- #


def test_load_counts_right(site):
    seconds = []
    got = load_check.run(load_check.Plan(f"{site}/", users=5, seconds=2.2), seconds.append)
    assert got["failed"] == 0 and got["requests"] > 100
    assert got["codes"] == {"200": got["requests"]}
    assert got["received"] == 100 * got["requests"]
    assert 0 < got["p50"] <= got["p95"] <= got["max"]
    assert sum(s["requests"] for s in seconds) <= got["requests"]
    assert len(seconds) >= 2


@pytest.mark.parametrize(
    "path, failed, problem",
    [("bad", 1.0, ""), ("chunks", 0.0, ""), ("gone", 1.0, "connection closed before the answer")],
)
def test_load_on_a_server_with_faults(site, path, failed, problem):
    got = load_check.run(load_check.Plan(f"{site}/{path}", users=2, seconds=0.5))
    assert got["failed_share"] == failed and got["requests"]
    assert (problem in got["problems"]) == bool(problem)


@pytest.mark.parametrize(
    "bad",
    [{"address": "ftp://x/"}, {"address": "http://"}, {"address": "http://x:99999/"}, {"users": 0}, {"users": 10_000}, {"headers": {"X": "a\r\nb"}}, {"method": "GET /x"}],
)  # fmt: skip
def test_what_cannot_be_asked_is_refused(bad):
    with pytest.raises(load_check.LoadError):
        load_check.Plan(**{"address": "http://localhost/", **bad})


def test_no_load_on_the_servers_of_others(monkeypatch, env):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_a: [(0, 0, 0, "", ("93.184.216.34", 0))])
    assert not load_check.is_near("http://example.com/")
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_a: [(0, 0, 0, "", ("10.1.2.3", 0))])
    assert load_check.is_near("http://staging/")
    done = subprocess.run([*CLI, "load", "http://93.184.216.34/", "--for", "1s"], env=env, capture_output=True, text=True, timeout=60)  # fmt: skip
    assert done.returncode == 2 and "not yours is an attack" in " ".join(done.stderr.split())


def test_load_compares_with_the_last_time_and_fails_a_pipeline(site, env):
    def load(*more):
        return subprocess.run([*CLI, "load", f"{site}/", "--for", "1s", "-u", "3", *more], env=env, capture_output=True, text=True, timeout=60)  # fmt: skip

    first = json.loads(load("--json").stdout.splitlines()[-1])
    assert first["ok"] and first["before"] is None
    second = json.loads(load("--json").stdout.splitlines()[-1])
    assert second["before"]["p95"] == first["p95"]
    done = load("--max-p95", "0.001")
    assert done.returncode == 1 and "allowed are 0" in done.stdout
    found = load("--find-limit", "--json", "--max-p95", "0.001")
    assert found.returncode == 1 and json.loads(found.stdout.splitlines()[-1])["best"] is None


def test_docker_on_windows_speaks_through_a_pipe(site, monkeypatch):
    from loglens.application import followers

    port = int(site.rpartition(":")[2])

    def pipe(path, mode, buffering):
        assert path == "\\\\.\\pipe\\docker_engine" and mode == "r+b"
        return socket.create_connection(("127.0.0.1", port)).makefile("rwb", buffering=0)

    monkeypatch.setattr(followers, "open", pipe, raising=False)
    docker = followers.DockerFollower(followers.Places(), "npipe:////./pipe/docker_engine")
    assert docker._ask("/chunks").read() == b"x" * 100
