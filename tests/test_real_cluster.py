"""What a real Kubernetes with broken programs showed: programs that were killed, one failure
told in many words, alerts that come back as log lines, folders that nobody may write to."""

from __future__ import annotations

import errno
import io
import json
import os
import sqlite3
import threading
import time

import pytest
from typer.testing import CliRunner

from loglens import _vault
from loglens.application.followers import DockerFollower, FileFollower, Places
from loglens.application.stream import StreamWatch
from loglens.infrastructure.metrics_store import MetricsStore
from loglens.interface import cli
from loglens.interface.report import essence


def _pod(tmp_path, monkeypatch):
    pods = tmp_path / "pods"
    folder = pods / "shop_worker-7d4b9_1a2b" / "worker"
    folder.mkdir(parents=True)
    follower = FileFollower([f"{pods}/*/*/*.log"], Places(tmp_path / "p.json"))
    got: list[tuple[str, bytes]] = []
    return folder, follower, got, lambda app, lines, _t: got.extend((app, x) for x in lines)


def _poll(follower, sink) -> None:
    follower._next_look = 0.0
    follower.poll(sink)


def test_a_container_that_was_killed_is_told(tmp_path, monkeypatch) -> None:
    folder, follower, got, sink = _pod(tmp_path, monkeypatch)
    (folder / "0.log").write_text("job 1 done\n")
    _poll(follower, sink)
    (folder / "0.log").open("a").write("job 2 begins\n")
    _poll(follower, sink)
    (folder / "1.log").write_text("worker starts\n")

    def away(app, lines, times):
        raise ConnectionError

    with pytest.raises(ConnectionError):
        _poll(follower, away)
    _poll(follower, sink)
    _poll(follower, sink)
    said = [x for _app, x in got if b"started again" in x]
    assert said == [b"ERROR container worker of pod worker-7d4b9 ended and was started again, 1 restart so far"]  # fmt: skip
    assert got.index(("shop/worker", said[0])) < got.index(("shop/worker", b"worker starts"))
    for f in follower.files.values():
        f.close()


def test_a_restart_from_before_we_came_is_no_news(tmp_path, monkeypatch) -> None:
    folder, follower, got, sink = _pod(tmp_path, monkeypatch)
    (folder / "3.log").write_text("worker starts\n")
    _poll(follower, sink)
    assert not got
    # But one that happened while LogLens itself was away is.
    (folder / "3.log").open("a").write("job 1 done\n")
    _poll(follower, sink)
    follower.places.save()
    for f in follower.files.values():
        f.close()
    (folder / "4.log").write_text("worker starts\n")
    again = FileFollower([f"{folder.parent.parent}/*/*/*.log"], Places(tmp_path / "p.json"))
    _poll(again, sink)
    assert any(b"4 restarts so far" in x for _a, x in got)
    for f in again.files.values():
        f.close()


@pytest.mark.parametrize(
    ("state", "said"),
    [
        ({"ExitCode": 0}, None),
        ({"ExitCode": 143}, None),
        ({"ExitCode": 137, "OOMKilled": True}, b"ERROR container shop ended, out of memory: Docker killed it"),
        ({"ExitCode": 137}, b"WARN container shop ended, it was killed"),
        ({"ExitCode": 3}, b"ERROR container shop ended, exit code 3"),
    ],
)  # fmt: skip
def test_docker_knows_how_a_container_ended(tmp_path, state, said) -> None:
    class Docker(DockerFollower):
        def containers(self):
            return [{"Id": "c" * 64, "Names": ["/shop"], "Created": time.time()}]

        def _ask(self, path, timeout=10):
            if path.endswith("/json"):
                return io.BytesIO(json.dumps({"Config": {"Tty": True}, "State": {**state, "FinishedAt": "now"}}).encode())  # fmt: skip
            return io.BytesIO(b"2099-01-02T03:04:05.5Z last words\n")

    got: list[bytes] = []
    follower = Docker(Places(tmp_path / "p.json"))
    for _ in range(2):  # the second look at the same end says nothing new
        follower._follow(follower.containers()[0], lambda _n, lines, _t: got.extend(lines), threading.Event())  # fmt: skip
    assert [x for x in got if b"ended" in x] == ([said] if said else [])


class _Clock:
    now = 1_000.0

    def __call__(self) -> float:
        return self.now


def _feed(watch: StreamWatch, clock: _Clock, seconds: int, *lines: str) -> list[str]:
    told = []
    for i in range(seconds):
        clock.now += 1
        text = "\n".join(line.format(i) for line in lines) + "\n"
        told += [a.entry.message for a in watch.feed(text.encode()) if a.entry is not None]
    return told


CALM = '{{"level": "INFO", "logger": "web", "message": "order {} paid"}}'
GONE = '{{"level": "ERROR", "logger": "web", "message": "request failed: connection to server at db port 5432 failed: %s"}}'  # fmt: skip


def test_one_failure_is_one_alert() -> None:
    clock = _Clock()
    watch = StreamWatch(clock, taught=None)
    assert not _feed(watch, clock, 120, CALM, CALM, CALM)
    told = _feed(watch, clock, 6, CALM, GONE % "timeout expired")
    told += _feed(watch, clock, 6, CALM, GONE % "the database system is starting up")
    told += _feed(watch, clock, 3, CALM, GONE % "database shop does not exist")
    told += _feed(watch, clock, 120, CALM)
    assert len(told) == 1 and "timeout expired" in told[0]


def test_other_words_that_go_on_are_told() -> None:
    clock = _Clock()
    watch = StreamWatch(clock, taught=None)
    _feed(watch, clock, 120, CALM, CALM, CALM)
    told = _feed(watch, clock, 5, CALM, GONE % "timeout expired")
    told += _feed(watch, clock, 120, CALM, GONE % "password authentication failed")
    assert "timeout expired" in told[0] and any("password" in t for t in told[1:])


def test_an_alert_that_comes_back_as_a_log_line_is_not_told_again() -> None:
    clock = _Clock()
    watch = StreamWatch(clock, taught=None)
    _feed(watch, clock, 60, "got {} alerts")
    ours = json.dumps({"app": "web", "level": "ERROR", "message": "disk is full", "score": 0.9, "reasons": ["new kind of error"]})  # fmt: skip
    ours = ours.replace("{", "{{").replace("}", "}}")
    assert not _feed(watch, clock, 5, "10:00 " + ours)
    assert _feed(watch, clock, 5, "ERROR disk is full")


def test_a_bracket_is_not_cut_in_two() -> None:
    assert essence("ERROR [api] request 7 failed") == "[api] request 7 failed"


def test_an_error_over_several_lines_is_named_by_its_first(tmp_path) -> None:
    trace = (
        "Traceback (most recent call last):\n  File \"/app/web.py\", line 7, in pay\n    db.run(x)\n"
        "psycopg2.errors.UndefinedColumn: column \"totl\" does not exist\nLINE 1: SELECT totl\n               ^\n"
    )  # fmt: skip
    log = tmp_path / "web.log"
    rows = [json.dumps({"level": "INFO", "message": f"order {i} paid"}) for i in range(300)]
    rows.insert(200, json.dumps({"level": "ERROR", "message": "request failed", "exc_info": trace}))
    log.write_text("\n".join(rows) + "\n")
    out = CliRunner().invoke(cli.app, ["analyze", str(log)]).output
    assert "UndefinedColumn" in out and "failed: ^" not in out


def _nobody_writes(path, *_a, **_k):
    raise PermissionError(errno.EACCES, "Permission denied", str(path))


def test_a_folder_that_nobody_may_write_to(tmp_path, monkeypatch) -> None:
    log = tmp_path / "a.log"
    log.write_text("INFO fine\n" * 50 + "ERROR the disk is full\n")
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "not" / "there"))
    monkeypatch.setattr(os, "makedirs", _nobody_writes)
    with pytest.raises(_vault.FolderError, match="LOGLENS_STATE_DIR"):
        _vault.private_dir(tmp_path / "x")
    out = CliRunner().invoke(cli.app, ["analyze", str(log)])
    assert out.exit_code == 0 and "the disk is full" in out.output


def test_the_metrics_of_all_threads_are_closed(tmp_path) -> None:
    store = MetricsStore(tmp_path / "m.db")
    seen: list[sqlite3.Connection] = []
    done, go = threading.Event(), threading.Event()

    def other() -> None:
        store.append([("jobs", {}, 1.0, 1.0)])
        seen.append(store._db())
        done.set()
        go.wait(20)

    t = threading.Thread(target=other)
    t.start()
    assert done.wait(20)
    store.close()
    with pytest.raises(sqlite3.ProgrammingError):
        seen[0].execute("SELECT 1")
    go.set()
    t.join(20)
    assert store.append([("jobs", {}, 2.0, 1.0)]) == 1  # it opens again when it is needed
    store.close()


def test_letters_that_an_old_code_page_does_not_have() -> None:
    out = io.TextIOWrapper(io.BytesIO(), encoding="cp1252", errors="strict")
    import codecs

    codecs.register_error("loglens", cli._in_plain)
    out.reconfigure(errors="loglens")
    out.write("a → b, 日 ✓ …")
    out.flush()
    assert out.buffer.getvalue().decode("cp1252") == "a -> b, ? ok …"


def test_the_same_accident_again_is_told_again() -> None:
    clock = _Clock()
    watch = StreamWatch(clock, taught=None, app="web")
    _feed(watch, clock, 120, CALM, CALM)
    assert len(_feed(watch, clock, 20, CALM, GONE % "timeout expired")) == 1
    assert not _feed(watch, clock, 150, CALM)
    clock.now += 1
    found = watch.feed(((GONE % "timeout expired").format() + "\n").encode() * 6)
    assert len(found) == 1 and found[0].reasons[0].startswith("back after 3 min")
    assert not _feed(watch, clock, 60, CALM, GONE % "timeout expired")


def test_an_error_that_comes_and_goes_all_day_is_told_a_few_times() -> None:
    clock = _Clock()
    watch = StreamWatch(clock, taught=None, app="web")
    told = []
    for _ in range(20):
        told += _feed(watch, clock, 8, CALM, GONE % "timeout expired")
        told += _feed(watch, clock, 112, CALM)
    assert 2 <= len(told) <= 6


def test_status_500_is_told_with_its_cause_and_not_beside_it() -> None:
    clock = _Clock()
    watch = StreamWatch(clock, taught=None, app="web")
    done = '{{"level": "%s", "logger": "web", "message": "request finished (status %d)"}}'
    _feed(watch, clock, 60, CALM, done % ("INFO", 200))
    failed = done % ("ERROR", 500)
    told = _feed(watch, clock, 30, failed, GONE % "timeout expired")
    assert len(told) == 1 and "timeout" in told[0]
    # Without another line, or when the other one has long ended, it is told itself.
    told = _feed(watch, clock, 120, CALM, failed)
    assert len(told) == 1 and "status 500" in told[0]
    clock.now += 1_000
    alone = StreamWatch(clock, taught=None, app="shop")
    _feed(alone, clock, 60, CALM, done % ("INFO", 200))
    assert len(_feed(alone, clock, 10, CALM, failed)) == 1


def test_a_normal_end_is_no_failure() -> None:
    clock = _Clock()
    watch = StreamWatch(clock, taught=None, app="web")
    _feed(watch, clock, 300, CALM)
    assert not _feed(
        watch, clock, 1, "[2026-12-25 01:59:56 +0000] [1] [INFO] Shutting down: Master"
    )
    assert _feed(watch, clock, 5, "INFO the payment server is down")


PG = "2026-12-25 02:14:57.213 UTC [51] "


@pytest.mark.parametrize(
    ("line", "level", "service", "message"),
    [
        (PG + "PANIC:  could not write: No space left on device", "CRITICAL", "postgres", "could not write: No space left on device"),
        (PG + "LOG:  checkpoint starting: time", "INFO", "postgres", "checkpoint starting: time"),
        (PG + "shop@orders ERROR:  deadlock detected", "ERROR", "postgres", "deadlock detected"),
        ("2026-12-25 02:14:57 UTC:10.0.0.4(5432):shop@orders:[51]:FATAL:  no pg_hba.conf entry", "CRITICAL", "postgres", "no pg_hba.conf entry"),
        (PG + "STATEMENT:  select error from items", "DEBUG", "postgres", "select error from items"),
        ('W1225 02:14:57.213456       1 warnings.go:70] v1 Endpoints is old', "WARN", "warnings", "v1 Endpoints is old"),
        ('F1225 02:14:57.213456       1 cmd/main.go:70] cannot start', "CRITICAL", "cmd/main", "cannot start"),
        ("2026-12-25 02:14:57 10.0.0.1 GET /shop - 443 - 10.0.0.9 Mozilla 500 0 0 31", "ERROR", "iis", "GET /shop 500"),
        ("[02:14:57 WRN] slow query", "WARN", "unknown", "[02:14:57 WRN] slow query"),
    ],
)  # fmt: skip
def test_lines_of_common_servers(line, level, service, message) -> None:
    from loglens.detection.parser import detect_format, parse_line
    from loglens.infrastructure.log_block import LEVELS, level_of

    e = parse_line(line, detect_format(line))
    assert (e.level, e.service, e.message) == (level, service, message)
    if level == "WARN" and line[0] == "W":
        assert LEVELS[level_of(line.encode())] == "warn"


def test_what_postgres_adds_belongs_to_the_error(tmp_path) -> None:
    log = tmp_path / "pg.log"
    log.write_text(
        "".join(f"{PG}LOG:  checkpoint complete: wrote {i} buffers\n" for i in range(200))
        + f"{PG}ERROR:  duplicate key value violates unique constraint\n"
        + f"{PG}DETAIL:  Key (id)=(1) already exists.\n{PG}STATEMENT:  insert into failed values(1)\n"
    )
    out = CliRunner().invoke(cli.app, ["analyze", str(log)]).output
    assert "1 problem" in out and "duplicate key" in out
