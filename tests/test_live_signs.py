"""Live detection: early signs, what is usual, trained models that change while it runs."""

from __future__ import annotations

import json
import random
import re
import subprocess
import sys
import threading
import time

import pytest
from typer.testing import CliRunner

from loglens.application import models, usual
from loglens.application.collector import Collector
from loglens.application.helper import Helper, Looker
from loglens.application.live import LiveDetector
from loglens.application.models import Follower, Registry
from loglens.application.stream import StreamWatch
from loglens.detection.judge import Judge, sort_of
from loglens.detection.log_model import LogModel
from loglens.detection.normal import Normal, compare
from loglens.detection.parser import StreamParser
from loglens.detection.spans import Spans, duration_of
from loglens.domain.errors import LogLensError
from loglens.domain.models import LogEntry
from loglens.domain.scoring import has_failure, tells_of_none
from loglens.infrastructure.metrics_store import MetricsStore
from loglens.interface.cli import app

posix = pytest.mark.skipif(sys.platform == "win32", reason="there the command is PowerShell")


@pytest.fixture(autouse=True)
def own_home(tmp_path, monkeypatch):
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "state"))


class Clock:
    now = 1_000_000.0

    def __call__(self) -> float:
        return self.now


class Program:
    """A web program with its usual lines, in its own time."""

    def __init__(self, **more):
        self.clock, self.r, self.told = Clock(), random.Random(7), []
        self.watch = LiveDetector(clock=self.clock, **more)

    def run(self, minutes: float, *extra, slow: float = 1.0, worker: bool = True, web: int = 20):
        """``extra``: (level, text, how many in a minute)."""
        told = []
        for _ in range(int(minutes)):
            lines = [("INFO", f"GET /cart 200 in {self.r.randint(20, 40) * slow:.0f} ms") for _ in range(web)]  # fmt: skip
            lines += [("INFO", f"job {self.r.randint(1, 10**6)} done")] * (3 if worker else 0)
            for level, text, n in extra:
                lines += [(level, text)] * n
            self.r.shuffle(lines)
            for level, text in lines:
                self.clock.now += 60 / max(1, len(lines))
                told += self.watch.feed_entry(LogEntry("", level, "shop", text, text))
            if not lines:
                self.clock.now += 60
                told += self.watch.idle()
        self.told += told
        return told


def sorts(told) -> list[str]:
    return [sort_of(a.reasons) for a in told]


# -- early signs ---------------------------------------------------------------------


def test_a_healthy_program_is_quiet():
    assert Program().run(180) == []


def test_a_new_error_is_told_at_once_and_only_once():
    p = Program()
    p.run(30)
    told = p.run(4, ("ERROR", "payment failed for order 77", 5))
    assert sorts(told) == ["new"] and "payment failed" in told[0].message


def test_a_failure_in_a_harmless_line_is_told():
    p = Program()
    p.run(30)
    assert sorts(p.run(1, ("INFO", "could not send mail to customer 12", 1))) == ["new"]
    assert p.run(1, ("INFO", "sync finished, 0 failed", 1), ("INFO", "timeout=30 is set", 1)) == []


def test_slower_steps_are_told():
    p = Program()
    p.run(30)
    told = p.run(5, slow=3)
    assert sorts(told) == ["slower"] and "usually" in told[0].reasons[0]


def test_a_line_that_stops_is_told_and_so_is_silence():
    p = Program()
    p.run(60)
    told = p.run(15, worker=False)
    assert sorts(told) == ["stopped"] and "job" in told[0].message
    told = p.run(12, worker=False, web=0)
    assert [a.message for a in told] == ["No lines received during the current gap"]


def test_a_line_that_only_changed_its_words_did_not_stop():
    p = Program()
    p.run(60)
    assert p.run(15, ("INFO", "job 7 completed, done", 3), worker=False) == []


def test_a_known_error_that_comes_far_more_often_is_told():
    p = Program()
    for _ in range(12):
        p.run(19)
        p.run(1, ("ERROR", "gateway timed out", 1))
    p.told.clear()
    assert "more" in sorts(p.run(12, ("ERROR", "gateway timed out", 5)))


def test_more_traffic_brings_more_errors_and_that_is_no_news():
    p = Program()
    for _ in range(60):
        p.run(4)
        p.run(1, ("WARN", "retrying request", 1))
    assert "more" not in sorts(p.run(10, ("WARN", "retrying request", 2), web=200))


def test_names_do_not_make_new_problems():
    p = Program()
    p.run(10)
    names = ["anna", "ben", "carla", "dev", "emil", "fritz"]
    told = p.run(1, *[("ERROR", f"Failed password for invalid user {n} from 10.0.0.1", 1) for n in names])  # fmt: skip
    assert len(told) == 1
    told = p.run(1, ("ERROR", "could not charge the card: declined", 1), ("ERROR", "could not charge the card: expired", 1))  # fmt: skip
    assert len(told) == 2


def test_sessions_that_go_another_way():
    clock = Clock()
    watch, told = LiveDetector(clock=clock), []
    for i in range(600):
        clock.now += 1
        steps = ["order received", "payment captured", "order shipped"]
        if i in (400, 450):
            steps = ["order received", "order shipped", "customer written to by hand"]
        for s in steps:
            told += watch.feed_entry(LogEntry("", "INFO", "shop", f"{s} request_id=ab{i:06d}f", ""))
    told += watch.flush()
    assert sorts(told)[0] == "session" and len(told) <= 3
    assert {k for k, s in watch.judge.sessions.open.items() if s.told} == {"ab000400f", "ab000450f"}


def test_one_line_for_each_id_is_not_a_session():
    p = Program()
    watch = p.watch.judge.sessions
    for i in range(5_000):
        p.clock.now += 0.1
        assert p.watch.feed_entry(LogEntry("", "INFO", "a", f"GET / request_id=ab{i:06d}f", "")) == []  # fmt: skip
    assert not watch.useful


@pytest.mark.parametrize(
    ("text", "seconds"),
    [("done in 120 ms", 0.12), ("took 3s", 3), ("latency_ms=45", 0.045), ("5 min left", 300),
     ("12 items", None), ("v1.2s3", None)],
)  # fmt: skip
def test_durations(text, seconds):
    assert duration_of(text) == pytest.approx(seconds) if seconds else duration_of(text) is None


def test_a_quarter_that_is_slow_is_seen():
    s, r = Spans(), random.Random(1)
    for _ in range(1_000):
        assert s.add(r.uniform(0.02, 0.05)) is None
    assert any(s.add(r.uniform(1, 2) if i % 3 == 0 else r.uniform(0.02, 0.05)) for i in range(80))


def test_words_of_failure():
    assert has_failure("ddr: excessive soft failures, consider replacing the card")
    assert tells_of_none("12 passed, 0 failed") and tells_of_none("errors=0")
    assert not tells_of_none("0 warnings, 3 failed") and not tells_of_none("disk failure")


# -- what is usual ------------------------------------------------------------------------


def test_what_is_usual_is_kept_encrypted(tmp_path):
    p = Program()
    p.run(60, ("ERROR", "gateway timed out", 1))
    usual.save(p.watch.normal("good"), "good")
    path = usual.folder() / "named" / "good.usual"
    assert b"gateway" not in path.read_bytes()
    assert usual.names() == ["good"]
    kept = usual.load("good")
    assert kept.name == "good" and kept.lines == p.watch.total
    with pytest.raises(LogLensError, match="Known: good"):
        usual.load("bad")
    with pytest.raises(LogLensError):
        usual.save(kept, "../x")


def test_a_worse_version_is_seen_against_the_one_before():
    before = Program()
    before.run(60, ("ERROR", "gateway timed out", 1), ("INFO", "receipt sent", 2))
    kept = Normal.from_dict(json.loads(json.dumps(before.watch.normal("good").to_dict())), "good")

    same = Program()
    same.watch.compare_with(kept)
    assert same.run(30, ("ERROR", "gateway timed out", 1), ("INFO", "receipt sent", 2)) == []
    assert compare(same.watch.judge) == []

    now = Program()
    now.watch.compare_with(kept)
    told = now.run(30, ("ERROR", "gateway timed out", 1), ("ERROR", "total is undefined", 1), slow=2)  # fmt: skip
    assert told[0].reasons == ["new: not in good"]
    found = {c.what: c.text for c in compare(now.watch.judge)}
    assert found["new"] == "total is undefined"
    assert found["missing"] == "receipt sent"
    assert "GET /cart" in found["slower"]

    better = Program()
    better.watch.compare_with(kept)
    assert better.run(30, ("INFO", "receipt sent", 2)) == []
    assert [(c.what, c.bad) for c in compare(better.watch.judge)] == [("gone", False)]


def test_a_restart_forgets_nothing():
    clock, text = Clock(), b"ERROR shop gateway timed out\n"
    first = StreamWatch(clock)
    lines = b"".join(b"INFO shop order %d paid\n" % i for i in range(50))
    assert len(first.feed(lines + text)) == 1
    for _ in range(40):
        clock.now += 60
        first.feed(lines)
    kept = Normal.from_dict(json.loads(json.dumps(first.normal("shop").to_dict())))
    again = StreamWatch(clock, normal=kept)
    assert again.feed(lines + text) == []
    assert [sort_of(a.reasons) for a in again.feed(b"ERROR shop disk is full\n")] == ["new"]
    clock.now += 400
    assert "stopped" in [sort_of(a.reasons) for a in again.idle()]  # silence is known at once


def test_damaged_and_foreign_data_is_learned_again(tmp_path):
    p = Program()
    p.run(5)
    usual.remember(p.watch.normal(), "a/b")
    usual.remember(p.watch.normal(), "a_b")
    paths = list((usual.folder() / "apps").glob("*"))
    assert len(paths) == 2 and usual.recall("a/b").lines == p.watch.total
    for path in paths:
        path.write_bytes(path.read_bytes()[:-5])
    assert usual.recall("a/b") is None and usual.recall("never seen") is None
    for broken in ({}, {"version": 1}, {"version": 99}, {**p.watch.normal().to_dict(), "kinds": {"x": {"level": 3}}}):  # fmt: skip
        with pytest.raises((ValueError, KeyError)):
            Normal.from_dict(broken)


def watch(*args):
    result = CliRunner().invoke(app, ["watch", *args])
    return result.exit_code, re.sub(r"\x1b\[[\d;]*m", "", result.output)


@pytest.fixture
def logs(tmp_path):
    def write(name, bug):
        r = random.Random(name)
        path = tmp_path / name
        rows = []
        for i in range(1_200):
            s = f"2026-12-01 10:{i // 60 % 60:02d}:{i % 60:02d}"
            rows.append(f"{s} INFO api order {i} done in {r.randint(20, 40) * (3 if bug else 1)} ms")  # fmt: skip
            if bug and i % 50 == 40:
                rows.append(f"{s} ERROR api TypeError: total is undefined in order {i}")
        path.write_text("\n".join(rows) + "\n")
        code = f"print(open({str(path)!r}).read())"
        script = tmp_path / f"{name}.py"
        script.write_text(code)
        return f'"{sys.executable}" "{script}"'

    return write


@posix
def test_watch_compares_versions(logs):
    code, said = watch(logs("old", False), "--save-as", "good", "--fail")
    assert code == 0 and "Kept as good" in said
    code, said = watch(logs("same", False), "--compare", "good", "--fail")
    assert code == 0 and "No worse than good" in said
    code, said = watch(logs("new", True), "--compare", "good", "--fail", "--save-as", "good")
    assert code == 1 and "Worse than good" in said and "Not kept" in said
    assert "TypeError" in said and "slower" in said
    code, said = watch(logs("new", True), "--compare", "good")
    assert code == 0  # only --fail makes it an error


def test_watch_says_what_is_wrong_with_its_options(logs):
    assert watch(logs("a", False), "--compare", "nothing")[0] != 0
    assert "loglens models list" in watch(logs("a", False), "--model", "nothing")[1]
    assert watch(logs("a", False), "--for", "soon")[0] == 2


@posix
def test_watch_ends_after_the_given_time():
    began = time.monotonic()
    code, said = watch(f"\"{sys.executable}\" -c \"import time; print('INFO up', flush=True); time.sleep(60)\"", "--for", "2s")  # fmt: skip
    assert code == 0 and time.monotonic() - began < 30 and "1 line," in said


# -- trained models ---------------------------------------------------------------------------


def lines_of(n: int, odd: str = "asked twice", every: int = 40):
    out = []
    for i in range(n):
        bad = i % every == 7
        text = f"customer {i} {odd} for order {i}" if bad else f"order {i} paid by customer {i}"
        out.append((LogEntry("", "INFO", "shop", text, f"INFO shop {text}"), bad))
    return out


def train(name: str, odd: str = "asked twice", force: bool = True):
    data = lines_of(1_200, odd)
    entries, y = [e for e, _b in data], [b for _e, b in data]
    return Registry().add(name, LogModel.train(entries, y), force=force)


def feed(detector, odd="asked twice", n=200):
    return [a for e, _b in lines_of(n, odd) for a in detector.feed_entry(e)] + detector.flush()


def test_a_trained_model_tells_what_the_rules_can_not_know():
    train("shop")
    assert feed(LiveDetector()) == []
    told = feed(LiveDetector(model="shop"))
    assert sorts(told) == ["model"] and "asked twice" in told[0].message
    assert sorts(feed(LiveDetector(model=models.find("shop")))) == ["model"]
    with pytest.raises(FileNotFoundError):
        LiveDetector(model="nothing")


def test_a_model_silences_an_error_that_is_normal_here_but_not_a_new_one():
    data = lines_of(600)
    for i in range(0, 600, 20):
        data.append((LogEntry("", "ERROR", "shop", f"cache miss {i} failed", ""), False))
    random.Random(1).shuffle(data)
    model = LogModel.train([e for e, _b in data], [b for _e, b in data])
    detector = LiveDetector(model=model)
    for _ in range(3):
        assert detector.feed_entry(LogEntry("", "ERROR", "shop", "cache miss 7 failed", "")) == []
    assert len(detector.feed_entry(LogEntry("", "ERROR", "shop", "disk is full", ""))) == 1


def test_versions_change_without_a_restart():
    train("shop")
    follow = Follower(["shop"], every=0)
    assert follow.get("web").info.lines == 1_200
    first = follow.get("web")
    assert follow.get("web") is first and len(follow.notes) == 1
    train("shop", "was billed twice")
    second = follow.get("web")
    assert second is not first and "version 2" in follow.notes[-1]
    Registry().rollback("shop")
    assert follow.get("web") is not second and "version 1" in follow.notes[-1]


def test_a_model_that_can_not_be_read_changes_nothing():
    train("shop")
    follow = Follower(["shop"], every=0)
    first = follow.get("web")
    done = train("shop")
    path = Registry().path("shop", done.version)
    path.write_bytes(b"broken")
    assert follow.get("web") is first and "stays" in follow.notes[-1]
    n = len(follow.notes)
    assert follow.get("web") is first and len(follow.notes) == n  # said once


def test_each_program_has_its_own_model():
    train("web")
    train("shop", "was billed twice")
    train("extra")
    follow = Follower(["pay=shop"], every=0)
    assert [follow.name_for(a) for a in ("pay", "web", "other", "../x")] == ["shop", "web", "", ""]
    assert Follower(["pay=shop"], by_name=False).name_for("web") == ""
    assert Follower(["extra", "pay=shop"]).name_for("web") == "extra"
    with pytest.raises(FileNotFoundError):
        Follower(["pay=nothing"]).check()


def test_a_bad_model_is_not_taken_by_name_alone():
    done = train("shop")
    done.model.info.f1, done.model.info.before = 0.2, 0.6
    Registry().add("shop", done.model, force=True)
    follow = Follower(every=0)
    assert follow.get("shop") is None and "worse" in follow.notes[0]
    assert Follower(["shop=shop"], every=0).get("shop") is not None


def test_a_model_that_has_become_too_old_is_noticed():
    train("shop")
    looker = Looker(["shop"])
    looker.look("web", b"\n".join(b"INFO shop delivery %d on its way" % i for i in range(2_000)))
    looker.idle()
    assert looker.strange()["web"] == 1.0
    notes = looker.take_notes()
    assert any("never saw" in n for n in notes)
    looker.idle()
    assert not looker.take_notes()  # once a day


def test_the_second_process_knows_models_and_what_was_usual():
    train("shop")
    text = b"\n".join(e.raw.encode() for e, _b in lines_of(400))
    helper = Helper(models=["shop"], by_name=False, remember=True)
    try:
        found = helper.look("web", text + b"\nERROR shop gateway timed out")[1]
        assert sorted(sort_of(a.reasons) for a in found) == ["model", "new"]
        assert "version 1" in helper.take_notes()[0] and helper.take_notes() == []
        assert helper.idle() == ({}, {"web": 0.0})
    finally:
        helper.close()
    helper = Helper(remember=True)
    try:
        assert helper.look("web", b"ERROR shop gateway timed out")[1] == []
    finally:
        helper.close()


def test_the_server_counts_why_and_remembers(tmp_path):
    def run(*blobs):
        told, stop = [], threading.Event()
        c = Collector(MetricsStore(tmp_path / "m.db"), on_anomaly=lambda n, a: told.append(a), remember=True)  # fmt: skip
        t = threading.Thread(target=c.work, args=(stop, False))
        t.start()
        for b in blobs:
            c.lines("shop", b.split(b"\n"), [time.time()] * (b.count(b"\n") + 1))
        stop.set()
        t.join(30)
        return told, c.app("shop")[1].text()

    text = b"\n".join(b"INFO shop order %d paid" % i for i in range(100)) + b"\nERROR shop db is down"  # fmt: skip
    told, page = run(text)
    assert len(told) == 1 and 'why="new"' in page
    assert run(text)[0] == []


def test_the_judge_reads_the_first_lines_again():
    told, d = [], LiveDetector()
    for i in range(80):
        level, text = ("ERROR", f"db lost {i}") if i % 9 == 0 else ("INFO", f"order {i} paid")
        told += d.feed(f"2026-12-01 10:00:{i % 60:02d} {level} shop {text}")
    assert len(told) == 1  # not once more when it is clear that "shop" is the program
    assert StreamParser().layout is None


def test_very_many_kinds_do_not_fill_the_memory():
    judge = Judge(Clock())
    for i in range(25_000):
        text = "".join(chr(97 + i // 26**k % 26) for k in range(4))
        judge.kind(LogEntry("", "INFO", "a", f"word {text} came", ""))
    assert len(judge.kinds) <= 20_000


def test_serve_refuses_a_model_that_is_not_there():
    done = subprocess.run(
        [sys.executable, "-m", "loglens.interface.cli", "serve", "--model", "nothing", "--port", "0"],
        capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
    )  # fmt: skip
    assert done.returncode == 2 and "nothing" in done.stdout + done.stderr


CRASH = ("disk controller lost", "cannot write the journal", "shutting down the shard")


def crashes(at: list[int], words=CRASH, minutes: int = 200) -> list[tuple[float, str]]:
    rows = [
        (m * 60.0 + s, f"INFO [db] saved row {m}{s}") for m in range(minutes) for s in (5, 25, 45)
    ]
    for m in at:
        rows += [(m * 60 + 30 + i / 10, f"ERROR [db] {w}") for i, w in enumerate(words * 5)]
    return sorted(rows)


def replayed(rows):
    clock = [rows[0][0]]
    watch = LiveDetector(clock=lambda: clock[0], taught=None)
    out = []
    for t, line in rows:
        while clock[0] + 30 < t:
            clock[0] += 30
            out += watch.idle()
        clock[0] = t
        level, _, text = line.partition(" [db] ")
        out += watch.feed_entry(LogEntry("", level, "db", text, text))
    return out


def test_a_crash_that_comes_again_is_one_alert_that_names_all_of_it():
    told = [a for a in replayed(crashes([60, 90])) if a.level == "ERROR"]
    first = [a.message for a in told[:3]]
    assert sorted(first) == sorted(CRASH)  # all of it is new: people should know each part
    assert len(told) == 4, [(a.message, a.reasons) for a in told]
    why = " ".join(told[3].reasons)
    assert "it came together with" in why
    assert all(w in why or w == told[3].message for w in CRASH)


def test_a_part_of_it_that_comes_alone_is_told():
    rows = sorted(crashes([60]) + [(6_000 + i, f"ERROR [db] {CRASH[2]}") for i in range(8)])
    told = [a.message for a in replayed(rows) if a.level == "ERROR"]
    assert told[3:] == [CRASH[2]]


def test_silence_is_told_early_when_there_never_was_a_pause():
    def minutes_until_told(rows):
        end = rows[-1][0]
        clock = [0.0]
        watch = LiveDetector(clock=lambda: clock[0], taught=None)
        for t, line in rows:
            clock[0] = t
            watch.feed(line)
        while clock[0] < end + 1_200:
            clock[0] += 10
            if any("No lines received" in a.message for a in watch.idle()):
                return (clock[0] - end) / 60
        return None

    steady = [(t * 5.0, f"INFO [api] request {t} done") for t in range(180 * 12)]
    assert minutes_until_told(steady) <= 2.7
    pauses = [r for r in steady if not 3_000 <= r[0] < 3_200]  # it once was silent for 200 seconds
    assert 4.3 <= minutes_until_told(pauses) <= 5.0
