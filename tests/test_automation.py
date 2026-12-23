"""`flow`, `autopilot`, `fleet` and `cluster` (#12)."""

import json
import os
import sys
import time

import pytest
from typer.testing import CliRunner

from loglens.application import autopilot, fleet
from loglens.application.flow import EXAMPLE, Runner, load_job
from loglens.application.settings import SettingsError
from loglens.interface.cli import app

posix = pytest.mark.skipif(os.name != "posix", reason="uses sh")


@pytest.fixture(autouse=True)
def folder(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("COLUMNS", "200")
    return tmp_path


def loglens(*args):
    return CliRunner().invoke(app, list(args))


def job(folder, text, name="job.toml"):
    (folder / name).write_text(text)
    return Runner(load_job(folder / name))


def step(name, run, more=""):
    return f"[[step]]\nname = {json.dumps(name)}\nrun = {json.dumps(run)}\nwait = 0.01\n{more}\n"


# -- flow --------------------------------------------------------------------------------


@posix
def test_passing_faults_are_tried_again(folder):
    count = "echo x >> n; test $(wc -l < n) -ge 3 || { echo 'HTTP error: 503'; exit 1; }"
    done = job(folder, step("get", count)).run().results["get"]
    assert (done.status, done.tries) == ("done", 3)


@posix
def test_real_errors_are_not(folder):
    done = (
        job(folder, step("bad", "echo x >> n; echo 'ValueError: row 7'; exit 1"))
        .run()
        .results["bad"]
    )
    assert (done.status, done.tries, done.error) == ("failed", 1, "ValueError: row 7")
    assert "real error" in done.reason


@posix
def test_it_gives_up(folder):
    text = step("get", "echo 'connection refused'; exit 1", "retries = 2")
    done = job(folder, text).run().results["get"]
    assert (done.status, done.tries) == ("failed", 3)


@posix
def test_an_approved_repair_runs_once(folder):
    repair = 'repair = [{ match = "No space left", run = "echo r >> repairs; touch ok" }]'
    done = (
        job(folder, step("w", "test -e ok || { echo 'No space left on device'; exit 1; }", repair))
        .run()
        .results["w"]
    )
    assert (done.status, done.repaired) == ("done", "echo r >> repairs; touch ok")
    (folder / "ok").unlink()
    useless = 'repair = [{ match = "No space left", run = "echo r >> tries" }]'
    done = (
        job(folder, step("w", "echo 'No space left on device'; exit 1", useless)).run().results["w"]
    )
    assert done.status == "failed"
    assert (folder / "tries").read_text() == "r\n"


@posix
def test_order_clean_up_and_resume(folder):
    text = (
        step("a", "echo a >> log")
        + step("b", "echo b >> log; test -e ok", 'needs = ["a"]')
        + step("c", "echo c >> log", 'needs = ["b"]')
        + step("z", "echo z >> log", 'needs = ["b"]\nalways = true')
    )
    report = job(folder, text).run()
    assert {n: d.status for n, d in report.results.items()} == {
        "a": "done", "b": "failed", "c": "skipped", "z": "done",
    }  # fmt: skip
    (folder / "ok").touch()
    report = job(folder, text).run(resume=True)
    assert report.ok
    assert report.results["a"].status == "earlier"
    assert (folder / "log").read_text().split() == ["a", "b", "z", "b", "c", "z"] or (
        sorted((folder / "log").read_text().split()) == ["a", "b", "b", "c", "z", "z"]
    )
    changed = text.replace("echo a >> log", "echo A >> log")
    (folder / "ok").unlink()
    job(folder, changed).run()
    (folder / "ok").touch()
    again = job(folder, changed.replace("echo A", "echo AA")).run(resume=True)
    assert again.results["a"].status == "done"  # an edited step runs again


@posix
def test_time_limit_ends_the_whole_step(folder):
    started = time.monotonic()
    done = job(folder, step("hang", "sleep 60 & sleep 60", 'timeout = "1s"')).run().results["hang"]
    assert (done.status, done.code) == ("failed", 124)
    assert "in time" in done.reason
    assert time.monotonic() - started < 15


@posix
def test_steps_run_side_by_side(folder):
    started = time.monotonic()
    assert job(folder, "".join(step(n, "sleep 1") for n in "abcd")).run().ok
    assert time.monotonic() - started < 3.5


@pytest.mark.parametrize(
    ("text", "words"),
    [
        ("", "at least one"),
        ("[[step]]\nname = 'a'\n", "needs run"),
        (step("a", "x", "needs = ['b']"), "unknown b"),
        (step("a", "x", "needs = ['b']") + step("b", "x", "needs = ['a']"), "wait for each other"),
        (step("a", "x") + step("a", "x"), "same name"),
        (step("a", "x", "retrys = 3"), "does not know"),
        (step("a", "x", "timeout = 'soon'"), "not a duration"),
        (step("a", "x", "repair = [{ match = '(', run = 'y' }]"), "not a valid pattern"),
    ],
)
def test_mistakes_in_a_job(folder, text, words):
    (folder / "j.toml").write_text(text)
    with pytest.raises(SettingsError, match=words):
        load_job(folder / "j.toml")
    assert loglens("flow", "j.toml").exit_code == 2


def test_examples_are_valid(folder):
    (folder / "j.toml").write_text(EXAMPLE)
    assert len(load_job("j.toml").steps) == 3
    (folder / "r.toml").write_text(autopilot.EXAMPLE)
    assert len(autopilot.load_rules("r.toml")) == 1


# -- autopilot ------------------------------------------------------------------------------


def rule(**more):
    base = {
        "name": "r",
        "source": "a.log",
        "when": "stuck",
        "do": "act",
        "verify": "ok",
        "pause": 100.0,
    }
    return autopilot.Rule(**{**base, **more})


class World:
    """Commands that only take notes, and a clock that can be turned."""

    def __init__(self, monkeypatch, works=True):
        self.now, self.ran, self.events = 1000.0, [], []

        def run(command, _timeout):
            self.ran.append(command)
            return (0 if command != "ok" or works else 1), "said"

        monkeypatch.setattr(autopilot.Pilot, "_run", staticmethod(run))

    def pilot(self, *rules, live=True):
        return autopilot.Pilot(
            list(rules), live=live, tell=lambda e: self.events.append(e.kind),
            clock=lambda: self.now, sleep=lambda s: setattr(self, "now", self.now + s),
        )  # fmt: skip


def test_nothing_is_done_without_live(monkeypatch):
    world = World(monkeypatch)
    r = rule()
    world.pilot(r, live=False).see(r, "it is stuck")
    assert (world.events, world.ran) == (["would"], [])


def test_acts_checks_and_pauses(monkeypatch):
    world = World(monkeypatch)
    r = rule()
    pilot = world.pilot(r)
    pilot.see(r, "fine")
    pilot.see(r, "stuck")
    pilot.see(r, "stuck")
    world.now += 200
    pilot.see(r, "stuck")
    assert world.events == ["acting", "fixed", "held-back", "acting", "fixed"]
    assert world.ran == ["act", "ok", "act", "ok"]


def test_needs_several_lines_close_together(monkeypatch):
    world = World(monkeypatch)
    r = rule(times=3, within=10.0)
    pilot = world.pilot(r)
    for gap in (0, 6, 6, 6):
        world.now += gap
        pilot.see(r, "stuck")
        if gap != 0 and world.events:
            break
    assert world.events == []
    pilot.see(r, "stuck")
    assert world.events == ["acting", "fixed"]


def test_switches_itself_off_and_stays_off(monkeypatch):
    world = World(monkeypatch, works=False)
    r = rule(rollback="back", pause=0.0)
    world.pilot(r).see(r, "stuck")
    assert world.events == ["acting", "not-fixed", "rolled-back"]
    assert world.ran[-1] == "back"
    later = world.pilot(r)  # a new process
    world.now += 9999
    later.see(r, "stuck")
    assert world.events[-1] == "off"
    later.allow_again("r")
    later.see(r, "stuck")
    assert world.events[-3:] == ["acting", "not-fixed", "rolled-back"]


def test_daily_limit_survives_a_restart(monkeypatch):
    world = World(monkeypatch)
    r = rule(per_day=2, pause=0.0)
    for _ in range(3):
        world.now += 10
        world.pilot(r).see(r, "stuck")
    assert world.events == ["acting", "fixed", "acting", "fixed", "held-back"]
    world.now += 90000
    world.pilot(r).see(r, "stuck")
    assert world.events[-1] == "fixed"


def test_replay_runs_nothing(monkeypatch):
    world = World(monkeypatch)
    r = rule()
    events = autopilot.replay([r], [(float(t), "stuck") for t in (0, 50, 200, 210)])
    assert [e.kind for e in events["r"]] == ["would", "held-back", "would", "held-back"]
    assert world.ran == []


def test_a_rule_needs_a_check(folder):
    (folder / "r.toml").write_text("[[rule]]\nname='a'\nsource='b'\nwhen='c'\ndo='d'\n")
    with pytest.raises(SettingsError, match="verify"):
        autopilot.load_rules("r.toml")


# -- fleet -------------------------------------------------------------------------------------


def reply(name, *lines, code=0):
    return fleet.Reply(name, code, list(lines), 0.1)


def test_numbers_count_when_most_agree():
    replies = [
        reply(f"w{i}", f"up {i * 7} days on w{i}", "nginx version: 1.27.2") for i in range(1, 9)
    ]
    replies[2].lines[1] = "nginx version: 1.26.0"
    result = fleet.group_replies(replies)
    assert [len(g.targets) for g in result.groups] == [7, 1]
    assert result.groups[1].targets == ["w3"]
    assert result.groups[1].difference == ["- nginx version: 1.27.2", "+ nginx version: 1.26.0"]


def test_two_machines_with_different_versions():
    result = fleet.group_replies(
        [reply("a", "Python version 3.12.1"), reply("b", "Python version 3.10.4")]
    )
    assert len(result.groups) == 2
    same = fleet.group_replies([reply("a", "load 0.31", "id 77"), reply("b", "load 1.7", "id 12")])
    assert len(same.groups) == 1


def test_different_text_exit_codes_and_no_answer():
    result = fleet.group_replies(
        [reply("a", "ok"), reply("b", "ok"), reply("c", "ok", "extra"), reply("d", "ok", code=1),
         reply("e", "ssh: timed out", code=255)]
    )  # fmt: skip
    assert [(g.targets, g.code) for g in result.groups] == [(["a", "b"], 0), (["c"], 0), (["d"], 1)]
    assert [r.target for r in result.unreachable] == ["e"]


def test_first_ones_stop_a_bad_command():
    asked = []

    def make(target):
        asked.append(target)
        return [sys.executable, "-c", "raise SystemExit(1)"]

    result = fleet.run_fleet(["a", "b", "c", "d"], make, first=1)
    assert asked == ["a"]
    assert result.not_run == ["b", "c", "d"]


def test_names_cannot_be_options():
    for bad in ("-oProxyCommand=x", "a b", "a;b", "$(x)"):
        with pytest.raises(fleet.TargetError):
            fleet.check_targets([bad])
    assert fleet.check_targets(["me@web-1.example.com", "", "10.0.0.1"]) == [
        "me@web-1.example.com",
        "10.0.0.1",
    ]
    assert loglens("fleet", "--host=-oProxyCommand=x", "--yes", "uptime").exit_code == 2
    assert "--" in fleet.ssh_command("web", "uptime")


# -- cluster --------------------------------------------------------------------------------------


def pod_log(seed, extra=()):
    lines = [
        f"2026-01-01T10:{i // 60:02d}:{i % 60:02d}.123Z INFO api: served {i * seed} ok"
        for i in range(300)
    ]
    lines += [
        f"2026-01-01T10:05:{i:02d}.5Z ERROR db: connection refused by 10.0.0.{seed}:5432"
        for i in range(3)
    ]
    return reply(f"p{seed}", *lines, *extra)


def test_equal_problems_are_joined_across_pods():
    logs = {f"p{i}": pod_log(i) for i in range(1, 5)}
    logs["p3"] = pod_log(3, ["2026-01-01T10:05:30Z FATAL disk full on /data"])
    logs["p9"] = reply("p9", "container is waiting", code=1)
    report = fleet.analyze_cluster(logs)
    by_text = {p.message.split()[0] if "disk" in p.message else "db": p for p in report.problems}
    assert report.failed == {"p9": "container is waiting"}
    refused = next(p for p in report.problems if "refused" in p.message)
    assert (sorted(refused.pods), refused.count) == (["p1", "p2", "p3", "p4"], 12)
    disk = next(p for p in report.problems if "disk" in p.message)
    assert disk.pods == ["p3"]
    assert by_text


@posix
def test_cluster_uses_kubectl_and_reads_before_a_restart(folder, monkeypatch):
    tool = folder / "bin" / "kubectl"
    tool.parent.mkdir()
    script = folder / "kubectl.py"
    tool.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n')
    script.write_text(
        "import sys\na = sys.argv[1:]\n"
        "open('calls', 'a').write(' '.join(a) + '\\n')\n"
        "if 'get' in a:\n"
        "    print('pod/web-1\\npod/web-2' if 'name' in a else 'web-1=0\\nweb-2=2')\n"
        "else:\n"
        "    for i in range(200): print(f'2026-01-01T10:{i//60:02d}:{i%60:02d}Z INFO ok {i}')\n"
        "    if '--previous' in a: print('2026-01-01T10:04:00Z FATAL out of memory')\n"
    )
    tool.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tool.parent}{os.pathsep}{os.environ['PATH']}")
    result = loglens("cluster", "-n", "shop", "-l", "app=web", "--json")
    data = json.loads(result.stdout.strip().splitlines()[-1])
    assert data["restarted"] == {"web-2": 2}
    assert data["problems"][0]["pods"] == ["web-2 (before restart)"]
    assert "-n shop logs web-2" in (folder / "calls").read_text()
    assert loglens("cluster", "-n", "a;b").exit_code == 2
    assert loglens("cluster", "--since", "yesterday").exit_code == 2
