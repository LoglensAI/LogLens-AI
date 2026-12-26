"""Recording a run and walking through it: `loglens debug --record`, `loglens replay` and the
debugger that editors talk to."""

import json
import os
import queue
import re
import subprocess
import sys
import textwrap
import threading
import time

import pytest

from loglens.application.replay import RAISED, Recording, RecordingError

CLI = [sys.executable, "-m", "loglens.interface.cli"]
SHOP = """\
PRICES = {"tea": 3, "cup": 7}


class Item:
    def __init__(self, name, count):
        self.name = name
        self.count = count
        self.api_key = "s3cret"


def price(item):
    found = PRICES.get(item.name)
    return found


def total(items):
    result = 0
    for item in items:
        cost = price(item)
        result += cost * item.count
    return result


def twice():
    for n in range(3):
        yield n * 2


def main():
    print("even", sum(twice()))
    basket = [Item("tea", 2), Item("cup", 1), Item("pot", 1)]
    print("total", total(basket))


main()
"""


@pytest.fixture
def env(tmp_path):
    state = tmp_path / "state"
    return {**os.environ, "HOME": str(tmp_path), "LOGLENS_STATE_DIR": str(state), "LOGLENS_DAEMON": "0", "NO_COLOR": "1", "COLUMNS": "200"}  # fmt: skip


@pytest.fixture
def shop(tmp_path):
    folder = tmp_path / "shop"
    folder.mkdir()
    (folder / "app.py").write_text(SHOP)
    return folder


@pytest.fixture
def run(shop, env):
    target = shop / "run.json"
    subprocess.run([*CLI, "debug", "--record", str(target), sys.executable, "app.py"], cwd=shop, env=env, capture_output=True, timeout=90, check=False)  # fmt: skip
    return Recording.load(target)


def names(run, step):
    return [(name, line) for _, name, _, line in run.stack(step)]


def test_a_run_can_be_walked_in_both_directions(run):
    at = run.error()
    assert run.events[at][2] == RAISED
    assert names(run, at) == [("total", 20), ("main", 32), ("<module>", 35)]
    now = run.variables(run.events[at][0], at)
    assert now["cost"] == "None" and now["result"] == "13"
    assert run.visits(at) == (3, 3)

    cause = run.cause()
    assert names(run, cause)[0] == ("price", 12)
    assert run.over(cause) == run.into(cause) > cause
    assert names(run, run.out(cause))[0] == ("total", 20)
    before = run.into(cause, -1)
    assert names(run, before)[0] == ("total", 19)
    assert run.variables(run.events[before][0], before)["cost"] == "7"  # of the item before

    values = [v for _, line, v in run.history(run.events[at][0], "cost")]
    assert values == ["3", "7", "None"]


def test_what_is_inside_a_value_is_there_and_secrets_are_not(run, shop):
    at = run.cause()
    item = run.variables(run.events[at][0], at)["item"]
    assert item[0].startswith("Item(name='pot', count=1")
    assert ["api_key", "<hidden>"] in item[1]
    text = (shop / "run.json").read_text()
    # The text of the program is not in it, and neither is the key.
    assert "s3cret" not in text
    if os.name == "posix":
        assert (shop / "run.json").stat().st_mode & 0o077 == 0


def test_a_generator_keeps_its_variables_while_it_waits(run):
    [frame] = [n for n, f in run.frames.items() if f[1] == "twice"]
    assert [v for *_, v in run.history(frame, "n")] == ["0", "1", "2"]


def test_only_recorded_values_can_be_asked_for(run):
    at = run.error()
    frame = run.events[at][0]
    assert run.evaluate("item.name == 'pot' and result > 5", frame, at) == "True"
    assert run.evaluate("item.count", frame, at) == "1"
    assert run.evaluate("cost is None", frame, at) == "True"
    assert run.evaluate("not result < -3", frame, at) == "True"
    for bad in ("__import__('os')", "len(items)", "nothing", "x y", "result + 1", "(" * 500):
        with pytest.raises(RecordingError):
            run.evaluate(bad, frame, at)


def test_of_a_long_run_the_end_is_kept_with_the_right_values(tmp_path, env):
    code = """
        def work():
            first = "from the beginning"
            n = 0
            while n < 5000:
                n += 1
            return {}["gone"]
        work()
    """
    (tmp_path / "long.py").write_text(textwrap.dedent(code))
    target = tmp_path / "run.json"
    subprocess.run([*CLI, "debug", "--record", str(target), sys.executable, "long.py"], cwd=tmp_path, env={**env, "LOGLENS_RECORD_STEPS": "1000"}, capture_output=True, timeout=90, check=False)  # fmt: skip
    run = Recording.load(target)
    assert len(run) == 1000 and run.dropped > 8000
    first = run.find(-1, 1, lambda _i: True)
    frame = next(f for f in run.frames if run.frames[f][1] == "work")
    assert run.variables(frame, first)["first"] == "'from the beginning'"
    n = run.variables(frame, first)["n"]
    assert int(n) > 4000
    assert run.error() is not None


@pytest.mark.parametrize("junk", ["", "[]", "{}", '{"version": 2}', '{"version":1,"files":[],"frames":{},"base":{},"events":[[1,1,0,{},null]],"found":[],"dropped":0,"command":[],"folder":""}'])  # fmt: skip
def test_something_else_than_a_recording(tmp_path, junk, env):
    file = tmp_path / "x.json"
    file.write_text(junk)
    with pytest.raises(RecordingError):
        Recording.load(file)
    done = subprocess.run([*CLI, "replay", str(file)], env=env, capture_output=True, text=True, timeout=60)  # fmt: skip
    assert done.returncode == 1 and "Traceback" not in done.stderr


def test_replay_in_the_terminal(run, shop, env):
    done = subprocess.run([*CLI, "replay", str(shop / "run.json")], env=env, capture_output=True, text=True, timeout=60)  # fmt: skip
    assert re.search(r"(→|->) cost = None", done.stdout) and "The cause  app.py:12" in done.stdout
    done = subprocess.run([*CLI, "replay", str(shop / "run.json"), "--var", "total.cost"], env=env, capture_output=True, text=True, timeout=60)  # fmt: skip
    assert done.stdout.split() == ["total:19", "3", "total:19", "7", "total:19", "None"]


# -- the debugger ------------------------------------------------------------- #


class Editor:
    """What an editor does with a debug adapter."""

    def __init__(self, folder, env):
        self.p = subprocess.Popen([*CLI, "replay", "--dap"], cwd=folder, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE)  # fmt: skip
        self.n, self.q, self.out, self.early = 0, queue.Queue(), "", []
        self.printed = ""  # by the program itself, without what the debugger says between
        threading.Thread(target=self._read, daemon=True).start()
        self.ask("initialize")
        self.event("initialized")

    def _read(self):
        while head := self.p.stdout.readline():
            size = int(head.split(b":")[1])
            self.p.stdout.readline()
            self.q.put(json.loads(self.p.stdout.read(size)))
        self.q.put(None)

    def send(self, name, /, **arguments):
        self.n += 1
        body = json.dumps({"seq": self.n, "type": "request", "command": name, "arguments": arguments}).encode()  # fmt: skip
        self.p.stdin.write(b"Content-Length: %d\r\n\r\n%s" % (len(body), body))
        self.p.stdin.flush()

    def wait(self, fits):
        while (m := self.q.get(timeout=40)) is not None:
            if m.get("event") == "output":
                self.out += m["body"]["output"]
                self.printed += m["body"]["output"] if m["body"]["category"] == "stdout" else ""
            if fits(m):
                return m
            if m.get("event") == "stopped":  # it came before the answer that we wait for
                self.early.append(m)
        raise EOFError

    def ask(self, name, /, **arguments):
        self.send(name, **arguments)
        return self.wait(lambda m: m["type"] == "response" and m["request_seq"] == self.n)

    def event(self, name):
        if name == "stopped" and self.early:
            return self.early.pop(0)["body"]
        return self.wait(lambda m: m.get("event") == name)["body"]

    def go(self, command, **arguments):
        answer = self.ask(command, threadId=1, **arguments)
        assert answer["success"], answer
        return self.event("stopped")["reason"]

    @property
    def top(self):
        frame = self.ask("stackTrace", threadId=1)["body"]["stackFrames"][0]
        self.frame = frame["id"]
        return frame["name"], frame["line"]

    def variables(self, scope="Variables"):
        assert self.top
        for s in self.ask("scopes", frameId=self.frame)["body"]["scopes"]:
            if s["name"] == scope:
                found = self.ask("variables", variablesReference=s["variablesReference"])
                return {v["name"]: v for v in found["body"]["variables"]}
        return {}

    def close(self):
        self.ask("disconnect")
        assert self.p.wait(15) == 0


@pytest.fixture
def editor(shop, env):
    e = Editor(shop, env)
    yield e
    if e.p.poll() is None:
        e.p.kill()


def test_the_debugger_goes_back_from_the_error_to_its_cause(editor, shop):
    file = str(shop / "app.py")
    editor.ask("setBreakpoints", source={"path": file}, breakpoints=[{"line": 19, "condition": "item.name == 'cup'"}])  # fmt: skip
    editor.ask("setExceptionBreakpoints", filters=["errors"])
    editor.send("launch", program=file, cwd=str(shop))
    editor.ask("configurationDone")
    assert editor.event("stopped")["reason"] == "exception"
    assert editor.top == ("total", 20)
    assert editor.variables()["cost"]["value"] == "None"
    assert "`cost` is None." in editor.ask("exceptionInfo")["body"]["details"]["stackTrace"]
    assert "even 6" in editor.printed

    assert editor.go("stepBack") == "step" and editor.top == ("total", 20)
    assert editor.variables("Just changed")["cost"]["value"] == "7 → None"
    assert editor.go("loglens/cause") == "goto" and editor.top == ("price", 12)
    assert editor.go("reverseContinue") == "breakpoint" and editor.top == ("total", 19)
    item = editor.variables()["item"]
    inside = editor.ask("variables", variablesReference=item["variablesReference"])["body"]
    assert {v["name"]: v["value"] for v in inside["variables"]}["name"] == "'cup'"

    # Out of the function, but not past the error in it.
    assert editor.go("stepOut") == "exception" and editor.top == ("total", 20)
    assert editor.ask("evaluate", expression="result", frameId=editor.frame)["body"]["result"] == "13"  # fmt: skip
    asked = editor.ask("evaluate", expression="history cost", context="repl", frameId=editor.frame)
    assert asked["body"]["result"].split() == ["line", "19:", "3", "line", "19:", "7", "line", "19:", "None"]  # fmt: skip

    who = editor.ask("dataBreakpointInfo", name="result", variablesReference=editor.frame * 10 + 1)
    editor.ask("setDataBreakpoints", breakpoints=[{"dataId": who["body"]["dataId"]}])
    assert editor.go("reverseContinue") == "data breakpoint" and editor.top == ("total", 18)
    [target] = editor.ask("gotoTargets", source={"path": file}, line=6)["body"]["targets"]
    assert editor.go("goto", targetId=target["id"]) == "goto" and editor.top[0].endswith("__init__")
    assert not editor.ask("gotoTargets", source={"path": file}, line=2)["success"]
    editor.close()


def test_a_server_is_recorded_until_pause_and_the_run_can_be_kept(editor, shop, env):
    (shop / "serve.py").write_text("import time\nn = 0\nwhile True:\n    n += 1\n    time.sleep(0.01)\n")  # fmt: skip
    kept = shop / "kept.json"
    editor.send("launch", program=str(shop / "serve.py"), cwd=str(shop), save=str(kept))
    editor.ask("configurationDone")
    time.sleep(3)
    assert not editor.ask("next", threadId=1)["success"]  # it still runs
    editor.ask("pause", threadId=1)
    editor.event("stopped")
    assert int(editor.variables()["n"]["value"]) > 5
    editor.close()

    other = Editor(shop, env)
    other.send("attach", recording=str(kept))
    other.ask("configurationDone")
    other.event("stopped")
    assert other.top[0] == "<module>"
    assert other.go("stepBack") == "step"
    other.close()


def test_the_debugger_says_what_is_wrong(editor, shop):
    assert "Say what to run" in editor.ask("launch")["message"]
    assert "does not exist" in editor.ask("launch", program="x", cwd="/nowhere")["message"]
    assert not editor.ask("attach", recording="/nowhere/x.json")["success"]
    assert not editor.ask("stackTrace", threadId=1)["success"]
    assert not editor.ask("no such thing")["success"]
    editor.p.stdin.write(b"Content-Length: 5\r\n\r\n{bad}")
    editor.send("launch", command="no-such-program-here", cwd=str(shop))
    editor.ask("configurationDone")
    editor.event("terminated")
    assert "no-such-program-here" in editor.out
    editor.close()


def test_breakpoints_that_only_print(editor, shop):
    file = str(shop / "app.py")
    editor.ask("setBreakpoints", source={"path": file}, breakpoints=[{"line": 20, "logMessage": "cost is {cost}"}, {"line": 19, "hitCondition": "2"}])  # fmt: skip
    editor.ask("setExceptionBreakpoints", filters=[])
    editor.send("launch", program=file, cwd=str(shop))
    editor.ask("configurationDone")
    assert editor.event("stopped")["reason"] == "breakpoint"
    assert editor.variables()["item"]["value"].startswith("Item(name='cup'")
    assert "cost is 3" in editor.out
    editor.close()
