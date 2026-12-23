"""LogLens inside an editor: a scripted editor talks to the real server process."""

import json
import os
import queue
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from loglens.application.events import EventStore
from loglens.detection.culprit import diagnose
from loglens.interface.lsp import _new_lines, to_path, to_uri


class Editor:
    def __init__(self, root):
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "loglens.interface.cli", "lsp"], cwd=root,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )  # fmt: skip
        self.inbox, self.n = queue.Queue(), 0
        self.shown = {}
        threading.Thread(target=self._read, daemon=True).start()
        self.about = self.ask("initialize", {"rootUri": to_uri(str(root)), "capabilities": {}})
        self.tell("initialized", {})

    def _read(self):
        out = self.proc.stdout
        while True:
            size = 0
            while (line := out.readline().strip()) != b"":
                if line.lower().startswith(b"content-length:"):
                    size = int(line.split(b":")[1])
            if not size:
                return
            message = json.loads(out.read(size))
            if message.get("method") == "textDocument/publishDiagnostics":
                self.shown[message["params"]["uri"]] = message["params"]["diagnostics"]
            else:
                self.inbox.put(message)

    def send(self, message):
        body = json.dumps({"jsonrpc": "2.0", **message}).encode()
        self.proc.stdin.write(b"Content-Length: %d\r\n\r\n%s" % (len(body), body))
        self.proc.stdin.flush()

    def tell(self, method, params):
        self.send({"method": method, "params": params})

    def ask(self, method, params):
        self.n += 1
        self.send({"id": self.n, "method": method, "params": params})
        while True:
            answer = self.inbox.get(timeout=20)
            if answer.get("id") == self.n:
                assert "error" not in answer, answer
                return answer["result"]

    def wait(self, uri, check, seconds=15):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if uri in self.shown and check(self.shown[uri]):
                return self.shown[uri]
            time.sleep(0.05)
        raise AssertionError(f"not shown: {self.shown.get(uri)}")

    def open(self, path):
        uri = to_uri(str(path))
        self.tell(
            "textDocument/didOpen",
            {
                "textDocument": {
                    "uri": uri,
                    "languageId": "python",
                    "version": 1,
                    "text": path.read_text(),
                }
            },
        )
        return uri

    def close(self):
        self.ask("shutdown", None)
        self.tell("exit", None)
        return self.proc.wait(10)


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "my shop"
    root.mkdir()
    shutil.copy(Path(__file__).parent / "data" / "culprit_shop.py", root / "shop.py")
    for args in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "x"]):
        subprocess.run(
            ["git", "-c", "user.name=a", "-c", "user.email=a@b", *args], cwd=root, check=True
        )
    return root


def an_error(root, file="shop.py"):
    names = {}
    exec(compile((root / "shop.py").read_text(), str(root / "shop.py"), "exec"), names)
    try:
        names["handle"](3)
    except TypeError as exc:
        d = diagnose(exc).as_dict()
    for place in (d["broke"], d["cause"], *(s["place"] for s in d["steps"])):
        place["file"] = f"/srv/app/{file}"  # it ran on a server
    return d


def test_an_error_of_a_server_shows_up_at_its_line_and_goes_when_fixed(project):
    event = an_error(project)
    EventStore("prod").record({**event, "release": "v7"}, times=3)
    editor = Editor(project)
    assert editor.about["serverInfo"]["name"] == "LogLens"
    uri = editor.open(project / "shop.py")
    broke, cause = sorted(editor.wait(uri, lambda d: len(d) == 2), key=lambda d: d["severity"])
    assert broke["range"]["start"] == {"line": 21, "character": 4} and "3 times" in broke["message"]
    assert cause["range"]["start"]["line"] == 13 and "load_user() returns None" in cause["message"]
    assert cause["relatedInformation"][0]["location"]["range"]["start"]["line"] == 21
    hover = editor.ask(
        "textDocument/hover",
        {"textDocument": {"uri": uri}, "position": {"line": 21, "character": 9}},
    )
    assert "release v7" in hover["contents"]["value"]
    # Lines move: the mark follows the code.
    text = (project / "shop.py").read_text()
    (project / "shop.py").write_text("# one\n# two\n" + text)
    editor.wait(uri, lambda d: {x["range"]["start"]["line"] for x in d} == {15, 23})
    actions = editor.ask(
        "textDocument/codeAction",
        {
            "textDocument": {"uri": uri},
            "range": broke["range"],
            "context": {"diagnostics": [broke]},
        },
    )
    editor.ask("workspace/executeCommand", actions[0]["command"])
    editor.wait(uri, lambda d: d == [])
    assert editor.close() == 0


def test_findings_appear_while_writing_and_only_for_new_lines(project):
    editor = Editor(project)
    uri = editor.open(project / "shop.py")
    text = (
        (project / "shop.py").read_text()
        + "\ndef save(db, n):\n    db.execute(f\"DELETE FROM a WHERE b = '{n}'\")\n    return handle()\n"
    )
    editor.tell(
        "textDocument/didChange",
        {"textDocument": {"uri": uri, "version": 2}, "contentChanges": [{"text": text}]},
    )
    found = editor.wait(uri, lambda d: len(d) == 2)
    assert {d["code"] for d in found} == {"sql-injection", "wrong-arguments"}
    actions = editor.ask(
        "textDocument/codeAction",
        {
            "textDocument": {"uri": uri},
            "range": found[0]["range"],
            "context": {"diagnostics": found[:1]},
        },
    )
    assert actions[0]["edit"]["changes"][uri][0]["newText"] == "  # loglens: ok"
    for bad in ("def f(:\n", "", "\x00", "🙂 = '"):
        editor.tell(
            "textDocument/didChange",
            {"textDocument": {"uri": uri, "version": 3}, "contentChanges": [{"text": bad}]},
        )
    editor.wait(uri, lambda d: d == [])
    assert editor.close() == 0


def test_strange_messages(project):
    editor = Editor(project)
    editor.proc.stdin.write(b"Content-Length: 5\r\n\r\n{bad}Content-Length: nonsense\r\n\r\n")
    editor.tell("$/unknown", {})
    editor.tell("textDocument/didChange", {})
    editor.send({"id": 99, "method": "nope", "params": {}})
    while (answer := editor.inbox.get(timeout=20)).get("id") != 99:
        pass
    assert answer["error"]["code"] == -32601
    assert editor.close() == 0


@pytest.mark.parametrize("path", ["/a b/ü#?.py", "C:\\x y\\a.py", "\\\\wsl$\\Ubuntu\\a b.py"])
def test_names_of_files(path):
    if os.name == "nt" and path.startswith("/"):
        pytest.skip("not a full path on Windows")
    if path.startswith("\\\\"):  # as VS Code writes it
        assert to_path("file://wsl%24/Ubuntu/a%20b.py") == path.replace("\\", os.sep)
        assert to_path(to_uri(path)) == path.replace("\\", os.sep)
    elif os.name != "nt" and path.startswith("C:"):
        assert to_uri(path) == "file:///C%3A/x%20y/a.py"
    else:
        assert to_path(to_uri(path)) == path


def test_new_lines():
    assert _new_lines(["a", "b", "c"], ["a", "x", "b", "c", "d"]) == {2, 5}
    assert _new_lines([], ["a", "b"]) == {1, 2}
