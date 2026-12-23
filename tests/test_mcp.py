"""`loglens mcp`: the protocol, and what an assistant may run."""

import io
import json
import shlex
import subprocess
import sys

import pytest
from typer.testing import CliRunner

from loglens.interface.cli import app
from loglens.interface.mcp_cmd import MODERN, TOOLS, Server, serve

CHECK = shlex.join([sys.executable, "check.py"])
META = {
    "io.modelcontextprotocol/protocolVersion": MODERN,
    "io.modelcontextprotocol/clientCapabilities": {},
}


@pytest.fixture(autouse=True)
def project(tmp_path, monkeypatch):
    folder = tmp_path / "p"
    folder.mkdir()
    monkeypatch.chdir(folder)
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.delenv("LOGLENS_RUN_BY", raising=False)
    (folder / "check.py").write_text("a = 1\nb = 2\nassert a + b == 3, 'sum is wrong'\n")
    return folder


def talk(*messages, server=None):
    sink = io.StringIO()
    text = "".join((m if isinstance(m, str) else json.dumps(m)) + "\n" for m in messages)
    serve(server or Server([], False, False), io.StringIO(text), sink)
    return [json.loads(x) for x in sink.getvalue().splitlines()]


def ask(method, params=None, number=1):
    return {"jsonrpc": "2.0", "id": number, "method": method, "params": params or {}}


def call(name, server=None, **args):
    (answer,) = talk(ask("tools/call", {"name": name, "arguments": args}), server=server)
    return answer["result"]


def test_older_clients():
    first, listed = talk(
        ask("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}}),
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        ask("tools/list", number=2),
    )
    assert first["result"]["protocolVersion"] == "2025-06-18"
    assert "resultType" not in first["result"]
    assert len(listed["result"]["tools"]) == len(TOOLS)


def test_stateless_clients():
    found, listed, wrong = talk(
        ask("server/discover", {"_meta": META}),
        ask("tools/list", {"_meta": META}),
        ask(
            "tools/list",
            {"_meta": {**META, "io.modelcontextprotocol/protocolVersion": "1900-01-01"}},
        ),
    )
    assert found["result"]["supportedVersions"] == [MODERN]
    for answer in (found, listed):
        assert answer["result"]["resultType"] == "complete"
        assert {"ttlMs", "cacheScope"} <= set(answer["result"])
    assert wrong["error"]["code"] == -32022
    assert MODERN in wrong["error"]["data"]["supported"]


def test_errors_do_not_end_the_server():
    answers = talk("garbage", "[]", ask("nope"), ask("tools/call", {"name": "nope"}), ask("ping"))
    assert [a.get("error", {}).get("code") for a in answers] == [
        -32700,
        -32700,
        -32601,
        -32602,
        None,
    ]


def test_only_known_commands_run(project):
    for command in (
        "touch made.txt",
        f"{CHECK}; touch made.txt",
        f"{CHECK} && touch made.txt",
        "$(touch made.txt)",
    ):
        result = call("run_command", command=command)
        assert result["isError"]
        assert "not allowed" in result["structuredContent"]["error"]
    assert not (project / "made.txt").exists()
    assert call("run_command", command=CHECK)["isError"]
    CliRunner().invoke(app, ["run", *shlex.split(CHECK)])  # a person runs it once
    assert not call("run_command", command=CHECK)["isError"]


def test_paths_of_windows(monkeypatch):
    from loglens.interface.mcp_cmd import _words

    assert _words("a 'b c' \"d\" # e") == shlex.split("a 'b c' \"d\" # e")
    monkeypatch.setattr("loglens.interface.mcp_cmd.os.name", "nt")
    assert _words(r'"C:\\My Tools\\python.exe" x.py') == [r"C:\\My Tools\\python.exe", "x.py"]


def test_patterns_do_not_allow_chains(project):
    server = Server([f"{shlex.quote(sys.executable)}*"], False, False)
    assert not call("run_command", server, command=CHECK)["isError"]
    assert call("run_command", server, command=f"{CHECK}; touch made.txt")["isError"]
    assert call("run_command", server, command=f"{CHECK} > made.txt")["isError"]
    assert not (project / "made.txt").exists()


def test_what_an_assistant_ran_is_not_approved_by_that(project):
    server = Server([f"{shlex.quote(sys.executable)}*"], False, False)
    call("run_command", server, command=CHECK)
    assert call("run_command", command=CHECK)["isError"]


def test_find_and_undo(project):
    CliRunner().invoke(app, ["run", *shlex.split(CHECK)])
    text = (project / "check.py").read_text()
    (project / "check.py").write_text(text.replace("b = 2", "b = 7") + "# note\n")
    failed = call("run_command", command=CHECK)["structuredContent"]
    assert (failed["status"], failed["error"]) == ("failed", "AssertionError: sum is wrong")
    cause = call("find_cause", command=CHECK)["structuredContent"]
    assert cause["culprits"][0]["what"] == "check.py line 2"
    assert call("undo_cause")["structuredContent"]["worked"]
    assert (project / "check.py").read_text() == text + "# note\n"


def test_only_files_of_the_project_are_read(project, tmp_path):
    (tmp_path / "secret.log").write_text("x")
    assert call("analyze_log", path="../secret.log")["isError"]
    assert call("analyze_log", path=str(tmp_path / "secret.log"))["isError"]
    (project / "a.log").write_text(
        "\n".join(f"2026-01-01 10:00:{i % 60:02d} INFO ok {i}" for i in range(200))
        + "\n2026-01-01 10:05:00 ERROR db password=hunter2222 refused\n"
    )
    result = call("analyze_log", path="a.log")
    assert not result["isError"]
    assert "hunter2222" not in json.dumps(result)


def test_as_a_real_process():
    done = subprocess.run(
        [sys.executable, "-m", "loglens", "mcp"], input=json.dumps(ask("tools/list")) + "\n",
        capture_output=True, text=True, timeout=60, check=True,
    )  # fmt: skip
    assert len(json.loads(done.stdout)["result"]["tools"]) == len(TOOLS)
