"""The VS Code extension and the Grafana app are projects of their own, and use LogLens underneath.
What they use is in tests/data/contract.json. A change here that takes something away from them would
break the installed ones, so it fails in this file first."""

import json
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest
import typer

from loglens.application import live_app
from loglens.application.rules import Watcher, load
from loglens.infrastructure.log_store import LogStore
from loglens.interface import dap
from loglens.interface.cli import app
from tests.test_board import TRACE, told
from tests.test_collector import ask, server  # noqa: F401

CONTRACT = json.loads((Path(__file__).parent / "data/contract.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("name", CONTRACT["commands"])
def test_commands_and_their_options(name):
    command = typer.main.get_command(app)
    for part in name.split():
        command = command.commands[part]
    options = {o for p in command.params for o in (*p.opts, *p.secondary_opts)}
    assert not set(CONTRACT["commands"][name]) - options


def test_what_the_debugger_understands():
    assert not set(CONTRACT["debugger"]) - set(dap._REQUESTS)


def test_what_the_language_server_offers():
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"capabilities": {}}})  # fmt: skip
    end = json.dumps({"jsonrpc": "2.0", "method": "exit"})
    sent = "".join(f"Content-Length: {len(x)}\r\n\r\n{x}" for x in (body, end))
    done = subprocess.run([sys.executable, "-m", "loglens", "lsp"], input=sent.encode(), capture_output=True, timeout=60)  # fmt: skip
    answer = json.loads(done.stdout.split(b"\r\n\r\n", 1)[1].split(b"Content-Length")[0])
    offered = answer["result"]["capabilities"]["executeCommandProvider"]["commands"]
    assert not set(CONTRACT["lsp"]) - set(offered)


def test_the_kinds_of_live_events():
    folder = Path(live_app.__file__).parents[1]
    sources = [folder / "application/live_app.py", folder / "interface/live_cmd.py"]
    text = "".join(p.read_text(encoding="utf-8") for p in sources)
    assert not set(CONTRACT["live"]) - set(re.findall(r'(?:tell\(\s*|"type": )"(\w+)"', text))


def _lacks(shape, answer, where=""):
    """The fields that should be there and are not."""
    if isinstance(shape, dict):
        if not isinstance(answer, dict):
            return [where]
        return [x for k, s in shape.items() for x in (_lacks(s, answer[k], f"{where}.{k}") if k in answer else [f"{where}.{k}"])]  # fmt: skip
    if isinstance(shape, list):
        return _lacks(shape[0], answer[0], f"{where}[0]") if answer else [f"{where} is empty"]
    return []


def test_what_the_server_answers(server, tmp_path):  # noqa: F811
    collector, now = server.collector, time.time()
    collector.logs = LogStore(tmp_path / "logs")
    (tmp_path / "alerts.toml").write_text('[[alert]]\nname = "slow"\nwhen = "p99 > 800ms"\n')
    rules = load(tmp_path / "alerts.toml")
    collector.rules = Watcher(rules, collector.store.select, lambda *_: None).as_prometheus
    row = collector.board.add("shop", told(text=TRACE), now)
    push = {"streams": [{"stream": {"app": "shop"}, "values": [[str(int(now * 1e9)), "ERROR no price"]]}]}  # fmt: skip
    assert ask(server, "POST", "/loki/api/v1/push", push, Content_Type="application/json")[0] == 204
    for what, shape in CONTRACT["server"].items():
        method, path = what.split(" ", 1)
        body = {"id": row["id"], "app": "shop"} if method == "POST" else None
        more = {"Content_Type": "application/json"} if body else {}
        code, text = ask(server, method, path, body, **more)
        assert code == 200, (what, text)
        assert not _lacks(shape, json.loads(text), what)
