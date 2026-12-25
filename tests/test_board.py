"""What Grafana and other programs read: open problems, services, patterns."""

import json
import time

import pytest

from loglens.application.board import Board, patterns
from loglens.application.explained import explain_alert
from loglens.domain.models import Anomaly, LogEntry
from loglens.infrastructure.log_store import LogStore
from tests.test_collector import TOKEN, ask, server  # noqa: F401

TRACE = """ERROR shop could not price the order for bob@example.com
Traceback (most recent call last):
  File "/srv/shop/pricing.py", line 31, in price
    return stock[item.sku].price
KeyError: 'SKU-7'"""


def told(message="could not price order 7", level="ERROR", why="new: this error did not come before", text=""):  # fmt: skip
    a = Anomaly(level=level, score=1.0, message=message, reasons=[why])
    a.entry = LogEntry(level=level, message=message, raw=text or message)
    return explain_alert(a, text)


@pytest.fixture
def board(tmp_path, monkeypatch):
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "state"))
    return Board(tmp_path / "problems.json")


def test_a_problem_once_with_file_and_line(board):
    now = time.time()
    board.add("shop", told(text=TRACE), now - 600)
    board.add("shop", told("could not price order 8", text=TRACE), now)
    (row,) = board.rows()
    assert (row["first"], row["last"], row["told"]) == (now - 600, now, 2)
    assert (row["stack"]["file"], row["stack"]["line"]) == ("/srv/shop/pricing.py", 31)
    assert "SKU-7" in row["failure"]["what"] and row["open"]
    assert "bob@example.com" not in json.dumps(row)


def test_solved_comes_back_when_it_happens_again(board):
    row = board.add("shop", told())
    assert board.close(row["id"]) and not board.rows(open_only=True) and board.rows()
    assert not board.close("nothing")
    board.add("shop", told())
    assert board.rows(open_only=True)


def test_old_problems_are_over_and_all_is_kept_on_the_disk(board):
    now = time.time()
    board.add("shop", told("a"), now - 7 * 3600)
    board.add("shop", told("b"), now)
    board.save(force=True)
    again = Board(board.path)
    assert {r["title"]: r["open"] for r in again.rows()} == {"a": False, "b": True}
    assert b"SKU" not in board.path.read_bytes()


def test_a_rule_that_is_quiet_again_closes_its_problem(board):
    a = Anomaly(level="CRITICAL", score=1, message="Slow", reasons=["a rule of yours"])
    b = Anomaly(level="INFO", score=1, message="OK again: Slow", reasons=["a rule of yours"])
    board.add("shop", a)
    assert board.rows(open_only=True)[0]["by"] == "rule"
    board.add("shop", b)
    (row,) = board.rows()
    assert row["over"] and not row["open"] and row["severity"] == "critical"


def test_a_damaged_file_is_no_reason_to_stop(tmp_path, monkeypatch):
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "state"))
    (tmp_path / "problems.json").write_text("{broken")
    board = Board(tmp_path / "problems.json")
    board.add("shop", told())
    assert len(board.rows()) == 1


def test_patterns():
    lines = [(100.0 + i, "shop", f"2026-01-01 10:00:{i % 60:02d} INFO shop order {i} saved in {i} ms") for i in range(200)]  # fmt: skip
    lines += [(290.0, "pay", "2026-01-01 10:03:10 ERROR pay card declined for a@b.example")]
    found = patterns(lines, 100.0, 300.0, points=10)
    assert found["lines"] == 201 and found["kinds"] == 2
    often, rare = found["patterns"]
    assert (often["count"], often["problem"], sum(often["trend"])) == (200, False, 200)
    assert (rare["apps"], rare["problem"], rare["severity"]) == (["pay"], True, "error")
    assert "a@b.example" not in rare["example"]


def test_patterns_of_many_lines_are_read_from_the_whole_time(server, tmp_path):  # noqa: F811
    server.collector.logs = LogStore(tmp_path / "logs")
    now = time.time()
    rows = [[str(int((now - 3500 + i) * 1e9)), f"INFO shop order {i} saved"] for i in range(3400)]
    rows += [[str(int((now - 3000 + i) * 1e9)), f"ERROR shop no price for {i}"] for i in range(300)]
    rows.sort()
    push = {"streams": [{"stream": {"app": "shop"}, "values": rows}]}
    assert ask(server, "POST", "/loki/api/v1/push", push, Content_Type="application/json")[0] == 204
    code, body = ask(server, "GET", f"/v1/patterns?since={now - 3600}&until={now}&limit=1000")
    found = json.loads(body)
    assert code == 200 and found["about"] and found["total"] == 3700 and found["lines"] <= 1000
    by = {p["level"]: p for p in found["patterns"]}
    assert by["INFO"]["count"] == pytest.approx(3400, rel=0.1)
    assert by["ERROR"]["count"] == pytest.approx(300, rel=0.35)


def test_what_the_grafana_app_asks(server, monkeypatch):  # noqa: F811
    board, now = server.collector.board, time.time()
    row = board.add("shop", told(text=TRACE), now)
    server.collector.store.append(
        [("log_lines_total", {"job": "shop", "level": "ERROR"}, now - 300 + 15 * i, i * 5) for i in range(20)]
    )  # fmt: skip
    code, body = ask(server, "GET", "/v1/problems?span=3600&app=shop&open=1")
    assert code == 200 and json.loads(body)["problems"][0]["id"] == row["id"]
    assert json.loads(ask(server, "GET", "/v1/problems?app=other")[1])["total"] == 0
    (service,) = json.loads(ask(server, "GET", "/v1/overview?span=600")[1])["services"]
    assert (service["app"], service["status"], service["open"]) == ("shop", "error", {"error": 1})
    assert service["errors_now"] == pytest.approx(20, rel=0.2)  # a minute
    assert len(json.loads(ask(server, "GET", "/v1/measures")[1])["measures"]) > 20
    done = {"id": row["id"], "app": "shop"}
    assert ask(server, "POST", "/v1/problems/done", done, Content_Type="application/json")[0] == 200
    assert json.loads(ask(server, "GET", "/v1/problems?open=1")[1])["total"] == 0


@pytest.mark.parametrize("path", ["/v1/problems", "/v1/overview", "/v1/measures", "/v1/patterns"])
def test_nothing_without_the_token(server, path):  # noqa: F811
    assert ask(server, "GET", path, token="wrong-token-0123456")[0] == 401


@pytest.mark.parametrize("path", ["/v1/problems?span=x", "/v1/problems?limit=x", "/v1/overview?span=nan"])  # fmt: skip
def test_wrong_numbers_are_refused(server, path):  # noqa: F811
    assert ask(server, "GET", path)[0] == 400
