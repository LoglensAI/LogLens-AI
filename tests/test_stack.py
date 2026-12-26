"""Stack traces: the file and line that are responsible, and the failure in plain words."""

import json
from pathlib import Path

import pytest

from loglens.application.explained import facts, fold
from loglens.detection.stack import lines_around, parse
from loglens.domain.failures import KINDS, explain, of_class

TRACES = json.loads((Path(__file__).parent / "data/traces.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("t", TRACES, ids=[t["name"] for t in TRACES])
def test_file_line_and_kind(t):
    stack = parse(t["text"])
    assert stack is not None
    place = stack.place
    assert (stack.error, place.name, place.line, place.own) == (t["error"], t["file"], t["line"], True)  # fmt: skip
    assert explain(stack.error, stack.message).kind == t["kind"]


@pytest.mark.parametrize("t", TRACES, ids=[t["name"] for t in TRACES])
def test_a_trace_that_was_cut_does_no_harm(t):
    for end in range(0, len(t["text"]), 7):
        parse(t["text"][:end])
        parse(t["text"][end:])


def test_the_way_to_the_error():
    chained = parse(TRACES[0]["text"])
    assert [name for name, _message in chained.outer] == ["OrderError"]
    assert chained.raised_in == "psycopg" and chained.place.code == "return pool.take()"
    node = parse(next(t["text"] for t in TRACES if t["name"] == "node"))
    assert [(f.name, f.line) for f in node.callers] == [("checkout.ts", 17)]


def test_ordinary_lines_are_no_trace():
    for line in (
        "2026-12-25 10:00:00 INFO took 12 ms, see file a.log:3",
        "",
        "at noon",
        "x" * 9999,
    ):
        assert parse(line) is None


def test_the_line_from_the_disk(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src/cart.go").write_text(
        "package cart\n\nfunc total() int {\n\treturn items[9]\n}\n"
    )
    trace = "panic: runtime error: index out of range [9] with length 3\n\ngoroutine 1 [running]:\nshop.total()\n\t/build/shop/src/cart.go:4 +0x1d\n"
    stack = parse(trace)
    assert list(lines_around(stack.place, str(tmp_path))) == [(4, "\treturn items[9]")]
    assert "place 9 of a list that has 3 entries" in explain(stack.error, stack.message).what


def test_a_file_outside_of_the_project_is_not_read(tmp_path):
    outside = tmp_path / "secret.py"
    outside.write_text("password = 1\n")
    (tmp_path / "project").mkdir()
    trace = (
        f'Traceback (most recent call last):\n  File "{outside}", line 1, in <module>\nKeyError: 1'
    )
    assert list(lines_around(parse(trace).place, str(tmp_path / "project"))) == []


@pytest.mark.parametrize(
    ("message", "part"),
    [
        ("connect ECONNREFUSED 10.0.0.5:5432", "10.0.0.5:5432"),
        ('password authentication failed for user "shop"', "“shop”"),
        ("write /data/x: no space left on device", "disk is full"),
        ('duplicate key value violates unique constraint "users_mail"', "users_mail"),
        ("connection pool exhausted", "in use"),
        ("invalid literal for int() with base 10: 'abc'", "“abc” is not a number"),
        ("Deadlock found when trying to get lock", "blocked each other"),
    ],
)
def test_messages_without_a_trace(message, part):
    assert part in explain("", message).what


def test_nothing_is_made_up():
    assert explain("", "order 7 saved") is None
    assert (
        of_class("RuntimeError") == "" and of_class("java.net.SocketTimeoutException") == "timeout"
    )
    assert all(k.title and k.what and k.look for k in KINDS.values())


def test_values_in_braces_do_not_break_the_text():
    known = explain("", 'Cannot invoke "a.{x}()" because "the {0} value" is null')
    assert known.what.startswith("“the {0} value” is null here")


def test_the_lines_of_a_trace_become_one_line_in_a_stream():
    text = TRACES[1]["text"].rstrip("\n").split("\n")
    lines = [b"2026-01-01 10:00:00 INFO a", b"2026-01-01 10:00:01 ERROR charge failed"]
    lines += [x.encode() for x in text] + [b"2026-01-01 10:00:02 INFO b"]
    folded = fold(b"\n".join(lines), lines)
    assert folded == {1: (1, 2 + len(text))} or set(folded) == {1}, folded


def test_facts_for_programs():
    f = facts(TRACES[1]["text"], "charge failed")
    assert f["stack"]["file"] == "BankClient.java" and f["stack"]["line"] == 77
    assert f["stack"]["led_to"] == ["IllegalStateException: cannot charge card"]
    assert f["failure"]["title"] == "Cannot connect" and json.dumps(f)
