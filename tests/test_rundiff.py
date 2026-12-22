"""Recognising new lines and the same failure across runs."""

import pytest

from loglens.detection.rundiff import (
    failed_tests,
    headline,
    line_key,
    new_lines,
    normalise,
    same_failure,
    signature,
)


def test_numbers_paths_and_colours_do_not_make_a_line_new():
    a = "\x1b[31m12:01:02 loading /home/a/proj/app.py in 0.31s\x1b[0m"
    b = "09:44:59 loading /tmp/copy/proj/app.py in 12.9s"
    assert normalise(a) == normalise(b)
    assert new_lines([b], {line_key(a)}) == []


def test_names_do_make_a_line_new():
    a, b = "No module named 'foo'", "No module named 'bar'"
    assert new_lines([b], {line_key(a)}) == [b]
    assert normalise("test_one failed") != normalise("test_two failed")
    assert normalise("error TS2322: x") != normalise("error TS2345: x")


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        ("  raise KeyError('db')\nKeyError: 'db'", "KeyError: 'db'"),
        ("E       assert 1 == 2\nt.py:5: AssertionError\nFAILED t.py::test_a - assert 1 == 2",
         "t.py::test_a: assert 1 == 2"),
        ("src/a.ts(3,5): error TS2322: Type 'string' is wrong.",
         "src/a.ts(3,5): error TS2322: Type 'string' is wrong."),
        ("error[E0308]: mismatched types\nerror: could not compile `x`",
         "error[E0308]: mismatched types"),
        ("--- FAIL: TestAdd (0.00s)\n  a_test.go:9: got 3\nFAIL\nexit status 1",
         "--- FAIL: TestAdd (0.00s)"),
        ("loader:1\nError: Cannot find module 'left-pad'\n  at x",
         "Error: Cannot find module 'left-pad'"),
        ("just some text\nboom", "boom"),
    ],
)  # fmt: skip
def test_headline_names_the_problem(output, expected):
    assert headline(output.splitlines()) == expected


def test_same_failure_needs_a_shared_message():
    a = signature(["ValueError: bad port 80", "1 failed, 3 passed in 0.2s"])
    b = signature(["ValueError: bad port 81", "1 failed, 9 passed in 7s"])
    c = signature(["SyntaxError: invalid syntax", "1 failed, 3 passed in 0.2s"])
    assert same_failure(a, b)
    assert not same_failure(a, c)


def test_same_test_failing_for_another_reason_is_another_failure():
    a = signature(["E       assert 20 == 40", "t.py:5: AssertionError", "FAILED t.py::test_a"])
    b = signature(["E   ImportError: cannot import name 'x'", "FAILED t.py::test_a"])
    assert not same_failure(a, b)
    assert same_failure(["failed t.py::test_a"], a)


def test_pytest_warnings_are_not_the_failure():
    output = [
        "E       assert False is True",
        "tests/test_d.py:134: AssertionError",
        "=========== warnings summary ===========",
        "tests/test_sdk.py::test_x",
        "  RuntimeError: Event loop is closed",
        "-- Docs: https://docs.pytest.org",
        "======= short test summary info ========",
        "FAILED tests/test_d.py::test_here - assert False is True",
        "1 failed, 827 passed, 24 warnings in 716.11s (0:11:56)",
    ]
    assert headline(output) == "tests/test_d.py::test_here: assert False is True"
    assert not any("event loop" in x for x in signature(output))
    assert failed_tests(output) == ["tests/test_d.py::test_here"]


def test_test_ids_with_spaces_and_no_reason():
    lines = ["FAILED a/t.py::test_x[a b-1] - ValueError: x - y", "ERROR a/u.py - ImportError: z"]
    assert failed_tests(lines) == ["a/t.py::test_x[a b-1]", "a/u.py"]
    assert failed_tests(["FAILED t.py::test_a", "ERROR: not found: x"]) == ["t.py::test_a"]
