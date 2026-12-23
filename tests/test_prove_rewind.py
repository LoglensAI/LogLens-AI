"""`loglens prove` and `loglens rewind` on real projects in a temp folder."""

import json
import os
import subprocess
import sys

import pytest
from typer.testing import CliRunner

from loglens.application.prove import is_test_file
from loglens.interface.cli import app

PY = sys.executable
SHOP = """\
def tax(amount):
    return amount * 2


def total(items):
    return sum(items)
"""
TESTS = "from shop import tax, total\n\nassert tax(2) == 4\nassert total([1, 2]) == 3\n"


def git(*args):
    subprocess.run(
        ["git", "-c", "user.email=a@b.c", "-c", "user.name=a", *args],
        check=True,
        capture_output=True,
    )


@pytest.fixture
def project(tmp_path, monkeypatch):
    folder = tmp_path / "shop"
    folder.mkdir()
    monkeypatch.chdir(folder)
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "state"))
    (folder / "shop.py").write_text(SHOP)
    (folder / "test_shop.py").write_text(TESTS)
    git("init", "-q")
    git("add", "-A")
    git("commit", "-qm", "0")
    return folder


def loglens(*args):
    return CliRunner().invoke(app, list(args))


def prove(*args):
    result = loglens("prove", "--yes", "--json", *args, PY, "test_shop.py")
    return json.loads(result.stdout.strip().splitlines()[-1])


def test_untested_parts_of_one_edit_are_named(project):
    (project / "shop.py").write_text(
        SHOP.replace("    return amount * 2\n",
                     "    if amount < 0:\n        raise ValueError(amount)\n    return amount * 3\n")
        + "\n\ndef gift(x):\n    return x - 1\n\n\ndef ship(w, fast=False):\n    price = 5\n"
        "    if w > 20:\n        price += 10\n    if fast:\n        price *= 2\n    return price\n"
    )  # fmt: skip
    (project / "test_shop.py").write_text(
        "from shop import ship, tax, total\n\nassert tax(2) == 6\nassert total([1, 2]) == 3\nassert ship(25) == 15\n"
    )
    found = prove()
    text = "\n".join(u["diff"] for u in found["untested"])
    assert found["verdict"] == "done"
    assert found["new_tests_fail_on_old_code"] is True
    assert "raise ValueError" in text
    assert "def gift" in text
    assert "price *= 2" in text
    assert "price += 10" not in text
    assert "amount * 3" not in text


def test_tests_that_prove_nothing(project):
    (project / "shop.py").write_text(SHOP.replace("amount * 2", "amount + amount"))
    (project / "test_shop.py").write_text(TESTS + "assert tax(0) == 0\n")
    found = prove()
    assert found["new_tests_fail_on_old_code"] is False
    assert len(found["untested"]) == 1
    assert loglens("prove", "--yes", "--strict", PY, "test_shop.py").exit_code == 1


def test_documentation_is_left_out(project):
    (project / "shop.py").write_text(
        SHOP.replace("def tax(amount):\n", 'def tax(amount):\n    """Twice."""\n    # why\n')
    )
    (project / "README.md").write_text("hello\n")
    assert prove()["verdict"] == "nothing-to-test"


def test_line_endings_of_git_for_windows_are_no_change(project):
    """It stores LF and writes CRLF, so byte by byte every line differs from the commit."""
    git("config", "core.autocrlf", "true")
    text = SHOP.replace("amount * 2", "amount + amount") + "\n\ndef more():\n    return 1\n"
    (project / "shop.py").write_bytes(text.replace("\n", "\r\n").encode())
    (project / "test_shop.py").write_bytes(TESTS.replace("\n", "\r\n").encode())
    (project / "logo.png").write_bytes(b"\0\n")
    found = prove()
    assert len(found["untested"]) == 2, found["untested"]
    broken = text.replace("amount + amount", "amount * 9")
    (project / "shop.py").write_bytes(broken.replace("\n", "\r\n").encode())
    result = loglens("blame", "--yes", "--json", PY, "test_shop.py")
    cause = json.loads(result.stdout.strip().splitlines()[-1])
    assert cause["verdict"] == "found" and "amount * 9" in json.dumps(cause)
    assert "def total" not in json.dumps(cause["culprits"])
    assert loglens("undo", "--yes").exit_code == 0
    assert (project / "shop.py").read_bytes() == broken.replace("amount * 9", "amount * 2").replace(
        "\n", "\r\n"
    ).encode()


def test_failing_tests_come_first(project):
    (project / "shop.py").write_text(SHOP.replace("* 2", "* 9"))
    assert prove()["verdict"] == "fails"


def test_out_of_runs_is_said(project):
    names = [f"f{i}" for i in range(8)]
    extra = "".join(f"\n\ndef {n}():\n    return '{n}'\n" for n in names)
    (project / "shop.py").write_text(SHOP + extra)
    (project / "test_shop.py").write_text(
        TESTS + "import shop\n" + "".join(f"assert shop.{n}() == '{n}'\n" for n in names)
    )
    assert prove("--max-runs", "3")["not_checked"]
    assert len(prove()["tested"]) == 8


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("tests/a.py", True), ("src/test_a.py", True), ("a_test.go", True), ("x/a.spec.ts", True),
        ("src/__tests__/a.js", True), ("FooTest.java", True), ("src/latest.py", False),
        ("src/contest.py", False), ("attest/a.py", False),
    ],
)  # fmt: skip
def test_test_files(path, expected):
    assert is_test_file(path) is expected


def test_rewind_there_and_back(project):
    assert loglens("run", PY, "test_shop.py").exit_code == 0
    (project / "new.py").write_text("x = 1\n")
    assert loglens("run", PY, "test_shop.py").exit_code == 0
    (project / ".gitignore").write_text("secret.txt\n")
    (project / "secret.txt").write_text("keep me")
    (project / "shop.py").write_text("broken(")
    (project / "new.py").unlink()
    (project / "deep").mkdir()
    (project / "deep" / "f.py").write_text("y = 2\n")
    status = subprocess.run(["git", "log", "--oneline"], capture_output=True).stdout
    assert "deep/f.py" in loglens("rewind").output
    assert loglens("rewind", "1", "--yes").exit_code == 0
    assert (project / "shop.py").read_text() == SHOP
    assert (project / "new.py").read_text() == "x = 1\n"
    assert not (project / "deep").exists()
    assert (project / "secret.txt").read_text() == "keep me"
    assert loglens("rewind", "--undo", "--yes").exit_code == 0
    assert (project / "shop.py").read_text() == "broken("
    assert (project / "deep" / "f.py").exists()
    assert not (project / "new.py").exists()
    assert subprocess.run(["git", "log", "--oneline"], capture_output=True).stdout == status


@pytest.mark.skipif(os.name != "posix", reason="Windows has no such right")
def test_rewind_keeps_what_may_run(project):
    script = project / "run.sh"
    script.write_text("one\n")
    script.chmod(0o755)
    assert loglens("run", PY, "test_shop.py").exit_code == 0
    script.write_text("two\n")
    script.chmod(0o600)
    (project / "shop.py").chmod(0o600)
    (project / "shop.py").write_text("broken(")
    assert loglens("rewind", "1", "--yes").exit_code == 0
    assert script.read_text() == "one\n" and script.stat().st_mode & 0o777 == 0o700
    assert (project / "shop.py").stat().st_mode & 0o777 == 0o600


def test_rewind_asks_and_reports(project):
    assert "No working state" in loglens("rewind").output
    loglens("run", PY, "test_shop.py")
    (project / "shop.py").write_text("x")
    assert loglens("rewind", "1").exit_code == 1  # nobody there to say yes
    assert (project / "shop.py").read_text() == "x"
    assert loglens("rewind", "9", "--yes").exit_code == 2
