"""`loglens debug` and `loglens errors`, with real programs."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

SHOP = Path(__file__).parent / "data" / "culprit_shop.py"


@pytest.fixture
def project(tmp_path, monkeypatch):
    folder = tmp_path / "shopping"
    folder.mkdir()
    shutil.copy(SHOP, folder / "shop.py")
    for args in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "First version"]):
        subprocess.run(["git", "-c", "user.name=Ann", "-c", "user.email=a@b", *args], cwd=folder)
    monkeypatch.chdir(folder)
    return folder


def loglens(*args):
    env = {**os.environ, "COLUMNS": "200", "PYTHONIOENCODING": "utf-8"}
    return subprocess.run(
        [sys.executable, "-m", "loglens.interface.cli", *args],
        capture_output=True, text=True, encoding="utf-8", env=env, timeout=120,
    )  # fmt: skip


def found(*args):
    done = loglens("debug", "--json", *args)
    return done, json.loads(done.stdout.splitlines()[-1])


def test_a_crash(project):
    (project / "main.py").write_text("import shop\nshop.handle(3)\n")
    done = loglens("debug", sys.executable, "main.py")
    assert done.returncode == 1
    for text in (
        "The cause",
        "shop.py:14 in load_user",
        "Ann: First version",
        "shop.py:22 in greet",
    ):
        assert text in done.stdout, done.stdout
    assert "Traceback" in done.stderr  # the program's own output is untouched
    done = loglens("errors")
    assert "shop.py:14" in done.stdout
    assert loglens("errors", "--fixed", "1").returncode == 0
    assert "No errors" in loglens("errors").stdout
    loglens("debug", sys.executable, "main.py")
    assert "came back" in loglens("errors").stdout


def test_failing_tests_logged_errors_and_threads(project):
    (project / "test_a.py").write_text("import shop\ndef test_a():\n    assert shop.handle(3)\n")
    _done, out = found(sys.executable, "-m", "pytest", "-q", "test_a.py")
    assert out["findings"][0]["how"] == "test test_a.py::test_a"
    (project / "main.py").write_text(
        "import logging, threading, shop\n"
        "try: shop.add(1)\n"
        "except TypeError: logging.exception('no')\n"
        "t = threading.Thread(target=shop.nm); t.start(); t.join()\n"
    )
    done, out = found(sys.executable, "main.py")
    assert done.returncode == 0
    assert [f["how"] for f in out["findings"]] == ["logged", "crash in a thread"]


def test_steps(project):
    (project / "main.py").write_text("import shop\nshop.idx([1, 2])\n")
    _done, out = found("--steps", sys.executable, "main.py")
    changed = [h[4] for h in out["findings"][0]["history"]]
    assert {"i": "2"} in changed


def test_a_program_that_works_is_not_disturbed(project):
    done = loglens("debug", sys.executable, "-c", "print('fine')")
    assert (done.returncode, done.stdout) == (0, "fine\n")


def test_the_projects_own_sitecustomize_still_runs(project, monkeypatch):
    (project / "site").mkdir()
    (project / "site" / "sitecustomize.py").write_text("import builtins; builtins.HELLO = 1\n")
    monkeypatch.setenv("PYTHONPATH", str(project / "site"))
    assert loglens("debug", sys.executable, "-c", "print(HELLO)").stdout == "1\n"


@pytest.mark.skipif(shutil.which("node") is None, reason="needs node")
def test_other_languages(project):
    (project / "app.js").write_text("function total(cart) {\n  return cart.items;\n}\ntotal();\n")
    done, out = found("node", "app.js")
    assert done.returncode == 1
    assert out["findings"][0]["broke"]["line"] == 2
    assert out["findings"][0]["error"].startswith("TypeError: Cannot read")
