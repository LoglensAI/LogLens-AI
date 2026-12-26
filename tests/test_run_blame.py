"""`loglens run`, `blame`, `undo` and `fixes` on real projects in a temp folder."""

import json
import os
import subprocess
import sys
import time

import pytest
from typer.testing import CliRunner

from loglens.infrastructure.project_state import compose, set_dotenv
from loglens.interface.cli import app

PY = sys.executable


@pytest.fixture
def project(tmp_path, monkeypatch):
    folder = tmp_path / "shop"
    folder.mkdir()
    monkeypatch.chdir(folder)
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("COLUMNS", "200")
    return folder


def loglens(*args):
    return CliRunner().invoke(app, list(args))


def blame(*args):
    result = loglens("blame", "--yes", "--json", *args)
    assert result.stdout, result.output
    return json.loads(result.stdout.strip().splitlines()[-1])


def git(*args):
    subprocess.run(
        ["git", "-c", "user.email=a@b.c", "-c", "user.name=a", *args],
        check=True, capture_output=True,
    )  # fmt: skip


GOOD = """\
def total(items):
    out = 0
    for price, qty in items:
        out += price * qty
    return out


def tax(amount):
    return round(amount * 0.18, 2)


assert total([(10, 3), (5, 2)]) == 40, "total is wrong"
assert tax(100) == 18.0, "tax is wrong"
print("ok")
"""


def write_modules(change=""):
    for i in range(6):
        body = "\n\n".join(f"def f{j}(x):\n    return x + {j}{change}" for j in range(5))
        with open(f"m{i}.py", "w", encoding="utf-8") as fh:
            fh.write(body + "\n")


def test_exit_code_and_output_pass_through(project):
    result = loglens("run", PY, "-c", "print('hello'); raise SystemExit(7)")
    assert result.exit_code == 7
    assert "hello" in result.stdout


def test_options_after_the_command_belong_to_the_command(project):
    result = loglens("run", PY, "-c", "import sys; print(sys.argv[1:])", "--json", "-q", "--help")
    assert "['--json', '-q', '--help']" in result.stdout


def test_unknown_command_is_reported_not_raised(project):
    result = loglens("run", "no-such-command-xyz")
    assert result.exit_code == 127


def test_finds_the_one_guilty_edit_and_undoes_only_that(project):
    write_modules()
    (project / "shop.py").write_text(GOOD)
    assert loglens("run", PY, "shop.py").exit_code == 0

    write_modules(change="  # tidy")
    bad = GOOD.replace("price * qty", "price + qty").replace("0.18, 2", "0.180, 2")
    (project / "shop.py").write_text("RATE = 1\n" + bad)
    failed = loglens("run", PY, "shop.py")
    assert failed.exit_code == 1
    assert "total is wrong" in failed.output

    before = {p.name: p.read_bytes() for p in project.iterdir() if p.is_file()}
    cause = blame()
    assert {p.name: p.read_bytes() for p in project.iterdir() if p.is_file()} == before
    assert cause["verdict"] == "found"
    assert [c["what"] for c in cause["culprits"]] == ["shop.py line 5"]
    assert "price + qty" in cause["culprits"][0]["diff"]
    assert cause["adding_it_breaks"] and cause["removing_it_fixes"]
    assert cause["changes_considered"] > 30
    assert cause["runs"] < 20

    assert loglens("undo", "--yes").exit_code == 0
    text = (project / "shop.py").read_text()
    assert text == "RATE = 1\n" + GOOD.replace("0.18, 2", "0.180, 2")
    assert "# tidy" in (project / "m3.py").read_text()


def test_two_separate_bugs_are_both_found(project):
    source = "a = 1\nb = 1\nc = 1\nif a != 1: print('ValueError: a'); raise SystemExit(1)\n"
    source += "if c != 1: print('ValueError: a'); raise SystemExit(1)\n"
    (project / "x.py").write_text(source)
    loglens("run", PY, "x.py")
    (project / "x.py").write_text(source.replace("a = 1\nb", "a = 2\nb").replace("c = 1", "c = 2"))
    loglens("run", PY, "x.py")
    cause = blame()
    assert [c["what"] for c in cause["culprits"]] == ["x.py line 1", "x.py line 3"]
    assert cause["removing_it_fixes"]


def test_changed_dotenv_value_without_storing_secrets(project, tmp_path):
    (project / ".gitignore").write_text(".env\n")
    (project / ".env").write_text("PORT=8000\nAPI_KEY=verysecret1234\nDEBUG=0\n")
    (project / "app.py").write_text(
        "cfg = dict(x.strip().split('=', 1) for x in open('.env'))\nprint(int(cfg['PORT']))\n"
    )
    assert loglens("run", PY, "app.py").exit_code == 0
    (project / ".env").write_text("PORT=80OO\nAPI_KEY=othersecret5678\nDEBUG=1\n")
    loglens("run", PY, "app.py")
    cause = blame()
    assert [c["what"] for c in cause["culprits"]] == ["PORT in .env: 8000 -> 80OO"]
    assert cause["not_testable"] == ["API_KEY in .env: <hidden> -> <hidden>"]
    assert loglens("undo", "--yes").exit_code == 0
    assert (project / ".env").read_text() == "PORT=8000\nAPI_KEY=othersecret5678\nDEBUG=1\n"
    for folder, _dirs, names in os.walk(tmp_path / "state"):
        for name in names:
            with open(os.path.join(folder, name), "rb") as fh:
                data = fh.read()
            assert b"verysecret" not in data and b"othersecret" not in data


def test_changed_environment_variable(project, monkeypatch):
    (project / "app.py").write_text("import os\nprint(int(os.environ['WORKERS']))\n")
    monkeypatch.setenv("WORKERS", "4")
    loglens("run", PY, "app.py")
    monkeypatch.setenv("WORKERS", "four")
    monkeypatch.setenv("UNRELATED", "1")
    loglens("run", PY, "app.py")
    assert [c["what"] for c in blame()["culprits"]] == ["environment variable WORKERS: 4 -> four"]


def test_uses_commits_when_there_was_no_good_run(project):
    git("init", "-q")
    (project / "shop.py").write_text(GOOD)
    git("add", "-A")
    git("commit", "-qm", "good")
    (project / "shop.py").write_text(GOOD.replace("0.18", "0.81"))
    git("commit", "-qam", "bad")
    loglens("run", PY, "shop.py")
    status = subprocess.run(["git", "status", "--porcelain"], capture_output=True).stdout
    cause = blame()
    assert cause["compared_with"].startswith("commit ")
    assert [c["what"] for c in cause["culprits"]] == ["shop.py line 9"]
    assert subprocess.run(["git", "status", "--porcelain"], capture_output=True).stdout == status
    assert loglens("undo", "--yes").exit_code == 0


def test_undo_refuses_when_the_file_was_edited_since(project):
    (project / "shop.py").write_text(GOOD)
    loglens("run", PY, "shop.py")
    (project / "shop.py").write_text(GOOD.replace("0.18", "0.81"))
    loglens("run", PY, "shop.py")
    assert blame()["verdict"] == "found"
    newer = GOOD.replace("0.18", "0.81") + "# more work\n"
    (project / "shop.py").write_text(newer)
    result = loglens("undo", "--yes")
    assert result.exit_code == 1
    assert "edited after the check" in result.output
    assert (project / "shop.py").read_text() == newer


def test_cause_outside_the_project_is_said_plainly(project, tmp_path):
    service = tmp_path / "service"
    service.write_text("up")
    (project / "app.py").write_text(f"open({str(service)!r}).read()\n")
    loglens("run", PY, "app.py")
    service.unlink()
    (project / "app.py").write_text(f"x = 1\nopen({str(service)!r}).read()\n")
    loglens("run", PY, "app.py")
    assert blame()["verdict"] == "outside"


def test_remembers_a_fix_and_offers_it_in_another_project(project, tmp_path, monkeypatch):
    (project / "app.py").write_text("raise RuntimeError('pool is closed')\n")
    loglens("run", PY, "app.py")
    (project / "app.py").write_text("print('fixed')\n")
    fixed = loglens("run", PY, "app.py")
    assert "I'll remember what did it" in fixed.output
    other = tmp_path / "other"
    other.mkdir()
    monkeypatch.chdir(other)
    (other / "job.py").write_text("raise RuntimeError('pool is closed')\n")
    again = loglens("run", PY, "job.py")
    assert "You fixed this before" in again.output
    assert "pool is closed" in loglens("fixes").output
    loglens("fixes", "--forget")
    assert json.loads(loglens("fixes", "--json").stdout) == []


def test_failure_that_goes_away_by_itself_is_called_unreliable(project, tmp_path):
    flag = tmp_path / "flag"
    (project / "app.py").write_text(
        f"import os\nif not os.path.exists({str(flag)!r}):\n    raise RuntimeError('late')\n"
    )
    loglens("run", PY, "app.py")
    flag.write_text("")
    assert "unreliable" in loglens("run", PY, "app.py").output


def test_blame_needs_permission_to_run_again(project):
    loglens("run", PY, "-c", "raise SystemExit(1)")
    result = loglens("blame")
    assert result.exit_code == 1
    assert "--yes" in result.output


def test_blame_without_any_run(project):
    result = loglens("blame", "--yes")
    assert result.exit_code == 1
    assert "No failed command" in result.output


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (b"a\nb\nc\n", b"a\nB\nc\nd\n"),
        (b"a\nb", b"a\nb\nc"),
        (b"a\r\nb\r\n", b"a\r\nx\r\nb\r\n"),
        (b"", b"a\n"),
        (b"a\x0cb\nc\n", b"a\x0cb\nd\n"),
        (b"x\n" * 5, b"y\nx\nx\nx\nz\n"),
    ],
)
def test_compose_with_all_or_no_edits(project, tmp_path, old, new):
    from loglens.infrastructure.project_state import Project

    p = Project(project, tmp_path / "s")
    (project / "f.txt").write_bytes(old)
    a = p.store_files()
    (project / "f.txt").write_bytes(new)
    b = p.store_files()
    spans = [c.span for c in p.file_changes(a, b)]
    if None not in spans:
        assert compose(old, new, spans) == new
        assert compose(old, new, []) == old


def test_set_dotenv_keeps_everything_else():
    text = "# note\nexport A=1 \nB='x y'\n"
    assert set_dotenv(text, "A", "2") == "# note\nexport A=2 \nB='x y'\n"
    assert set_dotenv(text, "A", None) == "# note\nB='x y'\n"
    assert set_dotenv("A=1", "C", "3") == "A=1\nC=3\n"


@pytest.mark.skipif(os.name != "posix", reason="POSIX signals")
def test_stopped_run_is_not_a_failure_but_a_crash_is(project):
    code = "import os, signal; os.kill(os.getpid(), signal.{})"
    assert loglens("run", PY, "-c", code.format("SIGTERM")).exit_code == 143
    assert "No failed command" in loglens("blame", "--yes").output
    crashed = loglens("run", PY, "-c", code.format("SIGSEGV"))
    assert crashed.exit_code == 139
    assert "LogLens: failed" in crashed.output


@pytest.mark.skipif(os.name != "posix", reason="POSIX terminals")
def test_command_keeps_its_terminal(project):
    code = "import sys; print(sys.stdout.isatty()); print('\\033[31mred\\033[0m'); sys.exit(3)"
    # In a process of its own: pty.spawn forks, and here other threads may run.
    spawn = "import os, pty, sys; sys.exit(os.waitstatus_to_exitcode(pty.spawn(sys.argv[1:])))"
    done = subprocess.run(
        [PY, "-c", spawn, PY, "-m", "loglens", "run", PY, "-c", code],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=120,
    )
    out = done.stdout
    assert done.returncode == 3
    assert b"True\r\n" in out
    assert b"\x1b[31mred" in out


def test_quick_edit_of_the_same_size_is_noticed(project, tmp_path):
    from loglens.infrastructure.project_state import Project

    # git compares times in whole seconds: save, edit within that second, look later.
    p = Project(project, tmp_path / "s")
    (project / "a.py").write_text("print(0)\n")
    p.store_files()
    time.sleep(1.05 - time.time() % 1)
    (project / "a.py").write_text("print(1)\n")
    first = p.store_files()
    (project / "a.py").write_text("print(2)\n")
    time.sleep(1.05 - time.time() % 1)
    assert p.store_files() != first


def test_git_worktree(project, tmp_path, monkeypatch):
    git("init", "-q")
    (project / "a.py").write_text("print(1 / 1)\n")
    git("add", "-A")
    git("commit", "-qm", "good")
    git("worktree", "add", "-q", str(tmp_path / "second"))
    monkeypatch.chdir(tmp_path / "second")
    loglens("run", PY, "a.py")
    with open("a.py", "w") as fh:
        fh.write("print(1 / 0)\n")
    loglens("run", PY, "a.py")
    assert [c["what"] for c in blame()["culprits"]] == ["a.py line 1"]


def test_demo_finds_the_planted_bug_and_leaves_nothing_behind(project, tmp_path):
    result = loglens("blame", "--demo")
    assert result.exit_code == 0
    assert "price.py line 4" in result.output
    assert "price + qty" in result.output
    assert "your version without only this: works" in result.output
    assert list(project.iterdir()) == []
    assert not (tmp_path / "state").exists()


def test_out_of_runs_is_never_presented_as_proof(project):
    write_modules()
    (project / "shop.py").write_text(GOOD)
    loglens("run", PY, "shop.py")
    write_modules(change="  # tidy")
    (project / "shop.py").write_text(GOOD.replace("price * qty", "price + qty"))
    loglens("run", PY, "shop.py")
    result = loglens("blame", "--yes", "--max-runs", "3")
    assert result.exit_code == 1
    assert "Not proven" in result.output
    assert "broke it" not in result.output
    assert loglens("undo", "--yes").exit_code == 1


def test_starts_from_the_newest_commit_that_works(project):
    git("init", "-q")
    (project / "shop.py").write_text(GOOD)
    git("add", "-A")
    git("commit", "-qm", "0")
    loglens("run", PY, "shop.py")
    for i in range(1, 9):
        text = f"# commit {i}\n" + GOOD
        (project / "shop.py").write_text(text.replace("0.18,", "0.81,") if i >= 6 else text)
        git("commit", "-qam", str(i))
    loglens("run", PY, "shop.py")
    cause = blame()
    assert [c["what"] for c in cause["culprits"]] == ["shop.py line 10"]
    assert cause["adding_it_breaks"] and cause["removing_it_fixes"]


def test_half_a_rename_is_not_blamed(project):
    """Names used across files only work together; the real bug is elsewhere."""
    (project / "lib.py").write_text("def old_name(x):\n    return x\n\n\nLIMIT = 5\n")
    use = "from lib import LIMIT, old_name\n\nassert old_name(5) == LIMIT, 'limit'\n"
    (project / "use.py").write_text(use)
    loglens("run", PY, "use.py")
    (project / "lib.py").write_text("def renamed(x):\n    return x\n\n\nLIMIT = 6000\n")
    (project / "use.py").write_text(use.replace("old_name", "renamed"))
    loglens("run", PY, "use.py")
    cause = blame()
    assert [c["what"] for c in cause["culprits"]] == ["lib.py line 5"]
    assert cause["removing_it_fixes"]


def test_guilty_line_in_a_file_that_cannot_go_back_as_a_whole(project):
    """use.py needs the new lib.py and the other way round; one line in use.py is wrong."""
    (project / "lib.py").write_text("def area(w, h):\n    return w * h\n")
    (project / "use.py").write_text(
        "from lib import area\n\nw = 2\nprint('start')\nh = 3\nprint('go')\n"
        "got = area(w, h)\nassert got == 6, f'area is {got}'\n"
    )
    loglens("run", PY, "use.py")
    (project / "lib.py").write_text("def area_of(size):\n    return size[0] * size[1]\n")
    (project / "use.py").write_text(
        "from lib import area_of\n\nw = 2\nprint('start')\nh = 5\nprint('go')\n"
        "got = area_of((w, h))\nassert got == 6, f'area is {got}'\n"
    )
    loglens("run", PY, "use.py")
    cause = blame()
    assert [c["what"] for c in cause["culprits"]] == ["use.py line 5"]
    assert cause["removing_it_fixes"]


PYTEST = (PY, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-p", "no:asyncio")


def test_pytest_blame_runs_only_the_failing_tests(project, tmp_path):
    count = tmp_path / "count"
    (project / "shop.py").write_text("RATE = 18\nNAME = 'a'\n")
    (project / "test_slow.py").write_text(
        f"def test_slow():\n    open({str(count)!r}, 'a').write('x')\n"
    )
    (project / "test_shop.py").write_text(
        "import shop\n\ndef test_rate():\n    assert shop.RATE == 18\n"
    )
    assert loglens("run", *PYTEST).exit_code == 0
    (project / "shop.py").write_text("RATE = 81\nNAME = 'a'\nMORE = 1\n")
    # New tests, one of them failing for the same reason: not there in the good version.
    with open("test_shop.py", "a") as fh:
        fh.write("\ndef test_new():\n    assert shop.RATE + shop.MORE == 19\n")
    loglens("run", *PYTEST)
    assert count.read_text() == "xx"
    cause = blame()
    assert cause["only_failing_tests"] == 2
    assert [c["what"] for c in cause["culprits"]] == ["shop.py line 1"]
    assert cause["removing_it_fixes"]
    undone = loglens("undo", "--yes")
    assert undone.exit_code == 0
    assert "Run the whole suite" in undone.output
    assert count.read_text() == "xx"  # the slow test never ran again


def test_pytest_failure_that_needs_the_other_tests(project):
    (project / "shop.py").write_text("RESET = True\n")
    (project / "test_a.py").write_text(
        "import shop\n\nseen = []\n\ndef test_first():\n    seen.append(1)\n"
        "    if shop.RESET:\n        seen.clear()\n\n"
        "def test_second():\n    assert seen == []\n"
    )
    assert loglens("run", *PYTEST).exit_code == 0
    (project / "shop.py").write_text("RESET = False\n")
    loglens("run", *PYTEST)
    cause = blame()
    assert cause["only_failing_tests"] == 0
    assert [c["what"] for c in cause["culprits"]] == ["shop.py line 1"]


def test_always_failing_is_not_blamed_on_a_change(project):
    git("init", "-q")
    for i in range(3):
        (project / "test_a.py").write_text(f"# {i}\ndef test_a():\n    assert 1 == 2\n")
        git("add", "-A")
        git("commit", "-qm", str(i))
    (project / "test_a.py").write_text("# x\ndef test_a():\n    assert 1 == 2\n")
    loglens("run", *PYTEST)
    result = loglens("blame", "--yes")
    assert result.exit_code == 1
    assert "no recent change broke it" in " ".join(result.output.split())


def test_other_pytest_options_are_kept(project):
    from loglens.application.run_memory import only_these_tests

    (project / "tests").mkdir()
    ids = ["tests/t.py::test_a"]
    argv = ["python", "-m", "pytest", "-x", "tests", "-k", "tests", "--cov=shop", "-n", "2"]
    assert only_these_tests(argv, ids, project) == [
        "python", "-m", "pytest", "-x", "-k", "tests", "-n", "2", *ids,
    ]  # fmt: skip
    assert only_these_tests(["npm", "test"], ids, project) is None
    assert only_these_tests(["pytest"], [], project) is None


def test_sealed_blame_and_run(project, tmp_path):
    from loglens.infrastructure import seal

    if seal.available():
        pytest.skip(seal.available())
    outside = tmp_path / "outside"
    (project / "shop.py").write_text(
        f"{GOOD}\ntry:\n    open({str(outside)!r}, 'a').write('x')\nexcept OSError:\n    pass\n"
    )
    assert loglens("run", "--sealed", PY, "shop.py").exit_code == 0
    text = (project / "shop.py").read_text()
    (project / "shop.py").write_text(text.replace("price * qty", "price + qty"))
    assert loglens("run", "--sealed", PY, "shop.py").exit_code == 1
    cause = blame("--sealed", PY, "shop.py")
    assert [c["what"] for c in cause["culprits"]] == ["shop.py line 4"]
    assert not outside.exists()
