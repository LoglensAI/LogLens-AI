"""`.loglens.toml` (#10), `check`, `same` and `logcheck`."""

import json
import re
import subprocess
import sys

import pytest
from typer.testing import CliRunner

from loglens.application.check import suggest, warnings_of
from loglens.application.same import compare
from loglens.application.settings import SettingsError, load_settings, parse_duration
from loglens.detection.logcheck import check_source
from loglens.interface.cli import app

PY = f'"{sys.executable}"'  # its folder may have a space in its name


@pytest.fixture(autouse=True)
def project(tmp_path, monkeypatch):
    folder = tmp_path / "p"
    folder.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=folder, check=True)
    monkeypatch.chdir(folder)
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("COLUMNS", "200")
    return folder


def loglens(*args):
    return CliRunner().invoke(app, list(args))


# -- .loglens.toml ---------------------------------------------------------------


def log_with(families, path):
    lines = [f"2026-01-01 10:{i // 60:02d}:{i % 60:02d} INFO api: ok {i}" for i in range(300)]
    words = ["disk", "network", "memory", "queue", "cache", "auth"][:families]
    lines += [
        f"2026-01-01 10:06:{i:02d} ERROR {w}: {w} failure in {w} layer" for i, w in enumerate(words)
    ]
    path.write_text("\n".join(lines) + "\n")


def test_order_of_flag_file_and_default(project, monkeypatch):
    monkeypatch.delenv("LOGLENS_MAX_CLUSTER_GROUPS", raising=False)
    log_with(5, project / "a.log")
    analyze = ("analyze", "a.log", "--no-model")
    assert loglens(*analyze).exit_code == 0
    (project / ".loglens.toml").write_text("[analyze]\nfail-on = 'error'\n")
    assert loglens(*analyze).exit_code == 2
    assert loglens(*analyze, "--fail-on", "critical").exit_code == 0
    # A bad value from the file is reported; the environment variable wins over it.
    (project / ".loglens.toml").write_text("[analyze]\nmax-cluster-groups = 'many'\n")
    assert loglens(*analyze).exit_code == 2
    monkeypatch.setenv("LOGLENS_MAX_CLUSTER_GROUPS", "50")
    assert loglens(*analyze).exit_code == 0


def test_config_does_not_show_a_typing_mistake_as_a_setting(project):
    file = project / ".loglens.toml"
    file.write_text("[analyze]\nfail-on = 'error'\n")
    good = loglens("config")
    assert good.exit_code == 0 and "analyze --fail-on = error" in good.output
    file.write_text("[analyze]\nfial-on = 'error'\n")
    for flags in ((), ("--json",)):
        wrong = loglens("config", *flags)
        assert wrong.exit_code == 2 and "fial-on" in wrong.output


def test_found_from_a_subfolder_and_in_pyproject(project, monkeypatch):
    (project / "pyproject.toml").write_text("[tool.loglens.analyze]\nlimit = 7\n")
    (project / "sub").mkdir()
    assert load_settings(project / "sub").commands == {"analyze": {"limit": 7}}
    (project / ".loglens.toml").write_text("[analyze]\nlimit = 8\n")
    assert load_settings(project / "sub").commands == {"analyze": {"limit": 8}}


def test_not_taken_from_outside_the_project(project):
    (project.parent / ".loglens.toml").write_text("[analyze]\nlimit = 1\n")
    assert load_settings(project).path is None


@pytest.mark.parametrize(
    ("text", "words"),
    [
        ("[analyze]\nlimitt = 3\n", "not an option"),
        ("[analyse]\nlimit = 3\n", "no command"),
        ("[analyze]\nturbo = 3\n", "true or false"),
        ("limit = 3\n", "must be a table"),
        ("[analyze\n", ".loglens.toml"),
        ("[analyze]\nrca = true\n", "for safety"),
        ("[mcp]\nallow-any = true\n", "for safety"),
        ("[autopilot]\nlive = true\n", "for safety"),
        ("[undo]\nyes = true\n", "for safety"),
    ],
)
def test_mistakes_are_reported(project, text, words):
    (project / ".loglens.toml").write_text(text)
    result = loglens("analyze", "a.log")
    assert result.exit_code == 2
    said = re.sub(r"\x1b\[[\d;]*m", "", result.output)  # GitHub has colours
    assert words in " ".join(said.replace("│", " ").split())
    assert loglens("version").exit_code == 0


def test_durations():
    assert [parse_duration(x, "") for x in (5, "90s", "10m", "2h", "1.5m")] == [
        5,
        90,
        600,
        7200,
        90,
    ]
    for bad in ("soon", "5x", None):
        with pytest.raises(SettingsError):
            parse_duration(bad, "here")


# -- check -------------------------------------------------------------------------


def checks(*args):
    result = loglens("check", "--json", *args)
    return {c["name"]: c for c in json.loads(result.stdout)["checks"]}, result.exit_code


def test_unchanged_checks_are_not_run_again(project, tmp_path):
    count = tmp_path / "count"
    (project / "a.py").write_text("x = 1\n")
    (project / ".loglens.toml").write_text(
        f"[check.a]\nrun = '''{PY} -c \"open(r'{count}', 'a').write('x')\"'''\nfiles = ['*.py']\n"
    )
    assert checks()[0]["a"]["status"] == "passed"
    assert checks()[0]["a"]["status"] == "same"
    (project / "notes.txt").write_text("other")
    assert checks()[0]["a"]["status"] == "same"
    (project / "a.py").write_text("x = 2\n")
    assert checks()[0]["a"]["status"] == "passed"
    assert checks("--all")[0]["a"]["status"] == "passed"
    assert count.read_text() == "xxx"


def test_new_warnings_fail_and_old_ones_do_not(project):
    (project / "w.txt").write_text("a.c:3: warning: old thing\n")
    (project / ".loglens.toml").write_text(
        f"[check.b]\nrun = '''{PY} -c \"print(open('w.txt').read())\"'''\nmax-new-warnings = 0\n"
    )
    assert checks()[1] == 0
    (project / "w.txt").write_text("a.c:9: warning: old thing\nb.c:1: warning: new thing\n")
    found, code = checks()
    assert (found["b"]["status"], code) == ("warnings", 1)
    assert found["b"]["new_warnings"] == ["b.c:1: warning: new thing"]
    assert checks("--accept-warnings")[1] == 0
    (project / "w.txt").write_text("b.c:1: warning: new thing\n")
    assert checks()[1] == 0  # one was fixed ...
    (project / "w.txt").write_text("a.c:9: warning: old thing\nb.c:1: warning: new thing\n")
    assert checks()[1] == 1  # ... and may not come back


def test_optional_and_too_slow(project):
    (project / ".loglens.toml").write_text(
        f"[check.a]\nrun = '''{PY} -c \"import time; time.sleep(30)\"'''\ntimeout = '1s'\noptional = true\n"
        f"[check.b]\nrun = '''{PY} -c \"raise SystemExit(3)\"'''\n"
    )
    found, code = checks()
    assert (found["a"]["status"], found["a"]["ok"]) == ("timeout", True)
    assert (found["b"]["status"], code) == ("failed", 1)
    assert checks("a")[1] == 0
    assert loglens("check", "nope").exit_code == 2


def test_what_counts_as_a_warning():
    text = [
        "x.py:3: DeprecationWarning: old", "foo.c:1:2: warning: unused", "0 warnings", "3 warnings in 2s",
        "=== warnings summary ===", "warnings.warn('x')", "no warnings found", "npm WARN deprecated a@1",
    ]  # fmt: skip
    assert list(warnings_of(text).values()) == [text[0], text[1], text[7]]


def test_own_warnings_file_does_not_cause_another_run(project):
    (project / ".loglens.toml").write_text(
        "[check.a]\nrun = 'echo \"warning: old\"'\nmax-new-warnings = 0\n"
    )
    assert checks()[0]["a"]["status"] == "passed"  # writes the file
    assert checks()[0]["a"]["status"] == "same"
    (project / ".loglens-warnings.json").write_text('{"a": []}')  # a colleague allows none
    assert checks()[0]["a"]["status"] == "warnings"


def test_suggested_checks(project):
    (project / "pyproject.toml").write_text(
        "[dependency-groups]\ndev = ['ruff', 'mypy', 'pytest']\n"
    )
    (project / "package.json").write_text('{"scripts": {"test": "vitest", "build": "vite build"}}')
    assert dict(suggest(project)) == {
        "lint": "ruff check .", "types": "mypy .", "tests": "python -m pytest -q",
        "js-test": "npm run test", "js-build": "npm run build",
    }  # fmt: skip
    assert loglens("check", "--init").exit_code == 0
    assert len(load_settings(project).checks) == 5
    assert loglens("check", "--init").exit_code == 1  # never overwrites


def test_suggested_checks_without_settings_files(project):
    (project / "test_a.py").write_text("def test_a(): pass\n")
    assert suggest(project) == [("tests", "python -m pytest -q")]


# -- same ----------------------------------------------------------------------------


def test_differences_worst_first():
    saved = {
        "system": "Linux x86_64", "tools": {"python": "3.12.1", "node": "20.1.0", "make": "4.3"},
        "python-packages": {"a": "1.2.3", "b": "2.0.0", "c": "1.0.0", "d": "1.0"}, "settings": ["DB", "KEY"],
    }  # fmt: skip
    here = {
        "system": "Darwin arm64", "tools": {"python": "3.10.1", "make": "4.4"},
        "python-packages": {"a": "1.2.4", "b": "3.0.0", "d": "1.0"}, "npm-packages": {},
    }  # fmt: skip
    found = compare(saved, here, {"DB"})
    assert [(d.level, d.what) for d in found] == [
        ("stops", "setting KEY"), ("stops", "node"), ("stops", "c"),
        ("may matter", "python"), ("may matter", "b"), ("may matter", "system"),
        ("small", "make"), ("small", "a"),
    ]  # fmt: skip


def test_save_and_compare_without_values(project, monkeypatch):
    (project / "app.py").write_text(
        'import os\nDB = os.environ["SHOP_DB"]\nX = os.environ.get("MAYBE")\n'
    )
    (project / ".env.example").write_text("API_KEY=\n")
    monkeypatch.setenv("SHOP_DB", "postgres://secret-value")
    monkeypatch.setenv("API_KEY", "secret-value")
    assert loglens("same", "--save").exit_code == 0
    text = (project / "loglens.lock.json").read_text()
    assert "secret-value" not in text
    assert json.loads(text)["settings"] == ["API_KEY", "SHOP_DB"]
    assert loglens("same").exit_code == 0
    monkeypatch.delenv("SHOP_DB")
    result = loglens("same")
    assert result.exit_code == 1
    assert "SHOP_DB" in result.output


# -- logcheck ---------------------------------------------------------------------------


def rules(path, text):
    return [(f.line, f.rule) for f in check_source(path, text)]


def test_python_rules():
    text = """
import logging
log = logging.getLogger("x")
def f(user, password, tokens):
    log.info("login %s", user)
    log.info("login %s %s", user, password)
    log.info(f"login {user}")
    log.debug("tokens %d, name %s", len(tokens), password_name)
    log.error("failed")
    log.info("password changed for %s", user)
    log.info({"api_key": user.api_key})
    try:
        g()
    except Exception:
        pass
    try:
        g()
    except KeyError:
        pass
    try:
        g()
    except Exception:
        pass  # the cache is optional
    try:
        g()
    except Exception as exc:
        log.error("could not read: %s", exc)
    try:
        g()
    except Exception:
        log.exception("could not read")
    try:
        g()
    except Exception as exc:
        log.error("could not read %s", exc)
        raise
    print(f"{password}")
    log.info("pw %s", password)  # loglens: ok
"""
    assert rules("a.py", text) == [
        (6, "secret"), (7, "not-grouped"), (9, "says-nothing"), (11, "secret"),
        (14, "silent"), (27, "no-trace"),
    ]  # fmt: skip


def test_javascript_rules():
    text = """try { a() } catch (e) {}
try { a() } catch { }
try { a() } catch (e) { report(e) }
console.log("token", user.accessToken)
console.log("the token is gone")
logger.info(`user ${user.password}`)
console.log("n", tokenCount)
"""
    assert rules("a.ts", text) == [(1, "silent"), (2, "silent"), (4, "secret"), (6, "secret")]


def test_broken_files_are_skipped():
    assert rules("a.py", "def (") == []


def test_accepted_findings_survive_moved_lines(project):
    (project / "a.py").write_text("import logging\nlogging.error('failed')\n")
    assert loglens("logcheck").exit_code == 1
    assert loglens("logcheck", "--accept").exit_code == 0
    (project / "a.py").write_text("import logging\n\n# more\n\nlogging.error('failed')\n")
    assert loglens("logcheck").exit_code == 0
    (project / "a.py").write_text(
        "import logging\nlogging.error('failed')\nlogging.error('oops')\n"
    )
    result = loglens("logcheck", "--json")
    assert [f["line"] for f in json.loads(result.stdout)["findings"]] == [3]
