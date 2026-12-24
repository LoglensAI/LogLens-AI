"""`loglens dev`, `loglens ship` and `loglens setup`."""

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from loglens.application.events import EventStore
from loglens.infrastructure.metrics_store import MetricsStore
from loglens.interface.cli import app
from loglens.interface.ship_cmd import _ENTRY, _with_init

SHOP = Path(__file__).parent / "data" / "culprit_shop.py"


def loglens(*args, env=None):
    return subprocess.run(
        [sys.executable, "-m", "loglens.interface.cli", *args], capture_output=True, text=True,
        encoding="utf-8", timeout=120, env={**os.environ, "COLUMNS": "200", "PYTHONIOENCODING": "utf-8", **(env or {})},
    )  # fmt: skip


@pytest.fixture
def project(tmp_path, monkeypatch):
    root = tmp_path / "shop"
    root.mkdir()
    shutil.copy(SHOP, root / "shop.py")
    monkeypatch.chdir(root)

    def git(*args):
        subprocess.run(
            ["git", "-c", "user.name=a", "-c", "user.email=a@b", *args],
            cwd=root,
            check=True,
            capture_output=True,
        )

    git("init", "-q", "-b", "main")
    git("add", "-A")
    git("commit", "-qm", "x")
    return root, git


# -- dev -----------------------------------------------------------------------------


def test_dev_explains_errors_while_the_program_goes_on(project):
    root, _git = project
    (root / "server.py").write_text(
        "import logging, shop, time\nprint('ready')\n"
        "for _ in range(3):\n    try: shop.handle(3)\n    except TypeError: logging.exception('request failed')\n"
        "time.sleep(0.5)\nprint('still here')\n"
    )
    done = loglens("dev", sys.executable, "server.py")
    assert done.returncode == 0 and done.stdout == "ready\nstill here\n"
    assert done.stderr.count("● TypeError") == 1  # a storm is told once
    assert "shop.py:14" in done.stderr and "load_user() returns None here" in done.stderr
    assert EventStore("shop").entries()[0]["count"] == 3


@pytest.mark.skipif(shutil.which("node") is None, reason="needs node")
def test_dev_with_another_language(project):
    root, _git = project
    (root / "app.js").write_text(
        "function total(cart) {\n  return cart.items;\n}\ntry { total(); } catch (e) { console.error(e); }\nconsole.log('on');\n"
    )
    done = loglens("dev", "node", "app.js")
    assert "● TypeError: Cannot read" in done.stderr and "app.js:2" in done.stderr
    assert EventStore("shop").entries()[0]["broke"]["line"] == 2


# -- ship ----------------------------------------------------------------------------


def test_ship_check(project):
    root, git = project
    run = f'"{sys.executable}" -c pass'
    (root / ".loglens.toml").write_text(f"[check.a]\nrun = '''{run}'''\n")
    done = loglens("ship", "check", "--json")
    rows = {r["title"]: r["state"] for r in json.loads(done.stdout)["rows"]}
    assert (
        done.returncode == 1
        and rows["Files that are not committed"] == "no"
        and rows["Check a"] == "yes"
    )
    git("add", "-A")
    git("commit", "-qm", "y")
    done = loglens("ship", "check")
    assert done.returncode == 0 and "It can go out" in done.stdout, done.stdout
    git("checkout", "-qb", "work")
    (root / "db.py").write_text(
        "def f(db, n):\n    db.execute(f\"DELETE FROM a WHERE b = '{n}'\")\n"
    )
    git("add", "-A")
    git("commit", "-qm", "z")
    done = loglens("ship", "check", "--skip-checks")
    assert done.returncode == 1 and "db.py:2" in done.stdout


def fill(store, start, end, errors=(), failing=0, slow=0.05, signs=()):
    """A minute of traffic every second: 10 requests, some of them failing."""
    for i, t in enumerate(range(int(start), int(end) + 1)):
        rows = [("http_requests_total", {"job": "api", "status": "200"}, t, i * (10 - failing)),
                ("http_requests_total", {"job": "api", "status": "500"}, t, i * failing)]  # fmt: skip
        for le in (0.1, 1.0, 5.0):
            rows.append(
                (
                    "http_request_duration_seconds_bucket",
                    {"job": "api", "le": str(le)},
                    t,
                    i * 10 if slow <= le else 0,
                )
            )
        rows.append(
            ("http_request_duration_seconds_bucket", {"job": "api", "le": "+Inf"}, t, i * 10)
        )
        rows += [
            ("loglens_errors_total", {"job": "api", "error": e, "where": w}, t, 1)
            for e, w in errors
        ]
        rows += [
            ("loglens_anomalies_total", {"job": "api", "level": "ERROR", "why": w}, t, n)
            for w, n in signs
        ]
        store.append(rows)


@pytest.mark.parametrize(
    ("after", "said", "code"),
    [
        ({"errors": [("KeyError", "a.py:7")]}, "No worse than before", 0),  # known; the line moved
        ({"errors": [("KeyError", "b.py:1")]}, "new error KeyError at b.py:1", 1),
        ({"failing": 3}, "of the requests fail", 1),
        ({"slow": 3.0}, "requests take", 1),
        ({"signs": [("new", 2), ("on", 9)]}, "No worse than before", 0),  # as many as before
        ({"signs": [("new", 3), ("on", 9)]}, "a new kind of error", 1),
        ({"signs": [("new", 2), ("stopped", 1)]}, "something stopped", 1),
    ],
)
def test_ship_watch(tmp_path, monkeypatch, after, said, code):
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "state"))
    store, now = MetricsStore(), time.time()
    fill(store, now - 600, now - 1, errors=[("KeyError", "a.py:5")], signs=[("new", 2), ("on", 5)])  # fmt: skip
    # Traffic of the new version is written ahead, so that the test need not wait for it.
    fill(store, now + 1, now + 60, **after)
    monkeypatch.setattr("loglens.interface.ship_cmd.time.sleep", lambda s: None)
    clock = iter([now - 0.5, *(now + 30 + i for i in range(100))])
    monkeypatch.setattr("loglens.interface.ship_cmd.time.time", lambda: next(clock))
    marker = tmp_path / "back"
    result = CliRunner().invoke(
        app,
        [
            "ship",
            "watch",
            "--app",
            "api",
            "--minutes",
            "0.6",
            "--every",
            "1",
            "--rollback",
            f"echo x > {marker}",
        ],
    )
    assert said in result.output, result.output
    assert result.exit_code == code and marker.exists() == bool(code)


# -- setup ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("import os\nfrom fastapi import FastAPI\n\napp = FastAPI(\n    title='x',\n)\n\nx = 1",
         "import os\nfrom fastapi import FastAPI\nimport loglens\n\napp = FastAPI(\n    title='x',\n)\nloglens.init(\"s\", app=app)\n\nx = 1"),
        ("from flask import Flask\nweb = Flask(__name__)", "from flask import Flask\nimport loglens\nweb = Flask(__name__)\nloglens.init(\"s\", app=web)\n"),
    ],
)  # fmt: skip
def test_setup_puts_two_lines_in(before, after):
    assert _with_init(before, _ENTRY.search(before), "s") == after


def test_setup_in_a_project(project):
    root, _git = project
    (root / "main.py").write_text("from flask import Flask\n\napp = Flask(__name__)\n")
    result = CliRunner().invoke(app, ["setup", "--write"])
    assert result.exit_code == 0, result.output
    assert 'loglens.init("shop", app=app)' in (root / "main.py").read_text()
    assert "calls loglens.init() already" in CliRunner().invoke(app, ["setup"]).output


def test_setup_without_a_known_framework(project):
    assert 'loglens.init("shop")' in CliRunner().invoke(app, ["setup"]).output
    assert CliRunner().invoke(app, ["setup-js"]).output.startswith("/* LogLens for JavaScript")
