"""`loglens review`: what it must find, what it must leave alone, and whole changes."""

import json
import os
import subprocess
import textwrap

import pytest
from typer.testing import CliRunner

from loglens.detection import review as r
from loglens.interface.cli import app


def found(code, path="app.py", **kw):
    code = textwrap.dedent(code)
    lines = code.splitlines()
    added = set(range(1, len(lines) + 1))
    out = list(r.review_lines(path, lines, added))
    if path.endswith(".py"):
        out += r.review_python(path, code, added, **kw)
    return [(f.rule, f.line) for f in out]


BAD = {
    "sql-injection": [
        "def f(db, name):\n    db.execute(f\"SELECT * FROM users WHERE name = '{name}'\")",
        "def f(db, name):\n    q = 'DELETE FROM users WHERE id = ' + name\n    db.execute(q)",
        "def f(db, n):\n    db.execute('SELECT a FROM b WHERE c = %s' % n)",
        "def f(db, n):\n    db.execute('INSERT INTO b VALUES ({})'.format(n))",
    ],
    "shell-injection": [
        "import os\ndef f(name):\n    os.system('ping ' + name)",
        "import subprocess\ndef f(name):\n    subprocess.run(f'ls {name}', shell=True)",
    ],
    "code-injection": ["def f(request):\n    return eval(request.args['x'])"],
    "unsafe-load": ["import pickle\ndef f(b):\n    return pickle.loads(b)", "import yaml\nyaml.load(open('x'))"],
    "path-traversal": ["from flask import request\ndef f():\n    name = request.args.get('f')\n    return open('files/' + name)"],
    "open-request": ["import requests\nfrom flask import request\ndef f():\n    return requests.get(request.json['url'], timeout=3)"],
    "open-redirect": ["from flask import redirect, request\ndef f():\n    return redirect(request.args['next'])"],
    "html-injection": ["from markupsafe import Markup\ndef f(name):\n    return Markup(f'<b>{name}</b>')"],
    "no-certificate-check": ["import requests\nrequests.get('https://x', verify=False, timeout=1)"],
    "weak-random": ["import random\ndef f():\n    token = ''.join(random.choices('abc', k=9))\n    return token"],
    "weak-hash": ["import hashlib\ndef f(password):\n    return hashlib.md5(password.encode()).hexdigest()"],
    "token-not-checked": ["import jwt\ndef f(t):\n    return jwt.decode(t, options={'verify_signature': False})"],
    "debug-on": ["app = make()\napp.run(debug=True)"],
    "unpack-anywhere": ["import tarfile\ndef f(p):\n    tarfile.open(p).extractall('x')"],
    "secret-in-code": ["db_password = 'hK3n9xQz77Lm'", "x = 'ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5'"],
    "missing-name": [
        "import os\ndef f():\n    return os.path_exists('x')", "def f(items):\n    return itmes",
        "import json\njson.parse('{}')",
    ],
    "wrong-arguments": [
        "def f(a, b):\n    return a\ndef g():\n    return f(1)", "def f(a):\n    return a\nf(1, b=2)",
        "def f(a, *, key):\n    return a\nf(1, 2, key=3)",
    ],
    "missing-await": ["async def save(x):\n    return x\nasync def g():\n    save(1)"],
    "left-out": ["def f():\n    # ... rest of the code\n    return 1", "def f():\n    # existing logic here\n    return 1",  # loglens: ok
                 "def f():\n    # in a real application this would call the bank\n    return 1"],  # loglens: ok
    "chat-text": ["# Here's the updated version of the function\nx = 1", "Certainly! Here is the code\n"],
    "made-for-tests": ["import os\ndef f():\n    if os.environ.get('PYTEST_CURRENT_TEST'):\n        return 42\n    return 1"],
    "swallowed-error": ["def f():\n    try:\n        g = 1\n    except Exception:\n        pass"],
    "missing-f": ["def f(name):\n    print('Hello {name}')", "def f(x):\n    raise ValueError('no {x} here')"],
    "shared-default": ["def f(x, seen=[]):\n    seen.append(x)\n    return seen"],
    "no-timeout": ["import requests\nrequests.get('https://x')"],
    "conflict-marker": ["<<<<<<< HEAD\n"],
    "syntax-error": ["def f(:\n"],
    "missing-package": ["import fastjsonify"],
}  # fmt: skip


@pytest.mark.parametrize(("rule", "code"), [(k, c) for k, codes in BAD.items() for c in codes])
def test_is_found(rule, code):
    kw = {"packages": {"requests", "flask", "yaml", "jwt", "markupsafe"}}
    assert rule in [f[0] for f in found(code, **kw)], found(code, **kw)


GOOD = [
    "def f(db, name):\n    db.execute('SELECT * FROM users WHERE name = ?', (name,))",
    "TABLE = 'x'\ndef f(db, n):\n    db.execute(f'SELECT * FROM {TABLE} WHERE a = ?', (n,))",
    "import subprocess\ndef f(name):\n    subprocess.run(['ls', name])",
    "import subprocess\nsubprocess.run('make build', shell=True)",
    "import requests\nrequests.get('https://x', timeout=3)",
    "import random\ndef roll():\n    return random.randint(1, 6)",
    "import hashlib\ndef f(data):\n    return hashlib.sha256(data).hexdigest()",
    "from flask import request\ndef f():\n    n = int(request.args['n'])\n    return open(f'files/{n}')",
    "import yaml\nyaml.safe_load('x')\nyaml.load('x', Loader=yaml.SafeLoader)",
    "password = os.environ['X']\nimport os",
    "api_key = 'your-api-key-here'\nsecret_name = 'database/password'",
    "try:\n    import simplejson\nexcept ImportError:\n    simplejson = None",
    "def f():\n    try:\n        return 1\n    except KeyError:\n        pass",
    "def f():\n    try:\n        return 1\n    except Exception:\n        pass  # the caller tries again",
    "def f(name):\n    return '/users/{name}'",
    "def f(name):\n    print('{name}'.format(name=name))",
    "def f(x, seen=[]):\n    return x in seen",
    "def f(*args, **kw):\n    return 1\nf(1, 2, a=3)",
    "class A:\n    def f(self, a):\n        return a\nA().f(1)",
    "xs = [y for y in range(3)]",
    "from __future__ import annotations\ndef f(x: Later) -> Later:\n    return x",
    "def f(n):\n    match n:\n        case {'a': found}:\n            return found",
    "def top(self):\n    stack = 1\n    return stack, self",
    "import collections.abc\ncollections.abc.Mapping",
    "# The rest of the row is padding\nx = 1",
    "def f(a):\n    return a\nclass B:\n    def g(self, f):\n        return f(1, 2)",
]


@pytest.mark.parametrize("code", GOOD)
def test_is_left_alone(code):
    assert found(code, packages={"requests", "flask", "yaml"}) == []


def test_one_line_can_be_allowed():
    assert found("import os\ndef f(n):\n    os.system('x ' + n)  # loglens: ok") == []


@pytest.mark.parametrize(
    ("rule", "code"),
    [
        ("html-injection", "el.innerHTML = user.name;"), ("sql-injection", "db.query(`SELECT * FROM a WHERE b = ${id}`)"),
        ("shell-injection", "exec(`rm ${name}`)"), ("no-certificate-check", "const a = { rejectUnauthorized: false }"),
        ("weak-random", "const token = Math.random().toString(36)"), ("swallowed-error", "try { f() } catch (e) {}"),
        ("left-out", "// ... existing code ..."), ("", "el.innerHTML = '<b>x</b>';"), ("", "const x = Math.random()"),  # loglens: ok
        ("", "db.query('SELECT * FROM a WHERE b = $1', [id])"),
    ],
)  # fmt: skip
def test_javascript(rule, code):
    assert [f[0] for f in found(code, "a.ts")] == ([rule] if rule else [])


def test_workflow_scripts():
    text = "on: push\njobs:\n  a:\n    steps:\n      - run: |\n          echo ${{ github.event.issue.title }}\n      - env:\n          T: ${{ github.event.issue.title }}\n        run: echo $T\n"
    assert found(text, ".github/workflows/a.yml") == [("workflow-injection", 6)]


def test_tests_that_got_weaker():
    old = "def test_a():\n    assert f() == 1\n    assert g()\ndef test_b():\n    assert 1\n"
    assert not r.tests_weakened("t.py", old, old)
    assert (
        "1 fewer" in r.tests_weakened("t.py", old, old.replace("    assert g()\n", ""))[0].message
    )
    skipped = old.replace("def test_a", "@pytest.mark.skip\ndef test_a")
    assert "skipped" in r.tests_weakened("t.py", old, skipped)[0].message
    always = old.replace("def test_a", "@pytest.mark.skipif(True, reason='x')\ndef test_a")
    assert "skipped" in r.tests_weakened("t.py", old, always)[0].message
    on_windows = always.replace("True", "sys.platform == 'win32'")
    assert not r.tests_weakened("t.py", old, on_windows)
    assert "test_b" in r.tests_weakened("t.py", old, old.split("def test_b")[0])[0].message


def test_same_behaviour():
    assert r.same_behaviour(
        "def f(a,b):\n  return a+b", 'def f(a, b):\n    """Adds."""\n    # note\n    return a + b\n'
    )
    assert not r.same_behaviour("def f(a, b):\n    return a + b", "def f(a, b):\n    return a - b")


# -- whole changes -------------------------------------------------------------------


@pytest.fixture
def project(tmp_path, monkeypatch):
    root = tmp_path / "shop"
    (root / "pay").mkdir(parents=True)
    (root / "tests").mkdir()
    (root / "pay" / "__init__.py").write_text("")
    (root / "pay" / "money.py").write_text(
        "def total(items, tax):\n    s = 0\n    for i in items:\n        s += i.price\n    if tax:\n        s = s * (1 + tax)\n    return s\n\n\ndef old():\n    return 1\n"
    )
    (root / "pay" / "cart.py").write_text(
        "from pay.money import old, total\n\n\ndef pay(c):\n    return total(c, 0.2) + old()\n"
    )
    (root / "requirements.txt").write_text("requests\n")
    monkeypatch.chdir(root)
    monkeypatch.delenv("VIRTUAL_ENV", raising=False)

    def git(*args):
        subprocess.run(
            ["git", "-c", "user.name=Ann", "-c", "user.email=a@b", *args],
            check=True,
            capture_output=True,
            cwd=root,
        )

    git("init", "-q", "-b", "main")
    git("add", "-A")
    git("commit", "-qm", "First")
    git("checkout", "-qb", "work")
    return root, git


def review(*args):
    result = CliRunner().invoke(app, ["review", "--json", *args])
    return result.exit_code, json.loads(result.output[result.output.index("{") :])


def test_places_that_a_change_forgot(project):
    root, git = project
    (root / "pay" / "money.py").write_text(
        (root / "pay" / "money.py")
        .read_text()
        .replace("items, tax", "items, tax, currency")
        .replace("def old", "def newer")
    )
    git("commit", "-qam", "Currency\n\nCo-Authored-By: Claude <noreply@anthropic.com>")
    code, data = review()
    assert code == 1
    said = {(f["rule"], f["file"], f["line"]) for f in data["findings"]}
    assert said == {("wrong-arguments", "pay/cart.py", 5), ("missing-name", "pay/cart.py", 1)}
    assert "not this place" in data["findings"][0]["message"]
    assert data["assistants"] == {"Claude": 1} and data["commits"] == 1


def test_work_that_is_not_committed_counts_too(project):
    root, _git = project
    (root / "pay" / "more.py").write_text(
        "def sum_up(things, tax):\n    s = 0\n    for i in things:\n        s += i.price\n    return s\n\n\n"
        "def total2(items, tax):\n    s = 0\n    for i in items:\n        s += i.price\n    if tax:\n        s = s * (1 + tax)\n    return s\n"
    )
    code, data = review()
    assert code == 0  # medium only
    assert [f["rule"] for f in data["findings"]] == ["duplicate-function"]
    assert "pay/money.py:1" in data["findings"][0]["message"]
    assert review("--fail-on", "medium")[0] == 1


def test_only_new_lines_are_judged(project):
    root, git = project
    path = root / "pay" / "money.py"
    git("checkout", "-q", "main")
    path.write_text("import os\n\n\ndef f(n):\n    os.system('x ' + n)\n" + path.read_text())
    git("commit", "-qam", "bad")
    git("checkout", "-qb", "later")
    path.write_text(path.read_text() + "\n\ndef fine():\n    return 2\n")
    assert review()[1]["findings"] == []


def test_what_needs_no_reading(project):
    root, git = project
    (root / "pay" / "cart.py").write_text("# A comment\n" + (root / "pay" / "cart.py").read_text())
    (root / "yarn.lock").write_text("x\n" * 500)
    (root / "pay" / "login.py").write_text("def a():\n    return 1\n" * 1)
    _code, data = review()
    files = {f["path"]: f for f in data["files"]}
    assert (
        data["files"][0]["path"] == "pay/login.py" and "about login" in files["pay/login.py"]["why"]
    )
    assert files["pay/cart.py"]["skim"] == "only comments, text or layout changed"
    assert files["yarn.lock"]["skim"] == "generated"


def test_other_forms(project, tmp_path):
    root, _git = project
    name = "a,b.py" if os.name == "nt" else "a,b:c.py"  # Windows has no colon in names
    (root / "pay" / name).write_text("import nothere_at_all\n")
    out = CliRunner().invoke(
        app, ["review", "--github", "--sarif", "r.sarif", "--markdown", "r.md"]
    )
    shown = name.replace(",", "%2C").replace(":", "%3A")
    assert f"::error file=pay/{shown},line=1,title=LogLens missing-package::" in out.output
    sarif = json.loads((root / "r.sarif").read_text())
    place = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert place["region"]["startLine"] == 1 and sarif["version"] == "2.1.0"
    assert "nothere_at_all" in (root / "r.md").read_text()


def test_no_repository(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert CliRunner().invoke(app, ["review"]).exit_code == 2


def test_the_second_run_uses_the_index(project):
    from loglens.application.review import Index, Tree

    root, _git = project
    first = Index(Tree(str(root), "HEAD"))
    second = Index(Tree(str(root), "HEAD"))
    assert first.info == second.info and second.lookup("pay.money").functions["total"].required == 2
