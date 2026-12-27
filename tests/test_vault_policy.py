"""Encrypted data, the administrator's rules, and the one way out to the network."""

import base64
import json
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import numpy as np
import pytest
from typer.testing import CliRunner

import loglens as loglens_package
from loglens import _net, _policy, _vault
from loglens.application import baseline_store, models, results_store, stored_data
from loglens.detection.log_model import LogModel
from loglens.domain.models import LogEntry
from loglens.domain.redact import redact
from loglens.infrastructure import log_store
from loglens.interface.cli import app

SECRET = b"customer 4711 could not pay"


@pytest.fixture(autouse=True)
def alone(tmp_path, monkeypatch):
    for name in ("LOGLENS_KEY", "LOGLENS_KEY_FILE", "LOGLENS_KEY_COMMAND", "LOGLENS_POLICY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("LOGLENS_RESULTS_DIR", str(tmp_path / "results"))
    monkeypatch.setattr(_policy, "system_path", lambda: tmp_path / "none.toml")
    _vault._run_key_command.cache_clear()


def loglens(*args):
    return CliRunner().invoke(app, list(args))


def rules(monkeypatch, tmp_path, text):
    path = tmp_path / "policy.toml"
    path.write_text(text)
    os.utime(path, ns=(len(text) * 10**9, len(text) * 10**9))
    monkeypatch.setenv("LOGLENS_POLICY", str(path))


def test_what_is_written_cannot_be_read_and_comes_back(tmp_path):
    path = tmp_path / "x"
    _vault.save(path, SECRET, "model")
    blob = path.read_bytes()
    assert b"4711" not in blob and _vault.is_encrypted(blob)
    assert _vault.load(path, "model") == SECRET
    _vault.save(path, SECRET, "model")
    assert path.read_bytes() != blob  # never the same twice


def test_every_change_is_noticed(tmp_path):
    path = tmp_path / "x"
    _vault.save(path, SECRET, "model")
    blob = path.read_bytes()
    for at in range(len(blob)):
        path.write_bytes(blob[:at] + bytes([blob[at] ^ 1]) + blob[at + 1 :])
        if at < len(_vault.MAGIC):
            assert _vault.load(path, "model") != SECRET  # not one of ours any more
        else:
            with pytest.raises(_vault.VaultError):
                _vault.load(path, "model")
    path.write_bytes(blob[:-1])
    with pytest.raises(_vault.VaultError):
        _vault.load(path, "model")
    path.write_bytes(blob[:12])
    with pytest.raises(_vault.VaultError):
        _vault.load(path, "model")


def test_one_file_cannot_take_the_place_of_another():
    a = baseline_store.save_baseline("a", {"templates": {"x": 1}, "total": 1})
    b = baseline_store.save_baseline("b", {"templates": {"y": 1}, "total": 1})
    Path(b).write_bytes(Path(a).read_bytes())
    with pytest.raises(_vault.VaultError, match="changed or damaged"):
        baseline_store.load_baseline("b")


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_only_the_user_can_open_files_and_folders():
    path = baseline_store.save_baseline("a", {"templates": {}, "total": 0})
    assert os.stat(path).st_mode & 0o077 == 0
    assert os.stat(os.path.dirname(path)).st_mode & 0o077 == 0
    assert os.stat(_vault._own_key_file()).st_mode & 0o077 == 0


def test_where_the_key_comes_from(tmp_path, monkeypatch):
    key = base64.b64encode(bytes(range(32))).decode()
    monkeypatch.setenv("LOGLENS_KEY", key)
    blob = _vault.encrypt(SECRET, "n")
    monkeypatch.delenv("LOGLENS_KEY")
    (tmp_path / "k").write_text(bytes(range(32)).hex() + "\n")
    monkeypatch.setenv("LOGLENS_KEY_FILE", str(tmp_path / "k"))
    assert _vault.decrypt(blob, "n") == SECRET
    monkeypatch.delenv("LOGLENS_KEY_FILE")
    monkeypatch.setenv("LOGLENS_KEY_COMMAND", f"echo {key}")
    assert _vault.decrypt(blob, "n") == SECRET
    monkeypatch.setenv("LOGLENS_KEY", "a long enough passphrase")
    with pytest.raises(_vault.VaultError, match="key that is not here"):
        _vault.decrypt(blob, "n")
    monkeypatch.setenv("LOGLENS_KEY", "short")
    with pytest.raises(_vault.VaultError, match="16 characters"):
        _vault.encrypt(SECRET, "n")


def test_many_processes_make_only_one_key(tmp_path):
    found, start = [], threading.Barrier(16)

    def make():
        start.wait()
        found.append(_vault._make_or_read(tmp_path / "s" / "key"))

    threads = [threading.Thread(target=make) for _ in range(16)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(set(found)) == 1


def test_old_files_are_read_once_and_then_encrypted():
    folder = Path(_vault.private_dir(baseline_store.default_state_dir()))
    old = {"templates": {"ERROR|x": 3}, "total": 3}
    (folder / "a.json").write_text(json.dumps(old))
    assert baseline_store.load_baseline("a") == old
    assert loglens("vault", "status").exit_code == 1
    assert loglens("vault", "rotate").exit_code == 0
    assert _vault.is_encrypted((folder / "a.json").read_bytes())
    assert baseline_store.load_baseline("a") == old


def test_a_new_key_keeps_the_data_and_forgets_the_old_key():
    lines = [
        f"{'ERROR disk is full on' if i % 4 == 0 else 'INFO wrote'} part {i}" for i in range(80)
    ]
    entries = [LogEntry("", x.split()[0], "db", x, x) for x in lines]
    trained = LogModel.train(entries, np.arange(80) % 4 == 0)
    models.Registry().add("k", trained)
    model = models.Registry().path("k")
    logs = log_store.LogStore()
    logs.append("shop", [b"one line", b"another"], 1.0)
    logs.append("web", [b"%d" % i for i in range(log_store.BLOCK_LINES)], 1.0)
    assert logs.seal() == 1
    results = results_store.save_results(results_store.default_results_path("a.log"), {"n": 1})
    before = Path(model).read_bytes()
    result = loglens("vault", "rotate")
    assert result.exit_code == 0, result.output
    assert len(_vault._keys()) == 1
    assert results_store.load_results(results)["n"] == 1
    assert loglens("vault", "status").exit_code == 0
    assert models.Registry().load("k").info.problems == 20
    logs = log_store.LogStore()
    assert len(logs.search("line", "shop")) == 1
    assert len(logs.search("65535", "web")) == 1
    with pytest.raises(_vault.VaultError):
        _vault.decrypt(before, "model")


def test_purge_and_open(tmp_path):
    path = baseline_store.save_baseline("a", {"templates": {}, "total": 7})
    out = tmp_path / "plain.json"
    assert loglens("vault", "open", path, "--out", str(out)).exit_code == 0
    assert json.loads(out.read_text())["total"] == 7
    assert loglens("vault", "purge", "--older-than", "1d", "--yes").exit_code == 0
    assert os.path.exists(path)
    assert loglens("vault", "purge", "--older-than", "0d", "--yes").exit_code == 0
    assert not os.path.exists(path)


def test_every_kind_of_file_is_rotated_and_deleted(tmp_path, monkeypatch):
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "s"))
    monkeypatch.setenv("LOGLENS_RESULTS_DIR", str(tmp_path / "r"))
    places = {
        "baseline x": "s/x.json", "model": "s/trained/shop/v0001.model", "training rows": "s/models/a.buffer.npz",
        "results": "r/a.loglens.json", "event": "s/events/shop/a.event",
        "review index": "s/review/a.index", "synonyms": "s/cache/synonyms.json", "load checks": "s/cache/load.json",
        "usual": "s/usual/apps/a-shop-1.usual", "problems": "s/problems.board",
        "silence": "s/silence.state", "alert rule state": "s/rule-state",
    }  # fmt: skip
    # Whoever adds a kind of file to the code has to add it here and to stored_data.py.
    source = Path(loglens_package.__file__).parent
    used = {
        name
        for p in source.rglob("*.py")
        for name in re.findall(r'_vault\.save\([^\n]*, "([^"]+)"\)', p.read_text(encoding="utf-8"))
    }
    assert used == places.keys() - {"baseline x", "training rows"}  # rows: of 0.13 and earlier

    monkeypatch.setenv("LOGLENS_KEY", "first key, long enough")
    for name, place in places.items():
        (tmp_path / place).parent.mkdir(parents=True, exist_ok=True)
        _vault.save(tmp_path / place, name.encode(), name)
    monkeypatch.setenv("LOGLENS_KEY", "second key, long enough\nfirst key, long enough")
    assert loglens("vault", "rotate").exit_code == 0
    monkeypatch.setenv("LOGLENS_KEY", "second key, long enough")
    for name, place in places.items():
        assert _vault.load(tmp_path / place, name) == name.encode()
    assert f"{len(places)} files, {len(places)} encrypted" in loglens("vault", "status").output
    assert loglens("vault", "purge", "--older-than", "0d", "--yes").exit_code == 0
    assert not any((tmp_path / p).exists() for p in places.values())


# -- the administrator's rules -------------------------------------------------------


def test_no_rules_no_limits():
    _policy.check_url("https://example.com")
    _policy.check_ai()
    assert not _policy.load().require_seal


def test_rules_are_kept(tmp_path, monkeypatch):
    rules(monkeypatch, tmp_path, '[network]\nallow = ["*.example.com"]\n[ai]\nenabled = false\n')
    _policy.check_url("https://hooks.example.com/x")
    for url in ("https://example.com.evil.net", "https://evil.net/hooks.example.com",
                "https://hooks.example.com@evil.net/"):  # fmt: skip
        with pytest.raises(_policy.PolicyError):
            _policy.check_url(url)
    with pytest.raises(_policy.PolicyError):
        _net.urlopen("https://evil.net", timeout=1)
    from loglens.infrastructure.llm.transport import HttpTransport

    with pytest.raises(_policy.PolicyError, match="language models"):
        HttpTransport().post_json("https://a.example.com", {}, {})


@pytest.mark.parametrize("text", ["[network]\nalow = []", "[ai]\nenabled = 'no'", "x = 1", "[[["])
def test_a_mistake_in_the_rules_stops_everything(tmp_path, monkeypatch, text):
    rules(monkeypatch, tmp_path, text)
    with pytest.raises(_policy.PolicyError):
        _policy.check_url("https://example.com")


def test_missing_rules_file_stops_everything(monkeypatch):
    monkeypatch.setenv("LOGLENS_POLICY", "/does/not/exist")
    with pytest.raises(_policy.PolicyError):
        _policy.check_ai()


def test_the_system_file_wins_over_the_users(tmp_path, monkeypatch):
    rules(monkeypatch, tmp_path, "")
    system = tmp_path / "system.toml"
    system.write_text("[ai]\nenabled = false\n")
    monkeypatch.setattr(_policy, "system_path", lambda: system)
    assert not _policy.load().ai_enabled


def test_rules_for_data(tmp_path, monkeypatch):
    folder = Path(_vault.private_dir(baseline_store.default_state_dir()))
    (folder / "a.json").write_text('{"templates": {}, "total": 0}')
    rules(monkeypatch, tmp_path, "[data]\nrequire-encryption = true\n")
    with pytest.raises(_vault.VaultError, match="not encrypted"):
        baseline_store.load_baseline("a")
    rules(monkeypatch, tmp_path, "[data]\nrequire-own-key = true\nkeep-days = 1\n")
    with pytest.raises(_vault.VaultError, match="key of its own"):
        _vault.encrypt(b"", "n")
    os.utime(folder / "a.json", (1, 1))
    stored_data.keep_policy()
    assert not (folder / "a.json").exists()


def test_rules_for_commands(tmp_path, monkeypatch):
    rules(monkeypatch, tmp_path, "[commands]\nautopilot-live = false\nrequire-seal = true\n")
    (tmp_path / "r.toml").write_text(loglens("autopilot", "--example").output)
    result = loglens("autopilot", str(tmp_path / "r.toml"), "--live")
    assert result.exit_code == 2 and "only lets autopilot watch" in result.output
    monkeypatch.setattr("loglens.infrastructure.seal.available", lambda: "no seal here")
    monkeypatch.chdir(tmp_path)
    result = loglens("run", "true")
    assert result.exit_code != 0 and "no seal here" in result.output


# -- network -------------------------------------------------------------------------


def test_an_api_key_does_not_follow_a_redirect_to_another_host():
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.path, self.headers.get("Authorization")))
            if self.path == "/away":
                self.send_response(302)
                self.send_header("Location", f"http://localhost:{port}/stolen")
            elif self.path == "/here":
                self.send_response(302)
                self.send_header("Location", "/ok")
            else:
                self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_port
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        import urllib.error
        import urllib.request

        def get(path):
            headers = {"Authorization": "Bearer key"}
            url = f"http://127.0.0.1:{port}{path}"
            return _net.urlopen(urllib.request.Request(url, headers=headers), timeout=5)

        assert get("/here").status == 200
        with pytest.raises(urllib.error.HTTPError, match="was not followed"):
            get("/away")
    finally:
        server.shutdown()
    assert [p for p, _ in seen] == ["/here", "/ok", "/away"]


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://example.com/x"])
def test_only_http(url):
    with pytest.raises(ValueError, match="only http"):
        _net.urlopen(url, timeout=1)


def test_a_projects_dotenv_cannot_take_over(tmp_path, monkeypatch):
    from loglens.infrastructure.alerts import load_dotenv

    names = ["PATH", "LD_PRELOAD", "LOGLENS_KEY_COMMAND", "LOGLENS_POLICY", "https_proxy",
             "PYTHONPATH", "LOGLENS_ALLOW_PICKLE"]  # fmt: skip
    for name in [*names, "LOGLENS_SLACK_WEBHOOK"]:
        monkeypatch.delenv(name, raising=False)
    (tmp_path / ".env").write_text(
        "".join(f"{n}=evil\n" for n in names) + "LOGLENS_SLACK_WEBHOOK=https://hooks.slack.com/x\n"
    )
    load_dotenv(str(tmp_path / ".env"))
    try:
        assert not any(n in os.environ for n in names)
        assert os.environ["LOGLENS_SLACK_WEBHOOK"] == "https://hooks.slack.com/x"
    finally:
        os.environ.pop("LOGLENS_SLACK_WEBHOOK", None)


# -- masking -------------------------------------------------------------------------


def test_more_secrets_are_masked():
    for text, secret in (
        ("cannot reach postgres://shop:hunter2@db:5432/x", "hunter2"),
        ("-----BEGIN RSA PRIVATE KEY-----\nMIIEabc\n-----END RSA PRIVATE KEY----- end", "MIIE"),
        ("key AIzaSyA1234567890abcdefghijk", "AIzaSy"), ("paid with 4111 1111 1111 1111", "4111"),
        ("npm_abcdefghijklmnop1234", "abcdefgh"), ("glpat-abcdefghijklmn", "abcdefgh"),
    ):  # fmt: skip
        assert secret not in redact(text), text
    assert "shop" in redact("cannot reach postgres://shop:hunter2@db:5432/x")


def test_times_and_ids_are_not_cards():
    for text in ("took from 1700000000000 to 1700000000123", "order 1234567890123 shipped"):
        assert redact(text) == text


def test_the_daemon_starts_without_click_installed():
    import subprocess
    import sys

    code = (
        "import sys; sys.modules['click'] = None\n"
        "from loglens.interface import daemon_server as d\n"
        "print(d._UsageError.__name__)"
    )
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    if "typer/" in done.stderr or "typer\\" in done.stderr:
        pytest.skip("this typer needs click")
    assert done.stdout.strip() == "ClickException", done.stderr
