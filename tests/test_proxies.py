"""The proxies of macOS: asked for in the first process only, because a fork cannot ask."""

from __future__ import annotations

import http.server
import os
import subprocess
import sys
import textwrap
import threading
import urllib.request

import pytest

from loglens import _net


@pytest.fixture
def mac(monkeypatch):
    for name in [k for k in os.environ if k.lower().endswith("_proxy")]:
        monkeypatch.delenv(name)
    asked = []

    def set_to(proxies, around=()):
        settings = {"exclude_simple": False, "exceptions": list(around)}
        monkeypatch.setattr(urllib.request, "_get_proxies", lambda: proxies, raising=False)
        monkeypatch.setattr(
            urllib.request,
            "_get_proxy_settings",
            lambda: asked.append(os.getpid()) or settings,
            raising=False,
        )
        return asked

    monkeypatch.setattr(_net, "_ON_MAC", True)
    monkeypatch.setattr(_net, "_asked", None)
    monkeypatch.setattr(_net, "_known", ({}, {}))
    return set_to


@pytest.fixture
def web():
    seen = []

    class Answer(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Answer)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"127.0.0.1:{server.server_port}", seen
    server.shutdown()
    server.server_close()


def test_without_a_proxy_the_system_is_asked_once(mac, web):
    address, seen = web
    asked = mac({})
    for _ in range(3):
        assert _net.urlopen(f"http://{address}/a", timeout=5).read() == b"ok"
    assert seen == ["/a"] * 3 and len(asked) == 1


def test_the_proxy_of_the_system_is_used_and_its_exceptions_count(mac, web):
    address, seen = web
    mac({"http": f"http://{address}"}, around=["127.0.0.1"])
    assert _net.urlopen("http://shop.invalid/b", timeout=5).read() == b"ok"
    assert _net.urlopen(f"http://{address}/c", timeout=5).read() == b"ok"
    assert seen == ["http://shop.invalid/b", "/c"]


def test_a_variable_wins_over_the_system(mac, web, monkeypatch):
    address, seen = web
    asked = mac({"http": "http://127.0.0.1:9"})
    monkeypatch.setenv("http_proxy", f"http://{address}")
    assert _net.urlopen("http://shop.invalid/d", timeout=5).read() == b"ok"
    assert seen == ["http://shop.invalid/d"] and not asked


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs fork")
def test_a_forked_process_does_not_ask(tmp_path, web):
    code = f"""
    import os, urllib.request
    first = os.getpid()
    def ask():
        if os.getpid() != first:
            os.abort()  # as macOS does
        return {{}}
    urllib.request._get_proxies = urllib.request._get_proxy_settings = ask
    from loglens import _net
    _net._ON_MAC = True
    import loglens
    loglens.init("a", url="http://{web[0]}", dotenv="/none", alerters=[])
    _net._OLD = 0
    pid = os.fork()
    if pid == 0:
        _net.urlopen("http://{web[0]}/child", timeout=5).read()
        os._exit(0)
    raise SystemExit(os.waitpid(pid, 0)[1] != 0)
    """
    env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
    done = subprocess.run(
        [sys.executable, "-W", "ignore", "-c", textwrap.dedent(code)],
        env={**env, "LOGLENS_STATE_DIR": str(tmp_path)},
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    assert "/child" in web[1]
