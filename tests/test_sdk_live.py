"""The SDK in running programs: errors with their cause, context, metrics, web frameworks."""

import asyncio
import json
import logging
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

import loglens
from loglens.application.events import EventStore
from loglens.infrastructure.metrics_store import MetricsStore
from loglens.interface import sdk, web

sys.path.insert(0, str(Path(__file__).parent / "data"))
import culprit_shop as shop  # noqa: E402


@pytest.fixture
def monitor(tmp_path, monkeypatch):
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "state"))
    for name in ("LOGLENS_URL", "LOGLENS_TOKEN", "LOGLENS_METRICS_DB"):
        monkeypatch.delenv(name, raising=False)
    old_factory = logging.getLogRecordFactory()
    m = loglens.init("shop", alerters=[], dotenv="/none", capture_crashes=False)
    yield m
    m.stop()
    logging.setLogRecordFactory(old_factory)
    sdk._hooked = False


def wait_for(check, seconds=5.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        found = check()
        if found:
            return found
        time.sleep(0.02)
    raise AssertionError("it did not happen")


def entries(n=1):
    return wait_for(lambda: (e := EventStore("shop").entries()) and len(e) >= n and e)


def value(name, **labels):
    """The sum over the series that have these labels."""
    return sum(
        v for n, la, _t, v in sdk.client().metrics.samples()
        if n == name and labels.items() <= la.items()
    )  # fmt: skip


def test_without_init_everything_is_free():
    assert sdk.client() is None
    loglens.count("x")
    loglens.note("x")
    with loglens.step("x"):
        loglens.capture(ValueError("x"))
    assert loglens.track(lambda: 3)() == 3


def test_a_logged_error_comes_with_its_cause_context_and_trail(monitor):
    loglens.context(customer=42)
    logging.getLogger("elsewhere").warning("stock is low")
    with loglens.step("price the cart", items=2):
        try:
            shop.handle(3)
        except TypeError:
            logging.getLogger("web").exception("request failed")
    e = entries()[0]
    assert e["cause"]["code"] == "return None" and e["broke"]["line"] == 22
    assert e["context"] == {"customer": "42"} and e["how"] == "logged"
    trail = " ".join(e["breadcrumbs"])
    assert "stock is low" in trail and "price the cart (items=2)" in trail
    from typer.testing import CliRunner

    from loglens.interface.cli import app

    assert "With customer=42" in CliRunner().invoke(app, ["errors", "--all", "1"]).output
    assert value("loglens_errors_total", error="TypeError", where="culprit_shop.py:14") == 1
    assert value("log_lines_total", level="ERROR") == 1


def test_a_storm_is_one_entry_with_a_count(monitor):
    def fail():
        try:
            shop.add(1)
        except TypeError as exc:
            loglens.capture(exc)

    for _ in range(50):
        fail()
    assert len(entries()) == 1
    assert value("loglens_errors_total") == 50
    sdk.client()._recent = {k: (t - 60, n) for k, (t, n) in sdk.client()._recent.items()}
    fail()
    wait_for(lambda: EventStore("shop").entries()[0]["count"] == 51)


def test_one_error_is_reported_once_on_its_way_up(monitor):
    @loglens.track
    def inner():
        shop.nm()

    @loglens.track(name="outer")
    def outer():
        inner()

    with pytest.raises(NameError):
        outer()
    entries()
    assert value("loglens_errors_total") == 1
    assert value("operation_seconds_count", failed="true") == 2


def test_async_functions_keep_their_context_apart(monitor):
    seen = {}

    @loglens.track
    async def job(n):
        loglens.context(n=n)
        await asyncio.sleep(0.01)
        seen[n] = sdk._context.get()["n"]

    async def main():
        await asyncio.gather(*(asyncio.create_task(job(n)) for n in range(5)))

    asyncio.run(main())
    assert seen == {n: n for n in range(5)}


def test_secrets_do_not_leave(monitor):
    loglens.context(url="postgres://u:hunter2@db/x")
    try:
        raise RuntimeError("login failed for password=hunter2")
    except RuntimeError:
        logging.exception("no")
    assert "hunter2" not in json.dumps(
        {k: v for k, v in entries()[0].items() if k not in ("stack", "broke")}
    )


def test_metrics_reach_the_store(monitor):
    loglens.count("orders", currency="EUR")
    loglens.count("orders", 2, currency="EUR")
    loglens.gauge("queue length", 7)
    loglens.timing("render", 0.03, page="home")
    with pytest.raises(ValueError, match="only goes up"):
        loglens.count("orders", -1)
    for i in range(3_000):
        loglens.count("by_user", user=i)
    sdk.client()._push()
    store = MetricsStore()
    get = lambda name, *m: store.select([("__name__", "=", name), *m], 0, 1e11)  # noqa: E731
    assert get("orders_total")[0][2] == [3.0] and get("orders_total")[0][0]["job"] == "shop"
    assert get("queue_length")[0][2] == [7.0]
    assert get("render_seconds_bucket", ("le", "=", "0.05"))[0][2] == [1.0]
    assert get("render_seconds_bucket", ("le", "=", "0.025"))[0][2] == [0.0]
    assert len(get("by_user_total")) == 1_001  # an id as a label does not grow without end
    text = sdk.client().metrics.text()
    assert "# TYPE render_seconds histogram" in text and 'le="+Inf"' in text


def test_wsgi_and_asgi(monitor):
    def app(environ, start_response):
        if environ["PATH_INFO"] == "/bad":
            shop.add(1)
        start_response("201 Created", [])
        return [b"ok"]

    served = web.watch_app(app)
    assert isinstance(served, web.WSGI)
    assert served({"REQUEST_METHOD": "GET", "PATH_INFO": "/orders/4711"}, lambda *a: None) == [
        b"ok"
    ]
    with pytest.raises(TypeError):
        served({"REQUEST_METHOD": "GET", "PATH_INFO": "/bad"}, lambda *a: None)
    assert value("http_requests_total", route="/orders/<num>", status="201") == 1
    assert value("http_requests_total", route="/bad", status="500") == 1
    assert entries()[0]["context"]["request"] == "GET /bad"

    async def aapp(scope, receive, send):
        await send({"type": "http.response.start", "status": 204})

    async def call():
        async def send(_m):
            pass

        served = web.watch_app(aapp)
        assert isinstance(served, web.ASGI)
        await served({"type": "http", "method": "PUT", "path": "/a"}, None, send)
        await served({"type": "lifespan"}, None, send)

    asyncio.run(call())
    assert value("http_requests_total", method="PUT", status="204") == 1


def test_flask(monitor):
    flask = pytest.importorskip("flask")
    app = flask.Flask("x")
    app.add_url_rule("/orders/<int:n>", view_func=lambda n: str(shop.handle(n)), endpoint="o")
    web.watch_app(app)
    client = app.test_client()
    assert client.get("/orders/1").status_code == 200
    assert client.get("/orders/3").status_code == 500
    assert value("http_requests_total", route="/orders/<int:n>", status="500") == 1
    e = entries()[0]
    assert e["cause"]["code"] == "return None" and e["context"]["request"] == "GET /orders/3"


def test_fastapi(monitor):
    fastapi = pytest.importorskip("fastapi")
    testclient = pytest.importorskip("fastapi.testclient")
    app = fastapi.FastAPI()

    @app.get("/orders/{n}")
    def order(n: int):
        return shop.handle(n)

    web.watch_app(app)
    client = testclient.TestClient(app, raise_server_exceptions=False)
    assert client.get("/orders/1").status_code == 200
    assert client.get("/orders/3").status_code == 500
    assert value("http_requests_total", route="/orders/{n}", status="500") == 1
    assert entries()[0]["cause"]["code"] == "return None"


PROGRAM = """
import sys, os
sys.path.insert(0, {data!r})
import loglens, culprit_shop as shop
loglens.init("shop", alerters=[], dotenv="/none")
{rest}
"""


def run_program(rest, tmp_path, **env):
    code = PROGRAM.format(data=str(Path(shop.__file__).parent), rest=rest)
    env = {**os.environ, "LOGLENS_STATE_DIR": str(tmp_path / "state"), **env}
    return subprocess.run(
        [sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=60
    )


def test_a_crash_is_kept(tmp_path, monkeypatch):
    done = run_program("shop.handle(3)", tmp_path)
    assert done.returncode == 1 and "Traceback" in done.stderr
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "state"))
    e = EventStore("shop").entries()
    assert len(e) == 1 and e[0]["how"] == "crash" and e[0]["cause"]["line"] == 14


def test_a_server_that_is_away_does_not_disturb(tmp_path):
    started = time.monotonic()
    done = run_program(
        "loglens.count('x')\nloglens.capture(ValueError('x'))\nprint('fine')", tmp_path,
        LOGLENS_URL="http://127.0.0.1:9",
    )  # fmt: skip
    assert done.stdout == "fine\n" and done.returncode == 0 and not done.stderr
    assert time.monotonic() - started < 20


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs fork")
def test_a_forked_worker_reports_too(tmp_path, monkeypatch):
    done = run_program(
        "pid = os.fork()\n"
        "if pid == 0:\n"
        "    loglens.capture(ValueError('from the child'))\n"
        "    import time; time.sleep(1); os._exit(0)\n"
        "os.waitpid(pid, 0)",
        tmp_path,
    )
    assert done.returncode == 0, done.stderr
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "state"))
    assert "from the child" in EventStore("shop").entries()[0]["error"]


def test_many_writers_lose_nothing(tmp_path):
    store = EventStore("a", tmp_path)
    event = {"fingerprint": "f" * 16, "error": "x"}
    threads = [
        threading.Thread(target=lambda: [store.record(dict(event)) for _ in range(20)])
        for _ in range(8)
    ]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert store.entries()[0]["count"] == 160
