"""The LogLens server: what it takes in, what it answers, whom it refuses."""

import base64
import gzip
import http.client
import io
import json
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from loglens.application import log_api
from loglens.application.collector import Collector, clean_event, make_server
from loglens.application.events import EventStore
from loglens.application.telemetry import read_text
from loglens.detection import otlp
from loglens.detection.promql import Engine
from loglens.infrastructure.metrics_store import MetricsStore
from loglens.interface import serve_cmd
from loglens.interface.cli import app

TOKEN = "0123456789abcdef"
OTLP = json.loads((Path(__file__).parent / "data/otlp.json").read_text())


@pytest.fixture
def server(tmp_path, monkeypatch):
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "state"))
    collector = Collector(MetricsStore(tmp_path / "m.db"))
    http_server = make_server(collector, "127.0.0.1", 0, TOKEN, ("https://shop.example",))
    threading.Thread(target=http_server.serve_forever, daemon=True).start()
    http_server.collector = collector
    yield http_server
    http_server.shutdown()
    http_server.server_close()


def ask(server, method, path, body=None, token=TOKEN, **headers):
    connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=10)
    headers = {k.replace("_", "-"): v for k, v in headers.items()}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if isinstance(body, (dict, list)):
        body = json.dumps(body)
    connection.request(method, path, body, headers)
    answer = connection.getresponse()
    data = answer.read()
    connection.close()
    return answer.status, data


def query(server, text):
    server.collector.flush()
    code, body = ask(server, "GET", _url(text))
    assert code == 200, body
    return {
        tuple(v for k, v in sorted(r["metric"].items()) if k != "__name__"): float(r["value"][1])
        for r in json.loads(body)["data"]["result"]
    }


def _url(text):
    from urllib.parse import quote

    return "/api/v1/query?query=" + quote(text)


def test_opentelemetry_as_its_own_sdk_sends_it(server):
    for kind in ("metrics", "logs", "traces"):
        for body in OTLP[kind]:
            code, _ = ask(
                server,
                "POST",
                f"/v1/{kind}",
                base64.b64decode(body),
                Content_Type="application/x-protobuf",
            )
            assert code == 200
    assert query(server, "last_over_time(orders_placed_total[10y])") == {
        ("EUR", "i1", "otelshop"): 5
    }
    assert query(server, 'last_over_time(db_time_seconds_bucket{le="5"}[10y])') == {
        ("i1", "otelshop", "5"): 2
    }
    assert query(server, "last_over_time(temp_room_celsius[10y])") == {("i1", "otelshop"): 21.5}
    assert query(server, 'http_requests_total{route="/x/{id}"}') == {
        ("otelshop", "GET", "/x/{id}", "500"): 1
    }
    errors = {e["error"]: e["broke"]["line"] for e in EventStore("otelshop").entries()}
    assert (
        errors.keys() == {"ValueError: card declined", "KeyError: 'zz'"} or "KeyError: zz" in errors
    )


def test_opentelemetry_json_and_differences(server):
    def body(value):
        point = {"asInt": str(value), "attributes": [{"key": "a.b", "value": {"stringValue": "x"}}]}
        metric = {
            "name": "hits",
            "sum": {"dataPoints": [point], "aggregationTemporality": 1, "isMonotonic": True},
        }
        return {"resourceMetrics": [{"scopeMetrics": [{"metrics": [metric]}]}]}

    for n in (2, 3):
        assert (
            ask(server, "POST", "/v1/metrics", body(n), Content_Type="application/json")[0] == 200
        )
        time.sleep(0.01)
    assert query(server, 'hits_total{a_b="x"}') == {("x", "unknown"): 5}


@pytest.mark.parametrize("kind", ["metrics", "logs", "traces"])
def test_damaged_protobuf_never_breaks_it(kind):
    import random

    body, rng = base64.b64decode(OTLP[kind][0]), random.Random(1)
    reader = otlp.MetricsReader()
    for _ in range(3_000):
        data = bytearray(body)
        for _ in range(rng.randint(1, 4)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        data = bytes(data[: rng.randint(0, len(data))])
        try:
            found = otlp.decode(data, kind, "application/x-protobuf")
        except otlp.OtlpError:
            continue
        (
            list(reader.samples(found, 1.0)),
            list(otlp.log_records(found, 1.0)),
            list(otlp.spans(found)),
        )


@pytest.mark.parametrize(
    ("trace", "error", "line"),
    [
        ('Traceback (most recent call last):\n  File "/a/x.py", line 3, in f\n    g()\nKeyError: 1', "KeyError: 1", 3),
        ("java.lang.IllegalStateException: no\n\tat com.a.B.c(B.java:12)\n\tat com.a.M.main(M.java:3)", "java.lang.IllegalStateException: no", 12),
        ("TypeError: x is not a function\n    at f (/a/app.js:7:3)\n    at /a/app.js:9:1", "TypeError: x is not a function", 7),
        ("panic: runtime error\n\ngoroutine 1 [running]:\nmain.f()\n\t/a/main.go:5 +0x1d", "panic: runtime error", 5),
    ],
)  # fmt: skip
def test_stack_traces_of_any_language(server, trace, error, line):
    assert ask(server, "POST", "/v1/events", {"app": "x", "trace": trace})[0] == 202
    e = EventStore("x").entries()[0]
    assert e["error"] == error and e["broke"]["line"] == line


def test_strange_events_are_made_harmless():
    e = clean_event({"error": {"a": 1}, "stack": "x", "values": [1], "broke": {"file": "a", "line": "z"},
                     "time": "never", "fingerprint": "../../etc/x", "evil": 1}, 5.0)  # fmt: skip
    assert re.fullmatch(r"\w{16}", e["fingerprint"]) and "evil" not in e and e["time"] == 5.0
    assert "hunter2" not in json.dumps(clean_event({"error": "password=hunter2"}, 1.0))


def test_a_web_page_is_only_told_about_addresses_from_our_own_list(server):
    def told(origin):
        c = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=10)
        c.request("OPTIONS", "/v1/events", headers={"Origin": origin})
        answer = c.getresponse()
        c.close()
        return answer.getheader("Access-Control-Allow-Origin")

    assert told("https://shop.example") == "https://shop.example"
    assert told("https://evil.example") is None and told("*") is None


def test_who_may_come_in(server):
    assert ask(server, "GET", "/api/v1/labels", token="")[0] == 401
    assert ask(server, "GET", "/api/v1/labels", token="0123456789abcdeX")[0] == 401
    basic = base64.b64encode(f"grafana:{TOKEN}".encode()).decode()
    assert ask(server, "GET", "/", token="", Authorization=f"Basic {basic}")[0] == 200
    assert ask(server, "GET", "/healthz", token="")[0] == 200
    assert ask(server, "OPTIONS", "/v1/events", token="", Origin="https://evil.example")[0] == 403
    assert ask(server, "OPTIONS", "/v1/events", token="", Origin="https://shop.example")[0] == 204
    with pytest.raises(ValueError, match="token is needed"):
        make_server(server.collector, "0.0.0.0", 0)
    with pytest.raises(ValueError, match="16 characters"):
        make_server(server.collector, "0.0.0.0", 0, "short")


def test_wrong_requests(server):
    bomb = gzip.compress(b"0" * 40_000_000)
    for method, path, body, headers, code in (
        ("GET", "/api/v1/query?query=rate(up", None, {}, 400), ("GET", "/api/v1/nope", None, {}, 404),
        ("POST", "/v1/events", b"{", {}, 400), ("POST", "/v1/events", b"[1]", {}, 400),
        ("POST", "/v1/logs", b"\xff\xff", {}, 400), ("POST", "/v1/logs", bomb, {"Content_Encoding": "gzip"}, 413),
        ("POST", "/v1/logs", b"x", {"Content_Encoding": "br"}, 415), ("GET", "/../etc/passwd", None, {}, 404),
        ("POST", "/v1/samples", {"samples": [["x"]]}, {}, 400),
    ):  # fmt: skip
        assert ask(server, method, path, body, **headers)[0] == code, path


def test_what_grafana_asks(server):
    now = time.time()
    server.collector.store.append([("up", {"job": "a"}, now, 1), ("up", {"job": "b"}, now, 0)])
    get = lambda path: json.loads(ask(server, "GET", path)[1])["data"]  # noqa: E731
    assert get("/api/v1/status/buildinfo")["version"]
    assert get("/api/v1/labels") == ["__name__", "job"]
    assert get("/api/v1/label/job/values?match[]=up") == ["a", "b"]
    assert get('/api/v1/series?match[]=up{job="a"}') == [{"__name__": "up", "job": "a"}]
    code, body = ask(server, "POST", "/api/v1/query_range", f"query=sum(up)&start={now - 60}&end={now}&step=30s",
                     Content_Type="application/x-www-form-urlencoded")  # fmt: skip
    assert code == 200 and json.loads(body)["data"]["result"][0]["values"][-1][1] == "1"
    assert b'"status":"success"' in ask(server, "GET", "/api/v1/query?query=1%2B1")[1]


def test_reading_pages_of_other_programs(server, tmp_path):
    page = '# HELP a b\n# TYPE a counter\na{x="1,2}\\"",job="own"} 3\nb 1.5e3 1700000000000\nbad line here\nc NaN\n'
    samples = {n: (la, v) for n, la, _t, v in read_text(page, {"job": "j"}, 1.0)}
    assert samples["a"] == ({"x": '1,2}"', "exported_job": "own", "job": "j"}, 3.0)
    assert samples["b"][1] == 1500.0
    port = server.server_address[1]
    assert not server.collector.scrape(f"http://127.0.0.1:{port}/metrics")  # it needs a token
    assert query(server, "up") == {(f"127.0.0.1:{port}", "127.0.0.1"): 0}


def test_every_dashboard_question_can_be_answered(server):
    store = server.collector.store
    for panel in serve_cmd.dashboard()["panels"]:
        for target in panel["targets"]:
            if panel["type"] == "logs":
                log_api._Reader(target["expr"].replace("$job", ".*")).selection(["shop"])
                continue
            text = (
                target["expr"]
                .replace("$__rate_interval", "1m")
                .replace("$__range", "1h")
                .replace("$job", ".*")
            )
            Engine(store.select).instant(text, 1.0)
            assert "$" not in text


def test_grafana_files(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert CliRunner().invoke(app, ["grafana"]).exit_code == 0
    source = json.loads((tmp_path / "monitoring/provisioning/datasources/loglens.yml").read_text())
    assert source["datasources"][0]["type"] == "prometheus"
    assert CliRunner().invoke(app, ["grafana"]).exit_code == 1
    assert CliRunner().invoke(app, ["grafana", "--force"]).exit_code == 0


@pytest.mark.skipif(shutil.which("node") is None, reason="needs node")
def test_javascript(server, tmp_path):
    sdk = Path(serve_cmd.__file__).parents[1] / "assets" / "loglens.js"
    (tmp_path / "app.js").write_text(
        f"const l = require({json.dumps(str(sdk))});\n"
        f"l.init({{url: 'http://127.0.0.1:{server.server_address[1]}', token: '{TOKEN}', app: 'js'}});\n"
        "l.context({user: 7}); l.note('began');\n"
        "function load() { throw new Error('no file'); }\n"
        "function start() { try { load(); } catch (e) { throw new Error('no start', {cause: e}); } }\n"
        "setTimeout(start, 5);\n"
    )
    done = subprocess.run(
        ["node", str(tmp_path / "app.js")], capture_output=True, text=True, timeout=30
    )
    assert done.returncode == 1 and "no start" in done.stderr
    e = EventStore("js").entries()[0]
    assert e["broke"]["line"] == 4 and "no file" in e["why"]
    assert e["context"] == {"user": "7"} and "began" in e["breadcrumbs"][0]


def _broken(app="shop", name="KeyError: 'a'", line=3):
    return {"app": app, "error": name, "kind": name.split(":")[0], "message": "x",
            "broke": {"file": "/srv/shop/cart.py", "line": line, "func": "f"}, "stack": []}  # fmt: skip


def test_errors_of_the_server_show_up_here(server, tmp_path, monkeypatch):
    assert ask(server, "POST", "/v1/events", json.dumps(_broken()))[0] == 202
    # Another computer: other folder, other data.
    here = tmp_path / "laptop" / "shop"
    here.mkdir(parents=True)
    (here / "cart.py").write_text("1\n2\nx = {}['a']\n")
    monkeypatch.chdir(here)

    class Elsewhere(EventStore):
        def __init__(self, name, folder=None):
            super().__init__(name, folder or tmp_path / "laptop-data")

    monkeypatch.setattr("loglens.application.events.EventStore", Elsewhere)
    monkeypatch.setattr("loglens.application.events.apps", lambda: iter(()))
    assert "No errors" in CliRunner().invoke(app, ["errors"]).output
    monkeypatch.setenv("LOGLENS_URL", f"http://127.0.0.1:{server.server_address[1]}")
    assert "does not answer" in CliRunner().invoke(app, ["errors"]).output
    monkeypatch.setenv("LOGLENS_TOKEN", TOKEN)
    assert "KeyError" in CliRunner().invoke(app, ["errors"]).output

    from loglens.interface.lsp import Server

    sent = io.BytesIO()
    editor = Server(io.BytesIO(), sent, poll=1)
    editor.root = str(here)
    editor._refresh_runtime()
    assert b"cart.py" in sent.getvalue() and b"KeyError" in sent.getvalue()

    assert "Marked as fixed" in CliRunner().invoke(app, ["errors", "--fixed", "1"]).output
    assert "No errors" in CliRunner().invoke(app, ["errors"]).output


def test_a_token_that_may_only_send(tmp_path, monkeypatch):
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "state"))
    collector = Collector(MetricsStore(tmp_path / "m.db"))
    send = "send-only-0123456789"
    for bad in (TOKEN, "short"):
        with pytest.raises(ValueError, match="SEND_TOKEN"):
            make_server(collector, "127.0.0.1", 0, TOKEN, send_token=bad)
    s = make_server(collector, "127.0.0.1", 0, TOKEN, send_token=send)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    try:
        assert ask(s, "POST", "/v1/events", json.dumps(_broken()), token=send)[0] == 202
        for method, path in (("GET", "/v1/events"), ("POST", "/v1/fixed"), ("GET", "/api/v1/query?query=1"),
                             ("POST", "/api/v1/query"), ("GET", "/metrics"), ("GET", "/")):  # fmt: skip
            assert ask(s, method, path, "{}" if method == "POST" else None, token=send)[0] == 401, (
                path
            )
        assert ask(s, "GET", "/v1/events")[0] == 200
    finally:
        s.shutdown()
        s.server_close()


def test_program_names_stay_in_their_folder(tmp_path):
    for name in ("..", "../../x", ".", "/etc"):
        assert EventStore(name, tmp_path).folder.resolve().parent == tmp_path.resolve()


def test_a_sender_is_told_to_wait_when_storing_is_behind(server, tmp_path, monkeypatch):
    from loglens.application import collector as c
    from loglens.infrastructure import log_store

    monkeypatch.setattr(log_store, "BLOCK_LINES", 10)
    monkeypatch.setattr(c, "MAX_BEHIND", 300)
    logs = server.collector.logs = log_store.LogStore(tmp_path / "logs")
    lines = [[str(time.time_ns()), f"INFO line {i} of a program"] for i in range(20)]
    body = {"streams": [{"stream": {"app": "a"}, "values": lines}]}
    assert ask(server, "POST", "/loki/api/v1/push", body)[0] == 204
    status, answer = ask(server, "POST", "/loki/api/v1/push", body)
    assert status == 429 and b"Send this again" in answer
    with pytest.raises(ConnectionError):  # followers of files and containers wait as well
        server.collector.lines("a", [b"x"], [time.time()])
    logs.seal()
    assert ask(server, "POST", "/loki/api/v1/push", body)[0] == 204
    assert sum(logs.count(app="a").values()) == 40


def test_the_server_ends_soon_although_much_is_waiting(tmp_path):
    collector = Collector(MetricsStore(tmp_path / "m.db"))
    collector.look = lambda *_a: time.sleep(0.2)
    for _ in range(100):
        collector.lines("a", [b"INFO x"], [time.time()])
    stop = threading.Event()
    stop.set()
    began = time.monotonic()
    collector.work(stop, process=False)
    assert time.monotonic() - began < 10
