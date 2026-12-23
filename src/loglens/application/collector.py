"""The LogLens server: takes in errors, logs and metrics, and answers Grafana.

* Errors from the SDKs (``/v1/events``), and stack traces of any language.
* OpenTelemetry over HTTP, protobuf or JSON (``/v1/metrics``, ``/v1/logs``, ``/v1/traces``).
* Prometheus pages of programs that already have one, read every few seconds.
* The part of Prometheus' HTTP API that Grafana uses, under ``/api/v1``.
* The errors it has, for `loglens errors` and the editor (``GET /v1/events``, ``/v1/fixed``).

Everybody may talk to it only while it listens on this computer alone. On any other address it
needs a token. A second token may only send: for web pages, phones and other people's computers.
"""

from __future__ import annotations

import base64
import gzip
import hmac
import io
import json
import logging
import math
import re
import threading
import time
import zlib
from collections.abc import Callable
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from typing import Any
from urllib.parse import parse_qs, urlsplit

from loglens import _net
from loglens._version import __version__
from loglens.application.events import EventStore, apps
from loglens.application.live import LiveDetector
from loglens.application.telemetry import Metrics, Sample, read_text
from loglens.detection import otlp
from loglens.detection.promql import Engine, PromQLError, _Parser
from loglens.detection.templates import template_key
from loglens.detection.trace import extract_frames
from loglens.domain.models import LogEntry
from loglens.domain.redact import redact
from loglens.domain.severity import canonical_level
from loglens.infrastructure.metrics_store import MetricsStore

logger = logging.getLogger("loglens.collector")

MAX_BODY = 16 * 1024 * 1024
MAX_APPS = 200
MAX_AT_ONCE = 64
SENDING = ("/v1/events", "/v1/samples", "/v1/metrics", "/v1/logs", "/v1/traces")


class BadRequest(Exception):
    def __init__(self, message: str, code: int = 400, kind: str = "bad_data"):
        super().__init__(message)
        self.code, self.kind = code, kind


def _text(value: Any, limit: int = 2_000) -> str:
    return redact(str(value))[:limit] if value is not None else ""


def _place(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict) or not raw.get("file"):
        return None
    try:
        line = int(raw.get("line") or 0)
    except (TypeError, ValueError):
        line = 0
    return {"file": _text(raw["file"], 500), "line": line, "func": _text(raw.get("func"), 200),
            "code": _text(raw.get("code"), 300)}  # fmt: skip


def _file_name(place: dict[str, Any]) -> str:
    return re.split(r"[/\\]", place["file"])[-1]


def clean_event(raw: dict[str, Any], now: float) -> dict[str, Any]:
    """An event as we keep it: only known fields, of a sensible size, without secrets."""
    import hashlib

    stack = [p for p in map(_place, _items(raw.get("stack"))[:50]) if p]
    if not stack and raw.get("trace"):  # any language: the text of a stack trace
        lines = str(raw["trace"])[:100_000].splitlines()
        frames = [f for f in extract_frames("\n".join(lines)) if f.line is not None]
        python = any(f.lang == "python" for f in frames)
        stack = [{"file": f.file, "line": f.line, "func": f.func, "code": ""} for f in frames
                 if not f.is_library][:50]  # fmt: skip
        if not python:
            stack.reverse()  # others print the newest call first
        if not raw.get("error"):
            told = [x.strip() for x in lines if x.strip() and not extract_frames(x)]
            raw = {**raw, "error": (told[-1] if python else told[0]) if told else "error"}
    error = _text(raw.get("error") or raw.get("message") or "error", 1_000)
    kind = _text(raw.get("kind") or error.split(":")[0], 120)
    broke = _place(raw.get("broke")) or (stack[-1] if stack else None)
    where = (
        f"{_file_name(broke)}|{broke['func']}|{broke['code'] or broke['line']}"
        if broke
        else template_key(error)
    )
    print_ = str(raw.get("fingerprint") or "")
    if not re.fullmatch(r"[\w.-]{8,64}", print_):
        print_ = hashlib.sha256(f"{kind}|{where}".encode()).hexdigest()[:16]
    values = raw.get("values") if isinstance(raw.get("values"), dict) else {}
    context = raw.get("context") if isinstance(raw.get("context"), dict) else {}
    try:
        when = float(raw.get("time") or now)
    except (TypeError, ValueError):
        when = now
    return {
        "error": error, "kind": kind, "message": _text(raw.get("message"), 1_000), "broke": broke,
        "cause": _place(raw.get("cause")), "why": _text(raw.get("why")), "stack": stack,
        "steps": [{"place": p, "what": _text(s.get("what"), 300)} for s in _items(raw.get("steps"))[:15]
                  if isinstance(s, dict) and (p := _place(s.get("place")))],
        "values": {_text(k, 100): _text(v, 300) for k, v in list((values or {}).items())[:20]},
        "context": {_text(k, 100): _text(v, 300) for k, v in list((context or {}).items())[:20]},
        "breadcrumbs": [_text(b, 300) for b in _items(raw.get("breadcrumbs"))[-20:]],
        "raised_in": _text(raw.get("raised_in"), 200), "how": _text(raw.get("how"), 200),
        "release": _text(raw.get("release"), 100), "environment": _text(raw.get("environment"), 60),
        "language": _text(raw.get("language"), 30), "root": _text(raw.get("root"), 500),
        "fingerprint": print_, "time": min(when, now + 60),
    }  # fmt: skip


def _items(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


class Collector:
    """What arrives, whichever way it came."""

    def __init__(self, store: MetricsStore, on_error: Callable[[str, dict], None] | None = None):
        self.store = store
        self.on_error = on_error
        self.metrics = Metrics(job="loglens")
        self.per_app: dict[str, Metrics] = {}
        self._otlp = otlp.MetricsReader()
        self._detectors: dict[str, LiveDetector] = {}
        self._lock = threading.Lock()

    def app(self, name: str) -> tuple[str, Metrics]:
        name = _text(name, 80).strip() or "unknown"
        with self._lock:
            if name not in self.per_app and len(self.per_app) >= MAX_APPS:
                name = "other"
            return name, self.per_app.setdefault(name, Metrics(job=name))

    def event(self, app: str, raw: dict[str, Any]) -> dict[str, Any]:
        event = clean_event(raw, time.time())
        name, metrics = self.app(app)
        entry = EventStore(name).record({**event, "from": "collector"})
        place = event["cause"] or event["broke"]
        where = f"{_file_name(place)}:{place['line']}" if place else ""
        metrics.count("loglens_errors", error=event["kind"], where=where)
        if self.on_error is not None and (entry["count"] == 1 or entry.get("came_back")):
            self.on_error(name, entry)
        return entry

    def log(self, app: str, level: str, message: str, when: float) -> None:
        name, metrics = self.app(app)
        level = canonical_level(level or "INFO")
        metrics.count("log_lines", level=level)
        stamp = datetime.fromtimestamp(when).astimezone().isoformat()
        with self._lock:
            detector = self._detectors.setdefault(name, LiveDetector())
            found = detector.feed_entry(
                LogEntry(timestamp=stamp, level=level, service=name, message=message[:20_000])
            )
        for a in found:
            metrics.count("loglens_anomalies", level=a.level.upper())

    def line(self, app: str, line: str) -> None:
        """A raw line of a log file."""
        with self._lock:
            detector = self._detectors.setdefault(f"file {app}", LiveDetector())
            before = dict(detector._levels)
            found = detector.feed(line)
            after = dict(detector._levels)
        _name, metrics = self.app(app)
        for level, n in after.items():
            if n > before.get(level, 0):
                metrics.count("log_lines", n - before.get(level, 0), level=level)
        for a in found:
            metrics.count("loglens_anomalies", level=a.level.upper())

    def otel(self, kind: str, body: bytes, content_type: str) -> None:
        data, now = otlp.decode(body, kind, content_type), time.time()
        if kind == "metrics":
            self.store.append(s for s in self._otlp.samples(data, now) if s[3] == s[3])
        elif kind == "logs":
            for r in otlp.log_records(data, now):
                trace = r["attributes"].get("exception.stacktrace")
                if trace:
                    said = f"{r['attributes'].get('exception.type', 'error')}: {r['attributes'].get('exception.message', '')}"
                    self.event(
                        r["app"], {"error": said, "trace": trace, "time": r["time"], "how": "log"}
                    )
                self.log(r["app"], r["level"], r["message"], r["time"])
        else:
            for s in otlp.spans(data):
                self._span(s)

    def _span(self, s: dict[str, Any]) -> None:
        _name, metrics = self.app(s["app"])
        a = s["attributes"]
        if s["server"]:
            route = a.get("http.route") or template_key(str(a.get("url.path") or s["name"]))
            method = a.get("http.request.method") or a.get("http.method") or ""
            status = a.get("http.response.status_code") or a.get("http.status_code") or ""
            metrics.count("http_requests", method=method, route=route, status=status)
            metrics.timing("http_request_duration", s["seconds"], method=method, route=route)
        else:
            metrics.timing(
                "operation",
                s["seconds"],
                operation=template_key(s["name"]),
                failed=str(s["failed"]).lower(),
            )
        for e in s["exceptions"]:
            said = f"{e.get('exception.type', 'error')}: {e.get('exception.message', '')}"
            self.event(
                s["app"],
                {
                    "error": said,
                    "trace": e.get("exception.stacktrace", ""),
                    "how": f"span {s['name']}",
                },
            )

    def flush(self) -> None:
        """Write our own counters into the store. Called every few seconds."""
        now = time.time()
        with self._lock:
            everything = [self.metrics, *self.per_app.values()]
        self.store.append(s for m in everything for s in m.samples(now))

    def scrape(self, url: str) -> bool:
        parts = urlsplit(url)
        extra = {"job": parts.path.strip("/").split("/")[0] or "app", "instance": parts.netloc}
        if extra["job"] in ("metrics", "actuator"):
            extra["job"] = parts.hostname or "app"
        now, page = time.time(), None
        try:
            with _net.urlopen(url, timeout=10) as answer:
                page = answer.read(MAX_BODY).decode("utf-8", "replace")
        except (OSError, ValueError) as exc:
            logger.warning("can't read %s: %s", url, exc)
        samples: list[Sample] = [("up", extra, now, float(page is not None))]
        if page is not None:
            samples += read_text(page, extra, now)
        self.store.append(s for s in samples if s[3] == s[3])
        return page is not None


# --------------------------------------------------------------------------- #
# HTTP
# --------------------------------------------------------------------------- #


def _time(text: str | None, default: float) -> float:
    if not text:
        return default
    try:
        when = float(text)
    except ValueError:
        try:
            when = datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
        except ValueError:
            raise BadRequest(f"{text!r} is not a time") from None
    if not math.isfinite(when):
        raise BadRequest(f"{text!r} is not a time")
    return when


def _seconds(text: str) -> float:
    try:
        return float(text)
    except ValueError:
        return _Parser(text).seconds()


def _value(v: float) -> str:
    if math.isnan(v):
        return "NaN"
    if math.isinf(v):
        return "+Inf" if v > 0 else "-Inf"
    return str(int(v)) if v == int(v) and abs(v) < 1e15 else repr(v)


def api(store: MetricsStore, path: str, args: dict[str, list[str]]) -> Any:
    """Prometheus' ``/api/v1`` as far as Grafana needs it. Returns the ``data`` part."""
    now = time.time()
    one = {k: v[0] for k, v in args.items()}
    if path == "query":
        when = _time(one.get("time"), now)
        kind, found = Engine(store.select).instant(one.get("query", ""), when)
        if kind == "vector":
            found = [{"metric": la, "value": [when, _value(v)]} for la, v in found]
        elif kind == "matrix":
            found = [
                {"metric": la, "values": [[t, _value(v)] for t, v in zip(*points, strict=True)]}
                for la, points in found
            ]
        else:
            found = [when, _value(found) if kind == "scalar" else found]
        return {"resultType": kind, "result": found}
    if path == "query_range":
        start, end = _time(one.get("start"), now - 3600), _time(one.get("end"), now)
        lines = Engine(store.select).range(
            one.get("query", ""), start, end, _seconds(one.get("step", "60"))
        )
        return {"resultType": "matrix", "result": [
            {"metric": la, "values": [[t, _value(v)] for t, v in zip(*points, strict=True)]} for la, points in lines]}  # fmt: skip
    start, end = _time(one.get("start"), 0), _time(one.get("end"), now)
    wanted = [_Parser(m).parse().matchers for m in args.get("match[]", [])] or [[]]
    if path == "series":
        return [la for m in wanted for la in store.series(m, start, end)]
    if path == "labels":
        return sorted({k for m in wanted for la in store.series(m, start, end) for k in la})
    label = re.fullmatch(r"label/([\w:]+)/values", path)
    if label:
        return sorted(
            {la[label[1]] for m in wanted for la in store.series(m, start, end) if label[1] in la}
        )
    if path == "metadata":
        return {}
    if path == "status/buildinfo":
        return {
            "version": "3.1.0",
            "revision": f"LogLens {__version__}",
            "branch": "",
            "buildUser": "",
            "buildDate": "",
            "goVersion": "",
        }
    if path in ("rules", "alerts"):
        return {"groups": []} if path == "rules" else {"alerts": []}
    if path == "query_exemplars":
        return []
    raise BadRequest("LogLens does not have this part of the API", 404, "not_found")


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "LogLens"
    sys_version = ""
    timeout = 30  # a client that says nothing does not keep a thread
    collector: Collector
    token: str
    send_token: str
    origins: tuple[str, ...]
    slots: threading.BoundedSemaphore

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        logger.debug(format, *args)

    def _allowed(self, path: str) -> bool:
        if not self.token:
            return True
        given = self.headers.get("Authorization", "")
        kind, _, rest = given.partition(" ")
        if kind.lower() == "basic":  # Grafana's "basic auth": any user, the token as password
            try:
                rest = base64.b64decode(rest).decode().partition(":")[2]
            except (ValueError, UnicodeDecodeError):
                rest = ""
        rest = rest or self.headers.get("X-LogLens-Token", "")
        given = rest.strip()
        if hmac.compare_digest(given.encode(), self.token.encode()):
            return True
        return bool(
            self.send_token
            and self.command == "POST"
            and path in SENDING
            and hmac.compare_digest(given.encode(), self.send_token.encode())
        )

    def _send(self, code: int, body: bytes, kind: str = "application/json") -> None:
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("X-Content-Type-Options", "nosniff")
        origin = self.headers.get("Origin", "")
        if origin and (origin in self.origins or "*" in self.origins):
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
        if len(body) > 2_000 and "gzip" in self.headers.get("Accept-Encoding", ""):
            body = gzip.compress(body, 1)
            self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, code: int, data: Any) -> None:
        self._send(code, json.dumps(data, separators=(",", ":")).encode())

    def _body(self) -> bytes:
        try:
            size = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self.close_connection = True
            raise BadRequest("Content-Length is missing", 411) from None
        if not 0 <= size <= MAX_BODY:
            self.close_connection = True
            raise BadRequest("too large", 413)
        body = self.rfile.read(size)
        how = self.headers.get("Content-Encoding", "").lower()
        if how in ("gzip", "deflate"):
            try:  # a small file can unpack to a huge one: stop at the limit
                if how == "gzip":
                    body = gzip.GzipFile(fileobj=io.BytesIO(body)).read(MAX_BODY + 1)
                else:
                    body = zlib.decompressobj().decompress(body, MAX_BODY + 1)
            except (OSError, EOFError, zlib.error):
                raise BadRequest("damaged compression") from None
            if len(body) > MAX_BODY:
                raise BadRequest("too large", 413)
        elif how and how != "identity":
            raise BadRequest(f"compression {how[:20]!r} is not known; use gzip", 415)
        return body

    def do_OPTIONS(self) -> None:  # noqa: N802 — a browser asks before it sends an error
        origin = self.headers.get("Origin", "")
        ok = origin in self.origins or "*" in self.origins
        self.send_response(204 if ok else 403)
        if ok:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
            self.send_header("Access-Control-Allow-Methods", "POST")
            self.send_header("Access-Control-Max-Age", "86400")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        self._handle()

    do_POST = do_HEAD = do_GET

    def _handle(self) -> None:
        parts = urlsplit(self.path)
        path = parts.path.rstrip("/") or "/"
        if path in ("/-/healthy", "/-/ready", "/healthz"):
            self._send(200, b"LogLens is healthy.\n", "text/plain")
            return
        if path == "/loglens.js" and self.command != "POST":
            self._send(
                200, (files("loglens") / "assets" / "loglens.js").read_bytes(), "text/javascript"
            )
            return
        if not self._allowed(path):
            self.close_connection = True
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="LogLens"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if not self.slots.acquire(timeout=5):
            self.close_connection = True
            self._json(503, {"status": "error", "error": "too busy"})
            return
        try:
            self._route(path, parts.query)
        except (PromQLError, otlp.OtlpError) as exc:
            self._json(400, {"status": "error", "errorType": "bad_data", "error": str(exc)})
        except BadRequest as exc:
            self._json(exc.code, {"status": "error", "errorType": exc.kind, "error": str(exc)})
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            self.close_connection = True
        except Exception:  # noqa: BLE001 — one bad request must not end the server
            logger.exception("request %s failed", path)
            self.close_connection = True
            self._json(
                500, {"status": "error", "errorType": "internal", "error": "see the server's log"}
            )
        finally:
            self.slots.release()

    def _route(self, path: str, query: str) -> None:
        if path.startswith("/api/v1/"):
            args = parse_qs(query, max_num_fields=1_000)
            if self.command == "POST":
                for k, v in parse_qs(
                    self._body().decode("utf-8", "replace"), max_num_fields=1_000
                ).items():
                    args.setdefault(k, []).extend(v)
            self._json(
                200, {"status": "success", "data": api(self.collector.store, path[8:], args)}
            )
        elif path == "/metrics" and self.command != "POST":
            c = self.collector
            with c._lock:
                pages = [c.metrics.text(), *(m.text() for m in c.per_app.values())]
            self._send(200, "".join(pages).encode(), "text/plain; version=0.0.4")
        elif path in ("/v1/metrics", "/v1/logs", "/v1/traces") and self.command == "POST":
            self.collector.otel(path[4:], self._body(), self.headers.get("Content-Type", ""))
            if "json" in self.headers.get("Content-Type", ""):
                self._json(200, {})
            else:
                self._send(200, b"", "application/x-protobuf")
        elif path == "/v1/events" and self.command == "POST":
            self._events()
        elif path == "/v1/events" and self.command == "GET":
            app = parse_qs(query).get("app", [""])[0]
            found = [e for n in ([app] if app else apps()) for e in EventStore(n).entries()]
            found.sort(key=lambda e: -e.get("last", 0))
            self._json(200, {"events": found[:1_000]})
        elif path == "/v1/fixed" and self.command == "POST":
            data = self._load()
            fixed = EventStore(str(data.get("app"))).mark_fixed(str(data.get("fingerprint")))
            self._json(200, {"fixed": fixed})
        elif path == "/v1/samples" and self.command == "POST":
            self._samples()
        elif path == "/":
            self._json(
                200, {"name": "LogLens", "version": __version__, **self.collector.store.stats()}
            )
        else:
            if self.command == "POST":
                self._body()
            raise BadRequest("there is nothing here", 404, "not_found")

    def _load(self) -> dict[str, Any]:
        try:
            data = json.loads(self._body())
        except (ValueError, RecursionError):
            raise BadRequest("this is not JSON") from None
        if not isinstance(data, dict):
            raise BadRequest("an object is needed")
        return data

    def _events(self) -> None:
        data = self._load()
        events = [e for e in _items(data.get("events")) if isinstance(e, dict)] or [data]
        for e in events[:100]:
            self.collector.event(str(e.get("app") or data.get("app") or "unknown"), e)
        self._json(202, {"accepted": len(events[:100])})

    def _samples(self) -> None:
        """Samples from our own SDK: [[name, labels, seconds, value], ...]"""
        good: list[Sample] = []
        for row in _items(self._load().get("samples"))[:50_000]:
            try:
                name, labels, when, value = row
                good.append(
                    (
                        str(name)[:200],
                        {str(k)[:100]: str(v)[:200] for k, v in labels.items()},
                        float(when),
                        float(value),
                    )
                )
            except (TypeError, ValueError, AttributeError):
                raise BadRequest("a sample is [name, labels, seconds, value]") from None
        self._json(202, {"accepted": self.collector.store.append(good)})


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128
    allow_reuse_address = True


def make_server(
    collector: Collector, host: str, port: int, token: str = "", origins: tuple[str, ...] = (),
    cert: str = "", key: str = "", send_token: str = "",
) -> _Server:  # fmt: skip
    local = host in ("127.0.0.1", "localhost", "::1")
    if not local and not token:
        raise ValueError("A token is needed when others can reach the server: set LOGLENS_TOKEN.")
    if token and len(token) < 16:
        raise ValueError("The token must have at least 16 characters.")
    if send_token and (not token or token == send_token or len(send_token) < 16):
        raise ValueError(
            "LOGLENS_SEND_TOKEN needs 16 characters or more, and another LOGLENS_TOKEN next to it."
        )
    handler = type("Handler", (_Handler,), {
        "collector": collector, "token": token, "send_token": send_token, "origins": origins,
        "slots": threading.BoundedSemaphore(MAX_AT_ONCE),
    })  # fmt: skip
    server = _Server((host, port), handler)
    if cert:
        import ssl

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert, key or None)
        # The handshake happens in the thread of the request, so one slow client stops nobody.
        server.socket = context.wrap_socket(
            server.socket, server_side=True, do_handshake_on_connect=False
        )
    return server
