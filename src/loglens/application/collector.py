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
import os
import re
import sqlite3
import threading
import time
import zlib
from collections import OrderedDict
from collections.abc import Callable, Sequence
from datetime import datetime
from email.message import Message
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from typing import Any
from urllib.parse import parse_qs, urlsplit

from loglens import _net, _policy, _vault
from loglens._version import __version__
from loglens.application import log_api, otel_grpc, pair, rules
from loglens.application.board import Board, of_events, overview, read_patterns
from loglens.application.events import EventStore, apps
from loglens.application.helper import Helper, Looker, _back, _rows
from loglens.application.live import LiveDetector
from loglens.application.models import Follower
from loglens.application.room import Room
from loglens.application.telemetry import Metrics, Sample, read_text
from loglens.detection import otlp
from loglens.detection.judge import TOLD_ANYWAY, sort_of
from loglens.detection.promql import Engine, PromQLError, Selector, _Parser, parse
from loglens.detection.snappy import unpack
from loglens.detection.templates import template_key
from loglens.detection.trace import extract_frames
from loglens.domain.incident import effective_level
from loglens.domain.incoming import read_json
from loglens.domain.models import Anomaly, LogEntry
from loglens.domain.pattern import TooMuchWork
from loglens.domain.redact import is_secret_field, redact
from loglens.domain.severity import canonical_level, get_severity
from loglens.infrastructure.detection_spool import DetectionSpool, Ticket
from loglens.infrastructure.log_block import LEVELS, levels_of
from loglens.infrastructure.log_store import MAX_BEHIND, LogStore, Query
from loglens.infrastructure.metrics_store import MetricsStore

logger = logging.getLogger("loglens.collector")

MAX_BODY = 16 * 1024 * 1024
MAX_APPS = 5_000  # the lines of any others are kept together under "other"
MAX_AT_ONCE = 64
# Of these, so many senders are worked on at the same time. The others wait with all of their data
# here, so that a search gets its share of the processor also when far too much comes in.
SENDERS_AT_ONCE = max(4, 2 * (os.cpu_count() or 1))
MAX_CONNECTIONS = 512
_HERE = ("localhost", "127.0.0.1", "::1")
SENDING = (
    "/v1/events", "/v1/samples", "/v1/metrics", "/v1/logs", "/v1/traces", "/v1/lines",
    "/_bulk", "/loki/api/v1/push", "/api/v1/write",
)  # fmt: skip
COPIED = (*SENDING, "/v1/problems/done", "/v1/fixed")  # what the other server gets too
_BULK = re.compile(r"(?:/([\w.*-]{1,100}))?/_bulk")
_JSON = re.compile(r"/api/[\w.-]{1,100}/([\w.-]{1,100})/_(json|multi|bulk)")  # OpenObserve's form
DETECTION_LAG = 120.0  # reject new ingestion when durable work is this far behind
WORKER_STALL = 15.0  # readiness fails before the helper IPC deadline
IDLE_EVERY = 5.0  # seconds
WAITING = 64 << 20  # bytes of lines that may wait for the detector
SLOWER = 0.5  # share of that from which senders wait too, each for at most so many seconds:
PAUSE = 1.0  # better they send a little slower than lines that nobody looks at
SEVERE = {LEVELS.index(x) for x in ("fatal", "error", "warn") if x in LEVELS}
AT_ONCE = 4 << 20  # and of one program that it gets in one go


class Busy(ConnectionError):
    """More comes in than can be stored right now. Whoever sends should wait and send again."""


class NotKept(Busy):
    """The disk is full or broken. Whoever sends should send again later."""


class BadRequest(Exception):
    def __init__(self, message: str, code: int = 400, kind: str = "bad_data"):
        super().__init__(message)
        self.code, self.kind = code, kind


def _text(value: Any, limit: int = 2_000) -> str:
    return redact(_whole(value))[:limit] if value is not None else ""


def _whole(value: Any) -> str:
    """Text that can be stored: in JSON there can be half a character, of an emoji cut in two."""
    return str(value).encode("utf-8", "replace").decode()


def _place(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict) or not raw.get("file"):
        return None
    try:
        line = int(raw.get("line") or 0)
    except (TypeError, ValueError, OverflowError):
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
        lines = _whole(raw["trace"])[:100_000].splitlines()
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
    except (TypeError, ValueError, OverflowError):
        when = now
    if not 0 < when < 1e11:
        when = now
    return {
        "error": error, "kind": kind, "message": _text(raw.get("message"), 1_000), "broke": broke,
        "cause": _place(raw.get("cause")), "why": _text(raw.get("why")), "stack": stack,
        "steps": [{"place": p, "what": _text(s.get("what"), 300)} for s in _items(raw.get("steps"))[:15]
                  if isinstance(s, dict) and (p := _place(s.get("place")))],
        "values": {_text(k, 100): "<redacted>" if is_secret_field(str(k)) else _text(v, 300) for k, v in list((values or {}).items())[:20]},
        "context": {_text(k, 100): "<redacted>" if is_secret_field(str(k)) else _text(v, 300) for k, v in list((context or {}).items())[:20]},
        "breadcrumbs": [_text(b, 300) for b in _items(raw.get("breadcrumbs"))[-20:]],
        "raised_in": _text(raw.get("raised_in"), 200), "how": _text(raw.get("how"), 200),
        "release": _text(raw.get("release"), 100), "environment": _text(raw.get("environment"), 60),
        "language": _text(raw.get("language"), 30), "root": _text(raw.get("root"), 500),
        "fingerprint": print_, "time": min(when, now + 60),
    }  # fmt: skip


def _items(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


class Pile:
    """Lines that wait for the detector. What one program sent in many small pieces is looked at
    in one go, which is much quicker, and no program has to wait for all lines of another one."""

    def __init__(self) -> None:
        self._of: OrderedDict[str, list[tuple[bytes, float, int]]] = OrderedDict()
        self._bytes = self._lines = 0
        lock = threading.RLock()
        self._news, self._room = threading.Condition(lock), threading.Condition(lock)

    def put(self, name: str, blob: bytes, most: int = 0, records: int | None = None) -> bool:
        with self._news:
            if self._bytes + len(blob) > (most or WAITING) and self._bytes:
                return False
            count = records if records is not None else blob.count(b"\n") + 1
            self._of.setdefault(name, []).append((blob, time.monotonic(), count))
            self._bytes += len(blob)
            self._lines += count
            self._news.notify()
            return True

    def wait_for_room(self) -> None:
        with self._room:
            if self._bytes > SLOWER * WAITING:
                self._room.wait_for(lambda: self._bytes <= SLOWER * WAITING, PAUSE)

    def get(self, timeout: float) -> tuple[str, bytes] | None:
        job = self.get_counted(timeout)
        return (job[0], job[1]) if job is not None else None

    def get_counted(self, timeout: float) -> tuple[str, bytes, int] | None:
        with self._news:
            if not self._of and not self._news.wait_for(lambda: bool(self._of), timeout):
                return None
            name, blobs = self._of.popitem(last=False)
            size = n = 0
            while n < len(blobs) and (not n or size + len(blobs[n][0]) <= AT_ONCE):
                size += len(blobs[n][0])
                n += 1
            if n < len(blobs):
                self._of[name] = blobs[n:]  # behind the others
            self._bytes -= size
            self._lines -= sum(x[2] for x in blobs[:n])
            self._room.notify_all()
            return name, b"\n".join(x[0] for x in blobs[:n]), sum(x[2] for x in blobs[:n])

    def wait_for_capacity(self, size: int) -> bool:
        with self._room:
            return self._room.wait_for(lambda: self._bytes + size <= max(WAITING, size), PAUSE)

    def snapshot(self) -> tuple[int, int, float]:
        with self._news:
            oldest = min((items[0][1] for items in self._of.values()), default=time.monotonic())
            return self._bytes, self._lines, max(0.0, time.monotonic() - oldest)

    def empty(self) -> bool:
        with self._news:
            return not self._of


class Collector:
    """What arrives, whichever way it came."""

    def __init__(
        self, store: MetricsStore, on_error: Callable[[str, dict], None] | None = None,
        logs: LogStore | None = None, on_anomaly: Callable[[str, Anomaly], None] | None = None,
        models: Sequence[str] = (), by_name: bool = False, remember: bool = False,
        on_note: Callable[[str], None] | None = None,
    ):  # fmt: skip
        """``models``: trained models, as in :class:`Follower`; ``by_name``: a program uses the
        one that has its name. ``remember``: know what was usual after a restart."""
        self.store, self.logs = store, logs
        self.on_error, self.on_anomaly = on_error, on_anomaly
        self.on_note = on_note or (lambda text: logger.warning("%s", text))
        self._how: dict[str, Any] = {
            "models": list(models),
            "by_name": by_name,
            "remember": remember,
        }
        self._looker = Looker(list(models), by_name, remember)
        self._models = Follower(models, by_name=by_name) if models or by_name else None
        self._looked = time.monotonic()
        self._waiting = Pile()
        self._admission = threading.RLock()
        self._inflight = 0
        self._spool: DetectionSpool | None = None
        self._worker_started = 0.0
        self._worker_error = ""
        self.alert_health: Callable[[], str] = lambda: ""
        self.looking = False  # does ``work`` run?
        self.require_worker = (
            False  # managed servers require an active detector before accepting logs
        )
        self.skipped = 0  # lines that were stored but not looked at, because too many came
        self.metrics = Metrics(job="loglens")
        self.per_app: dict[str, Metrics] = {}
        self._otlp = otlp.MetricsReader()
        self._detectors: dict[str, LiveDetector] = {}
        self._lock = threading.Lock()
        self.board = Board()
        self.pair: pair.Pair | None = None  # the other server, when there are two
        self._copy = threading.local()  # what is known about the copy that is being applied
        self.rules: Callable[[str], dict[str, Any]] | None = None  # what the alert rules say
        self.room = Room(logs.folder if logs is not None else ".", self.on_note, self.on_note)

    def enable_durable_detection(self) -> None:
        """Called before starting HTTP listeners or followers in managed serve."""
        if self.logs is None:
            return
        if self.board.load_error is not None:
            raise _vault.VaultError("cannot open saved incidents") from self.board.load_error
        _vault.encrypt(b"", "detection key check")
        self.logs.validate_keys()
        self._how["durable"] = True
        self._looker = Looker(**self._how)
        self._spool = DetectionSpool(_vault.home() / "detection-pending", WAITING)
        _, pending, _ = self._spool.snapshot()
        self.metrics.count("loglens_detection_recovered", pending)

    def close_detection(self) -> None:
        if self._spool is not None:
            self._spool.close()

    def detection_health(self) -> str:
        if self.require_worker and not self.looking:
            return "detection worker is unavailable"
        if self._worker_error:
            return self._worker_error
        started = self._worker_started
        if started and time.monotonic() - started > WORKER_STALL:
            return "detection worker has stopped making progress"
        if self._spool is not None and self._spool.snapshot()[2] > DETECTION_LAG:
            return "durable detection backlog exceeds the readiness lag limit"
        return ""

    def now(self) -> float:
        """When this came: for a copy, when it came to the other server."""
        return getattr(self._copy, "when", None) or time.time()

    def _aloud(self, say: Callable[[], None]) -> None:
        if getattr(self._copy, "old", False):
            return  # the other server has told it
        if self.pair is None:
            say()
        else:
            self.pair.tell(say)

    def followed(self, app: str, lines: list[bytes], times: list[float]) -> int:
        """Lines of a file or a container that this server follows itself."""
        n = self.lines(app, lines, times)
        if self.pair is not None:
            self.pair.keep_lines(app, lines, times)
        return n

    def apply(self, r: pair.Record, answer: Callable[[pair.Record], None]) -> None:
        """A copy from the other server. ``answer`` does what a request to its path would do."""
        path = r.head.get("path")
        self._copy.when = r.when
        self._copy.old = time.time() - r.when > pair.OLD
        try:
            if path == "lines":
                self.check_room()
                blob, stamps = pair.read_lines(r.body, int(r.head["n"]), 4 * MAX_BODY)
                self.keep(str(r.head["app"]), pair.split_lines(blob), (stamps / 1000).tolist())
            elif path == "piece" and self.logs is not None:
                self.check_room()
                name, _m = self.app(str(r.head["app"]))
                piece = pair.read_lines(r.body, int(r.head["n"]), 4 * MAX_BODY)
                self.logs.append_blob(name, *piece)
            elif path == "samples":
                rows = json.loads(zlib.decompressobj().decompress(r.body, 4 * MAX_BODY))
                self.store.append((str(a), dict(b), float(c), float(d)) for a, b, c, d in rows)
            elif path != "nothing":
                answer(r)
        except (OSError, sqlite3.Error) as exc:
            if isinstance(exc, Busy) or not self.room.lost(exc):
                raise
            raise NotKept(f"This was not kept: {self.room.why}. Send it again later.") from exc
        finally:
            self._copy.when, self._copy.old = None, False

    def app(self, name: str) -> tuple[str, Metrics]:
        name = _text(name, 80).strip() or "unknown"
        with self._lock:
            if name not in self.per_app and len(self.per_app) >= MAX_APPS:
                if "other" not in self.per_app:
                    self.on_note(f"More than {MAX_APPS:,} programs send logs. The lines of new ones are kept under the name \"other\".")  # fmt: skip
                name = "other"
            return name, self.per_app.setdefault(name, Metrics(job=name))

    def event(self, app: str, raw: dict[str, Any]) -> dict[str, Any]:
        event = clean_event(raw, self.now())
        name, metrics = self.app(app)
        entry = EventStore(name).record({**event, "from": "collector"})
        place = event["cause"] or event["broke"]
        where = f"{_file_name(place)}:{place['line']}" if place else ""
        metrics.count("loglens_errors", error=event["kind"], where=where)
        if self.on_error is not None and (entry["count"] == 1 or entry.get("came_back")):
            told = self.on_error
            self._aloud(lambda: told(name, entry))
        return entry

    def log(self, app: str, level: str, message: str, when: float) -> None:
        name, metrics = self.app(app)
        level = canonical_level(level or "INFO")
        metrics.count("log_lines", level=level)
        stamp = datetime.fromtimestamp(when).astimezone().isoformat()
        with self._lock:
            found = self._detector(name, name).feed_entry(
                LogEntry(timestamp=stamp, level=level, service=name, message=message[:20_000])
            )
        self._tell(name, metrics, found)

    def _detector(self, key: str, app: str) -> LiveDetector:
        detector = self._detectors.get(key)
        if detector is None:
            detector = self._detectors[key] = LiveDetector(model=self._models, app=app)
        return detector

    def _tell(self, name: str, metrics: Metrics, found: list[Anomaly]) -> None:
        for a in found:
            metrics.count("loglens_anomalies", level=a.level.upper(), why=sort_of(a.reasons))
            if get_severity(a.level) <= 4 or sort_of(a.reasons) in TOLD_ANYWAY:
                self.board.add(name, a)
                if self._spool is not None:
                    self.board.save(force=True, strict=True)
            if self.on_anomaly is not None:
                self._aloud(partial(self.on_anomaly, name, a))

    # -- many lines at once ---------------------------------------------------- #

    def lines(self, app: str, lines: list[bytes], times: list[float]) -> int:
        """Store lines at once; look at them a moment later, in :meth:`work`."""
        return self.keep_batches({app: (lines, times)})

    def keep_batches(self, batches: log_api.Batches) -> int:
        """Admit a complete request before writing any of it. Do not acknowledge
        detector overload by silently discarding part of the request."""
        size = sum(sum(map(len, lines)) + max(0, len(lines) - 1) for lines, _ in batches.values())
        with self._admission:
            self.check_room()
            if self._spool is not None:
                if size > WAITING or not self._spool.wait_for_capacity(size, PAUSE):
                    self.metrics.count("loglens_ingest_backpressure")
                    raise Busy(
                        "LogLens is behind with durable detection. Send this again in a moment."
                    )
            elif self.looking and not getattr(self._copy, "old", False):
                if not self._waiting.wait_for_capacity(size):
                    self.metrics.count("loglens_ingest_backpressure")
                    raise Busy("LogLens is behind with detection. Send this again in a moment.")
            return sum(
                self._keep(app, lines, times, max(WAITING, size) if self.looking else 0)
                for app, (lines, times) in batches.items()
            )

    def keep(self, app: str, lines: list[bytes], times: list[float]) -> int:
        return self.keep_batches({app: (lines, times)})

    def _keep(self, app: str, lines: list[bytes], times: list[float], admitted: int) -> int:
        name, metrics = self.app(app)
        if not lines:
            return 0
        lost: OSError | None = None
        if self.logs is not None:
            try:
                self.logs.append(name, lines, times)
                metrics.count("loglens_log_records_stored", len(lines))
            except OSError as exc:
                if not self.room.lost(exc):
                    raise
                lost = exc
        if self._spool is not None:
            # No acknowledged record is left only in RAM. If either write fails,
            # the sender gets a retryable failure (possibly duplicate storage).
            if lost is not None:
                raise NotKept(f"This was not kept: {self.room.why}. Send it again later.") from lost
            blob = b"\n".join(lines)
            try:
                self._spool.put(name, blob, len(lines))
            except (OSError, _vault.VaultError, BufferError) as exc:
                self.room.lost(exc)
                raise NotKept("Detection work could not be saved. Send it again later.") from exc
            metrics.count("loglens_detection_enqueued", len(lines))
        elif not getattr(self._copy, "old", False):  # else the other server looked at them in time
            self._look_later(name, metrics, self.room.fresh(lines), admitted)
        else:
            metrics.count("loglens_log_records_replica_only", len(lines))
        if lost is not None:
            raise NotKept(f"This was not kept: {self.room.why}. Send it again later.") from lost
        return len(lines)

    def _look_later(
        self, name: str, metrics: Metrics, lines: list[bytes], admitted: int = 0
    ) -> None:
        if not lines:
            return
        blob = b"\n".join(lines)
        if self._waiting.put(name, blob, admitted, len(lines)):
            metrics.count("loglens_detection_enqueued", len(lines))
        else:
            # Library callers without a worker retain their bounded best-effort behaviour.
            # The running server admits an entire batch before storing it.
            bad = [x for x in lines if any(level in SEVERE for level in levels_of(x))]
            if bad and not self._waiting.put(name, b"\n".join(bad), 2 * WAITING, len(bad)):
                bad = []
            self.skipped += len(lines) - len(bad)
            metrics.count("log_lines_not_checked", len(lines) - len(bad))
            if bad:
                metrics.count("loglens_detection_enqueued", len(bad))
            metrics.count(
                "loglens_detection_skipped",
                len(lines) - len(bad),
            )

    def check_room(self) -> None:
        """Without this limit the memory would fill up when lines come faster than they can be
        packed, and in the end all of them would be lost."""
        if self.detection_health():
            self.metrics.count("loglens_ingest_backpressure")
            raise Busy("LogLens detection is unavailable. Send this again in a moment.")
        if self.logs is not None and self.logs.behind() > MAX_BEHIND:
            raise Busy("LogLens is behind with storing. Send this again in a moment.")
        if self.looking and self._spool is None:
            self._waiting.wait_for_room()

    def work(self, stop: threading.Event, process: bool = True) -> None:
        """Runs in a thread of its own: finds what is unusual, and packs full journals.

        The computing happens in a second process, so that taking lines in stays quick."""
        pool = Helper(**self._how) if process else None
        seal_at, end = 0.0, 0.0
        self.looking = True
        try:
            while not stop.is_set() or not (self._spool or self._waiting).empty():
                if stop.is_set():
                    end = end or time.monotonic() + 5
                    if time.monotonic() > end:  # they are stored, only not all were looked at
                        break
                behind = self.logs.behind() if self.logs is not None else 0
                delay = 0.01 if behind else 0.5
                ticket = self._spool.get(delay) if self._spool is not None else None
                job = self._waiting.get_counted(delay) if self._spool is None else None
                self._worker_started = time.monotonic()
                try:
                    if ticket is not None:
                        self._inflight = ticket.lines
                        self._work_ticket(ticket, pool)
                        self._inflight = 0
                    elif job is not None:
                        self._inflight = job[2]
                        try:
                            self.look(job[0], job[1], pool, records=job[2])
                        except Exception:
                            self.metrics.count("loglens_detection_failed", self._inflight)
                            raise
                        finally:
                            self._inflight = 0
                    else:
                        self._quiet()
                    if time.monotonic() - self._looked >= IDLE_EVERY:
                        self._idle(pool)
                    # Packing and looking share one process: half of the time for each, unless
                    # storing is far behind. What is not packed at the end is packed next time.
                    began = time.monotonic()
                    urgent = behind > MAX_BEHIND // 2
                    if self.logs is not None and not end and (urgent or began >= seal_at):
                        self.logs.seal(pool.seal if pool else None, most=1)
                        seal_at = 2 * time.monotonic() - began
                    self._worker_error = ""
                except Exception as exc:  # noqa: BLE001 — retry durable work; the next batch may be fine
                    if ticket is not None:
                        self.metrics.count("loglens_detection_retries")
                        self._inflight = 0
                        # The helper may have mutated its state before the outcome
                        # could be staged. Restart it before any re-analysis.
                        if pool is not None:
                            pool.abort()
                        self._worker_error = "durable detection is retrying an unfinished batch"
                    else:
                        self._worker_error = "detection worker operation failed"
                    if self.room.lost(exc):
                        seal_at = time.monotonic() + 10
                    else:
                        logger.exception("looking at log lines failed")
                    stop.wait(0.5)
                finally:
                    self._worker_started = 0.0
        finally:
            self.looking = False
            if pool:
                pool.close()
            else:
                self._looker.save()

    def _work_ticket(self, ticket: Ticket, pool: Helper | None) -> None:
        spool = self._spool
        assert spool is not None
        outcome = spool.outcome(ticket)
        if outcome is None:
            levels, found = (pool or self._looker).look(ticket.app, ticket.blob, durable=True)
            outcome = {"levels": list(levels.items()), "found": _rows(found)}
            spool.stage(ticket, outcome)
        else:
            found = _back(outcome["found"])
        visible = [
            a for a in found if get_severity(a.level) <= 4 or sort_of(a.reasons) in TOLD_ANYWAY
        ]
        self.board.commit_batch(ticket.id, ticket.app, visible)
        # The durable board is the source of truth. External callbacks are
        # at-least-once attempts, not an exactly-once delivery protocol.
        if self.on_anomaly is not None:
            for index, a in enumerate(found):
                a.delivery_id = f"{ticket.id}:{index}"
                say = partial(self.on_anomaly, ticket.app, a)
                if get_severity(effective_level(a.level, a.message)) <= 3:
                    # Critical notifications must not depend on a volatile
                    # secondary-node wait list. Paired nodes can both notify;
                    # downstream incident deduplication is recommended.
                    say()
                else:
                    self._aloud(say)
        spool.complete(ticket)
        metrics = self.app(ticket.app)[1]
        for level, n in outcome["levels"]:
            metrics.count("log_lines", n, level=LEVELS[int(level)].upper() or "NONE")
        for a in found:
            metrics.count("loglens_anomalies", level=a.level.upper(), why=sort_of(a.reasons))
        metrics.count("loglens_detection_processed", ticket.lines)
        metrics.count("loglens_detection_physical_lines", ticket.physical_lines)
        self._note(pool)

    def look(
        self, name: str, blob: bytes, pool: Helper | None = None, *, records: int | None = None
    ) -> None:
        metrics = self.app(name)[1]
        levels, found = (pool or self._looker).look(name, blob)
        for level, n in levels.items():
            metrics.count("log_lines", n, level=LEVELS[level].upper() or "NONE")
        self._tell(name, metrics, found)
        physical = blob.count(b"\n") + 1
        metrics.count("loglens_detection_processed", physical if records is None else records)
        metrics.count("loglens_detection_physical_lines", physical)
        self._note(pool)

    def _note(self, pool: Helper | None) -> None:
        for text in (pool or self._looker).take_notes():
            self.on_note(text)
        if self._models is not None:
            notes, self._models.notes = self._models.notes, []
            for text in notes:
                self.on_note(text)

    def _idle(self, pool: Helper | None) -> None:
        """Silence, delays and other models show also when no line comes."""
        self._looked = time.monotonic()
        if pool is not None:
            found, strange = pool.idle()
        else:
            found, strange = self._looker.idle(), self._looker.strange()
        for name, some in found.items():
            self._tell(name, self.app(name)[1], some)
        for name, share in strange.items():
            self.app(name)[1].gauge("loglens_model_unknown_share", round(share, 4))
        self._note(pool)

    def _quiet(self) -> None:
        with self._lock:
            waiting = {k: d.idle() for k, d in self._detectors.items()}
        for key, found in waiting.items():
            name = key.removeprefix("file ")
            self._tell(name, self.app(name)[1], found)

    def line(self, app: str, line: str) -> None:
        """A raw line of a log file."""
        with self._lock:
            detector = self._detector(f"file {app}", app)
            before = dict(detector._levels)
            found = detector.feed(line)
            after = dict(detector._levels)
        _name, metrics = self.app(app)
        for level, n in after.items():
            if n > before.get(level, 0):
                metrics.count("log_lines", n - before.get(level, 0), level=level)
        self._tell(_name, metrics, found)

    def otel(self, kind: str, body: bytes, content_type: str) -> None:
        data, now = otlp.decode(body, kind, content_type), self.now()
        if kind == "metrics":
            self.store.append(s for s in self._otlp.samples(data, now) if s[3] == s[3])
        elif kind == "logs":
            self.check_room()
            batches: dict[str, tuple[list[bytes], list[float]]] = {}
            for r in otlp.log_records(data, now):
                trace = r["attributes"].get("exception.stacktrace")
                if trace:
                    said = f"{r['attributes'].get('exception.type', 'error')}: {r['attributes'].get('exception.message', '')}"
                    self.event(
                        r["app"], {"error": said, "trace": trace, "time": r["time"], "how": "log"}
                    )
                if self.logs is not None:
                    text = f"{r['level'] or 'INFO'} {r['message']}"
                    batches.setdefault(r["app"], ([], []))
                    batches[r["app"]][0].append(text.encode("utf-8", "replace"))
                    batches[r["app"]][1].append(r["time"])
                else:
                    self.log(r["app"], r["level"], r["message"], r["time"])
            self.keep_batches(batches)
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

    def detection_metrics(self) -> None:
        size, lines, oldest = (self._spool or self._waiting).snapshot()
        self.metrics.gauge("loglens_detection_queue_bytes", size)
        self.metrics.gauge("loglens_detection_queue_lines", lines)
        self.metrics.gauge("loglens_detection_oldest_seconds", oldest)
        self.metrics.gauge("loglens_detection_inflight_lines", self._inflight)
        self.metrics.gauge("loglens_detection_running", float(self.looking))
        self.metrics.gauge("loglens_detection_ready", float(not self.detection_health()))
        self.metrics.gauge("loglens_detection_durable", float(self._spool is not None))

    def flush(self) -> None:
        """Write our own counters into the store. Called every few seconds."""
        now = time.time()
        self.detection_metrics()
        with self._lock:
            everything = [self.metrics, *self.per_app.values()]
        free = self.room.free() if self.logs is not None else None
        if free is not None:
            self.metrics.gauge("loglens_disk_free_bytes", float(free))
        self.room.try_again()
        try:
            self.store.append(s for m in everything for s in m.samples(now))
        except sqlite3.Error as exc:
            if not self.room.lost(exc):
                raise
        self.board.save()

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
    if not abs(when) < 1e11:  # also not a number
        raise BadRequest(f"{text!r} is not a time")
    return when


def _seconds(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        value = _Parser(text).seconds()
    if not 0 < value < 1e11:
        raise BadRequest(f"{text!r} is not a duration")
    return value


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
    chosen = [parse(m) for m in args.get("match[]", [])]
    if not all(isinstance(x, Selector) for x in chosen):
        raise BadRequest("match[] must be the name or the labels of a metric")
    wanted = [x.matchers for x in chosen] or [[]]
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
    disable_nagle_algorithm = True  # or each answer on an open connection waits 40 ms
    collector: Collector
    token: str
    send_token: str
    read_token: str
    origins: tuple[str, ...]
    slots: threading.BoundedSemaphore
    turns: threading.BoundedSemaphore
    for_copies: threading.BoundedSemaphore
    sends = turn = False
    raw = b""  # what a sender sent, as it came
    raw_requestline: bytes
    rfile: io.BufferedReader

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        logger.debug(format, *args)

    def _from_here(self) -> bool:
        """Without a token only programs of this computer may ask. A page in the browser is one
        too, so a request that names another host or comes from another page is refused."""
        name = urlsplit(f"//{self.headers.get('Host', '')}").hostname or ""
        origin = self.headers.get("Origin", "")
        return name.lower() in _HERE and (
            not origin
            or origin in self.origins
            or (urlsplit(origin).hostname or "").lower() in _HERE
        )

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
        if self.read_token and hmac.compare_digest(given.encode(), self.read_token.encode()):
            # An explicit allow-list: new endpoints do not become readable by accident.
            prometheus = path.removeprefix("/api/v1/") if path.startswith("/api/v1/") else ""
            loki = path.removeprefix("/loki/api/v1/") if path.startswith("/loki/api/v1/") else ""
            query = prometheus in (
                "query",
                "query_range",
                "series",
                "labels",
                "metadata",
                "status/buildinfo",
                "rules",
                "alerts",
                "query_exemplars",
            ) or bool(re.fullmatch(r"label/[\w:]+/values", prometheus))
            query = (
                query
                or loki
                in ("query", "query_range", "labels", "series", "index/stats", "label", "patterns")
                or bool(re.fullmatch(r"label/[\w:]+/values", loki))
            )
            if query:
                return self.command in ("GET", "HEAD", "POST")
            return self.command in ("GET", "HEAD") and path in (
                "/",
                "/metrics",
                "/v1/search",
                "/v1/count",
                "/v1/apps",
                "/v1/patterns",
                "/v1/events",
                "/v1/problems",
                "/v1/overview",
                "/v1/measures",
            )
        return bool(
            self.send_token
            and self.command == "POST"
            and (path in SENDING or _BULK.fullmatch(path) or _JSON.fullmatch(path))
            and hmac.compare_digest(given.encode(), self.send_token.encode())
        )

    def _allowed_origin(self) -> str:
        """What the browser is told: from our own list, never what the request says."""
        if "*" in self.origins:
            return "*"
        given = self.headers.get("Origin", "")
        return next((known for known in self.origins if known == given), "")

    def _send(self, code: int, body: bytes, kind: str = "application/json") -> None:
        if self.sends and code < 300 and self.collector.pair is not None:
            # Before the sender hears that it was taken: from then on it is safe on this disk.
            head = {
                k: v for k in ("Content-Type", "Content-Encoding") if (v := self.headers.get(k))
            }
            number = self.collector.pair.keep({"path": urlsplit(self.path).path.rstrip("/"), "query": urlsplit(self.path).query, "head": head}, self.raw)  # fmt: skip
            self._done()
            self.collector.pair.wait_for(number)
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("X-Content-Type-Options", "nosniff")
        if code in (429, 503):
            self.send_header("Retry-After", "2")
        if self.headers.get("Origin") and (allowed := self._allowed_origin()):
            self.send_header("Access-Control-Allow-Origin", allowed)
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

    def _in_pieces(self) -> bytes:
        """A sender that did not know the size when it began."""
        out = bytearray()
        try:
            while size := int(self.rfile.readline(100).split(b";")[0], 16):
                if size < 0:
                    raise ValueError
                if len(out) + size > MAX_BODY:
                    raise BadRequest("too large", 413)
                piece = self.rfile.read(size)
                if len(piece) < size or self.rfile.readline(3).strip():
                    raise ValueError
                out += piece
            for _ in range(20):  # fields after the last piece
                if not self.rfile.readline(1_000).strip():
                    return bytes(out)
            raise ValueError
        except ValueError:
            raise BadRequest("damaged pieces") from None

    def _body(self) -> bytes:
        self.raw = body = self._raw_body()
        self._my_turn()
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
        elif how and how not in (
            "identity",
            "snappy",
        ):  # snappy: only in forms that are always in it
            raise BadRequest(f"compression {how[:20]!r} is not known; use gzip", 415)
        return body

    def _my_turn(self) -> None:
        """Only once everything is here: a slow sender must not keep the others waiting."""
        if self.turn or not self.sends:
            return
        if not self.turns.acquire(timeout=20):
            raise BadRequest("too busy", 503)
        self.turn = True

    def _done(self) -> None:
        if self.turn:
            self.turn = False
            self.turns.release()

    def _raw_body(self, most: int = 0) -> bytes:
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            if self.headers.get("Content-Length"):  # two sizes: somebody is playing tricks
                self.close_connection = True
                raise BadRequest("Content-Length and chunked together")
            try:
                return self._in_pieces()
            except BadRequest:
                self.close_connection = True
                raise
        try:
            size = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self.close_connection = True
            raise BadRequest("Content-Length is missing", 411) from None
        if not 0 <= size <= (most or MAX_BODY):
            self.close_connection = True
            raise BadRequest("too large", 413)
        return self.rfile.read(size)

    def end_headers(self) -> None:
        # With many programs, one that says nothing for a while must not keep the others waiting.
        if getattr(self.server, "crowded", False) and not self.close_connection:
            self.send_header("Connection", "close")
        super().end_headers()

    def parse_request(self) -> bool:
        if self.raw_requestline != otel_grpc.PREFACE:
            return super().parse_request()
        self.close_connection = True
        early = self.rfile.read(len(self.rfile.peek()))  # what came together with the first line
        crowded = lambda: bool(getattr(self.server, "crowded", False))  # noqa: E731
        try:
            otel_grpc.Connection(self.connection, self._grpc, MAX_BODY, crowded).run(
                self.raw_requestline + early
            )
        except (OSError, TimeoutError):
            pass
        return False

    def _grpc(self, kind: str, headers: dict[str, str], body: bytes) -> tuple[int, str]:
        """The same checks and the same work as for a POST to /v1/logs, /v1/metrics or /v1/traces."""
        self.command, self.headers = "POST", Message()
        self.headers["Host"] = headers.get(":authority", "")
        for name in ("Authorization", "X-LogLens-Token", "Origin"):
            if given := headers.get(name.lower()):
                self.headers[name] = given
        if not self.token and not self._from_here():
            return otel_grpc.REFUSED, "without a token, only this computer may send"
        if not self._allowed(f"/v1/{kind}"):
            return otel_grpc.WHO_ARE_YOU, "the token is missing or wrong"
        if not self.slots.acquire(timeout=5):
            return otel_grpc.AWAY, "too busy"
        try:
            self.sends = True
            self._my_turn()
            self.collector.otel(kind, body, "application/x-protobuf")
            if self.collector.pair is not None:
                number = self.collector.pair.keep({"path": f"/v1/{kind}", "head": {"Content-Type": "application/x-protobuf"}}, body)  # fmt: skip
                self._done()
                self.collector.pair.wait_for(number)
            return otel_grpc.OK, ""
        except (Busy, BadRequest) as exc:
            return otel_grpc.AWAY, str(exc)
        except (otlp.OtlpError, RecursionError, OverflowError) as exc:
            return otel_grpc.INVALID, str(exc) or "a number is out of range"
        except Exception as exc:  # noqa: BLE001 — one bad call must not end the server
            if self.collector.room.lost(exc):
                return otel_grpc.AWAY, f"not kept: {self.collector.room.why}"
            logger.exception("a call over gRPC failed")
            return otel_grpc.INTERNAL, "see the server's log"
        finally:
            self._done()
            self.slots.release()

    def do_OPTIONS(self) -> None:  # noqa: N802 — a browser asks before it sends an error
        ok = self._allowed_origin()
        self.send_response(204 if ok else 403)
        if ok:
            self.send_header("Access-Control-Allow-Origin", ok)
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
            why = self.collector.room.why
            why = why or self.collector.detection_health() or self.collector.alert_health()
            said = (
                f"LogLens runs, but can't keep new lines: {why}.\n"
                if why
                else "LogLens is healthy.\n"
            )
            # A restart would not help, so only "ready" says no: then the lines go to another server.
            self._send(503 if why and path == "/-/ready" else 200, said.encode(), "text/plain")
            return
        if path == "/loglens.js" and self.command != "POST":
            self._send(
                200, (files("loglens") / "assets" / "loglens.js").read_bytes(), "text/javascript"
            )
            return
        if not self.token and not self._from_here():
            self.close_connection = True
            self._json(403, {"status": "error", "error": "without a token, only this computer may ask"})  # fmt: skip
            return
        if not self._allowed(path):
            self.close_connection = True
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="LogLens"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        # Senders that wait for the other server must not keep the copies of that server out.
        slots = self.for_copies if path == "/v1/copy" else self.slots
        if not slots.acquire(timeout=5):
            self.close_connection = True
            self._json(503, {"status": "error", "error": "too busy"})
            return
        self.sends = self.command == "POST" and bool(
            path in COPIED or _BULK.fullmatch(path) or _JSON.fullmatch(path)
        )
        try:
            self._route(path, parts.query)
        except (PromQLError, otlp.OtlpError, log_api.LogApiError, TooMuchWork) as exc:
            self._json(400, {"status": "error", "errorType": "bad_data", "error": str(exc)})
        except BadRequest as exc:
            self._json(exc.code, {"status": "error", "errorType": exc.kind, "error": str(exc)})
        except NotKept as exc:
            self._json(503, {"status": "error", "errorType": "not_kept", "error": str(exc)})
        except Busy as exc:
            self._json(429, {"status": "error", "errorType": "busy", "error": str(exc)})
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            self.close_connection = True
        except RecursionError:
            self._json(400, {"status": "error", "errorType": "bad_data", "error": "too deep"})
        except OverflowError:
            self._json(400, {"status": "error", "errorType": "bad_data", "error": "a number is out of range"})  # fmt: skip
        except Exception as exc:  # noqa: BLE001 — one bad request must not end the server
            if self.collector.room.lost(exc):
                self._json(503, {"status": "error", "errorType": "not_kept", "error": f"This was not kept: {self.collector.room.why}. Send it again later."})  # fmt: skip
                return
            logger.exception("request %s failed", path.replace("\r", "").replace("\n", ""))
            self.close_connection = True
            self._json(
                500, {"status": "error", "errorType": "internal", "error": "see the server's log"}
            )
        finally:
            self._done()
            slots.release()

    def _route(self, path: str, query: str) -> None:
        if path == "/api/v1/write" and self.command == "POST":
            self._remote_write()
        elif path.startswith("/api/v1/"):
            args = parse_qs(query, max_num_fields=1_000)
            if self.command == "POST":
                for k, v in parse_qs(
                    self._body().decode("utf-8", "replace"), max_num_fields=1_000
                ).items():
                    args.setdefault(k, []).extend(v)
            self._json(200, {"status": "success", "data": self._api(path[8:], args)})
        elif path == "/metrics" and self.command != "POST":
            c = self.collector
            c.detection_metrics()
            with c._lock:
                pages = [c.metrics.text(), *(m.text() for m in c.per_app.values())]
            self._send(200, "".join(pages).encode(), "text/plain; version=0.0.4")
        elif path in ("/v1/metrics", "/v1/logs", "/v1/traces") and self.command == "POST":
            self.collector.otel(path[4:], self._body(), self.headers.get("Content-Type", ""))
            if "json" in self.headers.get("Content-Type", ""):
                self._json(200, {})
            else:
                self._send(200, b"", "application/x-protobuf")
        elif path == "/v1/copy" and self.command == "POST" and self.collector.pair is not None:
            self._copies(self.collector.pair)
        elif path == "/v1/peer" and self.command == "GET" and self.collector.pair is not None:
            self._json(200, self.collector.pair.status())
        elif path == "/v1/events" and self.command == "POST":
            self._events()
        elif self.collector.logs is not None and self._log_part(path, query):
            pass
        elif path == "/v1/events" and self.command == "GET":
            app = parse_qs(query).get("app", [""])[0]
            found = [e for n in ([app] if app else apps()) for e in EventStore(n).entries()]
            found.sort(key=lambda e: -e.get("last", 0))
            self._json(200, {"events": found[:1_000]})
        elif path == "/v1/measures" and self.command == "GET":
            self._json(200, {"measures": rules.measures()})
        elif path in ("/v1/problems", "/v1/overview") and self.command == "GET":
            self._problems(path, parse_qs(query, max_num_fields=20))
        elif path == "/v1/problems/done" and self.command == "POST":
            data = self._load()
            done = self.collector.board.close(str(data.get("id")))
            if not done and data.get("app"):
                done = EventStore(str(data["app"])).mark_fixed(str(data.get("id")))
            self._json(200, {"done": done})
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

    def _copies(self, mine: pair.Pair) -> None:
        sender = re.sub(r"\W", "", self.headers.get("X-LogLens-From", ""))[:32]
        if not sender:
            raise BadRequest("who sends this?")
        data = self._raw_body(2 * MAX_BODY + (1 << 20))
        if self.headers.get("X-LogLens-To", "") != mine.id:
            self._json(200, {"id": mine.id, "got": 0, "all": False, "version": __version__})
            return
        try:
            got, whole = mine.take(sender, data, lambda r: self.collector.apply(r, self._again)) if sender != mine.id else (0, True)  # fmt: skip
        except (ValueError, KeyError, TypeError, zlib.error) as exc:
            raise BadRequest(f"damaged copies: {exc}") from None
        self._json(200, {"id": mine.id, "got": got, "all": whole, "version": __version__})

    def _again(self, r: pair.Record) -> None:
        """Do what this request did at the other server."""
        path, query = str(r.head["path"]), str(r.head.get("query", ""))
        if not (path in COPIED or _BULK.fullmatch(path) or _JSON.fullmatch(path)):
            logger.warning("a copy for %r was left out", path[:80])
            return
        twin = _Copy(self.collector, path, query, dict(r.head.get("head") or {}), r.body)
        try:
            twin._route(path, query)
        except Busy:
            raise
        except Exception as exc:  # noqa: BLE001 — it will not be better next time
            if self.collector.room.lost(exc):
                raise
            logger.warning("a copy for %s could not be applied: %s", path[:80], exc)

    def _api(self, path: str, args: dict[str, list[str]]) -> Any:
        if path in ("rules", "alerts") and self.collector.rules is not None:
            return self.collector.rules(path)
        return api(self.collector.store, path, args)

    def _problems(self, path: str, args: dict[str, list[str]]) -> None:
        one = {k: v[0] for k, v in args.items()}
        try:
            span = min(max(float(one.get("span", "3600")), 60.0), 90 * 86_400.0)
            if span != span:
                raise ValueError("span is a number of seconds")
            limit = min(max(int(one.get("limit", "200")), 1), 2_000)
        except ValueError as exc:
            raise BadRequest(str(exc)) from None
        app, since = one.get("app", ""), time.time() - span
        found = self.collector.board.rows(app, since, one.get("open") == "1")
        for name in [app] if app else apps():
            for row in of_events(EventStore(name).entries(fixed=True), name):
                if row["last"] >= since and (row["open"] or one.get("open") != "1"):
                    found.append(row)
        order = {"critical": 0, "error": 1, "warning": 2, "notice": 3}
        found.sort(key=lambda r: (not r["open"], order.get(r["severity"], 9), -r["last"]))
        if path == "/v1/problems":
            self._json(200, {"problems": found[:limit], "total": len(found)})
            return
        known = self.collector.logs.sizes() if self.collector.logs is not None else []
        rows = overview(self.collector.store.select, known, found, span)
        self._json(200, {"services": rows, "version": __version__, "time": time.time()})

    def _log_part(self, path: str, query: str) -> bool:
        """Everything about log lines. False when the path is about something else."""
        logs, now = self.collector.logs, self.collector.now()
        assert logs is not None
        args = parse_qs(query, max_num_fields=100)
        app = args.get("app", [""])[0]
        if self.command == "POST":
            bulk, own = _BULK.fullmatch(path), _JSON.fullmatch(path)
            kind = self.headers.get("Content-Type", "")
            if path == "/v1/lines":
                body = self._body()
                as_json = "json" in kind
                batches = log_api.json_records(body, app, now) if as_json else log_api.plain(body, app, now)  # fmt: skip
            elif bulk or (own and own[2] == "bulk"):
                batches, n = log_api.bulk(self._body(), (bulk or own)[1] or "", now)  # type: ignore[index]
                self._take(batches)
                item = {"index": {"_index": app or "logs", "status": 201, "result": "created"}}
                self._json(200, {"took": 1, "errors": False, "items": [item] * n})
                return True
            elif own:
                batches = log_api.json_records(self._body(), own[1], now)
            elif path == "/loki/api/v1/push":
                self._take(log_api.loki_push(self._body(), now, kind, MAX_BODY))
                self._send(204, b"", "text/plain")
                return True
            elif path.startswith("/loki/api/v1/"):
                args |= parse_qs(self._body().decode("utf-8", "replace"), max_num_fields=100)
                return self._loki(path, args)
            else:
                return False
            self._json(200, {"accepted": self._take(batches)})
            return True
        if path.startswith("/loki/api/v1/"):
            return self._loki(path, args)
        if path not in ("/v1/search", "/v1/count", "/v1/apps", "/v1/patterns"):
            return False
        if path == "/v1/apps":
            self._json(200, {"apps": logs.stats()})
            return True
        try:
            most = 50_000 if path == "/v1/patterns" else 10_000
            limit = min(max(int(args.get("limit", ["100"])[0]), 1), most)
            since, until = (float(args.get(k, ["0"])[0]) for k in ("since", "until"))
            step = float(args.get("step", ["0"])[0])
            if not all(map(math.isfinite, (since, until, step))):
                raise ValueError("a number is out of range")
            wanted = Query.parse(args.get("q", [""])[0])
        except ValueError as exc:
            raise BadRequest(str(exc)) from None
        if path == "/v1/count":
            found = logs.count(wanted, app or None, since=since, until=until, step=step)
            self._json(200, {"count": sum(found.values()), "steps": list(found.items())})
        elif path == "/v1/patterns":
            until = until or now
            since = since or until - 86_400
            self._json(200, read_patterns(logs, wanted, app, since, until, max(limit, 1_000)))
        else:
            lines = logs.search(wanted, app or None, since=since, until=until, limit=limit)
            self._json(200, {"lines": [[x.time, x.app, x.text] for x in lines]})
        return True

    def _loki(self, path: str, args: dict[str, list[str]]) -> bool:
        assert self.collector.logs is not None
        answer = log_api.loki(self.collector.logs, path.removeprefix("/loki/api/v1/"), args)
        if answer is not None:
            self._json(200, answer)
        return answer is not None

    def _take(self, batches: log_api.Batches) -> int:
        return self.collector.keep_batches(batches)

    def _load(self) -> dict[str, Any]:
        try:
            data = read_json(self._body())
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

    def _remote_write(self) -> None:
        """What Prometheus sends when it is told to write to another server."""
        try:
            data = otlp.decode(unpack(self._body(), MAX_BODY), "remote_write", "")
        except ValueError as exc:
            raise BadRequest(str(exc)) from None
        good: list[Sample] = []
        for series in data.get("timeseries", []):
            labels = {x.get("name", ""): x.get("value", "") for x in series.get("labels", [])}
            name = labels.pop("__name__", "")
            if not name:
                raise BadRequest("a series has no name")
            labels = {str(k)[:100]: str(v)[:200] for k, v in labels.items()}
            for x in series.get("samples", []):
                when = x.get("timestamp", 0) / 1000
                if 0 < when < 1e11:
                    good.append((name[:200], labels, when, x.get("value", 0.0)))
        self.collector.store.append(good)
        self._send(204, b"", "text/plain")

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


class _Copy(_Handler):
    """A request that the other server took in, without a connection: the same code applies it."""

    def __init__(
        self, collector: Collector, path: str, query: str, head: dict[str, str], body: bytes
    ) -> None:
        self.collector, self.command = collector, "POST"
        self.path = f"{path}?{query}" if query else path
        self.headers = Message()
        for name in ("Content-Type", "Content-Encoding"):
            if name in head:
                self.headers[name] = str(head[name])
        self._sent = body

    def _raw_body(self, most: int = 0) -> bytes:
        return self._sent

    def _send(self, code: int, body: bytes, kind: str = "application/json") -> None:
        pass


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128
    # On Windows this would take the port away from another program that listens there.
    allow_reuse_address = os.name != "nt"

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self._open = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self._count = 0
        self._lock = threading.Lock()
        super().__init__(*args, **kwargs)

    @property
    def crowded(self) -> bool:
        return self._count > MAX_CONNECTIONS // 2

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._open.acquire(blocking=False):  # better refuse one than have no thread left
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._open.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        with self._lock:
            self._count += 1
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self._lock:
                self._count -= 1
            self._open.release()

    def handle_error(self, request: Any, client_address: Any) -> None:
        logger.debug("a connection ended early", exc_info=True)


def make_server(
    collector: Collector, host: str, port: int, token: str = "", origins: tuple[str, ...] = (),
    cert: str = "", key: str = "", send_token: str = "", read_token: str = "",
) -> _Server:  # fmt: skip
    local = host in ("127.0.0.1", "localhost", "::1")
    if _policy.load().require_tls and not (cert and key):
        raise ValueError("The machine policy requires native TLS: set --cert and --key.")
    if not local and not token:
        raise ValueError("A token is needed when others can reach the server: set LOGLENS_TOKEN.")
    if token and len(token) < 16:
        raise ValueError("The token must have at least 16 characters.")
    if send_token and (not token or token == send_token or len(send_token) < 16):
        raise ValueError(
            "LOGLENS_SEND_TOKEN needs 16 characters or more, and another LOGLENS_TOKEN next to it."
        )
    if read_token and (not token or read_token in (token, send_token) or len(read_token) < 16):
        raise ValueError(
            "LOGLENS_READ_TOKEN needs 16 characters or more, and must differ from other tokens."
        )
    handler = type("Handler", (_Handler,), {
        "collector": collector, "token": token, "send_token": send_token, "read_token": read_token, "origins": origins,
        "slots": threading.BoundedSemaphore(MAX_AT_ONCE),
        "turns": threading.BoundedSemaphore(SENDERS_AT_ONCE),
        "for_copies": threading.BoundedSemaphore(2),
    })  # fmt: skip
    server = _Server((host, port), handler)
    if cert:
        _encrypt(server, cert, key)
    return server


OTEL_PORTS = {4317: "gRPC", 4318: "HTTP"}  # where OpenTelemetry sends unless told otherwise


def also_on(
    server: _Server, port: int, grpc: bool = False, cert: str = "", key: str = ""
) -> _Server:
    """A second port with the same checks, the same limits and the same data behind it."""
    another = _Server((server.server_address[0], port), server.RequestHandlerClass)
    if cert:
        # Whoever speaks gRPC insists on hearing "h2" first. On the other ports a browser would
        # take that up too, and only gRPC is answered in HTTP/2.
        _encrypt(another, cert, key, ["h2"] if grpc else None)
    return another


def _encrypt(server: _Server, cert: str, key: str, speaks: list[str] | None = None) -> None:
    import ssl

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key or None)
    if speaks:
        context.set_alpn_protocols(speaks)
    # The handshake happens in the thread of the request, so one slow client stops nobody.
    server.socket = context.wrap_socket(
        server.socket, server_side=True, do_handshake_on_connect=False
    )
