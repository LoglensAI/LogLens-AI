"""The functions of ``import loglens`` for running programs, next to ``loglens.init``.

    loglens.init("shop")                       # once, at the start
    loglens.context(customer=42)               # what the program is working on
    with loglens.step("charge the card"):      # a part of the work: time, errors, trail
        ...
    @loglens.track                             # the same for a function
    loglens.count("orders", currency="EUR")
    loglens.capture(error)                     # an error you handled yourself

Without ``init`` they do nothing but cost next to nothing, so a library may call them.
"""

from __future__ import annotations

import atexit
import contextvars
import functools
import inspect
import json
import logging
import os
import queue
import socket
import sys
import threading
import time
import urllib.request
from collections import deque
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any, TypeVar, overload
from urllib.parse import quote

from loglens import _net
from loglens.application.telemetry import Metrics
from loglens.detection.culprit import Diagnosis, diagnose
from loglens.domain.redact import redact

logger = logging.getLogger("loglens.sdk")
F = TypeVar("F", bound=Callable[..., Any])

_context: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "loglens", default=None
)
_trail: contextvars.ContextVar[deque[str] | None] = contextvars.ContextVar(
    "loglens_trail", default=None
)
_client: Client | None = None
_hooked = False
_PUSH_EVERY = 10.0
_SAME_ERROR = 5.0  # seconds in which the same error is only counted


class Client:
    """Sends errors and metrics on, in a thread of its own, without ever slowing the program."""

    def __init__(
        self, app: str, *, url: str = "", token: str = "", release: str = "", environment: str = "",
        on_event: Callable[[dict[str, Any]], None] | None = None,
    ):  # fmt: skip
        self.app, self.servers, self.token = app, _net.Servers(url), token
        self.release, self.environment, self.on_event = release, environment, on_event
        self.metrics = Metrics(job=app, instance=f"{socket.gethostname()}:{os.getpid()}")
        self.lost = 0
        self._pid = os.getpid()
        self._waiting: queue.Queue[dict[str, Any] | None] = queue.Queue(maxsize=500)
        self._recent: dict[str, tuple[float, int]] = {}
        self._lock = threading.Lock()
        self._store: Any = None
        self._stop = threading.Event()
        _net.look_up_proxies()
        self._start()

    @property
    def url(self) -> str:
        """The address of the server in use; empty without one."""
        return str(self.servers)

    def _start(self) -> None:
        self._thread = threading.Thread(target=self._work, daemon=True, name="loglens-sdk")
        self._thread.start()

    def after_fork(self) -> None:
        """Threads do not survive a fork (gunicorn, celery): start again in the child."""
        self._pid = os.getpid()
        self._lock = threading.Lock()
        self._waiting = queue.Queue(maxsize=500)
        self.metrics = Metrics(job=self.app, instance=f"{socket.gethostname()}:{self._pid}")
        self._store = None
        self._stop = threading.Event()
        self._start()

    def capture(
        self, exc: BaseException, how: str = "caught", now: bool = False
    ) -> dict[str, Any] | None:
        if getattr(exc, "_loglens_seen", False):
            return None  # it passed another of our hooks on its way
        try:
            exc._loglens_seen = True  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001 — an exception with __slots__
            pass
        found = diagnose(exc)
        place = found.cause or found.broke
        where = f"{os.path.basename(place.file)}:{place.line}" if place else ""
        self.metrics.count("loglens_errors", error=found.kind, where=where)
        with self._lock:
            last, extra = self._recent.get(found.fingerprint, (0.0, 0))
            if not now and time.monotonic() - last < _SAME_ERROR and last:
                self._recent[found.fingerprint] = (last, extra + 1)
                return None
            if len(self._recent) > 1_000:
                self._recent.clear()
            self._recent[found.fingerprint] = (time.monotonic(), 0)
        event = self._event(found, how, extra + 1)
        if now:  # the program is ending, and the one who calls does the alerting
            self._deliver(event, alert=False)
        else:
            try:
                self._waiting.put_nowait(event)
            except queue.Full:
                self.lost += 1
        return event

    def _event(self, found: Diagnosis, how: str, times: int) -> dict[str, Any]:
        def clean(value: Any) -> Any:
            if isinstance(value, str):
                return redact(value)
            if isinstance(value, dict):
                return {k: clean(v) for k, v in value.items()}
            return [clean(v) for v in value] if isinstance(value, list) else value

        return {
            **clean(found.as_dict()), "app": self.app, "how": how, "times": times, "time": time.time(),
            "release": self.release, "environment": self.environment, "language": "python",
            "context": {k: redact(str(v))[:300] for k, v in (_context.get() or {}).items()},
            "breadcrumbs": [redact(t) for t in _trail.get() or ()], "root": os.getcwd(),
        }  # fmt: skip

    def _work(self) -> None:
        due = time.monotonic() + _PUSH_EVERY
        while not self._stop.is_set():
            try:
                event = self._waiting.get(timeout=max(0.05, due - time.monotonic()))
                if event is None:
                    break
                self._deliver(event)
            except queue.Empty:
                pass
            except Exception as exc:  # noqa: BLE001 — reporting must not hurt the program
                logger.debug("event lost: %s", exc)
            if time.monotonic() >= due:
                self._push()
                due = time.monotonic() + _PUSH_EVERY

    def _deliver(self, event: dict[str, Any], alert: bool = True) -> None:
        try:
            if self.url:
                self._post("/v1/events", event)
            else:
                from loglens.application.events import EventStore

                times = event.pop("times", 1)
                EventStore(self.app).record({**event, "from": "sdk"}, times)
        except Exception as exc:  # noqa: BLE001
            self.lost += 1
            logger.debug("event not delivered: %s", exc)
        if self.on_event is not None and alert:
            self.on_event(event)

    def _push(self) -> None:
        samples = self.metrics.samples()
        if not samples:
            return
        try:
            if self.url:
                self._post("/v1/samples", {"samples": samples})
            else:
                if self._store is None:
                    from loglens.infrastructure.metrics_store import MetricsStore

                    self._store = MetricsStore()
                self._store.append(samples)
        except Exception as exc:  # noqa: BLE001
            logger.debug("metrics not delivered: %s", exc)

    def send_lines(self, lines: list[tuple[float, str]]) -> None:
        """Log lines for the search of the LogLens server. Raises OSError when it is away."""
        for at in range(0, len(lines), 2_000):
            rows = [{"time": t, "log": redact(text)} for t, text in lines[at : at + 2_000]]
            self._post(f"/v1/lines?app={quote(self.app)}", rows)

    def _post(self, path: str, data: Any) -> None:
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        body = json.dumps(data, default=str).encode()

        def request(url: str) -> urllib.request.Request:
            return urllib.request.Request(url + path, data=body, headers=headers)

        with self.servers.ask(request, timeout=5) as answer:
            answer.read(1_000)

    def close(self, wait: float = 3.0) -> None:
        if self._stop.is_set() or self._pid != os.getpid():
            return
        try:
            self._waiting.put_nowait(None)
        except queue.Full:
            pass
        self._thread.join(wait)
        self._stop.set()
        self._push()
        if self._store is not None:
            self._store.close()
            self._store = None


# --------------------------------------------------------------------------- #
# Starting
# --------------------------------------------------------------------------- #


def start(app: str, **options: Any) -> Client:
    """Used by ``loglens.init``."""
    global _client, _hooked
    if _client is not None:
        _client.close(0.5)
    if not _hooked:
        _hooked = True
        _hook_logging()
        if hasattr(os, "register_at_fork"):
            os.register_at_fork(after_in_child=lambda: _client.after_fork() if _client else None)
        atexit.register(lambda: _client.close() if _client else None)
    options.setdefault("url", os.environ.get("LOGLENS_URL", ""))
    options.setdefault("token", os.environ.get("LOGLENS_TOKEN", ""))
    options.setdefault("release", os.environ.get("LOGLENS_RELEASE") or _release())
    options.setdefault("environment", os.environ.get("LOGLENS_ENVIRONMENT", ""))
    _client = Client(app, **options)
    return _client


def _release() -> str:
    from loglens.infrastructure.git_info import git

    return (git(os.getcwd(), "rev-parse", "--short", "HEAD", timeout=3) or "").strip()


def stop() -> None:
    """Send what is waiting and stop. Used by ``Monitor.stop``."""
    global _client
    if _client is not None:
        _client.close()
        _client = None


def client() -> Client | None:
    return _client


def _hook_logging() -> None:
    """Errors that a program logs with their traceback, whatever logger and handler it uses.

    Web frameworks catch the errors of a request and only log them, so this is how those of
    Flask, Django, FastAPI, Celery and others get here without any setup."""
    old = logging.getLogRecordFactory()

    def factory(
        name: str,
        level: int,
        fn: str,
        lno: int,
        msg: Any,
        args: Any,
        exc_info: Any,
        *rest: Any,
        **kw: Any,
    ) -> logging.LogRecord:
        record = old(name, level, fn, lno, msg, args, exc_info, *rest, **kw)
        current = _client
        if current is None or name.startswith("loglens"):
            return record
        try:
            if level >= logging.INFO:
                current.metrics.count("log_lines", level=record.levelname)
                note(f"{record.levelname} {record.getMessage()}")
            if exc_info and level >= logging.WARNING:
                info = sys.exc_info() if exc_info is True else exc_info
                exc = info if isinstance(info, BaseException) else info[1]
                if isinstance(exc, BaseException):
                    current.capture(exc, "logged")
                    record.loglens_captured = True  # the handler need not alert once more
        except Exception:  # noqa: BLE001 — a log call must always work
            pass
        return record

    logging.setLogRecordFactory(factory)


# --------------------------------------------------------------------------- #
# For the program
# --------------------------------------------------------------------------- #


def capture(exc: BaseException | None = None, how: str = "caught") -> None:
    """Report an error that you handled. Without an argument: the one being handled now."""
    exc = exc if exc is not None else sys.exc_info()[1]
    if _client is not None and exc is not None:
        _client.capture(exc, how)


def context(**values: Any) -> None:
    """Say what the program is working on; errors in this request or task carry it."""
    _context.set({**(_context.get() or {}), **values})


def note(text: str) -> None:
    """Leave a trail: the last twenty notes and log lines come with an error."""
    if _client is None:
        return
    trail = _trail.get()
    if trail is None:
        trail = deque(maxlen=20)
        _trail.set(trail)
    trail.append(f"{time.strftime('%H:%M:%S')} {text[:300]}")


@contextmanager
def fresh(**values: Any) -> Iterator[None]:
    """A context and trail of its own, for one request or job."""
    tokens = _context.set(dict(values)), _trail.set(deque(maxlen=20))
    try:
        yield
    finally:
        _context.reset(tokens[0])
        _trail.reset(tokens[1])


def count(name: str, n: float = 1, **labels: Any) -> None:
    """Count something: ``count("orders", currency="EUR")``."""
    if _client is not None:
        _client.metrics.count(name, n, **labels)


def gauge(name: str, value: float, **labels: Any) -> None:
    """A value that goes up and down: ``gauge("queue_length", 17)``."""
    if _client is not None:
        _client.metrics.gauge(name, value, **labels)


def timing(name: str, seconds: float, **labels: Any) -> None:
    """How long something took: ``timing("render", 0.12, page="home")``."""
    if _client is not None:
        _client.metrics.timing(name, seconds, **labels)


@contextmanager
def step(name: str, **values: Any) -> Iterator[None]:
    """A part of the work: its time and errors are measured, and it is in the trail."""
    current, started, failed = _client, time.perf_counter(), "false"
    if current is not None:
        shown = ", ".join(f"{k}={str(v)[:60]}" for k, v in values.items())
        note(f"{name}{f' ({shown})' if shown else ''}")
    try:
        yield
    except Exception:
        failed = "true"
        raise
    finally:
        if current is not None:
            current.metrics.timing(
                "operation", time.perf_counter() - started, operation=name, failed=failed
            )


@overload
def track(function: F) -> F: ...
@overload
def track(*, name: str = "") -> Callable[[F], F]: ...
def track(function: Any = None, *, name: str = "") -> Any:
    """Measure a function, sync or async: ``@loglens.track``. Its errors are reported."""
    if function is None:
        return functools.partial(track, name=name)
    title = name or f"{function.__module__}.{function.__qualname__}".removeprefix("__main__.")

    if inspect.iscoroutinefunction(function):

        @functools.wraps(function)
        async def watched_async(*args: Any, **kw: Any) -> Any:
            with step(title):
                try:
                    return await function(*args, **kw)
                except Exception as exc:
                    capture(exc, f"in {title}")
                    raise

        return watched_async

    @functools.wraps(function)
    def watched(*args: Any, **kw: Any) -> Any:
        with step(title):
            try:
                return function(*args, **kw)
            except Exception as exc:
                capture(exc, f"in {title}")
                raise

    return watched


def explain(exc: BaseException | None = None) -> Diagnosis | None:
    """Where an exception comes from, as data: ``.cause``, ``.why``, ``.steps``."""
    exc = exc if exc is not None else sys.exc_info()[1]
    return diagnose(exc) if exc is not None else None
