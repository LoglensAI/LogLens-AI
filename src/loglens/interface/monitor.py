from __future__ import annotations

import atexit
import logging
import os
import queue
import sys
import threading
import traceback

from loglens import _net
from loglens.detection.culprit import diagnose
from loglens.detection.detector import get_severity
from loglens.domain.models import Anomaly, LogEntry
from loglens.domain.redact import redact
from loglens.infrastructure.alerts import AlertDispatcher, alerters_from_env, channel, load_dotenv
from loglens.infrastructure.llm import LLMConfig
from loglens.infrastructure.llm.client import LLMClient
from loglens.interface import sdk
from loglens.interface.handler import LogLensHandler

logger = logging.getLogger("loglens.interface.monitor")


def heuristic_rca_line(a: Anomaly) -> str:
    msg = a.message.lower()
    hints = [
        (
            ("connection refused", "connection reset", "unreachable"),
            "a dependency is down or refusing connections",
        ),
        (("timeout", "timed out"), "a dependency is responding too slowly"),
        (("out of memory", "oom", "memoryerror"), "the process ran out of memory"),
        (("disk", "no space", "i/o error"), "storage/disk trouble"),
        (("permission", "denied", "unauthorized", "forbidden"), "an auth/permission problem"),
        (("segfault", "panic", "core dump"), "the process crashed at native level"),
        (("certificate", "ssl", "tls"), "a certificate/TLS problem"),
        (("replication", "split-brain"), "database replication trouble"),
    ]
    for keys, verdict in hints:
        if any(k in msg for k in keys):
            where = a.service if a.service not in ("", "unknown") else "the app"
            return f"{verdict} (seen in {where})"
    if a.reasons:
        return a.reasons[0]
    return f"{a.level} condition in {a.service or 'the app'}"


def ai_rca_line(a: Anomaly, timeout: int = 20) -> str | None:
    try:
        cfg = LLMConfig.from_env()
        cfg.max_tokens = 60
        cfg.timeout = timeout
        client = LLMClient(cfg)
        resp = client.chat(
            [
                {
                    "role": "system",
                    "content": "You are an SRE. Reply with ONE short sentence (max "
                    "20 words) stating the most likely root cause. No "
                    "preamble, no markdown.",
                },
                {
                    "role": "user",
                    "content": f"level={a.level} service={a.service} "
                    f"message={redact(a.message)} signals={'; '.join(a.reasons)}",
                },
            ]
        )
        line = " ".join(resp.content.strip().splitlines())[:200]
        return line or None
    except Exception as exc:
        # AI enrichment is optional (no key, network down, bad response) —
        # fall back to the heuristic line. Debug-logged for diagnosis.
        logger.debug("ai_rca_line unavailable (%s: %s)", type(exc).__name__, exc)
        return None


class Monitor:
    def __init__(
        self,
        app_name: str,
        dispatcher: AlertDispatcher,
        use_ai: bool,
        capture_crashes: bool,
        min_alert_level: str,
        **detector_kwargs,
    ):
        self.app_name = app_name
        self.client: sdk.Client | None = None
        self.app: object = None  # the application to serve, when init() was given one
        self.dispatcher = dispatcher
        self.use_ai = use_ai
        self._min_sev = _sev(min_alert_level)
        self._stopped = False
        self._q: queue.Queue[Anomaly | None]
        _net.look_up_proxies()
        self._start()
        if hasattr(os, "register_at_fork"):  # gunicorn, celery: a fork does not take threads along
            os.register_at_fork(after_in_child=lambda: None if self._stopped else self._start())
        self.handler = LogLensHandler(on_anomaly=self._enqueue, background=True, **detector_kwargs)
        logging.getLogger().addHandler(self.handler)
        self._old_excepthook = None
        self._old_thread_excepthook = None
        if capture_crashes:
            self._old_excepthook = sys.excepthook
            sys.excepthook = self._excepthook
            # Also capture crashes on non-main threads (sys.excepthook misses those).
            self._old_thread_excepthook = threading.excepthook
            threading.excepthook = self._thread_excepthook
        atexit.register(self.stop)

    def _start(self) -> None:
        self._q = queue.Queue(maxsize=1000)
        self._worker = threading.Thread(target=self._drain, daemon=True, name="loglens-alerts")
        self._worker.start()

    def on_event(self, event: dict) -> None:
        """An error that the SDK diagnosed: alert with the line that caused it."""
        place = event.get("cause") or event.get("broke") or {}
        where = f"{os.path.basename(place.get('file', ''))}:{place.get('line')}" if place else ""
        message = f"{event['error']} ({where})" if where else event["error"]
        a = Anomaly(
            level="ERROR",
            score=0.95,
            message=message,
            service=self.app_name,
            reasons=[event.get("why") or "an error with its traceback"],
            entry=LogEntry(level="ERROR", service=self.app_name, message=message, raw=message),
        )
        steps = event.get("steps") or []
        why = " ".join(x for x in (event.get("why", ""), steps[0]["what"] if steps else "") if x)
        self.dispatcher.dispatch(a, why or self._rca_line(a))

    def _enqueue(self, a: Anomaly) -> None:
        if get_severity(a.level) > self._min_sev:
            return  # below the alerting bar
        try:
            self._q.put_nowait(a)
        except queue.Full:
            pass  # protect the app over the alert

    def _excepthook(self, exc_type, exc, tb) -> None:

        client, exc = sdk.client(), exc if exc is not None else exc_type()
        if client is not None and not issubclass(exc_type, (KeyboardInterrupt, SystemExit)):
            client.capture(exc, "crash", now=True)
        found = diagnose(exc)
        place = found.cause or found.broke
        frame = traceback.extract_tb(tb)[-1] if tb else None
        where = f"{frame.filename}:{frame.lineno}" if frame else "unknown"
        if place is not None:
            where = f"{place.file}:{place.line}"
        a = Anomaly(
            level="FATAL",
            score=1.0,
            message=f"uncaught {found.error} ({where})",
            service=self.app_name,
            reasons=[found.why or "uncaught exception — process crashing"],
            entry=LogEntry(level="FATAL", service=self.app_name, message=str(exc), raw=str(exc)),
        )
        # deliver synchronously — the process is about to die
        if not issubclass(exc_type, KeyboardInterrupt):  # Ctrl-C is no incident
            self.dispatcher.dispatch(a, found.why or self._rca_line(a))
        if self._old_excepthook:
            self._old_excepthook(exc_type, exc, tb)

    def _thread_excepthook(self, args) -> None:
        # Uncaught exception on a worker thread. Skip our own drain thread
        # (it handles its own errors) to avoid recursion.
        if args.exc_type is SystemExit or args.thread is getattr(self, "_worker", None):
            if self._old_thread_excepthook:
                self._old_thread_excepthook(args)
            return
        where = args.thread.name if args.thread else "unknown-thread"
        client = sdk.client()
        if client is not None and args.exc_value is not None:
            client.capture(args.exc_value, f"crash in thread {where}")
        a = Anomaly(
            level="ERROR",
            score=0.9,
            message=f"uncaught {args.exc_type.__name__} in thread {where}: {args.exc_value}",
            service=self.app_name,
            reasons=["uncaught exception in worker thread"],
            entry=LogEntry(
                level="ERROR",
                service=self.app_name,
                message=str(args.exc_value),
                raw=str(args.exc_value),
            ),
        )
        try:
            self.dispatcher.dispatch(a, self._rca_line(a))
        except Exception as exc:
            logger.debug("thread-excepthook dispatch failed: %s", exc)
        if self._old_thread_excepthook:
            self._old_thread_excepthook(args)

    def _rca_line(self, a: Anomaly) -> str:
        if self.use_ai:
            line = ai_rca_line(a)
            if line:
                return line
        return heuristic_rca_line(a)

    def _drain(self) -> None:
        while True:
            a = self._q.get()
            if a is None:
                return
            try:
                self.dispatcher.dispatch(a, self._rca_line(a))
            except Exception as exc:
                # Alerting must never hurt the monitored app; log and move on.
                logger.debug("alert dispatch failed (%s: %s)", type(exc).__name__, exc)

    def stats(self) -> dict:
        s = self.dispatcher.stats()
        s.update(self.handler.summary())
        return s

    def stop(self) -> None:
        if self._stopped:
            return
        self._stopped = True
        try:
            logging.getLogger().removeHandler(self.handler)
            self.handler.close()
        except Exception as exc:
            logger.debug("removeHandler during stop() failed: %s", exc)
        if self._old_excepthook is not None:
            sys.excepthook = self._old_excepthook
            self._old_excepthook = None
        if self._old_thread_excepthook is not None:
            threading.excepthook = self._old_thread_excepthook
            self._old_thread_excepthook = None
        try:
            self._q.put_nowait(None)
        except queue.Full:
            # Drain thread will still exit on its own timeout/shutdown.
            logger.debug("stop() could not enqueue sentinel; queue full")
        if sdk.client() is self.client:
            sdk.stop()
        # Let the drain thread finish in-flight work instead of being killed.
        self._worker.join(timeout=2.0)


def _sev(level: str) -> int:
    return get_severity(level)


def init(
    app_name: str = "app",
    *,
    dotenv: str = ".env",
    rca: bool = True,
    capture_crashes: bool = True,
    min_alert_level: str = "ERROR",
    cooldown: float = 300.0,
    max_per_hour: int = 30,
    alerters: list | None = None,
    alert_to: str | list[str] | None = None,
    logs: bool = True,
    app: object = None,
    url: str | None = None,
    token: str | None = None,
    release: str | None = None,
    environment: str | None = None,
    **detector_kwargs,
) -> Monitor:
    """Watch this program: errors with the line that caused them, crashes, unusual log lines,
    and metrics. One call, at the start.

    ``app`` is a FastAPI, Flask, Starlette, Quart, WSGI or ASGI application whose requests are
    measured. ``url`` and ``token`` (or LOGLENS_URL and LOGLENS_TOKEN) name a LogLens server;
    without one, everything stays on this computer. With one, the log lines go there too, for
    `loglens logs`; ``logs=False`` leaves them out.

    ``alert_to`` says where to tell: the address of a Slack, Teams, Discord, Google Chat or any
    other webhook, ``telegram:TOKEN:CHAT``, ``pagerduty:KEY`` or ``opsgenie:KEY``, or several.
    Without it the LOGLENS_* settings count. Everything happens in threads of LogLens, so there is
    nothing else to start. See docs/SDK.md.
    """
    load_dotenv(dotenv)
    if alert_to:
        named = [alert_to] if isinstance(alert_to, str) else alert_to
        channels = [*(alerters or []), *map(channel, named)]
    else:
        channels = alerters if alerters is not None else alerters_from_env(dotenv)
    dispatcher = AlertDispatcher(
        channels, app=app_name, cooldown=cooldown, max_per_hour=max_per_hour
    )
    monitor = Monitor(
        app_name,
        dispatcher,
        use_ai=rca,
        capture_crashes=capture_crashes,
        min_alert_level=min_alert_level,
        **detector_kwargs,
    )
    options = {"url": url, "token": token, "release": release, "environment": environment}
    monitor.client = sdk.start(
        app_name,
        on_event=monitor.on_event,
        **{k: v for k, v in options.items() if v is not None},
    )
    if logs and monitor.client.url:
        monitor.handler.on_lines = monitor.client.send_lines
    if app is not None:
        from loglens.interface.web import watch_app

        monitor.app = watch_app(app)
    return monitor
