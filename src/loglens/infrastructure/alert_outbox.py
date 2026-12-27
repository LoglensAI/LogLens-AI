"""Durable, independently retried deliveries for the managed server.

The encrypted record is committed before returning to the detector. A successful
remote response permits deletion. Network timeouts and crashes can cause repeat
delivery; providers with a dedup key can collapse it. Never redirect queued
messages to a different configured destination.
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
import uuid
from collections import OrderedDict
from pathlib import Path
from typing import Any

from loglens import _vault
from loglens.domain.incident import effective_level
from loglens.domain.models import Anomaly
from loglens.domain.redact import redact

logger = logging.getLogger("loglens.alert_outbox")
MAX_PENDING = 10_000
MAX_AGE = 120.0
DELIVERY_WORKERS = 4  # independent destinations, bounded concurrency


def _route(channel: Any) -> str:
    # A credential or destination change must not silently reroute pending
    # notifications. Store only the digest, not the endpoint or its credential.
    config = {k: v for k, v in vars(channel).items() if k != "timeout"}
    data = json.dumps([type(channel).__name__, config], sort_keys=True, default=str)
    return hashlib.sha256(data.encode()).hexdigest()


class AlertOutbox:
    def __init__(self, folder: Path, channels: list[Any], app: str = "LogLens"):
        self.folder, self.app = folder, app
        _vault.private_dir(folder)
        self._routes = {_route(c): c for c in channels}
        self._pending: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._retry: dict[str, tuple[int, float]] = {}
        self._inflight: set[str] = set()
        self._cv = threading.Condition()
        self.sent = self.errors = 0
        for path in folder.glob("*.alert"):
            record = json.loads(_vault.load(path, "alert " + path.stem))
            self._pending[path.stem] = record
        self._pending = OrderedDict(
            sorted(self._pending.items(), key=lambda item: item[1]["created"])
        )

    def route_ids(self, channels: list[Any] | None = None) -> list[str]:
        with self._cv:
            return sorted(self._routes if channels is None else {_route(c) for c in channels})

    def configure(self, channels: list[Any]) -> None:
        """Reload destinations without ever rerouting an existing delivery."""
        with self._cv:
            self._routes = {_route(c): c for c in channels}
            self._cv.notify_all()

    def dispatch(
        self,
        a: Anomaly,
        rca_line: str | None = None,
        app: str = "",
        *,
        channels: list[Any] | None = None,
    ) -> bool:
        ident = a.delivery_id or uuid.uuid4().hex
        # Redact before persisting an egress payload, independently of any
        # earlier redaction. The raw line and LogEntry never leave this process.
        safe = a.to_dict()
        for key in ("message", "service", "timestamp"):
            safe[key] = redact(safe[key])
        for key in ("reasons", "details"):
            if key in safe:
                safe[key] = [redact(value) for value in safe[key]]
        safe["level"] = effective_level(a.level, a.message)
        with self._cv:
            routes = self._routes if channels is None else {_route(c): c for c in channels}
            if not routes.keys() <= self._routes.keys():
                raise OSError("alert route changed before durable acceptance")
            keys = [
                (hashlib.sha256(f"{ident}|{route}".encode()).hexdigest(), route) for route in routes
            ]
            missing = [(key, route) for key, route in keys if key not in self._pending]
            if len(self._pending) + len(missing) > MAX_PENDING:
                raise OSError("durable alert delivery queue is full")
            for key, route in missing:
                record = {
                    "route": route,
                    "created": time.time(),
                    "app": redact(app or self.app),
                    "anomaly": safe,
                    "rca": redact(rca_line) if rca_line else None,
                }
                _vault.save(
                    self.folder / (key + ".alert"), json.dumps(record).encode(), "alert " + key
                )
                self._pending[key] = record
            self._cv.notify_all()
        return bool(keys)

    def health(self) -> str:
        with self._cv:
            if any(row["route"] not in self._routes for row in self._pending.values()):
                return "pending alert has no matching configured delivery destination"
            if self._retry:
                return "durable alert delivery is retrying an unavailable destination"
            if (
                self._pending
                and time.time() - next(iter(self._pending.values()))["created"] > MAX_AGE
            ):
                return "durable alert delivery is behind"
            return ""

    def stats(self) -> dict[str, Any]:
        with self._cv:
            oldest = (
                time.time() - next(iter(self._pending.values()))["created"]
                if self._pending
                else 0.0
            )
            return {
                "sent": self.sent,
                "errors": self.errors,
                "suppressed": 0,
                "pending": len(self._pending),
                "oldest_seconds": max(0.0, oldest),
                "channels": [c.name for c in self._routes.values()],
            }

    def deliver_once(self) -> bool:
        """Each destination has its own FIFO; one failing channel cannot drop
        or reorder another channel's work. At most one worker owns a route."""
        with self._cv:
            now = time.monotonic()
            seen = set()
            chosen = None
            for key, row in self._pending.items():
                route = row["route"]
                if route in seen:
                    continue
                seen.add(route)
                if (
                    route not in self._inflight
                    and route in self._routes
                    and self._retry.get(key, (0, 0))[1] <= now
                ):
                    chosen = key, row, self._routes[route]
                    self._inflight.add(route)
                    break
        if chosen is None:
            return False
        key, row, channel = chosen
        try:
            channel.send(row["app"], Anomaly(**row["anomaly"], delivery_id=key), row["rca"])
            with self._cv:
                (self.folder / (key + ".alert")).unlink(missing_ok=True)
                _vault.sync_directory(self.folder)
                del self._pending[key]
                self._retry.pop(key, None)
                self.sent += 1
        except Exception as exc:  # noqa: BLE001 — a future delivery may succeed
            with self._cv:
                attempts = self._retry.get(key, (0, 0))[0] + 1
                self._retry[key] = attempts, time.monotonic() + min(60, 2 ** min(attempts, 6))
                self.errors += 1
            # Avoid logging provider URLs, keys or exception messages from remote services.
            logger.warning(
                "durable alert delivery failed (%s); retained for retry", type(exc).__name__
            )
        finally:
            with self._cv:
                self._inflight.discard(row["route"])
                self._cv.notify_all()
        return True

    def _work(self, stop: threading.Event) -> None:
        while not stop.is_set():
            if not self.deliver_once():
                with self._cv:
                    self._cv.wait(timeout=0.5)

    def run(self, stop: threading.Event) -> None:
        """Bounded route workers: one slow provider cannot block a healthy one.

        The queue and per-route ownership remain shared. A crash after a
        provider accepts still has at-least-once retry semantics.
        """
        workers = [
            threading.Thread(
                target=self._work, args=(stop,), name=f"loglens-alert-route-{i}", daemon=True
            )
            for i in range(DELIVERY_WORKERS - 1)
        ]
        for worker in workers:
            worker.start()
        try:
            self._work(stop)
        finally:
            with self._cv:
                self._cv.notify_all()
            for worker in workers:
                worker.join(1)
