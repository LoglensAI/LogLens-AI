"""Runs the rules of ``loglens-alerts.toml`` in the server: measures this machine, asks the
addresses of [[check]], looks at the rules, and takes a changed file without a restart."""

from __future__ import annotations

import logging
import socket
import sqlite3
import ssl
import threading
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from loglens import _net
from loglens.application.room import reason
from loglens.application.rules import Check, Rule, Rules, RulesError, Watcher, load
from loglens.domain.models import Anomaly
from loglens.infrastructure.alert_outbox import AlertOutbox
from loglens.infrastructure.alerts import AlertDispatcher, channel
from loglens.infrastructure.host_metrics import Host
from loglens.infrastructure.log_store import LogStore
from loglens.infrastructure.metrics_store import MetricsStore, Sample

logger = logging.getLogger("loglens.rules")
EVERY = 15.0


def ask(check: Check) -> list[Sample]:
    """One look at an address: does it answer well, how fast, how long is its certificate good."""
    began, now = time.perf_counter(), time.time()
    labels = {"job": "check", "name": check.name, "instance": check.url}
    good, code = False, 0
    try:
        with _net.urlopen(check.url, timeout=check.timeout) as answer:
            code = int(answer.status)
            page = answer.read(2_000_000).decode("utf-8", "replace") if check.has else ""
            good = (code == check.status if check.status else code < 400) and check.has in page
    except (OSError, ValueError) as exc:
        code = int(getattr(exc, "code", 0) or 0)
        good = bool(check.status and code == check.status)
    out: list[Sample] = [
        ("check_up", labels, now, float(good)),
        ("check_seconds", labels, now, round(time.perf_counter() - began, 4)),
    ]
    if code:
        out.append(("check_status", labels, now, float(code)))
    days = certificate_days(check.url, check.timeout) if check.url.startswith("https:") else None
    if days is not None:
        out.append(("check_certificate_days", labels, now, days))
    return out


def certificate_days(url: str, timeout: float) -> float | None:
    parts = urlsplit(url)
    host = parts.hostname or ""
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        with socket.create_connection((host, parts.port or 443), timeout) as plain:
            with context.wrap_socket(plain, server_hostname=host) as secure:
                until = str((secure.getpeercert() or {}).get("notAfter", ""))
        end = datetime.strptime(until, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except ssl.SSLCertVerificationError as exc:
        return 0.0 if "expired" in str(exc) else None
    except (OSError, ValueError):
        return None
    return round((end.timestamp() - time.time()) / 86_400, 2)


class Watching:
    def __init__(
        self, store: MetricsStore, logs: LogStore | None, file: Path | None,
        tell: Callable[[str, Anomaly], None], default: Sequence[Any] = (),
        note: Callable[[str], None] = logger.warning,
    ):  # fmt: skip
        """``tell``: the server's own output. ``default``: channels for rules that name none."""
        self.store, self.logs, self.file = store, logs, file
        self._say, self._default, self._note = tell, list(default), note
        self.gate: Callable[[Callable[[], None]], None] = lambda say: say()  # see pair.Pair.tell
        self._stamp = self._mtime()
        rules = load(file) if file is not None else Rules()
        self.watcher = Watcher(rules, store.select, self._told, self._count)
        self._senders = self._channels(rules)
        self._due: dict[str, float] = {}
        self._host = Host()

    def _mtime(self) -> float:
        try:
            return self.file.stat().st_mtime if self.file else 0.0
        except OSError:
            return 0.0

    @staticmethod
    def _channels(rules: Rules) -> dict[str, AlertDispatcher]:
        out = {}
        for name, where in rules.channels.items():
            try:
                out[name] = AlertDispatcher([channel(where)], app="LogLens")
            except ValueError as exc:
                raise RulesError(f"channel {name}: {exc}") from None
        return out

    def _count(self, query: str, app: str, since: float, until: float) -> float:
        if self.logs is None:
            return 0.0
        return float(sum(self.logs.count(query, app or None, since=since, until=until).values()))

    def _told(self, rule: Rule, a: Anomaly) -> None:
        self.gate(lambda: self._tell(rule, a))

    def _tell(self, rule: Rule, a: Anomaly) -> None:
        self._say(a.service, a)
        senders = [self._senders[c] for c in rule.channels or self._senders if c in self._senders]
        for s in senders or self._default:
            if isinstance(s, AlertOutbox):
                s.dispatch(a, None, a.service)
            else:
                threading.Thread(target=s.dispatch, args=(a, None, a.service), daemon=True).start()

    def reload(self) -> None:
        stamp = self._mtime()
        if self.file is None or stamp == self._stamp:
            return
        self._stamp = stamp
        try:
            rules = load(self.file)
            senders = self._channels(rules)
        except RulesError as exc:
            self._note(f"{exc} The rules from before stay in use.")
            return
        self.watcher.use(rules)
        self._senders = senders
        self._note(f"{self.file}: {len(rules.alerts)} alerts are in use now.")

    def step(self, pool: ThreadPoolExecutor | None = None) -> None:
        """Measure, then look at the rules."""
        self.reload()
        now = time.time()
        found: list[Sample] = self._host.samples()
        due = [c for c in self.watcher.rules.checks if self._due.get(c.url, 0.0) <= now]
        for c in due:
            self._due[c.url] = now + c.every - 1
        for some in pool.map(ask, due) if pool is not None else map(ask, due):
            found += some
        try:
            self.store.append(found)
        except sqlite3.Error as exc:
            if not reason(exc):  # a full disk is told once, by the collector
                raise
        before = dict(self.watcher.problems)
        self.watcher.look()
        for name, why in self.watcher.problems.items():
            if before.get(name) != why:
                self._note(f'The alert "{name}" can\'t be asked: {why}')

    def run(self, stop: threading.Event, every: float = EVERY) -> None:
        with ThreadPoolExecutor(4, thread_name_prefix="loglens-check") as pool:
            while not stop.is_set():
                try:
                    self.step(pool)
                except Exception:  # noqa: BLE001 — the next round may work
                    logger.exception("looking at the alert rules failed")
                stop.wait(every)
