"""Runs the rules of ``loglens-alerts.toml`` in the server: measures this machine, asks the
addresses of [[check]], looks at the rules, and takes a changed file without a restart."""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
import ssl
import threading
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.error import HTTPError

from loglens import _net, _policy, _vault
from loglens.application.room import reason
from loglens.application.rules import (
    Check,
    Rule,
    Rules,
    RulesError,
    Watcher,
    load,
    read_rule_bytes,
    require_heartbeat_coverage,
)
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
    except HTTPError as exc:
        code = exc.code
        # An HTTP error with the explicitly expected status can be a
        # legitimate probe, but must also satisfy the requested body marker.
        if check.status and code == check.status:
            if check.has:
                try:
                    good = check.has in exc.read(2_000_000).decode("utf-8", "replace")
                except (AttributeError, OSError, ValueError):
                    good = False
            else:
                good = True
    except (OSError, ValueError, _policy.PolicyError):
        # Connection and policy failures are not successful HTTP responses.
        good, code = False, 0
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
    try:
        until = _net.certificate_expiry(url, timeout=timeout)
        end = datetime.strptime(until, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except ssl.SSLCertVerificationError as exc:
        return 0.0 if "expired" in str(exc) else None
    except (OSError, ValueError, _policy.PolicyError):
        return None
    return round((end.timestamp() - time.time()) / 86_400, 2)


class Watching:
    def __init__(
        self, store: MetricsStore, logs: LogStore | None, file: Path | None,
        tell: Callable[[str, Anomaly], None], default: Sequence[Any] = (),
        note: Callable[[str], None] = logger.warning,
        durable: bool = False,
        critical_apps: Sequence[str] = (),
    ):  # fmt: skip
        """``tell``: the server's own output. ``default``: channels for rules that name none."""
        self.store, self.logs, self.file = store, logs, file
        self._say, self._default, self._note = tell, list(default), note
        self.gate: Callable[[Callable[[], None]], None] = lambda say: say()  # see pair.Pair.tell
        self._rules_raw = read_rule_bytes(file) if file is not None else None
        rules = load(file, raw=self._rules_raw) if file is not None else Rules()
        self._durable = durable
        self._critical_apps = tuple(critical_apps)
        self._failure = ""
        self._config_failure = ""
        self._last_success = 0.0
        if self._critical_apps:
            if not durable or logs is None:
                raise RulesError("critical mode requires durable detection and rule delivery")
            require_heartbeat_coverage(rules, self._critical_apps)
        self._senders = self._channels(rules)
        self.outbox = (
            AlertOutbox(_vault.home() / "rule-alert-pending", list(self._senders.values()))
            if durable
            else None
        )
        self.watcher = Watcher(
            rules,
            store.select,
            self._told,
            self._count,
            state_path=_vault.home() / "rule-state" if durable else None,
            route_token=self._route_token,
            count_heartbeat=self._count_heartbeat,
        )
        self._due: dict[tuple, float] = {}
        self._measurement_failure = ""
        self._measurement_write = threading.Lock()
        self._host = Host()

    @staticmethod
    def _channels(rules: Rules) -> dict[str, Any]:
        out = {}
        for name, where in rules.channels.items():
            try:
                out[name] = channel(where)
            except ValueError as exc:
                raise RulesError(f"channel {name}: {exc}") from None
        return out

    def _count(self, query: str, app: str, since: float, until: float) -> float:
        if self.logs is None:
            raise RulesError("log rule has no durable log store")
        return float(sum(self.logs.count(query, app or None, since=since, until=until).values()))

    def _count_heartbeat(self, marker: str, app: str, since: float, until: float) -> float:
        """A failed check mentioning the marker is not a successful heartbeat."""
        if self.logs is None:
            raise RulesError("heartbeat rule has no durable log store")
        from loglens.detection.parser import detect_format, parse_line

        # Bounded candidate scan. A flood of lookalikes can cause an absence
        # alarm, but cannot turn an absent success marker into a healthy app.
        for line in reversed(self.logs.search(marker, app, since=since, until=until, limit=256)):
            raw = line.text.strip()
            if raw in (marker, f"INFO {marker}"):
                return 1.0
            entry = parse_line(raw, detect_format(raw))
            if (
                entry
                and entry.message.strip() == marker
                and entry.level in ("INFO", "DEBUG", "NOTICE")
            ):
                return 1.0
        return 0.0

    def _told(self, rule: Rule, a: Anomaly) -> None:
        if self._durable:
            # Independent local health rules must not be acknowledged through a
            # secondary's volatile HA hold list. Providers may deduplicate.
            self._tell(rule, a)
        else:
            self.gate(lambda: self._tell(rule, a))

    def _selected(self, rule: Rule) -> list[Any]:
        return [self._senders[c] for c in rule.channels or self._senders if c in self._senders]

    def _route_token(self, rule: Rule) -> str:
        senders = self._selected(rule)
        routes = (
            self.outbox.route_ids(senders)
            if senders and self.outbox is not None
            else [
                route
                for outbox in self._default
                if isinstance(outbox, AlertOutbox)
                for route in outbox.route_ids()
            ]
        )
        return hashlib.sha256(json.dumps(sorted(routes)).encode()).hexdigest()

    def _tell(self, rule: Rule, a: Anomaly) -> None:
        senders = self._selected(rule)
        if senders and self.outbox is not None:
            self.outbox.dispatch(a, None, a.service, channels=senders)
        elif senders:
            for sender in senders:
                dispatcher = AlertDispatcher([sender], app="LogLens")
                threading.Thread(
                    target=dispatcher.dispatch, args=(a, None, a.service), daemon=True
                ).start()
        for s in [] if senders else self._default:
            if isinstance(s, AlertOutbox):
                s.dispatch(a, None, a.service)
            else:
                threading.Thread(target=s.dispatch, args=(a, None, a.service), daemon=True).start()
        self._say(a.service, a)

    def health(self) -> str:
        if self._config_failure:
            return self._config_failure
        if self._failure:
            return self._failure
        if self._measurement_failure:
            return self._measurement_failure
        if self._critical_apps and (
            not self._last_success or time.monotonic() - self._last_success > 45
        ):
            return "critical rule evaluator has not completed a recent evaluation"
        if self.watcher.problems:
            return "one or more alert rules cannot be evaluated or durably accepted"
        return self.outbox.health() if self.outbox is not None else ""

    def reload(self) -> None:
        if self.file is None:
            return
        raw = None
        try:
            raw = read_rule_bytes(self.file)
            if raw == self._rules_raw:
                return
            self._rules_raw = raw
            rules = load(self.file, raw=raw)
            senders = self._channels(rules)
            if self._critical_apps:
                require_heartbeat_coverage(rules, self._critical_apps)
        except RulesError as exc:
            self._rules_raw = raw
            if self._critical_apps:
                self._config_failure = (
                    "critical rules reload failed; previous validated rules remain active"
                )
            self._note(f"{exc} The rules from before stay in use.")
            return
        self._config_failure = ""
        self.watcher.use(rules)
        self.watcher.problems = {
            name: why
            for name, why in self.watcher.problems.items()
            if name in self.watcher.states or any(r.name == name for r in rules.alerts)
        }
        self._senders = senders
        if self.outbox is not None:
            self.outbox.configure(list(senders.values()))
        self._note(f"{self.file}: {len(rules.alerts)} alerts are in use now.")

    def _measure(
        self, pool: ThreadPoolExecutor | None = None, *, stop: threading.Event | None = None
    ) -> None:
        now = time.time()
        found: list[Sample] = self._host.samples()
        # Distinct checks may probe the same URL with different expected
        # status/body/interval; never let one check starve another.
        checks = [
            (c, (c.name, c.url, c.every, c.status, c.has, c.timeout))
            for c in self.watcher.rules.checks
        ]
        self._due = {key: self._due.get(key, 0.0) for _, key in checks}
        due = []
        for c, key in checks:
            if self._due[key] <= now:
                due.append(c)
                self._due[key] = now + c.every - 1
        for some in pool.map(ask, due) if pool is not None else map(ask, due):
            found += some
        # External probes can finish after shutdown. Never reopen the store
        # with their late samples. Drain only the actual database write, not
        # a network-bound probe, when the critical evaluator exits.
        with self._measurement_write:
            if stop is not None and stop.is_set():
                return
            try:
                self.store.append(found)
            except sqlite3.Error as exc:
                if not reason(exc):  # a full disk is told once, by the collector
                    raise

    def _evaluate(self) -> None:
        self.reload()
        before = dict(self.watcher.problems)
        self.watcher.look()
        self._last_success = time.monotonic()
        for name, why in self.watcher.problems.items():
            if before.get(name) != why:
                self._note(f'The alert "{name}" can\'t be asked: {why}')

    def step(
        self, pool: ThreadPoolExecutor | None = None, *, stop: threading.Event | None = None
    ) -> None:
        """Synchronous measurement/evaluation for callers and ordinary mode."""
        self.reload()
        self._measure(pool, stop=stop)
        if stop is None or not stop.is_set():
            self._evaluate()

    def _measure_loop(self, stop: threading.Event, every: float) -> None:
        with ThreadPoolExecutor(4, thread_name_prefix="loglens-check") as pool:
            while not stop.is_set():
                try:
                    self._measure(pool, stop=stop)
                    self._measurement_failure = ""
                except Exception:  # noqa: BLE001 — next probe round can recover
                    self._measurement_failure = "external or host measurement failed"
                    logger.exception("measurement failed")
                stop.wait(every)

    def run(self, stop: threading.Event, every: float = EVERY) -> None:
        if self._critical_apps:
            # External checks can block on DNS/remote IO, even when every
            # heartbeat is already available locally. Keep the critical
            # evaluator independent of that network-bound pool.
            threading.Thread(
                target=self._measure_loop,
                args=(stop, every),
                name="loglens-measurements",
                daemon=True,
            ).start()
            try:
                while not stop.is_set():
                    try:
                        self._evaluate()
                        self._failure = ""
                    except Exception:  # noqa: BLE001 — next round can recover
                        self._failure = "alert rule evaluation or durable acceptance failed"
                        logger.exception("looking at the alert rules failed")
                    stop.wait(every)
            finally:
                stop.set()
                # Once this barrier returns, no measurement worker can touch
                # the metrics store. A blocked probe may finish later.
                with self._measurement_write:
                    pass
            return
        with ThreadPoolExecutor(4, thread_name_prefix="loglens-check") as pool:
            while not stop.is_set():
                try:
                    self.step(pool, stop=stop)
                    self._failure = ""
                except Exception:  # noqa: BLE001 — the next round may work
                    self._failure = "alert rule evaluation or durable acceptance failed"
                    logger.exception("looking at the alert rules failed")
                stop.wait(every)
