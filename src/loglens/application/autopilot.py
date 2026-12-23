"""Approved fixes that run by themselves, with limits.

A rule says what to look for, what to do, and how to check that it helped. By default
nothing is done, only shown. When rules are live, every action is limited: a pause
between actions, a number per day, and a rule whose action did not help is switched off
until a person looks at it. Everything is written to the audit log.
"""

from __future__ import annotations

import re
import subprocess
import time
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from loglens.application import audit
from loglens.application.run_memory import _load, _save, run_state_dir
from loglens.application.settings import SettingsError, parse_duration, tomllib

_KEYS = {"name", "source", "when", "times", "within", "do", "verify", "verify-within", "rollback",
         "pause", "per-day", "timeout"}  # fmt: skip


@dataclass(frozen=True)
class Rule:
    name: str
    source: str  # a file, or "cmd: ..." whose output is followed
    when: str
    do: str
    verify: str
    times: int = 1
    within: float = 60.0
    verify_within: float = 60.0
    rollback: str = ""
    pause: float = 600.0
    per_day: int = 5
    timeout: float = 120.0


@dataclass
class RuleState:
    hits: deque[float] = field(default_factory=deque)
    acted: list[float] = field(default_factory=list)
    off: str = ""


@dataclass(frozen=True)
class Event:
    """Something the pilot did or decided; ``kind`` is one of the words below."""

    kind: str  # would | acting | fixed | not-fixed | rolled-back | held-back | off
    rule: Rule
    text: str = ""


def load_rules(path: str) -> list[Rule]:
    try:
        data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise SettingsError(f"{path}: {exc.strerror}") from None
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise SettingsError(f"{path}: {exc}") from None
    rows = data.get("rule", [])
    if not rows:
        raise SettingsError(f"{path}: there is no [[rule]] in it")
    rules = [_rule(path, i, row) for i, row in enumerate(rows, 1)]
    if len({r.name for r in rules}) != len(rules):
        raise SettingsError(f"{path}: two rules have the same name")
    return rules


def _rule(path: str, number: int, row: dict[str, Any]) -> Rule:
    where = f"{path}: rule {number}"
    if extra := set(row) - _KEYS:
        raise SettingsError(f"{where} does not know {', '.join(sorted(extra))}")
    for need in ("name", "source", "when", "do", "verify"):
        if not isinstance(row.get(need), str) or not row[need].strip():
            why = (
                " (a command that succeeds only when the problem is gone)"
                if need == "verify"
                else ""
            )
            raise SettingsError(f'{where} needs {need} = "..."{why}')
    try:
        re.compile(row["when"])
    except re.error as exc:
        raise SettingsError(f"{where}: when is not a valid pattern: {exc}") from None
    for key, least in (("times", 1), ("per-day", 1)):
        if not isinstance(row.get(key, 1), int) or row.get(key, 1) < least:
            raise SettingsError(f"{where}: {key} must be {least} or more")

    def seconds(key: str, default: float) -> float:
        return parse_duration(row.get(key, default), f"{where}: {key}")

    return Rule(
        row["name"], row["source"], row["when"], row["do"], row["verify"],
        row.get("times", 1), seconds("within", 60), seconds("verify-within", 60),
        str(row.get("rollback", "")), seconds("pause", 600), row.get("per-day", 5),
        seconds("timeout", 120),
    )  # fmt: skip


class Pilot:
    def __init__(
        self,
        rules: list[Rule],
        *,
        live: bool = False,
        tell: Callable[[Event], None] = lambda _e: None,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
        remember: bool = True,
    ):
        self.rules, self.live, self.tell = rules, live, tell
        self.clock, self.sleep = clock, sleep
        self.path = run_state_dir() / "autopilot.json" if remember else None
        self.states = {r.name: RuleState() for r in rules}
        saved = _load(self.path, {}) if self.path else {}
        for name, state in self.states.items():
            state.acted = list(saved.get(name, {}).get("acted", []))
            state.off = saved.get(name, {}).get("off", "")

    def _remember(self) -> None:
        if self.path:
            saved = _load(self.path, {})
            for name, state in self.states.items():
                saved[name] = {"acted": state.acted[-50:], "off": state.off}
            _save(self.path, saved)

    def allow_again(self, name: str) -> None:
        self.states[name].off = ""
        self._remember()

    def see(self, rule: Rule, line: str, when: float | None = None) -> None:
        """One new line of a rule's source."""
        if not re.search(rule.when, line):
            return
        now = self.clock() if when is None else when
        state = self.states[rule.name]
        state.hits.append(now)
        while state.hits and state.hits[0] < now - rule.within:
            state.hits.popleft()
        if len(state.hits) < rule.times:
            return
        state.hits.clear()
        if state.off:
            return self.tell(Event("off", rule, state.off))
        if state.acted and now - state.acted[-1] < rule.pause:
            return self.tell(Event("held-back", rule, "it acted a moment ago"))
        if sum(t > now - 86400 for t in state.acted) >= rule.per_day:
            return self.tell(
                Event("held-back", rule, f"it already acted {rule.per_day} times today")
            )
        state.acted.append(now)
        if not self.live:
            return self.tell(Event("would", rule, line.strip()[:200]))
        self._remember()  # before acting: a restart must not forget the limit
        self._act(rule, state, line)

    def _act(self, rule: Rule, state: RuleState, line: str) -> None:
        self.tell(Event("acting", rule, line.strip()[:200]))
        code, output = self._run(rule.do, rule.timeout)
        audit.record(
            "autopilot", rule.name, f"action exit {code}", command=rule.do, seen=line.strip()
        )
        deadline = self.clock() + rule.verify_within
        worked = False
        while code == 0 and not worked:
            worked = self._run(rule.verify, min(rule.timeout, 30))[0] == 0
            if worked or self.clock() >= deadline:
                break
            self.sleep(min(5.0, max(0.5, rule.verify_within / 10)))
        if worked:
            audit.record("autopilot", rule.name, "fixed")
            return self.tell(Event("fixed", rule))
        state.off = "its last action did not help; a person should look"
        self._remember()
        audit.record("autopilot", rule.name, "not fixed, rule switched off", output=output[-400:])
        self.tell(Event("not-fixed", rule, output.strip()[-300:]))
        if rule.rollback:
            code, output = self._run(rule.rollback, rule.timeout)
            audit.record("autopilot", rule.name, f"rollback exit {code}", command=rule.rollback)
            self.tell(Event("rolled-back", rule, "" if code == 0 else output.strip()[-300:]))

    @staticmethod
    def _run(command: str, timeout: float) -> tuple[int, str]:
        try:
            done = subprocess.run(
                command, shell=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, timeout=timeout, check=False,
            )  # fmt: skip
        except subprocess.TimeoutExpired:
            return 124, "it took too long"
        except OSError as exc:
            return 127, str(exc)
        return done.returncode, done.stdout.decode("utf-8", "replace")


def replay(rules: list[Rule], lines: Iterable[tuple[float, str]]) -> dict[str, list[Event]]:
    """What the rules would have done on lines from the past. Nothing is run."""
    out: dict[str, list[Event]] = {r.name: [] for r in rules}
    pilot = Pilot(rules, tell=lambda e: out[e.rule.name].append(e), remember=False)
    for when, line in lines:
        for rule in rules:
            pilot.see(rule, line, when)
    return out


EXAMPLE = """\
# loglens autopilot rules.toml                  shows what it would do
# loglens autopilot rules.toml --replay old.log what it would have done in the past
# loglens autopilot rules.toml --live           really does it

[[rule]]
name = "restart stuck worker"
source = "worker.log"                 # or "cmd: journalctl -fu worker"
when = "connection pool exhausted"
times = 3                             # only after 3 in 5 minutes
within = "5m"
do = "systemctl restart worker"
verify = "curl -fsS http://localhost:8080/health"
verify-within = "1m"
pause = "10m"                         # at most one action in this time
per-day = 5
"""
