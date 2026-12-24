"""`loglens live`: an application while you work on it. Its programs, log files, containers and
web addresses in one stream of events, and which change came just before a problem."""

from __future__ import annotations

import http.client
import os
import re
import ssl
import statistics
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from collections.abc import Callable
from pathlib import Path
from typing import Any

from loglens import _net
from loglens.application.containers import Containers
from loglens.application.live import LiveDetector
from loglens.detection.trace import extract_frames
from loglens.domain.models import Anomaly
from loglens.domain.severity import get_severity

Json = dict[str, Any]
AFTER = 180.0  # seconds in which a change may be the reason for what follows
MOST_LINES = 100  # shown per second and program; all of them are looked at
BUDGET = 0.5  # seconds of looking per batch, so that a flood of lines never delays the rest
LOG_PLACES = (
    "*.log",
    "log/*.log",
    "logs/**/*.log",
    "var/log/*.log",
    "storage/logs/*.log",
    "tmp/*.log",
)


class Change:
    def __init__(self, what: str, name: str, when: float):
        self.what, self.name, self.when = what, name, when


class _App:
    def __init__(self, name: str, kind: str):
        self.name, self.kind = name, kind
        self.detector = LiveDetector(app=name)
        self.lines = self.errors = self.warnings = self.unread = 0
        self.show: deque[str] = deque(maxlen=MOST_LINES)
        self.told = 0
        self.lock = threading.Lock()


class LiveApp:
    """``tell`` gets every event, from any thread."""

    def __init__(self, tell: Callable[[Json], None], *, clock: Callable[[], float] = time.time):
        self._tell, self.clock = tell, clock
        self.apps: dict[str, _App] = {}
        self.changes: deque[Change] = deque(maxlen=50)
        self.checks: dict[str, Check] = {}
        self._lock = threading.Lock()
        self._containers: dict[str, Json] | None = None
        self._docker_away = ""

    def tell(self, kind: str, **more: Any) -> None:
        self._tell({"type": kind, "time": round(self.clock(), 3), **more})

    def app(self, name: str, kind: str = "file") -> _App:
        with self._lock:
            if name not in self.apps:
                self.apps[name] = _App(name, kind)
            return self.apps[name]

    # -- what changed --

    def changed(self, what: str, name: str) -> None:
        """``what``: saved, started, ended, restarted."""
        now = self.clock()
        self.changes.append(Change(what, name, now))
        self.tell("change", what=what, name=name)

    def _before(self, about: str = "", box: bool = False) -> Json | None:
        """The change that came just before. ``about``: not that this one itself ended."""
        now = self.clock()
        # A saved file says more than the restart that came from it.
        recent = [
            c for c in self.changes
            if now - c.when <= (AFTER if c.what == "saved" else 20)
            and not (c.name == about and c.what != "started")
        ]  # fmt: skip
        if not recent:
            return None
        last = recent[-1]
        if own := [c for c in self.changes if c.name == about and now - c.when <= 60]:
            # A container that ends soon after its start does so because of what is in it.
            if box and own[-1].what in ("started", "restarted", "ended"):
                begun = [c for c in own if c.what != "ended"]
                return {"what": begun[-1].what, "name": about, "seconds": round(now - begun[-1].when, 1)} if begun else None  # fmt: skip
        for c in reversed(recent):
            if c.what == "saved" and last.when - c.when <= 20:
                last = c
                break
        return {"what": last.what, "name": last.name, "seconds": round(now - last.when, 1)}

    # -- lines --

    def take(self, name: str, lines: list[bytes], _times: list[float]) -> None:
        """What a follower of files or containers read."""
        self.lines(name, [x.decode("utf-8", "replace") for x in lines], self._kind(name))

    def _kind(self, name: str) -> str:
        mine = {c["app"] for c in (self._containers or {}).values()}
        return "container" if name in mine else "file"

    def lines(self, name: str, lines: list[str], kind: str = "program") -> None:
        app = self.app(name, kind)
        end = time.monotonic() + BUDGET
        with app.lock:
            app.lines += len(lines)
            app.show.extend(x[:2_000] for x in lines[-MOST_LINES:])
            for i, line in enumerate(lines):
                if i % 64 == 0 and time.monotonic() > end:
                    app.unread += len(lines) - i
                    break
                before = app.detector._total
                found = app.detector.feed(line[:20_000])
                if app.detector._total > before:
                    self._count(app)
                for a in found:
                    self._problem(app, a)

    def _count(self, app: _App) -> None:
        entry = app.detector._win[-1][0]
        rank = get_severity(entry.level)
        app.errors += rank <= 3
        app.warnings += rank == 4

    def _problem(self, app: _App, a: Anomaly) -> None:
        text = "\n".join(x for x in (a.message, a.raw if a.raw != a.message else "") if x)
        places = [
            {"file": f.file.removeprefix("file://"), "line": f.line}
            for x in text.splitlines()[:200]
            for f in extract_frames(x)
            if f.line and not f.is_library
        ]
        places = [p for i, p in enumerate(places) if p not in places[:i]]
        title, detail = whole(a), ""
        if "Traceback (most recent call last)" in a.message:  # the lines were joined with " | "
            first, *rest = a.message.split(" | ")
            title = f"{first}: {rest[-1]}" if rest and not first.startswith("Traceback") else (rest or [first])[-1]  # fmt: skip
            detail = "\n".join(rest)
        app.told += 1
        self.tell(
            "problem", app=app.name, source=app.kind, level=a.level.upper(), text=title[:1_000], detail=detail[:4_000],
            why=[r for r in a.reasons if not r.startswith("safety floor")][:3],
            places=places[-5:], after=self._before(app.name),
        )  # fmt: skip

    # -- once a second --

    def tick(self) -> None:
        out = []
        for app in list(self.apps.values()):
            with app.lock:
                before = app.detector._total
                found = app.detector.idle()
                if app.detector._total > before:  # the newest line, held back until now
                    self._count(app)
                for a in found:
                    self._problem(app, a)
                out.append(
                    {"name": app.name, "kind": app.kind, "lines": app.lines, "errors": app.errors,
                     "warnings": app.warnings, "unread": app.unread, "problems": app.told}
                )  # fmt: skip
                app.lines = app.errors = app.warnings = app.unread = 0
                shown = list(app.show)
                app.show.clear()
            if shown:
                self.tell("lines", app=app.name, lines=shown)
        self.tell("tick", apps=out)

    # -- containers --

    def look_at_containers(self, docker: Containers) -> None:
        try:
            found = docker.look()
        except (OSError, ValueError, KeyError, http.client.HTTPException) as exc:
            if self._docker_away != str(exc):
                self._docker_away = str(exc)
                self.tell("containers", available=False, why=no_docker(exc), containers=[])
            return
        self._docker_away = ""
        now, before = {c["id"]: c for c in found}, self._containers
        self._containers = now
        for number, c in now.items():
            old = before.get(number) if before is not None else None
            if before is not None and old is None and c["state"] == "running":
                self.changed("started", c["name"])
            elif old is not None and old["state"] != c["state"]:
                self.changed("started" if c["state"] == "running" else "ended", c["name"])
            elif old is not None and c["restarts"] > old["restarts"]:
                self.changed("restarted", c["name"])
            told = old is not None and _same(old["problem"]) == _same(c["problem"])
            if c["problem"] and not told and not (
                before is None and c["state"] in ("exited", "dead")  # an old story
            ):  # fmt: skip
                self.tell("problem", app=c["app"], source="container", level="ERROR", text=f"{c['name']}: {c['problem']}",
                          why=[c["advice"]], places=[], after=self._before(c["name"], box=True) if before is not None else None)  # fmt: skip
        self.tell("containers", available=True, why="", containers=found)

    # -- web addresses --

    def look_at(self, address: str) -> None:
        check = self.checks.setdefault(address, Check(address))
        was = check.state
        check.run()
        self.tell("check", **check.as_dict())
        if check.state != was and was:
            if check.state == "ok":
                if was != "slow" and check.good > 1:  # the first time it only had to start
                    self.changed("answers again", address)
            else:
                self.tell("problem", app=address, source="check", level="ERROR" if check.state == "down" else "WARN",
                          text=f"{address} {check.said}", why=[], places=[], after=self._before())  # fmt: skip


class Check:
    """Does a web address answer, and as fast as usual?"""

    def __init__(self, address: str):
        self.address, self.state, self.said = address, "", ""
        self.ms = 0.0
        self.code = 0
        self.usual: deque[float] = deque(maxlen=120)
        self.good = self.all = 0

    def run(self) -> None:
        request = urllib.request.Request(self.address, headers={"User-Agent": "LogLens live"})
        began, state = time.monotonic(), "ok"
        try:
            with _net.urlopen(request, timeout=5) as answer:
                answer.read(1 << 20)
                self.code = answer.status
        except urllib.error.HTTPError as exc:
            self.code = exc.code
            exc.close()
        except (OSError, ValueError, ssl.SSLError, http.client.HTTPException) as exc:
            self.code, state = 0, "down"
            reason = getattr(exc, "reason", exc)
            self.said = f"does not answer: {getattr(reason, 'strerror', None) or reason}"[:200]
        self.ms = round((time.monotonic() - began) * 1000, 1)
        self.all += 1
        if self.code >= 500:
            state, self.said = "down", f"answers with {self.code}"
        if state == "ok":
            self.good += 1
            usual = statistics.median(self.usual) if len(self.usual) >= 5 else 0
            if usual and self.ms > max(4 * usual, usual + 200):
                state, self.said = "slow", f"took {self.ms:.0f} ms, usual is {usual:.0f} ms"
            else:
                self.said = ""
            self.usual.append(self.ms)
        self.state = state

    def as_dict(self) -> Json:
        return {
            "address": self.address, "state": self.state, "code": self.code, "ms": self.ms,
            "usual": round(statistics.median(self.usual), 1) if self.usual else 0,
            "said": self.said, "up": round(self.good / self.all, 4) if self.all else 0,
        }  # fmt: skip


def whole(a: Anomaly) -> str:
    """The message as it was written. In "ERROR disk is full" the parser takes "disk" for the name
    of the program, which is right for many logs, but a person has to read the whole sentence."""
    named = f"{a.service} {a.message}"
    return named if a.service and named[:60] in (a.raw or "") else a.message


def _same(problem: str) -> str:
    return re.sub(r"\d+", "", problem.split(" It said: ")[0])


def no_docker(exc: Exception) -> str:
    number = getattr(exc, "errno", None)
    if number == 2:
        return "Docker does not run on this computer."
    if number == 13:
        return "You may not talk to Docker: sudo usermod -aG docker $USER, then log in again."
    if number in (111, 61, 10061):
        return "Docker is installed but does not run."
    return f"Docker cannot be reached: {str(exc)[:200]}"


def logs_in(folder: str | os.PathLike) -> list[str]:
    """Where projects keep their log files, as patterns for the follower."""
    root = re.sub(r"([*?\[])", r"[\1]", str(Path(folder).resolve()))
    return [os.path.join(root, *p.split("/")) for p in LOG_PLACES]
