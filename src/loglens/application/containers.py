"""The containers of this computer: how they are, what they use, and why one ended."""

from __future__ import annotations

import http.client
import json
import re
import threading
import time
from datetime import datetime
from typing import Any
from urllib.parse import quote

from loglens.application.followers import DockerFollower, Places, _docker_lines
from loglens.detection.parser import infer_level
from loglens.domain.severity import get_severity

Json = dict[str, Any]

# https://tldp.org/LDP/abs/html/exitcodes.html and the numbers of signals
_CODES = {
    125: "Docker itself could not start it. Look at the options it was started with.",
    126: "Its start command is there but may not be run: chmod +x in the Dockerfile.",
    127: "Its start command was not found. Check CMD or ENTRYPOINT, and that it is in the PATH.",
    132: "Killed by an instruction this processor does not know: is the image built for it?",
    134: "The program aborted itself (assertion or damaged memory).",
    139: "Segmentation fault: a crash in native code.",
    143: "It was asked to stop and did (docker stop or a new version).",
    255: "The program ended with an error it gave no number for.",
}


def size(n: float) -> str:
    for unit in ("B", "KB", "MB"):
        if n < 1024:
            return f"{n:.0f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


def why(info: Json) -> tuple[str, str]:
    """(what is wrong, what helps) from what `docker inspect` says. Empty if nothing is."""
    state, host = info.get("State") or {}, info.get("HostConfig") or {}
    status, code = state.get("Status", ""), int(state.get("ExitCode") or 0)
    limit, restarts = int(host.get("Memory") or 0), int(info.get("RestartCount") or 0)
    again = f" It has restarted {restarts} times." if restarts > 2 else ""
    if state.get("OOMKilled"):
        most = f"its limit of {size(limit)}" if limit else "what this computer has"
        return (
            f"Killed because it needed more memory than {most}.{again}",
            "Raise the limit (mem_limit), or find what grows: loglens watch shows it over time.",
        )
    if status == "running":
        health = state.get("Health") or {}
        if health.get("Status") == "unhealthy":
            tries = [x for x in health.get("Log") or [] if x.get("ExitCode")]
            said = str(tries[-1].get("Output", "")).strip().splitlines()[-1:] if tries else []
            return (
                f"Its health check fails{': ' + said[0][:200] if said else '.'}",
                "It runs, but does not answer as it should. Look at its log.",
            )
        return ("", "") if restarts < 3 else (f"It runs, but has restarted {restarts} times.", "Look at what its log says before each start.")  # fmt: skip
    if status == "restarting":
        return (f"It ends and is started again, over and over ({restarts} times, last with code {code}).", _CODES.get(code, "Look at the last lines of its log."))  # fmt: skip
    if status == "paused":
        return ("It is paused.", "docker unpause lets it go on.")
    if state.get("Error") and status in ("created", "exited", "dead"):
        reason = str(state["Error"]).rpartition("runc create failed: ")[2]
        return (f"It could not be started: {reason[:250]}", _CODES.get(code, _CODES[125]))
    if status not in ("exited", "dead") or code in (0, 143):
        return ("", "")
    if code == 137:
        return (
            f"Killed from outside.{again}",
            "docker kill does that, a stop that took over 10 seconds, or a computer that ran out of memory.",
        )
    return (f"It ended with code {code}.{again}", _CODES.get(code, "Look at the last lines of its log."))  # fmt: skip


def _seconds(stamp: str) -> float:
    try:
        return datetime.fromisoformat(
            re.sub(r"\.\d+", "", stamp).replace("Z", "+00:00")
        ).timestamp()
    except ValueError:
        return 0.0


class Containers:
    """Asks Docker (or Podman with its Docker socket). Only reads."""

    def __init__(self, address: str = ""):
        self.docker = DockerFollower(Places(), address)
        self._cpu: dict[str, tuple[int, int]] = {}
        self._info: dict[str, tuple[str, Json]] = {}
        self._words: dict[str, tuple[str, str]] = {}

    def _get(self, path: str) -> Any:
        return json.loads(self.docker._ask(path).read())

    def _last_words(self, number: str, ended: str) -> str:
        """The last error in its log, or else its last line."""
        kept = self._words.get(number)
        if kept is None or kept[0] != ended:
            try:
                tty = self._info[number][1]["Config"]["Tty"]
                answer = self.docker._ask(f"/containers/{number}/logs?stdout=1&stderr=1&tail=30")
                batches = _docker_lines(answer, tty, threading.Event())
                lines = [x.decode("utf-8", "replace").strip() for b in batches for x in b]
            except (OSError, ValueError, KeyError, http.client.HTTPException):
                lines = []
            lines = [x for x in lines if x]
            bad = [x for x in lines if get_severity(infer_level(x)) <= 3]
            kept = self._words[number] = (ended, (bad or lines or [""])[-1][:200])
        return kept[1]

    def _usage(self, number: str) -> Json:
        try:
            s = self._get(f"/containers/{number}/stats?stream=false&one-shot=true")
        except (OSError, ValueError, http.client.HTTPException):
            return {}
        cpu, memory = s.get("cpu_stats") or {}, s.get("memory_stats") or {}
        used = int((cpu.get("cpu_usage") or {}).get("total_usage") or 0)
        # On Windows there is no total of the system; the time that went by does the same.
        whole = int(cpu.get("system_cpu_usage") or 0)
        count = int(cpu.get("online_cpus") or 1)
        out: Json = {}
        before = self._cpu.get(number)
        self._cpu[number] = (used, whole)
        if before and whole > before[1] and used >= before[0]:
            out["cpu"] = round((used - before[0]) / (whole - before[1]) * count * 100, 1)
        inside = memory.get("stats") or {}
        cache = int(inside.get("inactive_file") or inside.get("total_inactive_file") or 0)
        out["memory"] = max(0, int(memory.get("usage") or 0) - cache)
        out["memory_limit"] = int(memory.get("limit") or 0)
        nets = (s.get("networks") or {}).values()
        out["received"] = sum(int(n.get("rx_bytes") or 0) for n in nets)
        out["sent"] = sum(int(n.get("tx_bytes") or 0) for n in nets)
        return out

    def look(self, usage: bool = True) -> list[Json]:
        """Every container, those with a problem first. Raises OSError without Docker."""
        out = []
        known = self._get("/containers/json?all=1")
        for c in known[:200]:
            number, state = c["Id"], c.get("State", "")
            key = f"{state} {c.get('Status', '')}" if state != "running" else str(int(time.time() // 5))  # fmt: skip
            kept = self._info.get(number)
            if kept is None or kept[0] != key:
                try:
                    kept = (key, self._get(f"/containers/{quote(number)}/json"))
                except (OSError, ValueError, http.client.HTTPException):
                    continue  # it went away in this moment
                self._info[number] = kept
            info = kept[1]
            inner = info.get("State") or {}
            wrong, helps = why(info)
            if wrong and state in ("exited", "restarting", "dead") and not inner.get("OOMKilled"):
                if said := self._last_words(number, str(inner.get("FinishedAt"))):
                    wrong = f"{wrong} It said: {said}"
            labels = c.get("Labels") or {}
            one: Json = {
                "id": number[:12],
                "name": (c.get("Names") or ["/" + number[:12]])[0].lstrip("/"),
                "app": self.docker.name_of(c),
                "project": labels.get("com.docker.compose.project", ""),
                "image": c.get("Image", ""),
                "state": inner.get("Status") or state,
                "health": (inner.get("Health") or {}).get("Status", ""),
                "since": _seconds(inner.get("StartedAt" if state == "running" else "FinishedAt") or ""),
                "restarts": int(info.get("RestartCount") or 0),
                "exit_code": inner.get("ExitCode"),
                "ports": sorted({p["PublicPort"] for p in c.get("Ports") or [] if p.get("PublicPort")}),
                "problem": wrong, "advice": helps,
                "limit": int((info.get("HostConfig") or {}).get("Memory") or 0),  # 0: none of its own
            }  # fmt: skip
            if usage and state == "running":
                one |= self._usage(number)
                limit = one["limit"]
                if limit and one.get("memory", 0) > 0.9 * limit and not wrong:
                    one["problem"] = f"It uses {one['memory'] / limit:.0%} of its memory limit ({size(limit)})."  # fmt: skip
                    one["advice"] = "At 100% it is killed. Raise the limit or find what grows."
            out.append(one)
        ids = {c["Id"] for c in known}
        self._info = {k: v for k, v in self._info.items() if k in ids}
        self._cpu = {k: v for k, v in self._cpu.items() if k in ids}
        self._words = {k: v for k, v in self._words.items() if k in ids}
        out.sort(key=lambda c: (not c["problem"], c["state"] != "running", c["name"]))
        return out
