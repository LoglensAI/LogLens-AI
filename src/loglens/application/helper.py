"""A second process of the LogLens server for the work that takes time.

It finds what is unusual in batches of lines and packs full journals, so that taking logs in
stays quick. It speaks over its own input and output: a line of JSON, then the bytes it names.
"""

from __future__ import annotations

import json
import logging
import math
import os
import signal
import subprocess
import sys
import time
from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from loglens import _me, _vault
from loglens.application import teaching, usual
from loglens.application.models import STRANGE, Follower
from loglens.application.stream import ALL_SAMPLES, LEAST, SAMPLE, StreamWatch, Turns
from loglens.detection.judge import sort_of
from loglens.domain.errors import LogLensError
from loglens.domain.models import Anomaly, LogEntry
from loglens.infrastructure.log_block import levels_of
from loglens.infrastructure.log_store import seal_file

logger = logging.getLogger("loglens.helper")
SAVE_EVERY = 600.0  # seconds; what is usual is also saved at the end


def small(again: bool = False) -> None:
    """Give free memory back to the system (glibc keeps it otherwise)."""
    if not sys.platform.startswith("linux"):
        return
    try:
        import ctypes

        libc = ctypes.CDLL(None)
        if again:
            libc.malloc_trim(0)
        else:
            libc.mallopt(-8, 2)  # M_ARENA_MAX: not one pool of memory for every thread
            libc.mallopt(-1, 1 << 20)  # M_TRIM_THRESHOLD
            libc.mallopt(-3, 1 << 20)  # M_MMAP_THRESHOLD: big arrays go back at once
    except (OSError, AttributeError):  # musl has no such thing, and does it by itself
        pass


class Looker:
    """Watches the lines of many programs: with what was usual before, and with their models."""

    def __init__(
        self, models: Sequence[str] = (), by_name: bool = False, remember: bool = False,
    ):  # fmt: skip
        self.models = Follower(models, by_name=by_name) if models or by_name else None
        self.remember = remember
        self._turns = Turns()
        self.streams: dict[str, StreamWatch] = {}
        self._saved = time.monotonic()
        self._told: dict[str, float] = {}  # app -> when it was said that its model is too old
        self.notes: list[str] = []

    def _stream(self, name: str) -> StreamWatch:
        watch = self.streams.get(name)
        if watch is None:
            normal = usual.recall(name) if self.remember else None
            watch = self.streams[name] = StreamWatch(normal=normal, app=name, turns=self._turns)
            self._share()
        if self.models is not None:
            model = self.models.get(name)
            if model is not watch.judge.model:
                watch.judge.use(model)
        return watch

    def _share(self) -> None:
        """Hundreds of programs share the memory for the lines of the closer looks."""
        many = len(self.streams)
        if many % 10 == 0 or many < 10:
            each = min(SAMPLE, max(LEAST, ALL_SAMPLES // many))
            for watch in self.streams.values():
                watch.keep(each)

    def look(self, name: str, blob: bytes) -> tuple[dict[int, int], list[Anomaly]]:
        """How many lines there are of each level, and what is unusual."""
        return dict(Counter(levels_of(blob))), self._noted(name, self._stream(name).feed(blob))

    def _noted(self, name: str, found: list[Anomaly]) -> list[Anomaly]:
        """What is told now can be asked about later: was it right?"""
        lines = [a for a in found if a.entry is not None and sort_of(a.reasons) in ("new", "more", "model")]  # fmt: skip
        if lines and self.remember:
            try:
                teaching.note(lines, name)
            except (OSError, LogLensError, _vault.VaultError) as exc:
                logger.warning("what was told can't be noted: %s", exc)
        return found

    def idle(self) -> dict[str, list[Anomaly]]:
        """Every few seconds: what can only be seen when nothing comes, and other models."""
        found = {n: self._noted(n, self._stream(n).idle()) for n in list(self.streams)}
        for name, share in self.strange().items():
            if share > STRANGE and time.monotonic() - self._told.get(name, -math.inf) > 86_400:
                self._told[name] = time.monotonic()
                self.notes.append(old_model(name, share))
        if self.remember and time.monotonic() - self._saved > SAVE_EVERY:
            self.save()
        return {name: some for name, some in found.items() if some}

    def strange(self) -> dict[str, float]:
        """For programs with a model: the share of lines of kinds that it never saw."""
        return {n: w.judge.strange for n, w in self.streams.items() if w.judge.model is not None}

    def take_notes(self) -> list[str]:
        notes, self.notes = self.notes, []
        if self.models is not None:
            notes += self.models.notes
            self.models.notes = []
        return notes

    def save(self) -> None:
        self._saved = time.monotonic()
        if not self.remember:
            return
        for name, watch in self.streams.items():
            try:
                usual.remember(watch.normal(name), name)
            except (OSError, _vault.VaultError) as exc:
                self.notes.append(f"what is usual for {name} can't be saved: {exc}")
                return


def old_model(name: str, share: float) -> str:
    return (
        f"{name}: {share:.0%} of the newest lines are of kinds that its model never saw. "
        "Train it again with newer lines: loglens train"
    )


def _rows(found: list[Anomaly]) -> list[list[Any]]:
    return [[a.level, a.score, a.message, a.service, a.timestamp, a.reasons, a.details, a.raw[:20_000]] for a in found]  # fmt: skip


def _back(rows: list[list[Any]]) -> list[Anomaly]:
    return [
        Anomaly(
            level=level, score=score, message=message, service=service, timestamp=when,
            reasons=reasons, details=details, raw=raw,
            entry=LogEntry(level=level, service=service, message=message, raw=raw or message),
        )
        for level, score, message, service, when, reasons, details, raw in rows
    ]  # fmt: skip


def _do(job: dict[str, Any], blob: bytes, looker: Looker) -> dict[str, Any]:
    if job["do"] == "seal":
        seal_file(Path(job["path"]))
        small(again=True)
        return {}
    if job["do"] == "idle":
        found = looker.idle()
        return {
            "found": {name: _rows(some) for name, some in found.items()},
            "strange": looker.strange(), "notes": looker.take_notes(),
        }  # fmt: skip
    levels, some = looker.look(job["name"], blob)
    return {"levels": list(levels.items()), "found": _rows(some), "notes": looker.take_notes()}


def main() -> None:
    """The second process."""
    source, sink = sys.stdin.buffer, os.fdopen(os.dup(1), "wb")
    os.dup2(2, 1)  # nothing else may write into the answers
    if hasattr(os, "nice"):
        os.nice(5)
    for name in ("SIGINT", "SIGTERM"):  # the server says when it is over: its pipe closes
        signal.signal(getattr(signal, name), signal.SIG_IGN)
    small()
    looker = Looker()
    while line := source.readline():
        job = json.loads(line)
        blob = source.read(job["size"])
        try:
            if job["do"] == "begin":
                looker = Looker(**job["how"])
                answer: dict[str, Any] = {}
            else:
                answer = _do(job, blob, looker)
        except Exception as exc:  # noqa: BLE001 — the other side says it
            answer = {"error": f"{type(exc).__name__}: {exc}"}
        try:
            sink.write(json.dumps(answer).encode() + b"\n")
            sink.flush()
        except BrokenPipeError:  # the server is gone
            break
    looker.save()
    sys.stdout.flush()
    os._exit(0)


class Helper:
    """The other side. Starts the process again when it ends, for example for lack of memory."""

    def __init__(self, **how: Any) -> None:
        """``how``: what :class:`Looker` is made with."""
        self._p: subprocess.Popen[bytes] | None = None
        self.how = how
        self.notes: list[str] = []

    def _start(self) -> subprocess.Popen[bytes]:
        if self._p is None or self._p.poll() is not None:
            if self._p is not None:
                logger.warning("the helper process ended and is started again")
            self._p = subprocess.Popen(
                _me.command("__helper__"), stdin=subprocess.PIPE, stdout=subprocess.PIPE
            )
            if self.how:
                self._send(self._p, b"", {"do": "begin", "how": self.how})
        return self._p

    @staticmethod
    def _send(p: subprocess.Popen[bytes], blob: bytes, job: dict[str, Any]) -> bytes:
        assert p.stdin is not None and p.stdout is not None
        try:
            p.stdin.write(json.dumps({**job, "size": len(blob)}).encode() + b"\n" + blob)
            p.stdin.flush()
            return p.stdout.readline()
        except OSError:
            return b""

    def _ask(self, blob: bytes = b"", **job: Any) -> dict[str, Any]:
        for again in (True, False):
            p = self._start()
            line = self._send(p, blob, job)
            if line:
                answer = json.loads(line)
                if "error" in answer:
                    raise RuntimeError(answer["error"])
                self.notes += answer.get("notes", [])
                return answer
            p.kill()
            p.wait()
            if not again:
                raise RuntimeError("the helper process ends again and again")
        return {}

    def look(self, name: str, blob: bytes) -> tuple[dict[int, int], list[Anomaly]]:
        answer = self._ask(blob, do="look", name=name)
        return {int(k): n for k, n in answer["levels"]}, _back(answer["found"])

    def idle(self) -> tuple[dict[str, list[Anomaly]], dict[str, float]]:
        """What can only be seen when nothing comes, and how strange the lines are to the models."""
        answer = self._ask(do="idle")
        return {k: _back(v) for k, v in answer["found"].items()}, answer["strange"]

    def take_notes(self) -> list[str]:
        notes, self.notes = self.notes, []
        return notes

    def seal(self, path: Path) -> None:
        self._ask(do="seal", path=str(path))

    def close(self) -> None:
        if self._p is not None and self._p.stdin is not None:
            try:
                self._p.stdin.close()
                self._p.wait(20)
            except (OSError, subprocess.TimeoutExpired):
                self._p.kill()
