"""A second process of the LogLens server for the work that takes time.

It finds what is unusual in batches of lines and packs full journals, so that taking logs in
stays quick. It speaks over its own input and output: a line of JSON, then the bytes it names.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from loglens import _me
from loglens.application.stream import StreamWatch
from loglens.domain.models import Anomaly, LogEntry
from loglens.infrastructure.log_block import levels_of
from loglens.infrastructure.log_store import seal_file

logger = logging.getLogger("loglens.helper")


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


def look(name: str, blob: bytes, streams: dict[str, StreamWatch]) -> tuple[dict[int, int], list[Anomaly]]:  # fmt: skip
    """How many lines there are of each level, and what is unusual."""
    watch = streams.setdefault(name, StreamWatch())
    return dict(Counter(levels_of(blob))), watch.feed(blob)


def main() -> None:
    """The second process."""
    source, sink = sys.stdin.buffer, os.fdopen(os.dup(1), "wb")
    os.dup2(2, 1)  # nothing else may write into the answers
    if hasattr(os, "nice"):
        os.nice(5)
    small()
    streams: dict[str, StreamWatch] = {}
    while line := source.readline():
        job = json.loads(line)
        blob = source.read(job["size"])
        try:
            if job["do"] == "seal":
                seal_file(Path(job["path"]))
                small(again=True)
                answer: dict[str, Any] = {}
            else:
                levels, found = look(job["name"], blob, streams)
                answer = {
                    "levels": list(levels.items()),
                    "found": [
                        [a.level, a.score, a.message, a.service, a.timestamp, a.reasons]
                        for a in found
                    ],
                }
        except Exception as exc:  # noqa: BLE001 — the other side says it
            answer = {"error": f"{type(exc).__name__}: {exc}"}
        try:
            sink.write(json.dumps(answer).encode() + b"\n")
            sink.flush()
        except BrokenPipeError:  # the server is gone
            os._exit(0)


class Helper:
    """The other side. Starts the process again when it ends, for example for lack of memory."""

    def __init__(self) -> None:
        self._p: subprocess.Popen[bytes] | None = None

    def _start(self) -> subprocess.Popen[bytes]:
        if self._p is None or self._p.poll() is not None:
            if self._p is not None:
                logger.warning("the helper process ended and is started again")
            self._p = subprocess.Popen(
                _me.command("__helper__"), stdin=subprocess.PIPE, stdout=subprocess.PIPE
            )
        return self._p

    def _ask(self, blob: bytes = b"", **job: Any) -> dict[str, Any]:
        for again in (True, False):
            p = self._start()
            assert p.stdin is not None and p.stdout is not None
            try:
                p.stdin.write(json.dumps({**job, "size": len(blob)}).encode() + b"\n" + blob)
                p.stdin.flush()
                line = p.stdout.readline()
            except OSError:
                line = b""
            if line:
                answer = json.loads(line)
                if "error" in answer:
                    raise RuntimeError(answer["error"])
                return answer
            p.kill()
            p.wait()
            if not again:
                raise RuntimeError("the helper process ends again and again")
        return {}

    def look(self, name: str, blob: bytes) -> tuple[dict[int, int], list[Anomaly]]:
        answer = self._ask(blob, do="look", name=name)
        found = [
            Anomaly(
                level=level, score=score, message=message, service=service, timestamp=when,
                reasons=reasons, entry=LogEntry(level=level, service=service, message=message, raw=message),
            )
            for level, score, message, service, when, reasons in answer["found"]
        ]  # fmt: skip
        return {int(k): n for k, n in answer["levels"]}, found

    def seal(self, path: Path) -> None:
        self._ask(do="seal", path=str(path))

    def close(self) -> None:
        if self._p is not None and self._p.stdin is not None:
            try:
                self._p.stdin.close()
                self._p.wait(20)
            except (OSError, subprocess.TimeoutExpired):
                self._p.kill()
