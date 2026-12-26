"""What LogLens does when it can't write: the disk is full, read-only or broken.

Whoever sent the lines hears that they were not kept, and sends them again later. LogLens still
looks at them, so a problem is told also then, and it says once what is wrong with its disk."""

from __future__ import annotations

import errno
import logging
import os
import shutil
import sqlite3
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from pathlib import Path

logger = logging.getLogger("loglens.room")

FULL = {errno.ENOSPC, getattr(errno, "EDQUOT", errno.ENOSPC)}
OURS = FULL | {errno.EROFS, errno.EIO, errno.EACCES, errno.EPERM}
LITTLE, LITTLE_BYTES = 0.05, 2 << 30  # tell when less is free: this share, at most so much
SEEN = 200_000  # lines that were looked at but not kept, so that they aren't told twice
SEEN_FOR = 1_800.0
PROBE = 1 << 20  # so much must fit before we say that there is room again


def reason(exc: BaseException) -> str:
    """Why nothing can be written, or "" when ``exc`` is about something else."""
    if isinstance(exc, OSError) and exc.errno in OURS:
        return "the disk is full" if exc.errno in FULL else (exc.strerror or str(exc)).lower()
    said = str(exc).lower()
    if isinstance(exc, sqlite3.Error) and ("disk is full" in said or "readonly" in said or "disk i/o" in said):  # fmt: skip
        return "the disk is full" if "full" in said else said
    if "[errno 28]" in said:  # of the second process, which sends only the text
        return "the disk is full"
    return ""


class Room:
    """The state of the disk that LogLens writes to."""

    def __init__(
        self, folder: str | Path, alarm: Callable[[str], None], note: Callable[[str], None]
    ):
        self.folder, self.alarm, self.note = Path(folder), alarm, note
        self.why = ""  # why nothing can be written right now
        self._little = self._deleted = False
        self._lock = threading.Lock()
        self._seen: OrderedDict[int, None] = OrderedDict()
        self._until = 0.0

    def lost(self, exc: BaseException) -> bool:
        """Is this about the disk? The first time it is told."""
        why = reason(exc)
        if not why:
            return False
        with self._lock:
            first, self.why = not self.why, why
        if first:
            self.alarm(
                f"LogLens can't keep log lines: {why} ({self.folder}). Who sends lines is asked to send them again later. Problems are still told."
            )
        return True

    def back(self) -> None:
        with self._lock:
            was, self.why = self.why, ""
        if was:
            self._until = time.monotonic() + SEEN_FOR
            self.note("LogLens can write to its disk again, and keeps new lines.")

    def fresh(self, lines: list[bytes]) -> list[bytes]:
        """Those that were not looked at before: lines that could not be kept come again."""
        if not self.why and not self._seen:
            return lines
        with self._lock:
            if not self.why and time.monotonic() > self._until:
                self._seen.clear()
                return lines
            out = [line for line in lines if hash(line) not in self._seen]
            if self.why:
                self._seen.update((hash(line), None) for line in out)
            while len(self._seen) > SEEN:
                self._seen.popitem(last=False)
            return out

    def free(self) -> int | None:
        """Bytes that are free. Tells when it is little, before nothing works any more."""
        try:
            disk = shutil.disk_usage(self.folder)
        except OSError:
            return None
        least = min(disk.total * LITTLE, LITTLE_BYTES)
        if disk.free < least and not self._little and not self.why:
            self._little = True
            self.alarm(
                f"The disk of LogLens is nearly full: {_size(disk.free)} of {_size(disk.total)} is free ({self.folder}). Make room, or keep less with --max-gb or --keep-days."
            )
        elif disk.free > 1.5 * least:
            self._little = False
        return disk.free

    def most(self, limit: int) -> int:
        """How many bytes of logs may stay, at most ``limit``. On a disk that is filled mainly by
        LogLens itself, like a volume of its own, it is less when they don't fit there. When others
        fill the disk, nothing is deleted for them: then it is only told."""
        try:
            disk = shutil.disk_usage(self.folder)
            short = 1.2 * min(disk.total * LITTLE, LITTLE_BYTES) - disk.free
            if short <= 0:
                return limit
            sizes = [(f.suffix, f.stat().st_size) for f in self.folder.rglob("*") if f.is_file()]
        except OSError:
            return limit
        if sum(n for _s, n in sizes) < 0.5 * disk.used:
            return limit
        fits = max(int(sum(n for s, n in sizes if s == ".block") - short), 1)
        if fits < limit and not self._deleted:
            self._deleted = True
            self.note(
                f"The disk has no room for {_size(limit)} of logs, so the oldest are deleted earlier ({self.folder})."
            )
        return min(limit, fits)

    def try_again(self) -> None:
        """Without new lines nobody would notice that there is room again."""
        if not self.why:
            return
        probe = self.folder / f".room-{os.getpid()}"
        try:
            with open(probe, "wb") as fh:
                fh.write(b"\0" * PROBE)
                fh.flush()
                os.fsync(fh.fileno())
        except OSError:
            return
        finally:
            try:
                probe.unlink(missing_ok=True)
            except OSError:
                pass
        self.back()


def _size(n: float) -> str:
    units = ["bytes", "KB", "MB", "GB", "TB"]
    while n >= 1000 and len(units) > 1:
        n /= 1000
        units.pop(0)
    return f"{n:.0f} {units[0]}" if n >= 10 or units[0] == "bytes" else f"{n:.1f} {units[0]}"
