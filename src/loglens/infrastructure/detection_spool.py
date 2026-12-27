"""Bounded encrypted write-ahead work for managed log detection.

Only one consumer may acknowledge a ticket. Its outcome is persisted separately
so a restart between detection and publishing the problem never recomputes a
possibly stateful decision. Work is removed only after the problem is durable.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
import uuid
import zlib
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

from loglens import _vault


@dataclass(frozen=True)
class Ticket:
    id: str
    app: str
    blob: bytes
    created: float
    records: int | None = None

    @property
    def lines(self) -> int:
        return self.records if self.records is not None else self.physical_lines

    @property
    def physical_lines(self) -> int:
        return self.blob.count(b"\n") + 1


def acquire_owner(folder: Path) -> BinaryIO:
    """Hold the exclusive state-owner lock until the returned file is closed."""
    _vault.private_dir(folder)
    # A shared state volume is not a queue broker. Refuse a second owner;
    # the OS releases this advisory lock when the process actually dies.
    owner = os.fdopen(os.open(folder / "owner.lock", os.O_CREAT | os.O_RDWR, 0o600), "r+b")
    try:
        if sys.platform == "win32":
            import msvcrt

            owner.seek(0, os.SEEK_END)
            if not owner.tell():
                owner.write(b"0")
                owner.flush()
            owner.seek(0)
            msvcrt.locking(owner.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(owner.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        owner.close()
        raise OSError("durable detection state already has an owner or cannot be locked") from exc
    return owner


class DetectionSpool:
    """One server owns its state directory. The limit includes in-flight work."""

    def __init__(self, folder: Path, limit: int):
        self.folder, self.limit = folder, limit
        self._owner = acquire_owner(folder)
        try:
            self._cv = threading.Condition()
            self._jobs: deque[Ticket] = deque()
            self._bytes = self._lines = self._seq = 0
            for path in sorted(folder.glob("*.job")):
                ident = path.stem
                head, payload = _vault.load(path, "detection job " + ident).split(b"\n", 1)
                doc = json.loads(head)
                ticket = Ticket(
                    ident, doc["app"], zlib.decompress(payload), doc["created"], doc.get("records")
                )
                self._jobs.append(ticket)
                self._bytes += len(ticket.blob)
                self._lines += ticket.lines
                self._seq = max(self._seq, int(ident.split("-", 1)[0]))
            # An outcome left after acknowledging a ticket is no longer needed.
            for path in folder.glob("*.outcome"):
                if not (folder / (path.stem + ".job")).exists():
                    path.unlink()
            _vault.sync_directory(folder)
        except BaseException:
            self._owner.close()
            raise

    def close(self) -> None:
        self._owner.close()

    def _path(self, ticket: Ticket, suffix: str) -> Path:
        return self.folder / (ticket.id + suffix)

    def wait_for_capacity(self, size: int, timeout: float) -> bool:
        with self._cv:
            return self._cv.wait_for(lambda: self._bytes + size <= max(self.limit, size), timeout)

    def put(self, app: str, blob: bytes, records: int | None = None) -> None:
        with self._cv:
            if self._bytes + len(blob) > max(self.limit, len(blob)):
                raise BufferError("detector spool full")
            self._seq += 1
            ticket = Ticket(
                f"{self._seq:020d}-{uuid.uuid4().hex}",
                app,
                blob,
                time.time(),
                records if records is not None else blob.count(b"\n") + 1,
            )
            head = json.dumps(
                {"app": app, "created": ticket.created, "records": ticket.lines}
            ).encode()
            _vault.save(
                self._path(ticket, ".job"),
                head + b"\n" + zlib.compress(blob, 1),
                "detection job " + ticket.id,
            )
            self._jobs.append(ticket)
            self._bytes += len(blob)
            self._lines += ticket.lines
            self._cv.notify_all()

    def get(self, timeout: float) -> Ticket | None:
        with self._cv:
            if not self._cv.wait_for(lambda: bool(self._jobs), timeout):
                return None
            return self._jobs[0]

    def outcome(self, ticket: Ticket) -> dict[str, Any] | None:
        path = self._path(ticket, ".outcome")
        try:
            return json.loads(_vault.load(path, "detection outcome " + ticket.id))
        except FileNotFoundError:
            return None

    def stage(self, ticket: Ticket, result: dict[str, Any]) -> None:
        _vault.save(
            self._path(ticket, ".outcome"),
            json.dumps(result).encode(),
            "detection outcome " + ticket.id,
        )

    def complete(self, ticket: Ticket) -> None:
        with self._cv:
            if not self._jobs or self._jobs[0] != ticket:
                raise RuntimeError("detection acknowledgement out of order")
            # A crash here can leave a harmless orphan outcome, not a job that
            # has lost its result. The board save preceded this acknowledgement.
            self._path(ticket, ".job").unlink(missing_ok=True)
            _vault.sync_directory(self.folder)
            self._jobs.popleft()
            self._bytes -= len(ticket.blob)
            self._lines -= ticket.lines
            self._cv.notify_all()
            try:
                self._path(ticket, ".outcome").unlink(missing_ok=True)
            except OSError:
                pass  # startup removes acknowledged outcomes

    def snapshot(self) -> tuple[int, int, float]:
        with self._cv:
            oldest = max(0.0, time.time() - self._jobs[0].created) if self._jobs else 0.0
            return self._bytes, self._lines, oldest

    def empty(self) -> bool:
        with self._cv:
            return not self._jobs
