"""A record of what LogLens did on its own, that shows if it was changed.

Each line holds the hash of the line before it, so editing, removing or reordering a
line breaks the chain. Somebody who can write the file could still rebuild the whole
chain. Two things prevent that: set ``LOGLENS_AUDIT_KEY`` (lines are then signed with
it), or keep the last hash somewhere else and compare it later.
"""

from __future__ import annotations

import getpass
import hashlib
import hmac
import json
import os
import socket
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from loglens.application.run_memory import run_state_dir
from loglens.domain.redact import redact

START = "0" * 64


def audit_file() -> Path:
    return Path(os.environ.get("LOGLENS_AUDIT_FILE") or run_state_dir() / "audit.jsonl")


def _seal(body: dict) -> str:
    text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    key = os.environ.get("LOGLENS_AUDIT_KEY", "")
    if key:
        return hmac.new(key.encode(), text.encode(), hashlib.sha256).hexdigest()
    return hashlib.sha256(text.encode()).hexdigest()


class _Lock:
    """One writer at a time, across processes."""

    def __init__(self, path: Path):
        self.path = path.with_suffix(".lock")

    def __enter__(self) -> None:
        self.fh = open(self.path, "a+b")  # noqa: SIM115
        if os.name == "nt":
            import msvcrt

            # LK_LOCK looks only once a second and gives up after ten.
            end = time.monotonic() + 30
            while True:
                try:
                    self.fh.seek(0)
                    msvcrt.locking(self.fh.fileno(), msvcrt.LK_NBLCK, 1)  # type: ignore[attr-defined]
                    return
                except OSError:
                    if time.monotonic() > end:
                        self.fh.close()
                        raise
                    time.sleep(0.01)
        else:
            import fcntl

            fcntl.flock(self.fh, fcntl.LOCK_EX)

    def __exit__(self, *_exc: object) -> None:
        if os.name == "nt":
            import msvcrt

            self.fh.seek(0)
            msvcrt.locking(self.fh.fileno(), msvcrt.LK_UNLCK, 1)  # type: ignore[attr-defined]
        self.fh.close()


def _last_hash(path: Path) -> str:
    try:
        with open(path, "rb") as fh:
            fh.seek(0, 2)
            size = fh.tell()
            fh.seek(max(0, size - 65536))
            lines = fh.read().splitlines()
        return json.loads(lines[-1])["hash"] if lines else START
    except FileNotFoundError:
        return START
    except (ValueError, KeyError, TypeError):
        return "damaged"  # the chain stays visibly broken from here


def record(action: str, target: str, result: str = "", **details: object) -> str:
    """Add a line and return its hash. Secrets in the texts are masked."""
    path = audit_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        who = getpass.getuser()
    except (OSError, KeyError):
        who = "unknown"
    with _Lock(path):
        body = {
            "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "who": who,
            "host": socket.gethostname(),
            "action": action,
            "target": redact(target)[:500],
            "result": redact(result)[:500],
            "details": {k: redact(v)[:500] if isinstance(v, str) else v for k, v in details.items()},
            "previous": _last_hash(path),
        }  # fmt: skip
        line = {**body, "hash": _seal(body)}
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(line, ensure_ascii=False) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
    return str(line["hash"])


@dataclass
class Check:
    lines: int
    last_hash: str
    broken_at: int = 0  # line number, 0 when the chain is whole
    reason: str = ""


def read() -> Iterator[dict]:
    try:
        with open(audit_file(), encoding="utf-8") as fh:
            for line in fh:
                try:
                    yield json.loads(line)
                except ValueError:
                    yield {}
    except FileNotFoundError:
        return


def verify(expected_hash: str = "") -> Check:
    """Check every line. ``expected_hash`` must still be part of the chain."""
    previous, count, seen = START, 0, False
    for count, line in enumerate(read(), 1):
        body = {k: v for k, v in line.items() if k != "hash"}
        if not body:
            return Check(count, previous, count, "this line is not readable")
        if body.get("previous") != previous:
            return Check(count, previous, count, "a line before this one was changed or removed")
        if not hmac.compare_digest(_seal(body), str(line.get("hash", ""))):
            return Check(count, previous, count, "this line was changed, or the key is another one")
        previous = line["hash"]
        seen = seen or previous == expected_hash
    if expected_hash and not seen:
        return Check(count, previous, count or 1, "the given hash is not in the log any more")
    return Check(count, previous)
