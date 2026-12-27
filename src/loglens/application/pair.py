"""Two servers that keep the same: when one is away, nothing is lost and somebody still tells.

Both are equal. What one of them takes in from programs and agents it keeps, writes to its outbox
on disk. A thread sends the outbox to the other one, in order, and again until it is confirmed; the
other keeps it and does not send it back. The sender hears that it was taken when both have it, or
after a second when the other one is slow or away. So both have everything, and one that was away
gets what it missed. A new, empty server also gets what was there before.

Both look at all lines, but only one tells, or people would hear everything twice. If the one that
tells does not answer for half a minute, the other one does. What it found in that time it has
held back, so nothing falls between the two. If they cannot reach each other, both tell: twice is
better than not at all.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import socket
import struct
import threading
import time
import urllib.error
import urllib.request
import zlib
from collections import deque
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

import numpy as np

from loglens import _net, _vault
from loglens.infrastructure.log_block import escape, unescape

if TYPE_CHECKING:
    from loglens.infrastructure.log_store import LogStore
    from loglens.infrastructure.metrics_store import MetricsStore

logger = logging.getLogger("loglens.application.pair")

SEGMENT = 16 << 20  # bytes of one file of the outbox
IN_MEMORY = 32 << 20  # of the newest records, so that they are not read from the disk again
AT_ONCE = 8 << 20  # bytes of one message to the other server
AWAY = 30.0  # seconds without an answer after which the other server is away
SURE = 10.0  # seconds it must have been alive after an alert before we leave that alert to it
OLD = 120.0  # seconds after which a copy is only kept: the other one has looked at it in time
BEAT = 3.0  # seconds between two messages when there is nothing to say
MAX_HELD = 1_000  # alerts
PATIENCE = 1.0  # seconds that a sender waits until both servers have what it sent
_FRAME = struct.Struct("<QII")  # number, length, checksum of both
_WIRE = struct.Struct("<QdII")  # number, time, length of the head, length of the body
LINES = ("lines", "/v1/lines", "/v1/logs", "/_bulk", "/loki/api/v1/push")


@dataclass(frozen=True)
class Record:
    number: int
    when: float
    head: dict[str, Any]
    body: bytes

    def packed(self) -> bytes:
        head = json.dumps(self.head).encode()
        return _WIRE.pack(self.number, self.when, len(head), len(self.body)) + head + self.body

    @property
    def is_lines(self) -> bool:
        path = str(self.head.get("path", ""))
        return path in LINES or path.endswith(("/_bulk", "/_json", "/_multi"))


def unpacked(data: bytes) -> Iterator[Record]:
    """Raises ValueError when it is damaged."""
    at = 0
    while at < len(data):
        if len(data) - at < _WIRE.size:
            raise ValueError("a copy is cut off")
        number, when, a, b = _WIRE.unpack_from(data, at)
        at += _WIRE.size
        if a + b > len(data) - at:
            raise ValueError("a copy is cut off")
        head = json.loads(data[at : at + a])
        if not isinstance(head, dict) or not 0 <= when < 1e11:
            raise ValueError("a copy is damaged")
        yield Record(number, when, head, data[at + a : at + a + b])
        at += a + b


def pack_lines(lines: Sequence[bytes], times: Sequence[float]) -> bytes:
    stamps = (np.asarray(times, dtype=np.float64) * 1000).astype("<i8").tobytes()
    return zlib.compress(stamps + b"\n".join([escape(x) for x in lines]), 1)


def read_lines(body: bytes, n: int, most: int) -> tuple[bytes, np.ndarray]:
    """The lines as the log store has them, each with its end, and their times in milliseconds."""
    data = zlib.decompressobj().decompress(body, most + 1)
    if len(data) > most or len(data) < 8 * n:
        raise ValueError("lines are damaged")
    blob = data[8 * n :]
    if not blob.endswith(b"\n"):
        blob += b"\n"
    if n < 1 or blob.count(b"\n") != n:
        raise ValueError("lines are damaged")
    return blob, np.frombuffer(data, "<i8", n)


def split_lines(blob: bytes) -> list[bytes]:
    return [unescape(x) for x in blob[:-1].split(b"\n")]


class Outbox:
    """What the other server does not have yet: numbered records in files, encrypted."""

    def __init__(self, folder: Path, most: int, last: int = 0) -> None:
        self.folder, self.most = folder, most
        _vault.private_dir(folder)
        self._lock = threading.Lock()
        self.news = threading.Condition(self._lock)
        self._recent: deque[Record] = deque()
        self._recent_bytes = 0
        self._file: Any = None
        self._size = 0
        self.lost = 0  # records that had to go because the outbox was full
        self.last = last
        for path in self._files():
            self.last = max(self.last, *(number for number, _r in self._read(path)), 0)
        self.bytes = sum(p.stat().st_size for p in self._files())

    def _files(self) -> list[Path]:
        return sorted(self.folder.glob("out-*.copy"))

    def put(self, head: dict[str, Any], body: bytes, when: float | None = None) -> int:
        """When this returns, the record survives a crash of LogLens."""
        with self._lock:
            record = Record(self.last + 1, time.time() if when is None else when, head, body)
            sealed = _vault.encrypt(record.packed(), "copy")
            check = zlib.crc32(struct.pack("<QI", record.number, len(sealed)))
            if self._file is None or self._size > SEGMENT:
                self._next_file(record.number)
            try:
                self._file.write(_FRAME.pack(record.number, len(sealed), check) + sealed)
                self._file.flush()
                os.fsync(self._file.fileno())
                if not self._size:
                    _vault.sync_directory(self.folder)
            except OSError:
                # A partially written frame must never hide the following retry.
                self._file.seek(self._size)
                self._file.truncate()
                raise
            self._size += _FRAME.size + len(sealed)
            self.bytes += _FRAME.size + len(sealed)
            self.last = record.number
            self._recent.append(record)
            self._recent_bytes += len(body)
            while self._recent_bytes > IN_MEMORY and len(self._recent) > 1:
                self._recent_bytes -= len(self._recent.popleft().body)
            self.news.notify_all()
            return record.number

    def _next_file(self, number: int) -> None:
        if self._file is not None:
            self._file.close()
        while self.bytes > self.most and len(files := self._files()) > 1:
            size, first = files[0].stat().st_size, int(files[0].stem.split("-")[1])
            self.lost += int(files[1].stem.split("-")[1]) - first
            files[0].unlink()
            self.bytes -= size
        path = self.folder / f"out-{number:016d}.copy"
        self._file = os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "ab")
        self._size = 0

    @staticmethod
    def _read(path: Path, after: int = 0) -> Iterator[tuple[int, bytes]]:
        """Numbers and sealed records. It ends where a crash cut the file off."""
        try:
            with open(path, "rb") as fh:
                while len(head := fh.read(_FRAME.size)) == _FRAME.size:
                    number, size, check = _FRAME.unpack(head)
                    if zlib.crc32(struct.pack("<QI", number, size)) != check:
                        return
                    if number <= after:
                        fh.seek(size, 1)
                        continue
                    sealed = fh.read(size)
                    if len(sealed) < size:
                        return
                    yield number, sealed
        except FileNotFoundError:
            return

    def after(self, number: int, most: int = AT_ONCE) -> list[Record]:
        with self._lock:
            recent = list(self._recent)
        if recent and recent[0].number <= number + 1:
            return self._up_to((r for r in recent if r.number > number), most)
        files = self._files()
        begins = [int(p.stem.split("-")[1]) for p in files]
        at = max((i for i, b in enumerate(begins) if b <= number + 1), default=0)
        return self._up_to(self._opened(files[at:], number), most)

    def _opened(self, files: list[Path], number: int) -> Iterator[Record]:
        for path in files:
            for _n, sealed in self._read(path, number):
                try:
                    yield from unpacked(_vault.decrypt(sealed, "copy"))
                except (_vault.VaultError, ValueError) as exc:
                    logger.warning("a copy for the other server is damaged: %s", exc)

    @staticmethod
    def _up_to(records: Iterator[Record], most: int) -> list[Record]:
        out: list[Record] = []
        size = 0
        for r in records:
            if out and (size + len(r.body) > most or len(out) >= 2_000):
                break
            out.append(r)
            size += len(r.body)
        return out

    def forget(self, number: int) -> None:
        """The other server has everything up to this one."""
        with self._lock:
            files = self._files()
            for path, after in zip(files, files[1:], strict=False):
                if int(after.stem.split("-")[1]) > number + 1:
                    break
                self.bytes -= path.stat().st_size
                path.unlink()
            while self._recent and self._recent[0].number <= number and len(self._recent) > 1:
                self._recent_bytes -= len(self._recent.popleft().body)

    def close(self) -> None:
        with self._lock:
            if self._file is not None:
                self._file.close()
                self._file = None


def other_address(address: str) -> str:
    """``{other}`` in a Kubernetes StatefulSet of two: loglens-0 speaks to loglens-1."""
    if "{other}" not in address:
        return address
    number = socket.gethostname().rsplit("-", 1)[-1]
    if number not in ("0", "1"):
        raise ValueError(
            f"{{other}} needs a host name that ends in -0 or -1, not {socket.gethostname()!r}"
        )
    return address.replace("{other}", str(1 - int(number)))


class Pair:
    """This server's side of the two."""

    def __init__(
        self, address: str, token: str, logs: LogStore | None, store: MetricsStore,
        note: Callable[[str], None], folder: Path | None = None, most: int = 2 << 30,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:  # fmt: skip
        self.address, self.token = other_address(address).rstrip("/"), token
        self.logs, self.store, self.note, self.clock = logs, store, note, clock
        self.on_away: Callable[[str], None] | None = None
        self.folder = folder or _vault.home() / "pair"
        _vault.private_dir(self.folder)
        self.state = self._load("state.json")
        self.got: dict[str, Any] = self._load("got.json")
        self.id = str(self.state.setdefault("id", secrets.token_hex(8)))
        self.sent = int(self.state.setdefault("sent", 0))
        self.outbox = Outbox(self.folder / "outbox", most, self.sent)
        if "plan" not in self.state:  # before the first copy from the other one can come
            self._make_plan()
            self.state.update(peer="", mark=0)
        self._save()
        self.last_ok = self.clock()
        self.is_away = False
        self.trouble = ""
        self._arrived = threading.Condition()
        self._took: dict[str, threading.Lock] = {}
        self._took_lock = threading.Lock()
        self._held: deque[tuple[float, int, Callable[[], None]]] = deque()
        self._held_lock = threading.Lock()
        self._said_lost = 0

    # -- small files --------------------------------------------------------------- #

    def _load(self, name: str) -> dict[str, Any]:
        try:
            data = json.loads((self.folder / name).read_bytes())
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save(self) -> None:
        self.state["sent"] = self.sent
        _vault.write_private(self.folder / "state.json", json.dumps(self.state).encode())

    # -- giving ----------------------------------------------------------------------- #

    def keep(self, head: dict[str, Any], body: bytes, when: float | None = None) -> int:
        return self.outbox.put(head, body, when)

    def wait_for(self, number: int) -> bool:
        """Does the other server have this record too? Waits a moment for it, but not for a server
        that is away, or so far behind that waiting would only slow the senders down."""
        if self.is_away or not self.state["peer"] or self.trouble or number - self.sent > 2_000:
            return False
        with self._arrived:
            return self._arrived.wait_for(
                lambda: self.sent >= number or bool(self.trouble), PATIENCE
            )

    def keep_lines(self, app: str, lines: Sequence[bytes], times: Sequence[float]) -> None:
        if lines:
            self.outbox.put(
                {"path": "lines", "app": app, "n": len(lines)}, pack_lines(lines, times)
            )

    def _make_plan(self) -> None:
        """What a new server has to get. ``done``: how many pieces of the plan it has."""
        self.state.update(plan=self._all_pieces(), done=0, plan_id=secrets.token_hex(6))

    @property
    def pieces_left(self) -> int:
        return len(self.state["plan"]) - int(self.state["done"])

    def _all_pieces(self) -> list[list[Any]]:
        """Everything that is here now, as a list of pieces that do not change any more."""
        plan: list[list[Any]] = []
        now = time.time()
        first = self.store.oldest()
        while first is not None and first < now:
            plan.append(["samples", first, min(first + 21_600, now)])
            first += 21_600
        if self.logs is not None:
            plan += [["logs", app, number] for app, number in self.logs.close_journals()]
        return plan

    def _piece(self, index: int) -> Iterator[Record]:
        """In the same order each time, so that the other server knows which ones it has."""
        what, a, b = self.state["plan"][index]
        at = {"plan": self.state["plan_id"], "index": index}
        if what == "logs" and self.logs is not None:
            for i, (blob, times) in enumerate(self.logs.piece(str(a), int(b))):
                body = zlib.compress(times.astype("<i8").tobytes() + blob, 1)
                head = {"path": "piece", **at, "part": i, "app": a, "n": len(times)}
                yield Record(0, time.time(), head, body)
        elif what == "samples":
            rows: list[Any] = []
            i = 0
            for labels, times, values in self.store.select([], float(a), float(b)):
                name = labels.pop("__name__", "")
                rows += [[name, labels, t, v] for t, v in zip(times, values, strict=True) if v == v]
                while len(rows) >= 20_000:
                    yield self._samples({**at, "part": i}, rows[:20_000])
                    rows, i = rows[20_000:], i + 1
            if rows:
                yield self._samples({**at, "part": i}, rows)

    @staticmethod
    def _samples(at: dict[str, Any], rows: list[Any]) -> Record:
        body = zlib.compress(json.dumps(rows).encode(), 1)
        return Record(0, time.time(), {"path": "samples", **at}, body)

    def run(self, stop: threading.Event) -> None:
        """Runs in a thread of its own until ``stop``."""
        pause = 1.0
        history: Iterator[Record] | None = None
        piece: Record | None = None
        saved = self.clock()
        while not stop.is_set():
            try:
                records = self._next()
                if not records and self.state["peer"] and self.pieces_left:
                    if history is None:
                        history = self._piece(int(self.state["done"]))
                    piece = piece or next(history, None)
                    if piece is not None:
                        self._send([piece])
                        piece = None
                    else:
                        history = None
                        self.state["done"] += 1
                        if not self.pieces_left:
                            self.note("The other server has everything that was here before.")
                            self._save()
                    self.tick()
                    continue
                if not records:
                    with self.outbox.news:
                        if self.outbox.last <= self.sent:
                            self.outbox.news.wait(0.5)
                    if self.outbox.last <= self.sent and self.clock() - self.last_ok < BEAT:
                        self.tick()
                        continue
                    stop.wait(0.005)  # what comes at the same moment goes together
                    records = self._next()
                self._send(records)
                pause = 1.0
                if self.clock() - saved > 2:
                    saved = self.clock()
                    self._save()
                    self.outbox.forget(self.sent)
            except _Changed:
                history = piece = None
            except Exception as exc:  # noqa: BLE001 — also a policy that forbids it: try again
                if not isinstance(exc, (OSError, ValueError, KeyError)):
                    logger.debug("copying failed", exc_info=True)
                self.trouble = str(exc)
                with self._arrived:
                    self._arrived.notify_all()
                self.tick()
                stop.wait(pause)
                pause = min(5.0, pause * 1.5)
            self.tick()
        self._save()

    def _next(self) -> list[Record]:
        out = self.outbox.after(self.sent)
        if self.outbox.lost > self._said_lost:
            self._said_lost = self.outbox.lost
            self.note("The other server was away so long that the outbox is full. The oldest copies are deleted, so it will have a gap. To fill it, start it again with an empty state folder.")  # fmt: skip
        mark = int(self.state.get("mark", 0))
        # Lines up to the mark are in the pieces that a new server gets.
        return [
            Record(r.number, r.when, {"path": "nothing"}, b"")
            if r.number <= mark and r.is_lines
            else r
            for r in out
        ]

    def _send(self, records: list[Record]) -> None:
        began = self.clock()
        headers = {
            "Content-Type": "application/octet-stream", "X-LogLens-From": self.id,
            "X-LogLens-To": str(self.state["peer"]),  # another one than this must not take it
        }  # fmt: skip
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        body = b"".join(r.packed() for r in records)
        request = urllib.request.Request(f"{self.address}/v1/copy", body, headers)
        try:
            with _net.urlopen(request, timeout=60) as answer:
                said = json.loads(answer.read(100_000))
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                raise OSError("it refuses our token: both need the same LOGLENS_TOKEN") from None
            if exc.code == 404:
                raise OSError("it runs without --peer, or is older than version 1") from None
            raise OSError(f"it answers {exc.code}") from None
        peer = str(said["id"])
        if peer == self.id:
            raise OSError("this is the address of this server itself")
        self._answered(began)
        if peer != self.state["peer"]:
            self._new_peer(peer)
            raise _Changed
        if records and records[-1].number:
            with self._arrived:
                self.sent = max(self.sent, min(int(said["got"]), records[-1].number))
                self._arrived.notify_all()
        if not said["all"]:
            raise OSError("it is busy")

    def _answered(self, began: float) -> None:
        self.last_ok, self.trouble = began, ""
        if self.is_away:
            self.is_away = False
            self.note("The other server answers again. It gets what it missed.")

    def _new_peer(self, peer: str) -> None:
        if self.state["peer"]:  # another one than before: it has nothing yet
            self._make_plan()
            self.state["mark"] = self.outbox.last
            self.note("The other server is new. It gets everything that is here.")
        self.state["peer"] = peer
        self._save()

    # -- taking ----------------------------------------------------------------------- #

    def take(self, sender: str, data: bytes, apply: Callable[[Record], None]) -> tuple[int, bool]:
        """Apply the copies that are new here. Returns the number of the last one we have, and
        whether all were taken. ``apply`` raises ConnectionError when there is no room now."""
        with self._took_lock:
            lock = self._took.setdefault(sender, threading.Lock())
        with lock:  # it sends again when our answer took too long
            mine = self.got.setdefault(sender, {"last": 0, "plan": "", "at": [-1, -1]})
            changed, complete = False, True
            try:
                for r in unpacked(data):
                    plan = str(r.head.get("plan", ""))
                    at = [int(r.head.get("index", 0)), int(r.head.get("part", 0))]
                    if r.number and r.number <= mine["last"]:
                        continue
                    if not r.number and plan == mine["plan"] and at <= mine["at"]:
                        continue
                    try:
                        apply(r)
                    except ConnectionError:
                        complete = False
                        break
                    changed = True
                    if r.number:
                        mine["last"] = r.number
                    else:
                        mine["plan"], mine["at"] = plan, at
            finally:
                if changed:
                    _vault.write_private(self.folder / "got.json", json.dumps(self.got).encode())
            return int(mine["last"]), complete

    # -- who tells --------------------------------------------------------------------- #

    @property
    def tells(self) -> bool:
        return self.is_away or bool(self.state["peer"] and self.id < self.state["peer"])

    def tell(self, say: Callable[[], None]) -> None:
        """Say it, or leave it to the other server once that surely had it too."""
        if self.tells:
            say()
            return
        with self._held_lock:
            self._held.append((self.clock(), self.outbox.last, say))
            if len(self._held) > MAX_HELD:
                self._held.popleft()

    def tick(self) -> None:
        now = self.clock()
        if not self.is_away and now - self.last_ok > AWAY:
            self.is_away = True
            why = f" ({self.trouble})" if self.trouble else ""
            text = f"The other LogLens server, {self.address}, does not answer{why}. This one goes on alone and tells everything."
            self.note(text)
            if self.on_away is not None:
                self.on_away(text)
        while True:
            with self._held_lock:
                if not self._held:
                    return
                when, number, say = self._held[0]
                mine = self.tells
                theirs = when + SURE <= self.last_ok and number <= self.sent
                if not mine and not theirs:
                    return
                self._held.popleft()
            if mine:
                try:
                    say()
                except Exception:  # noqa: BLE001 — one channel must not stop the copies
                    logger.exception("an alert could not be told")

    def status(self) -> dict[str, Any]:
        first = self.outbox.after(self.sent, 1)
        return {
            "peer": self.address, "answers": not self.is_away and bool(self.state["peer"]),
            "trouble": self.trouble, "tells": self.tells,
            "behind_records": self.outbox.last - self.sent,
            "behind_seconds": round(max(0.0, time.time() - first[0].when), 1) if first else 0.0,
            "pieces_left": self.pieces_left, "lost": self.outbox.lost,
        }  # fmt: skip


class _Changed(Exception):
    """Another server answers at this address."""
