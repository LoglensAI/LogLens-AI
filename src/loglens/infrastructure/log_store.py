"""Keeps the log lines of your programs: small, encrypted and quick to search.

Every program has a folder. New lines go to a journal (one write per batch, so taking them in
is cheap). When it holds about 65,000 lines it becomes a block (see ``log_block``) of about a
thirtieth of the size. One process writes; any number may search at the same time.

An acknowledged append has been flushed and fsynced before returning. Journal replacement is
synced before deleting the original. This is a local-disk guarantee, subject to the filesystem
and device honoring flushes; remote replicas and detector state have separate guarantees.
"""

from __future__ import annotations

import json
import os
import re
import struct
import threading
import time
import zlib
from collections import OrderedDict
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

from loglens import _vault
from loglens.domain.pattern import Pattern, Together, compile_safe, quoted_end
from loglens.infrastructure.log_block import (
    LEVELS,
    Block,
    build,
    count_levels,
    escape,
    level_of,
    levels_of,
    unescape,
)

BLOCK_LINES = 65_536
BLOCK_BYTES = 16 * 1024 * 1024
MAX_OPEN = 128 * 1024 * 1024  # bytes of the unfinished journals of all programs together
MAX_BEHIND = 128 * 1024 * 1024  # bytes of full journals that may wait to be made blocks
MAX_LINE = 1024 * 1024
_SAFE = re.compile(r"[^\w.-]+", re.ASCII)
_FRAME = struct.Struct("<II")  # length, checksum of the length


@dataclass(frozen=True)
class Line:
    time: float  # seconds
    app: str
    text: str

    @property
    def level(self) -> str:
        return LEVELS[level_of(self.text.encode("utf-8", "replace"))]


def _raw(word: str) -> bytes:
    """As the lines are stored: half a character, which JSON can hold (\\ud800), is a "?"."""
    return word.encode("utf-8", "replace")


def _typed(text: str) -> Iterator[tuple[bool, str, str, str]]:
    """What people type: (with a minus, "in quotes", /pattern/, a word)."""
    at, size = 0, len(text)
    while at < size:
        if text[at].isspace():
            at += 1
            continue
        minus = text[at] == "-" and at + 1 < size and not text[at + 1].isspace()
        at += minus
        end = quoted_end(text, at) if text[at] in '"/' else -1
        if end > 0 and text[at] == '"':
            yield minus, text[at + 1 : end - 1], "", ""
        elif end > at + 2 and (end == size or text[end].isspace()):
            yield minus, "", text[at + 1 : end - 1], ""
        else:
            end = at
            while end < size and not text[end].isspace():
                end += 1
            yield minus, "", "", text[at:end]
        at = end


@dataclass
class Query:
    """What a line must have. ``parse`` reads the form that people type."""

    words: list[str] = field(default_factory=list)
    without: list[str] = field(default_factory=list)
    levels: set[int] = field(default_factory=set)
    regex: list[Pattern] = field(default_factory=list)
    without_regex: list[Pattern] = field(default_factory=list)
    ignore_case: bool = True

    @classmethod
    def parse(cls, text: str) -> Query:
        """`timeout "db 1" -retry level:error /user \\d+/`: all of these must fit."""
        q, together = cls(), Together()
        for minus, quoted, pattern, plain in _typed(text):
            if pattern:
                wanted = compile_safe(pattern.replace(r"\/", "/"), ignore_case=True)
                (q.without_regex if minus else q.regex).append(together.add(wanted))
                continue
            word = re.sub(r"\\(.)", r"\1", quoted) if quoted else plain
            if not quoted and not minus and word.lower().startswith("level:"):
                for name in word[6:].lower().split(","):
                    known = {"warning": "warn", "critical": "fatal", "err": "error", "trace": "debug"}  # fmt: skip
                    name = known.get(name, name)
                    if name not in LEVELS[1:]:
                        raise ValueError(f"{name!r} is not a level: {', '.join(LEVELS[1:])}")
                    q.levels.add(LEVELS.index(name))
            elif word:
                (q.without if minus else q.words).append(word)
        return q

    def on_block(self, block: Block, wanted: np.ndarray) -> np.ndarray:
        if self.levels:
            wanted = wanted & np.isin(block.levels, list(self.levels))[block.order]
        for word in self.words:
            if not wanted.any():
                return wanted
            wanted = wanted & block.find(_raw(word), self.ignore_case)
        for word in self.without:
            if not wanted.any():
                return wanted
            wanted = wanted & ~block.find(_raw(word), self.ignore_case)
        if (self.regex or self.without_regex) and wanted.any():
            at = np.flatnonzero(wanted)
            keep = [self._by_regex(line) for line in block.lines(at)]
            wanted = np.zeros(block.n, bool)
            wanted[at[keep]] = True
        return wanted

    def on_line(self, line: bytes) -> bool:
        text = line.lower() if self.ignore_case else line
        fold = (lambda w: _raw(w.lower())) if self.ignore_case else _raw
        return (
            (not self.levels or level_of(line) in self.levels)
            and all(fold(w) in text for w in self.words)
            and not any(fold(w) in text for w in self.without)
            and self._by_regex(line)
        )

    def _by_regex(self, line: bytes) -> bool:
        return all(p.search(line) for p in self.regex) and not any(
            p.search(line) for p in self.without_regex
        )


def _folder_name(app: str) -> str:
    """Two programs never share a folder, also where a/b and a_b or App and app look the same."""
    name = _SAFE.sub("_", app).lstrip(".")[:80]
    return (
        name if name == app and name == name.lower() else f"{name}~{zlib.crc32(app.encode()):08x}"
    )


def _frames(data: bytes) -> Iterator[tuple[int, bytes]]:
    """Every complete batch of a journal, with the place where it ends."""
    at = 0
    while at + _FRAME.size <= len(data):
        size, check = _FRAME.unpack_from(data, at)
        end = at + _FRAME.size + size
        if check != zlib.crc32(struct.pack("<I", size)) or end > len(data):
            return  # cut off by a crash, or being written right now
        yield end, data[at + _FRAME.size : end]
        at = end


def _frame(body: bytes) -> bytes:
    size = struct.pack("<I", len(body))
    return size + struct.pack("<I", zlib.crc32(size)) + body


def sealed_parts(path: Path) -> list[tuple[str, bytes]]:
    """The encrypted parts of a journal or a block, with the names the vault knows them by."""
    number, data = int(path.stem.split("-")[1]), path.read_bytes()
    if path.suffix == ".journal":
        return [(f"log {number}", body) for _end, body in _frames(data)]
    stored = _Stored(path)
    out, at = [(f"log block {number}", data[4 : stored._at])], stored._at
    for i, size in enumerate(stored.head["parts"]):
        out.append((f"log block {number} {i}", data[at : at + size]))
        at += size
    return out


def encrypt_again(path: Path) -> None:
    """The same journal or block with the current key."""
    parts = [(name, _vault.decrypt(body, name)) for name, body in sealed_parts(path)]
    if path.suffix == ".journal":
        _vault.write_private(path, b"".join(_frame(_vault.encrypt(b, n)) for n, b in parts))
    else:
        head = json.loads(parts[0][1])
        _Stored.write(path, int(path.stem.split("-")[1]), head, [b for _n, b in parts[1:]])


class _Journal:
    """Lines that are not in a block yet."""

    def __init__(self, path: Path):
        self.path, self.number = path, int(path.stem.split("-")[1])
        self.times: list[np.ndarray] = []
        self.blobs: list[bytes] = []
        self.lines = self.bytes = 0
        self.good = 0  # length of the file up to the last complete batch
        self.began = path.stat().st_ctime if path.exists() else time.time()
        self._read()

    def _read(self) -> None:
        try:
            data = self.path.read_bytes()[self.good :]
        except FileNotFoundError:
            return
        at = 0
        for end, sealed in _frames(data):
            try:
                body = _vault.decrypt(sealed, f"log {self.number}")
            except _vault.DamagedError:
                at = end  # this batch is lost; what follows is not
                continue
            if body[:1] == b"z":
                body = zlib.decompress(body[1:])
            else:
                body = body[1:]
            n = struct.unpack_from("<I", body)[0]
            self._add(np.frombuffer(body, "<i8", n, 4), body[4 + 8 * n :])
            at = end
        self.good += at

    def _add(self, times: np.ndarray, blob: bytes) -> None:
        self.times.append(times)
        self.blobs.append(blob)
        self.lines += len(times)
        self.bytes += len(blob)

    def append(self, times: np.ndarray, blob: bytes) -> None:
        body = struct.pack("<I", len(times)) + times.astype("<i8").tobytes() + blob
        body = b"z" + zlib.compress(body, 1) if len(body) > 2_000 else b"-" + body
        body = _vault.encrypt(body, f"log {self.number}")
        with open(self.path, "ab", opener=_private) as fh:
            if fh.tell() > self.good:  # the rest of a batch that a crash cut off
                fh.truncate(self.good)
            fh.write(_frame(body))
            fh.flush()
            os.fsync(fh.fileno())
        if not self.good:
            _vault.sync_directory(self.path.parent)
        self.good += _FRAME.size + len(body)
        self._add(times, blob)

    def everything(self) -> tuple[np.ndarray, bytes]:
        n = len(self.blobs)  # another thread may add a batch right now; blobs come last
        times = np.concatenate(self.times[:n]) if n else np.zeros(0, np.int64)
        return times, b"".join(self.blobs[:n])


def _ends(piece: _Stored | _Journal) -> float:
    """The time of the newest line, in milliseconds."""
    if isinstance(piece, _Stored):
        return float(piece.head["to"])
    return max((float(t.max()) for t in list(piece.times) if len(t)), default=0.0)


def _private(path: str, flags: int) -> int:
    return os.open(path, flags, 0o600)


class _Stored:
    """A block in a file. Its parts are read and decrypted when they are needed."""

    def __init__(self, path: Path):
        self.path, self.number = path, int(path.stem.split("-")[1])
        with open(path, "rb") as fh:
            size = int.from_bytes(fh.read(4), "little")
            if size > BLOCK_BYTES:
                raise _vault.DamagedError(f"{path} is damaged.")
            blob = fh.read(size)
        self.head = json.loads(_vault.decrypt(blob, f"log block {self.number}"))
        self._at = 4 + size
        self.size = path.stat().st_size

    def block(self) -> Block:
        def part(i: int) -> bytes:
            sizes = self.head["parts"]
            with open(self.path, "rb") as fh:
                fh.seek(self._at + sum(sizes[:i]))
                return _vault.decrypt(fh.read(sizes[i]), f"log block {self.number} {i}")

        return Block(self.head, part)

    @staticmethod
    def write(path: Path, number: int, head: dict, parts: Sequence[bytes]) -> None:
        sealed = [_vault.encrypt(p, f"log block {number} {i}") for i, p in enumerate(parts)]
        head = {**head, "parts": [len(p) for p in sealed]}
        blob = _vault.encrypt(json.dumps(head).encode(), f"log block {number}")
        _vault.write_private(path, struct.pack("<I", len(blob)) + blob + b"".join(sealed))


def _fitting(times: np.ndarray, blob: bytes, query: Query, low: int, high: int, limit: int) -> tuple[np.ndarray, list[bytes] | None]:  # fmt: skip
    """The numbers of the last ``limit`` lines that fit, and the lines if they were needed."""
    ends = np.flatnonzero(np.frombuffer(blob, np.uint8) == 10)
    if query.words:  # only lines with the longest word of the query are looked at
        word, text = escape(_raw(max(query.words, key=len))), blob
        if query.ignore_case:
            word, text = word.lower(), blob.lower()
        hits = re.finditer(re.escape(word) + rb"[^\n]*", text)
        at = np.searchsorted(ends, np.fromiter((m.start() for m in hits), np.int64))
        del text
    else:
        at = np.arange(len(times))
    if low > 0 or high < 1 << 62:
        at = at[(times[at] >= low) & (times[at] <= high)]
    if not query.words and query.levels:
        at = at[np.isin(np.array(levels_of(blob[:-1]), np.int8)[at], list(query.levels))]
    simple = len(query.words) < 2 and all(w.isascii() and w.isprintable() for w in query.words)
    if simple and not (query.levels or query.without or query.regex or query.without_regex):
        return at[-limit:], None
    keep, lines = [], []
    for n in at[::-1].tolist():
        line = unescape(blob[int(ends[n - 1]) + 1 if n else 0 : int(ends[n])])
        if query.on_line(line):
            keep.append(n)
            lines.append(line)
            if len(keep) == limit:
                break
    return np.array(keep[::-1], np.int64), lines[::-1]


def seal_file(path: Path) -> None:
    """Write the block for a full journal. The journal is deleted by the store."""
    journal = _Journal(path)
    times, blob = journal.everything()
    if len(times):
        head, parts = build(blob, times)
        target = path.with_name(f"log-{journal.number:010d}.block")
        _Stored.write(target, journal.number, head, parts)


class LogStore:
    def __init__(self, folder: str | Path | None = None):
        self.folder = Path(folder) if folder else _vault.home() / "logs"
        self._lock = threading.RLock()
        self._journals: dict[str, _Journal] = {}
        self._appends = 0
        self._stored: dict[Path, _Stored] = {}
        self._open: OrderedDict[Path, Block] = OrderedDict()  # recently searched
        self._waiting: dict[Path, _Journal] = {}  # full journals that are being made blocks

    def validate_keys(self) -> None:
        """Check existing encrypted headers before accepting writes.

        Reads one complete frame per journal and each block header, not every
        historical line. A crash-truncated first frame was never acknowledged.
        This is a key/access check, not a full disk scrub.
        """
        for path in self.folder.glob("*/*.block"):
            _Stored(path)
        for path in self.folder.glob("*/*.journal"):
            with path.open("rb") as fh:
                header = fh.read(_FRAME.size)
                if len(header) != _FRAME.size:
                    continue
                size, crc = _FRAME.unpack(header)
                if crc != zlib.crc32(header[:4]):
                    raise _vault.DamagedError(f"{path} has an invalid journal header")
                if size > path.stat().st_size - _FRAME.size:
                    continue
                if size > MAX_BEHIND:
                    raise _vault.DamagedError(f"{path} has an oversized journal frame")
                _vault.decrypt(fh.read(size), f"log {int(path.stem.split('-')[1])}")

    # -- taking in ------------------------------------------------------------- #

    def append(self, app: str, lines: Sequence[bytes], times: Sequence[float] | float) -> None:
        """Store lines with their times in seconds."""
        if not lines:
            return
        blob = b"\n".join(lines)
        if blob.count(b"\n") != len(lines) - 1 or any(c in blob for c in (b"\x00", b"\x01", b"\x1d")):  # fmt: skip
            blob = b"\n".join([escape(line[:MAX_LINE]) for line in lines])
        stamps = np.asarray(times, dtype=np.float64) * 1000
        self.append_blob(app, blob + b"\n", np.broadcast_to(stamps.astype(np.int64), len(lines)))

    def append_blob(self, app: str, blob: bytes, times: np.ndarray) -> None:
        with self._lock:
            journal = self._journal(app)
            journal.append(times, blob)
            if journal.lines >= BLOCK_LINES or journal.bytes >= BLOCK_BYTES:
                self._full(app, journal)
            self._appends += 1
            if self._appends % 32 == 0:
                self._not_too_much()

    def _not_too_much(self) -> None:
        """Hundreds of programs with a half-full journal each would fill the memory: the biggest
        ones become blocks earlier."""
        open_ = sum(j.bytes for j in self._journals.values())
        if open_ <= MAX_OPEN:
            return
        for app, journal in sorted(self._journals.items(), key=lambda kv: -kv[1].bytes):
            open_ -= journal.bytes
            self._full(app, journal)
            if open_ <= 0.9 * MAX_OPEN:
                return

    def _full(self, app: str, journal: _Journal) -> None:
        self._waiting[journal.path] = journal
        fresh = journal.path.with_name(f"new-{journal.number + 1:010d}.journal")
        self._journals[app] = _Journal(fresh)

    @staticmethod
    def _old_enough(journal: _Journal) -> bool:
        """A program that says little gets a block once an hour, or at least once a day."""
        age = time.time() - journal.began
        return age > (3_600 if journal.lines >= 5_000 else 86_400)

    def _journal(self, app: str) -> _Journal:
        if app not in self._journals:
            folder = self.folder / _folder_name(app)
            _vault.private_dir(folder)
            if not (folder / "name").exists():
                _vault.write_private(folder / "name", app.encode("utf-8"))
            numbers = [int(p.stem.split("-")[1]) for p in folder.glob("*-*.*") if p.suffix in (".journal", ".block")]  # fmt: skip
            newest = 0
            for path in sorted(folder.glob("new-*.journal")):
                number = int(path.stem.split("-")[1])
                if (folder / f"log-{number:010d}.block").exists():
                    path.unlink()  # the block was finished, only the clean-up was not
                    continue
                newest = number
            for path in sorted(folder.glob("new-*.journal")):
                if int(path.stem.split("-")[1]) < newest:
                    self._waiting[path] = _Journal(path)
            number = newest or max(numbers, default=0) + 1
            self._journals[app] = _Journal(folder / f"new-{number:010d}.journal")
        return self._journals[app]

    def close_journals(self) -> list[tuple[str, int]]:
        """End all journals, so that what is here now stays as it is: (program, number of a piece)."""
        with self._lock:
            for app in self.apps():
                self._journal(app)
            for app, journal in list(self._journals.items()):
                if journal.lines:
                    self._full(app, journal)
            return [
                (app, p.number)
                for app in self.apps()
                for p in reversed(self._pieces(app))
                if isinstance(p, _Stored) or p.lines
            ]

    def piece(self, app: str, number: int) -> Iterator[tuple[bytes, np.ndarray]]:
        """The lines of a piece as they are stored, some megabytes at a time. Nothing when it was
        deleted because of its age."""
        found = next((p for p in self._pieces(app) if p.number == number), None)
        if found is None:
            return
        if isinstance(found, _Stored):
            block = found.block()
            for at in range(0, block.n, 10_000):
                rows = np.arange(at, min(at + 10_000, block.n))
                lines = [escape(x) for x in block.lines(rows)]
                yield b"\n".join(lines) + b"\n", np.asarray(block.times[rows], dtype=np.int64)
        elif found.lines:
            times, blob = found.everything()
            yield blob, times

    def behind(self) -> int:
        """How many bytes wait to be made blocks. They are on disk, and in memory for searching."""
        with self._lock:
            return sum(j.bytes for j in self._waiting.values())

    def seal(self, how: Callable[[Path], None] | None = None, most: int = 1 << 30) -> int:
        """Turn full journals into blocks: the slow part of storing. ``how`` does it for one
        file, for example in another process; the default is :func:`seal_file`, here."""
        how = how or seal_file
        with self._lock:
            for app, journal in list(self._journals.items()):
                if journal.lines and self._old_enough(journal):
                    self._full(app, journal)
        done = 0
        while True:
            with self._lock:
                job = next(iter(self._waiting.items()), None)
            if job is None or done >= most:
                return done
            path, _journal = job
            how(path)
            with self._lock:
                path.unlink(missing_ok=True)
                _vault.sync_directory(path.parent)
                self._waiting.pop(path, None)
            done += 1

    # -- reading --------------------------------------------------------------- #

    def apps(self) -> list[str]:
        found = []
        if self.folder.is_dir():
            for f in sorted(self.folder.iterdir()):
                if f.is_dir():
                    try:
                        found.append((f / "name").read_text(encoding="utf-8"))
                    except OSError:
                        continue
        return found

    def _pieces(self, app: str) -> list[_Stored | _Journal]:
        """Blocks and journals, the newest first."""
        folder = self.folder / _folder_name(app)
        out: dict[int, _Stored | _Journal] = {}
        with self._lock:
            mine = self._journals.get(app)
            held = {j.number: j for p, j in self._waiting.items() if p.parent == folder}
        for path in folder.glob("new-*.journal"):
            number = int(path.stem.split("-")[1])
            if mine is not None and mine.number == number:
                out[number] = mine
            else:
                out[number] = held.get(number) or _Journal(path)
        for path in folder.glob("log-*.block"):
            if path not in self._stored:
                try:
                    self._stored[path] = _Stored(path)
                except FileNotFoundError:
                    continue
            out[self._stored[path].number] = self._stored[path]
        return [out[n] for n in sorted(out, reverse=True)]

    def _block(self, stored: _Stored) -> Block:
        with self._lock:
            block = self._open.pop(stored.path, None) or stored.block()
            self._open[stored.path] = block
            while len(self._open) > 8:
                self._open.popitem(last=False)
        return block

    def search(
        self, query: Query | str = "", app: str | None = None, *, since: float = 0.0,
        until: float = 0.0, limit: int = 100,
    ) -> list[Line]:  # fmt: skip
        """The newest lines that fit, the oldest of them first."""
        query = Query.parse(query) if isinstance(query, str) else query
        found: list[tuple[float, int, str, bytes]] = []
        if app:
            for piece in self._pieces(app):
                for stamps, lines in self._in(piece, query, since, until, limit - len(found)):
                    found += [(t / 1000, piece.number, app, x) for t, x in zip(stamps, lines, strict=True)]  # fmt: skip
                if len(found) >= limit:
                    break
        else:
            # The newest pieces of all programs first. Once there are enough lines, a piece that ends
            # before the oldest of them has nothing to add.
            pieces = [(_ends(p), name, p) for name in self.apps() for p in self._pieces(name)]
            pieces.sort(key=lambda p: -p[0])
            for end, name, piece in pieces:
                if len(found) >= limit and end / 1000 < found[0][0]:
                    break
                fresh = [(t / 1000, piece.number, name, x) for stamps, lines in self._in(piece, query, since, until, limit) for t, x in zip(stamps, lines, strict=True)]  # fmt: skip
                found += fresh
                if fresh and len(found) >= limit:
                    found = sorted(found, key=lambda f: (f[0], f[1]))[-limit:]
        found.sort(key=lambda f: (f[0], f[1]))
        return [Line(t, a, x.decode("utf-8", "replace")) for t, _n, a, x in found[-limit:]]

    def _in(
        self, piece: _Stored | _Journal, query: Query, since: float, until: float, limit: int
    ) -> Iterator[tuple[list[int], list[bytes]]]:
        low, high = int(since * 1000), int(until * 1000) if until else 1 << 62
        if isinstance(piece, _Stored):
            if piece.head["to"] < low or piece.head["from"] > high or not self._may(piece, query):
                return
            block = self._block(piece)
            wanted = np.ones(block.n, bool)
            if piece.head["from"] < low or piece.head["to"] > high:
                wanted = (block.times >= low) & (block.times <= high)
            at = np.flatnonzero(query.on_block(block, wanted))[-limit:]
            if len(at):
                yield block.times[at].tolist(), block.lines(at)
            return
        times, blob = piece.everything()
        at, lines = _fitting(times, blob, query, low, high, limit)
        if lines is None:
            ends = np.flatnonzero(np.frombuffer(blob, np.uint8) == 10)
            lines = [unescape(blob[int(ends[n - 1]) + 1 if n else 0 : int(ends[n])]) for n in at.tolist()]  # fmt: skip
        yield times[at].tolist(), lines

    @staticmethod
    def _may(piece: _Stored, query: Query) -> bool:
        return not query.levels or any(piece.head["levels"][i] for i in query.levels)

    def count(
        self, query: Query | str = "", app: str | None = None, *, since: float = 0.0,
        until: float = 0.0, step: float = 0.0,
    ) -> dict[float, int]:  # fmt: skip
        """How many lines fit; with ``step`` (seconds), per piece of time."""
        query = Query.parse(query) if isinstance(query, str) else query
        out: dict[float, int] = {}
        low, high = int(since * 1000), int(until * 1000) if until else 1 << 62
        for name in [app] if app else self.apps():
            for piece in self._pieces(name):
                if isinstance(piece, _Stored) and self._may(piece, query):
                    if piece.head["to"] < low or piece.head["from"] > high:
                        continue
                    block = self._block(piece)
                    inside = low <= piece.head["from"] and piece.head["to"] <= high
                    if inside:
                        wanted = np.ones(block.n, bool)
                    else:
                        wanted = (block.times >= low) & (block.times <= high)
                    wanted = query.on_block(block, wanted)
                    if not step:
                        out[since] = out.get(since, 0) + int(wanted.sum())
                        continue
                    stamps = block.times[wanted]
                else:
                    if isinstance(piece, _Stored):  # a level that it does not have
                        continue
                    times, blob = piece.everything()
                    stamps = times[_fitting(times, blob, query, low, high, 1 << 60)[0]]
                    if not step:
                        out[since] = out.get(since, 0) + len(stamps)
                        continue
                slots, n = np.unique(((stamps / 1000 - since) // step).astype(np.int64), return_counts=True)  # fmt: skip
                for slot, k in zip(slots.tolist(), n.tolist(), strict=True):
                    out[since + slot * step] = out.get(since + slot * step, 0) + k
        return dict(sorted(out.items())) or ({} if step else {since: 0})

    def sizes(self) -> list[dict]:
        """How many lines each program has, and when it last said something: what ``stats`` says
        without reading a line."""
        rows = []
        for app in self.apps():
            pieces = self._pieces(app)
            n = sum(p.head["n"] if isinstance(p, _Stored) else p.lines for p in pieces)
            rows.append({"app": app, "lines": n, "to": max(map(_ends, pieces), default=0) / 1000})
        return rows

    def stats(self) -> list[dict]:
        rows = []
        for app in self.apps():
            pieces = self._pieces(app)
            blocks = [p for p in pieces if isinstance(p, _Stored)]
            rest = [p for p in pieces if isinstance(p, _Journal)]
            rows.append({
                "app": app,
                "lines": sum(b.head["n"] for b in blocks) + sum(j.lines for j in rest),
                "raw": sum(b.head["raw"] for b in blocks) + sum(j.bytes for j in rest),
                "stored": sum(b.size for b in blocks) + sum(j.good for j in rest),
                "from": min([b.head["from"] for b in blocks] + [int(t[0]) for j in rest for t in j.times[:1]], default=0) / 1000,
                "to": max([b.head["to"] for b in blocks] + [int(t[-1]) for j in rest for t in j.times[-1:]], default=0) / 1000,
                "levels": np.add(
                    count_levels([b.head for b in blocks]),
                    np.sum([np.bincount(levels_of(j.everything()[1])[:-1] or [0], minlength=6) for j in rest if j.lines] or [[0] * 6], axis=0),
                ).tolist(),
            })  # fmt: skip
        return rows

    # -- cleaning up ----------------------------------------------------------- #

    def purge(self, keep_days: float = 0, max_bytes: int = 0) -> int:
        """Delete blocks that are too old, then the oldest until the rest fits."""
        gone, blocks = 0, []
        for app in self.apps():
            for piece in self._pieces(app):
                if isinstance(piece, _Stored):
                    if keep_days and piece.head["to"] / 1000 < time.time() - keep_days * 86_400:
                        gone += self._forget(piece)
                    else:
                        blocks.append(piece)
        total = sum(b.size for b in blocks)
        for piece in sorted(blocks, key=lambda b: b.head["to"]):
            if not max_bytes or total <= max_bytes:
                break
            total -= piece.size
            gone += self._forget(piece)
        return gone

    def _forget(self, piece: _Stored) -> int:
        with self._lock:
            piece.path.unlink(missing_ok=True)
            self._stored.pop(piece.path, None)
            self._open.pop(piece.path, None)
        return 1
