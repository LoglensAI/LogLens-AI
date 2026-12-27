"""Tens of thousands of log lines in one small block that can be searched without unpacking it.

Lines of one program repeat their words and differ in their numbers. A block holds each text
once (a *template*: the line with a mark in place of every run of digits) and the numbers as
columns, which compress far better than text: real logs take about a thirtieth of their size.

A search first looks at the templates. "connection refused" is answered from them alone. For
"blk_4711" only the number column of the templates with "blk_" is read and compared as numbers.
Nothing is lost: a block gives back the same bytes it was made of.
"""

from __future__ import annotations

import json
import lzma
import re
import struct
import zlib
from collections.abc import Callable, Sequence
from itertools import islice

import numpy as np

MARK = b"\x01"  # stands for a run of digits
_CONTROL = re.compile(rb"[\x00\x01\x1d\n]")
DIGITS = re.compile(rb"[0-9]+")
_FILTERS = [{"id": lzma.FILTER_LZMA2, "preset": 4, "dict_size": 1 << 23}]
_TRY = 1 << 15
_POW = 10 ** np.arange(19, dtype=np.int64)
_OWN_PART = 2_000  # a template with this many lines gets a part of its own
_MISC = 32  # templates with fewer lines are kept as text

_LEVEL = re.compile(
    rb"(?i)(?<![a-z])(?:(fatal|critical|crit|emerg(?:ency)?|panic|alert)|(error|err|severe|failure|fail(?=:\s))|"
    rb"(warn(?:ing)?)|(info|notice)|(debug|trace|fine|dbug|trce))(?![a-z])"
)
_KLOG = re.compile(rb"^([IWEF])\x01 \x01:\x01:\x01")  # the parts of Kubernetes itself
_KLOG_LEVELS = {b"F": 1, b"E": 2, b"W": 3, b"I": 4}
LEVELS = ("", "fatal", "error", "warn", "info", "debug")


def level_of(line: bytes) -> int:
    """Index in LEVELS of the first level word near the start of a line or template."""
    begin = DIGITS.sub(MARK, line[:400])[:160]
    if k := _KLOG.match(begin):
        return _KLOG_LEVELS[k[1]]
    m = _LEVEL.search(begin)
    return m.lastindex or 0 if m else 0


def levels_of(blob: bytes) -> list[int]:
    """``level_of`` for every line of a journal; most lines have a form that was seen before."""
    known: dict[bytes, int] = {}
    out = []
    for shape in DIGITS.sub(MARK, blob).split(b"\n"):
        level = known.get(shape)
        if level is None:
            level = known[shape] = level_of(shape)
        out.append(level)
    return out


def pack(data: bytes) -> bytes:
    if len(data) < 64:
        return b"0" + data
    # The compressor takes ten times this size as memory, and more than the data helps nothing.
    window = {**_FILTERS[0], "dict_size": min(max(len(data), 1 << 16), 1 << 23)}
    if len(data) > 4 * _TRY and _is_random(data):
        return b"z" + zlib.compress(data, 6)
    small = lzma.compress(data, format=lzma.FORMAT_RAW, filters=[window])
    return b"x" + small if len(small) < len(data) else b"0" + data


def _is_random(data: bytes) -> bool:
    """Keys, tokens and the like: no effort makes them much smaller, and trying takes ten times as
    long, in which nobody looks at new lines."""
    middle = len(data) // 2
    parts = data[:_TRY] + data[middle : middle + _TRY]
    return len(zlib.compress(parts, 1)) > (0.35 if len(data) > 2 << 20 else 0.6) * len(parts)


def unpack(data: bytes) -> bytes:
    if data[:1] == b"0":
        return data[1:]
    if data[:1] == b"z":
        return zlib.decompress(data[1:])
    return lzma.decompress(data[1:], format=lzma.FORMAT_RAW, filters=_FILTERS)


# Line breaks and the few bytes used above, inside of one record.
def escape(line: bytes) -> bytes:
    if _CONTROL.search(line) is None:
        return line
    for raw, safe in ((b"\x1d", b"\x1d0"), (b"\n", b"\x1d1"), (b"\x00", b"\x1d2"), (b"\x01", b"\x1d3")):  # fmt: skip
        line = line.replace(raw, safe)
    return line


def unescape(line: bytes) -> bytes:
    if b"\x1d" not in line:
        return line
    for raw, safe in ((b"\x01", b"\x1d3"), (b"\x00", b"\x1d2"), (b"\n", b"\x1d1"), (b"\x1d", b"\x1d0")):  # fmt: skip
        line = line.replace(safe, raw)
    return line


# --------------------------------------------------------------------------- #
# Columns of numbers
# --------------------------------------------------------------------------- #


def _planes(a: np.ndarray) -> bytes:
    """All lowest bytes, then all second bytes ...: neighbours that look alike."""
    return a.view(np.uint8).reshape(-1, a.itemsize).T.tobytes()


def _from_planes(data: bytes, n: int, kind: str) -> np.ndarray:
    size = np.dtype(kind).itemsize
    return np.frombuffer(data, np.uint8).reshape(size, n).T.copy().view(kind).ravel()


def _narrow(a: np.ndarray) -> np.ndarray:
    top = int(a.max(initial=0))
    for kind in ("<u1", "<u2", "<u4"):
        if top <= np.iinfo(kind).max:
            return a.astype(kind)
    return a.astype("<u8")


def _put(values: np.ndarray) -> tuple[str, bytes]:
    """The shorter of the numbers and of their differences."""
    steps = np.diff(values, prepend=values[:1])
    steps = (steps << 1) ^ (steps >> 63)  # small numbers for small steps in either direction
    first = struct.pack("<q", int(values[0])) if len(values) else b""
    plain, delta = _narrow(values), _narrow(steps)
    part = slice(0, 4096)
    a = len(zlib.compress(_planes(plain[part]), 1))
    b = len(zlib.compress(_planes(delta[part]), 1))
    if b < a:
        return "d" + delta.dtype.str[1:], first + _planes(delta)
    return "p" + plain.dtype.str[1:], _planes(plain)


def _get(how: str, data: bytes, n: int) -> np.ndarray:
    if how[0] == "p":
        return _from_planes(data, n, "<" + how[1:]).astype(np.int64)
    steps = _from_planes(data[8:], n, "<" + how[1:]).astype(np.uint64)
    signed = (steps >> np.uint64(1)).astype(np.int64) ^ -(steps & np.uint64(1)).astype(np.int64)
    signed[0] = struct.unpack("<q", data[:8])[0]
    return np.cumsum(signed)


# --------------------------------------------------------------------------- #
# Writing
# --------------------------------------------------------------------------- #


def build(blob: bytes, times: np.ndarray) -> tuple[dict, list[bytes]]:
    """``blob``: escaped lines, each ending with a line break; ``times``: milliseconds."""
    raw = np.frombuffer(blob, np.uint8)
    digit = (raw >= 48) & (raw <= 57)
    edge = np.diff(digit.view(np.int8), prepend=0, append=0)
    start, stop = np.flatnonzero(edge == 1), np.flatnonzero(edge == -1)
    length = stop - start
    keep = ~digit
    keep[start] = True
    text = raw.copy()
    text[start] = MARK[0]
    shapes = text[keep].tobytes().split(b"\n")
    shapes.pop()
    ids: dict[bytes, int] = {}
    order = np.fromiter((ids.setdefault(s, len(ids)) for s in shapes), np.int64, len(shapes))
    n = len(shapes)
    if n != len(times):
        raise ValueError("every line needs a time")

    del shapes, text, keep, digit, edge
    value = _values(raw, start, stop)
    zero = (raw[start] == 48) & (length > 1) if len(start) else np.zeros(0, bool)

    line_end = np.flatnonzero(raw == 10)
    first_run = np.searchsorted(start, np.concatenate([[0], line_end[:-1] + 1]))

    rows_of = np.argsort(order, kind="stable")
    count = np.bincount(order, minlength=len(ids))
    begin = _offsets(count)
    parts: list[bytes] = []
    cols: list[list] = []
    shared: list[bytes] = []
    shared_at = 0
    misc: list[bytes] = []
    for t, shape in enumerate(ids):
        k = shape.count(MARK)
        rows = rows_of[begin[t] : begin[t] + count[t]]
        if not k:
            cols.append([0, []])
            continue
        at = first_run[rows][:, None] + np.arange(k)
        if count[t] < _MISC:
            misc += [blob[a:b] for a, b in zip(start[at].flat, stop[at].flat, strict=True)]
            cols.append([-1, []])
            continue
        mine, spec = [], []
        for c in range(k):
            j = at[:, c]
            width = length[j]
            low, high = int(width.min()), int(width.max())
            if high > 18 or (low != high and zero[j].any()):
                data = b"\n".join([blob[a:b] for a, b in zip(start[j], stop[j], strict=True)])
                spec.append(["t", len(data)])
            else:
                how, data = _put(value[j])
                # Always the same number of digits: zeros in front have to come back.
                spec.append([how, len(data), low] if low == high else [how, len(data)])
            mine.append(data)
        joined = b"".join(mine)
        if count[t] >= _OWN_PART:
            parts.append(pack(joined))
            cols.append([len(parts) + 4, spec])
        else:
            cols.append([-2, spec, shared_at])
            shared.append(joined)
            shared_at += len(joined)
    stamp_how, stamps = _put(np.asarray(times, np.int64))
    head = {
        "n": n, "from": int(times.min()) if n else 0, "to": int(times.max()) if n else 0,
        "raw": len(blob), "times": stamp_how, "width": 1 if len(ids) < 256 else 2 if len(ids) < 65536 else 4,
        "levels": np.bincount([level_of(s) for s in ids], weights=count, minlength=6).astype(int).tolist() if ids else [0] * 6,
    }  # fmt: skip
    table = json.dumps([count.tolist(), cols], separators=(",", ":")).encode()
    fixed = [
        pack(b"\n".join(ids)), pack(table), pack(_planes(order.astype(f"<u{head['width']}"))),
        pack(stamps), pack(b"\n".join(misc) + b"\x00" + b"".join(shared)),
    ]  # fmt: skip
    return head, fixed + parts


def _values(raw: np.ndarray, start: np.ndarray, stop: np.ndarray) -> np.ndarray:
    """The value of every run of digits that fits a number. In portions, to need little memory."""
    value = np.zeros(len(start), np.int64)
    for at in range(0, len(start), 65_536):
        a, b = start[at : at + 65_536], stop[at : at + 65_536]
        length = b - a
        first = _offsets(length)
        left = np.repeat(first + length, length) - np.arange(length.sum()) - 1
        where = np.repeat(b, length) - left - 1
        weight = np.where(left < 19, _POW[np.minimum(left, 18)], 0)
        value[at : at + 65_536] = np.add.reduceat((raw[where].astype(np.int64) - 48) * weight, first)  # fmt: skip
    return value


def _offsets(length: np.ndarray) -> np.ndarray:
    return np.concatenate([[0], np.cumsum(length)[:-1]]).astype(np.int64) if len(length) else length


# --------------------------------------------------------------------------- #
# Reading
# --------------------------------------------------------------------------- #


class Block:
    """A block whose parts are read when they are needed. ``part(i)`` gives part i, packed."""

    def __init__(self, head: dict, part: Callable[[int], bytes]):
        self.head, self.n = head, head["n"]
        self._part = part
        self._cache: dict[int, bytes] = {}
        self.shapes = self._raw(0).split(b"\n") if self.n else []
        self.count, self.cols = json.loads(self._raw(1))
        self._order: np.ndarray | None = None
        self._rows: list[np.ndarray] | None = None
        self._misc: dict[int, list[tuple[bytes, ...]]] | None = None
        self._few: tuple[np.ndarray, list[bytes]] | None = None

    def _raw(self, i: int) -> bytes:
        if i not in self._cache:
            self._cache[i] = unpack(self._part(i))
        return self._cache[i]

    @property
    def levels(self) -> np.ndarray:
        """Level of every template, as an index in LEVELS."""
        return np.array([level_of(s) for s in self.shapes], dtype=np.int8)

    @property
    def order(self) -> np.ndarray:
        if self._order is None:
            self._order = _from_planes(self._raw(2), self.n, f"<u{self.head['width']}").astype(
                np.int64
            )
        return self._order

    @property
    def times(self) -> np.ndarray:
        return _get(self.head["times"], self._raw(3), self.n)

    def rows(self, t: int) -> np.ndarray:
        """Line numbers of template t."""
        if self._rows is None:
            at = np.argsort(self.order, kind="stable")
            self._rows = np.split(at, np.cumsum(self.count)[:-1])
        return self._rows[t]

    def _column(self, t: int, c: int) -> tuple[str, np.ndarray | list[bytes], int]:
        """('n', numbers, digits or 0) or ('t', texts, 0)."""
        where, spec = self.cols[t][0], self.cols[t][1]
        if where == -1:
            return "t", [row[c] for row in self._few_rows()[t]], 0
        at = sum(s[1] for s in spec[:c])
        if where == -2:
            data, at = self._raw(4), at + self.cols[t][2]
            at += data.index(b"\x00") + 1
        else:
            data = self._raw(where)
        how, size = spec[c][0], spec[c][1]
        piece = data[at : at + size]
        if how == "t":
            return "t", piece.split(b"\n"), 0
        return "n", _get(how, piece, self.count[t]), spec[c][2] if len(spec[c]) > 2 else 0

    def _few_rows(self) -> dict[int, list[tuple[bytes, ...]]]:
        if self._misc is None:
            texts = iter(self._raw(4).partition(b"\x00")[0].split(b"\n"))
            self._misc = {
                t: [tuple(islice(texts, k)) for _ in range(self.count[t])]
                for t, shape in enumerate(self.shapes)
                if self.cols[t][0] == -1
                for k in (shape.count(MARK),)
            }
        return self._misc

    def _few_lines(self) -> tuple[np.ndarray, list[bytes]]:
        """Lines of the templates with few lines: comparing these one by one is quicker."""
        if self._few is None:
            at, lines = [], []
            for t, rows in self._few_rows().items():
                form = b"%s".join(p.replace(b"%", b"%%") for p in self.shapes[t].split(MARK))
                lines += [form % row for row in rows]
                at.append(self.rows(t))
            self._few = (np.concatenate(at) if at else np.zeros(0, np.int64)), lines
        return self._few

    def lines(self, picked: np.ndarray) -> list[bytes]:
        """The original lines with these numbers."""
        out: list[bytes] = [b""] * len(picked)
        of = self.order[picked]
        for t in np.unique(of):
            places = np.flatnonzero(of == t)
            pieces = self.shapes[t].split(MARK)
            if len(pieces) == 1:
                for p in places:
                    out[p] = pieces[0]
                continue
            inner = np.searchsorted(self.rows(t), picked[places])
            columns = [self._texts(t, c, inner) for c in range(len(pieces) - 1)]
            form = b"%s".join(p.replace(b"%", b"%%") for p in pieces)
            for p, row in zip(places, zip(*columns, strict=True), strict=True):
                out[p] = form % row
        return [unescape(line) for line in out]

    def _texts(self, t: int, c: int, rows: np.ndarray) -> list[bytes]:
        kind, values, digits = self._column(t, c)
        if kind == "t":
            return [values[r] for r in rows]
        form = b"%%0%dd" % digits if digits else b"%d"
        return [form % v for v in values[rows].tolist()]

    # -- searching ------------------------------------------------------------- #

    def find(self, needle: bytes, ignore_case: bool = False) -> np.ndarray:
        """Which lines contain ``needle``, as a mask."""
        needle = escape(needle)
        hit = np.zeros(self.n, bool)
        words = DIGITS.split(needle)
        numbers = DIGITS.findall(needle)
        if ignore_case:
            words = [w.lower() for w in words]
        everything = self._raw(0).lower() if ignore_case else self._raw(0)
        if not all(w in everything for w in words):
            return hit
        whole = []
        for t, shape in enumerate(self.shapes):
            text = shape.lower() if ignore_case else shape
            if not numbers:
                if needle and words[0] in text:
                    whole.append(t)
                continue
            if self.cols[t][0] == -1:
                continue  # below
            pieces = text.split(MARK)
            mask = None
            for at in range(len(pieces) - len(numbers)):
                if not (pieces[at].endswith(words[0]) and pieces[at + len(numbers)].startswith(words[-1])):  # fmt: skip
                    continue
                if any(pieces[at + i] != words[i] for i in range(1, len(numbers))):
                    continue
                fits = np.ones(self.count[t], bool)
                for i, digits in enumerate(numbers):
                    # At its ends the needle may begin or stop in the middle of a number.
                    open_left = i == 0 and not words[0]
                    open_right = i == len(numbers) - 1 and not words[-1]
                    fits &= self._equals(t, at + i, digits, open_left, open_right)
                    if not fits.any():
                        break
                mask = fits if mask is None else mask | fits
            if mask is not None and mask.any():
                hit[self.rows(t)[mask]] = True
        if numbers and all(d in self._raw(4) for d in numbers):
            at, lines = self._few_lines()
            if ignore_case:
                needle = needle.lower()
                lines = [line.lower() for line in lines]
            hit[at[np.fromiter((needle in x for x in lines), bool, len(lines))]] = True
        if whole:
            wanted = np.zeros(len(self.shapes), bool)
            wanted[whole] = True
            hit |= wanted[self.order]
        return hit

    def _equals(self, t: int, c: int, digits: bytes, left: bool, right: bool) -> np.ndarray:
        kind, values, fixed = self._column(t, c)
        if kind == "t":
            if left and right:
                return np.array([digits in v for v in values])
            if left:
                return np.array([v.endswith(digits) for v in values])
            if right:
                return np.array([v.startswith(digits) for v in values])
            return np.array([v == digits for v in values])
        assert isinstance(values, np.ndarray)
        size = len(digits)
        if size > 18 or (fixed and size > fixed):
            return np.zeros(len(values), bool)
        number = int(digits)
        length = (
            np.full(len(values), fixed)
            if fixed
            else np.maximum(np.searchsorted(_POW, values, side="right"), 1)
        )
        if not left and not right:
            return (values == number) & (length == size)
        hit = np.zeros(len(values), bool)
        for drop in range(int(length.max()) - size + 1) if right else (0,):
            same = values // _POW[drop] % _POW[size] == number if size < 19 else values == number
            hit |= same & (length - drop == size if not left else length - drop >= size)
        return hit


def count_levels(heads: Sequence[dict]) -> list[int]:
    return np.sum([h["levels"] for h in heads], axis=0).tolist() if heads else [0] * len(LEVELS)
