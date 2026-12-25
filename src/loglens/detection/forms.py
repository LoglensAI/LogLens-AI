"""The form of a line: the line with every digit as 0, and with every long hex number (a trace id,
a uuid) as zeros of the same length.

Logs repeat themselves. 200,000 lines of a cluster have 600 forms, 170,000 lines of a web shop
with trace ids have a few thousand. Lines of one form have the same template and level, and their
parts stand at the same places. So the work is done once for a form and not for every line.
"""

from __future__ import annotations

import re

DIGITS = bytes.maketrans(b"123456789", b"000000000")
_HEX = bytes(48 if c in b"0123456789abcdefABCDEF" else 32 for c in range(256))
_TWELVE = b"0" * 12
_IDS_TEXT = re.compile(
    r"(?<![0-9A-Za-z_])[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}(?![0-9A-Za-z_])|(?<![0-9A-Za-z_])[0-9a-fA-F]{12,}(?![0-9A-Za-z_])"
)
# Some numbers say how bad a line is: "level":50, "status":502, status=502, "GET /" 502.
_SAYS = (b"evel", b"everity", b"tatus", b"lvl", b"riority", b"esponse_code", b"EVEL", b"EVERITY", b"TATUS")  # fmt: skip
_ITS_NUMBER = re.compile(rb'(?:_?[cC]ode|_CODE)?(?:\\{0,3}"\s{0,9}:\s{0,9}\\{0,3}"?|="?)(\d{1,9})')
_ANSWERED = re.compile(rb'" ([1-5]\d\d) ')  # "GET / HTTP/1.1" 502 157
_KEPT = bytes.maketrans(b"0123456789", bytes(range(16, 26)))
_WORD = frozenset(b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_")
_UUID = b"00000000-0000-0000-0000-000000000000"


def _zeros_text(m: re.Match[str]) -> str:
    return _UUID.decode() if "-" in m[0] else "0" * len(m[0])


def without_ids(blob: bytes) -> bytes:
    """Long hex numbers as zeros. The length of every line stays the same."""
    kinds = blob.translate(_HEX)
    at = kinds.find(_TWELVE)
    if at < 0:
        return blob
    out, n = bytearray(blob), len(blob)
    while at >= 0:
        end = kinds.find(b" ", at + 12)
        end = n if end < 0 else end
        if (at == 0 or blob[at - 1] not in _WORD) and (end == n or blob[end] not in _WORD):
            begin = at - 24
            if end - at == 12 and begin >= 0 and _shape_of(kinds, blob, begin, at):
                out[begin:end] = _UUID
            else:
                out[at:end] = b"0" * (end - at)
        at = kinds.find(_TWELVE, end)
    return bytes(out)


def _shape_of(kinds: bytes, blob: bytes, begin: int, end: int) -> bool:
    """Is this the first part of a uuid, up to its last twelve digits?"""
    if begin and blob[begin - 1] in _WORD:
        return False
    return kinds[begin:end] == b"00000000 0000 0000 0000 " and all(
        blob[begin + i] == 45 for i in (8, 13, 18, 23)
    )


def without_ids_text(text: str) -> str:
    if text.isascii():
        return without_ids(text.encode()).decode()
    return _IDS_TEXT.sub(_zeros_text, text)


def numbers_that_matter(blob: bytes) -> list[tuple[int, int]]:
    if b'"' not in blob and b"=" not in blob:
        return []
    out = [m.span(1) for m in _ANSWERED.finditer(blob)]
    for word in _SAYS:
        at = blob.find(word)
        while at >= 0:
            at += len(word)
            if m := _ITS_NUMBER.match(blob, at):
                out.append(m.span(1))
            at = blob.find(word, at)
    return out


_AS_LETTERS = bytes.maketrans(b"0123456789", b"ghijklmnop")


def with_levels_as_letters(blob: bytes) -> bytes:
    """For those who take all digits out: "level":50 stays another line than "level":30."""
    if not (places := numbers_that_matter(blob)):
        return blob
    out = bytearray(blob)
    for a, b in places:
        out[a:b] = blob[a:b].translate(_AS_LETTERS)
    return bytes(out)


def zeros(blob: bytes) -> bytes:
    """Digits as 0. The ones that have a meaning stay apart from each other."""
    out = blob.translate(DIGITS)
    if places := numbers_that_matter(blob):
        marked = bytearray(out)
        for a, b in places:
            marked[a:b] = blob[a:b].translate(_KEPT)
        out = bytes(marked)
    return out


def form(line: bytes) -> bytes:
    return zeros(without_ids(line))
