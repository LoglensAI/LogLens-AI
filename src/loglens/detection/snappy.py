"""Unpacks Snappy, in which Promtail, Alloy and Prometheus send. It is forty lines of Python, so
no compiled package is needed for it."""

from __future__ import annotations


def unpack(data: bytes, limit: int) -> bytes:
    """Raises ValueError for damaged data and for more than ``limit`` bytes."""
    size = shift = at = 0
    while True:
        if at >= len(data) or shift > 28:
            raise ValueError("damaged compression")
        byte = data[at]
        at += 1
        size |= (byte & 127) << shift
        shift += 7
        if byte < 128:
            break
    if size > limit:
        raise ValueError("too large")
    out, end = bytearray(), len(data)
    while at < end:
        tag = data[at]
        at += 1
        kind, n = tag & 3, tag >> 2
        if kind == 0:  # the next n bytes as they are
            if n >= 60:
                more = n - 59
                n = int.from_bytes(data[at : at + more], "little")
                at += more
            n += 1
            if at + n > end or len(out) + n > size:
                raise ValueError("damaged compression")
            out += data[at : at + n]
            at += n
            continue
        if kind == 1:  # n bytes that came before, so many places back
            n, back = (n & 7) + 4, (tag >> 5) << 8 | int.from_bytes(data[at : at + 1], "little")
            at += 1
        else:
            wide = 2 if kind == 2 else 4
            n, back = n + 1, int.from_bytes(data[at : at + wide], "little")
            at += wide
        start = len(out) - back
        if at > end or back == 0 or start < 0 or len(out) + n > size:
            raise ValueError("damaged compression")
        if back >= n:
            out += out[start : start + n]
        else:  # it repeats itself
            out += (bytes(out[start:]) * (n // back + 1))[:n]
    if len(out) != size:
        raise ValueError("damaged compression")
    return bytes(out)
