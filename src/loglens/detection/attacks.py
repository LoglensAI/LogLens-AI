"""Somebody tries passwords: many refused logins from one address in a short time."""

from __future__ import annotations

import re
from collections import OrderedDict, deque

from loglens.domain.models import LogEntry

MANY, WITHIN = 20, 60.0  # refused logins of one address, in so many seconds

_ADDRESS = re.compile(
    r"(?<![\w.:-])(?:\d{1,3}(?:\.\d{1,3}){3}|(?=[\da-fA-F:]{6,39}(?![\w:]))[\da-fA-F]{1,4}(?::{1,2}[\da-fA-F]{1,4}){3,7})(?![\w-])"
)
_CLIENT = ("ip", "client_ip", "clientip", "client", "remote_addr", "remote_ip", "remoteaddr", "src_ip", "source_ip", "x_forwarded_for", "host_ip", "addr", "address")  # fmt: skip
_REFUSED = re.compile(
    r"\bfailed password\b|\bauthentication failures?\b|\bfailed (?:login|logon|authentication)\b|\binvalid (?:user|password|credentials|login)\b"
    r"|\b(?:login|logon|sign-?in|authentication|password check) (?:has )?(?:failed|refused|rejected|denied)\b"
    r"|\b(?:wrong|bad|incorrect) (?:password|credentials|username or password)\b|\baccess denied for user\b",
    re.IGNORECASE,
)
_LOGIN = re.compile(r"log-?in|log-?on|auth|session|token|sign-?in|password", re.IGNORECASE)
_STATUS = re.compile(r"^[A-Z]{3,7} (\S+) (40[13])$")


def is_refusal(entry: LogEntry) -> bool:
    """Does this line say that a login or a request was refused for who sent it?"""
    request = _STATUS.match(entry.message)
    if request:
        return request[2] == "401" or _LOGIN.search(request[1]) is not None
    return _REFUSED.search(entry.message[:1_000]) is not None


def client_of(entry: LogEntry) -> str:
    """The address it came from, "" if the line has none."""
    low = {str(k).lower().replace(".", "_"): v for k, v in entry.metadata.items()}
    for name in _CLIENT:
        value = low.get(name)
        if isinstance(value, str) and (m := _ADDRESS.search(value)):
            return m[0]
    m = _ADDRESS.search(entry.message[:1_000])
    return m[0] if m else ""


def in_words(n: int, address: str) -> str:
    return f"{n:,} refused logins within a minute from {address}"


ADVICE = "somebody tries passwords, or a program has an old one"


class Refused:
    """Counts them as they come."""

    def __init__(self) -> None:
        self._by: OrderedDict[str, deque[float]] = OrderedDict()

    def add(self, address: str, now: float) -> int:
        """How many of this address in the last minute, once it is too many. 0: it is not."""
        times = self._by.setdefault(address, deque(maxlen=5_000))
        self._by.move_to_end(address)
        if len(self._by) > 5_000:
            self._by.popitem(last=False)
        times.append(now)
        while now - times[0] > WITHIN:
            times.popleft()
        return len(times) if len(times) >= MANY else 0
