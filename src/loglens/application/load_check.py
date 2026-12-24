"""`loglens load`: how much an application takes before it gets slow or fails.

A number of users ask for the same address, each the next time as soon as it has its answer.
Standard library only. For your own applications: an address that is not on this computer or in
a private network has to be allowed by the person first.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import socket
import ssl
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from loglens import _policy, _vault
from loglens._version import __version__
from loglens.domain.errors import LogLensError

Json = dict[str, Any]
MAX_USERS = 2_000
MAX_ANSWER = 32 << 20


class LoadError(LogLensError):
    pass


def is_near(address: str) -> bool:
    """On this computer or in a private network."""
    host = urlsplit(address).hostname or ""
    try:
        found = {i[4][0] for i in socket.getaddrinfo(host, None)}
    except (OSError, UnicodeError):
        raise LoadError(f"The name {host!r} was not found.") from None
    return all(
        (ip := ipaddress.ip_address(str(a).split("%")[0])).is_loopback or ip.is_private
        for a in found
    )


@dataclass
class Plan:
    address: str
    users: int = 10
    seconds: float = 10.0
    method: str = "GET"
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    timeout: float = 10.0

    def __post_init__(self) -> None:
        parts = urlsplit(self.address)
        try:
            port = parts.port
        except ValueError:
            port = -1
        if parts.scheme not in ("http", "https") or not parts.hostname or port == -1:
            raise LoadError(f"{self.address!r} is not a web address such as http://localhost:8000/")
        if not 1 <= self.users <= MAX_USERS:
            raise LoadError(f"The number of users must be from 1 to {MAX_USERS}.")
        if not self.method.isalpha():
            raise LoadError(f"{self.method!r} is not a method such as GET or POST.")
        for k, v in self.headers.items():
            if any(c in k + v for c in "\r\n\0") or not k.strip() or ":" in k:
                raise LoadError(f"The header {k!r} is not valid.")
        _policy.check_url(self.address)
        self.host, self.tls = parts.hostname, parts.scheme == "https"
        self.port = port or (443 if self.tls else 80)
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        path = "".join(c if 32 < ord(c) < 127 else "".join(f"%{b:02X}" for b in c.encode()) for c in path)  # fmt: skip
        headers = {"Host": parts.netloc.rpartition("@")[2], "User-Agent": f"loglens-load/{__version__}",
                   "Accept": "*/*", **self.headers}  # fmt: skip
        if self.body or self.method.upper() in ("POST", "PUT", "PATCH"):
            headers["Content-Length"] = str(len(self.body))
        head = "".join(f"{k}: {v}\r\n" for k, v in headers.items())
        self.request = f"{self.method.upper()} {path} HTTP/1.1\r\n{head}\r\n".encode("utf-8", "replace") + self.body  # fmt: skip


@dataclass
class Result:
    seconds: float = 0.0
    times: list[float] = field(default_factory=list)  # milliseconds of the good answers
    codes: Counter = field(default_factory=Counter)
    problems: Counter = field(default_factory=Counter)
    received: int = 0

    @property
    def requests(self) -> int:
        return sum(self.codes.values()) + sum(self.problems.values())

    @property
    def failed(self) -> int:
        return sum(n for c, n in self.codes.items() if c >= 500 or c == 429) + sum(self.problems.values())  # fmt: skip

    def as_dict(self) -> Json:
        times = sorted(self.times)

        def at(share: float) -> float:
            return round(times[min(len(times) - 1, int(len(times) * share))], 1) if times else 0.0

        return {
            "requests": self.requests, "failed": self.failed,
            "failed_share": round(self.failed / self.requests, 5) if self.requests else 0.0,
            "per_second": round(self.requests / self.seconds, 1) if self.seconds else 0.0,
            "p50": at(0.5), "p90": at(0.9), "p95": at(0.95), "p99": at(0.99), "max": at(1),
            "codes": {str(k): v for k, v in sorted(self.codes.items())},
            "problems": dict(self.problems.most_common(5)),
            "received": self.received, "seconds": round(self.seconds, 1),
        }  # fmt: skip


class _Closed(Exception):
    pass


async def _answer(reader: asyncio.StreamReader, head_only: bool) -> tuple[int, int, bool]:
    """(code, bytes, whether the connection can be used again)."""
    while True:
        line = await reader.readline()
        if not line:
            raise _Closed
        parts = line.split(None, 2)
        if len(parts) < 2 or not parts[0].startswith(b"HTTP/") or not parts[1].isdigit():
            raise ValueError("this is not a web server")
        code, headers = int(parts[1]), {}
        while (line := await reader.readline()) not in (b"\r\n", b"\n", b""):
            name, _, value = line.partition(b":")
            headers[name.strip().lower()] = value.strip().lower()
        if code >= 200:
            break
    again = headers.get(b"connection") != b"close" and parts[0] != b"HTTP/1.0"
    if head_only or code in (204, 304):
        return code, 0, again
    if headers.get(b"transfer-encoding", b"").endswith(b"chunked"):
        size = 0
        while n := int((await reader.readline()).split(b";")[0] or b"0", 16):
            if n < 0 or n > MAX_ANSWER:
                raise ValueError("the answer is too large")
            await reader.readexactly(n + 2)
            size += n
        while (await reader.readline()) not in (b"\r\n", b"\n", b""):
            pass
        return code, size, again
    if b"content-length" in headers:
        left = size = int(headers[b"content-length"])
        while left > 0:
            data = await reader.read(min(left, 1 << 16))
            if not data:
                raise _Closed
            left -= len(data)
        return code, size, again
    size = 0
    while data := await reader.read(1 << 16):
        size += len(data)
    return code, size, False


def _said(exc: BaseException) -> str:
    if isinstance(exc, (TimeoutError, asyncio.TimeoutError)):
        return "no answer in time"
    if isinstance(exc, ConnectionRefusedError) or "Connect call failed" in str(exc):
        return "connection refused"
    if isinstance(exc, (_Closed, asyncio.IncompleteReadError, ConnectionError)):
        return "connection closed before the answer"
    if isinstance(exc, ssl.SSLError):
        return f"certificate: {getattr(exc, 'verify_message', '') or exc.reason or 'not valid'}"
    if isinstance(exc, OSError) and exc.errno == 24:
        return "this computer allows no more connections (ulimit -n)"
    return (str(exc) or type(exc).__name__)[:120]


async def _user(plan: Plan, end: float, take: Callable[[int, float, int, str], None]) -> None:
    context = ssl.create_default_context() if plan.tls else None
    reader, writer = None, None
    fresh = True
    while time.perf_counter() < end:
        began = time.perf_counter()

        async def once() -> tuple[int, int, bool]:
            nonlocal reader, writer, fresh
            if writer is None:
                fresh = True
                reader, writer = await asyncio.open_connection(plan.host, plan.port, ssl=context, limit=1 << 18)  # fmt: skip
            assert reader is not None
            writer.write(plan.request)
            await writer.drain()
            return await _answer(reader, plan.method.upper() == "HEAD")

        try:
            code, size, again = await asyncio.wait_for(once(), plan.timeout)
            take(code, (time.perf_counter() - began) * 1000, size, "")
            fresh = False
        except (OSError, ValueError, EOFError, _Closed, asyncio.TimeoutError, asyncio.LimitOverrunError) as exc:  # fmt: skip
            again = False
            # A server may close a connection that waits; only a new one that fails is a problem.
            if fresh or not isinstance(exc, (_Closed, ConnectionError)):
                take(0, 0.0, 0, _said(exc))
                await asyncio.sleep(0.05)
        if not again and writer is not None:
            writer.close()
            reader = writer = None
    if writer is not None:
        writer.close()


async def _run(plan: Plan, tell: Callable[[Json], None] | None) -> Result:
    whole, part = Result(), Result()
    began = time.perf_counter()

    def take(code: int, ms: float, size: int, problem: str) -> None:
        for r in (whole, part):
            if problem:
                r.problems[problem] += 1
            else:
                r.codes[code] += 1
                r.received += size
                if code < 500:
                    r.times.append(ms)

    users = [asyncio.ensure_future(_user(plan, began + plan.seconds, take)) for _ in range(plan.users)]  # fmt: skip
    try:
        last = began
        while (pending := [u for u in users if not u.done()]) and (now := time.perf_counter()):
            await asyncio.wait(pending, timeout=max(0.02, min(1.0, began + plan.seconds - now)))
            now = time.perf_counter()
            if tell is not None and now - last >= 0.95:
                part.seconds, last = now - last, now
                tell({"type": "second", "at": round(now - began, 1), "users": plan.users, **part.as_dict()})  # fmt: skip
                part.__init__()  # type: ignore[misc]
            if now > began + plan.seconds + plan.timeout + 1:
                break
    finally:
        for u in users:
            u.cancel()
        await asyncio.gather(*users, return_exceptions=True)
    whole.seconds = min(time.perf_counter() - began, max(plan.seconds, 0.001) + plan.timeout)
    return whole


def run(plan: Plan, tell: Callable[[Json], None] | None = None) -> Json:
    return asyncio.run(_run(plan, tell)).as_dict() | {"users": plan.users}


def find_limit(
    plan: Plan,
    *,
    max_p95: float,
    max_failed: float,
    most: int = 512,
    tell: Callable[[Json], None] | None = None,
) -> Json:
    """Twice as many users each time, until it gets too slow, fails, or does no more per second."""
    stages: list[Json] = []
    users, why = 1, ""
    while users <= most:
        stage = run(Plan(plan.address, users, plan.seconds, plan.method, plan.headers, plan.body, plan.timeout), tell)  # fmt: skip
        stage["ok"] = True
        stages.append(stage)
        before = stages[-2] if len(stages) > 1 else None
        if stage["failed_share"] > max_failed:
            stage["ok"], why = False, f"with {users} users, {stage['failed_share']:.1%} of the requests failed"  # fmt: skip
        elif stage["p95"] > max_p95:
            stage["ok"], why = False, f"with {users} users, one of twenty waited over {stage['p95']:.0f} ms"  # fmt: skip
        elif before and users >= 8 and stage["per_second"] < 1.05 * before["per_second"]:
            why = f"more than {before['users']} users only wait longer; it does not answer more per second"  # fmt: skip
        if tell is not None:
            tell({"type": "stage", **stage})
        if why:
            break
        if users >= most:
            break
        users = min(2 * users, most)
    good = [s for s in stages if s["ok"]]
    best = max(good, key=lambda s: s["per_second"]) if good else None
    return {
        "stages": stages,
        "best": best,
        "why": why or f"{stages[-1]['users']} users were the most that were tried",
    }


# -- the run before --


def _file() -> Any:
    return _vault.home() / "cache" / "load.json"


def _key(plan: Plan) -> str:
    parts = urlsplit(plan.address)
    return f"{plan.method.upper()} {parts.scheme}://{plan.host}:{plan.port}{parts.path} {plan.users}"  # fmt: skip


def before(plan: Plan) -> Json | None:
    try:
        kept = json.loads(_vault.load(_file(), "load checks"))
        return kept.get(_key(plan))
    except (OSError, ValueError, AttributeError, _vault.VaultError):
        return None


def keep(plan: Plan, result: Json) -> None:
    try:
        try:
            kept = json.loads(_vault.load(_file(), "load checks"))
        except (OSError, ValueError, _vault.VaultError):
            kept = {}
        kept = {k: v for k, v in kept.items() if k != _key(plan)} if isinstance(kept, dict) else {}
        kept[_key(plan)] = {**{k: result[k] for k in ("per_second", "p50", "p95", "failed_share")}, "time": time.time()}  # fmt: skip
        _vault.private_dir(_file().parent)
        _vault.save(_file(), json.dumps(dict(list(kept.items())[-200:])).encode(), "load checks")
    except (OSError, _vault.VaultError):
        pass  # the check itself was done
