from __future__ import annotations

import asyncio
import urllib.request
from collections.abc import AsyncIterator

from loglens import _net


class AsyncHTTPReader:
    """The lines of a log behind an http(s) address, as they arrive."""

    def __init__(self, url: str):
        self.url = url

    async def __aiter__(self) -> AsyncIterator[str]:
        request = urllib.request.Request(self.url, headers={"User-Agent": "loglens"})
        answer = await asyncio.to_thread(_net.urlopen, request, timeout=60)
        rest = b""
        try:
            while data := await asyncio.to_thread(answer.read1, 1 << 20):
                *lines, rest = (rest + data).split(b"\n")
                for line in lines:
                    yield line.decode("utf-8", errors="replace").rstrip("\r")
            if rest:
                yield rest.decode("utf-8", errors="replace").rstrip("\r")
        finally:
            answer.close()
