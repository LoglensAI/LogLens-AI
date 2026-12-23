from collections.abc import AsyncIterator

import aiohttp

from loglens import _policy


class AsyncHTTPReader:
    def __init__(self, url: str):
        self.url = url

    async def __aiter__(self) -> AsyncIterator[str]:
        _policy.check_url(self.url)
        # With a list of allowed addresses, a redirect must not lead somewhere else.
        follow = _policy.load().network_allow is None
        async with aiohttp.ClientSession() as session:
            async with session.get(self.url, allow_redirects=follow) as response:
                response.raise_for_status()
                async for line in response.content:
                    yield line.decode("utf-8", errors="replace").rstrip("\r\n")
