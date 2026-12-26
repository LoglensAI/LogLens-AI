"""The one way out: every request LogLens makes with ``urllib`` goes through here.

It obeys the machine's policy, only speaks http and https, and does not follow a redirect to
another host. ``urllib`` by itself would carry the ``Authorization`` header, that is your API
key, along to wherever a redirect points.
"""

from __future__ import annotations

import os
import sys
import time
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlsplit

from loglens import _policy


class _SameHostOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old, new = urlsplit(req.full_url), urlsplit(newurl)
        downgrade = old.scheme == "https" and new.scheme != "https"
        if new.hostname != old.hostname or downgrade:
            raise urllib.error.HTTPError(
                req.full_url, code, f"redirect to {new.hostname} was not followed", headers, fp
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


# macOS only. ``urllib`` asks the system for its proxies before every request, and the part of macOS
# that answers kills a process that was made by a fork (gunicorn, celery). So we ask in the
# first process, before the fork, and its children go by that answer.
_ON_MAC = sys.platform == "darwin"
_OLD = 60.0  # seconds: the network of a laptop changes
_known: tuple[dict[str, Any], dict[str, str]] = ({}, {})  # what goes around the proxy, the proxies
_asked: tuple[int, float] | None = None  # by which process, and when


def look_up_proxies() -> None:
    """Call it before the first thread starts: a fork must not happen while macOS answers."""
    global _known, _asked
    if not _ON_MAC:
        return
    if _asked and (_asked[0] != os.getpid() or time.monotonic() - _asked[1] < _OLD):
        return
    system: Any = urllib.request  # it has these two on macOS only
    _known = (system._get_proxy_settings() or {}, system._get_proxies() or {})
    _asked = (os.getpid(), time.monotonic())


class _SystemProxies(urllib.request.BaseHandler):
    """The proxies from the settings of macOS, without asking for them again."""

    handler_order = 100  # before the connection is made

    def _through(self, req: urllib.request.Request) -> None:
        around, proxies = _known
        proxy = proxies.get(req.type)
        system: Any = urllib.request
        if proxy and not system._proxy_bypass_macosx_sysconf(req.host, around):
            req.set_proxy(urlsplit(proxy).netloc, "http")

    http_open = https_open = _through


def _handlers() -> list[Any]:
    if not _ON_MAC or urllib.request.getproxies_environment():
        return [_SameHostOnly]  # HTTP_PROXY and NO_PROXY: urllib does not ask the system then
    look_up_proxies()
    return [_SameHostOnly, urllib.request.ProxyHandler({}), _SystemProxies]


def urlopen(request: urllib.request.Request | str, *, timeout: float) -> Any:
    url = request if isinstance(request, str) else request.full_url
    if urlsplit(url).scheme not in ("http", "https"):
        raise ValueError(f"only http and https addresses can be opened, not {url[:80]!r}")
    _policy.check_url(url)
    return urllib.request.build_opener(*_handlers()).open(request, timeout=timeout)  # noqa: S310
