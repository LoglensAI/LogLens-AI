"""The one way out: every request LogLens makes with ``urllib`` goes through here.

It obeys the machine's policy, only speaks http and https, and does not follow a redirect outside the original HTTP origin. ``urllib`` by itself would carry the ``Authorization`` header, that is your API
key, along to wherever a redirect points.
"""

from __future__ import annotations

import http.client
import ipaddress
import os
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

from loglens import _policy
from loglens.domain.errors import LogLensError


def _origin(url: str) -> tuple[str, str | None, int | None]:
    parts = urlsplit(url)
    port = parts.port
    return (
        parts.scheme,
        parts.hostname,
        port if port is not None else {"http": 80, "https": 443}.get(parts.scheme),
    )


class _SameHostOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = urlsplit(newurl)
        if _origin(req.full_url) != _origin(newurl) or new.username is not None:
            raise urllib.error.HTTPError(
                req.full_url, code, f"redirect to {new.hostname} was not followed", headers, fp
            )
        _check_url(newurl)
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
        return [
            _SameHostOnly,
            _GuardedHTTP,
            _GuardedHTTPS,
        ]  # HTTP_PROXY and NO_PROXY: urllib does not ask the system then
    look_up_proxies()
    return [
        _SameHostOnly,
        _GuardedHTTP,
        _GuardedHTTPS,
        urllib.request.ProxyHandler({}),
        _SystemProxies,
    ]


class ForbiddenAddress(LogLensError, ValueError):
    pass


def gives_out_keys(host: str) -> bool:
    """The address inside of a cloud where a machine gets its passwords, in any way to write it.
    No log is there and no channel for alerts."""
    host = host.strip("[]").rstrip(".").lower()
    if host in ("metadata", "metadata.google.internal", "instance-data", "instance-data.ec2.internal"):  # fmt: skip
        return True
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        try:  # "2852039166", "0xa9fea9fe" and "169.254.43518" are the same to the system
            ip = ipaddress.IPv4Address(socket.inet_aton(host))
        except (OSError, ValueError):
            return False
    if isinstance(ip, ipaddress.IPv6Address):
        ip = ip.ipv4_mapped or ip
    return ip.is_link_local or str(ip) in ("fd00:ec2::254", "100.100.100.200", "168.63.129.16")


def _check_url(url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise ValueError("only http and https addresses can be opened")
    if not parts.hostname or parts.username is not None:
        raise ValueError("HTTP destinations require a host and no embedded credentials")
    if gives_out_keys(parts.hostname):
        raise ForbiddenAddress(
            "This is the address where a cloud gives out keys. LogLens never opens it."
        )
    _policy.check_url(url)


def _connect(address, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, source_address=None):
    # Resolve once and use those exact socket addresses, rather than performing a second DNS
    # lookup which could return a cloud metadata address after the policy check.
    addresses = socket.getaddrinfo(*address, type=socket.SOCK_STREAM)
    if any(gives_out_keys(item[4][0]) for item in addresses):
        raise ForbiddenAddress("This host resolves to an address where a cloud gives out keys.")
    error: OSError = OSError("no usable addresses")
    for family, kind, proto, _, sockaddr in addresses:
        sock = None
        try:
            sock = socket.socket(family, kind, proto)
            if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                sock.settimeout(timeout)
            if source_address:
                sock.bind(source_address)
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            error = exc
            if sock is not None:
                sock.close()
    raise error


class _HTTPConnection(http.client.HTTPConnection):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._create_connection = _connect


class _HTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._create_connection = _connect


class _GuardedHTTP(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_HTTPConnection, req)


class _GuardedHTTPS(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_HTTPSConnection, req, context=self._context)


def urlopen(request: urllib.request.Request | str, *, timeout: float) -> Any:
    url = request if isinstance(request, str) else request.full_url
    _check_url(url)
    return urllib.request.build_opener(*_handlers()).open(request, timeout=timeout)  # noqa: S310


def certificate_expiry(url: str, *, timeout: float) -> str:
    """Inspect a TLS certificate under the same policy/DNS guard as HTTP.

    This deliberately makes a direct TLS connection, not a proxy request.
    A rejected destination is never resolved or contacted.
    """
    _check_url(url)
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise ValueError("certificate inspection requires an HTTPS address")
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    with _connect((parts.hostname, parts.port or 443), timeout) as plain:
        with context.wrap_socket(plain, server_hostname=parts.hostname) as secure:
            return str((secure.getpeercert() or {}).get("notAfter", ""))


class Servers:
    """One LogLens server or two that keep the same: "https://a.example,https://b.example". The
    one that answered last is asked, and the other one when it does not answer."""

    def __init__(self, addresses: str) -> None:
        self.all = [a.strip().rstrip("/") for a in addresses.split(",") if a.strip()]
        self._at = 0

    def __bool__(self) -> bool:
        return bool(self.all)

    def __str__(self) -> str:
        return self.all[self._at % len(self.all)] if self.all else ""

    def ask(self, request: Callable[[str], urllib.request.Request], timeout: float) -> Any:
        """``request`` makes the request for an address. Raises what the last server led to."""
        error: OSError = OSError("no address is set")
        for _ in self.all:
            try:
                return urlopen(request(str(self)), timeout=timeout)
            except urllib.error.HTTPError as exc:
                if exc.code < 500 and exc.code != 429:  # the other one would say the same
                    raise
                error = exc
            except OSError as exc:
                error = exc
            self._at = (self._at + 1) % len(self.all)
        raise error
