"""The one way out: every request LogLens makes with ``urllib`` goes through here.

It obeys the machine's policy, only speaks http and https, and does not follow a redirect to
another host. ``urllib`` by itself would carry the ``Authorization`` header, that is your API
key, along to wherever a redirect points.
"""

from __future__ import annotations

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


def urlopen(request: urllib.request.Request | str, *, timeout: float) -> Any:
    url = request if isinstance(request, str) else request.full_url
    if urlsplit(url).scheme not in ("http", "https"):
        raise ValueError(f"only http and https addresses can be opened, not {url[:80]!r}")
    _policy.check_url(url)
    return urllib.request.build_opener(_SameHostOnly).open(request, timeout=timeout)  # noqa: S310
