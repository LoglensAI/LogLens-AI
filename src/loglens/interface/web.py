"""Requests of web programs: counted, timed, and with their errors and context.

``loglens.init("shop", app=app)`` finds out what ``app`` is. By hand:

* ASGI (FastAPI, Starlette, Quart, Django): ``app = loglens.asgi(app)``
* WSGI (Flask, Django, Bottle, Pyramid): ``app = loglens.wsgi(app)``
* Django: ``MIDDLEWARE = ["loglens.django", ...]``
"""

from __future__ import annotations

import sys
import time
from collections.abc import Callable, Iterable
from typing import Any

from loglens.detection.templates import template_key
from loglens.interface import sdk


def _done(method: str, route: str, status: int, started: float) -> None:
    sdk.count("http_requests", method=method, route=route, status=status)
    sdk.timing("http_request_duration", time.perf_counter() - started, method=method, route=route)


def _route(path: str) -> str:
    """``/orders/4711`` counts as ``/orders/<num>``: every id its own series would be too many."""
    return "/".join(template_key(part) if part else part for part in path[:300].split("/")) or "/"


class ASGI:
    def __init__(self, app: Any):
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        started, status = time.perf_counter(), 500
        method, path = scope.get("method", ""), scope.get("path", "")

        async def watching(message: dict[str, Any]) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
            await send(message)

        with sdk.fresh(request=f"{method} {path}"):
            try:
                await self.app(scope, receive, watching)
            except Exception as exc:
                sdk.capture(exc, f"{method} {path}")
                raise
            finally:
                route = getattr(scope.get("route"), "path", None) or _route(path)
                _done(method, route, status, started)


class WSGI:
    def __init__(self, app: Callable[..., Iterable[bytes]]):
        self.app = app

    def __call__(
        self, environ: dict[str, Any], start_response: Callable[..., Any]
    ) -> Iterable[bytes]:
        started, seen = time.perf_counter(), {"status": 500}
        method, path = environ.get("REQUEST_METHOD", ""), environ.get("PATH_INFO", "")

        def watching(status: str, headers: Any, exc_info: Any = None) -> Any:
            seen["status"] = int(status.split(" ", 1)[0])
            return (
                start_response(status, headers, exc_info)
                if exc_info
                else start_response(status, headers)
            )

        with sdk.fresh(request=f"{method} {path}"):
            try:
                return self.app(environ, watching)
            except Exception as exc:
                sdk.capture(exc, f"{method} {path}")
                raise
            finally:
                rule = environ.get("loglens.route")
                _done(method, rule or _route(path), seen["status"], started)


def django(get_response: Callable[[Any], Any]) -> Callable[[Any], Any]:
    """Django middleware (sync). Errors of views reach the SDK through Django's own logging."""

    def middleware(request: Any) -> Any:
        started, status = time.perf_counter(), 500
        with sdk.fresh(request=f"{request.method} {request.path}"):
            try:
                response = get_response(request)
                status = response.status_code
                return response
            finally:
                match = getattr(request, "resolver_match", None)
                _done(
                    request.method,
                    getattr(match, "route", None) or _route(request.path),
                    status,
                    started,
                )

    return middleware


def _tell_route(_app: Any, **_extra: Any) -> None:
    """Flask forgets the request before our WSGI part is done, so note its route now."""
    import flask  # loglens: ok, this only runs for an app of Flask

    rule = flask.request.url_rule
    if rule is not None:
        flask.request.environ["loglens.route"] = rule.rule


def watch_app(app: Any) -> Any:
    """Add the measuring to an application object. Returns what should be served."""
    loaded = sys.modules
    starlette = loaded.get("starlette.applications")
    if starlette is not None and isinstance(app, starlette.Starlette):  # FastAPI too
        app.add_middleware(ASGI)
        return app
    flask = loaded.get("flask")
    if flask is not None and isinstance(app, flask.Flask):
        flask.request_started.connect(_tell_route, app, weak=False)
        app.wsgi_app = WSGI(app.wsgi_app)
        return app
    if hasattr(app, "asgi_app"):  # Quart
        app.asgi_app = ASGI(app.asgi_app)
        return app
    import inspect

    call = app if inspect.isfunction(app) else inspect.getattr_static(app, "__call__", None)
    return ASGI(app) if inspect.iscoroutinefunction(call) else WSGI(app)
