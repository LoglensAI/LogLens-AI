"""Log lines that are JSON objects, as the common logging libraries write them.

zap, zerolog, logrus, slog, pino, bunyan, winston, structlog, python-json-logger, Logstash and
ECS, Serilog, .NET, Rust's tracing, OpenTelemetry, MongoDB, Docker's log files and the access logs
of nginx, Caddy and Traefik all say when, how bad, who and what, each with other names.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from loglens.detection.templates import plain
from loglens.domain.severity import SEVERITY_RANK, canonical_level

_WHEN = ("timestamp", "time", "@timestamp", "ts", "@t", "asctime", "datetime", "date", "timeunixnano", "observedtimestamp", "eventtime", "__realtime_timestamp", "t")  # fmt: skip
_LEVEL = ("level", "severity", "levelname", "lvl", "loglevel", "log.level", "severitytext", "severity_text", "@l", "level_name", "priority")  # fmt: skip
_WHO = ("service", "service.name", "service_name", "app", "application", "logger", "logger_name", "loggername", "component", "target", "category", "module", "sourcecontext", "syslog_identifier", "_systemd_unit", "log.logger")  # fmt: skip
_OWN_NAME = {"pid", "hostname", "levelname", "v"}  # with these "name" is the program's own name
_WHAT = ("message", "msg", "@m", "event", "body", "log", "text", "@mt", "short_message", "err_msg", "errormessage")  # fmt: skip
_FAILED = ("error", "err", "exception", "error.message", "exc_info", "@x", "exc", "error_message")  # fmt: skip
_STATUS = ("status", "status_code", "statuscode", "http.status_code", "http.response.status_code", "http_status", "downstreamstatus", "response_code", "response_status")  # fmt: skip
_REQUEST = (("method", "request_method", "http.method", "requestmethod", "http.request.method", "verb"), ("path", "uri", "url", "request_uri", "http.path", "requestpath", "route", "http.route", "url.path"))  # fmt: skip

# pino and bunyan count up: 10 trace, 20 debug, 30 info, 40 warn, 50 error, 60 fatal.
_TENS = {1: "DEBUG", 2: "DEBUG", 3: "INFO", 4: "WARN", 5: "ERROR", 6: "CRITICAL"}
_SYSLOG = ("EMERGENCY", "ALERT", "CRITICAL", "ERROR", "WARN", "NOTICE", "INFO", "DEBUG")
_LETTERS = {"D": "DEBUG", "I": "INFO", "W": "WARN", "E": "ERROR", "F": "CRITICAL", "C": "CRITICAL", "N": "NOTICE", "T": "DEBUG", "A": "ALERT", "P": "EMERGENCY"}  # fmt: skip
_NAMES = {"FATAL": "CRITICAL", "INFORMATION": "INFO", "INFORMATIONAL": "INFO", "VERBOSE": "DEBUG", "DPANIC": "CRITICAL", "PANIC": "CRITICAL", "SEVERE": "CRITICAL", "FINE": "DEBUG", "DEFAULT": "INFO", "LOG": "INFO", "SILLY": "DEBUG", "HTTP": "INFO", "SUCCESS": "INFO"}  # fmt: skip
_LONGEST = 600  # letters of an error that are put behind the message


def _number(value: Any) -> int | None:
    """A whole number, also as text. Nothing that is too long to be one of ours."""
    text = str(value)
    return int(text) if len(text) <= 20 and text.isascii() and text.isdigit() else None


def _first(low: dict[str, Any], names: tuple[str, ...]) -> Any:
    for name in names:
        value = low.get(name)
        if value is not None and value != "":
            return value
    return None


def _inner(low: dict[str, Any], name: str) -> dict[str, Any]:
    value = low.get(name)
    return {k.lower(): v for k, v in value.items()} if isinstance(value, dict) else {}


def level_of(value: Any) -> str | None:
    """The level behind a name or a number, None if it is neither."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, dict):  # {"log": {"level": "error"}}
        return level_of(value.get("level") or value.get("name"))
    text = str(value).strip()
    if (n := _number(text)) is not None:
        return _SYSLOG[n] if n < 8 else _TENS.get(n // 10) if n < 70 else None
    upper = text.upper()
    if len(upper) == 1:
        return _LETTERS.get(upper)
    if not upper or len(upper) > 20:
        return None
    known = _NAMES.get(upper) or canonical_level(upper)
    return known if known in SEVERITY_RANK else None


def _failure(value: Any) -> str:
    """The text of an "error" field, whatever its form is."""
    if isinstance(value, dict):
        low = {k.lower(): v for k, v in value.items()}
        kind = low.get("type") or low.get("name") or low.get("kind") or low.get("class") or ""
        text = low.get("message") or low.get("msg") or low.get("error") or low.get("stack") or ""
        value = f"{kind}: {text}" if kind and text else kind or text
    if not isinstance(value, str):
        return ""
    lines = [x for x in value.strip().splitlines() if x.strip()]
    if not lines:
        return ""
    # Python writes the exception behind a stack trace, the others before it. Its text can have
    # several lines, of which the first says most, and one exception can lead to the next.
    begins = [i for i, x in enumerate(lines) if x.startswith("Traceback (most recent call last)")]
    if begins:
        lines = [x for x in lines[begins[-1] + 1 :] if x[:1] not in " \t"] or lines[-1:]
    return lines[0].strip()[:_LONGEST]


def _when(value: Any) -> str:
    if isinstance(value, dict):
        value = value.get("$date", "")
    if isinstance(value, str) and (n := _number(value)) is not None:
        value = n
    if isinstance(value, int | float) and not isinstance(value, bool):
        try:
            seconds = float(value)
        except OverflowError:
            return ""
        while 1e11 < seconds < 1e30:  # milliseconds, microseconds, nanoseconds
            seconds /= 1000
        if 1e8 < seconds < 1e11:
            return datetime.fromtimestamp(seconds, timezone.utc).isoformat().replace("+00:00", "Z")
    return str(value)


def read(data: dict[str, Any], line: str) -> tuple[str, str | None, str, str]:
    """(time, level or None, service or "", message) of a JSON object. ``line`` is the message if
    there is nothing in it that could be one."""
    low = {k.lower(): v for k, v in data.items()}
    log = low.get("log")
    if isinstance(log, dict):  # ECS: {"log": {"level": ...}}
        low = {**{f"log.{k.lower()}": v for k, v in log.items()}, **low, "log": None}
    if "s" in low and "c" in low and isinstance(low.get("t"), dict):  # MongoDB
        low = {"time": low["t"], "level": low["s"], "service": low["c"].lower(), **low}
    said = _first(low, _WHAT)
    inner = {}
    if not isinstance(said, str):
        inner = _inner(low, "fields") or _inner(low, "message") or _inner(low, "body")
        said = _first(inner, _WHAT) or inner.get("stringvalue") or (None if inner else said)
    level = level_of(_first(low, _LEVEL)) or level_of(_first(inner, _LEVEL))
    who = _first(low, _WHO)
    if isinstance(who, dict):
        who = who.get("name")
    who = who if isinstance(who, str) else ""
    if not who and not _OWN_NAME.isdisjoint(low) and isinstance(low.get("name"), str):
        who = low["name"]

    status = _first(low, _STATUS)
    if status is None:
        status = _first(_inner(low, "response") or _inner(low, "res"), _STATUS)
    code = _number(status) or 0
    code = code if 100 <= code < 600 else 0
    text = said if isinstance(said, str) else "" if said is None else json.dumps(said)
    text = plain(text)
    if code >= 500 and level in (None, "INFO", "DEBUG"):  # "request completed", but how
        level = "CRITICAL" if code in (503, 504) else "ERROR"
        text = f"{text} (status {code})" if text else ""
    elif code and level is None and not text:
        level = "WARN" if code >= 400 and code != 404 else "INFO"
    if not text:
        request = _inner(low, "request") or low
        method, path = (_first(request, names) for names in _REQUEST)
        whole = low.get("request")
        if isinstance(whole, str):
            method, path = [*whole.split(" "), ""][:2]
        if code and path:
            text = f"{method or 'GET'} {path} {code}"
    failed = _failure(_first(low, _FAILED) or _first(inner, _FAILED))
    if failed and failed.lower() not in ("null", "none", "false", "true", "nil") and failed not in text:  # fmt: skip
        text = f"{text}: {failed}" if text else failed
    return _when(_first(low, _WHEN) or ""), level, who, text.strip() or line
