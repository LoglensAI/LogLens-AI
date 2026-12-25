"""JSON log lines of the common libraries: when, how bad, who and what."""

from __future__ import annotations

import json
import re

import pytest

from loglens.detection.fastparse import FastParser
from loglens.detection.parser import parse_line, sniff_format

CASES = {
    "zap": ({"level": "error", "ts": 1766650000.123, "logger": "db", "msg": "query failed", "error": "connection refused"}, "ERROR", "db", "query failed: connection refused"),
    "zerolog": ({"level": "warn", "error": "EOF", "time": "2026-12-24T10:00:00Z", "message": "retry"}, "WARN", "unknown", "retry: EOF"),
    "pino": ({"level": 50, "time": 1766650000123, "pid": 7, "name": "api", "err": {"type": "TypeError", "message": "x is undefined"}, "msg": "request errored"}, "ERROR", "api", "request errored: TypeError: x is undefined"),
    "pino http": ({"level": 30, "time": 1766650000123, "req": {"method": "GET", "url": "/a"}, "res": {"statusCode": 502}, "msg": "request completed"}, "ERROR", "unknown", "request completed (status 502)"),
    "bunyan": ({"name": "app", "level": 60, "msg": "boom", "time": "2026-12-24T10:00:00Z", "v": 0}, "CRITICAL", "app", "boom"),
    "winston": ({"level": "error", "message": "failed to pay", "service": "pay"}, "ERROR", "pay", "failed to pay"),
    "structlog": ({"event": "user logged in", "level": "info", "logger": "auth"}, "INFO", "auth", "user logged in"),
    "python-json-logger": ({"levelname": "ERROR", "name": "app.db", "message": "insert failed", "exc_info": "Traceback (most recent call last):\n  File x\nValueError: bad id"}, "ERROR", "app.db", "insert failed: ValueError: bad id"),
    "logstash": ({"@timestamp": "2026-12-24T10:00:00.000Z", "message": "Could not open JPA", "logger_name": "o.h.X", "level": "ERROR"}, "ERROR", "o.h.X", "Could not open JPA"),
    "ecs": ({"@timestamp": "2026-12-24T10:00:00.000Z", "log.level": "ERROR", "message": "declined", "service.name": "pay", "error.message": "timeout"}, "ERROR", "pay", "declined: timeout"),
    "ecs nested": ({"log": {"level": "error"}, "message": "declined", "service": {"name": "pay"}, "error": {"type": "E", "message": "timeout"}}, "ERROR", "pay", "declined: E: timeout"),
    "serilog": ({"@t": "2026-12-24T10:00:00.0Z", "@mt": "Failed {Id}", "@m": "Failed 3", "@l": "Error"}, "ERROR", "unknown", "Failed 3"),
    ".net": ({"Timestamp": "2026-12-24T10:00:00Z", "LogLevel": "Error", "Category": "Api.Pay", "Message": "An error"}, "ERROR", "Api.Pay", "An error"),
    "rust tracing": ({"level": "ERROR", "fields": {"message": "db pool timed out"}, "target": "api::db"}, "ERROR", "api::db", "db pool timed out"),
    "opentelemetry": ({"severityText": "ERROR", "body": {"stringValue": "broken"}}, "ERROR", "unknown", "broken"),
    "mongodb": ({"t": {"$date": "2026-12-24T10:00:00.000+00:00"}, "s": "E", "c": "NETWORK", "msg": "Connection ended"}, "ERROR", "network", "Connection ended"),
    "docker": ({"log": '{"level":"error","msg":"boom"}\n', "stream": "stderr", "time": "2026-12-24T10:00:00.1Z"}, "ERROR", "unknown", "boom"),
    "nginx": ({"request": "GET /pay HTTP/1.1", "status": "502"}, "ERROR", "unknown", "GET /pay 502"),
    "caddy": ({"level": "info", "logger": "http.log", "msg": "handled request", "status": 504}, "CRITICAL", "http.log", "handled request (status 504)"),
    "traefik": ({"DownstreamStatus": 500, "RequestMethod": "POST", "RequestPath": "/pay", "level": "info", "msg": ""}, "ERROR", "unknown", "POST /pay 500"),
    "no level": ({"message": "Segmentation fault in worker"}, "CRITICAL", "unknown", "Segmentation fault in worker"),
    "error is null": ({"level": "info", "msg": "done", "error": None, "err": ""}, "INFO", "unknown", "done"),
    "nothing known": ({"a": 1, "b": [1, 2]}, "INFO", "unknown", '{"a": 1, "b": [1, 2]}'),
}  # fmt: skip


@pytest.mark.parametrize("name", CASES)
def test_the_common_libraries(name: str) -> None:
    data, level, service, message = CASES[name]
    e = parse_line(json.dumps(data), "JSON")
    assert e is not None
    assert (e.level, e.service, e.message) == (level, service, message)


@pytest.mark.parametrize(
    ("front", "service"),
    [
        ("2026-12-24T10:00:00.123Z pay ", "pay"),
        ("[pod/pay-7f/app] ", "pod/pay-7f/app"),
        ("web-1  | ", "web-1"),
        ("Dec 24 10:00:00 host pay[12]: ", "pay[12]"),
        ("2026-12-24T10:00:00.1Z stdout F ", "unknown"),
    ],
)
def test_json_behind_a_time_or_a_name(front: str, service: str) -> None:
    lines = [front + '{"level":"error","msg":"card refused","error":"no such card"}'] * 5
    fmt, _sure, layout = sniff_format(lines)
    e = parse_line(lines[0], fmt, layout)
    assert e is not None
    assert (e.level, e.service, e.message) == ("ERROR", service, "card refused: no such card")


@pytest.mark.parametrize("line", ['{"level":', "{}", '{"a":{"b":{}}}', "x {not json}", '{"level":true,"msg":null}', '{"msg":["a"]}', '[{"a":1}]', '{"status":"abc"}', '{"level":999999999999999999999}', '{"time":1e999,"msg":"x"}', '{"ts":-5,"msg":"x"}', '{"ts":"' + "9" * 9000 + '","msg":"x"}', '{"level":"²","status":"²","msg":"x"}'])  # fmt: skip
def test_strange_objects_do_no_harm(line: str) -> None:
    for fmt in ("JSON", "PLAINTEXT", "GENERIC"):
        e = parse_line(line, fmt)
        assert e is not None and e.message


def test_a_number_that_is_the_level_is_never_taken_for_another() -> None:
    """The fast reader keeps lines apart by their form, with every digit as 0."""
    levels = {30: "INFO", 40: "WARN", 50: "ERROR", 60: "CRITICAL"}
    lines, want = [], []
    for i in range(400):
        n = (30, 30, 30, 40, 50, 60)[i % 6]
        lines.append(f'2026-12-24T10:00:0{i % 10}.123Z pay {{"level":{n},"pid":{i},"msg":"card {i} read"}}')  # fmt: skip
        want.append(levels[n])
    fmt, _sure, layout = sniff_format(lines)
    fast = FastParser(fmt, layout)
    got = [e for x in lines if (e := fast.parse(x)) is not None]
    assert [e.level for e in got] == want
    assert got == [parse_line(x, fmt, layout) for x in lines]


def test_turbo_counts_json_lines_like_the_reader_does(tmp_path) -> None:
    from collections import Counter

    from loglens.detection.turbo import scan_file

    lines = []
    for i in range(600):
        n, service = (30, 30, 50)[i % 3], f"web-{i % 4}"
        lines.append(f'{{"level":{n},"service":"{service}","msg":"took {i} ms","status":{(200, 200, 502)[i % 3]}}}')  # fmt: skip
    log = tmp_path / "a.log"
    log.write_text("\n".join(lines) + "\n")
    want: Counter = Counter()
    for x in lines:
        e = parse_line(x, "JSON")
        assert e is not None
        want[e.level, e.service] += 1
    for workers in (1, 2):
        got: Counter = Counter()
        for t in scan_file(str(log), workers).templates:
            got[t.level, t.service] += t.count
        assert got == want


def test_times_as_numbers() -> None:
    for value in ("1766650000", "1766650000123", "1766650000123456789", '"1766650000123"'):
        e = parse_line(f'{{"time":{value},"msg":"a"}}', "JSON")
        assert e is not None and re.match(r"2025-12-25T08:06:40", e.timestamp)


def _live(style: str, bad: bool, i: int) -> str:
    code = 502 if bad else 200
    return {
        "nginx": f'10.0.0.{i % 9} - - [24/Dec/2026:10:00:{i % 60:02d} +0000] "GET /items/{i} HTTP/1.1" {code} 12 "-" "curl"',
        "json": f'{{"time":{1766600000 + i},"request":"GET /items/{i} HTTP/1.1","status":{code}}}',
        "level": f'{{"level":{50 if bad else 30},"time":{1766600000 + i},"msg":"order {i} read"}}',
        "logfmt": f"time={i} method=GET path=/items/{i} status={code} took=3ms",
    }[style]  # fmt: skip


@pytest.mark.parametrize("style", ["nginx", "json", "level", "logfmt"])
def test_serve_sees_requests_that_begin_to_fail(style: str) -> None:
    """Only a number changes in the line, and it is the one that counts."""
    from loglens.application.stream import StreamWatch

    now = [0.0]
    watch = StreamWatch(clock=lambda: now[0], taught=None)
    told = []
    for i in range(3_000):
        now[0] += 0.5
        bad = 2_000 <= i < 2_030 and i % 2 == 0
        found = watch.feed((_live(style, bad, i * 7919 % 100_003) + "\n").encode())
        told += [(i, a) for a in [*found, *watch.idle()]]
    assert told and told[0][0] >= 2_000 and told[0][0] < 2_030
    assert told[0][1].level == "ERROR"
