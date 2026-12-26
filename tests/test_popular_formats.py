"""Lines as popular loggers, servers and platforms write them: level, time, who and what."""

import json
from pathlib import Path

import pytest

from loglens.detection.parser import parse_line, sniff_format
from loglens.detection.popular import FORMATS, read
from loglens.detection.timeutil import parse_ts

SYSTEMS = json.loads((Path(__file__).parent / "data/formats.json").read_text(encoding="utf-8"))
SAME = {"NOTICE": "INFO", "TRACE": "DEBUG", "WARNING": "WARN"}
SAME |= dict.fromkeys(("CRITICAL", "EMERGENCY", "ALERT", "CRIT"), "FATAL")


@pytest.mark.parametrize("system", SYSTEMS, ids=[s["system"] for s in SYSTEMS])
def test_level_time_and_service(system):
    fmt, _sure, layout = sniff_format([x[0] for x in system["lines"]] * 20)
    for line, level, service in system["lines"]:
        e = parse_line(line, fmt, layout)
        assert SAME.get(e.level, e.level) in level.split("|"), (fmt, e.level, line)
        assert e.message and e.raw == line
        if service:
            assert e.service == service, (fmt, line)
        if system["time"]:
            assert e.timestamp and parse_ts(e.timestamp), (fmt, line)


def test_a_format_is_found_between_stack_traces():
    trace = ["Traceback (most recent call last):", '  File "a.py", line 1, in f', "    x()", "KeyError: 1"]  # fmt: skip
    lines = ["2026-12-25 02:14:57,213 - shop - ERROR - broken", *trace, *trace, *trace]
    lines += ["2026-12-25 02:14:58,213 - shop - INFO - fine"]
    fmt, _sure, _layout = sniff_format(lines)
    assert fmt == "PYTHON_DASH"


def test_another_line_in_between_is_not_lost():
    e = parse_line("2026-12-25 02:14:57 ERROR something else", "REDIS")
    assert (e.level, e.timestamp) == ("ERROR", "2026-12-25 02:14:57")
    assert parse_line("no time at all", "REDIS").message == "no time at all"


@pytest.mark.parametrize("name", FORMATS)
def test_nothing_of_other_formats_is_taken(name):
    """A row of the table reads the lines of its own system and not those of many others."""
    hits = {s["system"] for s in SYSTEMS if all(read(x[0], name) for x in s["lines"])}
    assert 1 <= len(hits) <= 6, hits


@pytest.mark.parametrize("digits", range(1, 10))
def test_parts_of_a_second_of_any_length(digits):
    when = parse_ts(f"2026-12-25T02:14:57.{'213456789'[:digits]}Z")
    assert (when.second, when.microsecond) == (57, int(f"{'213456789'[:digits]:0<6}"[:6]))


def test_the_first_words_of_a_message_are_no_program(tmp_path):
    from loglens import analyze

    log = tmp_path / "a.log"
    lines = ["2026-12-25 10:00:00 INFO ok 1"] * 50 + ["2026-12-25 10:00:01 ERROR could not open 7"]
    log.write_text("\n".join(lines) + "\n")
    (found,) = analyze(str(log)).anomalies
    assert found.message == "could not open 7"
