"""Problems in words: for the screen, and for the page that can be shared."""

from __future__ import annotations

import re
from collections.abc import Sequence
from datetime import datetime, timedelta

from loglens.application.problems import Problem
from loglens.detection.stack import lines_around
from loglens.domain.wording import plain
from loglens.infrastructure.output.html_report import Row

# Time, level and place are on the screen already. The rest of the line is what tells something.
_STAMP = re.compile(
    r"^\W{0,2}(?:\d{9,13}\s+\d{4}\.\d\d\.\d\d\s+(\S+)\s+\d{4}-\d\d-\d\d-[\d.]+\s+\1\s+(?:RAS\s+)?"
    r"|\d{4}[-/]\d\d[-/]\d\d[T ][\d:]{5,8}(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?[^\w\[(<{\"'*/]{1,3}"
    r"|[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d\s+)"
)
_LEVEL = re.compile(
    r"^(?:\w+\s+)??\[?(?:FATAL|CRITICAL|ERROR|ERR|SEVERE|WARN|WARNING|INFO|DEBUG|FAILURE)\b\]?[^\w\[(\"'/<{]*"
)
# Further lines of an entry, such as its stack trace. `explain` shows them.
_MORE_LINES = re.compile(r" \| (?=Traceback |File \"|\s*at |Caused by|\.\.\. )")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")


def span(seconds: float) -> str:
    for size, name in ((86_400, "day"), (3_600, "hour"), (60, "minute")):
        if seconds >= size:
            n = round(seconds / size)
            return f"{n} {name}{'s' if n > 1 else ''}"
    n = max(1, round(seconds))
    return f"{n} second{'s' if n > 1 else ''}"


# "TraceID: 8b51... SpanID: 69f0... Request failed": what happened comes first.
_IDS_FIRST = re.compile(
    r"^\[?(?:(?:trace|span|request|req|correlation)[ _-]?id\s{0,3}[:=]\s{0,3}(?:<\w{1,9}>|[\w-]{8,64})[\],;]{0,2}\s{1,3}){1,4}",
    re.IGNORECASE,
)


def clean(text: str) -> str:
    """No control codes: a log line must not colour, move or clear the screen."""
    return _CONTROL.sub("", text.replace("\t", " ").replace("\n", " ⏎ "))


def essence(text: str) -> str:
    """The line without its time, level and the ids of the request, if that leaves enough to read."""
    text = _MORE_LINES.split(text[:4_000], maxsplit=1)[
        0
    ]  # a line of a megabyte has its message at the beginning
    short = _STAMP.sub("", text, count=1)
    if short != text or text[:1].isupper():
        short = _LEVEL.sub("", short, count=1)
    told = _IDS_FIRST.sub("", short, count=1)
    return told if len(told) >= 8 else short if len(short) >= 8 else text


def when_of(p: Problem, end: datetime | None) -> str:
    if not p.count and p.first is not None and p.last is not None:  # a time without lines
        return span((p.last - p.first).total_seconds())
    if p.sessions:
        often = "1 session" if p.sessions == 1 else f"{p.sessions:,} sessions"
    else:
        often = "once" if p.count == 1 else f"{p.count:,} times"
    if p.last is None:
        return often
    if p.first is not None and p.count > 1 and p.last - p.first >= timedelta(seconds=1):
        often += f" in {span((p.last - p.first).total_seconds())}"
    day = "" if end is not None and p.last.date() == end.date() else f"{p.last:%d %b} "
    return f"{often}, {'at' if p.count == 1 else 'last'} {day}{p.last:%H:%M:%S}"


def end_of(problems: Sequence[Problem], days: bool = False) -> datetime | None:
    """A time of this day needs no date. None: always write it, because it is a log of several
    days, or (``days``) is known to be one."""
    all_ = {t.date() for p in problems for t in (p.first, p.last) if t is not None}
    return None if days or len(all_) != 1 else max(p.last for p in problems if p.last is not None)


def rows_for_page(problems: Sequence[Problem], days: bool = False) -> list[Row]:
    """The problems as the page that can be shared shows them: the same words as on the screen."""
    end = end_of(problems, days)
    out = []
    for p in problems:
        row = Row(
            p.level, essence(clean(p.text)), "" if p.service == "unknown" else p.service, when_of(p, end),
            plain(p.reasons), new=p.new, times=p.times,
        )  # fmt: skip
        known, stack = p.explanation, p.stack
        if p.stack is not None and known is not None:
            row.what = known.what
            row.look = known.look if known.sure else ""
        if stack is not None and stack.place is not None:
            place = stack.place
            error = clean(f"{stack.error}: {stack.message}" if stack.message else stack.error)
            row.error = error[:300] if stack.error and error[:200] not in clean(p.text) else ""
            row.place = clean(place.file) + (f", line {place.line}" if place.line is not None else "") + (f", in {clean(place.func)[:80]}" if place.func else "")  # fmt: skip
            row.code = clean((place.code or next((t for _n, t in lines_around(place)), "")).strip())[:300]  # fmt: skip
            row.callers = ", then ".join(f"{clean(f.name)}:{f.line}" for f in stack.callers[:3])
        out.append(row)
    return out
