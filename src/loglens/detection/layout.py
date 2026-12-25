"""Learns how the lines of a log are laid out when it is in none of the known formats.

A line begins with fields: a time, a level, things in brackets, a word or two. After the level comes
who speaks, then the message. From some lines of a log this finds the order of the fields, and by
what is in them which one names the program and which one the request:

    2021-08-07 19:10:41.655 [ctx:[ts-order,6a8b..,121f..46.1628]] [exec-1] INFO  a.b.Orders -paid
    time                    ^service ^instance ^request            ^thread level ^logger     ^message

What it found is a small dictionary of plain values, so it can be kept and given to other processes.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from itertools import islice
from typing import Any, NamedTuple

LEVELS = {
    "trace": "DEBUG", "trc": "DEBUG", "verbose": "DEBUG", "vrb": "DEBUG", "debug": "DEBUG", "dbg": "DEBUG",
    "finest": "DEBUG", "finer": "DEBUG", "fine": "DEBUG", "config": "INFO", "info": "INFO", "inf": "INFO",
    "information": "INFO", "notice": "NOTICE", "warn": "WARN", "warning": "WARN", "wrn": "WARN",
    "error": "ERROR", "err": "ERROR", "eror": "ERROR", "severe": "CRITICAL", "critical": "CRITICAL",
    "crit": "CRITICAL", "fatal": "CRITICAL", "ftl": "CRITICAL", "panic": "CRITICAL",
    "alert": "ALERT", "emerg": "EMERGENCY", "emergency": "EMERGENCY",
}  # fmt: skip
_WORDS = "|".join(sorted(LEVELS, key=len, reverse=True))
_CLOCK = r"\d{1,2}:\d\d:\d\d(?:[.,:]\d{1,9})?"
_ZONE = r"(?: ?(?:Z|UTC|GMT|[+-]\d\d:?\d\d)\b)?"
# What a field can be, tried in this order. No repeat is without a limit.
_TIME = re.compile(
    rf"\[?(?:\d{{4}}[-/.]\d\d[-/.]\d\d(?:[T _]{_CLOCK})?|\d\d[-/.](?:\d\d|[A-Z][a-z]{{2}})[-/.]\d{{4}}[ :T]{_CLOCK}"
    rf"|(?:[A-Z][a-z]{{2}} )?[A-Z][a-z]{{2}} {{1,2}}\d{{1,2}}(?: \d{{4}})? {_CLOCK}(?: \d{{4}})?|{_CLOCK}|1\d{{9}}(?:\d{{3}}|\.\d{{1,9}})?){_ZONE}\]?(?![\w.])"
)
_LEVEL = re.compile(
    rf"[\[(<{{|\"]?(?:level=)?({_WORDS})[\])>}}|\"]?(?=[\s:|,;/\]-]|$)", re.IGNORECASE
)
_INNER = r"[^\[\]]{0,300}"
_GROUP = re.compile(
    rf"\[{_INNER}(?:\[{_INNER}(?:\[{_INNER}\]{_INNER}){{0,4}}\]{_INNER}){{0,4}}\]|\([^()]{{0,200}}\)|<[^<>]{{0,200}}>|\{{[^{{}}]{{0,200}}\}}"
)
_WORD = re.compile(r"[^\s|]{1,200}")
_BETWEEN = re.compile(r"[\s|,;:-]{0,40}")
_PART = re.compile(r"[^\s,;|\[\](){}<>\"']{1,120}")
_NAMED = re.compile(r"^([A-Za-z][\w.-]{1,30})[=:](.+)$")
_ID = re.compile(r"^(?=[^\d]{0,60}\d)[0-9a-zA-Z][0-9a-zA-Z._-]{11,79}$")
_NAME = re.compile(r"^[A-Za-z][\w.$/-]{1,79}$")
_THREAD = re.compile(r"thread|exec|pool|worker|nio|^main$|scheduler|executor|dispatcher|event-?loop|akka|\d{2,}$", re.IGNORECASE)  # fmt: skip
_IS_REQUEST = re.compile(r"trace|request|req_?id|corr|transaction|txn|session", re.IGNORECASE)
_IS_SERVICE = re.compile(r"service|app|svc|component|module|program", re.IGNORECASE)
_LOGGER = re.compile(
    r"([A-Za-z_$][\w.$\[\]/-]{1,100}?)(?:\s{1,20}(?:-{1,2}|:{1,2})\s{0,3}(?=\S)|:{1,2}\s{1,3}|\s{0,20}\|\s{0,3})"
)
_MOST_FIELDS = 12
_OPENS = "[(<{"
_BARS = ("|", ";", "\t")  # between columns
_ENOUGH = 0.5  # share of the lines that must be laid out like this


class Field(NamedTuple):
    kind: str  # T time, L level, G group, W word
    start: int
    end: int


def _fields(line: str) -> list[Field]:
    """Up to and with the level. [] if the line has none near its beginning."""
    out: list[Field] = []
    at, end, words = 0, min(len(line), 1_200), 0
    while at < end and len(out) < _MOST_FIELDS:
        at = _BETWEEN.match(line, at).end()  # type: ignore[union-attr]
        first = line[at : at + 1]  # what a field begins with tells what it cannot be
        opens = first in _OPENS and first != ""
        if (first.isdigit() or first == "[" or first.isupper()) and (m := _TIME.match(line, at)):
            kind = "T"
        elif (
            (opens or first.isalpha() or first in ('"', "|"))
            and (m := _LEVEL.match(line, at))
            and (m[1].isupper() or m[0] != m[1] or (not words and _is_field(line, m)))
        ):
            out.append(Field("L", m.start(1), m.end()))
            return out
        elif opens and (m := _GROUP.match(line, at)):
            kind = "G"
        elif m := _WORD.match(line, at):
            kind, words = "W", words + 1
        else:
            break
        if words > 4 or m.end() == at:
            break
        out.append(Field(kind, m.start(), m.end()))
        at = m.end()
    return []


def _is_field(line: str, m: re.Match[str]) -> bool:
    """ "Warning: ..." and "info | ..." are levels, "error in line 3" is prose."""
    return line[m.end() : m.end() + 1] in (":", "|") or line[m.end() : m.end() + 2] == " |"


def _named(text: str) -> tuple[str, str]:
    named = _NAMED.match(text)
    return (named[1], named[2]) if named and "//" not in text else ("", text)


def _parts(text: str) -> list[tuple[str, str]]:
    """The values in a field, each with its name if it has one."""
    return [_named(m[0]) for m in islice(_PART.finditer(text), 12)]


def _part(text: str, place: int) -> str:
    m = next(islice(_PART.finditer(text), place, None), None)
    return _named(m[0])[1] if m else ""


def _behind(line: str, fields: list[Field], group: bool, columns: int, bar: str = "|") -> tuple[list[Field], int]:  # fmt: skip
    """What comes between the level and the message: things in brackets, and columns between bars.
    With the place where the rest begins."""
    at = _BETWEEN.match(line, fields[-1].end).end()  # type: ignore[union-attr]
    out = []
    if group and (m := _GROUP.match(line, at)):
        out.append(Field("G", m.start(), m.end()))
        at = _BETWEEN.match(line, m.end()).end()  # type: ignore[union-attr]
    for _ in range(columns):
        end = line.find(bar, at)
        if end < 0:
            break
        out.append(Field("P", at, end))
        at = _BETWEEN.match(line, end).end()  # type: ignore[union-attr]
    return out, at


def learn(lines: Sequence[str]) -> dict[str, Any] | None:
    """How these lines are laid out, or None if they are not all laid out in one or a few ways."""
    rows = [(line, f) for line in lines if (f := _fields(line))]
    if len(rows) < 5 or len(rows) < _ENOUGH * len(lines):
        return None
    heads = Counter("".join(x.kind for x in f) for _l, f in rows)
    kept = [h for h, n in heads.most_common(6) if n >= max(3, 0.03 * len(rows))]
    rows = [(line, f) for line, f in rows if "".join(x.kind for x in f) in kept]
    if len(rows) < _ENOUGH * len(lines):
        return None
    n = len(rows)
    timed = sum(any(f.kind == "T" or _TIME.search(line, f.start, f.end) for f in fs) for line, fs in rows)  # fmt: skip
    if timed < 0.7 * n:
        return None  # "ERROR something": there is nothing to take apart
    group = sum(_behind(line, f, True, 0)[0] != [] for line, f in rows) >= 0.7 * n
    columns, bar = 0, "|"
    for one in _BARS:
        many = sorted(line.count(one, _behind(line, f, group, 0)[1]) for line, f in rows)
        if (k := min(8, many[n // 10])) > columns:  # nine of ten lines have so many
            columns, bar = k, one
    out: dict[str, Any] = {"heads": kept, "group": group, "columns": columns, "bar": bar}
    taken = [(line, [*f, *_behind(line, f, group, columns, bar)[0]]) for line, f in rows]
    out.update(_columns(taken, kept[0]))
    who = [m[1] for line, f in rows if (m := _LOGGER.match(line, _behind(line, f, group, columns, bar)[1]))]  # fmt: skip
    out["logger"] = len(who) >= 0.6 * n and len(set(who)) <= max(3, 0.6 * len(who))
    return out


def _head(fields: Sequence[Field]) -> str:
    kinds = "".join(f.kind for f in fields)
    return kinds[: kinds.find("L") + 1]


def _columns(rows: list[tuple[str, list[Field]]], head: str) -> dict[str, Any]:
    """Which value in which field names the program, and which the request."""
    values: dict[tuple[int, int], list[str]] = defaultdict(list)
    names: dict[tuple[int, int], Counter[str]] = defaultdict(Counter)
    same = [(line, f) for line, f in rows if _head(f) == head]
    for line, fields in same:
        for i, field in enumerate(fields):
            if field.kind in "GWP":
                for j, (name, value) in enumerate(_parts(line[field.start : field.end])):
                    values[(i, j)].append(value)
                    names[(i, j)][name] += 1
    n, out = len(same), {}
    whole = {at: v for at, v in values.items() if len(v) >= 0.8 * n}
    service: tuple[int, int] | None = None
    best = 0.0
    for at, found in whole.items():
        distinct, name = len(set(found)), names[at].most_common(1)[0][0]
        like = sum(
            bool(_NAME.match(v)) and not _THREAD.search(v) and not _ID.match(v) for v in found
        )
        if like < 0.8 * len(found) or distinct > max(3, 0.4 * len(found)):
            continue
        worth = 3.0 if _IS_SERVICE.search(name) else 0.0 if name else 1.0
        worth += 1.0 * (distinct > 1) + 0.5 * any("-" in v or "service" in v.lower() for v in found)
        if worth > best and worth > 1.0:
            service, best = at, worth
    if service is not None:
        out["service"] = list(service)
    fewest: int | None = None
    for at, found in whole.items():
        name, distinct = names[at].most_common(1)[0][0], len(set(found))
        given = [v for v in found if v.lower() not in ("n/a", "null", "none", "-", "")]
        if len(given) < 0.3 * len(found) or sum(bool(_ID.match(v)) for v in given) < 0.8 * len(
            given
        ):
            continue
        if name and not _IS_REQUEST.search(name):
            continue
        if service is not None and distinct > 1:  # the id of a machine goes with its program
            of = defaultdict(set)
            for v, s in zip(found, whole[service], strict=False):
                of[s].add(v)
            if sum(len(v) for v in of.values()) <= 1.2 * len(of):
                continue
        if distinct >= 2 and (fewest is None or distinct < fewest):
            fewest, out["request"] = distinct, list(at)
    return out


@dataclass(slots=True)
class Read:
    time: str
    level: str
    service: str
    message: str
    more: dict[str, str]


def read(line: str, layout: dict[str, Any]) -> Read | None:
    """The line taken apart as ``learn`` found it. None if this line is laid out in another way."""
    fields = _fields(line)
    head = _head(fields)
    if not fields or head not in layout["heads"]:
        return None
    level = _LEVEL.match(line, fields[-1].start)
    if level is None:
        return None
    behind, at = _behind(line, fields, bool(layout["group"]), layout["columns"], layout["bar"])
    fields = [*fields, *behind]
    time = next((line[f.start : f.end].strip("[]") for f in fields if f.kind == "T"), "")
    if not time:  # "(main) <2026-12-25 10:00:01> INFO"
        inside = (_TIME.search(line, f.start, f.end) for f in fields if f.kind == "G")
        time = next((m[0].strip("[]") for m in inside if m), "")
    found = {}
    if head == layout["heads"][0]:
        for what in ("service", "request"):
            if (place := layout.get(what)) and place[0] < len(fields):
                field = fields[place[0]]
                if value := _part(line[field.start : field.end], place[1]):
                    found[what] = value
    if layout.get("logger") and (m := _LOGGER.match(line, at)) and m.end() < len(line):
        found.setdefault("service", m[1])
        at = m.end()
    request = found.get("request", "")
    more = {"request": request} if _ID.match(request) else {}
    message = line[at:].strip() or line[fields[0].end :].strip()
    return Read(time, LEVELS[level[1].lower()], found.get("service", ""), message, more)
