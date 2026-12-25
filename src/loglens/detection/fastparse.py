"""Reads lines as :func:`parse_line` does, several times faster.

Logs repeat themselves: 200,000 lines of a computer cluster have 600 different *forms*, that is
the line with every digit as 0. Lines of one form have their time, program and message at the same
places. So the parser reads a form once, and for all other lines of it the pieces are cut out.

The places are found by reading the line with other digits, and are only used when they give the
same as the parser for a real line. A line for which this is not certain goes to the parser.
"""

from __future__ import annotations

import random
import re
from collections.abc import Callable, Iterable
from typing import Any

from loglens.detection.forms import form as form_of
from loglens.detection.forms import numbers_that_matter
from loglens.detection.parser import parse_line
from loglens.detection.templates import DIGIT_X, key_of, shape, template_key
from loglens.domain.models import LogEntry

# In these formats the parser has to look at every line anyway.
_EVERY_LINE = {"JSON", "UNKNOWN"}
_MOST_FORMS = 50_000
_LONGEST = 4_000
_WORTH_IT = 3  # learning costs as much as reading eight lines

_DIGITS = "".join(random.Random(7).choices("123456789", k=16_001))
_DIGIT = re.compile(r"\d")
_HPC_TIME = re.compile(r"\d{4}-\d\d-\d\d-\d\d\.\d\d\.\d\d(?:\.\d+)?")
_HPC_DAY = re.compile(r"\d{4}\.\d\d\.\d\d")
_CLOCK = re.compile(r"\d\d:\d\d:\d\d")

Cut = Callable[[str], str]
Make = Callable[[str], LogEntry]


def _other_digits(line: str, turn: int) -> str:
    """The same form with other digits. The first of a run stays: a time in seconds begins with 1."""
    out, before = list(line), False
    keep = numbers_that_matter(line.encode()) if line.isascii() else []
    for i, c in enumerate(line):
        digit = "0" <= c <= "9"
        if digit and before:
            out[i] = _DIGITS[i + turn * _LONGEST]
        before = digit
    for a, b in keep:
        out[a:b] = line[a:b]
    return "".join(out)


def _time_of_cluster(line: str, value: str) -> Cut | None:
    """The times of the HPC format are put together from pieces of the line."""
    if (m := _HPC_TIME.search(line)) is not None:
        a, b = m.span()

        def ras(s: str) -> str:
            return f"{s[a : a + 10]}T{s[a + 11 : a + 13]}:{s[a + 14 : a + 16]}:{s[a + 17 : b]}"

        if ras(line) == value:
            return ras
    day = _HPC_DAY.search(line)
    clock = _CLOCK.search(line, day.end()) if day else None
    if day and clock:
        d, c = day.start(), clock.start()

        def syslog(s: str) -> str:
            return f"{s[d : d + 4]}-{s[d + 5 : d + 7]}-{s[d + 8 : d + 10]}T{s[c : c + 8]}"

        if syslog(line) == value:
            return syslog
    return None


class FastParser:
    """``parse`` gives what ``parse_line(line, fmt, layout)`` gives."""

    def __init__(self, fmt: str, layout: dict | None = None):
        self.fmt, self.layout = fmt, layout
        self._forms: dict[bytes, Make | int] = {}
        self._templates: dict[bytes, str] = {}
        self._fast = fmt not in _EVERY_LINE

    def parse(self, line: str) -> LogEntry | None:
        if self._fast:
            form = form_of(line.encode("utf-8", "replace"))
            make = self._forms.get(form)
            if callable(make):
                return make(line)
            if make is None:
                if len(self._forms) >= _MOST_FORMS:
                    self._forms.clear()
                    self._templates.clear()
                self._forms[form] = 1
            elif make >= _WORTH_IT:
                self._forms[form] = self._learn(line, form)
            elif make:
                self._forms[form] = make + 1
            entry = parse_line(line, self.fmt, self.layout)
            if entry is not None:  # the template is the same for all lines of a form
                known = self._templates.get(form)
                if known is None:
                    self._templates[form] = key_of(entry)
                else:
                    entry.template = known
            return entry
        return parse_line(line, self.fmt, self.layout)

    def parse_all(self, lines: Iterable[str]) -> list[LogEntry]:
        read = self.parse
        return [e for line in lines if (e := read(line)) is not None]

    def _learn(self, line: str, form: bytes) -> Make | int:
        if line != line.strip() or len(line) > _LONGEST or line[:1] == "<":
            return 0
        if (b"0x" in form or b"0X" in form) and DIGIT_X.search(line):
            return 0  # 3x is not 0x, but they have one form
        probes = [_other_digits(line, turn) for turn in range(3)]
        read = [parse_line(p, self.fmt, self.layout) for p in probes]
        first = read[0]
        if first is None or any(e is None or e.level != first.level for e in read):
            return 0

        def cut(get: Callable[[LogEntry], Any]) -> str | Cut | None:
            """The value itself when it is always the same, or how to cut it out of a line."""
            values = [get(e) for e in read if e is not None]
            if any(not isinstance(v, str) for v in values):
                return None
            if values[0] == values[1] == values[2] and not _DIGIT.search(values[0]):
                return str(values[0])
            places = None
            for p, v in zip(probes, values, strict=True):
                here, at = set(), p.find(v)
                while at >= 0:
                    here.add(at)
                    at = p.find(v, at + 1)
                places = here if places is None else places & here
            if not places or len(places) != 1:
                if get is _said:
                    return _rest_of_line(probes[0], values[0])
                return _time_of_cluster(probes[0], values[0]) if get is _when else None
            a = places.pop()
            b = a + len(values[0])
            return lambda s: s[a:b]

        when, service, message = cut(_when), cut(lambda e: e.service), cut(_said)
        more = {k: cut(lambda e, k=k: e.metadata.get(k)) for k in first.metadata}  # type: ignore[misc]
        if when is None or service is None or message is None or None in more.values():
            return 0
        make = _maker(first, when, service, message, more)  # type: ignore[arg-type]
        for text in (line, *probes):
            if make(text) != parse_line(text, self.fmt, self.layout):
                return 0
        return make


def _when(e: LogEntry) -> str:
    return e.timestamp


def _said(e: LogEntry) -> str:
    return e.message


def _rest_of_line(line: str, value: str) -> Cut | None:
    """A message in which several blanks became one."""
    first = value.split(" ", 1)[0]
    at = line.find(first)
    while first and at >= 0:
        if " ".join(line[at:].split()) == value:
            return lambda s: " ".join(s[at:].split())
        at = line.find(first, at + 1)
    return None


def _maker(
    like: LogEntry, when: str | Cut, service: str | Cut, message: str | Cut,
    more: dict[str, str | Cut],
) -> Make:  # fmt: skip
    level, parsed, template = like.level, like.parsed, template_key(like.message)
    digits = shape(like.message)
    get_when = when if callable(when) else lambda _s: when
    get_service = service if callable(service) else lambda _s: service
    get_message = message if callable(message) else lambda _s: message
    fixed = {k: v for k, v in more.items() if not callable(v)}
    cuts = [(k, v) for k, v in more.items() if callable(v)]
    if not cuts:
        return lambda s: LogEntry(
            get_when(s), level, get_service(s), get_message(s), s, parsed, dict(fixed), 0.0, [], template, digits
        )  # fmt: skip

    def make(s: str) -> LogEntry:
        meta = {k: v(s) for k, v in cuts}
        return LogEntry(
            get_when(s), level, get_service(s), get_message(s), s, parsed, {**fixed, **meta}, 0.0, [], template, digits
        )  # fmt: skip

    return make
