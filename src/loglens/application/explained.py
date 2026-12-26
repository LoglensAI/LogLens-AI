"""What broke, where, and what to look at: the same words on the screen, in an alert, in JSON
and in Grafana."""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any

from loglens.detection.stack import Stack, parse
from loglens.domain.failures import Explanation, explain
from loglens.domain.models import Anomaly
from loglens.domain.severity import get_severity

# Lines that are only ever a part of a stack trace, in any language.
_PART = re.compile(
    rb"""^(?:\s+at\s\S|\s+File\s"|Traceback\s\(most|Caused\sby:\s|Suppressed:\s|\s+\.\.\.\s\d+\s(?:more|common)|\s+--->\s|\s+---\sEnd\sof
    |goroutine\s\d+\s\[|\[signal\sSIG|created\sby\s[\w./]|\s+[^\s:]{1,300}\.go:\d+|\#\d{1,4}\s{1,10}\S|\s*from\s[^\s:]{1,300}:\d+:in\s|[^\s:]{1,300}\.(?:rb|erb|rake|ru):\d+:in\s[^\n]{1,200}'\s*$|Stack\strace:\s*$|stack\sbacktrace:\s*$
    |\s+\d{1,4}:\s{1,20}\S+(?:::|\s-\s)|\s+\([\w\s.]{1,60}\)\s\S{1,200}\.exs?:\d+:|\s+thrown\sin\s|During\shandling\sof\sthe\sabove|The\sabove\sexception\swas|note:\srun\swith\s`RUST
    |[\w$./<>-]{0,120}@(?:https?|file)://\S{1,300}:\d+:\d+$
    |[\w./-]{1,200}\.(?:\(\*?[\w.]{1,100}\)\.)?[\w.\[\]]{1,120}\((?:0x[\da-f]|\{0x|\.\.\.\)))""",
    re.VERBOSE,
)
_NAMED = re.compile(rb"^\s{0,8}(?:[A-Za-z_$][\w$]{0,100}[.:\\]{1,2}){0,12}[A-Za-z_$][\w$]{0,100}(?:Error|Exception|Exit|Interrupt|Throwable|Failure|Timeout)\b(?::\s|:?\s*$)")  # fmt: skip
_ANY = re.compile(rb"\n(?:\s+at\s|\s+File \"|Traceback \(|Caused by:|goroutine \d|#\d{1,4} |\s*from \S+:\d+:in |[^\s:]{1,300}\.(?:rb|erb|rake|ru):\d+:in |stack backtrace:|Stack trace:|\s+\(\w[\w .]{0,50}\) \S+\.exs?:|\S*@https?://)|^(?:Traceback|goroutine )")  # fmt: skip
_BAD = re.compile(rb"(?i)\b(?:err(?:or)?|fatal|crit(?:ical)?|severe|warn(?:ing)?|panic(?:ked)?|exception|uncaught|unhandled|fail(?:ed|ure)?|terminated|abort(?:ed)?)\b")  # fmt: skip


def fold(blob: bytes, lines: Sequence[bytes]) -> dict[int, tuple[int, int]]:
    """In a stream every line comes alone. This finds the stack traces: place of the line that
    stands for one -> its first line and the one after its last. The others are a part of it."""
    if _ANY.search(blob) is None:
        return {}
    out: dict[int, tuple[int, int]] = {}
    i, n = 0, len(lines)
    while i < n:
        if not _PART.match(lines[i]):
            i += 1
            continue
        begin = i
        while begin and _NAMED.match(lines[begin - 1]) and i - begin < 3:
            begin -= 1  # "java.lang.IllegalStateException: ..." heads the frames
        end = i
        while end < n and end - begin < 400:
            x = lines[end]
            if _PART.match(x) or x[:1] in (b" ", b"\t") or _NAMED.match(x) or not x.strip():
                end += 1
            else:
                break
        while end > i + 1 and not lines[end - 1].strip():
            end -= 1
        head = begin - 1
        if head >= 1 and not lines[head].strip():
            head -= 1
        if head >= 1 and b"panicked at" in lines[head - 1]:  # Rust says why in the second line
            head -= 1
        if head >= 0 and _BAD.search(lines[head][:300]):
            out[head] = (head, end)
        elif lines[begin][:9] == b"Traceback" or lines[i][:9] == b"Traceback":
            last = next((k for k in range(end - 1, begin, -1) if lines[k][:1] not in (b" ", b"\t")), begin)  # fmt: skip
            out[last] = (begin, end)
        else:
            out[begin] = (begin, end)
        i = max(end, i + 1)
    return out


def look_at(text: str, message: str = "", level: str = "ERROR") -> tuple[Stack | None, Explanation | None]:  # fmt: skip
    """``text``: the whole entry. ``message``: its first line without time and level."""
    stack = parse(text)
    known = explain(stack.error, stack.message) if stack is not None else None
    if known is None and get_severity(level) <= 4:
        known = explain("", message or text.split("\n", 1)[0])
    return stack, known


def facts(text: str, message: str = "", level: str = "ERROR") -> dict[str, Any]:
    stack, known = look_at(text, message, level)
    failure = {"kind": known.kind, "title": known.title, "what": known.what, "look": known.look, "sure": known.sure} if known else None  # fmt: skip
    return {"failure": failure, "stack": stack.as_dict() if stack else None}


def in_words(stack: Stack | None, known: Explanation | None) -> list[str]:
    """For an alert: at most four short lines."""
    out = []
    if stack is not None and (place := stack.place) is not None:
        if stack.error:
            out.append(f"{stack.error}: {stack.message}"[:200] if stack.message else stack.error)
        out.append(f"Where: {place.where}" + (f" in {place.func[:80]}" if place.func else ""))
        if place.code:
            out.append(f"Code: {place.code[:160]}")
    if known is not None:
        out.append(f"What: {known.what}")
        out.append(f"Look: {known.look}")
    return out


def explain_alert(a: Anomaly, text: str = "") -> Anomaly:
    """Adds where and what to an anomaly that is about to be told."""
    if a.details or a.entry is None:
        return a
    text = text or a.entry.raw or a.message
    a.details = in_words(*look_at(text, a.message, a.level))
    if "\n" in text:
        a.raw = text
    return a
