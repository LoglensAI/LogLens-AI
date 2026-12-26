"""How findings look on the screen: the answer first, one problem per number, plain words."""

from __future__ import annotations

import re
import shutil
from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Any

from rich.console import Console
from rich.text import Text

from loglens.application.problems import SESSION, Problem, by_family, in_order, merge
from loglens.detection.grouping import program
from loglens.detection.stack import lines_around
from loglens.detection.timeutil import time_of
from loglens.domain.models import Anomaly
from loglens.domain.severity import get_severity
from loglens.domain.wording import plain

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


def style_of(level: str) -> str:
    if level == SESSION:
        return "magenta"
    severity = get_severity(level)
    return "bold red" if severity <= 2 else "red" if severity == 3 else "yellow" if severity == 4 else "cyan"  # fmt: skip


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


def spoken(family: str) -> str:
    """ "thh(<num>):" as a person would write it."""
    return re.sub(r"<\w+>", "…", family).rstrip(":")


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


def _when(p: Problem, end: datetime | None) -> str:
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


def headline(problems: int, new: int, lines: int) -> Text:
    if not problems:
        return Text.assemble(
            ("✓ Nothing unusual", "green"), f" in {lines:,} line{'' if lines == 1 else 's'}."
        )
    kinds = "1 problem" if problems == 1 else f"{problems:,} problems"
    out = Text.assemble((kinds, "bold red"), f" in {lines:,} line{'' if lines == 1 else 's'}")
    if new:
        out.append(f", {'all' if new == problems else f'{new:,}'} new since the last run")
    return out


def show(
    out: Console, problems: list[Problem], *, lines: int, limit: int = 20, total: int | None = None,
    note: str = "", order: str = "severity", always: Sequence[Problem] = (), verbose: bool = False,
) -> None:  # fmt: skip
    """``problems`` in the order they are to be read; ``total`` if there are more than given."""
    left_out = 0 if total is None else total - len(problems)
    if left_out <= 0:
        problems = in_order(merge(problems), order)
        if not verbose:
            problems = by_family(problems)
    total = len(problems) + max(0, left_out)
    out.print()
    out.print(headline(total, sum(p.new for p in problems), lines))
    if note:  # counted again: some of them are one problem in this list
        fatal = sum(p.level != SESSION and get_severity(p.level) <= 2 for p in problems)
        note = re.sub(r"\d+ fatal problems?", f"{fatal} fatal problem{'' if fatal == 1 else 's'}", note)  # fmt: skip
        out.print(Text(note, style="bold"))
    if not problems:
        _always(out, always, verbose)
        out.print()
        return
    ends = [p.last for p in problems if p.last is not None]
    end = max(ends) if ends else None
    shown = problems[:limit]
    services = [p.service for p in shown if p.service and p.service != "unknown"]
    wide = min(max(map(len, services), default=0), 24)
    number = len(str(len(shown)))
    width = out.width if out.is_terminal else max(out.width, shutil.get_terminal_size((120, 24)).columns)  # fmt: skip
    for i, p in enumerate(shown, 1):
        level = p.level.upper()
        level = "FATAL" if get_severity(level) <= 2 else level
        head = Text(f"\n{i:>{number}}  ")
        head.append(f"{level:<5} ", style=style_of(p.level))
        if wide:
            service = "" if p.service == "unknown" else p.service
            head.append(f"{service[:wide]:<{wide}}  ", style="cyan")
        room = max(30, 2 * width - len(head) - 1)  # at most two rows
        text = essence(clean(p.text))
        head.append(text if len(text) <= room else text[: room - 1] + "…", style="bold")
        out.print(head, soft_wrap=not out.is_terminal)
        said = [_when(p, end)]
        if p.variants > 1:
            said.append(f"{p.variants} variants")
        if len(p.hosts) > 1:
            said.append(f"on {len(p.hosts):,} machines")
        row = Text(" " * (number + 2) + "; ".join([*said, *plain(p.reasons)]), style="dim")
        if p.new:
            row = Text.assemble(" " * (number + 2), ("NEW  ", "bold yellow"), row.plain.strip())
        out.print(row, soft_wrap=not out.is_terminal)
        if p.stack is not None:
            _stack(out, p, number + 2)
        if p.relatives:
            more = f"{len(p.relatives)} more messages from {spoken(p.family)}, {sum(r.count for r in p.relatives):,} lines"
            out.print(Text(" " * (number + 2) + f"and {more} (-v lists them)", style="dim"), soft_wrap=not out.is_terminal)  # fmt: skip
    if total > len(shown):
        out.print(f"\n[dim]{total - len(shown):,} more: --limit {max(total, limit * 2)}[/dim]")
    if always:
        out.print()
        _always(out, always, verbose)
    out.print()


def _stack(out: Console, p: Problem, indent: int) -> None:
    """What broke, in which file and line, and what the code there says."""
    stack, place, pad = p.stack, p.stack.place if p.stack else None, " " * indent
    if stack is None or place is None:
        return

    def row(*parts: str | tuple[str, str]) -> None:
        out.print(Text.assemble(pad, *parts), soft_wrap=not out.is_terminal)

    known = p.explanation
    error = clean(f"{stack.error}: {stack.message}" if stack.message else stack.error)
    if stack.error and error[:200] not in clean(p.text):
        row((error if len(error) <= 160 else error[:159] + "…", "red"))
    if known is not None:
        row(known.what)
    said = "at   " if place.own else "in   "
    where = [("" if place.own else "the library, at ", "dim"), (clean(place.file), "bold cyan")]
    if place.line is not None:
        where.append((f", line {place.line}", "bold cyan"))
    if place.func:
        where.append((f", in {clean(place.func)[:80]}", "cyan"))
    row((said, "dim"), *where)
    code = place.code or next((text for _n, text in lines_around(place)), "")
    if code.strip():
        row("     ", (f"{place.line}", "dim"), " │ ", (clean(code.strip())[:140], "yellow"))
    if stack.callers:
        row(("     called from " + ", then ".join(f"{clean(f.name)}:{f.line}" for f in stack.callers[:3]), "dim"))  # fmt: skip
    if stack.raised_in:
        row((f"     noticed by {clean(stack.raised_in)}, a library that this line calls", "dim"))
    if stack.outer:
        row((f"     it led to {clean(stack.outer[-1][0])}", "dim"))
    if known is not None and known.sure:
        row(("look ", "dim"), (known.look, "green"))


def _always(out: Console, always: Sequence[Problem], verbose: bool) -> None:
    if not always:
        return
    n, kinds = sum(p.count for p in always), len(always)
    what = "error " if all(get_severity(p.level) <= 3 for p in always) else ""
    of = "" if what else " of failures"  # some of them are marked as warnings or information
    out.print(Text(
        f"Not in this list: {n:,} {what}line{'' if n == 1 else 's'} of {kinds:,} "
        f"kind{'' if kinds == 1 else 's'}{of} that come{'s' if n == 1 else ''} all the time:",
        style="dim",
    ))  # fmt: skip
    most = 10 if verbose else 5
    for p in sorted(always, key=lambda p: -p.count)[:most]:
        service = "" if p.service in ("", "unknown") else f"{p.service}  "
        out.print(Text(f"  {p.count:>7,} x  {service}{essence(clean(p.text))[:100]}", style="dim"))
    if len(always) > most:
        out.print(Text(f"  and {len(always) - most:,} more kinds{'' if verbose else ' (-v)'}", style="dim"))  # fmt: skip


_ORIGIN = {
    "your_code": "your code", "dependency": "a package", "upstream_service": "another service",
    "system": "the system",
}  # fmt: skip
_IMPACT = {"blocking": ("this stopped the work", "red"), "non-blocking": ("it went on afterwards", "green")}  # fmt: skip


def alert(out: Console, a: Anomaly) -> None:
    """One line, and a second one if there is something to add."""
    when = time_of(a)
    level = "FATAL" if get_severity(a.level) <= 2 else a.level.upper()
    head = Text(f"{when:%H:%M:%S}  " if when else "", style="dim")
    head.append(f"{level:<5} ", style=style_of(a.level))
    if a.service not in ("", "unknown"):
        head.append(f"{program(a.service)}  ", style="cyan")
    text = essence(clean(a.message[:4_000]))
    head.append(text if len(text) <= 500 else text[:499] + "…", style="bold")
    out.print(head, soft_wrap=not out.is_terminal)
    why = plain(a.reasons)
    if why:
        out.print(Text(" " * (10 if when else 0) + "; ".join(why), style="dim"))


def explain(
    out: Console, records: list[dict[str, Any]], where: str, undated: int, *, top: int, short: bool
) -> None:  # fmt: skip
    """The problems of a time window, each with its place in the code and its consequences."""
    out.print()
    n = len(records)
    if not n:
        out.print(Text.assemble(("✓ Nothing unusual", "green"), f" in {where}."))
    else:
        out.print(Text.assemble((f"{n:,} problem{'' if n == 1 else 's'}", "bold red"), f" in {where}"))  # fmt: skip
    if undated:
        out.print(
            f"[dim]Without a time, so not in here: {undated:,} unusual line{'' if undated == 1 else 's'}.[/dim]"
        )
    ends = [r["_last_dt"] for r in records if r["_last_dt"]]
    end = max(ends) if ends else None
    rows: list[tuple[str, Text | str]]
    for i, r in enumerate(records[:top], 1):
        p = Problem(r["level"], r["message"], r["count"], r["service"], r["_first_dt"], r["_last_dt"], r["reasons"])  # fmt: skip
        level = "FATAL" if get_severity(p.level) <= 2 else p.level.upper()
        head = Text.assemble(f"\n{i}  ", (f"{level} ", style_of(p.level)))
        if p.service not in ("", "unknown"):
            head.append(f"{p.service}  ", style="cyan")
        head.append(essence(clean(p.text)), style="bold")
        out.print(head)
        diag, site = r["_diag"], r["_site"]
        when = Text(_when(p, end))
        if len(set(r["sparkline"])) > 2:
            when.append(f"  {r['sparkline']}", style="cyan")
        rows = [("When", when)]
        said, colour = _IMPACT.get(r["impact"], ("", ""))
        if said and get_severity(p.level) <= 4:
            more = "  (later lines of it are normal)" if "recovery" in r["impact_reason"] else ""
            rows.append(("So", Text.assemble((said, colour), (more, "dim"))))
        origin = _ORIGIN.get(r["origin"], "")
        if origin:
            rows.append(("From", f"{origin}{': ' + clean(str(r['origin_detail'])) if r.get('origin_detail') else ''}"))  # fmt: skip
        if site is not None:
            place = clean(site.file) + (f":{site.line}" if site.line is not None else "")
            whose = {"application": "  your code", "library": "  inside a package"}
            rows.append(("Line", Text.assemble((place, "magenta"), f" in {clean(site.func)}" if site.func else "", (whose.get(diag.trace_kind, ""), "green"))))  # fmt: skip
        if diag.exception_type and diag.exception_type not in p.text:
            rows.append(("Error", clean(diag.exception_type)))
        if not short:
            if len(r["trace"]) > 1:
                rows.append(
                    (
                        "Path",
                        clean(
                            " → ".join(re.sub(r"\S*[/\\](?=[^/\\\s]+)", "", t) for t in r["trace"])
                        ),
                    )
                )
            why = plain(r["reasons"])
            if why:
                rows.append(("Why", "; ".join(why)))
        for name, value in rows:
            line = value if isinstance(value, Text) else Text(value)
            out.print(Text.assemble((f"   {name:<6}", "dim"), line))
    out.print()
