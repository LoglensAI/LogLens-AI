"""History of a computer or a log file, for ``why``, ``guard`` and ``wrapped``."""

from __future__ import annotations

import random
import re
import time
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field

from loglens.detection.firstsign import Crash, Event, History
from loglens.detection.parser import StreamParser
from loglens.detection.templates import parse_timestamp, template_key
from loglens.domain.models import LogEntry
from loglens.domain.redact import redact
from loglens.infrastructure.machine_log import STOPPED, Record, read_machine_log, shared_span

HOURS = 6.0
_FATAL = {"FATAL", "CRITICAL", "CRIT", "EMERG", "EMERGENCY", "ALERT", "PANIC"}
_CRASHED = re.compile(
    r"\b(?:kernel panic|panic:|segmentation fault|segfault|core dumped|out of memory|"
    r"OutOfMemoryError|terminated unexpectedly|crashed|unhandled exception)\b",
    re.IGNORECASE,
)


@dataclass
class Source:
    """A readable history and where it came from."""

    name: str
    history: History
    local_time: bool  # a file's timestamps are shown as written
    windows: bool = False
    problem: str = ""
    records: list[Record] = field(default_factory=list)

    @property
    def days(self) -> float:
        t = self.history.times
        return (t[-1] - t[0]) / 86400 if t else 0.0

    def clock(self, when: float, fmt: str = "%d %b %H:%M") -> str:
        return time.strftime(fmt, time.localtime(when) if self.local_time else time.gmtime(when))


# Logged all day by healthy computers, and documented as safe to ignore.
_HARMLESS = {"Microsoft-Windows-DistributedCOM:10016", "DCOM:10016"}


def record_event(r: Record) -> Event:
    if r.code:  # Windows numbers its events; the values in them vary
        return Event(r.time, f"{r.source}:{r.code}", r.source, r.text)
    return Event(r.time, f"{r.source}:{template_key(r.text)}", r.source, r.text)


def from_records(name: str, records: Iterable[Record], hours: float = HOURS, **more) -> Source:
    rows = shared_span(list(records))
    events = [record_event(r) for r in rows if not r.crash]
    events = [e for e in events if e.key not in _HARMLESS]
    crashes = [Crash(r.time, r.crash, r.text) for r in rows if r.crash]
    history = History(events, crashes, hours or HOURS)
    return Source(name, history, True, records=rows, **more)


def this_computer(days: float = 90, hours: float = 0) -> Source:
    log = read_machine_log(days)
    return from_records(
        f"this computer ({log.system})",
        log.records,
        hours,
        windows=log.system == "Windows",
        problem=log.problem,
    )


def entry_event(entry: LogEntry) -> Event | None:
    when = parse_timestamp(entry.timestamp)
    if when is None:
        return None
    key = f"{entry.service}:{template_key(entry.message)}"
    return Event(when, key, entry.service, entry.message.splitlines()[0][:300])


def log_file(path: str, hours: float = 0, pattern: str = "") -> Source:
    """A log file. A crash is a fatal line, or one that matches ``pattern``."""
    wanted = re.compile(pattern, re.IGNORECASE) if pattern else None
    events, crashes = [], []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for entry in StreamParser().parse_all(line.rstrip("\n") for line in fh):
            if not entry.message:
                continue
            event = entry_event(entry)
            if event is None:
                continue
            if wanted:
                if wanted.search(entry.raw or entry.message):
                    crashes.append(Crash(event.time, f"'{pattern}'", event.text))
                    continue
            elif entry.level.upper() in _FATAL or _CRASHED.search(entry.message):
                crashes.append(Crash(event.time, event.text[:100], event.text))
                continue
            events.append(event)
    if not wanted:  # the same failure with other numbers in it is one kind
        names: dict[str, str] = {}
        crashes = [
            Crash(c.time, names.setdefault(template_key(c.text), c.kind), c.text) for c in crashes
        ]
    times = [e.time for e in events]
    span = (max(times) - min(times)) / 3600 if times else 0
    source = Source(
        path, History(events, crashes, hours or min(HOURS, max(span / 60, 0.02))), False
    )
    if not times:
        source.problem = "No lines with a readable date and time were found in this file."
    return source


def follow_file(path: str) -> Iterator[Event | None]:
    """New events of a growing file; None when there is nothing new right now."""
    parser = StreamParser()
    fh = open(path, encoding="utf-8", errors="replace")  # noqa: SIM115 — closed below
    fh.seek(0, 2)
    try:
        while True:
            line = fh.readline()
            if line:
                entry = parser.feed(line.rstrip("\n"))
            else:
                entry = parser.flush()
                if entry is None:
                    yield None
                    try:
                        with open(path, encoding="utf-8", errors="replace") as again:
                            again.seek(0, 2)
                            shrunk = again.tell() < fh.tell()
                    except OSError:
                        continue
                    if shrunk:  # rotated or emptied: start over from the top
                        fh.close()
                        fh = open(path, encoding="utf-8", errors="replace")  # noqa: SIM115
                    continue
            if entry is not None and entry.message:
                event = entry_event(entry)
                yield event or Event(
                    time.time(), f"{entry.service}:{template_key(entry.message)}", entry.service,
                    entry.message,
                )  # fmt: skip
    finally:
        fh.close()


def recent_events(seconds: float) -> list[Event]:
    log = read_machine_log(seconds / 86400, crashes=False)
    return [record_event(r) for r in log.records if not r.crash]


def demo_source(days: int = 90) -> Source:
    """A made-up laptop whose drive hiccups a few hours before it goes down."""
    rnd = random.Random(7)
    now = time.time()
    start = now - days * 86400
    records = []
    usual = [
        ("DNS Client", "Name resolution timed out", 3.0),
        ("Printer", "The print queue could not be reached", 0.8),
        ("Bluetooth", "Headset disconnected", 2.0),
        ("Update", "Retrying the download", 0.6),
        ("Wi-Fi", "The connection was lost for a moment", 4.0),
        ("Time", "The clock could not be synchronised", 0.3),
    ]
    for source, text, per_day in usual:
        at = start
        while (at := at + rnd.expovariate(per_day) * 86400) < now:
            records.append(Record(at, source, "", text))
    for days_ago in (71, 52, 33, 15, 2):
        crash = now - days_ago * 86400 + rnd.uniform(-4, 4) * 3600
        records.append(Record(crash, "power", "", "", STOPPED["power"]))
        lead = rnd.uniform(1.6, 4.4) * 3600
        records.append(Record(crash - lead, "disk", "", "The drive took too long to answer"))
        if days_ago != 52:
            records.append(Record(crash - lead * 0.4, "storage", "", "Reset to device was issued"))
    for days_ago in (64, 41, 20):
        records.append(Record(now - days_ago * 86400, "app", "", "", "photoshop.exe crashed"))
    return from_records("a made-up laptop", sorted(records, key=lambda r: r.time))


# --------------------------------------------------------------------------- #
# wrapped
# --------------------------------------------------------------------------- #


@dataclass
class YearCard:
    year: int
    days: int
    crashes: int = 0
    top_crasher: tuple[str, int] | None = None
    calm_days: int = 0  # longest stretch without a crash
    noisiest: tuple[str, int] | None = None
    warnings: int = 0
    worst_hour: int | None = None
    runs: int = 0
    failed: int = 0
    fixed: int = 0
    blamed: int = 0
    title: str = ""


def year_card(source: Source, stats: dict, names: bool = True) -> YearCard:
    """This year in numbers, from what is really in the log."""
    year = time.localtime().tm_year
    first_day = time.mktime((year, 1, 1, 0, 0, 0, 0, 0, -1))
    events = [e for e in source.history.events if e.time >= first_day]
    crashes = [c for c in source.history.crashes if c.time >= first_day]
    times = [e.time for e in events] + [c.time for c in crashes]
    card = YearCard(year, 0)
    if times:
        begin, now = min(times), time.time()
        card.days = max(1, round((now - begin) / 86400))
        stops = [begin, *sorted(c.time for c in crashes), now]
        card.calm_days = int(max(b - a for a, b in zip(stops, stops[1:], strict=False)) / 86400)
    card.crashes, card.warnings = len(crashes), len(events)
    kinds = Counter(c.kind for c in crashes)
    if kinds:
        kind, n = kinds.most_common(1)[0]
        app = re.sub(r" (?:crashed|stopped responding|was killed: out of memory)$", "", kind)
        app = "The computer itself" if kind.startswith("the ") else redact(app)[:32]
        card.top_crasher = (app if names else "One app", n)
    sources = Counter(e.source for e in events)
    if sources:
        name, n = sources.most_common(1)[0]
        name = name.removeprefix("Microsoft-Windows-")
        card.noisiest = (redact(name)[:32] if names else "One service", n)
        card.worst_hour = Counter(time.localtime(e.time).tm_hour for e in events).most_common(1)[0][
            0
        ]
    mine = stats.get(str(year), {})
    card.runs, card.failed = int(mine.get("runs", 0)), int(mine.get("failed", 0))
    card.fixed, card.blamed = int(mine.get("fixed", 0)), int(mine.get("blamed", 0))
    card.title = _title(card)
    return card


def _title(card: YearCard) -> str:
    per_month = card.crashes / max(card.days / 30, 1)
    if card.days < 7:
        return "Freshly unboxed"
    if card.crashes == 0:
        return "The Unshakeable"
    if card.failed >= 100:
        return "The Relentless Debugger"
    if per_month >= 8:
        return "The Drama Queen"
    if card.worst_hour is not None and (card.worst_hour >= 23 or card.worst_hour <= 4):
        return "The Night Owl"
    return "The Survivor" if per_month >= 2 else "The Steady One"
