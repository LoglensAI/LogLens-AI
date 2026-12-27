"""From unusual lines to problems a person can go through: few, each one once.

The detector works line by line. Three things make many lines one problem: the same message, a
message that differs only in a name (another user, another host), and the lines of one request
or job that went another way than the others.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone

from loglens.detection.grouping import AnomalyGroup, program
from loglens.detection.overall import FACT, covered, lasted
from loglens.detection.parser import says_a_failure
from loglens.detection.sequence import session_of
from loglens.detection.shown import MARKED_AS_INFO
from loglens.detection.stack import Stack, parse
from loglens.detection.taught import FINE, HARMLESS, family_of
from loglens.detection.templates import key_of, template_key
from loglens.detection.timeutil import time_of
from loglens.domain.failures import Explanation, explain
from loglens.domain.models import LogEntry
from loglens.domain.scoring import has_failure, needs_a_hand, only_counts
from loglens.domain.severity import get_severity

SESSION = "STEPS"  # shown in the place of the level
_SESSION = re.compile(r"^anomalous session (\S+): (.*)$", re.DOTALL)
_REPEATED = re.compile(r"(<\w+>)(?:[ ,]+\1)+")
_KEEP = 5_000
SMALLEST_FAMILY = 3  # messages


@dataclass
class Problem:
    level: str
    text: str
    count: int = 1
    service: str = ""
    first: datetime | None = None
    last: datetime | None = None
    reasons: list[str] = field(default_factory=list)
    score: float = 0.0
    template: str = ""
    variants: int = 1  # the same message with other names in it
    sessions: int = 0  # requests or jobs that went this other way
    new: bool = False  # not in the runs before
    hosts: frozenset[str] = frozenset()  # machines, if the lines name them
    family: str = ""  # the part of the program that says this and ``relatives``
    relatives: list[Problem] = field(default_factory=list)
    stack: Stack | None = None  # of one of its lines: which file and line is responsible
    times: list[float] = field(default_factory=list, repr=False)  # of its lines, for a picture

    @property
    def explanation(self) -> Explanation | None:
        """What kind of failure it is, in plain words."""
        if self.stack is not None and (found := explain(self.stack.error, self.stack.message)):
            return found
        return explain("", self.text) if get_severity(self.level) <= 4 else None

    @property
    def usual(self) -> bool:
        """Comes all the time in this log, and not more often than it does."""
        said = [r for r in self.reasons if r.startswith(("chronic pattern", "routine by own", "rate burst"))]  # fmt: skip
        return bool(said) and not any(r.startswith("rate") for r in said)

    @property
    def key(self) -> str:
        text = self.template or template_key(self.text)
        return hashlib.sha256(f"{self.level}|{self.service}|{text}".encode()).hexdigest()[:12]


def _join(into: Problem, p: Problem) -> None:
    into.stack = into.stack or p.stack
    into.times += p.times
    if p.score > into.score:
        into.score, into.reasons = p.score, p.reasons or into.reasons
    elif not into.reasons:
        into.reasons = p.reasons
    into.count += p.count
    into.variants += p.variants
    into.hosts |= p.hosts
    into.first = min((t for t in (into.first, p.first) if t is not None), default=None)
    into.last = max((t for t in (into.last, p.last) if t is not None), default=None)


def same_text(problems: Iterable[Problem]) -> list[Problem]:
    """Join problems with the same message."""
    out: dict[tuple[str, str, str], Problem] = {}
    for p in problems:
        key = (p.level.upper(), p.service, template_key(p.text))
        if key in out:
            _join(out[key], p)
            out[key].variants = 1
        else:
            out[key] = p
    return list(out.values())


def merge(problems: Iterable[Problem]) -> list[Problem]:
    """Join messages that differ in one word (in two, if they are long)."""
    near: dict[tuple, list[tuple[list[str], Problem]]] = defaultdict(list)
    out = []
    for p in sorted(problems, key=lambda p: -p.count):
        words = _REPEATED.sub(r"\1", p.template or template_key(p.text)).split()
        if p.sessions or len(words) < 5:
            out.append(p)
            continue
        allowed = 1 if len(words) < 10 else 2
        alike = near[(p.level, p.service, len(words))]
        for other, into in alike:
            if sum(a != b for a, b in zip(words, other, strict=True)) <= allowed:
                _join(into, p)
                break
        else:
            alike.append((words, p))
            out.append(p)
    return out


def by_family(problems: Sequence[Problem]) -> list[Problem]:
    """What one part of a program says in twenty ways ("pan_ips: ...") is read as one problem: the
    first of them, with the others behind it. What needs a hand, is fatal or is new stays."""
    of: dict[tuple[str, str, str], list[Problem]] = defaultdict(list)
    names = {}
    for p in problems:
        template = p.template or template_key(p.text)
        family = family_of(template)
        if family and not p.sessions and not p.new and get_severity(p.level) > 2 and not needs_a_hand(template):  # fmt: skip
            names[id(p)] = key = (p.level, p.service, family)
            of[key].append(p)
    out = []
    for p in problems:
        same = of[names[id(p)]] if id(p) in names else []
        if len(same) < SMALLEST_FAMILY:
            out.append(p)
        elif p is same[0]:
            p.family, p.relatives = names[id(p)][2], same[1:]
            out.append(p)
    return out


def _times(entries: Iterable[LogEntry]) -> tuple[datetime | None, datetime | None]:
    found = [t for t in (time_of(e) for e in entries) if t is not None]
    return (min(found), max(found)) if found else (None, None)


def clock_of(t: datetime) -> float:
    """Seconds since 1970 as the clock of the log shows them, wherever this computer is."""
    return t.replace(tzinfo=timezone.utc).timestamp()


def _seconds(entries: Sequence[LogEntry], most: int = 2_000) -> list[float]:
    step = max(1, len(entries) // most)
    return [clock_of(t) for e in entries[::step] if (t := time_of(e)) is not None]


def _between(a: LogEntry, n: int) -> list[float]:
    """Something that lasted from the time of this line to another."""
    first, last = lasted(a)
    if first is None or last is None:
        return []
    begin, end = clock_of(first), clock_of(last)
    return [begin + (end - begin) * i / max(1, n - 1) for i in range(n)]


def _by_session(anomalies: Sequence[LogEntry]) -> tuple[list[Problem], set[int]]:
    """One problem for all sessions that differ in the same way, and the places of their lines.
    A line that is a problem by itself is not among them."""
    why: dict[str, str] = {}
    for a in anomalies:
        for reason in a.anomaly_reasons or ():
            if m := _SESSION.match(reason):
                why[m[1]] = m[2]
    if not why:
        return [], set()
    lines: dict[str, list[int]] = defaultdict(list)
    for i, a in enumerate(anomalies):
        parts = (a.metadata or {}).get("scores") or {}
        alone = max((float(parts.get(k, 0.0)) for k in "NBPC"), default=1.0)
        if get_severity(a.level) > 3 and alone < 0.7:
            key = session_of(a)
            if key in why:
                lines[why[key]].append(i)
    out, used = [], set()
    for reason, places in lines.items():
        used.update(places)
        members = [anomalies[i] for i in places]
        first, last = _times(members)
        keys = list(dict.fromkeys(session_of(a) for a in members))
        out.append(Problem(
            SESSION, reason, len(places), first=first, last=last, sessions=len(keys),
            reasons=[f"such as {keys[0]}"], template=re.sub(r"[\d.]+%", "%", reason),
            score=max(a.anomaly_score for a in members),
        ))  # fmt: skip
    return out, used


def whole_kinds(
    entries: Iterable[LogEntry], wanted: set[tuple[str, str, str]]
) -> dict[tuple[str, str, str], list[LogEntry]]:
    """All lines of these kinds (level, program, template), also the ones nothing was special about."""
    out: dict[tuple[str, str, str], list[LogEntry]] = {k: [] for k in wanted}
    templates = {k[2] for k in wanted}
    for e in entries if wanted else ():
        if (template := key_of(e)) in templates:
            key = (e.level.upper(), program(e.service), template)
            if key in out:
                out[key].append(e)
    return out


def counts_whole(level: str, reasons: Iterable[str]) -> bool:
    """A warning or an error came as often as its lines are there. Of a burst, or of a healthy line
    in a strange place, only those count that belong to it."""
    if MARKED_AS_INFO in reasons:  # one line was told for all of them
        return True
    return get_severity(level) <= 4 and not any(r.startswith("rate burst") for r in reasons)


_REQUEST = re.compile(r"^[A-Z]{3,7} \S+ (\d{3})$")


def _typical(message: str, lines: Sequence[LogEntry]) -> str:
    """Of requests with 4,000 times status 500 and once 502, one with 500 is shown."""
    if not _REQUEST.match(message):
        return message
    status = Counter(m[1] for e in lines if (m := _REQUEST.match(e.message)))
    most = status.most_common(1)[0][0] if status else ""
    return next((e.message for e in lines if e.message.endswith(f" {most}")), message)


def problems_of(
    anomalies: Sequence[LogEntry], groups: Sequence[AnomalyGroup],
    entries: Iterable[LogEntry] = (),
) -> list[Problem]:  # fmt: skip
    """``groups`` hold the places of their lines in ``anomalies``; ``entries`` are all lines."""
    out, used = _by_session(anomalies)
    slower = {
        (program(a.service), fact["template"].removeprefix("slower "))
        for a in anomalies if (fact := (a.metadata or {}).get(FACT)) is not None and fact["template"].startswith("slower ")
    }  # fmt: skip
    refused = covered(anomalies)  # lines that are told as an attack, and not each by itself
    for i, a in enumerate(anomalies):
        if (fact := (a.metadata or {}).get(FACT)) is not None:
            used.add(i)
            out.append(Problem(
                a.level, a.message, fact["count"], program(a.service), *lasted(a),
                list(a.anomaly_reasons), a.anomaly_score, fact["template"],
                times=_between(a, 400 if fact["count"] > 2 else 1),
            ))  # fmt: skip
    whole = whole_kinds(
        entries,
        {
            (g.level, g.service, g.template)
            for g in groups
            if counts_whole(g.level, g.reasons or ())
        },
    )
    for g in groups:
        places = [i for i in g.indices if i not in used]
        if not places:
            continue
        lines = whole.get((g.level, g.service, g.template)) or []
        if len(lines) <= len(places):
            lines = [anomalies[i] for i in places]
        if (program(g.service), g.template) in slower and get_severity(g.level) > 4 and all(r.startswith("parameter") for r in g.reasons or ("",)):  # fmt: skip
            continue  # "took 29 times as long" says it for all of them
        if refused and sum(id(e) in refused for e in lines) > 0.8 * len(lines):
            continue
        first, last = _times(lines)
        reasons = [r for r in g.reasons or () if not _SESSION.match(r)]
        out.append(Problem(
            g.level, _typical(anomalies[places[0]].message, lines), len(lines), program(g.service), first, last,
            reasons, g.max_score, g.template,
            stack=stack_of(anomalies[i] for i in places[:20]), times=_seconds(lines),
            hosts=frozenset(h for i in places if (h := (anomalies[i].metadata or {}).get("host"))),
        ))  # fmt: skip
    return merge(out)


def stack_of(entries: Iterable[LogEntry]) -> Stack | None:
    """The stack trace of the first of these lines that has one."""
    for e in entries:
        text = e.raw or e.message
        if (stack := parse(text)) is not None:
            return stack
    return None


def is_failure(level: str, message: str, template: str) -> bool:
    """Is a kind of line about a failure, however its program calls it?"""
    if only_counts(message):
        return False
    severity = get_severity(level)
    if severity == 4:
        return has_failure(message)
    return severity < 4 or (severity <= 6 and says_a_failure(template, message))


def left_out(entries: Iterable[LogEntry], anomalies: Iterable[LogEntry]) -> list[Problem]:
    """Errors that are not reported because they come all the time. A person should know that
    they are there."""
    told = {id(a) for a in anomalies}
    # Of a kind that is told, the rest is counted there.
    known = {(a.level, program(a.service), key_of(a)) for a in anomalies}
    kinds: dict[tuple[str, str, str], Problem] = {}
    for e in entries:
        if id(e) in told or not is_failure(e.level, e.message, key_of(e)):
            continue
        if any(
            r == FINE or r.startswith((HARMLESS, "state printed")) for r in e.anomaly_reasons or ()
        ):
            continue
        service = program(e.service)
        key = (e.level, service, key_of(e))
        if key in known:
            continue
        if key in kinds:
            kinds[key].count += 1
        else:
            kinds[key] = Problem(e.level, e.message, 1, service)
    return sorted(kinds.values(), key=lambda p: -p.count)


def remember(problems: Sequence[Problem], known: dict | None, now: float) -> dict[str, int]:
    """Marks what earlier runs did not have. ``known`` is None for the first run. Returns what
    to keep for the next one."""
    if known is not None:
        for p in problems:
            p.new = p.key not in known
    kept = {**(known or {}), **{p.key: int(now) for p in problems}}
    return dict(sorted(kept.items(), key=lambda kv: -kv[1])[:_KEEP])


def in_order(problems: Sequence[Problem], by: str = "severity") -> list[Problem]:
    def stamp(t: datetime | None, missing: float) -> float:
        return t.timestamp() if t is not None else missing

    def severity(p: Problem) -> tuple:
        # Within a level new ones come first, and last what is there all the time; a session that went another way ranks as a warning.
        level = 4 if p.level == SESSION else max(2, get_severity(p.level))
        return (level, not p.new, p.usual, -round(p.score, 1), -p.count, p.service, p.text)

    keys = {
        "severity": severity,
        "recent": lambda p: -stamp(p.last, 0.0),
        "time": lambda p: stamp(p.first, float("inf")),
        "service": lambda p: (p.service, *severity(p)),
    }
    return sorted(problems, key=keys[by])  # type: ignore[arg-type]
