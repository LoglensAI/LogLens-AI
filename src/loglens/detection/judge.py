"""Decides about a running stream: what is worth an alert, and what was told already.

Used by everything that looks at lines as they come: ``loglens watch``, the SDK, ``serve`` and
``agent``. Every line belongs to a *kind*: its text without numbers and names. An alert means:

* an error or failure of a kind that was not there before, or not for a long time
* a known kind that comes many times more often than usual
* a request, job or block that went another way than the others
* something that takes much longer than usual
* a line that always came and does not come any more

One problem is one alert. State that is printed along with a crash belongs to the crash. A problem
that goes on is told again after five minutes, then half an hour, three hours and a day, each time
with the number of lines since.
"""

from __future__ import annotations

import math
import re
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING

import numpy as np

from loglens.detection import attacks, shifts
from loglens.detection.dumps import looks_like_state, tells_a_failure
from loglens.detection.grouping import program
from loglens.detection.live_sessions import SessionWatch
from loglens.detection.normal import alike, unpack
from loglens.detection.outcome import Evidence
from loglens.detection.pace import Pace
from loglens.detection.parser import TIMEOUT_NAME, says_a_failure, sounds_bad
from loglens.detection.run import RunConfig, run
from loglens.detection.sequence import session_of
from loglens.detection.spans import RECENT, Spans, duration_of, in_words, says_unit, seconds_of
from loglens.detection.taught import PROBLEM, Taught
from loglens.detection.templates import template_key
from loglens.domain.invariants import invariant_issue, qualified_template
from loglens.domain.models import Anomaly, LogEntry, _to_anomaly
from loglens.domain.scoring import (
    benign_assertion,
    critical_impact,
    has_catastrophe,
    has_failure,
    is_settled,
    needs_a_hand,
    only_counts,
    operation_degraded,
    tells_of_none,
    tries_again,
)
from loglens.domain.severity import get_severity

if TYPE_CHECKING:
    from loglens.detection.log_model import LogModel
    from loglens.detection.normal import Normal

MAX_KINDS = 20_000
MAX_PROGRAMS = 5_000
REMIND = (300.0, 1_800.0, 10_800.0, 86_400.0)
FOLD = 10.0  # seconds in which state lines belong to a crash
DUMP = 300.0  # and the longest that all of it may take
SAME = 45.0  # seconds in which other words for the same failure wait
TOGETHER = 60.0  # seconds in which errors that came together before are the same accident
GOES_ON = 60.0  # after the end of that failure; what still comes then is told
CALM = 90.0  # seconds without an error after which it is over
BACK_LINES, BACKS = 5, 3  # so many lines, and it is back; told so often in an hour
MANY_GAPS = 6  # what was away more often comes and goes, and that is no news
SETTLE = 2.0  # seconds to wait for the line that says what went wrong
LONG_AGO = 3_600.0
PAUSES = 3  # times the longest pause so far, or ...
MISSING = 15  # ... so many lines that should have come and did not
SOON = 120.0  # seconds of silence that can be enough
BACK, MORE = "back after", "times more often than usual"
ON = "it goes on"
GONE = "gone: this address always worked before"
LASTS = 30.0  # seconds that requests must be slow to be told
ROUTINE_HOURS = 5  # an error that was there in so many different hours belongs to this program
WEEK = 7 * 86_400.0
TRIES, TRIES_IN = 3, 300.0  # a call that is tried again so often within these seconds fails
NEW_WARNINGS, NEW_IN = 10, 600.0  # a warning that nobody saw before comes so often ...
KNOWN_FOR = 3 * 3_600.0  # ... after so many seconds without it
WARM = 200  # lines before an INFO line with a failure in it is news
# Not a failure by itself, but many of these are.
_TROUBLE = re.compile(
    r"\b(?:re-?connect\w*|re-?try\w*|retries|re-?start\w*|slow\w*|time[- ]?outs?|throttl\w*|dropp\w*|evict\w*|"
    r"backoff|back-?ing off|degraded|disconnect\w*|full|lag\w*|stuck|stall\w*|leak\w*|overload\w*|busy)\b"
)
_NUMBERS = re.compile(r"\d+")
_NAME_LIKE = re.compile(r"[/\\.<@:]|\d")  # a path, a host, a file: not another problem
_PROBLEM = re.compile(r"error|exception|fail|fault|denied|refused|expired|declined|invalid|_")
_BEFORE_A_NAME = {
    "user", "for", "host", "client", "server", "from", "account", "customer", "table", "topic", "queue",
    "peer", "node", "device", "domain", "tenant", "bucket", "database", "key", "file", "module", "named",
}  # fmt: skip
MANY_NAMES = 4  # this many different words in one place: these are names


@dataclass(slots=True)
class Kind:
    key: str
    level: str
    severity: int
    service: str
    failing: bool = False  # says that something failed, and not that it is over
    state: bool = False  # only says "name: value"
    trouble: bool = False
    counts: bool = False  # only says how often another line came
    count: int = 0
    rate: float = 0.0  # lines per minute, on average
    long: float = 0.0  # the same over some hours
    soon: float = 0.0  # about the lines of the last ten minutes
    top: float = 0.0  # and the most that this ever was
    minute: int = 0
    now: int = 0  # lines in this minute
    born: float = -math.inf  # when it came for the first time
    before: int = 0  # lines of an earlier time that LogLens remembers
    about: bool = False  # not a line but a session, a delay, a silence
    strange: bool = False  # the trained model never saw this kind
    peak: int = 0  # most lines in one minute so far
    longest: float = 0.0  # longest silence so far
    gaps: int = 0  # how often it was away for a while
    hours: int = 0  # in how many different hours it came
    hour: int = -1  # the last of them
    seen_minutes: int = 0
    steady: float = 0.0  # share of the minutes in which it came
    last: float = 0.0
    pace: Pace = field(default_factory=Pace, repr=False)  # how long the silences between are
    told: float | None = None
    times: int = 0  # how often it was told
    since: int = 0  # lines after that
    again: int = 0  # lines since it was away
    away: float = 0.0  # how long it was away
    backs: int = 0  # how often it was told that it is back
    follows: Kind | None = field(default=None, repr=False)  # the failure that this is a part of
    along: list[Kind] = field(default_factory=list, repr=False)  # errors that came with it
    stopped: bool = False
    spans: Spans | None = None
    symptom: bool = False  # only says that a request failed, and not why
    refused: bool = False  # somebody was not let in
    tries: bool = False  # a warning that it is tried again, which is a problem only if it repeats
    starts: bool = False  # the program says that it begins
    came: deque[float] = field(default_factory=lambda: deque(maxlen=NEW_WARNINGS), repr=False)
    verdict: tuple[int, bool | None] | None = None  # what the trained model says, and which one
    said: tuple[Taught, bool | None] | None = None  # what a person said, and in which answers
    entry: LogEntry | None = field(default=None, repr=False)  # the newest line

    @property
    def text(self) -> str:
        """The key without its level and its program."""
        return self.key[len(self.level) + len(self.service) + 2 :]

    @property
    def routine(self) -> bool:
        """It was told, and it still comes hour after hour, as it always did. More of it is told, and
        so is what kills a program or needs somebody's hand, but not that it is still there."""
        return (
            self.hours >= ROUTINE_HOURS
            and self.severity >= 3
            and not self.about
            and not (
                has_catastrophe(self.text)
                or needs_a_hand(self.text)
                or operation_degraded(self.text)
            )
        )


def base_score(severity: int) -> float:
    return 1.0 if severity <= 1 else 0.95 if severity == 2 else 0.85 if severity == 3 else 0.75


class Judge:
    def __init__(
        self,
        clock: Callable[[], float],
        *,
        remind: Sequence[float] = REMIND,
        model: LogModel | None = None,
        normal: Normal | None = None,
        sessions: bool = True,
        taught: Callable[[], Taught] | None = None,
        app: str = "",
    ):
        """``taught``: gives the answers of people about kinds of messages, always the newest."""
        self._taught, self.app = taught, app
        self._answers: Taught | None = None
        self.clock, self.remind = clock, tuple(remind)
        self.model: LogModel | None = None
        self._model_no = 0
        self.kinds: OrderedDict[str, Kind] = OrderedDict()
        self._near: dict[tuple[str, str, int], list[tuple[list[str], Kind]]] = {}
        # service -> when it last said what went wrong, and when the last line of that came
        self._heads: dict[str, tuple[float, float]] = {}
        self._held: dict[str, list[tuple[Kind, LogEntry, float, str, float]]] = {}
        # service -> the words of the new errors that were told a moment ago, and when
        self._news: dict[str, list[_News]] = {}
        self._waiting: list[_Waiting] = []
        self._lately: list[tuple[Kind, bool, float]] = []  # errors told in the last minute
        self._symptoms: list[tuple[Kind, LogEntry, float, str, float]] = []
        self.sessions = SessionWatch() if sessions else None
        self._refused = attacks.Refused()
        self._there = shifts.Answers()
        self._volume = shifts.Traffic()
        self._requests = Spans()  # of all requests of a web server together
        self._slow_since: dict[str, float] = {}
        self.proved: dict[str, tuple[bool, str]] = {}  # what the endings of requests say
        self.all = Kind("", "INFO", 6, "")  # every line
        self.folded = self.repeats = 0
        self._tick = 0.0
        self._since = clock()
        self.said = ""  # the name of the time that this is compared with
        self.unknown = self.checked = 0.0  # lines of kinds that the model never saw, and all
        if normal is not None:
            self.learn(normal)
        self.use(model)

    def use(self, model: LogModel | None) -> None:
        """Another trained model, or none, from the next line on."""
        self.model = model
        self._model_no += 1
        self.unknown = self.checked = 0.0
        if model is not None:
            for kind in self.kinds.values():
                kind.strange = not kind.about and not model.knows(kind.text)

    def learn(self, normal: Normal, same_moment: bool = False) -> None:
        """Know what was usual before. ``same_moment``: compare with it, as if it were just now."""
        now, wall = self.clock(), time.time()
        if normal.all:
            unpack(self.all, normal.all, now, wall, same_moment)
        for key, row in normal.kinds.items():
            kind = unpack(Kind(key, "INFO", 6, ""), row, now, wall, same_moment)
            self.kinds[key] = kind
            self._remember(kind)
        if self.sessions is not None and normal.ends:
            self.sessions.ends = ends = Evidence.of(normal.ends)
            self.proved = ends.verdicts(ends.often_well())
        self.said = normal.name if same_moment else ""

    @property
    def strange(self) -> float:
        """Share of the newest lines of kinds that the trained model never saw."""
        return self.unknown / self.checked if self.checked >= 1_000 else 0.0

    # -- kinds ------------------------------------------------------------------ #

    def kind(self, entry: LogEntry, template: str | None = None) -> Kind:
        level = entry.level.upper()
        service = _NUMBERS.sub("#", program(entry.service))
        invariant = invariant_issue(entry.message)
        text = qualified_template(
            template if template is not None else template_key(entry.message), entry.message
        )
        key = f"{level} {service} {text}"
        kind = self.kinds.get(key)
        if kind is not None:
            self.kinds.move_to_end(key)
            return kind
        severity = get_severity(level)
        failing = self._fails(entry.message, severity) or (
            severity > 4
            and (
                operation_degraded(entry.message)
                or (
                    not benign_assertion(entry.message)
                    and (sounds_bad(text) or says_a_failure(text, entry.message))
                )
            )
        )
        kind = None
        if not invariant and (severity <= 3 or failing):
            kind = self._same_but_a_name(level, service, text)
        if kind is None:
            state = 1 <= severity <= 3 and not tells_a_failure(entry.message)
            state = state and (looks_like_state(entry.message) or entry.message.rstrip().endswith(":"))  # fmt: skip
            trouble = failing or severity <= 4 or bool(_TROUBLE.search(entry.message.lower()))
            kind = Kind(key, level, severity, service, failing, state, trouble)
            kind.strange = self.model is not None and not self.model.knows(text)
            kind.counts = only_counts(entry.message)
            kind.symptom = severity <= 3 and bool(_status(entry.message))
            kind.refused = attacks.is_refusal(entry)
            kind.tries = severity == 4 and tries_again(entry.message)
            kind.starts = severity > 4 and shifts.is_start(entry.message)
            self._remember(kind)
        self.kinds[key] = kind
        if len(self.kinds) > MAX_KINDS:
            self.kinds.popitem(last=False)
        return kind

    def read_again(self, parse: Callable[[str], LogEntry | None]) -> None:
        """It is clearer now how the lines are to be read: the few that came keep their history."""
        for old, kind in list(self.kinds.items()):
            entry = kind.entry
            if entry is None or not entry.raw or kind.about or kind.before or old != kind.key:
                continue
            again = parse(entry.raw)
            if again is None:
                continue
            service = _NUMBERS.sub("#", program(again.service))
            key = f"{kind.level} {service} {qualified_template(template_key(again.message), again.message)}"
            if key != old and key not in self.kinds:
                kind.key, kind.service = key, service
                self.kinds[key] = kind
                self._remember(kind)
        self.use(self.model)

    def _remember(self, kind: Kind) -> None:
        if kind.severity <= 3 or kind.failing:
            words = kind.text.split()
            alike = self._near.setdefault((kind.level, kind.service, len(words)), [])
            alike.append((words, kind))
            del alike[:-200]
            if len(self._near) > MAX_PROGRAMS:
                del self._near[next(iter(self._near))]
            if len(self._heads) > MAX_PROGRAMS:
                del self._heads[next(iter(self._heads))]

    @staticmethod
    def _fails(message: str, severity: int) -> bool:
        if severity > 4 and benign_assertion(message) and not operation_degraded(message):
            return False
        if severity > 4:  # "timeout=30", "session timeout set to 5": a setting, not a failure
            message = TIMEOUT_NAME.sub(" ", message.lower())
        return has_failure(message) and not (is_settled(message) or tells_of_none(message))

    def _same_but_a_name(self, level: str, service: str, text: str) -> Kind | None:
        """'cannot open /home/a/x' is the problem of 'cannot open /home/b/y'. But 'card declined'
        is not that of 'card expired': only what looks like a name may differ."""
        words = text.split()
        if len(words) < 4:
            return None
        places: dict[int, set[str]] = {}
        for other, kind in self._near.get((level, service, len(words)), []):
            at = [i for i, (a, b) in enumerate(zip(words, other, strict=True)) if a != b]
            if len(at) > 2 or any(
                _PROBLEM.search(words[i]) or _PROBLEM.search(other[i]) for i in at
            ):
                continue
            if all(self._names(words, other, i) for i in at):
                return kind
            if len(at) == 1 and len(words) >= 6:
                seen = places.setdefault(at[0], set())
                seen.add(other[at[0]])
                if len(seen) >= MANY_NAMES:
                    return kind
        return None

    @staticmethod
    def _names(a: list[str], b: list[str], i: int) -> bool:
        if _NAME_LIKE.search(a[i]) and _NAME_LIKE.search(b[i]):
            return True
        return i > 0 and len(a) >= 5 and a[i - 1].strip("'\"") in _BEFORE_A_NAME

    # -- lines ------------------------------------------------------------------- #

    def count(self, kind: Kind, n: int, entry: LogEntry, now: float, out: list[Anomaly]) -> None:
        """``n`` lines of this kind came, and ``entry`` is one of them."""
        minute = int(now // 60)
        for k in (self.all, kind):
            self._minute(k, minute)
        quiet = now - kind.last if kind.count else math.inf
        first = not kind.count
        if first:
            kind.born = now
        kind.count += n
        kind.now += n
        if kind.starts and entry.metadata.get("host") != (kind.entry.metadata.get("host") if kind.entry is not None else None):  # fmt: skip
            kind.came.clear()  # another machine starts
        kind.last, kind.entry, kind.stopped = now, entry, False
        kind.pace.come(now)
        if (hour := int(now // 3_600)) != kind.hour:
            kind.hour, kind.hours = hour, kind.hours + 1
        self.all.count += n
        self.all.now += n
        if self.all.count > n:
            self.all.longest = max(self.all.longest, now - self.all.last)
        self.all.last, self.all.stopped = now, False
        self.all.pace.come(now)
        if self.model is not None:
            if self.checked > 5_000:  # the newest lines count
                self.checked, self.unknown = self.checked / 2, self.unknown / 2
            self.checked += n
            self.unknown += n * kind.strange
        self._volume.add(n, now)
        if (kind.starts or (kind.severity == 4 and kind.told is None)) and not kind.about:
            kind.came.extend([now] * min(n, NEW_WARNINGS))
        invariant = invariant_issue(entry.message)
        impact = invariant or (critical_impact(entry.message) if kind.severity > 3 else "")
        why = (
            (0.95, f"sign of failure: {impact}", True)
            if invariant or (impact and kind.told is None)
            else self._why(kind, first, quiet, now)
        )
        if not first:
            kind.longest = max(kind.longest, quiet)
        if why is None and self._said(kind):
            why = (0.9, PROBLEM, True)
        if why is None:
            return
        if self.model is not None and not why[2] and self._model_says_no(kind, entry):
            return
        if kind.symptom and kind.told is None and not why[2]:
            self._symptoms.append((kind, entry, why[0], why[1], now))  # what caused it may follow
            return
        if kind.state and not invariant:
            begin, last = self._heads.get(kind.service, (-math.inf, -math.inf))
            if now - last <= FOLD and now - begin <= DUMP:
                self._heads[kind.service] = (begin, now)
                self.folded += n
                return
            self._held.setdefault(kind.service, []).append((kind, entry, why[0], why[1], now))
            return
        if kind.severity <= 3:
            self._heads[kind.service] = (now, now)
            self.folded += len(self._held.pop(kind.service, ()))
        self.tell(kind, entry, why[0], [why[1]], now, out, n, quiet)

    def _said(self, kind: Kind) -> bool | None:
        """What a person said about this kind of line, if somebody did."""
        if self._taught is None or kind.about:
            return None
        answers = self._taught()
        if kind.said is None or kind.said[0] is not answers:
            kind.said = (answers, answers.says(kind.text, self.app))
        return kind.said[1]

    @staticmethod
    def _minute(kind: Kind, minute: int) -> None:
        if minute == kind.minute:
            return
        if kind.minute:
            gone = minute - kind.minute
            share = 0.3 if kind.seen_minutes < 5 else 0.05
            soon = (0.9 * kind.soon + kind.now) * 0.9 ** min(gone - 1, 200)
            if soon < kind.soon:  # over the top; while it rises it is not "before"
                kind.top = max(kind.top, kind.soon)
            kind.soon = soon
            kind.rate += share * (kind.now - kind.rate)
            kind.rate *= (1 - share) ** min(gone - 1, 200)
            share = max(0.005, 1 / (kind.seen_minutes + 1))
            kind.long += share * (kind.now - kind.long)
            kind.long *= (1 - share) ** (gone - 1) if share < 1 else 1 / gone
            kind.peak = max(kind.peak, kind.now)
            kind.steady += 0.05 * ((kind.now > 0) - kind.steady)
            kind.steady *= 0.95 ** min(gone - 1, 200)
            kind.seen_minutes += min(gone, 1_000)
        kind.minute, kind.now = minute, 0

    def _why(
        self, kind: Kind, first: bool, quiet: float, now: float
    ) -> tuple[float, str, bool] | None:  # fmt: skip
        """(score, reason, does it hold whatever a model says) if it may be worth an alert."""
        # Each time the silence must be twice as long, or what comes daily would be told daily.
        back = not first and quiet > max(LONG_AGO, 2 * kind.longest) and not kind.routine
        back = back and not self._harmless(kind)
        if kind.counts:
            return None
        if kind.starts and (again := self._starts_again(kind, now)) is not None:
            return again
        if kind.severity == 4 and kind.refused:  # one wrong password is no failure
            known = self.kinds.get("attack")  # many are, see refuse()
            told = None if known is None else known.told
            return None if told is not None and now - told < LONG_AGO else self._surge(kind)
        if kind.severity == 4 and kind.told is None:
            if kind.tries:
                last = list(kind.came)[-TRIES:]
                if len(last) == TRIES and now - last[0] <= TRIES_IN:
                    return base_score(4), f"new kind of failure: {TRIES} times in {in_words(max(now - last[0], 1.0))}", False  # fmt: skip
                return self._surge(kind)
            if (repeats := self._new_warning(kind, now)) is not None:
                return repeats
        if kind.severity <= 3 or (kind.failing and kind.severity == 4):
            score = base_score(kind.severity)
            if first:
                if self.said:
                    return score, f"new: not in {self.said}", False
                if kind.severity <= 2:
                    return score, f"level {kind.level}", False
                return score, "new kind of error" if kind.severity == 3 else "new kind of failure", False  # fmt: skip
            if back and (kind.severity <= 3 or kind.told is not None):
                return score, f"{BACK} {quiet / 3600:.0f} h without it", False
            if kind.told is not None:
                return self._surge(kind) or (score, ON, False)
        elif kind.failing and first and self.all.count > WARM:
            return 0.7, "new kind of failure", False
        elif kind.failing and back and kind.told is not None:
            return 0.7, f"{BACK} {quiet / 3600:.0f} h without it", False
        return self._surge(kind)

    def _new_warning(self, kind: Kind, now: float) -> tuple[float, str, bool] | None:
        """A warning that was not there for hours, and now comes again and again: a queue that
        fills up, a disk that does."""
        if kind.failing or kind.before or len(kind.came) < NEW_WARNINGS or now - kind.came[0] > NEW_IN:  # fmt: skip
            return None
        known = self.all.count >= 2_000 and kind.born - self._since >= KNOWN_FOR
        if not known and not self.all.before:
            return None
        return 0.7, f"new: this warning did not come before, and now {NEW_WARNINGS} times in {in_words(max(now - kind.came[0], 1.0))}", False  # fmt: skip

    def _starts_again(self, kind: Kind, now: float) -> tuple[float, str, bool] | None:
        """A program that dies right after its start may never write an error."""
        last = list(kind.came)[-shifts.STARTS :]
        if len(last) < shifts.STARTS or now - last[0] > shifts.STARTS_IN:
            return None
        hours = (last[0] - self._since) / 3_600
        before = kind.count - len(kind.came)
        if hours < 1 or self.all.count < 200 or (kind.told is None and before > shifts.SELDOM * hours):  # fmt: skip
            return None
        return 0.85, f"starts again and again: {len(last)} times in {in_words(max(now - last[0], 1.0))}", True  # fmt: skip

    def _harmless(self, kind: Kind) -> bool:
        """Its requests end well as often as others. More of it is told, but not that it goes on."""
        said = self.proved.get(f"{kind.level}|{kind.text}") if self.proved else None
        return said is not None and not said[0]

    def _surge(self, kind: Kind) -> tuple[float, str, bool] | None:
        """Far more than usual, far more than chance explains, and more than ever before."""
        if kind.seen_minutes >= 5:
            traffic = self._traffic(kind)
            usual = max(kind.rate, 0.2) * traffic
            least, times = (20, 8) if kind.trouble else (60, 15)
            # A harmless line that came now and then, or came in bursts before, is no news.
            news = kind.now > 1.5 * kind.peak and (kind.trouble or kind.rate >= 5)
            if news and kind.now > least and kind.now > times * usual + 6 * math.sqrt(usual):
                more = kind.now / usual
                score = 0.9 if kind.failing or kind.severity <= 3 else 0.75
                return score, f"{more:,.0f} {MORE} ({kind.now:,} in a minute)", True  # fmt: skip
            # What comes seldom never has 20 lines in a minute. Ten minutes show it.
            if kind.seen_minutes >= 60 and (kind.severity <= 3 or kind.failing):
                soon = 0.9 * kind.soon + kind.now
                before = kind.long - max(0.005, 1 / kind.seen_minutes) * kind.soon
                usual = 10 * max(before, 0.02) * traffic
                if soon >= 10 and soon > 1.5 * kind.top and soon > 4 * usual + 6 * math.sqrt(usual):
                    return 0.9, f"{soon / usual:,.0f} {MORE} (about {soon:,.0f} in ten minutes)", True  # fmt: skip
        return None

    def _traffic(self, kind: Kind) -> float:
        """With three times as many requests, three times as many errors are no news."""
        rest = 10 * (self.all.long - kind.long)
        soon = 0.9 * self.all.soon + self.all.now - (0.9 * kind.soon + kind.now)
        return max(1.0, soon / rest) if rest > 10 else 1.0

    # -- telling ------------------------------------------------------------------ #

    def tell(
        self, kind: Kind, entry: LogEntry, score: float, reasons: list[str], now: float,
        out: list[Anomaly], n: int = 1, quiet: float = 0.0, settled: bool = False,
    ) -> bool:  # fmt: skip
        """``settled``: it waited for the line that says what caused it, and none came."""
        invariant = invariant_issue(entry.message)
        if not invariant and self._said(kind) is False:
            return False
        news = kind.told is None or settled
        if not news and self._is_back(kind, n, quiet, now):
            news, reasons = True, [f"{BACK} {kind.away / 60:.0f} min without it"]
            kind.away = 0.0
            if kind.symptom:
                self._symptoms.append((kind, entry, score, reasons[0], now))
                return self._not_now(kind, n)
        waits = not news and any(s[0] is kind for s in self._symptoms)
        if not news and reasons[0] == ON and (waits or self._may_be_back(kind, now)):
            return self._not_now(kind, n)
        more = MORE in reasons[0]
        if not invariant and (news or (more and kind.symptom)) and self._other_words_for_it(kind, entry, score, reasons, now, n):  # fmt: skip
            return False
        first = kind.follows
        if (
            not invariant
            and first is not None
            and first is not kind
            and now - first.last <= GOES_ON
            and not more
        ):
            return self._not_now(kind, n)
        if reasons[0].startswith(BACK):
            kind.times = 0 if quiet > 86_400 else kind.times
        elif kind.told is not None and not news:
            # A warning that goes on is told once a day; an error more often at first.
            i = kind.times - 1 if kind.severity <= 3 or invariant else len(self.remind) - 1
            wait = self.remind[0 if more else min(max(i, 0), len(self.remind) - 1)]
            if invariant:
                wait = min(wait, 3 * 3600)
            if (
                not invariant
                and (kind.routine or self._harmless(kind))
                and not more
                and len(self.remind) > 1
            ):
                wait = max(wait, WEEK)
            # The second line of a rare error is no reminder yet.
            few = (
                i <= 0
                and len(self.remind) > 1
                and kind.since + n < 3
                and now - kind.told < LONG_AGO
            )
            if now - kind.told < wait or few:
                return self._not_now(kind, n)
        if more:
            self._remember_news(kind, entry, now)
        if not invariant and kind.told is not None and self._came_with_another(kind, more, now):
            kind.told, kind.away = now, 0.0
            kind.times += 1
            kind.since += n
            self.folded += n
            return False
        with_it = [k for k in kind.along if k.told is not None and k is not kind][:2]
        if kind.told is not None and with_it and not kind.about:
            names = " and ".join(repr(_short(k.entry.message)) for k in with_it if k.entry)
            reasons = [*reasons, f"it came together with {names}"]
        if kind.since:
            one = "s" if kind.since > 1 else ""
            what = f"session{one}" if kind.key.startswith("session") else f"line{one} of it"
            reasons = [*reasons, f"{kind.since:,} {what} since the last alert"]
        kind.told, kind.since, kind.away = now, 0, 0.0
        kind.times += 1
        self._note_what_came_together(kind, more, now)
        out.append(_to_anomaly(entry, score, reasons, None))
        return True

    def _came_with_another(self, kind: Kind, more: bool, now: float) -> bool:
        """A crash writes three errors, each time. The first of them is told again and names the
        others; they are told by themselves only when they come alone."""
        if kind.severity > 3 or kind.about or len(self.remind) == 1:  # one time: tell all of it
            return False
        return any(
            now - when <= TOGETHER and was_more >= more and any(k is other for k in kind.along)
            for other, was_more, when in self._lately
        )

    def _note_what_came_together(self, kind: Kind, more: bool, now: float) -> None:
        if kind.severity > 3 or kind.about:
            return
        self._lately = [x for x in self._lately[-20:] if now - x[2] <= TOGETHER]
        for other, _more, _when in self._lately:
            for one, two in ((kind, other), (other, kind)):
                if one is not two and len(one.along) < 8 and all(k is not two for k in one.along):
                    one.along.append(two)
        self._lately.append((kind, more, now))

    def _not_now(self, kind: Kind, n: int) -> bool:
        kind.since += n
        self.repeats += n
        return False

    def _is_back(self, kind: Kind, n: int, quiet: float, now: float) -> bool:
        """The database is gone again, five minutes after it came back: that is another accident,
        and not a reminder of the first one. But what comes and goes all day is no news."""
        if quiet >= (max(CALM, min(600.0, 8 * kind.pace.mean)) if kind.pace.n > 5 else CALM):
            kind.again, kind.away = 0, quiet
            kind.gaps += 1
        kind.again += n
        if kind.told is None or now - kind.told > LONG_AGO:
            kind.backs = 0
        if kind.severity > 3 or kind.about or kind.again < BACK_LINES or not kind.away or kind.backs >= BACKS or kind.gaps > MANY_GAPS or kind.routine or self._harmless(kind):  # fmt: skip
            return False
        kind.backs += 1
        return True

    def _may_be_back(self, kind: Kind, now: float) -> bool:
        """It was away and has only a few lines again. With some more it is back; if none come, it
        is only a reminder, which can wait."""
        if kind.told is None or kind.severity > 3 or not kind.away or kind.backs >= BACKS:
            return False
        return kind.again < BACK_LINES and now - kind.told < self.remind[min(1, len(self.remind) - 1)]  # fmt: skip

    def _remember_news(self, kind: Kind, entry: LogEntry, now: float) -> _News | None:
        """Returns what was told a moment ago, if this is a part of the same failure."""
        words, message = kind.text.split(), entry.message
        one = _News(kind, words, session_of(entry), _status(message), _library(message), now)
        # The parts of one program log under several names, and are still one program.
        place = "" if self.app else kind.service
        told = [x for x in self._news.get(place, []) if now - x.when <= SAME]
        first = next((x for x in told if x.kind is not kind and x.same(one)), None)
        if first is None or self._said(kind) is not None:
            self._news[place] = [*told[-20:], one]
            if len(self._news) > MAX_PROGRAMS:
                del self._news[next(iter(self._news))]
            return None
        return first

    def _other_words_for_it(
        self, kind: Kind, entry: LogEntry, score: float, reasons: list[str], now: float, n: int
    ) -> bool:  # fmt: skip
        """A database that is gone is told in five ways within seconds: cannot connect, starting
        up, no such user, status 500. The first one is the alert. The others are told only if they
        go on when that one is over."""
        if kind.about or kind.severity < 2:
            return False
        if any(w.kind is kind for w in self._waiting):
            self.folded += n
            return True
        first = self._remember_news(kind, entry, now)
        if first is None:
            return False
        kind.follows = first.kind
        self._waiting.append(_Waiting(kind, entry, score, reasons, now, kind.count))
        self.folded += n
        return True

    def _tell_what_goes_on(self, now: float, out: list[Anomaly]) -> None:
        for one in list(self._waiting):
            kind, first = one.kind, one.kind.follows
            assert first is not None
            if now - first.last <= GOES_ON:
                one.count = kind.count  # both go on: it is the same failure
            elif kind.count - one.count >= 3 and kind.last - first.last >= GOES_ON / 2:
                other = self._remember_news(kind, kind.entry or one.entry, now)
                if other is not None:  # it goes on in yet other words
                    kind.follows, one.count = other.kind, kind.count
                    continue
                self._waiting.remove(one)
                kind.follows = None
                self._tell_now(one, now, out)
            elif now - max(kind.last, first.last) > 2 * GOES_ON:
                self._waiting.remove(one)  # over, and part of what was told
                kind.told, kind.times, kind.away = one.when, max(kind.times, 1), 0.0

    def _tell_now(self, one: _Waiting, now: float, out: list[Anomaly]) -> None:
        kind = one.kind
        kind.told, kind.since, kind.away = now, 0, 0.0
        kind.times += 1
        self._note_what_came_together(kind, False, now)
        out.append(_to_anomaly(kind.entry or one.entry, one.score, one.reasons, None))

    def about(self, name: str, level: str = "WARN", service: str = "") -> Kind:
        """A kind for something that is not one line: a session, a delay, a silence."""
        kind = self.kinds.get(name)
        if kind is None:
            kind = self.kinds[name] = Kind(name, level, get_severity(level), service, about=True)
        return kind

    # -- from time to time ---------------------------------------------------------- #

    def settle(self, now: float, out: list[Anomaly], force: bool = False) -> None:
        """State lines without a line that says what went wrong: the first one stands for all."""
        for one in [s for s in self._symptoms if force or now - s[4] >= SETTLE]:
            self._symptoms.remove(one)
            self.tell(one[0], one[1], one[2], [one[3]], now, out, 0, settled=True)
        for service, held in list(self._held.items()):
            if not force and now - held[0][4] < SETTLE:
                continue
            del self._held[service]
            self._heads[service] = (held[0][4], now)
            kinds = {id(h[0]) for h in held}
            for kind, entry, score, why, _t in held if len(kinds) < 3 else held[:1]:
                more = [] if len(kinds) < 3 else [f"with {len(held) - 1:,} more lines of state"]
                self.tell(kind, entry, score, [why, *more], now, out)

    # -- a trained model -------------------------------------------------------------- #

    def _model_says_no(self, kind: Kind, entry: LogEntry) -> bool:
        """Does the trained model know this kind of line, and call it no problem?"""
        assert self.model is not None
        if self.model.info.kind == "sessions":
            return False
        if kind.verdict is None or kind.verdict[0] != self._model_no:
            kind.verdict = (self._model_no, self.model.verdict(entry, base_score(kind.severity)))
        return kind.verdict[1] is False

    # -- a closer look at the newest lines ---------------------------------------------- #

    def look(
        self, entries: Sequence[LogEntry], kinds: Sequence[Kind], fresh: int, config: RunConfig,
        now: float, out: list[Anomaly],
    ) -> None:  # fmt: skip
        """Compare lines with those around them. ``fresh``: how many of the last are new."""
        found = run(entries, config)
        begin = len(entries) - fresh
        if self.model is not None and self.model.info.kind != "sessions":
            self._ask_model(entries, kinds, begin, np.asarray(found.scores, dtype=float), now, out)
            return
        for i in range(begin, len(entries)):
            if not found.flagged[i] or kinds[i].told is not None:
                continue
            kind, e, score = kinds[i], entries[i], float(found.scores[i])
            reasons = [r for r in found.reasons[i] if not r.startswith("anomalous session")]
            parts = e.metadata.get("scores", {})
            number = parts.get("P", 0.0) >= 0.7
            if kind.severity <= 3 or (kind.failing and kind.severity == 4):
                continue  # these are told when they come, or held for a reason
            if not number and not (kind.failing and score >= 0.8):
                continue  # rare words alone are not a problem
            if number and kind.spans is not None:
                duration = duration_of(e.message)
                slow = self.kinds.get("slow " + kind.key)
                if (
                    duration is not None
                    and slow is not None
                    and slow.told is not None
                    and now - slow.told < 600
                ):
                    continue  # the same duration problem was already told
                if not kind.spans.extreme(duration):
                    continue  # how long it takes is looked at in ``measure``
            if reasons:
                self.tell(kind, e, score, reasons, now, out)

    def _ask_model(
        self, entries: Sequence[LogEntry], kinds: Sequence[Kind], begin: int, scores: np.ndarray,
        now: float, out: list[Anomaly],
    ) -> None:  # fmt: skip
        assert self.model is not None
        keep, sure, new = self.model.predict(entries, scores)
        for i in range(begin, len(entries)):
            if keep[i] and not new[i]:
                self.tell(kinds[i], entries[i], float(sure[i]), [says(sure[i])], now, out)

    def look_at_sessions(self, now: float, out: list[Anomaly], force: bool = False) -> None:
        watch = self.sessions
        if watch is None or not (watch.due(now) or (force and watch.useful)):
            return
        if self.model is not None and self.model.info.kind == "sessions":
            for sure, session in watch.ask(self.model):
                kind = self.about("session model", service=session.entry.service)
                self.tell(kind, session.entry, sure, [f"{session.key} {says(sure)}"], now, out)
            info = self.model.info
            if info.f1 is None or info.f1 >= (info.before or 0.0):
                return  # it knows better than a comparison of the sessions does
        for one, session in watch.look(now):
            if session.code:  # it got an answer; a bad one is told by the line that says so
                continue
            kind = self.about(
                "session " + _NUMBERS.sub("#", one.why), service=session.entry.service
            )
            self.tell(kind, session.entry, one.score, [f"{one.key} went another way: {one.why}"], now, out)  # fmt: skip

    # -- slower, and silent ---------------------------------------------------------------- #

    def measure(self, kind: Kind, entry: LogEntry, now: float, out: list[Anomaly]) -> None:
        """Does this line say how long something took, and is that more than usual?"""
        if kind.refused and self.each_refused:
            self.refuse(entry, now, out)
        request = "status" in entry.metadata and "ip" in entry.metadata
        if request and (answer := shifts.answer_of(entry)) is not None and self._there.add(*answer):  # fmt: skip
            e = replace(entry, level="WARN")
            self.tell(self.about(f"gone {answer[0]}", service=entry.service), e, 0.8, [GONE], now, out)  # fmt: skip
        if kind.spans is None and not request:
            if kind.count > 20 and not kind.count % 50 == 0:
                return  # its first lines had no duration
        seconds = duration_of(entry.message)
        if seconds is None:
            seconds = seconds_of(entry)
            if seconds is None:
                return
            self._measure_field(kind, entry, seconds, request, now, out)
            return
        if kind.spans is None:
            kind.spans = Spans()
        slow = kind.spans.add(seconds)
        if slow is not None:
            now_, usual = slow
            about = self.about("slow " + kind.key, service=entry.service)
            why = f"slower: {in_words(now_)}, usually {in_words(usual)}"
            self.tell(about, entry, 0.8, [why], now, out)

    def _measure_field(
        self, kind: Kind, entry: LogEntry, seconds: float, request: bool, now: float, out: list[Anomaly]
    ) -> None:  # fmt: skip
        """Durations that are a field, or at the end of an access log. Fast programs write many of
        them in a second, so it has to last to be told. The requests of a web server count together,
        because each of its addresses may be asked for seldom."""
        if request:
            spans, name = self._requests, "slow requests"
        else:
            kind.spans = spans = kind.spans or Spans()
            name = "slow " + kind.key
        looked = spans.fresh + 1 >= RECENT // 2
        slow = spans.add(seconds)
        if slow is None:
            if looked:
                self._slow_since.pop(name, None)
            return
        since = self._slow_since.setdefault(name, now)
        if now - since < LASTS:
            return
        now_, usual = slow
        said = in_words if says_unit(entry) else "{:,.4g}".format
        what = "requests take" if request else f"“{_short(entry.message)}” takes"
        e = replace(entry, level="WARN", message=f"{what} much longer than usual")
        self.tell(self.about(name, service=entry.service), e, 0.8, [f"slower: {said(now_)}, usually {said(usual)}"], now, out)  # fmt: skip

    each_refused = True  # False: who reads the lines calls refuse() for each, and not for a sample

    def refuse(self, entry: LogEntry, now: float, out: list[Anomaly]) -> None:
        """Somebody was not let in. Many of these from one address are an attack."""
        address = attacks.client_of(entry)
        if not address or not (n := self._refused.add(address, now)):
            return
        kind = self.about("attack", service=entry.service)
        if self._said(self.kind(entry)) is False:
            return
        e = replace(entry, level="WARN", message=attacks.in_words(n, address))
        self.tell(kind, e, 0.8, ["attack: " + attacks.ADVICE], now, out)

    def tick(self, now: float, out: list[Anomaly]) -> None:
        """Call this also when nothing comes."""
        self.settle(now, out)
        if self._waiting:
            self._tell_what_goes_on(now, out)
        if now - self._tick < 30:
            return
        self._tick = now
        if self.sessions is not None and self.sessions.finish(now):
            ends = self.sessions.ends
            # A message that is told once is known to people. After that it can be called harmless.
            self.proved = ends.verdicts(ends.often_well())
            self._tell_signs(now, out)
        self._stopped_lines(now, out)
        if (few := self._volume.look(now)) is not None:
            e = LogEntry(timestamp="", level="WARN", service="", message="Far fewer lines than usual at this time")  # fmt: skip
            self.tell(self.about("fewer"), e, 0.8, [f"fewer: {few[0]:,.0f} in ten minutes, usually {few[1]:,.0f}"], now, out)  # fmt: skip

    def _tell_signs(self, now: float, out: list[Anomaly]) -> None:
        """Messages that are there only when requests fail, whatever their level says."""
        for kind in list(self.kinds.values()):
            if kind.told is None and kind.entry is not None and not kind.about:
                said = self.proved.get(f"{kind.level}|{kind.text}")
                if said is not None and said[0] and now - kind.last < 600:
                    self.tell(kind, kind.entry, 0.85, [said[1]], now, out)

    def _stopped_lines(self, now: float, out: list[Anomaly]) -> None:
        if self._stopped(self.all, now, 300):
            self.all.stopped = True
            e = LogEntry(
                timestamp="",
                level="WARN",
                service="",
                message="No lines received during the current gap",
            )
            why = f"usually {self._how_often(self.all)}, none for {_for(now - max(self.all.last, self._since))}"
            self.tell(self.about("silence"), e, 0.8, [why], now, out)
        if now - self.all.last > max(60.0, 3 * self.all.pace.mean):
            return  # everything is silent, not this one kind
        kinds = [k for k in self.kinds.values() if k.count and not k.trouble]
        gone = [k for k in kinds if self._stopped(k, now, 300)]
        for k in gone:
            k.stopped = True
        gone = [k for k in gone if not self._other_words(k, now)]
        if gone:
            k = max(gone, key=lambda k: k.rate)
            entry = k.entry or LogEntry(
                timestamp="", level=k.level, service=k.service, message=k.text
            )
            for other in kinds:  # "backup started" and "backup finished" stop together
                if self._goes_with(other, k):
                    other.stopped = True
                    gone.append(other)
            why = f"stopped: usually {self._how_often(k)}, none for {_for(now - max(k.last, self._since))}"
            more = (
                [f"with {len(gone) - 1} other kind{'s' if len(gone) > 2 else ''} of lines"]
                if len(gone) > 1
                else []
            )
            self.tell(self.about("stopped " + k.key), entry, 0.75, [why, *more], now, out)

    @staticmethod
    def _goes_with(other: Kind, gone: Kind) -> bool:
        """Two lines of the same job: they come at the same interval, one soon after the other."""
        a, b = other.pace, gone.pace
        return (
            not other.stopped and other.service == gone.service and a.regular and b.regular
            and abs(a.mean - b.mean) < 0.05 * b.mean and abs(other.last - gone.last) < 0.1 * b.mean
        )  # fmt: skip

    def _other_words(self, gone: Kind, now: float) -> bool:
        """Is there a line that says the same in other words, and began when this one ended?"""
        return any(
            k.level == gone.level and k.born >= gone.last - 60 and k is not gone and not k.about
            and k.now + k.rate >= 0.3 * gone.rate and alike(k.key, gone.key)
            for k in self.kinds.values()
        )  # fmt: skip

    @staticmethod
    def _how_often(kind: Kind) -> str:
        if kind.rate >= 1.5 or not kind.pace.mean:
            return f"{kind.rate:,.0f} a minute"
        return f"one every {in_words(kind.pace.mean)}"

    def _stopped(self, kind: Kind, now: float, least: float) -> bool:
        return self._was_steady(kind, now, least) or self._too_quiet(kind, now)

    def _too_quiet(self, kind: Kind, now: float) -> bool:
        """For what never came often: a silence that is far longer than its silences were. Of one
        kind of line only if it came at a fixed interval, such as the report of an hourly job."""
        if kind.stopped or not (kind is self.all or kind.pace.regular):
            return False
        limit = kind.pace.limit()
        return limit is not None and now - max(kind.last, self._since) > limit

    def _was_steady(self, kind: Kind, now: float, least: float) -> bool:
        """It came in practically every minute for half an hour, and now for long not."""
        if kind.stopped or kind.seen_minutes < 30 or kind.steady < 0.75 or kind.rate < 2:
            return False
        least = max(least, 60 * 20 / kind.rate)
        if kind.seen_minutes >= 120:  # there were pauses enough to know how long they can be
            missing = max(60 * MISSING / kind.rate, 1.3 * kind.longest)
            least = min(least, max(SOON, min(missing, PAUSES * kind.longest)))
        return now - max(kind.last, self._since) > least


_REQUEST = re.compile(r"^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) \S+ ([45])\d\d\b")


_ANSWERED = re.compile(r"\b(?:status|code)[ =:\"']{1,3}([45])\d\d\b", re.IGNORECASE)
_THROWN = re.compile(r"\b([a-z]\w*)\.((?:\w+\.)*)[A-Z]\w+(?=:|$)")
_SHARED = {"java", "javax", "jakarta", "org", "com", "net", "io", "system", "microsoft"}


def _status(message: str) -> str:
    """ "POST /orders 500" and "GET /items/7 502" are the same failure of the server behind, and
    they do not say which one."""
    m = _REQUEST.match(message) or _ANSWERED.search(message[:300])
    return m[1] if m else ""


def _library(message: str) -> str:
    """psycopg2 of "psycopg2.OperationalError: ...": what fails in two ways at once is one thing."""
    m = _THROWN.search(message[:300])
    if m is None:
        return ""
    return m[1] + "." + m[2] if m[1] in _SHARED else m[1]


@dataclass(slots=True)
class _News:
    """What was told a moment ago, to know the same failure in other words."""

    kind: Kind
    words: list[str]
    request: str | None
    status: str
    library: str
    when: float

    def same(self, other: _News) -> bool:
        """Is ``other``, which came later, a part of this failure?"""
        if self.request is not None and self.request == other.request:
            return True
        if other.status:  # "status 500" is what comes of a failure, whatever that was
            return not self.status or self.status == other.status
        if self.library and self.library == other.library:
            return True
        # After an error, what a program writes about its own end is no other problem.
        after = self.kind.severity <= 3 and other.kind.severity > 3 and other.kind.failing
        return after or _begin_alike(self.words, other.words)


@dataclass(slots=True)
class _Waiting:
    kind: Kind
    entry: LogEntry
    score: float
    reasons: list[str]
    when: float
    count: int  # lines of it when the failure that was told came last


def _begin_alike(a: list[str], b: list[str]) -> bool:
    """Do two messages say the same, up to a detail at the end?"""
    n = next((i for i, (x, y) in enumerate(zip(a, b, strict=False)) if x != y), min(len(a), len(b)))
    return n >= 4 and 3 * n >= min(len(a), len(b))


# Why something is told although its line is harmless by its level. Used by all that tell.
TOLD_ANYWAY = (
    "new", "back", "more", "slower", "stopped", "session", "model", "sign", "taught", "attack",
)  # fmt: skip


def sort_of(reasons: Sequence[str]) -> str:
    """One word for why something was told, for metrics and for scripts."""
    first = reasons[0] if reasons else ""
    for begin, word in (
        ("new", "new"), ("level", "new"), (BACK, "back"), ("it goes on", "on"), ("slower", "slower"),
        ("stopped", "stopped"), ("usually", "stopped"), ("trained model", "model"),
        ("parameter", "value"), ("you said", "taught"), ("attack", "attack"), ("starts again", "more"), ("gone", "stopped"), ("fewer", "stopped"), ("sign of failure", "sign"),
    ):  # fmt: skip
        if first.startswith(begin):
            return word
    return "more" if MORE in first else "session" if "went another way" in first else "other"


def _for(seconds: float) -> str:
    return f"{seconds / 60:.0f} minutes" if seconds < 7_200 else f"{seconds / 3600:.0f} hours"


def _short(message: str) -> str:
    line = message.split("\n", 1)[0]
    return line if len(line) <= 60 else line[:57] + "..."


def says(sure: float) -> str:
    return f"trained model: {min(99, round(100 * float(sure)))}%"
