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
from collections import OrderedDict
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import numpy as np

from loglens.detection.dumps import looks_like_state, tells_a_failure
from loglens.detection.grouping import program
from loglens.detection.live_sessions import SessionWatch
from loglens.detection.normal import alike, unpack
from loglens.detection.run import RunConfig, run
from loglens.detection.spans import Spans, duration_of, in_words
from loglens.detection.taught import PROBLEM, Taught
from loglens.detection.templates import template_key
from loglens.domain.models import Anomaly, LogEntry, _to_anomaly
from loglens.domain.scoring import has_failure, is_settled, tells_of_none
from loglens.domain.severity import get_severity

if TYPE_CHECKING:
    from loglens.detection.log_model import LogModel
    from loglens.detection.normal import Normal

MAX_KINDS = 20_000
MAX_PROGRAMS = 5_000
REMIND = (300.0, 1_800.0, 10_800.0, 86_400.0)
FOLD = 10.0  # seconds in which state lines belong to a crash
DUMP = 300.0  # and the longest that all of it may take
SETTLE = 2.0  # seconds to wait for the line that says what went wrong
LONG_AGO = 3_600.0
BACK, MORE = "back after", "times more often than usual"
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
_TIMEOUT_NAME = re.compile(
    r"(?<![\w.\-])[\w.\-]*time-?outs?\b(?!\s*(?:!|after|while|waiting|occur|expired|exceeded|reached))"
)


@dataclass(slots=True)
class Kind:
    key: str
    level: str
    severity: int
    service: str
    failing: bool = False  # says that something failed, and not that it is over
    state: bool = False  # only says "name: value"
    trouble: bool = False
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
    seen_minutes: int = 0
    steady: float = 0.0  # share of the minutes in which it came
    last: float = 0.0
    told: float | None = None
    times: int = 0  # how often it was told
    since: int = 0  # lines after that
    stopped: bool = False
    spans: Spans | None = None
    verdict: tuple[int, bool | None] | None = None  # what the trained model says, and which one
    said: tuple[Taught, bool | None] | None = None  # what a person said, and in which answers
    entry: LogEntry | None = field(default=None, repr=False)  # the newest line

    @property
    def text(self) -> str:
        """The key without its level and its program."""
        return self.key[len(self.level) + len(self.service) + 2 :]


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
        self.sessions = SessionWatch() if sessions else None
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
        self.said = normal.name if same_moment else ""

    @property
    def strange(self) -> float:
        """Share of the newest lines of kinds that the trained model never saw."""
        return self.unknown / self.checked if self.checked >= 1_000 else 0.0

    # -- kinds ------------------------------------------------------------------ #

    def kind(self, entry: LogEntry, template: str | None = None) -> Kind:
        level = entry.level.upper()
        service = _NUMBERS.sub("#", program(entry.service))
        text = template if template is not None else template_key(entry.message)
        key = f"{level} {service} {text}"
        kind = self.kinds.get(key)
        if kind is not None:
            self.kinds.move_to_end(key)
            return kind
        severity = get_severity(level)
        failing = self._fails(entry.message, severity)
        kind = None
        if severity <= 3 or failing:
            kind = self._same_but_a_name(level, service, text)
        if kind is None:
            state = 1 <= severity <= 3 and not tells_a_failure(entry.message)
            state = state and (looks_like_state(entry.message) or entry.message.rstrip().endswith(":"))  # fmt: skip
            trouble = failing or severity <= 4 or bool(_TROUBLE.search(entry.message.lower()))
            kind = Kind(key, level, severity, service, failing, state, trouble)
            kind.strange = self.model is not None and not self.model.knows(text)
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
            key = f"{kind.level} {service} {template_key(again.message)}"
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
        if severity > 4:  # "timeout=30", "session timeout set to 5": a setting, not a failure
            message = _TIMEOUT_NAME.sub(" ", message.lower())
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
        kind.last, kind.entry, kind.stopped = now, entry, False
        self.all.count += n
        self.all.now += n
        self.all.last, self.all.stopped = now, False
        if self.model is not None:
            if self.checked > 5_000:  # the newest lines count
                self.checked, self.unknown = self.checked / 2, self.unknown / 2
            self.checked += n
            self.unknown += n * kind.strange
        why = self._why(kind, first, quiet, now)
        if not first:
            kind.longest = max(kind.longest, quiet)
        if why is None and self._said(kind):
            why = (0.9, PROBLEM, True)
        if why is None:
            return
        if self.model is not None and not why[2] and self._model_says_no(kind, entry):
            return
        if kind.state:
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
        back = not first and quiet > max(LONG_AGO, 2 * kind.longest)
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
                return self._surge(kind) or (score, "it goes on", False)
        elif kind.failing and first and self.all.count > WARM:
            return 0.7, "new kind of failure", False
        elif kind.failing and back and kind.told is not None:
            return 0.7, f"{BACK} {quiet / 3600:.0f} h without it", False
        return self._surge(kind)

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
        out: list[Anomaly], n: int = 1, quiet: float = 0.0,
    ) -> bool:  # fmt: skip
        if self._said(kind) is False:
            return False
        if reasons[0].startswith(BACK):
            kind.times = 0 if quiet > 86_400 else kind.times
        elif kind.told is not None:
            # A warning that goes on is told once a day; an error more often at first.
            i = kind.times - 1 if kind.severity <= 3 else len(self.remind) - 1
            wait = self.remind[0 if MORE in reasons[0] else min(max(i, 0), len(self.remind) - 1)]
            # The second line of a rare error is no reminder yet.
            few = (
                i <= 0
                and len(self.remind) > 1
                and kind.since + n < 3
                and now - kind.told < LONG_AGO
            )
            if now - kind.told < wait or few:
                kind.since += n
                self.repeats += n
                return False
        if kind.since:
            one = "s" if kind.since > 1 else ""
            what = f"session{one}" if kind.key.startswith("session") else f"line{one} of it"
            reasons = [*reasons, f"{kind.since:,} {what} since the last alert"]
        kind.told, kind.since = now, 0
        kind.times += 1
        out.append(_to_anomaly(entry, score, reasons, None))
        return True

    def about(self, name: str, level: str = "WARN", service: str = "") -> Kind:
        """A kind for something that is not one line: a session, a delay, a silence."""
        kind = self.kinds.get(name)
        if kind is None:
            kind = self.kinds[name] = Kind(name, level, get_severity(level), service, about=True)
        return kind

    # -- from time to time ---------------------------------------------------------- #

    def settle(self, now: float, out: list[Anomaly], force: bool = False) -> None:
        """State lines without a line that says what went wrong: the first one stands for all."""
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
            if number and kind.spans is not None and not kind.spans.extreme(duration_of(e.message)):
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
            kind = self.about(
                "session " + _NUMBERS.sub("#", one.why), service=session.entry.service
            )
            self.tell(kind, session.entry, one.score, [f"{one.key} went another way: {one.why}"], now, out)  # fmt: skip

    # -- slower, and silent ---------------------------------------------------------------- #

    def measure(self, kind: Kind, entry: LogEntry, now: float, out: list[Anomaly]) -> None:
        """Does this line say how long something took, and is that more than usual?"""
        if kind.spans is None:
            if kind.count > 20 and not kind.count % 50 == 0:
                return  # its first lines had no duration
        seconds = duration_of(entry.message)
        if seconds is None:
            return
        if kind.spans is None:
            kind.spans = Spans()
        slow = kind.spans.add(seconds)
        if slow is not None:
            now_, usual = slow
            about = self.about("slow " + kind.key, service=entry.service)
            why = f"slower: {in_words(now_)}, usually {in_words(usual)}"
            self.tell(about, entry, 0.8, [why], now, out)

    def tick(self, now: float, out: list[Anomaly]) -> None:
        """Call this also when nothing comes."""
        self.settle(now, out)
        if now - self._tick < 30:
            return
        self._tick = now
        self._stopped_lines(now, out)

    def _stopped_lines(self, now: float, out: list[Anomaly]) -> None:
        if self._stopped(self.all, now, 300):
            self.all.stopped = True
            e = LogEntry(timestamp="", level="WARN", service="", message="No more lines come")
            minutes = (now - max(self.all.last, self._since)) / 60
            why = f"usually {self.all.rate:,.0f} a minute, none for {minutes:.0f} minutes"
            self.tell(self.about("silence"), e, 0.8, [why], now, out)
        if now - self.all.last > 60:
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
            minutes = (now - max(k.last, self._since)) / 60
            why = f"stopped: usually {k.rate:,.0f} a minute, none for {minutes:.0f} minutes"
            more = [f"with {len(gone) - 1} other kinds of lines"] if len(gone) > 1 else []
            self.tell(self.about("stopped " + k.key), entry, 0.75, [why, *more], now, out)

    def _other_words(self, gone: Kind, now: float) -> bool:
        """Is there a line that says the same in other words, and began when this one ended?"""
        return any(
            k.level == gone.level and k.born >= gone.last - 60 and k is not gone and not k.about
            and k.now + k.rate >= 0.3 * gone.rate and alike(k.key, gone.key)
            for k in self.kinds.values()
        )  # fmt: skip

    def _stopped(self, kind: Kind, now: float, least: float) -> bool:
        """It came in practically every minute for half an hour, and now for long not."""
        if kind.stopped or kind.seen_minutes < 30 or kind.steady < 0.75 or kind.rate < 2:
            return False
        return now - max(kind.last, self._since) > max(least, 60 * 20 / kind.rate)


def sort_of(reasons: Sequence[str]) -> str:
    """One word for why something was told, for metrics and for scripts."""
    first = reasons[0] if reasons else ""
    for begin, word in (
        ("new", "new"), ("level", "new"), (BACK, "back"), ("it goes on", "on"), ("slower", "slower"),
        ("stopped", "stopped"), ("usually", "stopped"), ("trained model", "model"),
        ("parameter", "value"), ("you said", "taught"),
    ):  # fmt: skip
        if first.startswith(begin):
            return word
    return "more" if MORE in first else "session" if "went another way" in first else "other"


def says(sure: float) -> str:
    return f"trained model: {min(99, round(100 * float(sure)))}%"
