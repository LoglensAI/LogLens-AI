"""Session detector: finds the request, block or job that did not go like the others.

Lines that carry an id (a block, trace, request or job id) are put together as
sessions. Most sessions of one program look alike, so a session stands out when

* it has a step that almost no other session has,
* a step that practically every session has is missing, or happened another number of times,
* only one of two steps is there that otherwise always come together,
* a step happened many times more often than in any usual session, or
* two of its steps came in the opposite order from practically all other sessions.

A rare *combination* of usual steps is not an anomaly: a file that was read twice and checked
once is as healthy as one that was read once. On the full HDFS log (575,060 blocks) calling
such combinations anomalous made 70% of the alerts wrong; see docs/BENCHMARK.md.

When sessions have little in common there is no "usual" to compare with, and nothing is
flagged. Sessions that may simply be cut off by the start or the end of the log are not
reported as incomplete.
"""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from itertools import pairwise

import numpy as np

from loglens.detection.templates import key_of
from loglens.domain.models import LogEntry
from loglens.domain.scoring import has_failure

_BLK_RE = re.compile(r"\bblk_-?\d+\b")
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_IDKEY_RE = re.compile(
    r"\b(?:request|req|trace|txn|transaction|correlation|corr|session|sess|span|block|"
    r"pod|container|job|task|flow|order|instance)[ _-]?id\b[\"']?\s*[=:]?\s*[\"']?([A-Za-z0-9._\-/]+)",
    re.IGNORECASE,
)
# What one request is called in all the services that it goes through.
_TRACE_RE = re.compile(
    r"\b(?:trace|request|req|correlation|corr|transaction|txn)[ _.-]?id\b[\"']?\s*[=:]?\s*[\"']?"
    r"([A-Za-z0-9._\-/]{8,})",
    re.IGNORECASE,
)
# An id of something that lives longer than a request: all that one user does is no session.
_LASTING_RE = re.compile(
    r"(?:user|account|acct|customer|tenant|client|member|product|item|device|org|organi[sz]ation|"
    r"project|cluster|node|host|machine|agent|version|owner|author)[ _.-]?(?:uu|gu)?(?:id)?[\"']?\s*[=:]?\s*[\"'\[({<]?$",
    re.IGNORECASE,
)
_NOTHING = frozenset("0-._/")

# A worker in the background can have an id of its own: it has far more lines than any request, over
# much of the log. It is no request that went another way.
_WENT_WELL = re.compile(r"\b(?:success\w*|succeeded)\b", re.IGNORECASE)
LASTS, MORE_THAN, LONGER_THAN = 0.25, 5, 20
MANY_KINDS = "many kinds of requests"
_MAX_STEPS = 40  # distinct steps of one session that are compared pairwise


def extract_session_key(text: str) -> str | None:
    if "blk_" in text:
        m = _BLK_RE.search(text)
        if m:
            return m.group(0)
    named = "id" in text or "ID" in text or "Id" in text or "iD" in text
    if named:
        m = _TRACE_RE.search(text)
        if m and not _NOTHING.issuperset(m.group(1)):
            return m.group(1)
    if text.count("-") >= 4:
        for m in _UUID_RE.finditer(text):
            if not _LASTING_RE.search(text[max(0, m.start() - 24) : m.start()]):
                return m.group(0)
    if named:
        m = _IDKEY_RE.search(text)
        if m and not (len(m.group(1)) >= 8 and _NOTHING.issuperset(m.group(1))):
            return m.group(1)
    return None


def session_of(entry: LogEntry) -> str | None:
    """The id of the request or job that a line belongs to. Structured logs have it in a field of
    its own, so it is not in the message."""
    message, raw = entry.message, entry.raw
    if (request := (entry.metadata or {}).get("request")) and isinstance(request, str):
        return request  # the layout of the lines says which value it is
    if raw and '"' in raw and not raw.endswith(message) and "blk_" not in message:
        m = _TRACE_RE.search(raw)
        if m and not _NOTHING.issuperset(m.group(1)):
            return m.group(1)
    return extract_session_key(message or raw or "")


_HEAD = re.compile(r"^(?:<\w+>\s+)*(?:info|warn|warning|error|debug|notice)\s+(?=\S+\s)")


def _short(template: str, limit: int = 60) -> str:
    t = _HEAD.sub("", template.strip())
    return t if len(t) <= limit else t[: limit - 1] + "…"


def _bucket(count: int) -> int:
    """1, 2 and 3 are told apart; beyond that only the order of magnitude counts."""
    return count if count <= 3 else 3 + int(math.log2(count / 3.0) + 0.999)


Shape = frozenset  # of (step, how often)


def _shapes(steps: Mapping[str, Sequence[tuple[int, str]]], with_counts: bool) -> dict[str, Shape]:
    out = {}
    for key, events in steps.items():
        counts = Counter(t for _i, t in events)
        out[key] = frozenset((t, _bucket(c) if with_counts else 1) for t, c in counts.items())
    return out


def _usual_shapes(shapes: dict[str, Shape], limit: int) -> tuple[Counter, float]:
    sizes = Counter(shapes.values())
    usual = sum(c for c in sizes.values() if c > limit)
    return sizes, usual / len(shapes)


def _fixed_steps(shapes: dict[str, Shape], seen_in: Counter, n: int, share: float) -> dict:
    """Steps that practically every session has, equally often: step -> how often.

    A step that only some sessions have (a cache refresh, say) is not in here, however
    seldom it happens."""
    if n < 20:
        return {}
    often: dict[str, Counter] = defaultdict(Counter)
    for shape in shapes.values():
        for step, count in shape:
            if seen_in[step] >= share * n:
                often[step][count] += 1
    top = {step: counts.most_common(1)[0] for step, counts in often.items()}
    return {step: count for step, (count, times) in top.items() if times >= share * n}


def _precedence(orders: Counter) -> dict[tuple[str, str], list[int]]:
    """(a, b) with a < b -> [sessions where a came first, sessions where b came first]."""
    pairs: dict[tuple[str, str], list[int]] = {}
    for order, times in orders.items():
        for i, first in enumerate(order):
            for second in order[i + 1 :]:
                key, at = ((first, second), 0) if first < second else ((second, first), 1)
                pairs.setdefault(key, [0, 0])[at] += times
    return pairs


def _belong_together(shapes: Counter, seen_in: Counter, least: int, share: float) -> dict:
    """step -> steps that are in (practically) every session that has it."""
    both: dict[str, Counter] = defaultdict(Counter)
    for shape, times in shapes.items():
        steps = sorted(t for t, _c in shape)
        if len(steps) > _MAX_STEPS:
            continue
        for a in steps:
            if seen_in[a] >= least:
                for b in steps:
                    both[a][b] += times
    out = {}
    for a, partners in both.items():
        allowed = max(1, min(3, seen_in[a] // 20), int(seen_in[a] * share))
        out[a] = [b for b, n in partners.items() if b != a and n >= seen_in[a] - allowed]
    return out


def _judge(
    have: dict[str, int], seen_in: Counter, n: int, limit: int, fixed: dict[str, int],
    odd: dict[str, Counter], odd_limit: float, partners: dict[str, list[str]], most: dict[str, int],
    failures_only: bool = False,
) -> tuple[str, bool, float, tuple[str, ...]]:  # fmt: skip
    """Why a session with these steps is unusual ("" if it is not), whether it may just be
    cut off, how sure that is, and the steps that show it (none if something is missing)."""
    rare = [t for t in have if seen_in[t] <= limit]
    failed = [t for t in rare if has_failure(t)]
    rare = failed or ([] if failures_only else [t for t in rare if not _WENT_WELL.search(t)])
    if rare:
        step = min(rare, key=lambda t: seen_in[t])
        share = seen_in[step] / n
        sure = 1.0 - 0.15 * min(1.0, seen_in[step] / limit)
        return (
            f"only {share:.1%} of sessions have the step '{_short(step)}'",
            False,
            sure,
            tuple(rare),
        )
    for step, times in sorted(fixed.items(), key=lambda f: -seen_in[f[0]]):
        mine = have.get(step, 0)
        if mine == times or odd[step][mine] > odd_limit:
            continue
        if not mine:
            share = seen_in[step] / n
            return (
                f"step '{_short(step)}' is missing; {share:.0%} of sessions have it",
                True,
                0.9,
                (),
            )
        word = "more" if mine > times else "less"
        return (
            f"step '{_short(step)}' happened {word} often than in other sessions",
            mine < times,
            0.85,
            (step,),
        )
    for step in have:
        lost = next((b for b in partners.get(step, ()) if b not in have), None)
        if lost is not None:
            return (
                f"'{_short(step)}' without '{_short(lost)}', which always come together",
                True,
                0.85,
                (step,),
            )
        if have[step] >= most.get(step, 1 << 30):
            return (
                f"step '{_short(step)}' happened many times more often than usual",
                False,
                0.8,
                (step,),
            )
    return "", False, 0.0, ()


@dataclass(frozen=True)
class Limits:
    """What counts as rare, usual or odd among the sessions of one program."""

    rare_share: float = 0.01
    usual_share: float = 0.85
    odd_share: float = 0.08
    failing_share: float = 0.10
    min_regular: float = 0.6
    min_pair: int = 15
    varied_share: float = 0.03
    # How long to wait for the next step: this percentile of the usual waits, times that.
    patience: float = 90.0
    stretch: float = 1.0
    # Sessions needed before a rare step without a failure in it, or an unusual order, says much.
    min_rare: int = 1
    min_order: int = 15


@dataclass(frozen=True)
class OddSession:
    key: str
    why: str
    score: float
    steps: tuple[str, ...] = ()  # the ones that show it; none if a step is missing

    def lines(self, events: Sequence[tuple[int, str]]) -> list[int]:
        """The lines to look at. Of a request with thirty lines, twenty-nine are often healthy."""
        return [i for i, t in events if t in self.steps] or [events[-1][0]]


def odd_sessions(
    sessions: Mapping[str, Sequence[tuple[int, str]]],
    begin: int,
    end: int,
    limits: Limits | None = None,
) -> tuple[list[OddSession], str, bool]:
    """The sessions that did not go like the others, a note ("" if they can be compared), and
    whether the program does many different things.

    ``sessions`` has (number of the line, step) for each session, in order. Lines from ``begin``
    to ``end`` were seen: what is close to these may have begun before or may still go on.
    """
    at = limits or Limits()
    ns = len(sessions)
    # "Rare" is 1% of the sessions; of a few dozen sessions, up to three are still rare.
    limit = max(1, min(3, ns // 20), int(ns * at.rare_share))
    shapes = _shapes(sessions, True)
    sizes, regular = _usual_shapes(shapes, limit)
    if regular < at.min_regular:  # how often a step repeats may just vary with the work
        shapes = _shapes(sessions, False)
        sizes, regular = _usual_shapes(shapes, limit)
    if regular < at.min_regular:
        return [], "too different from each other to compare", False

    seen_in: Counter = Counter(t for shape in shapes.values() for t, _c in shape)
    # How many lines pass after (before) a step until the next (previous) one: a session
    # that ends closer than that to the end of the log may still be going on.
    after: dict[str, list[int]] = defaultdict(list)
    before: dict[str, list[int]] = defaultdict(list)
    for key, ev in sessions.items():
        if sizes[shapes[key]] > limit:
            for (i, a), (j, b) in pairwise(ev):
                after[a].append(j - i)
                before[b].append(j - i)
    wait_after = {t: int(at.stretch * np.percentile(g, at.patience)) for t, g in after.items()}
    wait_before = {t: int(at.stretch * np.percentile(g, at.patience)) for t, g in before.items()}

    orders: dict[str, tuple[str, ...]] = {
        key: tuple(dict.fromkeys(t for _i, t in ev))[:_MAX_STEPS] for key, ev in sessions.items()
    }
    fixed = _fixed_steps(shapes, seen_in, ns, at.usual_share)
    odd: dict[str, Counter] = {t: Counter() for t in fixed}
    repeats: dict[str, Counter] = defaultdict(Counter)
    for shape, times in sizes.items():
        counts = dict(shape)
        for t in fixed:
            odd[t][counts.get(t, 0)] += times
        for t, c in shape:
            repeats[t][c] += times
    # Two steps on the scale of _bucket are four times as often.
    most = {}
    for t, by_count in repeats.items():
        seen, total = 0, sum(by_count.values())
        for c in sorted(by_count):
            seen += by_count[c]
            if seen >= 0.98 * total:
                most[t] = max(c, 3) + 2
                break
    partners = _belong_together(sizes, seen_in, max(at.min_pair, limit + 1), at.rare_share)
    failing = {t for t, c in seen_in.items() if c <= at.failing_share * ns and has_failure(t)}
    pairs = _precedence(Counter(orders.values()))
    never = {}  # (first, second) -> share of sessions that do it the other way round
    for (a, b), (ab, ba) in pairs.items():
        total = ab + ba
        if total < at.min_order:
            continue
        few, wrong = (ba, (b, a)) if ba < ab else (ab, (a, b))
        if 0 < few <= max(1, min(3, total // 20), int(total * at.rare_share)):
            never[wrong] = 1.0 - few / total

    # When many sessions have a step that few others have, the program does many different things:
    # then such a step says something only if it reads like a failure.
    rarely = {t for t, c in seen_in.items() if c <= limit}
    healthy = {t for t in rarely if not has_failure(t)}
    with_one = sum(
        times for shape, times in sizes.items() if healthy and any(t in healthy for t, _c in shape)
    )
    varied_length = (
        sum(n for shape, n in sizes.items() if sum(c for _t, c in shape) > 1) >= 0.05 * ns
    )
    varied = with_one > max(3, at.varied_share * ns)

    found: list[OddSession] = []
    judged: dict[Shape, tuple[str, bool, float, tuple[str, ...]]] = {}
    for key, events in sessions.items():
        shape = shapes[key]
        if shape not in judged:
            judged[shape] = _judge(
                dict(sorted(shape)),
                seen_in,
                ns,
                limit,
                fixed,
                odd,
                at.odd_share * ns,
                partners,
                most,
                varied,
            )
        why, incomplete, score, tells = judged[shape]
        if (
            why.startswith("only ")
            and ns < at.min_rare
            and not any(has_failure(t) for t, _c in shape)
        ):
            why = ""
        if why.startswith("only ") and sum(c for _t, c in shape) == 1 and not varied_length:
            why = ""  # every session is one line, which says it by itself
        if incomplete:
            first, last = events[0][0], events[-1][0]
            if last + wait_after.get(events[-1][1], 0) >= end or begin <= first <= (
                begin + wait_before.get(events[0][1], 0)
            ):
                why = ""  # it may have begun before this log, or go on after it
        if not why and failing:
            odd_step = next((t for _i, t in events if t in failing), None)
            if odd_step is not None:
                share = seen_in[odd_step] / ns
                why = f"only {share:.1%} of sessions have the step '{_short(odd_step)}'"
                score, tells = 0.9, (odd_step,)
        if not why and never and not varied:
            order = orders[key]
            for i, a in enumerate(order):
                hit = next((b for b in order[i + 1 :] if (a, b) in never), None)
                if hit is not None:
                    share = never[(a, hit)]
                    why = (
                        f"'{_short(a)}' came before '{_short(hit)}'; "
                        f"in {share:.0%} of sessions it is the other way round"
                    )
                    score, tells = share, (a, hit)
                    break
        if why:
            found.append(OddSession(key, why, score, tells))
    return found, "", varied


def without_workers(
    sessions: Mapping[str, Sequence[tuple[int, str]]], begin: int, end: int
) -> dict[str, Sequence[tuple[int, str]]]:
    """The sessions but for those that go on through much of the log, when the others are short."""
    spans = {k: ev[-1][0] - ev[0][0] for k, ev in sessions.items()}
    if len(spans) < 20:
        return dict(sessions)
    usual = float(np.percentile(list(spans.values()), 90))
    least = max(LASTS * (end - begin), LONGER_THAN * max(usual, 1.0))
    return {
        k: ev
        for k, ev in sessions.items()
        if spans[k] < least or len(ev) < MORE_THAN or any(has_failure(t) for _i, t in ev)
    }


def compare(
    sessions: Mapping[str, Sequence[tuple[int, str]]], begin: int, end: int, lines: int,
    *, min_sessions: int = 5, min_coverage: float = 0.5, limits: Limits | None = None,
) -> tuple[list[OddSession], set[str], str]:  # fmt: skip
    """The odd sessions of a log of so many lines, the steps that many sessions have, and a note.
    Nothing is said when too few of the lines belong to sessions, or these can't be compared."""
    ns, coverage = len(sessions), sum(map(len, sessions.values())) / max(1, lines)
    if ns < min_sessions or coverage < min_coverage:
        note = (
            f"sequence detection skipped: only {ns} session(s) / "
            f"{coverage:.0%} of lines keyed (need ≥{min_sessions} and ≥{min_coverage:.0%})"
        )
        return [], set(), note
    sessions = without_workers(sessions, begin, end)
    odd, note, varied = odd_sessions(sessions, begin, end, limits)
    ns = len(sessions)
    head = f"sequence: {ns} sessions ({coverage:.0%} of lines keyed)"
    if note:
        return [], set(), f"{head}, {note}"
    usual = set()
    if ns >= 20:
        seen_in = Counter(t for ev in sessions.values() for t in {t for _i, t in ev})
        often = (limits or Limits()).failing_share * ns
        usual = {t for t, c in seen_in.items() if c > often}
    note = f"{head}, {len(odd)} with an anomalous order"
    return odd, usual, f"{note}, {MANY_KINDS}" if varied else note


def sequence_anomaly_scores(
    entries: Sequence[LogEntry],
    *,
    min_sessions: int = 5,
    min_coverage: float = 0.5,
    flag_at: float = 0.70,
    limits: Limits | None = None,
    template_keys: Sequence[str] | None = None,
    usual: set[str] | None = None,
) -> tuple[np.ndarray, list[list[str]], str]:
    """``usual`` gets the steps that many sessions have, when the sessions can be compared."""
    n = len(entries)
    scores = np.zeros(n, dtype=np.float64)
    reasons: list[list[str]] = [[] for _ in range(n)]
    if n == 0:
        return scores, reasons, ""

    sessions: dict[str, list[tuple[int, str]]] = defaultdict(list)
    # Only names and quoted text decide whether a line of one kind has an id and another not.
    without: dict[str, bool] = {}
    for i, e in enumerate(entries):
        if template_keys is not None and without.get(template_keys[i]):
            continue
        key = session_of(e)
        if key is None:
            if template_keys is not None and (t := template_keys[i]) not in without:
                without[t] = "<id>" not in t and "<str>" not in t and '"' not in (e.raw or '"')
            continue
        step = template_keys[i] if template_keys is not None else key_of(e)
        sessions[key].append((i, step))

    odd, often, note = compare(
        sessions, 0, n - 1, n, min_sessions=min_sessions, min_coverage=min_coverage, limits=limits
    )
    if usual is not None:
        usual |= often
    for one in odd:
        places = one.lines(sessions[one.key])
        scores[places] = np.maximum(scores[places], max(one.score, flag_at))
        reasons[places[0]].append(f"anomalous session {one.key}: {one.why}")
    return scores, reasons, note
