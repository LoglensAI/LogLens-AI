"""Session detector: finds the request, block or job that did not go like the others.

Lines that carry an id (a block, trace, request or job id) are put together as
sessions. Most sessions of one program look alike, so a session stands out when

* its set of steps is one that almost no other session has (a step that is new, that
  is missing, or that happened far more often than usual), or
* two of its steps came in the opposite order from practically all other sessions.

The first version scored each step by how likely it follows the one before. Steps of
parallel work arrive interleaved in many orders that are all normal, so on the public
HDFS log it called every one of 7,940 blocks anomalous (precision 3.9%). Comparing whole
sessions gives a precision of 98% there; see docs/BENCHMARKS.md.

When sessions have little in common there is no "usual" to compare with, and nothing is
flagged. Sessions that may simply be cut off by the start or the end of the log are not
reported as incomplete.
"""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from collections.abc import Sequence
from itertools import pairwise

import numpy as np

from loglens.detection.templates import template_key
from loglens.domain.models import LogEntry
from loglens.domain.scoring import has_failure

_BLK_RE = re.compile(r"\bblk_-?\d+\b")
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_IDKEY_RE = re.compile(
    r"\b(?:request|req|trace|txn|transaction|correlation|corr|session|sess|span|block|"
    r"pod|container|job|task|flow|order|instance)[ _-]?id\b\s*[=:]?\s*([A-Za-z0-9._\-/]+)",
    re.IGNORECASE,
)

_MAX_STEPS = 40  # distinct steps of one session that are compared pairwise


def extract_session_key(text: str) -> str | None:
    if "blk_" in text:
        m = _BLK_RE.search(text)
        if m:
            return m.group(0)
    if text.count("-") >= 4:
        m = _UUID_RE.search(text)
        if m:
            return m.group(0)
    if "id" in text or "ID" in text or "Id" in text or "iD" in text:
        m = _IDKEY_RE.search(text)
        if m:
            return m.group(1)
    return None


def _short(template: str, limit: int = 60) -> str:
    t = template.strip()
    return t if len(t) <= limit else t[: limit - 1] + "…"


def _bucket(count: int) -> int:
    """1, 2 and 3 are told apart; beyond that only the order of magnitude counts."""
    return count if count <= 3 else 3 + int(math.log2(count / 3.0) + 0.999)


Shape = frozenset  # of (step, how often)


def _shapes(steps: dict[str, list[tuple[int, str]]], with_counts: bool) -> dict[str, Shape]:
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


def _describe(shape: Shape, usual: list[Shape], seen_in: Counter, n: int) -> tuple[str, bool]:
    """What sets a rare session apart from the usual one nearest to it. The second
    value tells whether it only lacks steps (then it may just be cut off)."""
    mine = dict(shape)
    nearest = min((u for u in usual if u != shape), key=lambda u: len(u ^ shape), default=shape)
    theirs = dict(nearest)
    extra = sorted((t for t in mine if t not in theirs), key=lambda t: seen_in[t])
    missing = sorted((t for t in theirs if t not in mine), key=lambda t: -seen_in[t])
    fewer_only = not extra and all(c <= theirs[t] for t, c in mine.items())
    if extra:
        share = seen_in[extra[0]] / n
        return f"step '{_short(extra[0])}' happens in only {share:.1%} of sessions", False
    if missing:
        share = seen_in[missing[0]] / n
        return f"step '{_short(missing[0])}' is missing; {share:.0%} of sessions have it", True
    odd = max(mine, key=lambda t: abs(mine[t] - theirs[t]))
    word = "more" if mine[odd] > theirs[odd] else "less"
    return f"step '{_short(odd)}' happened {word} often than in other sessions", fewer_only


def sequence_anomaly_scores(
    entries: Sequence[LogEntry],
    *,
    min_sessions: int = 5,
    min_coverage: float = 0.5,
    rare_share: float = 0.01,
    usual_share: float = 0.85,
    odd_share: float = 0.08,
    failing_share: float = 0.10,
    min_regular: float = 0.6,
    min_pair: int = 15,
    flag_at: float = 0.70,
    template_keys: Sequence[str] | None = None,
) -> tuple[np.ndarray, list[list[str]], str]:
    n = len(entries)
    scores = np.zeros(n, dtype=np.float64)
    reasons: list[list[str]] = [[] for _ in range(n)]
    if n == 0:
        return scores, reasons, ""

    sessions: dict[str, list[tuple[int, str]]] = defaultdict(list)
    keyed = 0
    for i, e in enumerate(entries):
        key = extract_session_key(e.message or e.raw or "")
        if key is None:
            continue
        keyed += 1
        step = template_keys[i] if template_keys is not None else template_key(e.message or "")
        sessions[key].append((i, step))

    coverage = keyed / n
    ns = len(sessions)
    if ns < min_sessions or coverage < min_coverage:
        return (
            scores,
            reasons,
            (
                f"sequence detection skipped: only {ns} session(s) / "
                f"{coverage:.0%} of lines keyed (need ≥{min_sessions} and ≥{min_coverage:.0%})"
            ),
        )

    # "Rare" is 1% of the sessions; of a few dozen sessions, up to three are still rare.
    limit = max(1, min(3, ns // 20), int(ns * rare_share))
    shapes = _shapes(sessions, True)
    sizes, regular = _usual_shapes(shapes, limit)
    if regular < min_regular:  # how often a step repeats may just vary with the work
        shapes = _shapes(sessions, False)
        sizes, regular = _usual_shapes(shapes, limit)
    head = f"sequence: {ns} sessions ({coverage:.0%} of lines keyed)"
    if regular < min_regular:
        return scores, reasons, f"{head}, too different from each other to compare"

    usual = [s for s, c in sizes.items() if c > limit]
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
    wait_after = {t: int(np.percentile(g, 90)) for t, g in after.items()}
    wait_before = {t: int(np.percentile(g, 90)) for t, g in before.items()}

    orders: dict[str, tuple[str, ...]] = {
        key: tuple(dict.fromkeys(t for _i, t in ev))[:_MAX_STEPS] for key, ev in sessions.items()
    }
    fixed = _fixed_steps(shapes, seen_in, ns, usual_share)
    odd: dict[str, Counter] = {
        t: Counter(dict(sh).get(t, 0) for sh in shapes.values()) for t in fixed
    }
    failing = {t for t, c in seen_in.items() if c <= failing_share * ns and has_failure(t)}
    pairs = _precedence(Counter(orders.values()))
    never = {}  # (first, second) -> share of sessions that do it the other way round
    for (a, b), (ab, ba) in pairs.items():
        total = ab + ba
        if total < min_pair:
            continue
        few, wrong = (ba, (b, a)) if ba < ab else (ab, (a, b))
        if 0 < few <= max(1, min(3, total // 20), int(total * rare_share)):
            never[wrong] = 1.0 - few / total

    flagged = 0
    described: dict[Shape, tuple[str, bool]] = {}
    for key, events in sessions.items():
        shape = shapes[key]
        why, score = "", 0.0
        have = dict(shape)
        broken = any(
            have.get(t, 0) != c and odd[t][have.get(t, 0)] <= odd_share * ns
            for t, c in fixed.items()
        )
        if sizes[shape] <= limit or broken:
            if shape not in described:
                described[shape] = _describe(shape, usual, seen_in, ns)
            why, incomplete = described[shape]
            first, last = events[0][0], events[-1][0]
            if incomplete and (
                last + wait_after.get(events[-1][1], 0) >= n - 1
                or 0 < first <= wait_before.get(events[0][1], 0)
            ):
                why = ""  # it may have begun before this log, or go on after it
            else:
                score = 1.0 - 0.5 * (1.0 - flag_at) * min(1.0, sizes[shape] / limit)
        if not why and failing:
            odd_step = next((t for _i, t in events if t in failing), None)
            if odd_step is not None:
                share = seen_in[odd_step] / ns
                why = f"step '{_short(odd_step)}' happens in only {share:.1%} of sessions"
                score = 0.9
        if not why and never:
            order = orders[key]
            for i, a in enumerate(order):
                hit = next((b for b in order[i + 1 :] if (a, b) in never), None)
                if hit is not None:
                    share = never[(a, hit)]
                    why = (
                        f"'{_short(a)}' came before '{_short(hit)}'; "
                        f"in {share:.0%} of sessions it is the other way round"
                    )
                    score = share
                    break
        if not why:
            continue
        flagged += 1
        for i, _t in events:
            scores[i] = max(scores[i], score, flag_at)
        reasons[events[0][0]].append(f"anomalous session {key}: {why}")

    return scores, reasons, f"{head}, {flagged} with an anomalous order"
