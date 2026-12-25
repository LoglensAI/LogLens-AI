"""Rate-burst detector: a message firing far faster than it usually does.

Bursts are measured in **real time**, per minute, from the entries'
timestamps, and against each message's **own** usual per-minute activity.
Messages without usable timestamps are not rate-scored: a rate can't be
measured without time.

History, measured on Loghub BGL (500k lines, labelled):

* v1 counted events per slice of *line positions*. A message that filled a
  stretch of the file looked like a burst even when it arrived at 0.3-40 per
  minute: 75,613 normal lines flagged, best F1 0.946 -> 0.821.
* v2 used real time but compared each minute with the message's *average*
  rate. Many messages normally arrive in sub-minute storms (thousands of nodes
  reporting at once), so with real timestamps it flagged 238,919 lines
  (F1 0.626).
* v3 (this): a minute is a burst only if it is extreme for *that* message's
  own distribution of per-minute counts, and messages that burst in more than
  20% of their active minutes are treated as bursty by nature. With real
  timestamps it flags 1,702 lines and F1 matches the detector switched off
  (0.880 vs 0.881); testlogs/rate_burst.log still flags exactly its 50 lines.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence

import numpy as np

from loglens.detection.templates import parse_timestamp, template_key
from loglens.domain.models import LogEntry
from loglens.domain.severity import get_severity

HEALTHY = 30  # lines in a minute that are a burst of a line below WARN


def _epoch(e: LogEntry) -> float:
    try:
        t = parse_timestamp(e.timestamp) if e.timestamp else None
    except (TypeError, ValueError):
        t = None
    return float(t) if t is not None else float("nan")


def rate_burst_scores(
    entries: Sequence[LogEntry],
    *,
    min_count: int = 12,
    burst_min: int = 10,
    factor: float = 6.0,
    window_s: float = 60.0,
    z_cut: float = 5.0,
    max_burst_share: float = 0.20,
    min_time_coverage: float = 0.8,
    min_history: int = 3,
    flag_at: float = 0.70,
    template_keys: Sequence[str] | None = None,
    times: np.ndarray | None = None,
) -> tuple[np.ndarray, list[list[str]], str]:
    """Score lines that belong to a burst of their own message.

    Each message is counted per ``window_s``-second slot, over the slots where
    it appears at all. A slot is a burst when its count is at least
    ``burst_min``, at least ``factor``× the message's median count per active
    slot, and a robust outlier on a log scale (z >= ``z_cut``). A message
    whose burst slots exceed ``max_burst_share`` of its active slots is bursty
    by nature and is not flagged. A flagged line also needs another line of
    the same message within ``window_s / burst_min`` seconds, so stragglers
    in a burst slot are not swept in.

    Messages seen fewer than ``min_count`` times, with timestamps on fewer
    than ``min_time_coverage`` of their lines, or with fewer than
    ``min_history`` lines outside the burst (no normal rate to compare with),
    are skipped.
    """
    n = len(entries)
    scores = np.zeros(n, dtype=np.float64)
    reasons: list[list[str]] = [[] for _ in range(n)]
    if n < 2 * burst_min:
        return scores, reasons, ""

    ts = times
    if ts is None:
        ts = np.fromiter((_epoch(e) for e in entries), dtype=np.float64, count=n)
    if (~np.isnan(ts)).sum() < 2:
        return scores, reasons, ""

    by_template: dict[str, list[int]] = defaultdict(list)
    if template_keys is not None:
        for i, k in enumerate(template_keys):
            by_template[k].append(i)
    else:
        for i, e in enumerate(entries):
            by_template[template_key(e.message or "")].append(i)

    known = ts[~np.isnan(ts)]
    slots, traffic = np.unique(np.floor(known / window_s).astype(np.int64), return_counts=True)
    max_gap = window_s / burst_min
    bursts = 0
    for idxs in by_template.values():
        if len(idxs) < min_count:
            continue
        ia = np.asarray(idxs)
        tv = ts[ia]
        ok = ~np.isnan(tv)
        if ok.mean() < min_time_coverage:
            continue
        ia, tv = ia[ok], tv[ok]
        order = np.argsort(tv, kind="stable")
        ia, tv = ia[order], tv[order]

        slot = np.floor(tv / window_s).astype(np.int64)
        uniq, inv, counts = np.unique(slot, return_inverse=True, return_counts=True)
        # With ten times as many requests, ten times as many lines of each kind are no news.
        rest = traffic[np.searchsorted(slots, uniq)] - counts
        typical = float(np.median(rest))
        growth = np.maximum(1.0, rest / typical) if typical >= 10 else np.ones(len(counts))
        median = float(np.median(counts))
        log_counts = np.log1p(counts)
        log_med = float(np.median(log_counts))
        log_mad = float(np.median(np.abs(log_counts - log_med)))
        if log_mad == 0:  # most active minutes look alike: any big one stands out
            z = np.full(counts.shape, np.inf)
        else:
            z = 0.6745 * (log_counts - log_med) / log_mad
        # Twelve logins in a minute instead of one are no news: a line that its program does not
        # call a warning must come much more often than that.
        least = HEALTHY if get_severity(entries[ia[0]].level) > 4 else burst_min
        hot_slot = (counts >= least) & (counts >= factor * median * growth) & (z >= z_cut)
        if not hot_slot.any() or hot_slot.sum() > max_burst_share * len(counts):
            continue

        hot = hot_slot[inv]
        gap_prev = np.r_[np.inf, np.diff(tv)]
        gap_next = np.r_[np.diff(tv), np.inf]
        hot &= np.minimum(gap_prev, gap_next) <= max_gap
        # a rate *change* needs a normal rate to change from: a message seen
        # only inside one burst is left to the novelty signals
        if not hot.any() or int((~hot).sum()) < min_history:
            continue

        bursts += 1
        for j in np.nonzero(hot)[0]:
            i = int(ia[j])
            c = int(counts[inv[j]])
            ratio = c / max(median, 1.0)
            score = min(1.0, 0.7 + 0.3 * min(1.0, (ratio - factor) / factor))
            if score > scores[i]:
                scores[i] = score
            if not reasons[i]:
                reasons[i].append(
                    f"rate burst: this message fired {c}× in one minute vs usually "
                    f"{median:.0f} per active minute (×{ratio:.0f})"
                )

    note = f"rate: {bursts} template(s) with a burst window" if bursts else ""
    return scores, reasons, note
