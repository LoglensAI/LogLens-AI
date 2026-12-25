from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence

import numpy as np

from loglens.detection.templates import key_of
from loglens.domain.models import LogEntry
from loglens.domain.scoring import has_failure
from loglens.domain.severity import get_severity


def _can_be_part(e: LogEntry) -> bool:
    """Busy moments make many ordinary INFO lines arrive together; that is no incident."""
    return get_severity(e.level) <= 4 or has_failure(e.message or "")


def _bin_count(n: int) -> int:
    return max(8, min(80, n // 10))


def cooccurrence_boost(
    entries: Sequence[LogEntry],
    base_scores: np.ndarray,
    *,
    min_partners: int = 2,
    elevate_floor: int = 3,
    base_gate: float = 0.40,
    boost: float = 0.30,
    flag_at: float = 0.70,
    template_keys: Sequence[str] | None = None,
    leave_out: np.ndarray | None = None,
) -> tuple[np.ndarray, list[list[str]], str]:
    n = len(entries)
    scores = np.asarray(base_scores, dtype=np.float64).copy()
    reasons: list[list[str]] = [[] for _ in range(n)]
    if n < 2 * elevate_floor:
        return scores, reasons, ""

    n_bins = _bin_count(n)
    if template_keys is not None:
        tmpl_of = template_keys
    else:
        tmpl_of = [key_of(e) for e in entries]
    number: dict[str, int] = {}
    which = np.fromiter((number.setdefault(t, len(number)) for t in tmpl_of), np.int64, n)
    names = list(number)
    bin_of = np.minimum(n_bins - 1, np.arange(n) * n_bins // n)
    total = np.bincount(which)
    # Lines of one kind in one window, in the order in which the pairs come first.
    pair = bin_of * len(names) + which
    order = np.argsort(pair, kind="stable")
    starts = np.flatnonzero(np.r_[True, np.diff(pair[order]) != 0])
    sizes = np.diff(np.r_[starts, n])
    kind = which[order[starts]]
    high = np.flatnonzero(sizes >= np.maximum(elevate_floor, 2 * total[kind] / n_bins))
    counts: dict[tuple[int, str], list[int]] = {}
    elevated: dict[int, list[tuple[str, set[str]]]] = defaultdict(list)
    for j in sorted(high.tolist(), key=lambda j: order[starts[j]]):
        idxs = order[starts[j] : starts[j] + sizes[j]].tolist()
        b, tmpl = int(bin_of[idxs[0]]), names[kind[j]]
        counts[(b, tmpl)] = idxs
        elevated[b].append((tmpl, {(entries[i].service or "unknown") for i in idxs}))

    boosted = 0
    incident_windows = 0
    for b, tmpls in elevated.items():
        if len(tmpls) < min_partners:
            continue
        all_hosts = {h for _t, hs in tmpls for h in hs}
        hostless = all_hosts <= {"unknown"}
        overlapping: list[str] = []
        if hostless:
            overlapping = [t for t, _hs in tmpls]
        else:
            for t, hs in tmpls:
                if any(t2 != t and (hs & hs2) for t2, hs2 in tmpls):
                    overlapping.append(t)
        if len(overlapping) < min_partners:
            continue
        incident_windows += 1
        partner_set = set(overlapping)
        for t in overlapping:
            for i in counts[(b, t)]:
                if leave_out is not None and leave_out[i]:
                    continue  # it is there all the time, so also in this moment
                if scores[i] >= base_gate and scores[i] < 1.0 and _can_be_part(entries[i]):
                    new = min(1.0, scores[i] + boost)
                    if new > scores[i]:
                        scores[i] = new
                        if scores[i] >= flag_at:
                            boosted += 1
                        others = len(partner_set) - 1
                        reasons[i].append(
                            f"incident: co-occurs with {others} other "
                            f"template(s) bursting in the same window"
                        )

    note = (
        f"co-occurrence: {incident_windows} incident window(s), {boosted} line(s) lifted"
        if incident_windows
        else ""
    )
    return scores, reasons, note
