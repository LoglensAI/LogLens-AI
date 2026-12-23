"""The vectorised rate detector must match a plain-loop reference of the same rules."""

from __future__ import annotations

import math
from collections import defaultdict
from datetime import datetime, timedelta, timezone

import numpy as np

from loglens.detection.parser import parse_line, sniff_format
from loglens.detection.rate import rate_burst_scores
from loglens.detection.templates import parse_timestamp, template_key
from loglens.domain.models import LogEntry


def _reference(
    entries,
    *,
    min_count=12,
    burst_min=10,
    factor=6.0,
    window_s=60.0,
    z_cut=5.0,
    max_burst_share=0.20,
    min_time_coverage=0.8,
    min_history=3,
):
    n = len(entries)
    scores = np.zeros(n, dtype=np.float64)
    reasons: list[list[str]] = [[] for _ in range(n)]
    if n < 2 * burst_min:
        return scores, reasons, ""
    ts = []
    for e in entries:
        t = parse_timestamp(e.timestamp) if e.timestamp else None
        ts.append(float(t) if t is not None else math.nan)
    if sum(1 for t in ts if not math.isnan(t)) < 2:
        return scores, reasons, ""
    groups: dict[str, list[int]] = defaultdict(list)
    for i, e in enumerate(entries):
        groups[template_key(e.message or "")].append(i)
    bursts = 0
    for idxs in groups.values():
        if len(idxs) < min_count:
            continue
        with_t = [i for i in idxs if not math.isnan(ts[i])]
        if len(with_t) / len(idxs) < min_time_coverage:
            continue
        with_t.sort(key=lambda i: ts[i])
        times = [ts[i] for i in with_t]
        per_slot: dict[int, int] = defaultdict(int)
        for t in times:
            per_slot[math.floor(t / window_s)] += 1
        counts = list(per_slot.values())
        median = float(np.median(counts))
        logs = [math.log1p(c) for c in counts]
        log_med = float(np.median(logs))
        log_mad = float(np.median([abs(x - log_med) for x in logs]))

        def is_hot(c):
            z = math.inf if log_mad == 0 else 0.6745 * (math.log1p(c) - log_med) / log_mad
            return c >= burst_min and c >= factor * median and z >= z_cut

        hot_slots = {s for s, c in per_slot.items() if is_hot(c)}
        if not hot_slots or len(hot_slots) > max_burst_share * len(counts):
            continue
        hot = []
        for j, t in enumerate(times):
            gaps = [abs(times[j] - times[k]) for k in (j - 1, j + 1) if 0 <= k < len(times)]
            close = bool(gaps) and min(gaps) <= window_s / burst_min
            hot.append(math.floor(t / window_s) in hot_slots and close)
        if not any(hot) or len(times) - sum(hot) < min_history:
            continue
        bursts += 1
        for j, h in enumerate(hot):
            if not h:
                continue
            i = with_t[j]
            c = per_slot[math.floor(times[j] / window_s)]
            ratio = c / max(median, 1.0)
            score = min(1.0, 0.7 + 0.3 * min(1.0, (ratio - factor) / factor))
            scores[i] = max(scores[i], score)
            if not reasons[i]:
                reasons[i].append(
                    f"rate burst: this message fired {c}× in one minute vs usually "
                    f"{median:.0f} per active minute (×{ratio:.0f})"
                )
    return scores, reasons, (f"rate: {bursts} template(s) with a burst window" if bursts else "")


def _assert_identical(entries):
    s1, r1, n1 = _reference(entries)
    s2, r2, n2 = rate_burst_scores(entries)
    assert np.allclose(s1, s2), "scores diverged"
    assert r1 == r2, "reasons diverged"
    assert n1 == n2, "note diverged"


_T0 = datetime(2024, 1, 1, tzinfo=timezone.utc)


def _mk(level, msg, seconds):
    ts = (_T0 + timedelta(seconds=seconds)).strftime("%Y-%m-%d %H:%M:%S")
    return LogEntry(timestamp=ts, level=level, service="svc", message=msg, raw=msg)


def test_empty_and_tiny():
    _assert_identical([])
    _assert_identical([_mk("INFO", "hello", i) for i in range(5)])


def test_steady_no_burst():
    _assert_identical([_mk("INFO", f"request {i} ok", i * 2) for i in range(500)])


def test_clear_burst_with_history():
    entries = []
    for i in range(600):
        if i % 25 == 0 or 200 <= i < 260:
            t = i * 3 if not (200 <= i < 260) else 600 + (i - 200) * 0.05
            entries.append(_mk("ERROR", "connection reset by peer", t))
        else:
            entries.append(_mk("INFO", f"heartbeat {i}", i * 3))
    _assert_identical(entries)


def test_recurring_with_spike():
    entries = []
    for i in range(1000):
        if i % 20 == 0:
            entries.append(_mk("WARN", "retrying upstream call", i * 2))
        elif 500 <= i < 540:
            entries.append(_mk("WARN", "retrying upstream call", 1000 + (i - 500) * 0.1))
        else:
            entries.append(_mk("INFO", f"served {i}", i * 2))
    _assert_identical(entries)


def test_missing_timestamps():
    entries = [LogEntry(level="INFO", service="s", message="x") for _ in range(100)]
    _assert_identical(entries)


def test_real_testlogs():
    import glob
    import os

    for path in sorted(glob.glob("testlogs/*.log")):
        if os.path.getsize(path) > 2_000_000:
            continue
        with open(path, encoding="utf-8", errors="replace") as fh:
            raw = [ln.rstrip("\n") for ln in fh]
        fmt, _c, layout = sniff_format(raw[:200])
        entries = [e for ln in raw if (e := parse_line(ln, fmt, layout)) is not None]
        _assert_identical(entries)


def test_synthetic_large():
    from scripts.perf_bench import _gen

    raw = _gen(20000)
    fmt, _c, layout = sniff_format(raw[:200])
    entries = [e for ln in raw if (e := parse_line(ln, fmt, layout)) is not None]
    _assert_identical(entries)
