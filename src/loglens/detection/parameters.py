from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Sequence
from functools import lru_cache

import numpy as np

from loglens.detection.templates import shape, template_key
from loglens.domain.models import LogEntry

_STRUCTURAL = [
    re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"),
    re.compile(r"\b0[xX][0-9a-fA-F]+\b"),
    re.compile(r"\b[0-9a-fA-F]{12,}\b"),
    re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(:\d{2,5})?\b"),  # ip[:port]
    re.compile(r"\b\d{4}-\d{2}-\d{2}[T ][\d:]{5,8}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?\b"),  # ISO ts
    re.compile(r'"[^"]*"'),
    re.compile(r"'[^']*'"),
]
_LONG_HEX_HINT = re.compile(r"[0-9a-fA-F]{12}")
_LETTERS_FIRST = re.compile(r"[A-Za-z_/\-]")
_TOKEN = re.compile(r"\S+")
_AROUND = ",;:()[]{}<>=\"'"
_NUM_TOKEN = re.compile(r"^([0-9][0-9,]*(?:\.\d+)?)([A-Za-z%]{0,4})$")


# How much one transfer moved says nothing about its health: "close, 1033 bytes sent, 46810 bytes received".
_TRAFFIC = re.compile(
    r"\b(?:sent|received|transferred|downloaded|uploaded|served|written|read)\b", re.IGNORECASE
)
_SIZE = re.compile(r"[,)]?\s?\(?(?:bytes?|[KMGT]i?B|[kmg]b)\b")


def _blank(m: re.Match[str]) -> str:
    return " " * len(m[0])


@lru_cache(maxsize=65_536)
def _number_places(t: str) -> tuple[tuple[int, int], ...]:
    """Where the numbers are in every message of this shape."""
    uuid, hexa, longhex, ip, iso, double, single = _STRUCTURAL
    # Each pattern only runs when its necessary characters are there: same result, and
    # most lines need none or one of them.
    if t.count("-") >= 4:
        t = uuid.sub(_blank, t)
    if "0x" in t or "0X" in t:
        t = hexa.sub(_blank, t)
    if len(t) >= 12 and _LONG_HEX_HINT.search(t):
        t = longhex.sub(_blank, t)
    if t.count(".") >= 3:
        t = ip.sub(_blank, t)
    if ":" in t and t.count("-") >= 2:
        t = iso.sub(_blank, t)
    if '"' in t:
        t = double.sub(_blank, t)
    if "'" in t:
        t = single.sub(_blank, t)
    places = []
    moves = bool(_TRAFFIC.search(t))
    for found in _TOKEN.finditer(t):
        tok = found[0]
        if _LETTERS_FIRST.match(tok):  # a word can't be a number
            continue
        bare = tok.lstrip(_AROUND)
        at = found.start() + len(tok) - len(bare)
        m = _NUM_TOKEN.match(bare.rstrip(_AROUND))
        if m and not (moves and _SIZE.match(t, at + len(m[1]))):
            places.append((at, at + len(m[1])))
    return tuple(places)


def numeric_slots(message: str, known: str = "") -> list[float]:
    """The numbers in a message. ``known`` is its shape, if somebody worked it out already."""
    places = _number_places(known or shape(message))
    return [float(message[a:b].replace(",", "")) for a, b in places]


def _fmt(x: float) -> str:
    return str(int(x)) if x == int(x) else f"{x:.2f}"


def parameter_anomaly_scores(
    entries: Sequence[LogEntry],
    *,
    min_group: int = 12,
    z_cutoff: float = 5.0,
    min_ratio: float = 3.0,
    flag_at: float = 0.70,
    max_outlier_frac: float = 0.05,
    template_keys: Sequence[str] | None = None,
) -> tuple[np.ndarray, list[list[str]], str]:

    n = len(entries)
    scores = np.zeros(n, dtype=np.float64)
    reasons: list[list[str]] = [[] for _ in range(n)]
    if n == 0:
        return scores, reasons, ""

    groups: dict[str, list[int]] = defaultdict(list)
    if template_keys is not None:
        for i, k in enumerate(template_keys):
            groups[k].append(i)
    else:
        for i, e in enumerate(entries):
            groups[template_key(e.message or "")].append(i)

    flagged = 0
    for idxs in groups.values():
        if len(idxs) < min_group:
            continue
        if template_keys is not None and "<" not in template_keys[idxs[0]]:
            continue  # nothing varies in this message, so it holds no numbers
        slotlists = {i: numeric_slots(entries[i].message or "", entries[i].shape) for i in idxs}
        counts = [len(slotlists[i]) for i in idxs]
        common = Counter(counts).most_common(1)[0][0]  # the usual slot count
        if common == 0:
            continue
        members = [i for i in idxs if len(slotlists[i]) == common]
        if len(members) < min_group:
            continue
        for slot in range(common):
            vals = np.array([slotlists[i][slot] for i in members], dtype=np.float64)
            med = float(np.median(vals))
            # Spread is measured on a log scale. Counts, sizes and latencies are
            # multiplicative: a counter whose normal values run from 5 to 1e9 has
            # a long right tail, and a linear-scale MAD flags that whole tail
            # (it made every alert on Loghub BGL's "N alignment exceptions"
            # counters a false positive). A real spike such as 20ms -> 9800ms is
            # still dozens of MADs out on the log scale. Slot values are >= 0.
            logs = np.log1p(vals)
            log_med = float(np.median(logs))
            log_mad = float(np.median(np.abs(logs - log_med)))
            if log_mad <= 0:  # a steady/constant slot — nothing to flag
                continue
            outliers: list[tuple[int, float, float]] = []
            for i in members:
                x = slotlists[i][slot]
                z = 0.6745 * abs(float(np.log1p(x)) - log_med) / log_mad
                ratio = abs(x - med) / max(abs(med), 1.0)
                if z >= z_cutoff and ratio >= min_ratio:
                    outliers.append((i, x, z))
            # Outliers are rare by definition. When a big share of a template's
            # lines would be "outliers", the slot is simply multi-modal (e.g. a
            # counter that is usually 5-15 but 2.3M on a third of the nodes) and
            # none of them is anomalous.
            if len(outliers) > max(2, max_outlier_frac * len(members)):
                continue
            for i, x, z in outliers:
                score = min(1.0, 0.7 + 0.3 * min(1.0, (z - z_cutoff) / z_cutoff))
                if score > scores[i]:
                    scores[i] = score
                reasons[i].append(
                    f"parameter anomaly: value {_fmt(x)} vs typical "
                    f"{_fmt(med)} for this template (robust z={z:.0f})"
                )
                if score >= flag_at:
                    flagged += 1

    note = f"parameters: {flagged} value outlier(s) across {len(groups)} templates"
    return scores, reasons, note
