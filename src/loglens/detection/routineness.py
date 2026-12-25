from __future__ import annotations

import math
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field

import numpy as np

from loglens.detection.templates import key_of, template_key
from loglens.domain.models import LogEntry


@dataclass
class Routineness:
    r: float | None  # None when status == "unknown"
    status: str  # "measured" | "partial(k/4)" | "unknown"
    features: dict[str, float] = field(default_factory=dict)
    note: str = ""
    count: int = 0

    @property
    def features_used(self) -> list[str]:
        return sorted(self.features)


def _entropy_norm(labels: Iterable[str]) -> float | None:
    counts = Counter(labels)
    counts.pop("", None)
    k = len(counts)
    if k < 2:
        return None
    total = sum(counts.values())
    h = -sum((c / total) * math.log(c / total) for c in counts.values())
    return h / math.log(k)


def _note_for(r: float | None, status: str) -> str:
    if r is None:
        return "routineness unknown (too few occurrences)"
    band = "routine" if r >= 0.66 else ("emerging/rare" if r <= 0.33 else "mixed-routineness")
    return f"{band} pattern (R={r:.2f}, {status})"


def compute_routineness(
    entries: list,
    *,
    baseline: dict | None = None,
    buckets: int = 24,
    min_count: int = 5,
    host_spread_mode: str = "normal",
) -> dict[str, Routineness]:
    n = len(entries)
    buckets = max(1, buckets)
    known: set[str] = set()
    if baseline and isinstance(baseline.get("templates"), dict):
        known = {k.split("|", 1)[-1] for k in baseline["templates"]}

    positions: dict[str, list[int]] = {}
    services: dict[str, Counter] = {}
    for i, e in enumerate(entries):
        tk = key_of(e) if isinstance(e, LogEntry) else template_key(getattr(e, "message", "") or "")
        at = positions.get(tk)
        if at is None:
            at, services[tk] = positions.setdefault(tk, []), Counter()
        at.append(i)
        services[tk][getattr(e, "service", "") or ""] += 1

    out: dict[str, Routineness] = {}
    for tk, pos in positions.items():
        c = len(pos)
        if c < min_count or n <= 1:
            out[tk] = Routineness(
                r=None, status="unknown", note=_note_for(None, "unknown"), count=c
            )
            continue

        feats: dict[str, float] = {}

        nb = min(buckets, n)
        in_bucket = np.bincount(np.minimum((np.asarray(pos) / n * nb).astype(np.int64), nb - 1))
        feats["stationarity"] = np.count_nonzero(in_bucket) / nb

        if host_spread_mode != "drop":
            hs = _entropy_norm(services[tk])
            if hs is not None:
                feats["host_spread"] = (1.0 - hs) if host_spread_mode == "invert" else hs

        if tk in known:
            feats["age"] = 1.0
        else:
            feats["age"] = (pos[-1] - pos[0]) / (n - 1)

        concentration = int(in_bucket.max()) / c
        feats["independence"] = 1.0 - concentration

        r = sum(feats.values()) / len(feats)
        status = "measured" if len(feats) == 4 else f"partial({len(feats)}/4)"
        out[tk] = Routineness(
            r=r, status=status, features=feats, note=_note_for(r, status), count=c
        )
    return out


_CONF_ORDER = {"High": 3, "Medium": 2, "Low": 1, "Unknown": 0}


def confidence_label(score: float, r: Routineness | None) -> tuple[str, float]:
    adj = float(score)
    if r is not None and r.r is not None:
        adj = max(0.0, score - 0.35 * r.r)
    if adj >= 0.85:
        label = "High"
    elif adj >= 0.65:
        label = "Medium"
    else:
        label = "Low"
    if r is None or r.r is None:
        label = f"{label} (R n/a)"
    return label, adj
