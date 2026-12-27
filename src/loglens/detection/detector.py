from __future__ import annotations

import math
from bisect import bisect_left
from collections.abc import Sequence
from dataclasses import dataclass, field

import numpy as np

from loglens.detection.cluster import dbscan, kth_neighbour
from loglens.detection.cooccurrence import cooccurrence_boost
from loglens.detection.dumps import collapse_dumps
from loglens.detection.limits import DEFAULT_MAX_CLUSTER_GROUPS, max_cluster_groups
from loglens.detection.parameters import parameter_anomaly_scores
from loglens.detection.parser import says_a_failure
from loglens.detection.rate import rate_burst_scores
from loglens.detection.safety_floor import safety_floor
from loglens.detection.sequence import sequence_anomaly_scores, session_of
from loglens.detection.shown import MARKED_AS_INFO
from loglens.detection.taught import FINE, HARMLESS, Known
from loglens.detection.templates import TemplateRegistry, parse_timestamp
from loglens.detection.textvec import unit_rows
from loglens.domain.invariants import invariant_issue
from loglens.domain.models import LogEntry
from loglens.domain.scoring import (
    HISTORY_HEAD,
    Signals,
    critical_impact,
    has_catastrophe,
    has_failure,
    needs_a_hand,
    only_counts,
    operation_degraded,
    soft_cap,  # noqa: F401  (re-exported for callers/tests)
    volume_confidence,
)
from loglens.domain.scoring import score as policy_score
from loglens.domain.severity import (  # noqa: F401
    DEFAULT_SEVERITY,
    HARD_FLAG_SEVERITY,
    SEVERITY_BASE,
    get_severity,
)

# Signal-computation thresholds — these decide *whether* a signal fires. The
# scoring weights and soft-cap themselves live in loglens.domain.scoring, which
# is the single scoring policy every mode shares.
CHRONIC_SHARE = 0.15
CHRONIC_MIN_COUNT = 25
CHRONIC_SPREAD = 0.50
EVERYWHERE = 0.1  # and errors in fewer parts than this are no routine, however often they come
PARTS, OFTEN = 50, 0.4  # bursts in so many of 50 parts of a log are how the program is
GLOBAL_RARE_SHARE = 0.005
USUAL_STEP = 0.45
TAUGHT_BAD = 0.9
BURSTY = 0.2  # one busy minute does not make what is there all day a problem


def otsu_threshold(
    scores: np.ndarray, lo: float = 0.35, hi: float = 0.95, bins: int = 64
) -> float | None:
    s = np.asarray(scores, dtype=np.float64)
    s = s[(s > 0.0) & (s < 1.0)]  # 0/1 are already hard-decided
    if len(s) < 20:
        return None
    hist, edges = np.histogram(s, bins=bins, range=(0.0, 1.0))
    total = float(hist.sum())
    if total == 0:
        return None
    p = hist.astype(np.float64) / total
    centers = (edges[:-1] + edges[1:]) / 2.0
    omega = np.cumsum(p)
    mu = np.cumsum(p * centers)
    mu_t = mu[-1]
    denom = omega * (1.0 - omega)
    with np.errstate(divide="ignore", invalid="ignore"):
        sigma_b = (mu_t * omega - mu) ** 2 / denom
    sigma_b = np.nan_to_num(sigma_b)
    t = centers[int(np.argmax(sigma_b))]
    return float(np.clip(t, lo, hi))


@dataclass
class DetectorConfig:
    eps: float | None = None
    min_samples: int = 4
    rare_pct: float = 0.02
    rare_min: int = 3
    flag_threshold: float = 0.70
    auto_threshold: bool = False
    safe_rarity_damp: float = 0.5
    burst_window: float = 60.0
    burst_factor: float = 4.0
    burst_min: int = 10
    enable_burst: bool = True
    flood_share: float = 0.20
    incident_share: float = 0.30
    pattern_min: int = 5
    max_patterns: int = 15
    recurring_share: float = 0.002
    recurring_min: int = 5
    rarity_confidence_k: float = 0.0
    seed: int = 0  # RNG seed for any sampling (e.g. eps estimation) — P1.5 determinism
    enable_sequence: bool = True  # P3.C session-order detector (auto-silent w/o sessions)
    enable_parameters: bool = True  # P3.D numeric-parameter outlier detector
    enable_rate: bool = True  # P3.B per-template rate/burst change-point detector
    enable_cooccurrence: bool = True  # incident co-occurrence boost (recall lever)
    enable_safety_floor: bool = True  # surface rare severe non-routine events (recall backstop)

    @classmethod
    def from_sensitivity(cls, sensitivity: str = "normal", **overrides) -> DetectorConfig:
        thresholds = {"low": 0.80, "normal": 0.70, "high": 0.60}
        cfg = cls(flag_threshold=thresholds.get(sensitivity, 0.70))
        for k, v in overrides.items():
            if v is not None and hasattr(cfg, k):
                setattr(cfg, k, v)
        return cfg


@dataclass
class AnomalyGroup:
    level: str
    template: str
    representative: LogEntry
    count: int
    score: float
    reasons: list[str]
    services: list[str]
    entry_indices: list[int]


@dataclass
class PatternInfo:
    level: str
    template: str
    representative: LogEntry
    count: int
    share: float
    services: list[str]
    flagged: bool


@dataclass
class DetectionResult:
    entries: Sequence[LogEntry]
    scores: np.ndarray
    flagged: np.ndarray
    reasons: list[list[str]]
    labels: np.ndarray
    groups: list[AnomalyGroup]
    patterns: list[PatternInfo]
    incident_mode: bool
    incident_note: str
    meta: dict[str, object] = field(default_factory=dict)
    # What no single line shows, each as an entry of its own: see detection/overall.py.
    facts: list[LogEntry] = field(default_factory=list)

    @property
    def anomalies(self) -> list[LogEntry]:
        idx = np.argsort(-self.scores, kind="stable")
        return [self.entries[i] for i in idx if self.flagged[i]]

    @property
    def normal(self) -> list[LogEntry]:
        return [e for e, f in zip(self.entries, self.flagged, strict=False) if not f]

    def summary(self) -> dict[str, object]:
        n_clusters = len(set(self.labels.tolist()) - {-1})
        return {
            "entries": len(self.entries),
            "clusters": n_clusters,
            "anomalies": int(self.flagged.sum()),
            "anomaly_groups": len(self.groups),
            "patterns": len(self.patterns),
            "incident_mode": self.incident_mode,
        }


def estimate_eps(
    vectors: np.ndarray, k: int = 4, lo: float = 0.15, hi: float = 0.90, seed: int = 0
) -> float:
    n = len(vectors)
    if n <= k + 1:
        return 0.5
    sample = vectors
    if n > 5000:
        rng = np.random.default_rng(seed)
        sample = vectors[rng.choice(n, 5000, replace=False)]
    kdist = np.sort(kth_neighbour(sample, min(k + 1, len(sample))))

    x = np.linspace(0.0, 1.0, len(kdist))
    y = kdist
    x0, y0, x1, y1 = x[0], y[0], x[-1], y[-1]
    denom = math.hypot(x1 - x0, y1 - y0) or 1.0
    d = np.abs((y1 - y0) * x - (x1 - x0) * y + x1 * y0 - y1 * x0) / denom
    eps = float(y[int(np.argmax(d))])
    return float(np.clip(eps if eps > 0 else 0.5, lo, hi))


def times_of(entries: Sequence[LogEntry]) -> np.ndarray:
    """Seconds since 1970 of every line, NaN where it says none."""
    known: dict[str, float] = {}
    out = np.empty(len(entries), dtype=np.float64)
    for i, e in enumerate(entries):
        ts = e.timestamp
        t = known.get(ts)
        if t is None:
            try:
                found = parse_timestamp(ts) if ts else None
            except (TypeError, ValueError):
                found = None
            t = known[ts] = math.nan if found is None else float(found)
        out[i] = t
    return out


def detect_bursts(
    entries: Sequence[LogEntry], cfg: DetectorConfig, times: np.ndarray | None = None,
    severities: np.ndarray | None = None,
) -> tuple[np.ndarray, str]:  # fmt: skip
    n = len(entries)
    burst = np.zeros(n, dtype=bool)
    if times is None:
        times = times_of(entries)
    valid = ~np.isnan(times)
    if valid.sum() < max(cfg.burst_min * 2, 20):
        return burst, "burst detection skipped: not enough parseable timestamps"

    t0 = np.nanmin(times)
    windows = np.floor((times - t0) / cfg.burst_window)

    if severities is None:
        severities = np.array([get_severity(e.level) for e in entries])
    for sev_level in np.unique(severities):
        if sev_level > 4:  # only WARN and worse can "burst"
            continue
        mask = (severities == sev_level) & valid
        if mask.sum() < cfg.burst_min:
            continue
        wins, counts = np.unique(windows[mask], return_counts=True)
        if len(wins) < 2:
            # everything in one window: no in-file baseline to compare
            # against — be conservative, skip.
            continue
        baseline = float(np.median(counts))
        threshold = max(cfg.burst_min, cfg.burst_factor * max(baseline, 1.0))
        hot = set(wins[counts >= threshold].tolist())
        if hot:
            in_hot = np.isin(windows, list(hot)) & mask
            burst |= in_hot
    return burst, ""


@dataclass
class _Signals:
    n: int
    registry: TemplateRegistry
    severities: np.ndarray
    level_totals: dict[str, int]
    group_labels: np.ndarray
    cluster_sizes: dict[int, float]
    group_outlier: np.ndarray
    group_outlier_z: np.ndarray
    group_outlier_dist: np.ndarray
    group_chronic: np.ndarray
    group_span: np.ndarray
    group_history: np.ndarray
    burst_mask: np.ndarray
    group_flood: np.ndarray
    group_recurring: np.ndarray
    group_global_rare: np.ndarray
    group_novel: np.ndarray
    group_surge: np.ndarray


# Default cap on DBSCAN clustering groups; the effective value comes from
# limits.max_cluster_groups() (flag / LOGLENS_MAX_CLUSTER_GROUPS / auto).
MAX_CLUSTER_GROUPS = DEFAULT_MAX_CLUSTER_GROUPS


def _cluster_from_group_vectors(
    group_vectors: np.ndarray,
    group_counts: np.ndarray,
    registry: TemplateRegistry,
    cfg: DetectorConfig,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, dict[int, float], float]:
    group_vectors = unit_rows(group_vectors)
    n = len(group_vectors)
    if n > max_cluster_groups():
        # Pathologically high-cardinality input: skip the quadratic clustering.
        noise_labels = np.full(n, -1, dtype=int)
        noise_sizes = {-1: float(np.asarray(group_counts, dtype=np.float64).sum())}
        return group_vectors, group_counts, noise_labels, noise_sizes, 0.0
    eps = (
        cfg.eps
        if cfg.eps is not None
        else estimate_eps(group_vectors, k=cfg.min_samples, seed=cfg.seed)
    )
    group_labels = dbscan(group_vectors, group_counts, eps, cfg.min_samples)

    cluster_sizes: dict[int, float] = {}
    for gl, c in zip(group_labels, group_counts, strict=False):
        cluster_sizes[int(gl)] = cluster_sizes.get(int(gl), 0.0) + c
    return group_vectors, group_counts, group_labels, cluster_sizes, eps


def _cluster_templates(
    vectors: np.ndarray, registry: TemplateRegistry, cfg: DetectorConfig
) -> tuple[np.ndarray, np.ndarray, np.ndarray, dict[int, float], float]:
    n_groups = len(registry)
    group_counts = np.array(registry.counts, dtype=np.float64)
    group_vectors = np.zeros((n_groups, vectors.shape[1]), dtype=np.float32)
    for gi, g in enumerate(registry.groups):
        group_vectors[gi] = vectors[g.indices].mean(axis=0)
    return _cluster_from_group_vectors(group_vectors, group_counts, registry, cfg)


def _cluster_templates_grouped(
    group_raw: np.ndarray, registry: TemplateRegistry, cfg: DetectorConfig
) -> tuple[np.ndarray, np.ndarray, np.ndarray, dict[int, float], float]:
    n_groups = len(registry)
    group_counts = np.array(registry.counts, dtype=np.float64)
    dim = group_raw.shape[1]
    per_group_norm = unit_rows(np.asarray(group_raw, dtype=np.float32))
    group_vectors = np.zeros((n_groups, dim), dtype=np.float32)
    for gi, g in enumerate(registry.groups):
        k = len(g.indices)
        group_vectors[gi] = np.broadcast_to(per_group_norm[gi], (k, dim)).mean(axis=0)
    return _cluster_from_group_vectors(group_vectors, group_counts, registry, cfg)


def _level_outliers(
    group_level: list[str], group_counts: np.ndarray, group_vectors: np.ndarray, n_groups: int
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    group_outlier = np.zeros(n_groups, dtype=bool)
    group_outlier_z = np.zeros(n_groups, dtype=np.float64)
    group_outlier_dist = np.zeros(n_groups, dtype=np.float64)
    for lv in set(group_level):
        gidx = [i for i, lev in enumerate(group_level) if lev == lv]
        if len(gidx) < 4:
            continue
        w = group_counts[gidx]
        vecs = group_vectors[gidx]
        centroid = (vecs * w[:, None]).sum(axis=0) / w.sum()
        cn = np.linalg.norm(centroid)
        if cn == 0:
            continue
        centroid = centroid / cn
        dist = 1.0 - vecs @ centroid
        mean = float(np.average(dist, weights=w))
        var = float(np.average((dist - mean) ** 2, weights=w))
        std = math.sqrt(var)
        cut = mean + 2.0 * std
        for j, gi in enumerate(gidx):
            if dist[j] > cut and dist[j] > 0.05:
                group_outlier[gi] = True
                group_outlier_z[gi] = (dist[j] - mean) / std if std > 1e-9 else 10.0
                group_outlier_dist[gi] = float(dist[j])
    return group_outlier, group_outlier_z, group_outlier_dist


def _score_entries(
    entries: Sequence[LogEntry], sig: _Signals, cfg: DetectorConfig
) -> tuple[np.ndarray, list[list[str]]]:
    """Lines of one kind have the same signals, except for whether they are in a burst and, where
    names and quoted text differ, for what they say. So each case is scored once."""
    scores = np.zeros(sig.n, dtype=np.float64)
    reasons: list[list[str]] = [[]] * sig.n  # shared between the lines of a case, never changed
    conf = volume_confidence(sig.n, cfg.rarity_confidence_k)
    for gi, g in enumerate(sig.registry.groups):
        gl = int(sig.group_labels[gi])
        listens = get_severity(g.level) <= 4 and not bool(sig.group_chronic[gi])
        cases: dict[tuple[bool, bool, bool], list[int]] = {}
        # When many errors come at once, one that is there all day is not the news. Many more of
        # itself are: the rate detector sees that.
        in_burst = sig.burst_mask[g.indices] & (not sig.group_chronic[gi])
        if listens and ("<str>" in g.template or "<id>" in g.template):
            for i, hot in zip(g.indices, in_burst.tolist(), strict=True):
                said = entries[i].message
                cases.setdefault((hot, has_catastrophe(said), has_failure(said)), []).append(i)
        else:
            said = g.representative.message
            words = (has_catastrophe(said), has_failure(said)) if listens else (False, False)
            if in_burst.all() or not in_burst.any():
                one = (bool(in_burst.any()), *words)
                cases[one] = g.indices
            else:
                for i, hot in zip(g.indices, in_burst.tolist(), strict=True):
                    cases.setdefault((hot, *words), []).append(i)
        for (hot, _cat, _fail), lines in cases.items():
            e = entries[lines[0]]
            result = policy_score(
                Signals(
                    level=e.level,
                    message=e.message,
                    template_count=g.count,
                    level_total=sig.level_totals.get(g.level, 1),
                    file_total=sig.n,
                    has_clusters=True,
                    cluster_label=gl,
                    cluster_size=sig.cluster_sizes.get(gl, 0.0) if gl != -1 else 0.0,
                    rare_min=cfg.rare_min,
                    rare_pct=cfg.rare_pct,
                    safe_rarity_damp=cfg.safe_rarity_damp,
                    is_outlier=bool(sig.group_outlier[gi]),
                    outlier_z=float(sig.group_outlier_z[gi]),
                    outlier_dist=float(sig.group_outlier_dist[gi]),
                    burst=hot,
                    burst_factor=cfg.burst_factor,
                    burst_window=cfg.burst_window,
                    is_flood=bool(sig.group_flood[gi]),
                    is_recurring=bool(sig.group_recurring[gi]),
                    is_global_rare=bool(sig.group_global_rare[gi]),
                    group_span=float(sig.group_span[gi]),
                    is_novel=bool(sig.group_novel[gi]),
                    is_surge=bool(sig.group_surge[gi]),
                    chronic=bool(sig.group_chronic[gi]),
                    history_routine=float(sig.group_history[gi]),
                    confidence=conf,
                    needs_a_hand=listens and needs_a_hand(e.message),
                )
            )
            texts = list(result.reason_texts)
            scores[lines] = result.score
            for i in lines:
                reasons[i] = texts
    return scores, reasons


def _build_groups(
    registry: TemplateRegistry,
    entries: Sequence[LogEntry],
    scores: np.ndarray,
    reasons: list[list[str]],
    flagged: np.ndarray,
) -> list[AnomalyGroup]:
    """Collapse flagged entries into per-template anomaly groups, worst first."""
    groups: list[AnomalyGroup] = []
    is_flagged = np.asarray(flagged).tolist()
    for g in registry.groups:
        fidx = [i for i in g.indices if is_flagged[i]]
        if not fidx:
            continue
        merged: list[str] = []
        before: list[str] | None = None
        for i in fidx:
            if reasons[i] is not before:  # most lines share their list with the one before
                before = reasons[i]
                merged += [r for r in dict.fromkeys(before) if r not in merged]
        groups.append(
            AnomalyGroup(
                level=g.level,
                template=g.template,
                representative=entries[fidx[0]],
                count=len(fidx),
                score=float(np.max(scores[fidx])),
                reasons=merged,
                services=sorted({entries[i].service for i in fidx})[:5],
                entry_indices=fidx,
            )
        )
    groups.sort(key=lambda a: (-a.score, get_severity(a.level), -a.count))
    return groups


def _build_patterns(
    registry: TemplateRegistry,
    entries: Sequence[LogEntry],
    group_sev: np.ndarray,
    flagged: np.ndarray,
    n: int,
    cfg: DetectorConfig,
) -> list[PatternInfo]:
    """Summarize the dominant WARN+ templates (flagged or not) for reporting."""
    patterns: list[PatternInfo] = []
    for gi, g in enumerate(registry.groups):
        if group_sev[gi] <= 4 and g.count >= cfg.pattern_min:
            patterns.append(
                PatternInfo(
                    level=g.level,
                    template=g.template,
                    representative=g.representative,
                    count=g.count,
                    share=g.count / n,
                    services=sorted({entries[i].service for i in g.indices})[:5],
                    flagged=bool(np.any(flagged[g.indices])),
                )
            )
    patterns.sort(key=lambda p: (get_severity(p.level), -p.count))
    return patterns[: cfg.max_patterns]


def _add_reasons(reasons: list[list[str]], more: Sequence[list[str]]) -> None:
    for i, new in enumerate(more):
        if new:
            reasons[i] = [*reasons[i], *new]


def _parts(places: Sequence[int], n: int) -> float:
    """In what share of the parts of the log these lines are."""
    return len({i * PARTS // n for i in places}) / PARTS


SELDOM = 0.005  # of the lines
COUNTS = 0.6  # of a line that only counts others


def _apply_known(
    known: Known, registry: TemplateRegistry, scores: np.ndarray, reasons: list[list[str]],
    session: np.ndarray, rate: np.ndarray, entries: Sequence[LogEntry], limit: float,
) -> None:  # fmt: skip
    for g in registry.groups:
        said = known.about(g.level, g.template)
        if said is None:
            continue
        bad, why = said
        if bad:
            scores[g.indices] = np.maximum(scores[g.indices], TAUGHT_BAD)
            for i in g.indices:
                entries[i].metadata["taught"] = True
        else:
            # What is only usual is told again when there is suddenly much more of it.
            # Requests that took this step ended well: that few of them do is no sign either.
            proved = why.startswith(HARMLESS)
            if proved and f"{g.level.upper()}|{g.template}" in known.steady:
                keep = np.zeros(len(scores))
            else:
                keep = session if why == FINE else rate if proved else np.maximum(session, rate)
            if n := int((scores[g.indices] >= limit).sum()):
                if why == FINE:
                    known.hushed[g.template] += n
                elif proved:
                    known.harmless[g.template] += n
            low = np.minimum(scores[g.indices], USUAL_STEP)
            scores[g.indices] = np.maximum(keep[g.indices], low)
        for i in g.indices:
            reasons[i] = [why, *reasons[i]]


def _unusual_but_well(
    well: frozenset[str], scores: np.ndarray, reasons: list[list[str]], session: np.ndarray,
    alone: np.ndarray, entries: Sequence[LogEntry], limit: float,
) -> None:  # fmt: skip
    """A request that went another way than most, and got a good answer, is not a problem. Lines
    that say themselves that something is wrong are told all the same."""
    for i in np.flatnonzero((session >= limit) & (alone < limit)).tolist():
        if get_severity(entries[i].level) > 4 and session_of(entries[i]) in well:
            scores[i] = min(scores[i], USUAL_STEP)
            reasons[i] = ["another way than most requests, but it ended well", *reasons[i]]


def detect(
    entries: Sequence[LogEntry],
    embeddings: np.ndarray | None = None,
    cfg: DetectorConfig | None = None,
    baseline: dict | None = None,
    *,
    group_embeddings: np.ndarray | None = None,
    registry: TemplateRegistry | None = None,
    known: Known | None = None,
) -> DetectionResult:
    """``known``: what people said about kinds of lines, and what is usual in this log."""
    cfg = cfg or DetectorConfig()
    n = len(entries)
    if n == 0:
        return DetectionResult(
            entries, np.zeros(0), np.zeros(0, bool), [], np.zeros(0, int), [], [], False, "", {}
        )

    if registry is None:
        registry = TemplateRegistry(entries)
    n_groups = len(registry)
    names = [g.template for g in registry.groups]
    _tkeys = [names[gi] for gi in registry.entry_group]
    of_group = np.asarray(registry.entry_group, dtype=np.int64)
    times = times_of(entries)

    if group_embeddings is not None:
        group_vectors, group_counts, group_labels, cluster_sizes, eps = _cluster_templates_grouped(
            group_embeddings, registry, cfg
        )
    else:
        vectors = unit_rows(np.asarray(embeddings, dtype=np.float32))
        group_vectors, group_counts, group_labels, cluster_sizes, eps = _cluster_templates(
            vectors, registry, cfg
        )

    group_level = [g.level for g in registry.groups]
    group_sev = np.array([get_severity(lv) for lv in group_level])
    severities = group_sev[of_group]
    level_totals: dict[str, int] = {}
    for g in registry.groups:
        level_totals[g.level] = level_totals.get(g.level, 0) + g.count

    group_outlier, group_outlier_z, group_outlier_dist = _level_outliers(
        group_level, group_counts, group_vectors, n_groups
    )

    if cfg.enable_burst:
        burst_mask, burst_note = detect_bursts(entries, cfg, times, severities)
    else:
        burst_mask, burst_note = np.zeros(n, dtype=bool), "burst detection disabled"

    severe_entries = int((severities <= 3).sum())  # ERROR and worse
    severe_share = severe_entries / n
    incident_mode = severe_share >= cfg.incident_share
    incident_note = ""
    if incident_mode:
        incident_note = (
            f"{severe_share:.0%} of entries are ERROR or worse "
            f"— corpus looks like an incident window"
        )

    group_flood = np.zeros(n_groups, dtype=bool)
    for gi, g in enumerate(registry.groups):
        if group_sev[gi] <= 4 and g.count / n >= cfg.flood_share:
            group_flood[gi] = True

    recurring_cut = max(cfg.recurring_min, int(n * cfg.recurring_share))
    group_recurring = np.zeros(n_groups, dtype=bool)
    group_span = np.zeros(n_groups, dtype=np.float64)
    group_history = np.zeros(n_groups, dtype=np.float64)  # head presence
    head_cut = int(n * HISTORY_HEAD)
    for gi, g in enumerate(registry.groups):
        if g.count > 1:
            group_span[gi] = (g.indices[-1] - g.indices[0]) / max(n - 1, 1)
        group_history[gi] = bisect_left(g.indices, head_cut) / g.count

    baseline_templates: dict[str, int] = {}
    baseline_total = 0
    if baseline:
        baseline_templates = baseline.get("templates", {}) or {}
        baseline_total = int(baseline.get("total", 0) or 0)
    group_novel = np.zeros(n_groups, dtype=bool)
    group_surge = np.zeros(n_groups, dtype=bool)
    if baseline_templates:
        for gi, g in enumerate(registry.groups):
            base_count = baseline_templates.get(f"{g.level.upper()}|{g.template}", 0)
            if base_count == 0:
                group_novel[gi] = True
            elif baseline_total > 0:
                base_rate = base_count / baseline_total
                now_rate = g.count / n
                if now_rate > 10 * base_rate and g.count >= cfg.rare_min:
                    group_surge[gi] = True

    for gi, g in enumerate(registry.groups):
        if group_sev[gi] > 4 or g.count < recurring_cut:
            continue  # WARN and worse, only recurring
        if baseline_templates:
            base_count = baseline_templates.get(f"{g.level.upper()}|{g.template}", 0)
            if base_count > 0 and not group_surge[gi]:
                continue  # known chronic noise: stay quiet
        group_recurring[gi] = True

    group_chronic = np.zeros(n_groups, dtype=bool)
    group_global_rare = np.zeros(n_groups, dtype=bool)
    for gi, g in enumerate(registry.groups):
        if g.count / n <= GLOBAL_RARE_SHARE:
            group_global_rare[gi] = True
        if group_sev[gi] > 4 or group_sev[gi] <= 1:
            continue
        if group_sev[gi] == 2 and has_failure(g.representative.message):
            continue  # a FATAL failure does not become routine by happening often
        if needs_a_hand(g.representative.message):
            continue
        if not (g.count / n >= CHRONIC_SHARE or g.count >= CHRONIC_MIN_COUNT):
            continue
        span = (g.indices[-1] - g.indices[0]) / max(n - 1, 1)
        if span < CHRONIC_SPREAD or _parts(g.indices, n) < EVERYWHERE:
            continue
        if float(burst_mask[g.indices].mean()) > BURSTY and not (
            group_sev[gi] >= 3 and _parts(g.indices, n) >= OFTEN
        ):
            continue
        group_chronic[gi] = True

    sig = _Signals(
        n=n,
        registry=registry,
        severities=severities,
        level_totals=level_totals,
        group_labels=group_labels,
        cluster_sizes=cluster_sizes,
        group_outlier=group_outlier,
        group_outlier_z=group_outlier_z,
        group_outlier_dist=group_outlier_dist,
        group_chronic=group_chronic,
        group_span=group_span,
        group_history=group_history,
        burst_mask=burst_mask,
        group_flood=group_flood,
        group_recurring=group_recurring,
        group_global_rare=group_global_rare,
        group_novel=group_novel,
        group_surge=group_surge,
    )
    scores, reasons = _score_entries(entries, sig, cfg)

    comp_n = scores.copy()  # N: novelty / rarity / severity policy (the base score)
    comp_s = np.zeros(n)  # S: sequence
    comp_p = np.zeros(n)  # P: parameter
    comp_b = np.zeros(n)  # B: rate / burst
    comp_c = np.zeros(n)  # C: co-occurrence boost (delta)

    # P3.C: fuse in the session-sequence detector. It scores entries whose
    # session takes an unlikely turn (order anomalies line rarity can't see) and
    # is silent when the corpus isn't session-structured.
    seq_note = ""
    usual_steps: set[str] = set()
    if cfg.enable_sequence:
        seq_scores, seq_reasons, seq_note = sequence_anomaly_scores(
            entries, flag_at=cfg.flag_threshold, template_keys=_tkeys, usual=usual_steps
        )
        comp_s = np.asarray(seq_scores, dtype=float)
        scores = np.maximum(scores, comp_s)
        _add_reasons(reasons, seq_reasons)

    # P3.D: fuse in the parameter-outlier detector — a normal template carrying an
    # abnormal numeric value (latency spike, odd status code) that rarity can't see.
    param_note = ""
    if cfg.enable_parameters:
        par_scores, par_reasons, param_note = parameter_anomaly_scores(
            entries, flag_at=cfg.flag_threshold, template_keys=_tkeys
        )
        comp_p = np.asarray(par_scores, dtype=float)
        scores = np.maximum(scores, comp_p)
        _add_reasons(reasons, par_reasons)

    rate_note = ""
    if cfg.enable_rate:
        rate_scores, rate_reasons, rate_note = rate_burst_scores(
            entries, flag_at=cfg.flag_threshold, template_keys=_tkeys, times=times
        )
        comp_b = np.asarray(rate_scores, dtype=float)
        scores = np.maximum(scores, comp_b)
        _add_reasons(reasons, rate_reasons)

    cooc_note = ""
    if cfg.enable_cooccurrence:
        _pre_cooc = scores.copy()
        scores, cooc_reasons, cooc_note = cooccurrence_boost(
            entries, scores, flag_at=cfg.flag_threshold, template_keys=_tkeys,
            leave_out=group_chronic[of_group],
        )  # fmt: skip
        comp_c = np.maximum(0.0, np.asarray(scores, dtype=float) - _pre_cooc)
        _add_reasons(reasons, cooc_reasons)

    floor_note = ""
    if cfg.enable_safety_floor:
        scores, floor_reasons, floor_note = safety_floor(
            entries, scores, flag_at=cfg.flag_threshold, template_keys=_tkeys
        )
        _add_reasons(reasons, floor_reasons)

    for gi in np.flatnonzero(group_sev >= 4).tolist():
        g = registry.groups[gi]
        impact = critical_impact(g.representative.message)
        if not impact and group_sev[gi] not in (5, 6):
            continue
        if (
            not impact
            and not operation_degraded(g.representative.message)
            and (
                g.count > max(3, SELDOM * n)
                or not says_a_failure(g.template, g.representative.message)
            )
        ):
            continue
        first = g.indices[0]  # one line tells it; how often it came is counted for the kind
        scores[first] = max(
            scores[first], 0.95 if impact else cfg.flag_threshold, cfg.flag_threshold
        )
        reasons[first] = [
            *reasons[first],
            MARKED_AS_INFO,
            *([f"explicit critical impact: {impact}"] if impact else []),
        ]

    # A warning that every tenth request has is part of how this program works. What is unusual
    # about such a line is its session, its rate or its numbers, and not that it is there.
    for gi, g in enumerate(registry.groups):
        if (
            group_sev[gi] == 4
            and g.template in usual_steps
            and not needs_a_hand(g.template)
            and not critical_impact(g.representative.message)
        ):
            own = np.maximum(np.maximum(comp_s[g.indices], comp_p[g.indices]), comp_b[g.indices])
            scores[g.indices] = np.maximum(own, np.minimum(scores[g.indices], USUAL_STEP))

    for g in registry.groups:
        if only_counts(g.template):
            scores[g.indices] = np.minimum(scores[g.indices], COUNTS)
            for i in g.indices:
                reasons[i] = [*reasons[i], "only says how often another line came"]

    scores, dump_lines, dump_note = collapse_dumps(entries, scores, flag_at=cfg.flag_threshold)
    for i in dump_lines:
        reasons[i] = [*reasons[i], "state printed along with a crash; the crash line is flagged"]

    if known is not None:
        # A line that is fine by itself can still be part of a request that went another way.
        if known.ended_well:
            alone = np.maximum(np.maximum(comp_n, comp_c), np.maximum(comp_b, comp_p))
            _unusual_but_well(known.ended_well, scores, reasons, comp_s, alone, entries, cfg.flag_threshold)  # fmt: skip
        _apply_known(known, registry, scores, reasons, comp_s, comp_b, entries, cfg.flag_threshold)

    threshold = cfg.flag_threshold
    if cfg.auto_threshold:
        auto = otsu_threshold(scores)
        if auto is not None:
            threshold = auto
    # A measured violation is not a learned rarity. A healthy observation has
    # a different registry key, and neither a taught template nor auto
    # threshold can hide an explicit, same-scope integrity/progress violation.
    for g in registry.groups:
        if issue := invariant_issue(g.representative.message):
            scores[g.indices] = np.maximum(scores[g.indices], max(0.95, threshold))
            for i in g.indices:
                reasons[i] = [*reasons[i], MARKED_AS_INFO, f"operational invariant: {issue}"]
    flagged = scores >= threshold

    parts = np.column_stack([comp_n, comp_b, comp_p, comp_c, comp_s])
    named_rows: dict[bytes, dict[str, float]] = {}
    for i, (e, s) in enumerate(zip(entries, scores.tolist(), strict=True)):
        row = parts[i].tobytes()
        named = named_rows.get(row)
        if named is None:
            named = named_rows[row] = dict(zip("NBPCS", [round(float(x), 4) for x in parts[i]], strict=True))  # fmt: skip
        e.anomaly_score = s
        e.anomaly_reasons = reasons[i]
        e.metadata["scores"] = named.copy()

    groups = _build_groups(registry, entries, scores, reasons, flagged)
    patterns = _build_patterns(registry, entries, group_sev, flagged, n, cfg)

    entry_labels = np.asarray(group_labels)[of_group]

    meta: dict[str, object] = {
        "eps": eps,
        "unique_templates": n_groups,
        "severe_share": severe_share,
        "flag_threshold": cfg.flag_threshold,
        "threshold_used": float(threshold),
        "auto_threshold": cfg.auto_threshold,
        "chronic_templates": int(group_chronic.sum()),
        "global_rare_templates": int(group_global_rare.sum()),
    }
    if burst_note:
        meta["burst_note"] = burst_note
    if seq_note:
        meta["sequence_note"] = seq_note
    if param_note:
        meta["parameter_note"] = param_note
    if rate_note:
        meta["rate_note"] = rate_note
    if cooc_note:
        meta["cooccurrence_note"] = cooc_note
    if dump_note:
        meta["dump_note"] = dump_note
    if floor_note:
        meta["safety_floor_note"] = floor_note
    if known is not None and len(known.taught):
        meta["taught"] = len(known.taught)

    return DetectionResult(
        entries=entries,
        scores=scores,
        flagged=flagged,
        reasons=reasons,
        labels=entry_labels,
        groups=groups,
        patterns=patterns,
        incident_mode=incident_mode,
        incident_note=incident_note,
        meta=meta,
    )


def detect_anomalies(
    entries: list[LogEntry],
    embeddings: np.ndarray,
    eps: float | None = None,
    min_samples: int = 4,
    config: DetectorConfig | None = None,
    baseline: dict | None = None,
) -> tuple[list[LogEntry], list[LogEntry], np.ndarray]:
    cfg = config or DetectorConfig()
    if eps is not None:
        cfg.eps = eps
    cfg.min_samples = min_samples
    result = detect(entries, embeddings, cfg, baseline=baseline)
    return result.normal, result.anomalies, result.labels


def cluster_summary(labels: np.ndarray, flagged: np.ndarray = None) -> dict:
    unique = set(np.asarray(labels).tolist())
    n_clusters = len(unique - {-1})
    n_noise = int(np.sum(np.asarray(labels) == -1))
    n_anomalies = int(flagged.sum()) if flagged is not None else n_noise
    return {"clusters": n_clusters, "noise_points": n_noise, "anomalies": n_anomalies}
