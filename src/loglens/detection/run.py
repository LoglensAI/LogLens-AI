from __future__ import annotations

import gc
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass

import numpy as np

from loglens.detection.detector import (
    DetectionResult,
    DetectorConfig,
    detect,
    times_of,
)
from loglens.detection.embeddings import EmbeddingEngine
from loglens.detection.taught import Known
from loglens.detection.templates import TemplateRegistry
from loglens.domain.models import LogEntry


@dataclass
class RunConfig:
    mode: str = "fast"
    sensitivity: str = "normal"
    template_level: bool = True
    auto_threshold: bool = False
    threshold: float | None = None
    eps: float | None = None
    min_samples: int = 4
    seed: int = 0


MODES = ("fast", "turbo", "deep")


@contextmanager
def no_gc(work: int = 1 << 30) -> Iterator[None]:
    """Pause Python's cycle collector while many small objects are made.

    Entries hold no reference cycles, so the collector only walks the growing pile again
    and again: a third of the time of a large log. Does nothing for small jobs, or when
    the program already runs without it.
    """
    if work < 20_000 or not gc.isenabled():
        yield
        return
    gc.disable()
    try:
        yield
    finally:
        gc.enable()


def _run_turbo(
    entries: list[LogEntry], cfg: RunConfig, known: Known | None = None
) -> DetectionResult:
    """Scores templates by level, rarity and wording only, like ``loglens analyze --turbo``."""
    from loglens.detection.detector import _build_groups, _build_patterns
    from loglens.detection.sequence import sequence_anomaly_scores
    from loglens.detection.shown import MARKED_AS_INFO
    from loglens.detection.turbo import score_templates
    from loglens.domain.scoring import threshold_for
    from loglens.domain.severity import get_severity

    n = len(entries)
    registry = TemplateRegistry(entries)
    merged: dict[tuple[str, ...], list] = {
        g.key: [g.count, g.representative.message, g.level, ""] for g in registry.groups
    }
    places: dict[tuple[str, ...], float] = {
        g.key: (g.indices[-1] - g.indices[0]) / max(1, n - 1) for g in registry.groups
    }
    usual: set[str] = set()
    names = [registry.groups[gi].template for gi in registry.entry_group]
    in_session, why, note = sequence_anomaly_scores(entries, template_keys=names, usual=usual)
    found = {
        (t.level, t.template): t
        for t in score_templates(merged, n, cfg.sensitivity, span=places, usual=usual, known=known)
    }
    per_group = [found[g.key] for g in registry.groups]
    scores = np.array([per_group[gi].score for gi in registry.entry_group], dtype=np.float64)
    reasons = [list(per_group[gi].reasons) for gi in registry.entry_group]
    for g in registry.groups:  # one line tells it, as in the detector
        if MARKED_AS_INFO in found[g.key].reasons and len(g.indices) > 1:
            scores[g.indices[1:]] = 0.0
    scores = np.maximum(scores, in_session)
    for i in np.flatnonzero(in_session).tolist():
        reasons[i] += why[i]
    threshold = cfg.threshold if cfg.threshold is not None else threshold_for(cfg.sensitivity)
    flagged = scores >= threshold
    for e, s, r in zip(entries, scores.tolist(), reasons, strict=True):
        e.anomaly_score, e.anomaly_reasons = s, r
    group_sev = np.array([get_severity(g.level) for g in registry.groups])
    severe = sum(g.count for g, s in zip(registry.groups, group_sev, strict=True) if s <= 3) / n
    det_cfg = DetectorConfig()
    return DetectionResult(
        entries=entries,
        scores=scores,
        flagged=flagged,
        reasons=reasons,
        labels=np.zeros(n, dtype=int),
        groups=_build_groups(registry, entries, scores, reasons, flagged),
        patterns=_build_patterns(registry, entries, group_sev, flagged, n, det_cfg),
        incident_mode=severe >= det_cfg.incident_share,
        incident_note=f"{severe:.0%} of entries are ERROR or worse"
        if severe >= det_cfg.incident_share
        else "",
        meta={
            "unique_templates": len(registry),
            "threshold_used": float(threshold),
            "sequence_note": note,
        },
    )


def _build_engine(mode: str):
    if mode == "deep":
        from loglens.detection.deep_embeddings import DeepEmbeddingEngine

        return DeepEmbeddingEngine()
    return EmbeddingEngine()


def run(
    entries: Sequence[LogEntry], config: RunConfig | None = None, baseline: dict | None = None,
    known: Known | None = None,
) -> DetectionResult:  # fmt: skip

    cfg = config or RunConfig()
    if cfg.mode not in MODES:
        raise ValueError(f"unknown mode {cfg.mode!r}; choose one of {', '.join(MODES)}")
    entries = list(entries)
    with no_gc(len(entries)):
        order = in_time(entries)
        if order is None:
            done = _run(entries, cfg, baseline, known)
        else:
            done = _put_back(_run([entries[i] for i in order], cfg, baseline, known), entries, order)  # fmt: skip
        done.facts = _facts(entries, known)
        return done


def _facts(entries: Sequence[LogEntry], known: Known | None) -> list[LogEntry]:
    """Slower requests, a job that stopped, somebody who tries passwords. Not what a person has
    called fine."""
    if len(entries) < 50:
        return []
    from loglens.detection.overall import FACT, look_over

    found = look_over(entries, times_of(entries))
    if known is not None:
        found = [f for f in found if known.taught.says(f.metadata[FACT]["template"], known.app) is not False]  # fmt: skip
    return found


UNSORTED = 0.02  # share of the lines that are older than the one before


def in_time(entries: Sequence[LogEntry]) -> np.ndarray | None:
    """The places of the lines in the order of time, None if they are in it. What a log store
    exports often begins with the newest line, and then every request would look upside down."""
    if len(entries) < 20:
        return None
    step = max(1, len(entries) // 5_000)  # a look at some neighbours tells whether it is needed
    near = times_of([e for i in range(0, len(entries) - 1, step) for e in entries[i : i + 2]])
    pairs = near[: len(near) // 2 * 2].reshape(-1, 2)
    known = pairs[~np.isnan(pairs).any(axis=1)]
    if len(known) < 0.8 * len(pairs) or (known[:, 1] < known[:, 0]).mean() < UNSORTED:
        return None
    times = times_of(entries)
    good = np.flatnonzero(~np.isnan(times))
    times = np.interp(np.arange(len(times)), good, times[good])
    # Lines of the same moment keep their order, or the opposite one in a log from new to old.
    order = np.arange(len(times))
    if (known[:, 1] < known[:, 0]).sum() > (known[:, 1] > known[:, 0]).sum():
        order = order[::-1]
    return order[np.argsort(times[order], kind="stable")]


def _put_back(done: DetectionResult, entries: list[LogEntry], order: np.ndarray) -> DetectionResult:
    """The result for the lines in the order in which they were given."""
    place = np.empty(len(order), dtype=np.int64)
    place[order] = np.arange(len(order))
    done.entries = entries
    done.scores, done.flagged = done.scores[place], done.flagged[place]
    if len(done.labels) == len(order):
        done.labels = done.labels[place]
    done.reasons = [done.reasons[i] for i in place.tolist()] if len(done.reasons) == len(order) else done.reasons  # fmt: skip
    for group in done.groups:
        group.entry_indices = [int(order[i]) for i in group.entry_indices]
    return done


def _run(
    entries: list[LogEntry], cfg: RunConfig, baseline: dict | None, known: Known | None
) -> DetectionResult:
    if cfg.mode == "turbo" and entries:
        return _run_turbo(entries, cfg, known)
    det_cfg = DetectorConfig.from_sensitivity(
        cfg.sensitivity,
        eps=cfg.eps,
        min_samples=cfg.min_samples,
        seed=cfg.seed,
    )
    det_cfg.auto_threshold = cfg.auto_threshold
    if cfg.threshold is not None:
        det_cfg.flag_threshold = float(cfg.threshold)

    if not entries:
        return detect(entries, np.zeros((0, 1), dtype=np.float32), det_cfg, baseline=baseline)

    engine = _build_engine(cfg.mode)
    if cfg.template_level and hasattr(engine, "embed_group_templates"):
        registry = TemplateRegistry(entries)
        if hasattr(engine, "fit_templates"):
            engine.fit_templates(entries, registry)
        else:
            engine.fit(entries)
        return detect(
            entries,
            cfg=det_cfg,
            baseline=baseline,
            known=known,
            group_embeddings=engine.embed_group_templates(entries, registry),
            registry=registry,
        )

    engine.fit(entries)
    embeddings = engine.embed(entries)
    return detect(entries, embeddings, det_cfg, baseline=baseline, known=known)
