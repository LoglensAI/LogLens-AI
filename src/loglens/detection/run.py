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
)
from loglens.detection.embeddings import EmbeddingEngine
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


def _run_turbo(entries: list[LogEntry], cfg: RunConfig) -> DetectionResult:
    """Scores templates by level, rarity and wording only, like ``loglens analyze --turbo``."""
    from loglens.detection.detector import _build_groups, _build_patterns
    from loglens.detection.turbo import score_templates
    from loglens.domain.scoring import threshold_for
    from loglens.domain.severity import get_severity

    n = len(entries)
    registry = TemplateRegistry(entries)
    merged: dict[tuple[str, ...], list] = {
        g.key: [g.count, g.representative.message, g.level, ""] for g in registry.groups
    }
    found = {(t.level, t.template): t for t in score_templates(merged, n, cfg.sensitivity)}
    per_group = [found[g.key] for g in registry.groups]
    scores = np.array([per_group[gi].score for gi in registry.entry_group], dtype=np.float64)
    reasons = [list(per_group[gi].reasons) for gi in registry.entry_group]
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
        meta={"unique_templates": len(registry), "threshold_used": float(threshold)},
    )


def _build_engine(mode: str):
    if mode == "deep":
        from loglens.detection.deep_embeddings import DeepEmbeddingEngine

        return DeepEmbeddingEngine()
    return EmbeddingEngine()


def run(
    entries: Sequence[LogEntry], config: RunConfig | None = None, baseline: dict | None = None
) -> DetectionResult:

    cfg = config or RunConfig()
    if cfg.mode not in MODES:
        raise ValueError(f"unknown mode {cfg.mode!r}; choose one of {', '.join(MODES)}")
    entries = list(entries)
    with no_gc(len(entries)):
        return _run(entries, cfg, baseline)


def _run(entries: list[LogEntry], cfg: RunConfig, baseline: dict | None) -> DetectionResult:
    if cfg.mode == "turbo" and entries:
        return _run_turbo(entries, cfg)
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
            group_embeddings=engine.embed_group_templates(entries, registry),
            registry=registry,
        )

    engine.fit(entries)
    embeddings = engine.embed(entries)
    return detect(entries, embeddings, det_cfg, baseline=baseline)
