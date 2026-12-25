from __future__ import annotations

import itertools
import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import numpy as np

from loglens.detection.detector import (
    DetectorConfig,
    detect,
    get_severity,
)
from loglens.detection.embeddings import EmbeddingEngine, features_cached
from loglens.detection.parser import parse_line, sniff_format
from loglens.domain.errors import LogLensError
from loglens.domain.models import LogEntry

if TYPE_CHECKING:
    from loglens.detection.log_model import LogModel

_LABEL_FORMATS = ("bgl", "jsonl", "labeled")


def _guess_label_format(line: str) -> str:
    """Best guess at the label format of a sample line (for a helpful hint)."""
    s = line.strip()
    if s.startswith("{") and '"label"' in s:
        return "jsonl"
    if "\t" in line and line.split("\t", 1)[0].strip() in ("0", "1"):
        return "labeled"
    return "bgl"


def _label_format_error(path: str, fmt: str, lineno: int, sample: str) -> LogLensError:
    guess = _guess_label_format(sample)
    snippet = sample.strip()[:70]
    hint = f" This looks like a '{guess}' file — try --format {guess}." if guess != fmt else ""
    return LogLensError(
        f"{path}: line {lineno} isn't valid '{fmt}' label format "
        f"(got: {snippet!r}).{hint}\n"
        f"Supported --format values: {', '.join(_LABEL_FORMATS)}. "
        "bgl = '<label> message' ('-' is normal); "
        "labeled = '<0|1>\\t<message>'; "
        'jsonl = \'{"label": 0, "line": "..."}\' per line.'
    )


@dataclass
class Metrics:
    precision: float
    recall: float
    f1: float
    tp: int
    fp: int
    fn: int
    tn: int
    support_pos: int
    n: int

    def as_dict(self) -> dict[str, float]:
        return self.__dict__.copy()

    def __str__(self) -> str:
        return (
            f"P={self.precision:.3f}  R={self.recall:.3f}  "
            f"F1={self.f1:.3f}  (tp={self.tp} fp={self.fp} "
            f"fn={self.fn} tn={self.tn}, pos={self.support_pos}/{self.n})"
        )


def score_prf1(y_true: Sequence[int], y_pred: Sequence[bool]) -> Metrics:
    yt = np.asarray(y_true, dtype=bool)
    yp = np.asarray(y_pred, dtype=bool)
    tp = int((yt & yp).sum())
    fp = int((~yt & yp).sum())
    fn = int((yt & ~yp).sum())
    tn = int((~yt & ~yp).sum())
    p = tp / (tp + fp) if (tp + fp) else 0.0
    r = tp / (tp + fn) if (tp + fn) else 0.0
    f = 2 * p * r / (p + r) if (p + r) else 0.0
    return Metrics(p, r, f, tp, fp, fn, tn, int(yt.sum()), len(yt))


def _iter_labeled(path: str, fmt: str) -> Iterable[tuple[int, str]]:
    if fmt not in _LABEL_FORMATS:
        raise LogLensError(f"unknown --format '{fmt}'. Supported: {', '.join(_LABEL_FORMATS)}.")
    with open(path, encoding="utf-8", errors="ignore") as fh:
        for lineno, line in enumerate(fh, start=1):
            line = line.rstrip("\n")
            if not line.strip():
                continue
            if fmt == "bgl":
                tok, _, rest = line.partition(" ")
                yield (0 if tok == "-" else 1), rest
            elif fmt == "labeled":
                tok, _, rest = line.partition("\t")
                if not _ and not rest:
                    raise _label_format_error(path, fmt, lineno, line)
                try:
                    label = int(tok.strip())
                except ValueError:
                    raise _label_format_error(path, fmt, lineno, line) from None
                yield label, rest
            elif fmt == "jsonl":
                try:
                    obj = json.loads(line)
                except ValueError:
                    raise _label_format_error(path, fmt, lineno, line) from None
                if not isinstance(obj, dict):
                    raise _label_format_error(path, fmt, lineno, line)
                try:
                    label = int(obj.get("label", 0))
                except (ValueError, TypeError):
                    raise _label_format_error(path, fmt, lineno, line) from None
                yield label, str(obj.get("line", ""))


def load_labeled(
    path: str, fmt: str = "bgl", limit: int | None = None
) -> tuple[list[LogEntry], np.ndarray]:
    raw: list[tuple[int, str]] = []
    for i, (lab, text) in enumerate(_iter_labeled(path, fmt)):
        if limit is not None and i >= limit:
            break
        raw.append((lab, text))
    if not raw:
        return [], np.zeros(0, dtype=int)

    log_fmt, _sure, layout = sniff_format([text for _lab, text in raw[:500]])
    entries: list[LogEntry] = []
    labels: list[int] = []
    for lab, text in raw:
        e = parse_line(text, log_fmt, layout)
        if e is None:
            e = LogEntry(
                timestamp="", level="INFO", service="unknown", message=text, raw=text, parsed=False
            )
        entries.append(e)
        labels.append(int(lab))
    return entries, np.asarray(labels, dtype=int)


def as_labelled(
    entries: Sequence[LogEntry], labels: Sequence[int], flagged: np.ndarray
) -> np.ndarray:
    """What was flagged, in the terms of the labels. Where these are about requests, jobs or blocks
    (all lines of one have the same label), a flagged line stands for its whole session: LogLens
    marks the step that shows the problem and not the healthy ones around it."""
    from loglens.detection.log_model import LogModel

    out = np.array(flagged, dtype=bool)
    for lines in LogModel.sessions_of(entries, np.asarray(labels)) or ():
        out[lines] = out[lines].any()
    return out


def evaluate(
    entries: Sequence[LogEntry],
    labels: Sequence[int],
    cfg: DetectorConfig | None = None,
    feature_weight: float | None = None,
) -> tuple[Metrics, object]:
    engine = (
        EmbeddingEngine(feature_weight=feature_weight)
        if feature_weight is not None
        else EmbeddingEngine()
    )
    vecs = engine.embed(list(entries))
    res = detect(list(entries), vecs, cfg or DetectorConfig())
    return score_prf1(labels, as_labelled(entries, labels, res.flagged)), res


@dataclass
class GridResult:
    best_f1: float
    best_params: dict[str, float | None]
    best_metrics: Metrics
    table: list[dict[str, float | None]] = field(default_factory=list)


DEFAULT_GRID = {
    "feature_weight": [0.3, 0.4, 0.5],
    "flag_threshold": [0.5, 0.6, 0.7, 0.8],
}


def grid_search(
    entries: Sequence[LogEntry],
    labels: Sequence[int],
    grid: dict[str, list[float]] | None = None,
) -> GridResult:
    grid = grid or DEFAULT_GRID
    fws = grid.get("feature_weight", [None])
    ths = grid.get("flag_threshold", [0.70])

    best: GridResult | None = None
    table: list[dict[str, float | None]] = []
    for fw, th in itertools.product(fws, ths):
        cfg = DetectorConfig(flag_threshold=th)
        m, _ = evaluate(entries, labels, cfg, feature_weight=fw)
        row = {
            "feature_weight": fw,
            "flag_threshold": th,
            "precision": m.precision,
            "recall": m.recall,
            "f1": m.f1,
        }
        table.append(row)
        if best is None or m.f1 > best.best_f1:
            best = GridResult(
                best_f1=m.f1,
                best_params={"feature_weight": fw, "flag_threshold": th},
                best_metrics=m,
                table=table,
            )
    if best is None:
        raise ValueError("empty grid")
    best.table = table
    return best


def build_feature_matrix(entries: Sequence[LogEntry], scores: np.ndarray) -> np.ndarray:
    sev = np.array([get_severity(e.level) for e in entries], dtype=np.float32) / 7.0
    logf = np.array([features_cached(e) for e in entries], dtype=np.float32)
    return np.column_stack([scores.astype(np.float32), sev, logf])


def train_supervised(
    entries: Sequence[LogEntry], labels: Sequence[int], test_size: float = 0.3
) -> tuple[LogModel, Metrics]:
    """A model, and how it does on the later part of the lines, which it did not see."""
    from loglens.detection.log_model import LogModel

    model = LogModel.train(entries, labels, test_share=test_size)
    if model.info.f1 is None:
        raise ValueError("too few problems to test on")
    return model, Metrics(**model.info.test)


def run_benchmark(
    path: str,
    fmt: str = "bgl",
    limit: int | None = None,
    do_grid: bool = False,
    do_supervised: bool = False,
) -> dict[str, object]:
    entries, labels = load_labeled(path, fmt, limit=limit)
    out: dict[str, object] = {
        "dataset": path,
        "format": fmt,
        "entries": len(entries),
        "positives": int(labels.sum()),
    }
    if not entries:
        return out

    baseline, _ = evaluate(entries, labels)
    out["baseline"] = baseline.as_dict()

    if do_grid:
        gr = grid_search(entries, labels)
        out["grid_best_f1"] = gr.best_f1
        out["grid_best_params"] = gr.best_params

    if do_supervised and len(set(labels.tolist())) > 1:
        try:
            _, sup = train_supervised(entries, labels)
            out["supervised"] = sup.as_dict()
        except ValueError as exc:
            out["supervised_note"] = str(exc)

    return out
