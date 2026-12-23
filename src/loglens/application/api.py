from __future__ import annotations

import asyncio
import os
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

import numpy as np

from loglens.application.reporting import ask_about_anomalies, html_for_anomalies, rca_for_anomalies
from loglens.detection.detector import DetectionResult
from loglens.detection.ingestion import stream_command, stream_lines
from loglens.detection.parser import StreamParser
from loglens.detection.run import RunConfig, no_gc, run
from loglens.detection.textio import open_text
from loglens.domain.models import Anomaly, LogEntry, _to_anomaly
from loglens.infrastructure.llm import save_report

__all__ = [
    "Anomaly",
    "AnalysisResult",
    "analyze",
    "analyze_async",
    "analyze_entries",
    "apply_supervised_head",
    "rca_for_anomalies",
    "ask_about_anomalies",
    "html_for_anomalies",
]


@dataclass
class AnalysisResult:
    anomalies: list[Anomaly]
    entries: list[LogEntry]
    detection: DetectionResult = field(repr=False)
    incident: bool = False
    incident_note: str = ""
    format: str | None = None

    @property
    def total(self) -> int:
        return len(self.entries)

    @property
    def groups(self):
        return self.detection.groups

    def by_level(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for a in self.anomalies:
            out[a.level.upper()] = out.get(a.level.upper(), 0) + 1
        return out

    def summary(self) -> dict[str, Any]:
        return {
            "entries": self.total,
            "anomalies": len(self.anomalies),
            "incident": self.incident,
            "by_level": self.by_level(),
            "format": self.format,
        }

    def __len__(self) -> int:
        return len(self.anomalies)

    def __iter__(self):
        return iter(self.anomalies)

    # --- AI / reporting -----------------------------------------------------
    def rca(self, *, provider: str = "", model: str = "", api_key: str = "", config=None):
        """LLM root-cause analysis of this result's anomalies."""
        return rca_for_anomalies(
            self.anomalies,
            source_name=self.format or "analysis",
            provider=provider,
            model=model,
            api_key=api_key,
            config=config,
        )

    def ask(
        self, question: str, *, provider: str = "", model: str = "", api_key: str = "", config=None
    ):
        """Ask a free-form question about this result's anomalies."""
        return ask_about_anomalies(
            question,
            self.anomalies,
            source_name=self.format or "analysis",
            provider=provider,
            model=model,
            api_key=api_key,
            config=config,
        )

    def save_html(self, path: str, *, rca=None, source_name: str = "") -> str:
        """Write a standalone HTML report to ``path`` and return the path."""
        html = html_for_anomalies(
            self.anomalies, total_lines=self.total, source_name=source_name or "analysis", rca=rca
        )
        with open(path, "w", encoding="utf-8") as f:
            f.write(html)
        return path

    def save_rca(self, path: str, *, rca=None, **kw) -> str:
        """Write an RCA markdown report to ``path`` and return the path."""
        rca = rca or self.rca(**kw)
        save_report(rca, path, source_name="analysis")
        return path


def _wrap(entries: list[LogEntry], det: DetectionResult, fmt: str | None) -> AnalysisResult:
    order = np.argsort(-det.scores, kind="stable")
    anomalies = [
        _to_anomaly(entries[i], det.scores[i], det.reasons[i], int(i))
        for i in order
        if det.flagged[i]
    ]
    return AnalysisResult(
        anomalies=anomalies,
        entries=entries,
        detection=det,
        incident=det.incident_mode,
        incident_note=det.incident_note,
        format=fmt,
    )


def analyze_entries(
    entries,
    config: RunConfig | None = None,
    baseline: dict | None = None,
    fmt: str | None = None,
) -> AnalysisResult:
    entries = list(entries)
    det = run(entries, config or RunConfig(), baseline=baseline)
    return _wrap(entries, det, fmt)


DEFAULT_HEAD_PROTECT_SCORE = 0.90
DEFAULT_HEAD_RARE_ERROR_SHARE = 0.10

# The bundled model is a RandomForest trained on Loghub BGL, which parses as the
# HPC format. Its verdict *replaces* the detector's, so on any other format it
# is out of its domain: on testlogs/ it dropped 95% of the labelled anomalies
# (recall 0.047; error bursts, rate bursts, parameter outliers and HDFS
# sessions all removed) while the detector alone scored 1.000. It is applied
# only to the formats it was trained on; `--model` (your own head) is not gated.
DEFAULT_HEAD_FORMATS = frozenset({"HPC"})


def default_head_applies(fmt: str | None) -> bool:
    """Whether the bundled default model is in its domain for this log format."""
    return (fmt or "").upper() in DEFAULT_HEAD_FORMATS


def default_head_protected(entries: list[LogEntry], scores) -> np.ndarray:
    from loglens.domain.severity import get_severity

    n = len(entries)
    if n == 0:
        return np.zeros(0, dtype=bool)
    err_sev = get_severity("ERROR")
    is_err = np.fromiter((get_severity(e.level) <= err_sev for e in entries), bool, n)
    if is_err.mean() > DEFAULT_HEAD_RARE_ERROR_SHARE:
        return np.zeros(n, dtype=bool)
    return is_err & (np.asarray(scores, dtype=float) >= DEFAULT_HEAD_PROTECT_SCORE)


def apply_supervised_head(
    res: AnalysisResult, model_path: str, *, is_default: bool = False
) -> AnalysisResult:

    from loglens.detection.benchmark import SupervisedHead, build_feature_matrix

    if is_default and not default_head_applies(res.format):
        return res
    head = SupervisedHead.load(model_path)
    det = res.detection
    entries = res.entries
    scores = np.asarray(det.scores, dtype=float)
    if len(entries) == 0:
        return res
    keep = np.asarray(head.predict(build_feature_matrix(entries, scores)), dtype=bool)
    if is_default:
        keep |= default_head_protected(entries, scores)
    order = np.argsort(-scores, kind="stable")
    anomalies = [
        _to_anomaly(entries[i], det.scores[i], det.reasons[i], int(i)) for i in order if keep[i]
    ]
    return AnalysisResult(
        anomalies=anomalies,
        entries=entries,
        detection=det,
        incident=res.incident,
        incident_note=res.incident_note,
        format=res.format,
    )


def _parse(lines: Iterable[str], fmt: str | None):
    parser = StreamParser(fmt=fmt)
    entries = list(parser.parse_all(lines))
    return entries, parser.first_format


def _needs_loop(source: str | None) -> bool:
    return source is not None and (
        source == "stdin" or source.startswith(("http://", "https://", "cmd:"))
    )


def _validate(source, lines, cmd) -> None:
    given = [n for n, v in (("source", source), ("lines", lines), ("cmd", cmd)) if v is not None]
    if len(given) != 1:
        raise ValueError(
            f"analyze() takes exactly one of: source, lines, cmd (got {', '.join(given) or 'none'})"
        )


async def analyze_async(
    source: str | None = None,
    *,
    lines: Iterable[str] | None = None,
    cmd: str | None = None,
    mode: str = "fast",
    sensitivity: str = "normal",
    threshold: float | None = None,
    fmt: str | None = None,
    config: RunConfig | None = None,
    baseline: dict | None = None,
) -> AnalysisResult:
    _validate(source, lines, cmd)
    cfg = config or RunConfig(mode=mode, sensitivity=sensitivity, threshold=threshold)
    if lines is not None:
        entries, detected = _parse(lines, fmt)
    else:
        # _validate guarantees exactly one of source/lines/cmd is set; here
        # lines is None, so if cmd is None then source is not.
        aiter = stream_command(cmd) if cmd is not None else stream_lines(str(source))
        parser = StreamParser(fmt=fmt)
        entries = []
        async for line in aiter:
            e = parser.feed(line)
            if e is not None:
                entries.append(e)
        tail = parser.flush()
        if tail is not None:
            entries.append(tail)
        detected = parser.first_format
    # run() is CPU-bound; keep the event loop responsive
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(
        None, lambda: analyze_entries(entries, cfg, baseline, fmt or detected)
    )


def analyze(
    source: str | None = None,
    *,
    lines: Iterable[str] | None = None,
    cmd: str | None = None,
    mode: str = "fast",
    sensitivity: str = "normal",
    threshold: float | None = None,
    fmt: str | None = None,
    config: RunConfig | None = None,
    baseline: dict | None = None,
) -> AnalysisResult:
    _validate(source, lines, cmd)
    cfg = config or RunConfig(mode=mode, sensitivity=sensitivity, threshold=threshold)

    if lines is not None:
        entries, detected = _parse(lines, fmt)
        return analyze_entries(entries, cfg, baseline, fmt or detected)
    if cmd is None and source is not None and not _needs_loop(source):
        size = os.path.getsize(source) if os.path.isfile(source) else 0
        with no_gc(size // 100), open_text(source) as f:
            entries, detected = _parse((ln.rstrip("\n") for ln in f), fmt)
            return analyze_entries(entries, cfg, baseline, fmt or detected)

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(
            analyze_async(source=source, cmd=cmd, fmt=fmt, config=cfg, baseline=baseline)
        )
    raise RuntimeError(
        "analyze() with a URL/stdin/cmd source cannot run inside an active "
        "event loop; use `await analyze_async(...)` instead."
    )
