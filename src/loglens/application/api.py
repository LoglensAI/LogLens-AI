from __future__ import annotations

import asyncio
import os
from collections.abc import Iterable
from dataclasses import dataclass, field
from itertools import chain, islice
from typing import Any

import numpy as np

from loglens.application.problems import Problem, left_out
from loglens.application.reporting import ask_about_anomalies, html_for_anomalies, rca_for_anomalies
from loglens.detection import joined, popular
from loglens.detection.detector import DetectionResult
from loglens.detection.ingestion import stream_command, stream_lines
from loglens.detection.parser import StreamParser, sniff_format
from loglens.detection.run import RunConfig, no_gc, run
from loglens.detection.taught import Known
from loglens.detection.textio import open_text
from loglens.domain.models import Anomaly, LogEntry, _to_anomaly
from loglens.infrastructure.llm import save_report

__all__ = [
    "Anomaly",
    "AnalysisResult",
    "analyze",
    "analyze_async",
    "analyze_entries",
    "apply_model",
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

    @property
    def constant(self) -> list[Problem]:
        """Kinds of failures that are not in ``anomalies`` because they come all the time."""
        told = {a.index for a in self.anomalies}
        return left_out(self.entries, [e for i, e in enumerate(self.entries) if i in told])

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
    anomalies += [_to_anomaly(e, e.anomaly_score, e.anomaly_reasons, None) for e in det.facts]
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
    known: Known | None = None,
) -> AnalysisResult:
    entries = list(entries)
    det = run(entries, config or RunConfig(), baseline=baseline, known=known)
    return _wrap(entries, det, fmt)


def apply_model(res: AnalysisResult, model_path: str) -> AnalysisResult:
    """What a trained model says about lines that were analyzed."""
    from loglens.application import models
    from loglens.domain.invariants import invariant_issue

    if not res.entries:
        return res
    model, det = models.find(model_path), res.detection
    keep, sure, new = model.predict(res.entries, np.asarray(det.scores, dtype=float))
    for i, entry in enumerate(res.entries):
        if issue := invariant_issue(entry.message):
            keep[i] = True
            sure[i] = max(sure[i], 0.95)
            det.reasons[i] = [*det.reasons[i], f"operational invariant: {issue}"]
    det.scores = sure
    det.flagged = np.asarray(keep, dtype=bool)
    places = [i for i in np.argsort(-sure, kind="stable").tolist() if keep[i]]
    for i in places:
        det.reasons[i] = [models.reason(sure[i], bool(new[i])), *det.reasons[i]]
    anomalies = [_to_anomaly(res.entries[i], sure[i], det.reasons[i], i) for i in places]
    return AnalysisResult(
        anomalies=anomalies,
        entries=res.entries,
        detection=det,
        incident=res.incident,
        incident_note=res.incident_note,
        format=res.format,
    )


def _parse(lines: Iterable[str], fmt: str | None):
    rest = iter(lines)
    head = list(islice(rest, 500))
    parser = StreamParser(fmt=fmt)
    if fmt is None and head:
        named, _sure, layout = sniff_format(head)
        if layout.get("line"):  # an unknown format whose fields could be told apart
            parser = StreamParser(fmt=named)
            parser.layout = layout
        elif named in popular.FORMATS:
            parser.sticky = named
        elif named == joined.JOINED:
            parser.of_several(layout)
    entries = list(parser.parse_all(chain(head, rest)))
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
        while (tail := parser.flush()) is not None:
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
