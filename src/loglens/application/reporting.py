from __future__ import annotations

from dataclasses import replace

from loglens.domain.models import Anomaly, LogEntry
from loglens.infrastructure.llm import LLMConfig, run_ask, run_rca
from loglens.infrastructure.output.html_report import render_html_report


def _llm_config(provider: str = "", model: str = "", api_key: str = "", config=None):
    return config or LLMConfig.from_env(provider=provider, model=model, api_key=api_key)


def rca_for_anomalies(
    anomalies: list[Anomaly],
    *,
    source_name: str = "",
    provider: str = "",
    model: str = "",
    api_key: str = "",
    config=None,
):
    cfg = _llm_config(provider, model, api_key, config)
    return run_rca(
        [a.entry for a in anomalies if a.entry is not None],
        cfg,
        scores=[a.score for a in anomalies],
        reasons=["; ".join(a.reasons) for a in anomalies],
        source_name=source_name,
    )


def ask_about_anomalies(
    question: str,
    anomalies: list[Anomaly],
    *,
    source_name: str = "",
    provider: str = "",
    model: str = "",
    api_key: str = "",
    config=None,
):
    cfg = _llm_config(provider, model, api_key, config)
    return run_ask(
        question,
        [a.entry for a in anomalies if a.entry is not None],
        cfg,
        scores=[a.score for a in anomalies],
        reasons=["; ".join(a.reasons) for a in anomalies],
        source_name=source_name,
    )


def _with_score(a: Anomaly) -> LogEntry:
    assert a.entry is not None
    return replace(
        a.entry, message=a.message, level=a.level, anomaly_score=a.score, anomaly_reasons=a.reasons
    )


def html_for_anomalies(
    anomalies: list[Anomaly], *, total_lines: int, source_name: str = "", rca=None
) -> str:
    from loglens.application.problems import in_order, problems_of
    from loglens.application.words import rows_for_page
    from loglens.detection.grouping import group_anomalies

    entries = [_with_score(a) for a in anomalies if a.entry is not None]
    problems = in_order(problems_of(entries, group_anomalies(entries)))
    return render_html_report(
        source=source_name or "loglens",
        total_lines=total_lines,
        problems=rows_for_page(problems),
        rca_markdown=getattr(rca, "report", None) if rca is not None else None,
        rca_meta={"provider": rca.provider, "model": rca.model} if rca is not None else None,
    )
