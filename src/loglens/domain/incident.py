"""Shared incident classification for machine-readable analysis modes."""

from __future__ import annotations

from typing import Any

from loglens.domain.scoring import critical_impact, operation_degraded
from loglens.domain.severity import get_severity

# Severities that, on their own, indicate a real incident.
_INCIDENT_SEVERE_RATIO = 0.30  # fraction of parsed lines that are severe → burst
_INCIDENT_BURST_FAMILIES = 5  # this many critical families → clear burst


def effective_level(level: str, message: str) -> str:
    """Keep the original log level, but rank a proven capability loss as an error."""
    if get_severity(level) > 2 and critical_impact(message):
        return "CRITICAL"
    if get_severity(level) > 3 and operation_degraded(message):
        return "ERROR"
    return level


def item_level(item: dict[str, Any]) -> str:
    return effective_level(
        str(item.get("level", "")), str(item.get("message") or item.get("sample") or "")
    )


def assess_incident(
    items: list[dict[str, Any]], lines_parsed: int
) -> tuple[bool, float, list[str]]:
    crit = [it for it in items if get_severity(str(it.get("level", ""))) <= 2]
    errs = [it for it in items if get_severity(str(it.get("level", ""))) == 3]
    severe_lines = sum(int(it.get("count", 1) or 1) for it in (*crit, *errs))
    ratio = (severe_lines / lines_parsed) if lines_parsed else 0.0
    max_score = max((float(it.get("score", 0) or 0) for it in items), default=0.0)

    incident = False
    score = 0.0
    reasons: list[str] = []
    degraded = [
        it
        for it in items
        if get_severity(str(it.get("level", ""))) > 3 and get_severity(item_level(it)) <= 3
    ]
    if degraded:
        incident = True
        reasons.append(f"{len(degraded)} explicit loss of service capability finding(s)")
        score = max(score, 0.7)
    if crit:
        incident = True
        reasons.append(f"{len(crit)} fatal problem{'' if len(crit) == 1 else 's'}")
        score = max(score, min(1.0, 0.6 + 0.04 * len(crit)))
    if ratio >= _INCIDENT_SEVERE_RATIO:
        incident = True
        reasons.append(f"{ratio * 100:.0f}% of all lines are errors")
        score = max(score, min(1.0, 0.3 + ratio))
    if len(crit) >= _INCIDENT_BURST_FAMILIES:
        score = max(score, 0.85)
    if incident:
        score = max(score, max_score)
    return incident, round(min(1.0, score), 4), reasons
