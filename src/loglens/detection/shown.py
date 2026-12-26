"""What of the findings is shown: a harmless line needs a reason."""

from __future__ import annotations

from loglens.domain.models import LogEntry

INFO_KEYWORDS = {"error", "fail", "timeout", "refused", "crash", "panic", "oom", "kill"}
# Detectors built to find problems in INFO-level lines: rate bursts (B), parameter outliers (P)
# and session/sequence anomalies (S). Their findings are kept even without an error keyword.
MARKED_AS_INFO = "reads like a failure, although it is marked as information"
_INFO_DETECTORS = ("B", "P", "S")


def is_shown(entry: LogEntry, flag_at: float = 0.70) -> bool:
    """Whether to show an anomaly, given the INFO false-positive filter.

    Non-INFO anomalies are always kept. An INFO anomaly is kept when its text has an error
    keyword, or when a specific detector flagged it on its own.
    """
    if entry.level.upper() != "INFO" or (entry.metadata or {}).get("taught"):
        return True
    if MARKED_AS_INFO in (entry.anomaly_reasons or ()):
        return True
    if any(kw in entry.message.lower() for kw in INFO_KEYWORDS):
        return True
    scores = (getattr(entry, "metadata", None) or {}).get("scores") or {}
    return any(float(scores.get(k, 0.0)) >= flag_at for k in _INFO_DETECTORS)
