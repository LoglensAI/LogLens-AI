"""Rate-burst detector: bursts are measured in real time, not line positions.

The line-position version flagged 75,613 normal lines on Loghub BGL-500k
(messages arriving 0.3-40 per minute that happened to fill a stretch of the
file) and cut best F1 from 0.946 to 0.821. These tests pin the time-based rules.
"""

from datetime import datetime, timedelta, timezone

from loglens.detection.rate import rate_burst_scores
from loglens.domain.models import LogEntry

_RECONNECT = "reconnecting to database"
_T0 = datetime(2024, 1, 1, tzinfo=timezone.utc)


def _at(seconds: float, message: str, service: str = "db", level: str = "INFO") -> LogEntry:
    ts = (_T0 + timedelta(seconds=seconds)).strftime("%Y-%m-%d %H:%M:%S")
    return LogEntry(timestamp=ts, level=level, service=service, message=message)


def _background(n: int, start_s: float = 0.0, step_s: float = 3.0) -> list[LogEntry]:
    """Health checks every few seconds, with a reconnect every 15th line (its
    normal, low rate), so a later storm is a genuine rate change."""
    out = []
    for i in range(n):
        t = start_s + i * step_s
        if i % 15 == 0:
            out.append(_at(t, _RECONNECT))
        else:
            out.append(_at(t, f"handling GET /health ok {i}", service="api"))
    return out


def test_flags_a_fast_burst():
    entries = _background(150)
    start = len(entries)
    t = 150 * 3.0
    entries += [_at(t + k * 0.1, _RECONNECT) for k in range(40)]  # 40 in 4 s
    burst_idx = range(start, len(entries))
    entries += _background(150, start_s=t + 10)

    scores, reasons, note = rate_burst_scores(entries, flag_at=0.70)
    assert all(scores[i] >= 0.70 for i in burst_idx)
    assert any("rate burst" in r for i in burst_idx for r in reasons[i])
    assert "burst window" in note
    assert all(scores[i] < 0.70 for i in range(len(entries)) if i not in burst_idx)


def test_slow_flood_not_flagged():
    """The BGL regression: a message that fills a long stretch of the file but
    arrives slowly (one per minute) is not a burst, however many lines it takes."""
    entries = _background(150)
    t = 150 * 3.0
    entries += [_at(t + k * 60.0, _RECONNECT) for k in range(80)]  # 80 lines, 1/min
    entries += _background(150, start_s=t + 80 * 60.0)
    scores, _r, note = rate_burst_scores(entries)
    assert (scores < 0.70).all()
    assert note == ""


def test_straggler_next_to_a_burst_not_flagged():
    entries = _background(150)
    t = 150 * 3.0
    straggler = len(entries)
    entries.append(_at(t - 20, _RECONNECT))  # lone line 20 s before the storm
    entries += [_at(t + k * 0.1, _RECONNECT) for k in range(40)]
    entries += _background(150, start_s=t + 10)
    scores, _r, _n = rate_burst_scores(entries)
    assert scores[straggler] < 0.70
    assert scores[straggler + 1] >= 0.70


def test_no_timestamps_means_no_rate_scores():
    """Rate can't be measured without time: such logs are left to other signals."""
    entries = [LogEntry(level="INFO", service="api", message=f"req {i} ok") for i in range(150)]
    entries += [LogEntry(level="INFO", service="db", message=_RECONNECT) for _ in range(40)]
    scores, _r, note = rate_burst_scores(entries)
    assert (scores == 0).all()
    assert note == ""


def test_pure_cluster_without_history_not_flagged():
    """A message that appears ONLY in one tight cluster has no normal rate to
    change from; the novelty signals handle it."""
    entries = [_at(i * 3.0, f"req {i} ok", service="api") for i in range(150)]
    t = 150 * 3.0
    entries += [_at(t + k * 0.1, "flushing buffer") for k in range(30)]
    scores, _r, _n = rate_burst_scores(entries)
    assert (scores < 0.70).all()


def test_steady_template_not_flagged():
    entries = []
    for i in range(300):
        msg = "heartbeat ok" if i % 10 == 0 else f"served {i}"
        entries.append(_at(i * 3.0, msg))
    scores, _r, _n = rate_burst_scores(entries)
    assert (scores < 0.70).all()


def test_rare_template_not_flagged():
    entries = _background(200)
    for k in (20, 90, 150):
        entries[k] = _at(k * 3.0, "config reloaded")
    t = 200 * 3.0
    entries += [_at(t + k * 0.1, "config reloaded") for k in range(5)]  # below min_count
    scores, _r, _n = rate_burst_scores(entries)
    assert all(scores[i] < 0.70 for i, e in enumerate(entries) if e.message == "config reloaded")


def test_template_keys_are_used_when_given():
    entries = _background(150)
    t = 150 * 3.0
    start = len(entries)
    entries += [_at(t + k * 0.1, f"{_RECONNECT} attempt {k}") for k in range(40)]
    entries += _background(150, start_s=t + 10)
    # group every reconnect variant under one key, as the template registry would
    keys = ["reconnect" if e.message.startswith(_RECONNECT) else e.message for e in entries]
    scores, _r, _n = rate_burst_scores(entries, template_keys=keys)
    assert all(scores[i] >= 0.70 for i in range(start, start + 40))


def test_detector_integration_flags_burst():
    from loglens.detection.detector import DetectorConfig, detect
    from loglens.detection.embeddings import EmbeddingEngine
    from loglens.detection.templates import TemplateRegistry

    entries = _background(120)
    start = len(entries)
    t = 120 * 3.0
    entries += [_at(t + k * 0.1, _RECONNECT) for k in range(40)]
    entries += _background(120, start_s=t + 10)

    eng = EmbeddingEngine()
    eng.fit(entries)
    reg = TemplateRegistry(entries)
    emb = eng.embed_templates(entries, reg)
    result = detect(entries, emb, DetectorConfig.from_sensitivity("normal"))
    flagged = {i for i, f in enumerate(result.flagged) if f}
    assert all(i in flagged for i in range(start, start + 40))
    assert "rate_note" in result.meta
