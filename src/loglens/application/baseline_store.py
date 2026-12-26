from __future__ import annotations

import hashlib
import json
import os
import re
import time
from collections import Counter
from collections.abc import Sequence

import numpy as np

from loglens import _vault
from loglens.detection.reads_bad import reads_bad
from loglens.detection.taught import USUAL
from loglens.detection.templates import key_of, parse_timestamp
from loglens.domain.models import LogEntry
from loglens.domain.scoring import has_catastrophe, needs_a_hand
from loglens.domain.severity import get_severity

SCHEMA = "loglens.baseline.v1"
_MAX_TEMPLATES = 200_000


def default_state_dir() -> str:
    env = os.environ.get("LOGLENS_STATE_DIR")
    if env:
        return env
    return os.path.join(os.path.expanduser("~"), ".loglens", "baselines")


def baseline_key(source: str, profile: str = "") -> str:
    if profile:
        return re.sub(r"[^\w.-]+", "_", profile)[:80] or "profile"
    ident = os.path.abspath(source) if os.path.exists(source) else source
    h = hashlib.sha1(ident.encode("utf-8"), usedforsecurity=False).hexdigest()[:8]
    base = os.path.basename(source.rstrip("/\\")) or "source"
    slug = re.sub(r"[^\w.-]+", "_", base)[:60]
    return f"{slug}-{h}"


def load_baseline(key: str, state_dir: str | None = None) -> dict | None:
    path = os.path.join(state_dir or default_state_dir(), f"{key}.json")
    if not os.path.isfile(path):
        return None
    try:
        data = json.loads(_vault.load(path, f"baseline {key}"))
        if isinstance(data, dict) and "templates" in data and "total" in data:
            return data
    except (OSError, ValueError):
        return None
    return None


def check_key() -> None:
    """Raises KeyFileError when nothing could be saved with the key that is there."""
    _vault.encrypt(b"", "check")


def save_baseline(key: str, baseline: dict, state_dir: str | None = None) -> str:
    directory = state_dir or default_state_dir()
    path = os.path.join(directory, f"{key}.json")
    _vault.save(path, json.dumps(baseline).encode(), f"baseline {key}")
    return path


# -- what is there in every part of a log --------------------------------------- #

PARTS_NEEDED = 4  # so many parts of the log, over so many hours, before anything is "usual"
HOURS_NEEDED = 12.0
_APART = 3_600.0  # seconds; the same log looked at again teaches nothing
SOUNDS_FINE = 0.7  # of the default model: above that a message reads like a problem


def _is_news(part: dict | None, times: Sequence[float]) -> bool:
    """Is this another part of the log than the last one that counted?"""
    if not times:
        return False  # without times nobody can tell a new part from the same one
    return not part or not part.get("until") or max(times) >= float(part["until"]) + _APART


def _parts(before: dict, entries: Sequence[LogEntry], times: Sequence[float]) -> dict:
    """Which kinds of warnings and errors were there in how many parts of the log."""
    in_parts = dict(before.get("in_parts", {}))
    part = dict(before.get("part") or {"count": 0, "since": 0.0, "until": 0.0})
    if entries:
        kinds = {(e.level, key_of(e)) for e in entries}
        for level, template in kinds:
            if 3 <= get_severity(level) <= 4:  # CRITICAL and worse never become usual
                key = f"{level.upper()}|{template}"
                in_parts[key] = in_parts.get(key, 0) + 1
        part = {
            "count": part["count"] + 1, "since": part["since"] or min(times), "until": max(times),
        }  # fmt: skip
        if part["count"] >= 60:  # what was usual long ago fades
            in_parts = {k: n // 2 for k, n in in_parts.items() if n > 1}
            part["count"] //= 2
    return {"in_parts": in_parts, "part": part}


def usual_in(baseline: dict | None) -> dict[str, str]:
    """LEVEL|template -> why, for what this log has nearly always. That alone is no proof that all
    is well, so what reads like a failure or needs somebody's hand is never among them."""
    part = (baseline or {}).get("part") or {}
    count = int(part.get("count", 0))
    if not baseline or count < PARTS_NEEDED:
        return {}
    if float(part["until"]) - float(part["since"]) < HOURS_NEEDED * 3_600:
        return {}
    out = {}
    for key, n in baseline.get("in_parts", {}).items():
        template = key.split("|", 1)[-1]
        if n < PARTS_NEEDED or n < 0.5 * count or needs_a_hand(template) or has_catastrophe(template):  # fmt: skip
            continue
        if reads_bad(template) < SOUNDS_FINE:
            out[key] = f"{USUAL}: in {min(n, count)} of {count} parts of this log"
    return out


def update_baseline(
    baseline: dict | None,
    entries: Sequence[LogEntry],
    flagged: Sequence[bool],
    *,
    decay: float = 1.0,
) -> dict:

    templates: dict[str, float] = {}
    total = 0.0
    learned_runs = 0
    if baseline:
        templates = {k: float(v) for k, v in baseline.get("templates", {}).items()}
        total = float(baseline.get("total", 0) or 0)
        learned_runs = int(baseline.get("learned_runs", 0) or 0)
    if decay < 1.0:
        templates = {k: v * decay for k, v in templates.items()}
        total *= decay

    learn = np.ones(len(entries), dtype=bool)
    told = np.asarray(flagged, dtype=bool)[: len(entries)]
    learn[: len(told)] = ~told  # never learn from an anomaly
    kinds = Counter((e.level, key_of(e)) for e, ok in zip(entries, learn.tolist(), strict=True) if ok)  # fmt: skip
    for (level, template), n in kinds.items():
        key = f"{level.upper()}|{template}"
        templates[key] = templates.get(key, 0.0) + n
        total += n

    if len(templates) > _MAX_TEMPLATES:
        kept = sorted(templates.items(), key=lambda kv: kv[1], reverse=True)[:_MAX_TEMPLATES]
        templates = dict(kept)

    before = baseline or {}
    times = [t for e in (*entries[:1], *entries[-1:]) if (t := parse_timestamp(e.timestamp))]
    news = _is_news(before.get("part"), times)
    return {
        "schema": SCHEMA,
        **{k: before[k] for k in ("endings", "asked") if k in before},
        **_parts(before, entries if news else (), times),
        "templates": {k: int(round(v)) for k, v in templates.items()},
        "total": int(round(total)),
        "learned_runs": learned_runs + 1,
        "updated": int(time.time()),
    }
