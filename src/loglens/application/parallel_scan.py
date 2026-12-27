from __future__ import annotations

import math
import os
import time
from collections.abc import Mapping, Sequence
from typing import Any

from loglens.application.results_store import to_epoch
from loglens.detection.overall import FACT, Overall
from loglens.detection.taught import Answer, Taught
from loglens.domain.incident import assess_incident
from loglens.domain.models import Anomaly
from loglens.infrastructure.workerpool import TaskError, run_pool

_THREAD_VARS = (
    "OMP_NUM_THREADS",
    "OPENBLAS_NUM_THREADS",
    "MKL_NUM_THREADS",
    "NUMEXPR_NUM_THREADS",
)


def _analyze_slice(payload: dict[str, Any]) -> dict[str, Any]:
    from loglens.application.api import analyze_entries
    from loglens.application.results_store import canonical_bucket, hour_bucket
    from loglens.detection.detector import times_of
    from loglens.detection.fastparse import FastParser
    from loglens.detection.grouping import program
    from loglens.detection.parser import Together, says_a_failure
    from loglens.detection.run import RunConfig
    from loglens.detection.sequence import MANY_KINDS
    from loglens.detection.shown import is_shown
    from loglens.detection.taught import Known
    from loglens.detection.templates import key_of, template_key
    from loglens.domain.invariants import qualified_template
    from loglens.domain.scoring import has_failure, operation_degraded
    from loglens.domain.severity import get_severity

    # The worker may come from a server process that was started with other settings.
    os.environ.update(payload.get("env", {}))
    path = payload["path"]
    start, end = payload["start"], payload["end"]
    fmt, layout = payload["fmt"], payload["layout"]

    t0 = time.monotonic()
    entries = []
    raw_lines = 0
    read, together = FastParser(fmt, layout).parse, Together(fmt)
    with open(path, "rb") as fh:
        fh.seek(start)
        pos = start
        for raw in fh:
            raw_lines += 1
            pos += len(raw)
            s = raw.decode("utf-8", "replace").rstrip("\r\n")
            taken = together.take(s) if s else True
            if taken is not True:
                e = taken or read(s)
                if e is not None:
                    entries.append(e)
                    if e is not taken:
                        together.new(e)
            if pos >= end:
                break

    res = analyze_entries(
        entries,
        RunConfig(
            mode=payload["mode"],
            sensitivity=payload["sensitivity"],
            threshold=payload["threshold"],
        ),
        fmt=fmt,
        known=Known(Taught(payload["answers"]), proved=payload["proved"])
        if payload["answers"] or payload["proved"]
        else None,
    )

    # Supervised head (optional): re-decide the flagged set per slice using the
    # trained model. Per-line, local features only — safe to run on a slice.
    model_path = payload.get("model") or ""
    if model_path:
        from loglens.application.api import apply_model

        res = apply_model(res, model_path)

    # What needs the whole log is found when all parts are summed up.
    overall = Overall().read(entries, times_of(entries))
    overall.refusals.clear()
    found = {id(e) for e in res.detection.facts}
    res.anomalies = [a for a in res.anomalies if id(a.entry) not in found]
    hist: dict[str, dict[int, int]] = {}
    min_ep: float | None = None
    max_ep: float | None = None
    # Every warning and error, whether something was special about it here or not.
    severe: dict[tuple[str, str], list] = {}  # kind -> [how often, first time, last time, a line]
    for e in entries:
        ep = to_epoch(e.timestamp or "")
        if get_severity(e.level) <= 4 or says_a_failure(key_of(e), e.message):
            kind = (e.level.upper(), key_of(e))
            seen = severe.setdefault(kind, [0, None, None, e.message, program(e.service)])
            seen[0] += 1
            if ep is not None:
                seen[1] = ep if seen[1] is None else min(seen[1], ep)
                seen[2] = ep if seen[2] is None else max(seen[2], ep)
        if ep is None:
            continue
        if min_ep is None or ep < min_ep:
            min_ep = ep
        if max_ep is None or ep > max_ep:
            max_ep = ep
        b = canonical_bucket(e.level)
        hb = hour_bucket(ep)
        slot = hist.setdefault(b, {})
        slot[hb] = slot.get(hb, 0) + 1

    if not model_path:  # what `analyze` would not show of a small file either
        res.anomalies = [a for a in res.anomalies if a.entry is None or is_shown(a.entry)]

    def healthy(a: Anomaly) -> bool:
        """Is it only here because few requests have this step?"""
        parts = (a.entry.metadata.get("scores") if a.entry else None) or {}
        alone = max(float(parts.get(k, 0.0)) for k in "BP") if parts else 1.0
        return (
            get_severity(a.level) > 4
            and alone < 0.7
            and not (has_failure(a.message) or operation_degraded(a.message))
        )

    fams: dict[tuple[str, str], dict[str, Any]] = {}
    top_lines: list[dict[str, Any]] = []
    for a in res.anomalies:
        lvl = a.level.upper()
        key = (lvl, qualified_template(template_key(a.message or ""), a.message or ""))
        ts = a.timestamp or ""
        ep = to_epoch(ts)
        f = fams.get(key)
        if f is None:
            fams[key] = {
                "level": lvl,
                "template": key[1],
                "count": 1,
                "score": float(a.score),
                "sample": a.message,
                "services": {program(a.service)},
                "first_ts": ts,
                "last_ts": ts,
                "first_epoch": ep,
                "last_epoch": ep,
                "reasons": list(a.reasons),
                "healthy": healthy(a),
            }
        else:
            f["count"] += 1
            f["healthy"] = f["healthy"] and healthy(a)
            if float(a.score) > f["score"]:
                f["score"] = float(a.score)
                f["sample"] = a.message
                f["reasons"] = list(a.reasons)
            f["services"].add(program(a.service))
            if ts and (not f["first_ts"] or ts < f["first_ts"]):
                f["first_ts"] = ts
            if ts and ts > f["last_ts"]:
                f["last_ts"] = ts
            if ep is not None and (f["first_epoch"] is None or ep < f["first_epoch"]):
                f["first_epoch"] = ep
            if ep is not None and (f["last_epoch"] is None or ep > f["last_epoch"]):
                f["last_epoch"] = ep
    for a in sorted(res.anomalies, key=lambda x: -float(x.score))[:200]:
        top_lines.append(
            {
                "level": a.level.upper(),
                "score": float(a.score),
                "message": a.message,
                "service": a.service,
                "timestamp": a.timestamp or "",
                "healthy": healthy(a),
            }
        )

    fam_list = []
    for f in fams.values():
        f["services"] = sorted(f["services"])[:5]
        fam_list.append(f)
    hist_out = {lvl: {str(hb): c for hb, c in slots.items()} for lvl, slots in hist.items()}
    return {
        "families": fam_list,
        "severe": severe,
        "overall": overall,
        "top_lines": top_lines,
        "lines": res.total,
        "lines_read": raw_lines,
        "by_level": res.by_level(),
        "incident": res.incident,
        "many_kinds": MANY_KINDS in str(res.detection.meta.get("sequence_note", "")),
        "level_time_hist": hist_out,
        "min_epoch": min_ep,
        "max_epoch": max_ep,
        "elapsed": round(time.monotonic() - t0, 3),
    }


# Each slice runs the full detector on its own, so the slice size decides what
# "rare" means. It must not depend on the worker count, or the same file gives
# different answers on different machines. Workers only set how many slices
# run at once.
DEFAULT_SLICE_LINES = 25_000


def plan_slice_count(size_bytes: int, avg_line_bytes: float, slice_lines: int) -> int:
    """Number of slices for a file, from its size alone (never from workers)."""
    if size_bytes <= 0 or avg_line_bytes <= 0 or slice_lines <= 0:
        return 1
    est_lines = size_bytes / avg_line_bytes
    return max(1, math.ceil(est_lines / slice_lines))


def parallel_analyze_file(
    path: str,
    *,
    mode: str = "fast",
    sensitivity: str = "normal",
    threshold: float | None = None,
    workers: int,
    slice_lines: int = DEFAULT_SLICE_LINES,
    fmt: str | None = None,
    limit: int = 20,
    model: str | None = None,
    answers: Sequence[Answer] = (),
    proved: Mapping[str, tuple[bool, str]] | None = None,
    on_progress=None,
    on_event=None,
) -> dict[str, Any]:
    """Analyse ``path`` in parallel slices; merge into families + top lines.

    The file is cut into slices of about ``slice_lines`` lines each, estimated
    from the average line length of the first lines. The slice layout depends
    only on the file, so the result is the same for any ``workers`` value.
    """
    from loglens.application.problems import counts_whole, is_failure
    from loglens.detection.parser import sniff_format
    from loglens.detection.textio import as_plain_utf8
    from loglens.detection.turbo import split_chunks

    display_path = path
    path = as_plain_utf8(path)  # byte-range slicing needs plain UTF-8

    for v in _THREAD_VARS:
        os.environ[v] = "1"

    head: list[str] = []
    head_bytes = 0
    with open(path, "rb") as fh:
        for raw_line in fh:
            head_bytes += len(raw_line)
            head.append(raw_line.decode("utf-8", "replace").rstrip("\r\n"))
            if len(head) >= 200:
                break
    detected, _conf, layout = sniff_format(head)
    fmt = fmt or detected

    avg_line_bytes = head_bytes / len(head) if head else 0.0
    n_slices = plan_slice_count(os.path.getsize(path), avg_line_bytes, slice_lines)
    chunks = split_chunks(path, n_slices)
    payloads = [
        {
            "path": path,
            "start": s,
            "end": e,
            "fmt": fmt,
            "layout": layout,
            "env": {k: v for k, v in os.environ.items() if k.startswith("LOGLENS_")},
            "mode": mode,
            "sensitivity": sensitivity,
            "threshold": threshold,
            "model": model or "",
            "answers": list(answers),
            "proved": dict(proved or {}),
        }
        for s, e in chunks
    ]

    raw = run_pool(
        _analyze_slice,
        payloads,
        max(1, workers),
        on_progress=on_progress,
        on_event=on_event,
    )

    merged: dict[tuple[str, str], dict[str, Any]] = {}
    top_lines: list[dict[str, Any]] = []
    total = raw_lines = 0
    by_level: dict[str, int] = {}
    faults = 0
    level_time_hist: dict[str, dict[str, int]] = {}
    min_epoch: float | None = None
    max_epoch: float | None = None

    def _ep_min(a, b):
        return b if a is None else (a if b is None else min(a, b))

    def _ep_max(a, b):
        return b if a is None else (a if b is None else max(a, b))

    # A slice can be too short to see that this program gets many kinds of requests, of which some
    # are seldom. Others saw it, and then a seldom step that is healthy says nothing.
    scanned = [r for r in raw if not isinstance(r, TaskError)]
    if 4 * sum(r["many_kinds"] for r in scanned) >= len(scanned) > 1:
        for r in scanned:
            r["families"] = [f for f in r["families"] if not f["healthy"]]
            r["top_lines"] = [a for a in r["top_lines"] if not a["healthy"]]
    for r in scanned:
        for one in (*r["families"], *r["top_lines"]):
            del one["healthy"]

    fault_reason = ""
    for r in raw:
        if isinstance(r, TaskError):
            faults += 1
            fault_reason = fault_reason or f"{r.kind}: {r.message}"[:300]
            continue
        total += r["lines"]
        raw_lines += r["lines_read"]
        for k, v in r["by_level"].items():
            count = int(v)
            by_level[k] = by_level.get(k, 0) + count
        top_lines.extend(r["top_lines"])
        min_epoch = _ep_min(min_epoch, r.get("min_epoch"))
        max_epoch = _ep_max(max_epoch, r.get("max_epoch"))
        for lvl, slots in (r.get("level_time_hist") or {}).items():
            dst = level_time_hist.setdefault(lvl, {})
            for hb, c in slots.items():
                dst[hb] = dst.get(hb, 0) + c
        for f in r["families"]:
            key = (f["level"], f["template"])
            m = merged.get(key)
            if m is None:
                merged[key] = {**f, "services": set(f["services"])}
            else:
                m["count"] += f["count"]
                if f["score"] > m["score"]:
                    m["score"] = f["score"]
                    m["sample"] = f["sample"]
                    m["reasons"] = f["reasons"]
                m["services"].update(f["services"])
                if f["first_ts"] and (not m["first_ts"] or f["first_ts"] < m["first_ts"]):
                    m["first_ts"] = f["first_ts"]
                if f["last_ts"] > m["last_ts"]:
                    m["last_ts"] = f["last_ts"]
                m["first_epoch"] = _ep_min(m.get("first_epoch"), f.get("first_epoch"))
                m["last_epoch"] = _ep_max(m.get("last_epoch"), f.get("last_epoch"))

    for key, m in merged.items():
        # What is a problem in one slice came as often as it is in the whole file.
        if counts_whole(m["level"], m["reasons"]):
            rows = [r["severe"][key] for r in scanned if key in r["severe"]]
            m["count"] = max(m["count"], sum(row[0] for row in rows))
            for _n, begin, end, *_more in rows:
                m["first_epoch"] = _ep_min(m.get("first_epoch"), begin)
                m["last_epoch"] = _ep_max(m.get("last_epoch"), end)

    # Failures that come all the time are not told, but a person should know that they are there.
    constant: dict[tuple[str, str], dict[str, Any]] = {}
    for r in () if model else scanned:
        for key, (n, _begin, _end, sample, service) in r["severe"].items():
            if key not in merged and is_failure(key[0], sample, key[1]):
                one = constant.setdefault(key, {"level": key[0], "sample": sample, "service": service, "count": 0})  # fmt: skip
                one["count"] += n

    families = _whole(scanned, answers)
    for m in merged.values():
        m["services"] = sorted(m["services"])[:5]
        families.append(m)
    # Deterministic: worst score, then biggest, then stable on level + template.
    families.sort(key=lambda f: (-f["score"], -f["count"], f["level"], f["template"]))
    top_lines.sort(key=lambda a: (-a["score"], a.get("level", ""), a.get("message", "")))

    incident, incident_score, incident_reasons = assess_incident(families, total)
    flagged_lines = sum(f["count"] for f in families)
    return {
        "schema": "loglens.parallel.v2",
        "source": display_path,
        "mode": mode,
        "supervised": bool(model),
        "model": model or "",
        "format": fmt,
        "slices": len(chunks),
        "workers": min(workers, len(chunks)),
        "lines_parsed": total,
        "lines_read": raw_lines,
        "anomaly_lines": flagged_lines,
        "family_count": len(families),
        "by_level": dict(sorted(by_level.items())),
        "incident": incident,
        "incident_score": incident_score,
        "incident_reasons": incident_reasons,
        "complete": faults == 0,
        "faulted_slices": faults,
        "fault_reason": fault_reason,
        "families": families,
        "constant": sorted(constant.values(), key=lambda c: -c["count"])[:100],
        "top_lines": top_lines[: max(limit, 200)],
        "level_time_hist": level_time_hist,
        "time_span": {
            "first_epoch": min_epoch,
            "last_epoch": max_epoch,
            "first_ts": _epoch_to_str(min_epoch),
            "last_ts": _epoch_to_str(max_epoch),
        },
        "display_limit": limit,
        "approximate": True,
    }


def _whole(scanned: list[dict[str, Any]], answers: Sequence[Answer]) -> list[dict[str, Any]]:
    """Slower requests, a job that stopped, an attack: from the sums of all parts, in order."""
    overall, taught = Overall(), Taught(answers)
    for r in scanned:
        overall.add(r["overall"])
    out = []
    for e in overall.findings():
        fact = e.metadata[FACT]
        if taught.says(fact["template"]) is False:
            continue
        out.append({
            "level": e.level, "template": fact["template"], "count": fact["count"], "score": e.anomaly_score,
            "sample": e.message, "services": {e.service}, "first_ts": fact["first"], "last_ts": fact["last"],
            "first_epoch": to_epoch(fact["first"]), "last_epoch": to_epoch(fact["last"]), "reasons": e.anomaly_reasons,
        })  # fmt: skip
    for one in out:
        one["services"] = sorted(one["services"])
    return out


def _epoch_to_str(epoch: float | None) -> str:
    if epoch is None:
        return ""
    from datetime import datetime, timezone

    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
