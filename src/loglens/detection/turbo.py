from __future__ import annotations

import logging
import os
import re
from collections import Counter
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from itertools import accumulate
from typing import TYPE_CHECKING

from loglens.detection.forms import without_ids
from loglens.detection.forms import zeros as with_zeros
from loglens.detection.limits import available_memory
from loglens.detection.templates import template_key
from loglens.domain.invariants import candidate, invariant_issue, qualified_template
from loglens.domain.scoring import (
    Reason,
    Signals,
    critical_impact,
    has_failure,
    needs_a_hand,
    only_counts,
    operation_degraded,
    threshold_for,
)
from loglens.domain.scoring import score as policy_score
from loglens.domain.severity import get_severity

if TYPE_CHECKING:
    from loglens.detection.taught import Known

logger = logging.getLogger("loglens.turbo")

# As in the detector, which is not loaded for this.
CHRONIC_SHARE, CHRONIC_MIN_COUNT, CHRONIC_SPREAD = 0.15, 25, 0.5
SAFE_RARITY_DAMP = 0.5


def mask_template(msg: str) -> str:
    """Template key for turbo's dedup. Delegates to the canonical masker so the
    turbo path collapses messages the same way as the main pipeline."""
    return template_key(msg) if msg else "<empty>"


def auto_workers(
    file_size: int,
    available_mem: int | None = None,
    cpu: int | None = None,
    mem_per_worker_mb: int = 512,
    max_cap: int = 16,
    safety_frac: float = 0.6,
) -> int:
    cpu = cpu or (os.cpu_count() or 1)
    if available_mem is None:
        available_mem = available_memory() or 2 * 1024**3
    mem_budget = int(available_mem * safety_frac)
    mem_workers = max(1, mem_budget // (mem_per_worker_mb * 1024**2))
    file_workers = max(1, file_size // (16 * 1024**2))
    return int(max(1, min(cpu, mem_workers, file_workers, max_cap)))


def _mp_context():
    """forkserver (or spawn): never fork, which is unsafe from a threaded process.
    Mirrors infrastructure.workerpool.mp_context; detection may not import it."""
    import multiprocessing as mp

    for method in ("forkserver", "spawn"):
        try:
            return mp.get_context(method)
        except ValueError:
            continue
    return mp.get_context()


def split_chunks(path: str, n: int) -> list[tuple[int, int]]:
    size = os.path.getsize(path)
    if n <= 1 or size == 0:
        return [(0, size)]
    step = size // n
    bounds = [0]
    with open(path, "rb") as f:
        for i in range(1, n):
            f.seek(i * step)
            f.readline()
            bounds.append(f.tell())
    bounds.append(size)
    return [(bounds[i], bounds[i + 1]) for i in range(len(bounds) - 1) if bounds[i] < bounds[i + 1]]


def file_format(path: str) -> tuple[str, dict, bool] | None:
    """The format and layout that every chunk of ``path`` is parsed with, from the file's first
    lines, as `loglens analyze` finds them without --turbo.

    Finding it per chunk made results depend on where the chunks begin, so on the number of
    workers: one that began in a stack trace read all its lines as plain text. The last part says whether
    the lines carry ids of sessions, with several lines for each.
    """
    from loglens.detection.parser import sniff_format
    from loglens.detection.sequence import extract_session_key

    head = []
    with open(path, "rb") as f:
        for raw in f:
            s = raw.decode("utf-8", "replace").rstrip("\r\n")
            if s:
                head.append(s)
            if len(head) == 2_000:
                break
    if not head:
        return None
    fmt, _sure, layout = sniff_format(head[:500])
    keyed = sum(extract_session_key(s) is not None for s in head)
    return fmt, layout, keyed >= 0.5 * len(head) and _in_time(head, fmt, layout)


def _in_time(lines: list[str], fmt: str, layout: dict) -> bool:
    """Turbo reads the pieces of a file side by side, so it can only compare how sessions went when
    the lines are in the order of time."""
    from loglens.detection.parser import parse_line
    from loglens.detection.run import in_time

    return in_time([e for x in lines if (e := parse_line(x, fmt, layout)) is not None]) is None


PARTS = 100  # of a file, to see where in it the errors are
_PIECE = 4 << 20  # bytes that are looked at in one go


_PRIORITY = re.compile(rb"^<\d{1,3}>", re.MULTILINE)
_KEEP = bytes.maketrans(b"0123456789", bytes(range(16, 26)))


def _forms(blob: bytes) -> list[bytes]:
    """The lines with every digit as 0, but where a digit has a meaning it stays apart: 3x is not
    0x, and <3> in front of a line of syslog is its level."""
    blob = without_ids(blob)
    zeros = with_zeros(blob)
    if b"0x" in zeros or b"0X" in zeros:
        import numpy as np

        # 1 to 9 in front of an x
        seen = np.frombuffer(blob, np.uint8)
        other = np.flatnonzero(((seen[1:] | 32) == 120) & (seen[:-1] - 49 < 9))
        if len(other):
            marked = np.frombuffer(zeros, np.uint8).copy()
            marked[other] = 1
            zeros = marked.tobytes()
    if zeros.startswith(b"<0") or b"\n<0" in zeros:
        kept = iter([m[0].translate(_KEEP) for m in _PRIORITY.finditer(blob)])
        zeros = _PRIORITY.sub(lambda _m: next(kept), zeros)
    return zeros.split(b"\n")


Session = list[tuple[int, str]]  # (place in the file, step)


def _process_range(args):
    """Count the lines of each kind in a part of the file, and note the steps of each session.

    Lines that differ in their digits only are one *form*, and mean the same (except for formats
    where a number is the level). So the forms are counted, and one line of each is read.
    """
    from loglens.detection.grouping import program
    from loglens.detection.parser import parse_line
    from loglens.detection.sequence import session_of

    path, start, end, form, *with_count = args
    fmt, layout, with_sessions = form or ("PLAINTEXT", {}, False)
    # kind -> [how often, a message, level, program, first place, last place, and for errors:
    # in which part of the file how many of them are]
    local: dict[tuple[str, ...], list] = {}
    known: dict[bytes, tuple | None] = {}  # form -> its slot in local, step, where its id is
    named: dict[bytes, tuple[int, int]] = {}  # forms with a digit in the name of the program
    sessions: dict[str, Session] = {}
    size = max(1, os.path.getsize(path))
    raw_count = 0
    shown: dict[tuple[str, ...], dict[int, bytes]] = {}  # an error in each part of the file

    def look(raw: bytes, at: int, one: bytes) -> tuple | None:
        text = raw.decode("utf-8", "replace").rstrip("\r\n")
        e = parse_line(text, fmt, layout) if text else None
        if e is None:
            return None
        step = mask_template(e.message)
        key = (e.level, qualified_template(step, e.message), program(e.service))
        slot = local.setdefault(key, [0, e.message, e.level, e.service, at, at, {}])
        found = session_of(e) if with_sessions else None
        a = raw.find(found.encode()) if found else -1
        if one not in named and any(c.isdigit() for c in key[2]):  # web-1 is not web-2
            name = key[2].encode()
            who = raw.find(name)
            named[one] = (who, who + len(name)) if raw.count(name) == 1 else (0, len(raw))
        return slot, step, a, a + len(found.encode()) if found else 0, key

    with open(path, "rb") as f:
        f.seek(start)
        here = start
        while here < end:
            blob = f.read(min(_PIECE, end - here))
            if not blob:
                break
            if not blob.endswith(b"\n"):
                blob += f.readline()  # to the end of the line
            raw_count += blob.count(b"\n") + (not blob.endswith(b"\n"))
            lines = blob.split(b"\n")
            forms = _forms(blob)
            # An invariant is an exact comparison of values, not a form.
            # Read all candidate records so healthy samples cannot hide a
            # single violating record in a chunk.
            for i, raw in enumerate(lines):
                if candidate(raw):
                    e = parse_line(raw.decode("utf-8", "replace").rstrip("\r\n"), fmt, layout)
                    if e is not None and (issue := invariant_issue(e.message)):
                        forms[i] += b"\x01" + issue.encode("ascii")
            starts = list(accumulate(map(len, lines), initial=0))
            for with_names in (False, True):
                if with_names:
                    if not named:
                        break
                    forms = [
                        f if (p := named.get(f)) is None else f + b"\0" + lines[i][p[0] : p[1]]
                        for i, f in enumerate(forms)
                    ]
                last = dict(zip(forms, range(len(forms)), strict=True))
                new = last.keys() - known.keys()
                for i, one in enumerate(forms) if new else ():
                    if one in new:
                        count = one if not with_names else one.split(b"\0", 1)[0]
                        known[one] = look(lines[i], here + starts[i] + i, count)
                        new.discard(one)
                        if not new:
                            break
            for one, n in Counter(forms).items():
                if (what := known[one]) is not None:
                    slot, i = what[0], last[one]
                    slot[0] += n
                    slot[5] = max(slot[5], here + starts[i] + i)
            bad = {one for one in last if (what := known[one]) is not None and get_severity(what[0][2]) <= 3}  # fmt: skip
            for i, one in enumerate(forms) if bad else ():
                if one in bad:
                    what = known[one]
                    assert what is not None
                    part, parts = PARTS * (here + starts[i] + i) // size, what[0][6]
                    parts[part] = parts.get(part, 0) + 1
                    shown.setdefault(what[4], {}).setdefault(part, lines[i])
            if with_sessions:
                for i, one in enumerate(forms):
                    what = known[one]
                    if what is not None and what[2] >= 0:
                        key = lines[i][what[2] : what[3]].decode("utf-8", "replace")
                        step = (here + starts[i] + i, what[1])
                        if key in sessions:
                            sessions[key].append(step)
                        else:
                            sessions[key] = [step]
            here += len(blob)
            if len(known) > 200_000:  # hardly any line comes twice
                known.clear()
                named.clear()
    for kind, by_part in shown.items():  # of a crowd of errors, one of them is shown
        slot = local[kind]
        raw = by_part[max(slot[6], key=lambda p: (slot[6][p], -p))]
        e = parse_line(raw.decode("utf-8", "replace").rstrip("\r\n"), fmt, layout)
        slot[1] = e.message if e is not None else slot[1]
    return (local, sessions, raw_count) if with_count else (local, sessions)


def _narrow(parts: Mapping[int, int], span: float) -> float:
    """The share of the file in which nine of ten of these lines are, whatever came at other times:
    an outage stays one when the same error also came once last week."""
    total, best = sum(parts.values()), PARTS
    places = sorted(parts)
    for i, begin in enumerate(places):
        n = 0
        for end in places[i:]:
            n += parts[end]
            if n >= 0.9 * total:
                best = min(best, end - begin + 1)
                break
    return min(span, best / PARTS)


@dataclass
class Template:
    level: str
    template: str
    count: int
    sample: str
    service: str
    score: float = 0.0
    reasons: list[str] = field(default_factory=list)
    threshold: float = threshold_for("normal")
    sessions: int = 0  # it is about so many requests, jobs or blocks, and not about a line
    first_seen: str | None = None
    last_seen: str | None = None

    def is_anomaly(self) -> bool:
        return self.score >= self.threshold


@dataclass
class ScanResult:
    total_lines: int
    parsed_lines: int
    templates: list[Template]
    workers: int
    threshold: float = threshold_for("normal")
    temporal_checked: bool = False
    temporal: list[Template] = field(default_factory=list)

    def redundancy(self) -> float:
        u = len(self.templates)
        return 0.0 if self.parsed_lines == 0 else 1 - u / self.parsed_lines

    def anomalies(self) -> list[Template]:
        return sorted(
            [t for t in (*self.templates, *self.temporal) if t.is_anomaly()],
            key=lambda t: (-t.score, t.level, t.service, t.template),
        )


def _always_there(level: str, count: int, sample: str, total: int, span: float) -> bool:
    """As in the detector: errors that come all day long are how this program is."""
    severity = get_severity(level)
    if not 2 <= severity <= 4 or span < CHRONIC_SPREAD or needs_a_hand(sample):
        return False
    if severity == 2 and has_failure(sample):
        return False
    return count >= CHRONIC_MIN_COUNT or count >= CHRONIC_SHARE * total


AT_ONCE = "all of them came within a short time"


def _all_at_once(level: str, count: int, total: int, span: float) -> bool:
    """Errors that all came in one part of the log: an outage, however many they were. Of warnings
    it needs many, and in a small part of it."""
    severity = get_severity(level)
    if count < 5 or total < 200:
        return False
    if severity <= 3:
        return span < 0.2
    return severity == 4 and count >= 50 and span < 0.03


def score_templates(
    merged: Mapping[tuple[str, ...], list], total: int, sensitivity: str = "normal", *,
    span: Mapping[tuple[str, ...], float] | None = None, usual: Collection[str] = (),
    known: Known | None = None,
) -> list[Template]:  # fmt: skip
    """``span``: from the first to the last line of a kind, as a share of the file. ``usual``:
    steps that many sessions have."""
    if total == 0:
        return []
    from loglens.detection.detector import (
        COUNTS,
        SELDOM,
        TAUGHT_BAD,
        USUAL_STEP,
    )
    from loglens.detection.parser import says_a_failure
    from loglens.detection.shown import MARKED_AS_INFO
    from loglens.detection.taught import FINE, HARMLESS

    threshold = threshold_for(sensitivity)
    # Per-level totals let the policy judge "rare within this level".
    level_totals: dict[str, int] = {}
    for count, _sample, lvl, *_more in merged.values():
        level_totals[lvl] = level_totals.get(lvl, 0) + count

    # The same message of two programs is one kind, as in the detector.
    of_kind: dict[tuple[str, ...], int] = {}
    widest: dict[tuple[str, ...], float] = {}
    for key, slot in merged.items():
        of_kind[key[:2]] = of_kind.get(key[:2], 0) + slot[0]
        if span:
            widest[key[:2]] = max(widest.get(key[:2], 0.0), span.get(key, 0.0))

    out: list[Template] = []
    for key, (count, sample, lvl, svc, *_places) in merged.items():
        all_of_it = of_kind[key[:2]]
        sig = Signals(
            level=lvl,
            message=sample,
            template_count=all_of_it,
            level_total=level_totals.get(lvl, total),
            file_total=total,
            safe_rarity_damp=SAFE_RARITY_DAMP,
            needs_a_hand=needs_a_hand(sample),
            chronic=_always_there(lvl, all_of_it, sample, total, widest.get(key[:2], 0.0)),
        )
        res = policy_score(sig)
        impact = critical_impact(sample) if get_severity(lvl) >= 4 else ""
        if impact or (get_severity(lvl) in (5, 6) and (operation_degraded(sample) or (all_of_it <= max(3, SELDOM * total) and says_a_failure(key[1], sample)))):  # fmt: skip
            res.score = max(res.score, 0.95 if impact else threshold, threshold)
            res.reasons.append(
                Reason(
                    "marked_as_info",
                    f"explicit critical impact: {impact}" if impact else MARKED_AS_INFO,
                )
            )
        if _all_at_once(lvl, all_of_it, total, widest.get(key[:2], 1.0)) and res.score < threshold:
            res.score = threshold
            res.reasons.append(Reason("burst", AT_ONCE))
        if key[1] in usual and get_severity(lvl) == 4 and not sig.needs_a_hand and not impact:
            res.score = min(res.score, USUAL_STEP)
        out.append(
            Template(
                level=lvl,
                template=key[1],
                count=count,
                sample=sample,
                service=svc,
                score=round(res.score, 4),
                reasons=res.reason_texts,
                threshold=threshold,
            )
        )
    from loglens.detection.dumps import state_templates

    over = [t for t in out if t.is_anomaly()]
    for i in state_templates([(t.service, t.level, t.sample) for t in over]):
        over[i].score = min(over[i].score, 0.45)
        over[i].reasons = ["state printed along with a crash; the crash line is flagged"]
    for t in out:
        if only_counts(t.sample):
            t.score = min(t.score, COUNTS)
        if known is not None and (said := known.about(t.level, t.template)) is not None:
            if t.is_anomaly() and said[1] == FINE:
                known.hushed[t.template] += t.count
            elif t.is_anomaly() and said[1].startswith(HARMLESS):
                known.harmless[t.template] += t.count
            t.score = max(t.score, TAUGHT_BAD) if said[0] else min(t.score, USUAL_STEP)
            t.reasons = [said[1], *t.reasons]
    # Do not let learned dismissal or crash-folding suppress a measured
    # integrity/progress violation, even in approximate scanning mode.
    for t in out:
        if issue := invariant_issue(t.sample):
            t.score = max(t.score, threshold, 0.95)
            t.reasons.append(f"operational invariant: {issue}")
    out.sort(key=lambda t: (-t.score, t.level, t.service, t.template))
    return out


def _odd_sessions(
    sessions: dict[str, Session], size: int, lines: int
) -> tuple[list[Template], set[str]]:
    """One entry for all sessions that differ from the others in the same way."""
    from loglens.detection.sequence import compare

    odd, usual, _note = compare(sessions, 0, size, lines)
    by: dict[str, list] = {}
    for one in odd:
        by.setdefault(one.why, []).append(one)
    out = []
    for why, found in by.items():
        out.append(
            Template(
                level="WARN", template=re.sub(r"[\d.]+%", "%", why),
                count=sum(len(sessions[s.key]) for s in found), sample=why, service="",
                score=round(max(max(s.score for s in found), 0.7), 4),
                reasons=[f"such as {found[0].key}"], sessions=len(found),
            )
        )  # fmt: skip
    out.sort(key=lambda t: (-t.score, -t.sessions, t.template))
    return out, usual


TEMPORAL_MAX_LINES = 25_000
TEMPORAL_MAX_BYTES = 16 << 20


def _temporal_findings(path: str, fmt, templates: list[Template], known, sensitivity: str):
    import numpy as np

    from loglens.detection.detector import times_of
    from loglens.detection.fastparse import FastParser
    from loglens.detection.overall import FACT, Overall
    from loglens.detection.parser import Together

    if fmt is None:
        return False, []
    form, layout, _sessions = fmt
    read, together = FastParser(form, layout).parse, Together(form)
    entries = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for raw in f:
            text = raw.rstrip("\r\n")
            taken = together.take(text) if text else True
            if taken is not True:
                entry = taken or read(text)
                if entry is not None:
                    entries.append(entry)
                    if entry is not taken:
                        together.new(entry)
            if len(entries) > TEMPORAL_MAX_LINES:
                return False, []
    if len(entries) < 50:
        return False, []
    times = times_of(entries)
    if np.isnan(times).mean() > 0.5:
        return False, []
    found = Overall(track_surges=True).read(entries, times)
    present = {(t.service, t.template) for t in templates if t.is_anomaly()}
    result = []
    for entry in found.findings():
        fact = entry.metadata[FACT]
        if (entry.service, mask_template(entry.message)) in present:
            continue
        if known is not None:
            verdict = known.about(entry.level, fact["template"])
            if verdict is not None and not verdict[0]:
                continue
        result.append(
            Template(
                entry.level,
                fact["template"],
                fact["count"],
                entry.message,
                entry.service,
                score=entry.anomaly_score,
                reasons=list(entry.anomaly_reasons or []),
                threshold=threshold_for(sensitivity),
                first_seen=fact["first"],
                last_seen=fact["last"],
            )
        )
    return True, result


def scan_file(
    path: str, workers: int | None = None, sensitivity: str = "normal",
    known: Known | None = None, **auto_kw,
) -> ScanResult:  # fmt: skip
    from loglens.detection.textio import as_plain_utf8

    path = as_plain_utf8(path)  # byte-range slicing needs plain UTF-8
    size = os.path.getsize(path)
    w = workers or auto_workers(size, **auto_kw)
    chunks = split_chunks(path, w)
    w = len(chunks)
    # One format for the whole file, so the result does not depend on where
    # chunk boundaries fall (i.e. on the worker count).
    fmt = file_format(path)
    jobs = [(path, s, e, fmt, True) for s, e in chunks]

    merged: dict[tuple[str, ...], list] = {}
    sessions: dict[str, Session] = {}

    raw_lines = 0

    def add(part: tuple[dict, dict, int]) -> None:
        nonlocal raw_lines
        raw_lines += part[2]
        for k, v in part[0].items():
            slot = merged.get(k)
            if slot is None:
                merged[k] = v
            else:
                slot[0] += v[0]
                slot[4], slot[5] = min(slot[4], v[4]), max(slot[5], v[5])
                if max(v[6].values(), default=0) > max(slot[6].values(), default=0):
                    slot[1] = v[1]
                for place, n in v[6].items():
                    slot[6][place] = slot[6].get(place, 0) + n
        for one, steps in part[1].items():
            sessions.setdefault(one, []).extend(steps)

    if w == 1:
        add(_process_range(jobs[0]))
    else:
        try:
            # Not the platform default: on Linux that is fork, and scan_file runs in
            # an event-loop worker thread, so forking here could deadlock the child.
            with _mp_context().Pool(w) as pool:
                for part in pool.imap(_process_range, jobs):
                    add(part)
        except Exception as exc:
            # Multiprocessing can fail (spawn issues, pickling, low memory).
            # Fall back to a serial scan so the run still completes.
            logger.warning(
                "parallel scan failed (%s: %s); falling back to serial",
                type(exc).__name__,
                exc,
            )
            merged.clear()
            sessions.clear()
            raw_lines = 0
            for job in jobs:
                add(_process_range(job))

    parsed = sum(v[0] for v in merged.values())
    span = {k: _narrow(v[6], (v[5] - v[4]) / max(1, size)) for k, v in merged.items()}
    odd, usual = _odd_sessions(sessions, size, parsed)
    templates = odd + score_templates(
        merged, parsed, sensitivity, span=span, usual=usual, known=known
    )
    checked, extra = (
        _temporal_findings(path, fmt, templates, known, sensitivity)
        if parsed <= TEMPORAL_MAX_LINES and size <= TEMPORAL_MAX_BYTES
        else (False, [])
    )
    return ScanResult(
        total_lines=raw_lines,
        parsed_lines=parsed,
        templates=templates,
        workers=w,
        threshold=threshold_for(sensitivity),
        temporal_checked=checked,
        temporal=extra,
    )


def analyze(path: str, workers: int | None = None, **auto_kw) -> dict:
    res = scan_file(path, workers=workers, **auto_kw)
    anomalies = res.anomalies()
    return {
        "file": path,
        "workers": res.workers,
        "parsed_lines": res.parsed_lines,
        "unique_templates": len(res.templates),
        "redundancy": round(res.redundancy(), 4),
        "anomaly_count": len(anomalies),
        "top_anomalies": [
            {
                "score": t.score,
                "level": t.level,
                "count": t.count,
                "service": t.service,
                "sample": t.sample[:200],
            }
            for t in anomalies[:20]
        ],
    }
