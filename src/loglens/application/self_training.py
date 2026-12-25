"""``loglens train --auto``: LogLens trains itself on a log that nobody marked, and proves it.

It learns from the first 70% and is tested on the newest 30%. What it is tested with comes from
the log as well: which requests failed (their status) and which ended well. It is only switched
on if no failed request gets lost, and if something is better than before.
"""

from __future__ import annotations

import csv
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

from loglens.application import baseline_store
from loglens.detection.outcome import Evidence, endings
from loglens.detection.run import run
from loglens.detection.sequence import session_of
from loglens.detection.shown import is_shown
from loglens.detection.taught import Known, Taught
from loglens.detection.templates import key_of
from loglens.domain.models import LogEntry

LEARN = 0.7
PARTS = 8
FEWEST = 200  # lines


@dataclass
class Told:
    """What LogLens told about the newest part."""

    lines: int
    in_good: int  # lines of requests that ended well: most likely false alarms
    found: int  # failed requests with at least one line told
    failed: int


@dataclass
class SelfTraining:
    lines: int
    well: int = 0  # requests, in the part it learned from
    failed: int = 0
    harmless: list[tuple[str, str]] = field(default_factory=list)  # message, why
    signs: list[tuple[str, str]] = field(default_factory=list)
    usual: list[str] = field(default_factory=list)
    before: Told | None = None
    after: Told | None = None
    helps: bool = False
    why: str = ""
    learned: dict | None = None  # to save, from the whole log


def read_endings(path: Path) -> dict[str, bool]:
    """Which requests failed, from an export of traces: CSV with a header, or a JSON object a line.
    It needs a column with the id of the request, and one with its status or whether it failed."""

    def row(r: Mapping[str, object]) -> tuple[str, bool] | None:
        low = {str(k).lower().replace("_", "").replace(".", ""): v for k, v in r.items() if k}
        who = next((low[k] for k in ("traceid", "requestid", "correlationid", "request", "id") if low.get(k)), None)  # fmt: skip
        if who is None:
            return None
        for name in ("iserror", "error", "failed", "statuscode", "httpstatuscode", "status", "otelstatuscode"):  # fmt: skip
            if (value := low.get(name)) in (None, ""):
                continue
            text = str(value).strip().lower()
            if text.isdigit() and len(text) == 3:
                return str(who), int(text) >= 500
            if text in ("true", "1", "yes", "error", "failed", "failure", "status_code_error", "2"):
                return str(who), True
            return str(who), False
        return None

    out: dict[str, bool] = {}
    with path.open(encoding="utf-8", errors="replace", newline="") as fh:
        first = fh.read(1)
        fh.seek(0)
        rows = (json.loads(x) for x in fh if x.strip()) if first == "{" else csv.DictReader(fh)
        for r in rows:
            if isinstance(r, dict) and (said := row(r)) is not None:
                out[said[0]] = out.get(said[0], False) or said[1]
    return out


def _look(entries: list[LogEntry], ended: Mapping[str, bool], known: Known | None) -> Told:
    done = run(entries, known=known)
    told = np.asarray(done.flagged, dtype=bool) & np.array([is_shown(e) for e in entries])
    requests = [session_of(e) if ended else None for e in entries]
    present = {r for r in requests if r is not None and ended.get(r)}
    hit = {r for r, t in zip(requests, told.tolist(), strict=True) if t and r in present}
    good = sum(1 for r, t in zip(requests, told.tolist(), strict=True) if t and r is not None and ended.get(r) is False)  # fmt: skip
    return Told(int(told.sum()), good, len(hit), len(present))


def _in_parts(before: dict | None, entries: Sequence[LogEntry]) -> dict:
    """As if the log had been looked at eight times while it grew."""
    learned = dict(before or {})
    for part in np.array_split(np.arange(len(entries)), PARTS):
        if len(part):
            some = entries[int(part[0]) : int(part[-1]) + 1]
            learned = baseline_store.update_baseline(learned or None, some, [False] * len(some))
    return learned


def knows(
    learned: dict | None, taught: Taught, entries: Sequence[LogEntry] = (),
    ended: Mapping[str, bool] | None = None, *, unseen: bool = False,
) -> Known:  # fmt: skip
    """All that is known before a log is judged: the answers of people, what is always there, and
    what the endings of requests say, those in this log too. ``unseen``: for a test, learn nothing
    from these lines."""
    learned = learned or {}
    evidence = Evidence.of(learned.get("endings"))
    if ended is None:
        ended = endings(entries)
    steady: set[str] = set()
    before: set[str] = evidence.often_well() if learned.get("asked") else set()
    if ended and len(entries):
        now = Evidence(until=evidence.until)  # only what was not looked at before
        now.learn(entries, ended)
        steady = evidence.steady(now)
        if now.requests:
            before = evidence.often_well()
        if learned.get("asked") and not now.requests:
            steady = set(evidence.kinds)  # the log that it was trained on
        if not unseen:
            evidence.learn(entries, ended)
    proved = evidence.verdicts(before)
    well = frozenset(r for r, failed in ended.items() if not failed)
    return Known(
        taught, usual=baseline_store.usual_in(learned), proved=proved, steady=steady, ended_well=well,
        endings=evidence.as_dict() if evidence.requests else None,
    )  # fmt: skip


def train(
    entries: list[LogEntry], given: Mapping[str, bool] | None = None, taught: Taught | None = None,
    before: dict | None = None,
) -> SelfTraining:  # fmt: skip
    """``given``: which requests failed, if the log does not say it. ``before``: what earlier runs
    learned about this log."""
    out, taught = SelfTraining(len(entries)), taught or Taught()
    if len(entries) < FEWEST:
        out.why = f"the log has {len(entries):,} lines, at least {FEWEST} are needed"
        return out
    ended = dict(given) if given is not None else endings(entries)
    cut = int(len(entries) * LEARN)
    first, newest = entries[:cut], entries[cut:]
    learned = _in_parts(None, first)
    evidence = Evidence()
    evidence.learn(first, ended)
    learned |= {"endings": evidence.as_dict(), "asked": True}
    out.well, out.failed = evidence.well, evidence.failed
    known = knows(learned, taught, newest, ended, unseen=True)
    if given is not None:  # logs to come will not bring their traces: test without them
        known.ended_well = frozenset()
    samples = {f"{e.level.upper()}|{key_of(e)}": e.message for e in reversed(entries)}
    for kind, (bad, why) in known.proved.items():
        (out.signs if bad else out.harmless).append((samples.get(kind, kind), why))
    out.usual = [samples.get(kind, kind) for kind in known.usual]
    if not known.proved and not known.usual and not known.ended_well:
        out.why = _what_is_missing(evidence, ended)
        return out
    out.before = _look(newest, ended, Known(taught) if len(taught) else None)
    out.after = _look(newest, ended, known)
    a, b = out.before, out.after
    if b.found < a.found:
        out.why = f"{a.found - b.found:,} failed requests would no longer be found"
    elif b.found == a.found and (b.in_good, b.lines) >= (a.in_good, a.lines):
        out.why = "it changes nothing on the newest part of this log"
    else:
        out.helps = True
        whole = Evidence.of((before or {}).get("endings"))
        whole.learn(entries, ended)
        out.learned = {**_in_parts(before, entries), "endings": whole.as_dict(), "asked": True}
    return out


def _what_is_missing(evidence: Evidence, ended: Mapping[str, bool]) -> str:
    if not ended:
        return (
            "no line tells how a request ended, and no kind of warning is there all the time.\n"
            "What helps: the id of the request in every line and its status in one of them "
            '("status=500"), a log of more than 12 hours, or an export of your traces: --endings traces.csv'
        )
    return (
        f"the endings of {evidence.requests:,} requests are known, but no kind of message goes "
        "with failures or with success clearly enough. A longer log helps"
    )
