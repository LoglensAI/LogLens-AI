"""One crash, one alarm: state that is printed along with a crash is not flagged by itself.

When a machine or a program crashes it often prints its state: forty register lines, or the
settings and counters it had. Each of these lines carries the level of the crash, so each used
to be an alarm of its own (on the BGL supercomputer log, 38 of 39 false alarms were such lines).

A line belongs to a dump when it only says "name: value", says nothing about a failure, and
stands with at least ``min_block`` such lines of the same service. The line that says what went
wrong keeps its score. Without one, the first line of the dump keeps it.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

import numpy as np

from loglens.domain.models import LogEntry
from loglens.domain.scoring import has_catastrophe, has_failure
from loglens.domain.severity import get_severity

# "machine state register: 0x00", "wait state enable........0", "r20=0x1 r21=0xff"
_VALUE = (
    r"(?:0[xX][0-9a-fA-F]+|-?\d[\d.,]*\s?[A-Za-z%]{0,3}|[0-9a-fA-F]{8,}"
    r"|true|false|null|none|nil|enabled|disabled|on|off|yes|no)"
)
_NAMED = re.compile(
    rf"(?:(?<=[A-Za-z)])\.+|(?<!\.)\.{{3,}}|[:=])\s*{_VALUE}(?:\s+{_VALUE})*\s*$", re.IGNORECASE
)
_PAIRS = re.compile(
    rf"^\s*(?:\S+\s+){{0,12}}?[\w.\-]+[=:]{_VALUE}(?:[\s,;]+[\w.\-]+[=:]{_VALUE})+\s*$"
)


# "data tlb error......0": the register for this error, and there was none.
_ZERO = re.compile(r"(?:(?<!\.)\.{3,}|[:=])\s*(?:0[xX])?0+\s*$")


def looks_like_state(message: str) -> bool:
    message = message[-400:]
    return bool(_NAMED.search(message) or _PAIRS.search(message))


def tells_a_failure(message: str) -> bool:
    failed = has_failure(message) or has_catastrophe(message)
    return failed and not _ZERO.search(message[-40:])


def state_templates(rows: Sequence[tuple[str, str, str]], *, min_block: int = 6) -> set[int]:
    """The same for a scan that only knows kinds of lines: which of these (service, level,
    message) are state printed along with a crash?"""
    kinds: dict[tuple[str, int], list[int]] = {}
    headline: set[tuple[str, int]] = set()
    for i, (service, level, message) in enumerate(rows):
        key = (service, get_severity(level))
        if not 1 <= key[1] <= 3:
            continue
        if tells_a_failure(message):
            headline.add(key)
        elif looks_like_state(message) or message.rstrip().endswith(":"):
            kinds.setdefault(key, []).append(i)
    return {
        i
        for key, found in kinds.items()
        if len(found) >= min_block
        for i in (found if key in headline else found[1:])
    }


def collapse_dumps(
    entries: Sequence[LogEntry],
    scores: np.ndarray,
    *,
    min_block: int = 6,
    max_gap: int = 3,
    flag_at: float = 0.70,
    damp_to: float = 0.45,
) -> tuple[np.ndarray, list[int], str]:
    """Scores with dump lines lowered, the lines that were lowered, and a note."""
    out = np.asarray(scores, dtype=np.float64).copy()
    blocks: dict[tuple[str, int], list[int]] = {}  # (service, severity) -> open block
    done: list[list[int]] = []
    for i in np.nonzero(out >= flag_at)[0]:
        e = entries[i]
        severity = get_severity(e.level)
        if severity > 3 or severity < 1:
            continue
        key = (e.service, severity)
        block = blocks.get(key)
        if block is not None and i - block[-1] > max_gap:
            done.append(block)
            block = None
        if block is None:
            block = blocks[key] = []
        block.append(int(i))
    done.extend(blocks.values())

    lowered: list[int] = []
    dumps = 0
    for block in done:
        if len(block) < min_block:
            continue
        state, quiet, headline = 0, [], False
        for i in block:
            message = entries[i].message or ""
            if tells_a_failure(message):
                headline = True
                continue
            is_state = looks_like_state(message)
            state += is_state
            if is_state or message.rstrip().endswith(":"):  # "special purpose registers:"
                quiet.append(i)
        if state < min_block:
            continue
        dumps += 1
        for i in quiet if headline else quiet[1:]:
            out[i] = min(out[i], damp_to)
            lowered.append(i)
    note = f"crash dumps: {len(lowered)} state line(s) of {dumps} dump(s) folded into the crash"
    return out, lowered, note if lowered else ""
