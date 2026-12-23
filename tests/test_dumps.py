"""State that is printed along with a crash is one alarm, not forty."""

import time

import numpy as np

from loglens.detection.dumps import collapse_dumps, looks_like_state
from loglens.domain.models import LogEntry


def fatal(message, service="node7"):
    return LogEntry(level="CRITICAL", service=service, message=message)


STATE = [
    "machine state register: 0x00003000", "wait state enable........0", "r20=0x1 r21=0xff",
    "critical input interrupt enable...0", "data address: 0x00544eb8", "heap used: 412 MB",
    "guaranteed instruction cache block touch.0",
]  # fmt: skip


def test_what_is_state():
    assert all(looks_like_state(m) for m in STATE)
    for message in ("payment gateway did not answer", "machine check interrupt", "disk is full",
                    "lost connection to db-1", "started version 1.0 of the service"):  # fmt: skip
        assert not looks_like_state(message)


def test_the_crash_stays_and_its_state_is_folded():
    entries = [fatal("kernel panic - stopping"), *map(fatal, STATE), fatal("registers:")]
    scores, lowered, note = collapse_dumps(entries, np.full(len(entries), 0.9))
    assert scores[0] == 0.9
    assert (scores[1:] < 0.7).all() and len(lowered) == 8
    assert "1 dump" in note


def test_without_a_headline_the_first_line_stays():
    entries = [fatal(m) for m in STATE]
    scores, _lowered, _note = collapse_dumps(entries, np.full(len(entries), 0.9))
    assert scores[0] == 0.9 and (scores[1:] < 0.7).all()


def test_real_errors_and_single_values_are_left_alone():
    entries = [fatal("queue depth: 10500")] + [fatal(f"cannot reach shard {i}") for i in range(9)]
    scores, lowered, _note = collapse_dumps(entries, np.full(len(entries), 0.9))
    assert not lowered and (scores == 0.9).all()


def test_state_check_is_fast_on_hostile_lines():
    started = time.perf_counter()
    for line in ("a=1 " * 5000 + "!", "." * 20000, "x " * 20000, "1 " * 20000 + "z", "a" * 50000):
        looks_like_state(line)
    assert time.perf_counter() - started < 0.5
