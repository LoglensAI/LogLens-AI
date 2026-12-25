"""One strange line must never stop the detector: time grows with the length of a line only."""

from __future__ import annotations

import random
import time

import pytest

from loglens.application.live import LiveDetector
from loglens.application.stream import StreamWatch
from loglens.detection.dumps import looks_like_state
from loglens.detection.embeddings import extract_features
from loglens.detection.fastparse import FastParser
from loglens.detection.parser import parse_line, sniff_format
from loglens.detection.run import RunConfig, run
from loglens.domain.models import LogEntry
from loglens.domain.redact import redact

UNITS = ["0", "a", "A", " ", "0.", "a.", "-", "a-", "a=", "/", '"', "\\", "(", "{", "\t", ".", "a@", ":", ",", "\x1b[", "0a", "password", "eyJaaaaaa-", "\x00", "é", 'a="b" ', '{"a":']  # fmt: skip


@pytest.mark.parametrize("unit", UNITS)
def test_a_line_of_300_000_characters_takes_no_longer_than_it_should(unit: str) -> None:
    long = unit * (300_000 // len(unit))
    lines = [
        f"2026-12-24T10:00:0{i}Z ERROR [api] failed {i} {long if i == 5 else 'in db'}"
        for i in range(9)
    ]
    start = time.perf_counter()
    fmt, _sure, layout = sniff_format(lines)
    entries = [e for x in lines if (e := parse_line(x, fmt, layout)) is not None]
    run(entries)
    run(entries, RunConfig(mode="turbo"))
    watch = StreamWatch(clock=lambda: 0.0)
    watch.feed("\n".join(lines).encode() + b"\n")
    watch.idle()
    live = LiveDetector(clock=lambda: 0.0)
    for x in lines:
        live.feed(x)
    live.flush()
    redact(long)
    assert len(entries) == 9
    assert time.perf_counter() - start < 10  # under a second here; it was hours for some


def test_many_blanks_do_not_hang_the_check_for_crash_dumps() -> None:
    start = time.perf_counter()
    assert not looks_like_state("a" + " " * 380 + "b")
    assert looks_like_state("rax=0x1 rbx=0xff rcx=12")
    assert time.perf_counter() - start < 1


def test_ids_that_look_like_a_number_of_seconds_are_no_failure() -> None:
    for text in ("id 0dbabecafe12 s", "a" * 32 + " s", "f" * 16 + "\x00 ms", "deadbeefdeadbeef"):
        assert extract_features(LogEntry(None, "ERROR", "api", text)).shape == (14,)


HEADS = (
    lambda i: f"2026-12-24T10:{i // 60 % 60:02d}:{i % 60:02d}Z ERROR [api] ",
    lambda i: f"2026-12-24 10:{i // 60 % 60:02d}:{i % 60:02d},123 INFO  [t-1] a.b.C: ",
    lambda i: f"Dec 24 10:{i // 60 % 60:02d}:{i % 60:02d} host app[{i}]: ",
    lambda i: f"081109 2035{i % 60:02d} {i} INFO dfs.X: ",
    lambda i: f"level=info ts={i} msg=",
    lambda i: "",
)


@pytest.mark.parametrize("seed", range(12))
def test_the_fast_reader_reads_random_logs_like_the_slow_one(seed: int) -> None:
    rnd = random.Random(seed)
    words = ["error", "ok", "é漢字", "\x00", "\x1b[31m", "{}", "[/b]", "  ", "-0", "blk_-12", "<3>", "took 3 ms", "10.0.0.1:80", '"', "%s"]  # fmt: skip

    def piece() -> str:
        kind = rnd.randrange(4)
        if kind == 0:
            return "".join(rnd.choices("0123456789abcdef", k=rnd.choice((8, 16, 32))))
        if kind == 1:
            return str(rnd.randrange(10 ** rnd.randint(1, 15)))
        return rnd.choice(words) + str(rnd.randrange(3))

    forms = [[piece for _ in range(rnd.randint(1, 6))] for _ in range(6)]
    fixed = [[p() for p in f] for f in forms]
    head = rnd.choice(HEADS)
    lines = []
    for i in range(400):
        k = rnd.randrange(6)
        body = [p() if rnd.random() < 0.2 else old for p, old in zip(forms[k], fixed[k])]
        lines.append(head(i) + " ".join(body))
    fmt, _sure, layout = sniff_format(lines)
    fast = FastParser(fmt, layout)
    assert [fast.parse(x) for x in lines] == [parse_line(x, fmt, layout) for x in lines]
