"""The fast ways give the same as the slow ones, and the same every time."""

from __future__ import annotations

import os
import random
import re
import subprocess
import sys
from collections import Counter

import numpy as np
import pytest

from loglens.detection.forms import form, without_ids, without_ids_text, zeros
from loglens.detection.grouping import program
from loglens.detection.log_model import LogModel
from loglens.detection.parser import parse_line
from loglens.detection.sequence import session_of
from loglens.detection.templates import template_key
from loglens.detection.turbo import _process_range, file_format
from loglens.domain.models import LogEntry

SLOW = re.compile(
    r"(?<![0-9A-Za-z_])[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}(?![0-9A-Za-z_])"
    r"|(?<![0-9A-Za-z_])[0-9a-fA-F]{12,}(?![0-9A-Za-z_])"
)


def _text(rnd: random.Random) -> str:
    def hexa(n: int) -> str:
        return "".join(rnd.choices("0123456789abcdefABCDEF", k=n))

    pieces = [
        lambda: hexa(rnd.randint(8, 34)), lambda: "-".join(hexa(n) for n in (8, 4, 4, 4, 12)),
        lambda: rnd.choice(["=", " ", "-", ":", "_", "x", "/", "z", '"', "0x"]), lambda: str(rnd.randrange(10**6)),
    ]  # fmt: skip
    return "".join(rnd.choice(pieces)() for _ in range(rnd.randint(1, 8)))


def test_ids_are_found_like_with_the_plain_pattern() -> None:
    rnd = random.Random(3)
    for _ in range(20_000):
        t = _text(rnd)
        want = SLOW.sub(lambda m: re.sub(r"[^-]", "0", m[0]), t)
        assert without_ids_text(t) == want == without_ids(t.encode()).decode(), t


def test_a_form_keeps_the_numbers_that_say_how_bad_it_is() -> None:
    assert form(b'{"level":30,"n":12}') != form(b'{"level":50,"n":12}')
    assert form(b'{"level":30,"n":12}') == form(b'{"level":30,"n":77}')
    assert form(b'{"log":"{\\"level\\":30}"}') != form(b'{"log":"{\\"level\\":50}"}')
    assert form(b'{"http.status_code": "200"}') != form(b'{"http.status_code": "502"}')
    assert zeros(b"level 30 of 99") == b"level 00 of 00"


@pytest.mark.parametrize("kind", ["plain", "json", "sessions", "names"])
def test_turbo_counts_forms_as_if_it_read_every_line(kind: str, tmp_path) -> None:
    rnd, lines = random.Random(9), []
    for i in range(3_000):
        trace = "".join(rnd.choices("0123456789abcdef", k=32))
        lines.append({
            "plain": f"2026-12-24T10:00:{i % 60:02d}Z {rnd.choice(['INFO', 'ERROR'])} [api] took {i} ms at {rnd.choice(['0x1f', '3x', '10.0.0.7'])}",
            "json": f'{{"level":{rnd.choice([30, 50])},"msg":"took {i} ms","status":{rnd.choice([200, 503])}}}',
            "sessions": f"2026-12-24T10:00:{i % 60:02d}Z INFO [api] trace_id={trace} step {rnd.choice('abc')}",
            "names": f"Dec 24 10:00:{i % 60:02d} host-{i % 7} web-{i % 3}[{i}]: answered {i} requests",
        }[kind])  # fmt: skip
    log = tmp_path / "a.log"
    log.write_text("\n".join(lines) + "\n")
    form_ = file_format(str(log))
    assert form_ is not None
    counted, sessions = _process_range((str(log), 0, log.stat().st_size, form_))
    want: Counter = Counter()
    steps: Counter = Counter()
    for x in lines:
        e = parse_line(x, form_[0], form_[1])
        assert e is not None
        want[(e.level, template_key(e.message), program(e.service))] += 1
        if form_[2]:
            steps[session_of(e)] += 1
    assert {k: v[0] for k, v in counted.items()} == want
    assert {k: len(v) for k, v in sessions.items()} == steps


def test_the_reasons_do_not_depend_on_the_order_in_memory(tmp_path) -> None:
    rnd, lines = random.Random(1), []
    for k in range(120):
        steps = ["open", "read a", "read b", "close"]
        if k in (31, 77):
            steps = ["open", "read b", "failed to read x", "failed to read y"]
        elif rnd.random() < 0.3:
            steps = ["open", "read b", "read a", "close"]
        lines += [f"2026-12-24T10:{k // 60:02d}:{k % 60:02d}Z INFO [fs] {s} blk_{k}" for s in steps]
    log = tmp_path / "a.log"
    log.write_text("\n".join(lines) + "\n")
    said = set()
    for seed in ("0", "1", "2", "3"):
        env = {**os.environ, "PYTHONHASHSEED": seed, "LOGLENS_DAEMON": "0"}
        for more in ([], ["--turbo"]):
            cmd = [sys.executable, "-m", "loglens", "analyze", str(log), "--no-learn", *more]
            done = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=120)
            assert done.returncode == 0, done.stderr
            said.add((bool(more), done.stdout))
    assert len(said) == 2


def _labelled(names: str) -> tuple[list[LogEntry], np.ndarray]:
    entries, bad = [], []
    for i in range(1_500):
        if i % 30 == 11:
            who = names[i // 30 % len(names)]
            entries.append(LogEntry("", "INFO", "api", f"import of the {who}x table into the shop came back empty"))  # fmt: skip
            bad.append(1)
        else:
            entries.append(LogEntry("", "INFO", "api", f"import of {i} rows done in {i % 7} ms"))
            bad.append(0)
    return entries, np.array(bad)


def test_a_trained_model_knows_a_variant_of_what_it_learned() -> None:
    model = LogModel.train(*_labelled("abcdefgh"))
    entries, bad = _labelled("qrstuv")
    keep, _sure, _new = model.predict(entries)
    assert (keep == bad.astype(bool)).mean() > 0.99
    again = LogModel.from_arrays(model.to_arrays())
    assert (again.predict(entries)[0] == keep).all()
