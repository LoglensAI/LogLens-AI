"""The model that is part of the package: what a problem reads like."""

from __future__ import annotations

import time
from importlib.resources import files

import numpy as np
import pytest

from loglens.detection.reads_bad import ReadsBad, default, reads_bad
from loglens.domain.scoring import needs_a_hand


@pytest.mark.parametrize("bad, good", [
    ("could not connect to the database", "connected to the database"),
    ("worker is not responding", "worker is responding"),
    ("liveness probe failed", "liveness probe succeeded"),
    ("invalid certificate, closing the connection", "certificate loaded from the store"),
    ("cannot allocate memory for the buffer", "allocated the buffer"),
    ("unexpected end of file while reading the header", "finished reading the header"),
])  # fmt: skip
def test_a_problem_reads_worse_than_the_same_without_one(bad: str, good: str) -> None:
    assert reads_bad(bad) > reads_bad(good) + 0.2 and reads_bad(good) < 0.5


def test_it_is_plain_numbers_and_no_pickle() -> None:
    asset = files("loglens") / "assets" / "reads_bad.npz"
    blob = asset.read_bytes()
    assert len(blob) < 900_000
    with asset.open("rb") as f, np.load(f, allow_pickle=False) as arrays:
        assert arrays.files and all(arrays[k].dtype != object for k in arrays.files)


def test_the_same_answer_alone_and_with_others() -> None:
    texts = ["disk failure on node <num>", "user logged in", "worker " * 900]
    together = default().sure(texts)
    assert isinstance(default(), ReadsBad)
    assert np.allclose(together, [reads_bad(t) for t in texts], atol=1e-6)
    assert ((together >= 0) & (together <= 1)).all()


def test_it_is_fast_enough_for_every_kind_of_line() -> None:
    texts = [f"worker {chr(97 + i % 26)}{chr(97 + i // 26)} lost its lease" for i in range(600)]
    start = time.perf_counter()
    for t in texts:
        reads_bad(t)
    assert time.perf_counter() - start < 2


def test_what_somebody_has_to_do_something_about() -> None:
    assert needs_a_hand("write failed: no space left on device")
    assert not needs_a_hand("user logged in")
