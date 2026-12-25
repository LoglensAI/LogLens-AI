"""Makes src/loglens/assets/reads_bad.npz, the default model (see loglens.detection.reads_bad).

    python scripts/wording_corpus.py messages.jsonl      # reads the source code of open programs
    (and scripts/operations.py, phrases about machines and containers, written by hand)
    python scripts/train_default_model.py messages.jsonl

It is tested on programs that it never saw: one in six is kept apart, by its name. Then it learns
once more from all of them. The same input gives the same file.
"""

from __future__ import annotations

import json
import os
import signal
import sys
import zlib
from collections import Counter, defaultdict
from errno import errorcode
from pathlib import Path

import numpy as np
from operations import phrases

from loglens.detection.boost import Trees, fit_boost
from loglens.detection.reads_bad import SLOTS, features, slots, words
from loglens.domain.scoring import has_catastrophe, has_failure

ANSWER = {"debug": 0.0, "info": 0.0, "warn": 0.6, "error": 1.0, "fatal": 1.0, "exception": 1.0}
ALWAYS = ("system", "operations")  # not programs: these are in every part
COUNTS = {"exception": 0.25}  # what is thrown is often caught, and there are many of them
FOLDS = 6
OPERATIONS = 1


def fold(program: str) -> int:
    return zlib.crc32(program.encode()) % FOLDS


def load(path: str) -> dict[str, dict[str, Counter]]:
    """words of a message -> program -> how often with which level"""
    out: dict[str, dict[str, Counter]] = defaultdict(lambda: defaultdict(Counter))
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            program, level, message, _n = json.loads(line)
            if len(found := words(message)) > 1:
                out[" ".join(found)][program][level] += 1
    for text in [os.strerror(n) for n in errorcode] + [signal.strsignal(s) or "" for s in signal.Signals]:  # fmt: skip
        if len(found := words(text)) > 1:
            out[" ".join(found)]["system"]["fatal"] += 9
    for text, bad in phrases():
        if len(found := words(text)) > 1:
            out[" ".join(found)]["operations"]["fatal" if bad else "info"] += OPERATIONS
    return out


def rows(data: dict, wanted) -> tuple[list[str], np.ndarray, np.ndarray]:
    texts, answers, weights = [], [], []
    for text, by in sorted(data.items()):
        votes: Counter = Counter()
        for program, levels in by.items():
            if program in ALWAYS or wanted(fold(program)):
                for level, n in levels.items():
                    votes[level] += min(n, 9 if program in ALWAYS else 3) * COUNTS.get(level, 1)
        if total := sum(votes.values()):
            texts.append(text)
            answers.append(sum(ANSWER[v] * n for v, n in votes.items()) / total)
            weights.append(np.log2(1 + total))
    return texts, np.array(answers), np.array(weights)


def fit_words(texts: list[str], y: np.ndarray, w: np.ndarray) -> tuple[np.ndarray, float]:
    """Logistic regression over words and pairs of words."""
    found = [slots(t.split()) for t in texts]
    row = np.repeat(np.arange(len(found)), [len(f) for f in found])
    col = np.fromiter((s for f in found for s in f), np.int64, len(row))
    theta, bias, speed, speed_bias = np.zeros(SLOTS), 0.0, np.full(SLOTS, 1e-8), 1e-8
    scale = 1 / np.sqrt(np.bincount(row, minlength=len(found)))
    up, down = 0.5 / (w * y).sum(), 0.5 / (w * (1 - y)).sum()
    for _ in range(300):
        p = 1 / (1 + np.exp(-np.clip(np.bincount(row, theta[col], len(found)) * scale + bias, -30, 30)))  # fmt: skip
        slope = w * (down * (1 - y) * p - up * y * (1 - p))
        g = np.bincount(col, (slope * scale)[row], SLOTS) + 1e-5 * theta
        speed += g * g
        theta -= 0.3 * g / np.sqrt(speed)
        speed_bias += slope.sum() ** 2
        bias -= 0.3 * slope.sum() / np.sqrt(speed_bias)
    return theta, float(bias)


def table(texts: list[str], theta: np.ndarray, bias: float) -> np.ndarray:
    return np.array([features(t.split(), theta, bias) for t in texts], dtype=np.float32)


def train(data: dict, folds: list[int]) -> dict[str, np.ndarray]:
    """The trees learn from what the words say about programs that these did not see."""
    X, y, w = [], [], []
    for out in folds:
        theta, bias = fit_words(*rows(data, lambda f, out=out: f in folds and f != out))
        texts, answers, weights = rows(data, lambda f, out=out: f == out)
        sure = (answers == 0) | (answers == 1)
        X.append(table(texts, theta, bias)[sure])
        y.append(answers[sure] == 1)
        w.append(weights[sure])
        print(f"  part {out}: {len(texts):,} messages", flush=True)
    trees = fit_boost(np.vstack(X), np.concatenate(y), weight=np.concatenate(w), trees=80, depth=4, min_lines=30, balance=1.0)  # fmt: skip
    theta, bias = fit_words(*rows(data, lambda f: f in folds))
    scale = float(np.abs(theta).max()) / 127
    for name in ("threshold", "value"):
        trees[name] = trees[name].astype(np.float32)
    return {**trees, "weights": np.round(theta / scale).astype(np.int8), "scale": np.asarray(scale), "bias": np.asarray(bias)}  # fmt: skip


def test(data: dict, arrays: dict[str, np.ndarray], out: int) -> None:
    seen = {t for t, by in data.items() if any(fold(p) != out or p in ALWAYS for p in by)}
    texts, y, _w = rows({t: v for t, v in data.items() if t not in seen}, lambda f: f == out)
    keep = [
        i for i, t in enumerate(texts)
        if y[i] in (0, 1) and set().union(*data[t].values()) != {"exception"}
    ]  # fmt: skip
    texts, bad = [texts[i] for i in keep], y[keep] == 1
    weights = arrays["weights"] * float(arrays["scale"])
    sure = Trees(arrays).sure(table(texts, weights, float(arrays["bias"])))
    listed = np.array([has_failure(t) or has_catastrophe(t) for t in texts])
    print(f"{len(texts):,} messages of programs that it never saw:")
    for name, said in [("list of words", listed), *((f"model, {at:.0%} sure", sure >= at) for at in (0.5, 0.7, 0.8, 0.9))]:  # fmt: skip
        tp = (said & bad).sum()
        print(f"  {name:18} precision {tp / said.sum():.3f}  recall {tp / bad.sum():.3f}")


def main() -> None:
    data = load(sys.argv[1])
    print(f"{len(data):,} different messages")
    if "--no-test" not in sys.argv:
        test(data, train(data, [f for f in range(FOLDS) if f != 0]), 0)
    arrays = train(data, list(range(FOLDS)))
    path = Path(__file__).parents[1] / "src/loglens/assets/reads_bad.npz"
    np.savez_compressed(path, **arrays)
    print(f"{path}: {path.stat().st_size:,} bytes")


if __name__ == "__main__":
    main()
