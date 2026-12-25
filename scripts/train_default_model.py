"""Makes src/loglens/assets/reads_bad.npz, the default model (see loglens.detection.reads_bad).

    python scripts/wording_corpus.py messages.jsonl candidates.txt   # source code of open programs
    bash scripts/server_logs/collect.sh servers.jsonl                # real servers, used and broken
    python scripts/train_default_model.py messages.jsonl servers.jsonl

``scripts/operations.py`` adds phrases about machines and containers, written by hand.

It is tested on programs and servers that it never saw: one in six is kept apart, by its name.
Then it learns once more from all of them. The same input gives the same file. It needs about
4 GB of memory and 15 minutes.

What programs throw (level "exception") is not used: thrown messages describe the caller's
mistake, are often caught, and made the model worse on real logs when they were part of it.
"""

from __future__ import annotations

import json
import os
import signal
import sys
import zlib
from errno import errorcode
from pathlib import Path

import numpy as np
from operations import phrases

from loglens.detection.boost import Trees, fit_boost
from loglens.detection.reads_bad import SLOTS, features, slots, words
from loglens.domain.scoring import has_catastrophe, has_failure

ANSWER = {"debug": 0.0, "info": 0.0, "warn": 0.6, "error": 1.0, "fatal": 1.0}
FOLDS = 6
ALWAYS, SERVER = -1, 1  # phrases by hand are in every part


def fold(program: str) -> int:
    return zlib.crc32(program.lower().encode()) % FOLDS


class Data:
    """Different messages, and who said each of them with which level."""

    def __init__(self, paths: list[str]):
        self.texts: list[str] = []
        self.index: dict[str, int] = {}
        votes: list[tuple[int, int, float, int, int]] = []
        for path in paths:
            with open(path, encoding="utf-8") as fh:
                for line in fh:
                    program, level, message, n = json.loads(line)
                    if level in ANSWER and (i := self.number(message)) is not None:
                        kind = SERVER if program.startswith("server-") else 0
                        votes.append((i, fold(program), ANSWER[level], min(n, 3), kind))
        said = [os.strerror(n) for n in errorcode] + [signal.strsignal(s) or "" for s in signal.Signals]  # fmt: skip
        hand = [(t, 1.0, 9) for t in said] + [(t, float(bad), 1) for t, bad in phrases()]
        for text, bad, n in hand:
            if (i := self.number(text)) is not None:
                votes.append((i, ALWAYS, bad, n, 0))
        table = np.array(votes, dtype=np.float64)
        self.text, self.fold = table[:, 0].astype(np.int32), table[:, 1].astype(np.int8)
        self.bad, self.n, self.kind = table[:, 2], table[:, 3], table[:, 4].astype(np.int8)
        self._slots()

    def number(self, message: str) -> int | None:
        if len(found := words(message)) < 2:
            return None
        key = " ".join(found)
        if (i := self.index.get(key)) is None:
            i = self.index[key] = len(self.texts)
            self.texts.append(key)
        return i

    def _slots(self) -> None:
        self.start = np.zeros(len(self.texts) + 1, np.int64)
        parts, part = [], []
        for i, text in enumerate(self.texts):
            found = slots(text.split())
            part += found
            self.start[i + 1] = self.start[i] + len(found)
            if len(part) > 1_000_000:
                parts.append(np.array(part, np.int32))
                part = []
        self.slot = np.concatenate([*parts, np.array(part, np.int32)])
        self.scale = (1 / np.sqrt(np.maximum(1, np.diff(self.start)))).astype(np.float32)

    def answers(self, which: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        """For each message: how bad these voters say it is (0 to 1), and how many voted."""
        size = len(self.texts)
        n = np.bincount(self.text[which], self.n[which], size)
        bad = np.bincount(self.text[which], (self.n * self.bad)[which], size)
        return np.divide(bad, n, out=np.zeros(size), where=n > 0), np.log2(1 + n)


def fit_words(d: Data, y: np.ndarray, w: np.ndarray, rounds: int) -> tuple[np.ndarray, float]:
    """The average of three: with one, the order of the messages moved some of them by 0.1."""
    fits = [_fit(d, y, w, rounds, seed) for seed in (1, 2, 3)]
    return np.mean([f[0] for f in fits], axis=0), float(np.mean([f[1] for f in fits]))


def _fit(d: Data, y: np.ndarray, w: np.ndarray, rounds: int, seed: int) -> tuple[np.ndarray, float]:
    """Logistic regression over words, beginnings and pairs, in batches (Adagrad)."""
    rng = np.random.default_rng(seed)
    theta, bias, speed, speed_bias = np.zeros(SLOTS), 0.0, np.full(SLOTS, 1e-8), 1e-8
    use = np.flatnonzero(w > 0)
    up, down = 0.5 / (w[use] * y[use]).sum(), 0.5 / (w[use] * (1 - y[use])).sum()
    for _ in range(rounds):
        for part in np.array_split(rng.permutation(use), max(1, len(use) // 40_000)):
            part.sort()
            size = d.start[part + 1] - d.start[part]
            row = np.repeat(np.arange(len(part)), size)
            first = np.repeat(d.start[part] - np.r_[0, np.cumsum(size)[:-1]], size)
            col, scale = d.slot[first + np.arange(size.sum())], d.scale[part]
            z = np.bincount(row, theta[col], len(part)) * scale + bias
            p = 1 / (1 + np.exp(-np.clip(z, -30, 30)))
            slope = w[part] * (down * (1 - y[part]) * p - up * y[part] * (1 - p))
            slope *= len(use) / len(part)
            g = np.bincount(col, (slope * scale)[row], SLOTS)
            g += 1e-6 * theta * (g != 0)
            speed += g * g
            theta -= 0.3 * g / np.sqrt(speed)
            speed_bias += slope.sum() ** 2
            bias -= 0.3 * slope.sum() / np.sqrt(speed_bias)
    return theta, float(bias)


def table(texts: list[str], theta: np.ndarray, bias: float) -> np.ndarray:
    return np.array([features(t.split(), theta, bias) for t in texts], dtype=np.float32)


def train(d: Data, folds: list[int]) -> dict[str, np.ndarray]:
    """The trees learn from what the words say about programs that these did not see."""
    X, y, w = [], [], []
    for out in folds:
        others = np.isin(d.fold, [ALWAYS, *(f for f in folds if f != out)])
        theta, bias = fit_words(d, *d.answers(others), 5)
        answer, weight = d.answers(d.fold == out)
        rows = np.flatnonzero((weight > 0) & ((answer == 0) | (answer == 1)))
        if len(rows) > 60_000:
            rows = np.random.default_rng(out).choice(rows, 60_000, replace=False)
        X.append(table([d.texts[i] for i in rows], theta, bias))
        y.append(answer[rows] == 1)
        w.append(weight[rows])
        print(f"  part {out}: {len(rows):,} messages", flush=True)
    trees = fit_boost(np.vstack(X), np.concatenate(y), weight=np.concatenate(w), trees=100, depth=4, min_lines=40, balance=1.0)  # fmt: skip
    theta, bias = fit_words(d, *d.answers(np.isin(d.fold, [ALWAYS, *folds])), 7)
    scale = float(np.quantile(np.abs(theta[theta != 0]), 0.9999)) / 127
    for name in ("threshold", "value"):
        trees[name] = trees[name].astype(np.float32)
    small = np.clip(np.round(theta / scale), -127, 127).astype(np.int8)
    return {**trees, "weights": small, "scale": np.asarray(scale), "bias": np.asarray(bias)}


def test(d: Data, arrays: dict[str, np.ndarray], out: int) -> None:
    learned = np.zeros(len(d.texts), bool)
    learned[d.text[d.fold != out]] = True
    weights = arrays["weights"] * float(arrays["scale"])
    for name, kind in (("programs", 0), ("real servers", SERVER)):
        answer, weight = d.answers((d.fold == out) & (d.kind == kind))
        rows = np.flatnonzero((weight > 0) & ~learned & ((answer == 0) | (answer == 1)))
        texts, bad = [d.texts[i] for i in rows], answer[rows] == 1
        sure = Trees(arrays).sure(table(texts, weights, float(arrays["bias"])))
        listed = np.array([has_failure(t) or has_catastrophe(t) for t in texts])
        print(
            f"{len(texts):,} messages of {name} that it never saw, {bad.sum():,} about a problem:"
        )
        for how, said in [("list of words", listed), *((f"model, {at:.0%} sure", sure >= at) for at in (0.5, 0.7, 0.8, 0.9))]:  # fmt: skip
            tp = (said & bad).sum()
            print(
                f"  {how:18} precision {tp / max(1, said.sum()):.3f}  recall {tp / bad.sum():.3f}"
            )


def main() -> None:
    d = Data([a for a in sys.argv[1:] if not a.startswith("--")])
    print(f"{len(d.texts):,} different messages, {len(d.text):,} times said", flush=True)
    if "--no-test" not in sys.argv:
        test(d, train(d, [f for f in range(FOLDS) if f != 0]), 0)
    arrays = train(d, list(range(FOLDS)))
    path = Path(__file__).parents[1] / "src/loglens/assets/reads_bad.npz"
    np.savez_compressed(path, **arrays)
    print(f"{path}: {path.stat().st_size:,} bytes")


if __name__ == "__main__":
    main()
