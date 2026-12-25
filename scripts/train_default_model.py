"""Makes src/loglens/assets/reads_bad.npz, the default model (see loglens.detection.reads_bad).

    python scripts/wording_corpus.py messages.jsonl candidates.txt   # source code of open programs
    bash scripts/server_logs/collect.sh servers.jsonl                # real servers, used and broken
    python scripts/train_default_model.py messages.jsonl servers.jsonl

``scripts/operations.py`` adds phrases about machines and containers, written by hand.

Two tables of words are learned. The first from what programs log, with the level that the
developer gave. The second from what programs throw: most failures are never logged as an error,
but thrown, and there are six times as many of them. Alone it is worse (a thrown message is often
the mistake of the caller), next to the first it finds failures that use none of the usual words.

In the source a message has holes: "could not open %s: %s". On every pass each hole is filled in
again, with words, or with an error text where one belongs, so that no two passes are the same.

It is tested on programs and servers that it never saw: one in six is kept apart, by its name.
Then it learns once more from all of them. The same input gives the same file. It needs a C
compiler, about 5 GB of memory and 20 minutes.
"""

from __future__ import annotations

import ctypes
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import zlib
from errno import errorcode
from pathlib import Path

import numpy as np
from operations import phrases

from loglens.detection.boost import Trees, fit_boost
from loglens.detection.reads_bad import _HOLDER, MOST_WORDS, SECOND, SLOTS, STEM, features, words
from loglens.domain.scoring import has_catastrophe, has_failure

LEVELS = {"debug": 0, "info": 1, "warn": 2, "error": 3, "fatal": 4, "exception": 5}
ANSWER = np.array([0.0, 0.0, 0.6, 1.0, 1.0, 1.0])
FOLDS, ALWAYS = 6, 9  # phrases by hand are in every part
PROGRAM, SERVER, HAND = 0, 1, 2
PASSES = {"said": 5, "thrown": 3}
SEEDS = (1, 2, 3)  # the average of three: with one, the order moved some messages by 0.1
VALUE, ERROR = 0.4, 0.5  # how often a hole is filled in with words, and with an error text

_SPLIT = re.compile("(" + _HOLDER.pattern + ")")
_NUMBER = re.compile(r"%[-+#0-9.*]*(?:l{0,2}|z|h)[dDuixXofFeEgGcpt]$|<(?:num|hex|ip|time|uuid|path)>")  # fmt: skip
_WHY = re.compile(r"(?i)(?:err(?:or)?|reason|cause|because|exception|due to|exc)\W{0,4}$")
_NAMES = ("e", "err", "error", "ex", "exc", "exception", "w", "reason")
_END = re.compile(r"[:=,(-]\s*['\"]?$")


def fold(program: str) -> int:
    return zlib.crc32(program.lower().encode()) % FOLDS if program else ALWAYS


class Data:
    """Every message as numbers of words; -1 is a hole for a value and -2 one for an error text."""

    def __init__(self, paths: list[str]):
        self.words: list[str] = []
        self._number: dict[str, int] = {}
        items, rows, ends = [], [], [0]
        for program, level, message, n in self._read(paths):
            found = self._items(message, ANSWER[LEVELS[level]])
            if sum(x >= 0 for x in found) < 2:
                continue
            items += found
            ends.append(len(items))
            kind = HAND if not program else SERVER if program.startswith("server-") else PROGRAM
            rows.append((LEVELS[level], fold(program), min(n, 3), kind))
        self.item, self.at = np.array(items, np.int32), np.array(ends, np.int64)
        table = np.array(rows, np.int8)
        self.level, self.fold, self.n, self.kind = (table[:, i].copy() for i in range(4))
        self.blob = np.frombuffer("".join(self.words).encode(), np.uint8)
        self.word_at = np.r_[0, np.cumsum([len(w) for w in self.words])].astype(np.int64)
        self.key = self._keys()

    def _keys(self) -> np.ndarray:
        """A number for the words of each message, whatever its holes are."""
        rng, size = np.random.default_rng(0), np.diff(self.at)
        word = rng.integers(1, 2**63, len(self.words), dtype=np.uint64)
        place = rng.integers(1, 2**63, 3_000, dtype=np.uint64) | np.uint64(1)
        real = self.item >= 0
        count = np.cumsum(real)
        nth = np.minimum(count - np.repeat(np.r_[0, count][self.at[:-1]], size), 2_999)
        total = np.r_[np.uint64(0), np.cumsum(np.where(real, word[np.maximum(self.item, 0)], 0).astype(np.uint64) * place[nth], dtype=np.uint64)]  # fmt: skip
        return total[self.at[1:]] - total[self.at[:-1]]

    def merged(self, which: np.ndarray) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
        """Each different message once: one of its rows, how bad those who say it say it is (0 to
        1), and its weight. Learning from every row instead made the model clearly worse."""
        rows = np.flatnonzero(which)
        _keys, first, same = np.unique(self.key[rows], return_index=True, return_inverse=True)
        n = self.n[rows].astype(float)
        often = np.bincount(same, n)
        return rows[first], np.bincount(same, n * ANSWER[self.level[rows]]) / often, np.log2(1 + often)  # fmt: skip

    @staticmethod
    def _read(paths: list[str]):
        for path in paths:
            with open(path, encoding="utf-8") as fh:
                for line in fh:
                    program, level, message, n = json.loads(line)[:4]
                    if level in LEVELS:
                        yield program, level, message, n
        said = [os.strerror(n) for n in errorcode] + [signal.strsignal(s) or "" for s in signal.Signals]  # fmt: skip
        yield from (("", "error", text, 3) for text in said)
        yield from (("", "error" if bad else "info", text, 1) for text, bad in phrases())

    def _word(self, w: str) -> int:
        if (i := self._number.get(w)) is None:
            i = self._number[w] = len(self.words)
            self.words.append(w)
        return i

    def _items(self, message: str, bad: float) -> list[int]:
        parts, out = _SPLIT.split(message[:2_000]), []
        for k, part in enumerate(parts):
            if k % 2 == 0:
                out += [self._word(w) for w in words(part)]
            elif not _NUMBER.match(part):
                before, last = parts[k - 1], not "".join(parts[k + 1 :]).strip(" .'\")]}")
                named = part.lower().strip("{}%$<>:?") in _NAMES or _WHY.search(before)
                ends = bad >= 0.6 and last and (part == "%w" or _END.search(before))
                out.append(-2 if named or ends else -1)
        return out

    def text(self, i: int) -> str:
        return " ".join(self.words[x] for x in self.item[self.at[i] : self.at[i + 1]] if x >= 0)


class Learner:
    """fit_words.c, and what the holes are filled with: only from the programs that it may see."""

    def __init__(self, d: Data, may: np.ndarray):
        self.d, self.may = d, may
        plain = np.flatnonzero(may & (d.level <= 1))
        some = self._of(plain[:: max(1, len(plain) // 200_000)])[0]
        often = np.bincount(some, minlength=len(d.words)) ** 0.5
        self.values = np.random.default_rng(1).choice(len(d.words), 200_000, p=often / often.sum()).astype(np.int32)  # fmt: skip
        thrown = np.flatnonzero(may & (d.level == 5))
        thrown = np.sort(np.random.default_rng(2).choice(thrown, min(400_000, len(thrown)), replace=False))  # fmt: skip
        self.errors, self.error_at = self._of(thrown)

    def _of(self, rows: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        """The words of these messages, and where each of them ends."""
        size = np.diff(self.d.at)[rows]
        first = np.repeat(self.d.at[rows] - np.r_[0, np.cumsum(size)[:-1]], size)
        found = self.d.item[first + np.arange(size.sum())]
        whose = np.repeat(np.arange(len(rows)), size)[found >= 0]
        ends = np.r_[0, np.cumsum(np.bincount(whose, minlength=len(rows)))].astype(np.int64)
        return found[found >= 0].astype(np.int32), ends

    def _fill(self, value: float, error: float) -> tuple:
        n, e = len(self.values) if value else 0, len(self.error_at) - 1 if error else 0
        return _p(self.values), _n(n), _p(self.errors), _p(self.error_at), _n(e), _f(value), _f(error)  # fmt: skip

    def fit(self, which: np.ndarray, passes: int) -> tuple[np.ndarray, float, int]:
        merged = self.d.merged(which)
        fits = [self._fit(*merged, passes, seed) for seed in SEEDS]
        return np.mean([f[0] for f in fits], axis=0), float(np.mean([f[1] for f in fits])), sum(f[2] for f in fits)  # fmt: skip

    def _fit(
        self, rows: np.ndarray, bad_share: np.ndarray, often: np.ndarray, passes: int, seed: int
    ) -> tuple[np.ndarray, float, int]:
        d, rng = self.d, np.random.default_rng(seed)
        theta, speed = np.zeros(SLOTS, np.float32), np.full(SLOTS, 1e-8, np.float32)
        bias, speed_bias, bad = ctypes.c_double(0), ctypes.c_double(1e-8), 0
        y, w = np.zeros(len(d.level)), np.zeros(len(d.level))
        y[rows], w[rows] = bad_share, often
        up, down = (w * y).sum(), (w * (1 - y)).sum()
        w = w * (y / up + (1 - y) / down) * len(rows) / 2
        y, w = y.astype(np.float32), w.astype(np.float32)
        for n in range(passes):
            order = rng.permutation(rows).astype(np.int32)
            bad += _C.fit(
                _p(d.blob), _p(d.word_at), _p(d.item), _p(d.at), _p(y), _p(w), _p(order), _n(len(order)),
                *self._fill(VALUE, ERROR), ctypes.c_uint32(SLOTS), STEM, _f(0.1), _f(1e-7),
                ctypes.c_uint64(seed * 100 + n), _p(theta), _p(speed), ctypes.byref(bias), ctypes.byref(speed_bias),
            )  # fmt: skip
        return theta, bias.value, bad

    def draw(self, rows: np.ndarray, value: float, error: float) -> list[list[str]]:
        d, order = self.d, rows.astype(np.int32)
        out = np.zeros(len(rows) * (MOST_WORDS + 4), np.int32)
        ends = np.zeros(len(rows) + 1, np.int64)
        _C.draw(_p(d.item), _p(d.at), _p(order), _n(len(order)), *self._fill(value, error), ctypes.c_uint64(5), _p(out), _p(ends))  # fmt: skip
        return [[d.words[x] for x in out[a:b]] for a, b in zip(ends, ends[1:], strict=False)]

    def tables(self) -> tuple:
        said = self.may & (self.d.level <= 4)
        thrown = self.may & np.isin(self.d.level, (0, 1, 5))
        return self.fit(said, PASSES["said"]), self.fit(thrown, PASSES["thrown"])


def _p(a: np.ndarray):
    return a.ctypes.data_as(ctypes.c_void_p)


_n, _f = ctypes.c_int64, ctypes.c_double


def _library() -> ctypes.CDLL:
    out = Path(tempfile.mkdtemp()) / "fit_words.so"
    source = Path(__file__).with_name("fit_words.c")
    subprocess.run([os.environ.get("CC", "cc"), "-O3", "-shared", "-fPIC", "-o", str(out), str(source), "-lm"], check=True)  # fmt: skip
    found = ctypes.CDLL(str(out))
    found.fit.restype = found.draw.restype = ctypes.c_int64
    return found


_C = _library()


def table(texts: list[list[str]], first: tuple, second: tuple) -> np.ndarray:
    rows = []
    for t in texts:
        more = features(t, second[0], second[1])
        rows.append(features(t, first[0], first[1]) + [more[i] for i in SECOND])
    return np.array(rows, dtype=np.float32)


def small(theta: np.ndarray) -> tuple[np.ndarray, float]:
    # By the biggest weight: cutting off the few big ones ("failed") cost more than rounding does.
    scale = float(np.abs(theta).max()) / 127
    return np.round(theta / scale).astype(np.int8), scale


def train(d: Data, folds: list[int]) -> dict[str, np.ndarray]:
    """The trees learn from what the words say about programs that these did not see."""
    X, y = [], []
    for out in folds:
        learner = Learner(d, np.isin(d.fold, [ALWAYS, *(f for f in folds if f != out)]))
        tables = learner.tables()
        rows, share, _often = d.merged((d.fold == out) & (d.level <= 4))
        new = ~np.isin(d.key[rows], d.key[learner.may]) & ((share == 0) | (share == 1))
        rows, share = rows[new], share[new]
        if len(rows) > 50_000:
            some = np.random.default_rng(out).choice(len(rows), 50_000, replace=False)
            rows, share = rows[some], share[some]
        X.append(table(learner.draw(rows, 0.0, 0.0), *tables))
        y.append(share == 1)
        print(f"  part {out}: {len(rows):,} messages", flush=True)
    trees = fit_boost(np.vstack(X), np.concatenate(y), trees=100, depth=4, min_lines=40, balance=1.0)  # fmt: skip
    first, second = Learner(d, np.isin(d.fold, [ALWAYS, *folds])).tables()
    print(f"  {first[2] + second[2]:,} examples of failures, with values filled in", flush=True)
    for name in ("threshold", "value"):
        trees[name] = trees[name].astype(np.float32)
    (a, a_scale), (b, b_scale) = small(first[0]), small(second[0])
    return {
        **trees,
        "weights": a, "scale": np.asarray(a_scale), "bias": np.asarray(first[1]),
        "thrown": b, "thrown_scale": np.asarray(b_scale), "thrown_bias": np.asarray(second[1]),
    }  # fmt: skip


def test(d: Data, arrays: dict[str, np.ndarray], out: int) -> None:
    first = (arrays["weights"] * float(arrays["scale"]), float(arrays["bias"]))
    second = (arrays["thrown"] * float(arrays["thrown_scale"]), float(arrays["thrown_bias"]))
    for name, kind in (("programs", PROGRAM), ("real servers", SERVER)):
        rows, share, _often = d.merged((d.fold == out) & (d.kind == kind) & (d.level <= 4))
        new = ~np.isin(d.key[rows], d.key[d.fold != out]) & ((share == 0) | (share == 1))
        rows, share = rows[new], share[new]
        if len(rows) > 60_000:
            some = np.random.default_rng(0).choice(len(rows), 60_000, replace=False)
            rows, share = rows[some], share[some]
        texts, bad = [d.text(i) for i in rows], share == 1
        sure = Trees(arrays).sure(table([t.split() for t in texts], first, second))
        listed = np.array([has_failure(t) or has_catastrophe(t) for t in texts])
        print(f"{len(texts):,} messages of {name} that it never saw, {bad.sum():,} about a problem, {(bad & ~listed).sum():,} of these without a word such as failed:")  # fmt: skip
        for how, said in [("list of words", listed), *((f"model, {at:.0%} sure", sure >= at) for at in (0.5, 0.7, 0.8, 0.85, 0.9))]:  # fmt: skip
            tp = (said & bad).sum()
            hidden = (said & bad & ~listed).sum() / max(1, (bad & ~listed).sum())
            false = (said & ~bad).sum() / (~bad).sum()
            print(f"  {how:18} false of healthy {false:.3f}  precision {tp / max(1, said.sum()):.3f}  recall {tp / bad.sum():.3f}  without such a word {hidden:.3f}")  # fmt: skip


def main() -> None:
    d = Data([a for a in sys.argv[1:] if not a.startswith("--")])
    bad = d.level >= 2
    programs = d.kind == PROGRAM
    print(f"{len(d.level):,} messages, {(bad & programs).sum():,} of failures", flush=True)
    different = len({d.text(i) for i in np.flatnonzero(bad & programs)})
    print(f"{different:,} different failures", flush=True)
    if "--no-test" not in sys.argv:
        test(d, train(d, [f for f in range(FOLDS) if f != 0]), 0)
    arrays = train(d, list(range(FOLDS)))
    path = Path(__file__).parents[1] / "src/loglens/assets/reads_bad.npz"
    np.savez_compressed(path, **arrays)
    print(f"{path}: {path.stat().st_size:,} bytes")


if __name__ == "__main__":
    main()
