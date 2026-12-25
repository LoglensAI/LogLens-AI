"""How much does a message read like a problem? The default model that comes with LogLens.

Many logs carry no level, and many failures are told in lines marked as information ("out of
MTT entries", "could not send mail"). A list of words such as "error" misses these. This model
learned from 400,000 messages in the source code of 120 open-source programs, where developers
said with the level of each message (or by throwing it) whether it is about a problem.

It has two layers: weights for words and pairs of words, and small decision trees over the
strongest phrase, the weakest one and the average. It holds numbers only, no text and no code.
``scripts/train_default_model.py`` makes it again.
"""

from __future__ import annotations

import re
import zlib
from collections.abc import Sequence
from functools import lru_cache
from importlib.resources import files

import numpy as np

from loglens.detection.boost import Trees
from loglens.domain.scoring import has_catastrophe, has_failure

SLOTS = 1 << 16
MOST_WORDS = 40
FEATURES = 9
_HOLDER = re.compile(r"\$?\{[^{}]*\}|%[-+#0-9.*]*[a-zA-Z]|<\w+>")
_HUMP = re.compile(r"(?<=[a-z])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_WORD = re.compile(r"[a-z]{2,}")


def words(message: str) -> list[str]:
    """The words of a message, without what is filled in: outOfMemory is three words."""
    text = _HUMP.sub(" ", _HOLDER.sub(" ", message[:2_000]))
    return _WORD.findall(text.lower().replace("n't", " not").replace("_", " "))[:MOST_WORDS]


def slot(text: str) -> int:
    return zlib.crc32(text.encode()) % SLOTS


def slots(found: Sequence[str]) -> list[int]:
    pairs = {f"{a} {b}" for a, b in zip(found, found[1:], strict=False)}
    return sorted({slot(x) for x in {*found, *pairs}})


def features(found: Sequence[str], weights: np.ndarray, bias: float) -> list[float]:
    """What the second layer looks at, from the words of one message."""
    one = [float(weights[slot(w)]) for w in found]
    two = [float(weights[slot(f"{a} {b}")]) for a, b in zip(found, found[1:], strict=False)]
    phrases = sorted((two[i] + one[i] + one[i + 1] for i in range(len(two))), reverse=True)
    phrases = phrases or [one[0] if one else 0.0]
    total = sum(dict(zip(found, one, strict=True)).values())
    total += sum(dict(zip(zip(found, found[1:], strict=False), two, strict=True)).values())
    n, text = max(1, len(set(found)) + len(two)), " ".join(found)
    return [
        total / n**0.5 + bias, phrases[0], phrases[1] if len(phrases) > 1 else 0.0, phrases[-1],
        total / n, len(found), has_failure(text), has_catastrophe(text), max(one, default=0.0),
    ]  # fmt: skip


class ReadsBad:
    def __init__(self, arrays: dict[str, np.ndarray]):
        self.weights = arrays["weights"].astype(np.float32) * float(arrays["scale"])
        self.bias = float(arrays["bias"])
        own = ("weights", "scale", "bias")
        self.trees = Trees({k: v for k, v in arrays.items() if k not in own})

    def sure(self, messages: Sequence[str]) -> np.ndarray:
        """From 0 (all is well) to 1 (a problem) for each message."""
        if not messages:
            return np.zeros(0)
        rows = [features(words(m), self.weights, self.bias) for m in messages]
        return self.trees.sure(np.array(rows, dtype=np.float32).reshape(-1, FEATURES))


@lru_cache(maxsize=1)
def default() -> ReadsBad:
    with (files("loglens") / "assets" / "reads_bad.npz").open("rb") as fh:
        with np.load(fh, allow_pickle=False) as z:
            return ReadsBad({k: z[k] for k in z.files})


@lru_cache(maxsize=65_536)
def reads_bad(template: str) -> float:
    """How sure the default model is that a message is about a problem. Give it the template."""
    found = words(template)
    if len(found) < 2:  # one word says too little
        return 0.0
    model = default()
    row = np.array(features(found, model.weights, model.bias), dtype=np.float32)
    return model.trees.one(row.tolist())
