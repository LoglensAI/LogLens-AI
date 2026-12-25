"""Knows a variant of a message when it comes: "error loading /home/a" after "error loading /home/b".

What was learned about one, from labels or from an answer of a person, then holds for both.
"""

from __future__ import annotations

import zlib
from collections.abc import Mapping

import numpy as np

from loglens.detection.reads_bad import words
from loglens.domain.scoring import needs_a_hand

MOST_KINDS = 20_000
ALIKE = 0.65  # share of common words that makes a message a variant of another one


class Kinds:
    """The kinds of lines that a model learned from, to know a variant of one when it comes:
    "error loading /home/a" after "error loading /home/b"."""

    def __init__(self, starts: np.ndarray, words: np.ndarray, bad: np.ndarray, hand: np.ndarray):
        # The words of kind i are words[starts[i]:starts[i + 1]].
        self.starts, self.words, self.bad, self.hand = starts, words, bad, hand
        self._sizes = np.diff(starts)
        self._places: dict[int, np.ndarray] | None = None
        self._known: dict[str, bool | None] = {}

    @staticmethod
    def _of(template: str) -> list[int]:
        return sorted({zlib.crc32(w.encode()) for w in words(template)})

    @classmethod
    def learn(cls, share: Mapping[str, float]) -> Kinds:
        """``share``: how much of each kind is a problem. The most frequent kinds first."""
        found: list[list[int]] = []
        bad, hand = [], []
        for template, of in share.items():
            has = cls._of(template)
            if len(has) >= 3 and len(found) < MOST_KINDS:
                found.append(has)
                bad.append(of >= 0.5)
                hand.append(needs_a_hand(template))
        return cls(
            np.cumsum([0, *map(len, found)], dtype=np.int64),
            np.array([w for has in found for w in has], dtype=np.uint32),
            np.array(bad, dtype=bool), np.array(hand, dtype=bool),
        )  # fmt: skip

    def like(self, template: str) -> bool | None:
        """What the most similar kind was: a problem or not. None: nothing is similar."""
        if template in self._known:
            return self._known[template]
        if self._places is None and len(self.words):
            order = np.argsort(self.words, kind="stable")
            of = np.repeat(np.arange(len(self._sizes)), self._sizes)[order]
            each, at = np.unique(self.words[order], return_index=True)
            self._places = dict(zip(each.tolist(), np.split(of, at[1:]), strict=True))
        if not len(self.words):
            return None
        has, answer = self._of(template), None
        places = self._places or {}
        hits = [places[w] for w in has if w in places] if len(has) >= 3 else []
        if hits:
            common = np.bincount(np.concatenate(hits), minlength=len(self._sizes))
            alike = 2 * common / (self._sizes + len(has))
            best = int(alike.argmax())
            # A full disk is no variant of a missing file, however similar the rest is.
            if alike[best] >= ALIKE and (self.hand[best] or not needs_a_hand(template)):
                answer = bool(self.bad[best])
        if len(self._known) > 100_000:
            self._known.clear()
        self._known[template] = answer
        return answer
