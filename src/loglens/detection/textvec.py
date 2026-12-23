"""TF-IDF for short log messages, in NumPy.

The same numbers as scikit-learn's ``TfidfVectorizer`` with ``sublinear_tf=True``. Having it
here saves 165 MB of packages (scikit-learn and SciPy) that every install used to carry.
"""

from __future__ import annotations

import re
import unicodedata
from collections import Counter
from collections.abc import Callable, Iterable, Sequence

import numpy as np

_WORDS = re.compile(r"(?u)\b[a-zA-Z0-9_]{2,}\b")
_SPACES = re.compile(r"\s\s+")


def _plain(text: str) -> str:
    """Lower case without accents."""
    text = text.lower()
    if text.isascii():
        return text
    return "".join(c for c in unicodedata.normalize("NFKD", text) if not unicodedata.combining(c))


class TfIdf:
    """Terms are words and pairs of words, or (``chars=True``) pieces of 1 to 3 characters."""

    def __init__(
        self,
        max_features: int,
        *,
        min_df: int = 1,
        stop_words: Iterable[str] = (),
        pairs: bool = True,
        chars: bool = False,
    ):
        self.max_features, self.min_df = max_features, min_df
        self.stop_words, self.pairs, self.chars = frozenset(stop_words), pairs, chars
        self.vocabulary: dict[str, int] = {}
        self.idf = np.zeros(0)

    def terms(self, text: str) -> list[str]:
        if self.chars:
            return _pieces(text)
        words = [w for w in _WORDS.findall(_plain(text)) if w not in self.stop_words]
        if not self.pairs:
            return words
        return words + [f"{a} {b}" for a, b in zip(words, words[1:], strict=False)]

    def fit(self, texts: Sequence[str], counts: Sequence[int] | None = None) -> TfIdf:
        """Learn the terms. ``counts[i]`` says how often text i occurred (default: once)."""
        seen_in: dict[str, int] = {}
        total: dict[str, int] = {}
        n_texts = 0
        for text, times in zip(texts, counts or [1] * len(texts), strict=True):
            n_texts += times
            for term, n in Counter(self.terms(text)).items():
                seen_in[term] = seen_in.get(term, 0) + times
                total[term] = total.get(term, 0) + times * n
        min_df = self.min_df if n_texts >= 10 else 1
        kept = [t for t, n in seen_in.items() if n >= min_df]
        if not kept:
            raise ValueError("no terms in these texts")
        kept.sort(key=lambda t: (-total[t], t))
        kept = sorted(kept[: self.max_features])
        self.vocabulary = {t: i for i, t in enumerate(kept)}
        self.idf = np.array([np.log((1 + n_texts) / (1 + seen_in[t])) + 1 for t in kept])
        return self

    def transform(self, texts: Sequence[str]) -> np.ndarray:
        """One row per text, of length 1 (or 0 when it has none of the terms)."""
        out = np.zeros((len(texts), len(self.vocabulary)), dtype=np.float64)
        find: Callable[[str], int | None] = self.vocabulary.get
        done: dict[str, int] = {}
        for i, text in enumerate(texts):
            first = done.setdefault(text, i)
            if first != i:
                out[i] = out[first]
                continue
            for term, n in Counter(self.terms(text)).items():
                at = find(term)
                if at is not None:
                    out[i, at] = n
        used = out > 0
        out[used] = np.log(out[used]) + 1.0
        out *= self.idf
        return unit_rows(out).astype(np.float32)


def _pieces(text: str) -> list[str]:
    out = []
    for word in _SPACES.sub(" ", text.lower()).split():
        word = f" {word} "
        for n in range(1, 4):
            out.append(word[:n])
            offset = 0
            while offset + n < len(word):
                offset += 1
                out.append(word[offset : offset + n])
            if offset == 0:  # a short word counts once
                break
    return out


def unit_rows(rows: np.ndarray) -> np.ndarray:
    """Scale every row to length 1; rows of zeros stay as they are."""
    length = np.sqrt(np.einsum("ij,ij->i", rows, rows))
    length[length == 0] = 1.0
    return rows / length[:, None]
