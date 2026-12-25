from __future__ import annotations

import math
import re
from collections.abc import Sequence
from functools import lru_cache

import numpy as np

from loglens.detection.synonyms import (
    STOPWORDS,
    SynonymLearner,
    normalize_message,
)
from loglens.detection.templates import shape
from loglens.detection.textvec import TfIdf
from loglens.domain.models import LogEntry

LEVEL_MAP = {
    "EMERGENCY": 1.0,
    "EMERG": 1.0,
    "PANIC": 1.0,
    "ALERT": 0.95,
    "FATAL": 0.95,
    "CRITICAL": 0.9,
    "CRIT": 0.9,
    "ERROR": 0.75,
    "ERR": 0.75,
    "WARN": 0.5,
    "WARNING": 0.5,
    "NOTICE": 0.3,
    "INFO": 0.15,
    "DEBUG": 0.05,
    "TRACE": 0.0,
}
DEFAULT_LEVEL_SCORE = 0.15

ERROR_KEYWORDS = [
    "error",
    "fail",
    "fatal",
    "exception",
    "timeout",
    "refused",
    "denied",
    "crash",
    "panic",
    "killed",
    "oom",
    "unavailable",
    "reset",
    "abort",
    "corrupt",
    "overflow",
    "underflow",
    "deadlock",
    "leak",
    "violation",
    "invalid",
    "missing",
    "unreachable",
]

# Written so that the time grows with the length only, also for thousands of digits in a row.
HTTP_PATTERN = re.compile(
    r"(?:\b(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+\S+\s+"
    r"|\bHTTP(?:/\d\.\d)?\"?\s+"
    r"|\b(?:status|code|response)\s*[=: ]\s*\"?"
    r"|\b(?:failed|error)\s+)"
    r"([1-5]\d{2})\b"
    r"|\b([1-5]\d{2})\s+(?=OK\b|Created\b|Accepted\b|No Content"
    r"|Moved|Found\b|Bad Request|Unauthorized|Forbidden|Not Found"
    r"|Too Many Requests|Internal Server Error|Bad Gateway"
    r"|Service Unavailable|Gateway Time-?out)",
    re.IGNORECASE,
)
NUMBER_PATTERN = re.compile(r"\b(\d+(?:\.\d*)?)\b")
IP_PATTERN = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")
PORT_PATTERN = re.compile(r"(?<!\d):(\d{2,5})(?!\d)")
DURATION_PATTERN = re.compile(r"\b(\d+(?:\.\d*)?)\s*(ms|s|sec|seconds|minutes|min)\b")
MEMORY_PATTERN = re.compile(r"\b(\d+(?:\.\d*)?)\s*(mb|gb|kb|bytes|mib|gib)\b", re.IGNORECASE)
REPEAT_PATTERN = re.compile(r"repeated\s+(\d+)\s+times?", re.IGNORECASE)

N_LOG_FEATURES = 14


def _http_status(msg: str) -> int | None:
    for m in HTTP_PATTERN.finditer(msg):
        g = m.group(1) or m.group(2)
        if g:
            return int(g)
    return None


@lru_cache(maxsize=65_536)
def _same_for_all_digits(low: str) -> tuple[float, bool, float, float, float, bool, float, bool]:  # fmt: skip
    """What a message in small letters tells whatever its digits are (they are 0 here)."""
    normalized = normalize_message(low)
    return (
        sum(1 for kw in ERROR_KEYWORDS if kw in normalized) / len(ERROR_KEYWORDS),
        HTTP_PATTERN.search(low.replace("0", "1")) is not None,
        1.0 if any(x in low for x in ("traceback", "at line", "stack", "caused by")) else 0.0,
        1.0 if IP_PATTERN.search(low) else 0.0,
        1.0 if PORT_PATTERN.search(low) else 0.0,
        DURATION_PATTERN.search(low) is not None,
        1.0 if MEMORY_PATTERN.search(low) else 0.0,
        REPEAT_PATTERN.search(low) is not None,
    )


def extract_features(entry: LogEntry) -> np.ndarray:
    msg = entry.message
    low = msg.lower()
    (
        error_score,
        maybe_http,
        has_stack,
        has_ip,
        has_port,
        durations,
        has_memory,
        repeats,
    ) = (  # fmt: skip
        _same_for_all_digits(shape(low))
    )
    status = _http_status(msg) if maybe_http else None
    http_score = 0.0 if status is None or status < 400 else 0.5 if status < 500 else 1.0
    numbers = NUMBER_PATTERN.findall(low)
    max_number = min(math.log10(1.0 + max(map(float, numbers))) / 9.0, 1.0) if numbers else 0.0
    max_duration = 0.0
    # Zeros of a hex number can look like "0 s", so what is really there counts.
    found = DURATION_PATTERN.findall(low) if durations else []
    if found:
        value, unit = found[-1]
        val = float(value)
        if unit == "ms":
            val /= 1000
        elif unit in ("minutes", "min"):
            val *= 60
        max_duration = min(math.log1p(val) / 10.0, 1.0)
    repeat_match = REPEAT_PATTERN.search(low) if repeats else None
    return np.array(
        [
            LEVEL_MAP.get(entry.level.upper(), DEFAULT_LEVEL_SCORE),
            error_score,
            http_score,
            1.0 if numbers else 0.0,
            max_number,
            min(len(msg) / 200.0, 1.0),
            has_stack,
            has_ip,
            has_port,
            1.0 if found else 0.0,
            max_duration,
            has_memory,
            min(int(repeat_match[1]) / 100.0, 1.0) if repeat_match else 0.0,
            1.0 if entry.service and entry.service.lower() != "unknown" else 0.0,
        ],
        dtype=np.float32,
    )


def _row_normalize(mat: np.ndarray) -> np.ndarray:
    norms = np.linalg.norm(mat, axis=1, keepdims=True)
    norms = np.where(norms == 0, 1, norms)
    return mat / norms


def features_cached(entry) -> np.ndarray:
    f = entry.metadata.get("_features")
    if not isinstance(f, np.ndarray):
        f = extract_features(entry)
        try:
            entry.metadata["_features"] = f
        except (TypeError, AttributeError):
            # Caching is best-effort; a non-dict/immutable metadata just means
            # we recompute next time. Any other error should surface.
            pass
    return f


def combine_blocks(
    text_block: np.ndarray, feature_block: np.ndarray, feature_weight: float
) -> np.ndarray:
    text_n = _row_normalize(text_block)
    feat_n = _row_normalize(feature_block)
    combined = np.hstack([(1.0 - feature_weight) * text_n, feature_weight * feat_n])
    return _row_normalize(combined)


class EmbeddingEngine:
    def __init__(
        self, tfidf_features: int = 256, feature_weight: float = 0.4, use_synonym_cache: bool = True
    ):
        self.tfidf_features = tfidf_features
        self.feature_weight = feature_weight
        self.use_synonym_cache = use_synonym_cache
        self.vectorizer: TfIdf | None = None
        self.fitted = False
        self._learner: SynonymLearner | None = None

    def fit(self, entries: list[LogEntry]) -> EmbeddingEngine:
        raw_messages = [e.message for e in entries]

        if self._learner is None:
            self._learner = SynonymLearner(use_cache=self.use_synonym_cache)
            self._learner.fit(raw_messages)

        synonyms = self._learner.get_all_synonyms()
        normalized = [normalize_message(m, synonyms) for m in raw_messages]

        self.vectorizer = self._vectorizer(normalized, None)
        self.fitted = True
        return self

    def fit_templates(self, entries: Sequence[LogEntry], registry) -> EmbeddingEngine:
        """Like :meth:`fit`, from one message per template and how often it occurred.

        A log of a million lines usually has a few hundred templates, so this does a
        few hundred units of work instead of a million. What varies inside a template
        (ids, numbers) never helped to compare messages.
        """
        messages = [entries[i].message for i in registry.representative_indices()]
        counts = registry.counts
        if self._learner is None:
            self._learner = SynonymLearner(use_cache=self.use_synonym_cache)
            self._learner.fit(messages, counts)
        synonyms = self._learner.get_all_synonyms()
        normalized = [normalize_message(m, synonyms) for m in messages]
        self.vectorizer = self._vectorizer(normalized, counts)
        self.fitted = True
        return self

    def _vectorizer(self, texts: list[str], counts: Sequence[int] | None) -> TfIdf | None:
        # Messages without a word of 2+ letters or digits ("---", a file of one repeated
        # symbol) are compared by their characters, and when there are none either, the
        # structural features alone score the lines.
        for choice in (
            TfIdf(self.tfidf_features, min_df=2, stop_words=STOPWORDS),
            TfIdf(self.tfidf_features, chars=True),
        ):
            try:
                return choice.fit(texts, counts)
            except ValueError:
                continue
        return None

    def _get_normalized(self, entries: list[LogEntry]) -> list[str]:
        synonyms = self._learner.get_all_synonyms() if self._learner else None
        return [normalize_message(e.message, synonyms) for e in entries]

    def _embed_chunk(self, entries: list[LogEntry]) -> np.ndarray:
        normalized = self._get_normalized(entries)
        if self.vectorizer is None:
            tfidf = np.zeros((len(entries), 1), dtype=np.float32)
        else:
            tfidf = self.vectorizer.transform(normalized)
        feats = np.array([features_cached(e) for e in entries], dtype=np.float32)
        return combine_blocks(tfidf, feats, self.feature_weight)

    def embed(self, entries: list[LogEntry], chunk_size: int = 50_000, progress=None) -> np.ndarray:
        if not entries:
            return np.zeros((0, N_LOG_FEATURES), dtype=np.float32)
        if not self.fitted:
            self.fit(entries)

        n = len(entries)
        if n <= chunk_size:
            v = self._embed_chunk(entries)
            if progress:
                progress(n, n)
            return v

        parts = []
        for start in range(0, n, chunk_size):
            parts.append(self._embed_chunk(entries[start : start + chunk_size]))
            if progress:
                progress(min(start + chunk_size, n), n)
        return np.vstack(parts)

    def embed_group_templates(self, entries: list[LogEntry], registry) -> np.ndarray:
        if not entries:
            return np.zeros((0, N_LOG_FEATURES), dtype=np.float32)
        if not self.fitted:
            self.fit(entries)
        reps = [entries[i] for i in registry.representative_indices()]
        return self.embed(reps)  # (n_groups, dim)

    def embed_templates(self, entries: list[LogEntry], registry) -> np.ndarray:
        if not entries:
            return np.zeros((0, N_LOG_FEATURES), dtype=np.float32)
        group_vecs = self.embed_group_templates(entries, registry)
        out = np.empty((len(entries), group_vecs.shape[1]), dtype=np.float32)
        for gi, g in enumerate(registry.groups):
            out[g.indices] = group_vecs[gi]
        return out
