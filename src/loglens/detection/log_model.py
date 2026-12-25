"""A model that learns from your labelled logs what a problem is.

It has two layers. The first weighs the words of a line, so it knows "ciod: Error loading" from
"ciod: generated 128 core files". The second is a set of small decision trees over that weight,
the score of the detector that needs no training, the level, and a few plain facts such as
numbers and durations. When the lines carry ids of sessions (a request, a block, a job) and the
labels are about whole sessions, the trees judge sessions by their steps instead.

A score is only worth something on data that the model did not see. Lines that follow each
other are almost the same, so a random split would show the model its own answers. LogLens
trains on the first part of the log and tests on what came later, as in real use.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
import zlib
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass, field
from typing import Any

import numpy as np

from loglens._version import __version__
from loglens.detection.benchmark import Metrics, build_feature_matrix, score_prf1
from loglens.detection.boost import Trees, fit_boost
from loglens.detection.kinds import Kinds
from loglens.detection.run import RunConfig, run
from loglens.detection.sequence import session_of
from loglens.detection.shown import is_shown
from loglens.detection.taught import family_of
from loglens.detection.templates import template_key
from loglens.domain.models import LogEntry
from loglens.domain.scoring import needs_a_hand, threshold_for
from loglens.domain.severity import get_severity

SLOTS = 1 << 13  # places for words
_WORD = re.compile(r"[a-z_][a-z0-9_]+|<\w+>")
STEPS = 200  # steps of sessions that are told apart
FAMILY = 2  # so many harmless kinds of one family that look like problems: the next is harmless too


@dataclass
class ModelInfo:
    """What a person needs to know before using a model."""

    kind: str = "lines"  # or "sessions"
    trained: float = 0.0
    lines: int = 0
    problems: int = 0  # labelled lines, or sessions
    of: int = 0
    data: str = ""  # hash of what it learned from
    version: str = __version__
    threshold: float = 0.5
    tested_on: str = ""
    precision: float | None = None
    recall: float | None = None
    f1: float | None = None
    test: dict[str, Any] = field(default_factory=dict)  # the same with the counts
    before: float | None = None  # F1 of the detector without training, on the same lines
    note: str = ""
    before_test: dict[str, Any] = field(default_factory=dict)  # as `test`, without training
    new_kinds: bool = True  # lines, or sessions, of kinds it never saw are left to the detector
    with_detector: bool = False  # only models of earlier versions: what the detector finds counts
    known: list[int] = field(default_factory=list, repr=False)  # kinds of lines it has seen
    lines_seen: list[int] = field(default_factory=list, repr=False)  # some of the lines themselves


def _shape(templates: Iterable[str]) -> int:
    """Which kinds of lines a session is made of, however often and in whatever order."""
    return zlib.crc32("\n".join(sorted(set(templates))).encode())


def some_lines(entries: Sequence[LogEntry]) -> dict[int, int]:
    """Place and fingerprint of about every 50th line, the same ones wherever they come again."""
    marks = ((i, zlib.crc32((e.raw or e.message or "").encode("utf-8", "replace"))) for i, e in enumerate(entries))  # fmt: skip
    return {i: c for i, c in marks if c % 53 == 0}


def _slots(template: str) -> list[int]:
    words = _WORD.findall(template)[:60]
    pairs = [f"{a} {b}" for a, b in zip(words, words[1:], strict=False)]
    return sorted({zlib.crc32(w.encode()) % SLOTS for w in words + pairs})


def _fit_words(templates: list[str], up: np.ndarray, total: np.ndarray) -> np.ndarray:
    """Logistic regression over the words of the kinds of lines. Returns weights, then bias."""
    rows = [_slots(t) for t in templates]
    row = np.repeat(np.arange(len(rows)), [len(r) for r in rows])
    col = np.fromiter((s for r in rows for s in r), np.int64, len(row))
    # A kind that comes ten thousand times is better known, but not ten thousand times better.
    weight = np.log1p(total)
    share = up / total
    pos, neg = (weight * share).sum(), (weight * (1 - share)).sum()
    w_pos, w_neg = 0.5 / max(pos, 1e-9), 0.5 / max(neg, 1e-9)
    theta, bias = np.zeros(SLOTS), 0.0
    speed = np.full(SLOTS, 1e-8)
    speed_bias = 1e-8
    scale = 1.0 / np.sqrt(np.maximum(np.bincount(row, minlength=len(rows)), 1))
    for _ in range(300):
        z = np.bincount(row, theta[col], len(rows)) * scale + bias
        p = 1.0 / (1.0 + np.exp(-np.clip(z, -30, 30)))
        slope = weight * (w_neg * (1 - share) * p - w_pos * share * (1 - p))
        g = np.bincount(col, (slope * scale)[row], SLOTS) + 1e-5 * theta
        speed += g * g
        theta -= 0.3 * g / np.sqrt(speed)
        speed_bias += slope.sum() ** 2
        bias -= 0.3 * slope.sum() / np.sqrt(speed_bias)
    return np.append(theta, bias)


def _apply_words(weights: np.ndarray, templates: Sequence[str]) -> np.ndarray:
    known: dict[str, float] = {}
    out = np.empty(len(templates))
    for i, t in enumerate(templates):
        z = known.get(t)
        if z is None:
            s = _slots(t)
            z = known[t] = float(weights[s].sum() / max(1, len(s)) ** 0.5 + weights[-1])
        out[i] = z
    return out


class LogModel:
    def __init__(self) -> None:
        self.info = ModelInfo()
        self.words = np.zeros(SLOTS + 1)
        self.trees: Trees | None = None
        self.steps: list[str] = []
        self._known: set[int] | None = None
        self.kinds = Kinds.learn({})
        self.harmless: frozenset[str] = frozenset()  # families
        self.shapes: frozenset[int] = frozenset()  # which steps sessions were made of

    # -- learning -------------------------------------------------------------- #

    @staticmethod
    def sessions_of(entries: Sequence[LogEntry], labels: np.ndarray) -> list[list[int]] | None:
        """Line numbers per session, when the labels are about sessions."""
        groups: dict[str, list[int]] = defaultdict(list)
        for i, e in enumerate(entries):
            key = session_of(e)
            if key is not None:
                groups[key].append(i)
        if len(groups) < 40 or sum(map(len, groups.values())) < 0.5 * len(entries):
            return None
        several = [g for g in groups.values() if len(g) > 1]
        same = sum(len(set(labels[g].tolist())) == 1 for g in several)
        if len(several) < 20 or same < 0.95 * len(several) or not labels.any():
            return None
        # One line per problem is a label of lines, whatever ids the lines carry.
        return list(groups.values())

    @classmethod
    def train(
        cls, entries: Sequence[LogEntry], labels: Sequence[int] | np.ndarray, *,
        test_share: float = 0.3, min_precision: float = 0.0, test: bool = True,
    ) -> LogModel:  # fmt: skip
        """Learn, test on the later part, then learn once more from everything."""
        entries, y = list(entries), np.asarray(labels, dtype=int)
        if not y.any() or y.all():
            raise ValueError("training needs both normal lines and problems")
        data = _Data(entries, y)
        info = ModelInfo(
            kind="sessions" if data.groups else "lines", trained=time.time(), lines=len(entries),
            problems=int(data.y.sum()), of=len(data.y), data=data.fingerprint(),
        )  # fmt: skip
        # Who asks for few false alarms gets only what the model is sure of.
        info.new_kinds = not min_precision
        first, later, how = data.split(test_share) if test else (None, None, "")
        info.tested_on = how
        threshold = 0.5
        if first is not None and later is not None:
            # The threshold is chosen inside of the first part, never on the test lines.
            inner, tune, _how = data.split(test_share, within=first)
            # With a handful of problems a tuned threshold would only fit those.
            if inner is not None and tune is not None and data.y[tune].sum() >= 30:
                draft = cls()._fit(data, inner)
                sure = draft._score(data, tune)
                threshold = _best_threshold(sure, data.y[tune], min_precision)
            probe = cls()._fit(data, first)
            said = probe._score(data, later) >= threshold
            if info.new_kinds and data.groups:
                said = np.where(probe._of_new_shape(data, later), data.untrained(later), said)
            elif info.new_kinds:
                seen = {data.templates[i] for i in first.tolist()}
                kinds = [data.templates[i] for i in later.tolist()]
                new = np.array([t not in seen for t in kinds], dtype=bool)
                said = np.where(new, probe._of_new_kind(kinds, new, data.untrained(later))[0], said)
            m = score_prf1(data.y[later], said)
            info.precision, info.recall, info.f1, info.test = (
                m.precision,
                m.recall,
                m.f1,
                m.as_dict(),
            )
            without = score_prf1(data.y[later], data.untrained(later))
            info.before, info.before_test = without.f1, without.as_dict()
        elif test:
            info.note = "too few problems, or all at one time: it could not be tested on later data"
        model = cls()._fit(data, np.arange(len(data.y)))
        info.threshold = threshold
        info.known = sorted({zlib.crc32(t.encode()) for t in data.templates})[:200_000]
        info.lines_seen = sorted(some_lines(entries).values())
        model.info = info
        return model

    def _fit(self, data: _Data, rows: np.ndarray) -> LogModel:
        lines = data.lines_of(rows)
        labels = data.line_labels
        kinds: dict[str, list[int]] = {}
        for i in lines.tolist():
            at = kinds.setdefault(data.templates[i], [0, 0])
            at[0] += int(labels[i])
            at[1] += 1
        counts = np.array(list(kinds.values()), dtype=np.float64)
        self.words = _fit_words(list(kinds), counts[:, 0], counts[:, 1])
        if data.groups:
            seen = Counter(t for g in rows.tolist() for t in {data.templates[i] for i in data.groups[g]})  # fmt: skip
            self.steps = [t for t, _n in seen.most_common(STEPS)]
        X = self._features(data, rows)
        self.trees = Trees(fit_boost(X, data.y[rows]))
        often = sorted(kinds.items(), key=lambda k: -k[1][1])
        self.kinds = Kinds.learn({t: bad / n for t, (bad, n) in often})
        self.shapes = frozenset(_shape(data.templates[i] for i in data.groups[g]) for g in rows.tolist()) if data.groups else frozenset()  # fmt: skip
        self._learn_families(data, lines, kinds)
        return self

    def _learn_families(self, data: _Data, lines: np.ndarray, kinds: dict[str, list[int]]) -> None:
        """Families whose alarms were all wrong. Only what looks like a problem and is none says
        something: that "db: connected" is harmless does not make "db: connection refused" so."""
        assert data.flagged is not None
        looks_bad = {data.templates[i] for i in lines.tolist() if data.flagged[i] or get_severity(data.entries[i].level) <= 3}  # fmt: skip
        wrong, right = Counter[str](), set()
        for t, (bad, _n) in kinds.items():
            if family := family_of(t):
                if bad:
                    right.add(family)
                elif t in looks_bad:
                    wrong[family] += 1
        self.harmless = frozenset(f for f, n in wrong.items() if n >= FAMILY and f not in right)

    def _of_new_shape(self, data: _Data, rows: np.ndarray) -> np.ndarray:
        """Sessions made of steps that no session was made of before: the model can't know them."""
        assert data.groups is not None
        return np.array([_shape(data.templates[i] for i in data.groups[g]) not in self.shapes for g in rows.tolist()], dtype=bool)  # fmt: skip

    def _like(self, template: str) -> bool | None:
        """What a kind that was not learned probably is. None: only the detector can say."""
        like = self.kinds.like(template)
        if like is None and family_of(template) in self.harmless and not needs_a_hand(template):
            return False
        return like

    def _of_new_kind(
        self, templates: Sequence[str], new: np.ndarray, found: np.ndarray
    ) -> tuple[np.ndarray, np.ndarray]:
        """Lines of kinds that were not learned: a variant of a known kind is what that was, and
        for the others the detector decides. Which are problems, and which of them it found."""
        out, by_detector = np.zeros((2, len(templates)), dtype=bool)
        for i in np.flatnonzero(new).tolist():
            like = self._like(templates[i])
            out[i] = found[i] if like is None else like
            by_detector[i] = like is None and found[i]
        return out, by_detector

    def _features(self, data: _Data, rows: np.ndarray) -> np.ndarray:
        if not data.groups:
            words = _apply_words(self.words, [data.templates[i] for i in rows])
            return np.column_stack([words, data.plain[rows]]).astype(np.float32)
        groups = [data.groups[g] for g in rows.tolist()]
        return self._session_features(
            [[data.templates[i] for i in lines] for lines in groups],
            [float(data.plain[lines, 0].max()) for lines in groups],
        )

    def _session_features(self, sessions: Sequence[Sequence[str]], most: Sequence[float]) -> np.ndarray:  # fmt: skip
        """``most``: the highest score that a line of the session has without a model."""
        place = {t: i for i, t in enumerate(self.steps)}
        X = np.zeros((len(sessions), len(self.steps) + 5), dtype=np.float32)
        for at, texts in enumerate(sessions):
            unknown = 0
            for t in texts:
                j = place.get(t)
                if j is None:
                    unknown += 1
                else:
                    X[at, j] += 1
            words = _apply_words(self.words, texts)
            X[at, -5:] = (unknown, len(texts), words.max(), words.mean(), most[at])
        return X

    def _score(self, data: _Data, rows: np.ndarray) -> np.ndarray:
        assert self.trees is not None, "train or load it first"
        return self.trees.sure(self._features(data, rows))

    # -- using ----------------------------------------------------------------- #

    def predict(
        self, entries: Sequence[LogEntry], scores: np.ndarray | None = None
    ) -> tuple[np.ndarray, np.ndarray, np.ndarray]:  # fmt: skip
        """For every line: is it a problem, how sure, and was it of a new kind.

        A model can only know what it has seen. A failure of a new kind must not pass because of
        that, so there the detector decides that needs no training."""
        data = _Data(list(entries), None, scores, self.info.kind == "sessions")
        sure = self._score(data, np.arange(data.n))
        if data.groups:
            every = np.arange(data.n)
            found_bad = data.untrained(every)
            if self.info.with_detector:
                sure = np.where(found_bad, np.maximum(sure, self.info.threshold), sure)
            elif self.info.new_kinds and self.shapes:
                sure = np.where(self._of_new_shape(data, every), np.where(found_bad, max(self.info.threshold, 0.5), 0.0), sure)  # fmt: skip
            out = np.zeros(len(entries))
            for g, s in zip(data.groups, sure, strict=True):
                out[g] = s
            sure = out
        flagged, found = sure >= self.info.threshold, np.zeros(len(entries), dtype=bool)
        if self.info.new_kinds and not data.groups:
            known = set(self.info.known)
            new = np.array(
                [zlib.crc32(t.encode()) not in known for t in data.templates], dtype=bool
            )
            said, found = self._of_new_kind(data.templates, new, data.untrained(np.arange(data.n)))
            flagged = np.where(new, said, flagged)
            sure = np.where(new, np.where(said, np.maximum(data.plain[:, 0], self.info.threshold), 0.0), sure)  # fmt: skip
        return flagged, sure, found

    def judge_sessions(self, sessions: Sequence[Sequence[str]], most: Sequence[float]) -> np.ndarray:  # fmt: skip
        """How sure it is that these sessions, given by the kinds of their lines, are bad."""
        assert self.trees is not None
        sure = self.trees.sure(self._session_features(sessions, most))
        if self.info.new_kinds and self.shapes:
            odd = np.asarray(most) >= threshold_for("normal")
            new = np.array([_shape(s) not in self.shapes for s in sessions], dtype=bool)
            sure = np.where(new, np.where(odd, max(self.info.threshold, 0.5), 0.0), sure)
        return sure

    def knows(self, template: str) -> bool:
        if self._known is None:
            self._known = set(self.info.known)
        return zlib.crc32(template.encode()) in self._known

    def verdict(self, entry: LogEntry, score: float) -> bool | None:
        """Is this one line a problem? None: it never saw such a line, nor a similar one."""
        template = template_key(entry.message or entry.raw or "")
        if not self.knows(template):
            return self._like(template)
        flagged, _sure, _new = self.predict([entry], np.array([score]))
        return bool(flagged[0])

    def strange(self, entries: Sequence[LogEntry]) -> float:
        """Share of lines of kinds that the model never saw. A high one means: train again."""
        known = set(self.info.known)
        if not entries or not known:
            return 0.0
        return sum(zlib.crc32(template_key(e.message).encode()) not in known for e in entries) / len(entries)  # fmt: skip

    # -- as arrays ------------------------------------------------------------- #

    def to_arrays(self) -> dict[str, np.ndarray]:
        assert self.trees is not None
        info = {k: v for k, v in asdict(self.info).items() if k not in ("known", "lines_seen")}
        used = np.flatnonzero(self.words)
        return {
            **self.trees.arrays,
            "model": np.asarray("loglens"),
            "info": np.asarray(json.dumps(info)),
            "steps": np.asarray(json.dumps(self.steps)),
            "word_at": used.astype(np.int32),
            "word_weight": self.words[used].astype(np.float32),
            "known": np.asarray(self.info.known, dtype=np.uint32),
            "lines_seen": np.asarray(self.info.lines_seen, dtype=np.uint32),
            "kind_starts": self.kinds.starts,
            "kind_words": self.kinds.words,
            "kind_bad": self.kinds.bad,
            "kind_hand": self.kinds.hand,
            "harmless": np.asarray(json.dumps(sorted(self.harmless))),
            "shapes": np.array(sorted(self.shapes), dtype=np.uint32),
        }

    @classmethod
    def from_arrays(cls, a: dict[str, np.ndarray]) -> LogModel:
        model = cls()
        fields = json.loads(str(a["info"]))
        model.info = ModelInfo(**{k: v for k, v in fields.items() if k in ModelInfo.__annotations__})  # fmt: skip
        model.info.known = a["known"].tolist()
        model.steps = json.loads(str(a["steps"]))
        model.words[a["word_at"]] = a["word_weight"]
        own = {"model", "info", "steps", "word_at", "word_weight", "known"}
        parts = ("kind_starts", "kind_words", "kind_bad", "kind_hand")
        if all(k in a for k in parts):  # models of earlier versions do not have them
            model.kinds = Kinds(*(a[k] for k in parts))
        own.update(parts)
        if "shapes" in a:  # nor these
            model.harmless = frozenset(json.loads(str(a["harmless"])))
            model.shapes = frozenset(a["shapes"].tolist())
            model.info.lines_seen = a["lines_seen"].tolist()
        own.update(("harmless", "shapes", "lines_seen"))
        model.trees = Trees({k: v for k, v in a.items() if k not in own})
        return model


class _Data:
    """Lines with what the model looks at. Rows are lines, or sessions."""

    def __init__(
        self, entries: list[LogEntry], labels: np.ndarray | None, scores: np.ndarray | None = None,
        sessions: bool | None = None,
    ):  # fmt: skip
        self.entries = entries
        self.templates = [template_key(e.message or e.raw or "") for e in entries]
        self.flagged: np.ndarray | None = None
        if scores is None:
            found = run(entries, RunConfig())
            scores, self.flagged = np.asarray(found.scores), np.asarray(found.flagged, dtype=bool)
        else:
            self.flagged = np.asarray(scores) >= threshold_for("normal")
        # Only what `analyze` shows counts as found without training.
        self.flagged = self.flagged & np.array([is_shown(e) for e in entries], dtype=bool)
        self.line_labels = labels if labels is not None else np.zeros(len(entries), int)
        self.groups: list[list[int]] | None = None
        if labels is not None:
            self.groups = LogModel.sessions_of(entries, labels)
        elif sessions:
            by: dict[str, list[int]] = defaultdict(list)
            for i, e in enumerate(entries):
                key = session_of(e)
                if key is not None:
                    by[key].append(i)
            self.groups = list(by.values())
        if self.groups is not None:
            self.y = np.array([int(self.line_labels[g].max()) for g in self.groups], dtype=int)
        else:
            self.y = self.line_labels
        scores = np.asarray(scores, dtype=np.float64)
        if self.groups is not None:  # of the lines of a session only the score is looked at
            self.plain = scores.astype(np.float32)[:, None]
        else:
            self.plain = build_feature_matrix(entries, scores)
        self.n = len(self.groups) if self.groups is not None else len(entries)

    def lines_of(self, rows: np.ndarray) -> np.ndarray:
        if self.groups is None:
            return rows
        return np.array([i for g in rows.tolist() for i in self.groups[g]], dtype=np.int64)

    def untrained(self, rows: np.ndarray) -> np.ndarray:
        assert self.flagged is not None
        if self.groups is None:
            return self.flagged[rows]
        return np.array([self.flagged[self.groups[g]].any() for g in rows.tolist()])

    def fingerprint(self) -> str:
        h = hashlib.sha256()
        for e in self.entries:
            h.update((e.raw or e.message or "").encode("utf-8", "replace"))
        h.update(np.asarray(self.line_labels, dtype=np.int8).tobytes())
        return h.hexdigest()[:16]

    def split(
        self, share: float, within: np.ndarray | None = None
    ) -> tuple[np.ndarray | None, np.ndarray | None, str]:  # fmt: skip
        """An earlier and a later part that both have normal rows and problems."""
        rows = within if within is not None else np.arange(self.n)
        for part in (share, 0.4, 0.5, 0.2):
            cut = int(len(rows) * (1 - part))
            a, b = rows[:cut], rows[cut:]
            if min(self.y[a].sum(), self.y[b].sum()) >= 5 and not self.y[a].all() and not self.y[b].all():  # fmt: skip
                what = "sessions" if self.groups is not None else "lines"
                return a, b, f"the last {part:.0%}: {len(b):,} {what}, {int(self.y[b].sum()):,} problems"  # fmt: skip
        return None, None, ""


def _best_threshold(sure: np.ndarray, y: np.ndarray, min_precision: float) -> float:
    """The threshold with the best F1, or the one with most found at the wanted precision."""
    if not y.any() or y.all():
        return 0.5
    order = np.argsort(-sure, kind="stable")
    s, hit = sure[order], np.cumsum(y[order])
    n = np.arange(1, len(s) + 1)
    last = np.append(s[1:] != s[:-1], True)
    precision, recall = hit / n, hit / hit[-1]
    f1 = 2 * precision * recall / np.maximum(precision + recall, 1e-12)
    good = last & (precision >= min_precision)
    if not good.any():
        good = last & (precision == precision[last].max())
    best = f1 if not min_precision else recall
    at = np.flatnonzero(good)[np.argmax(best[good])]
    under = s[at + 1] if at + 1 < len(s) else 0.0
    # In the middle of the gap: neither side is favoured when new lines differ a little.
    return float(np.clip((s[at] + under) / 2, 0.02, 0.98))


def measure(model: LogModel, entries: Sequence[LogEntry], labels: np.ndarray) -> Metrics:
    """How a model does on labelled lines (per session where it judges sessions)."""
    flagged, _sure, _new = model.predict(entries)
    y = np.asarray(labels, dtype=int)
    groups = LogModel.sessions_of(entries, y) if model.info.kind == "sessions" else None
    if groups:
        return score_prf1(np.array([y[g].max() for g in groups]), np.array([flagged[g].any() for g in groups]))  # fmt: skip
    return score_prf1(y, flagged)
