"""One sitting of ``loglens teach``: what to ask next, and what every answer changes.

What it says about the effect is counted, not guessed: how many of the lines that were told as
problems would still be told. ``check`` then looks at the whole log again with the answers.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from loglens.application import teaching
from loglens.application.problems import SMALLEST_FAMILY
from loglens.detection.taught import Answer, Known, Taught, family_of
from loglens.domain.models import LogEntry

RIGHT, FINE, FAMILY, SKIP = "problem", "fine", "family", "skip"


@dataclass
class Question:
    template: str
    sample: str
    level: str
    app: str
    count: int
    family: str = ""  # who says this and more, "" if that is not worth a word
    relatives: int = 0  # other kinds of the same family that were told
    relatives_count: int = 0  # and their lines


@dataclass
class Effect:
    """The same log, looked at without and with the answers."""

    lines: int
    before: int  # lines told as problems
    now: int
    kinds_before: int
    kinds_now: int


@dataclass
class _Step:
    question: Question
    said: list[Answer]


@dataclass
class Lesson:
    rows: Mapping[str, dict[str, Any]]  # what was told, by kind
    app: str = ""
    only_for: str = ""  # the program that answers are for, "" for all
    taught: Taught = field(default_factory=Taught)
    steps: list[_Step] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.taught = teaching.load()
        self.start = self.told

    # -- the effect -------------------------------------------------------------- #

    @property
    def told(self) -> int:
        """Lines that are told as problems with the answers so far."""
        return sum(r["count"] for t, r in self.rows.items() if self.taught.says(t, r["app"]) is not False)  # fmt: skip

    @property
    def answers(self) -> list[Answer]:
        return [a for s in self.steps for a in s.said]

    # -- asking ------------------------------------------------------------------ #

    def _open(self) -> list[dict[str, Any]]:
        skipped = {s.question.template for s in self.steps if not s.said}
        rows = {t: r for t, r in self.rows.items() if t not in skipped}
        return teaching.questions(rows, self.taught, 1_000, self.app)

    @property
    def left(self) -> int:
        return len(self._open())

    def next(self) -> Question | None:
        open_ = self._open()
        if not open_:
            return None
        q = open_[0]
        family = family_of(q["template"])
        same = [
            r["count"] for t, r in self.rows.items()
            if family and t != q["template"] and family_of(t) == family
            and self.taught.says(t, r["app"]) is None
        ]  # fmt: skip
        many = len(same) + 1 >= SMALLEST_FAMILY
        return Question(
            q["template"], q["sample"], q["level"], q["app"], q["count"],
            family if many else "", len(same) if many else 0, sum(same) if many else 0,
        )  # fmt: skip

    # -- answering --------------------------------------------------------------- #

    def answer(self, q: Question, what: str) -> int:
        """Returns how many lines fewer are told because of this answer."""
        before = self.told
        said = []
        if what != SKIP:
            said.append(teaching.answer(q.sample, what == RIGHT, self.only_for))
        if what == FAMILY:
            said.append(teaching.answer(q.sample, False, self.only_for, q.family))
        self.steps.append(_Step(q, said))
        self.taught = teaching.load()
        return before - self.told

    @property
    def answered(self) -> int:
        return sum(bool(s.said) for s in self.steps)

    def undo(self) -> Question | None:
        """Takes the last answer back. Returns its question, None if there was none."""
        if not self.steps:
            return None
        last = self.steps.pop()
        for said in last.said:
            teaching.take_back(said)
        self.taught = teaching.load()
        return last.question


def found_in(entries: Sequence[LogEntry], taught: Taught) -> Counter[str]:
    """How often each kind is told as a problem, given these answers."""
    from loglens.detection.run import run
    from loglens.detection.shown import is_shown

    done = run(entries, known=Known(taught))
    return Counter(
        teaching.template_of(e.message or "")
        for e, flagged in zip(entries, done.flagged, strict=True) if flagged and is_shown(e)
    )  # fmt: skip


def rows_in(entries: Sequence[LogEntry], app: str = "") -> dict[str, dict[str, Any]]:
    """What is told about this log now."""
    from loglens.detection.run import run
    from loglens.detection.shown import is_shown

    done = run(entries, known=Known(teaching.load()))
    return teaching.rows_of([e for e, f in zip(entries, done.flagged, strict=True) if f and is_shown(e)], app)  # fmt: skip


def check(entries: Sequence[LogEntry], before: Taught, now: Taught) -> Effect:
    """Looks at the log twice: with the answers from before this lesson, and with all of them."""
    a, b = found_in(entries, before), found_in(entries, now)
    return Effect(len(entries), sum(a.values()), sum(b.values()), len(a), len(b))
