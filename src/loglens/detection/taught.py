"""What people said about kinds of messages: "this is a problem", "this is fine here".

One answer counts for all lines of that kind, and for its variants. Only a person's "fine" makes
a finding silent for good: that something comes all the time does not mean that it is all right.
"""

from __future__ import annotations

import time
from collections.abc import Iterable
from dataclasses import dataclass, field

from loglens.detection.kinds import Kinds
from loglens.detection.templates import template_key

FINE = "you said that this is fine here"
PROBLEM = "you said that this is a problem"
USUAL = "usual here"


@dataclass(frozen=True)
class Answer:
    template: str
    bad: bool
    sample: str = ""
    app: str = ""  # "" for all programs
    when: float = field(default_factory=time.time)


class Taught:
    def __init__(self, answers: Iterable[Answer] = ()) -> None:
        self.answers = list(answers)
        self._by_app: dict[str, tuple[dict[str, bool], Kinds]] = {}

    def __len__(self) -> int:
        return len(self.answers)

    def _of(self, app: str) -> tuple[dict[str, bool], Kinds]:
        found = self._by_app.get(app)
        if found is None:
            # The newest answer counts, and one for this program more than one for all.
            mine = [a for a in self.answers if a.app in ("", app)]
            mine.sort(key=lambda a: (a.app != "", a.when))
            exact = {a.template: a.bad for a in mine}
            found = self._by_app[app] = (exact, Kinds.learn({t: float(b) for t, b in exact.items()}))  # fmt: skip
        return found

    def says(self, template: str, app: str = "") -> bool | None:
        """Is this kind of message a problem? None: nobody said anything about it."""
        if not self.answers:
            return None
        exact, kinds = self._of(app)
        said = exact.get(template)
        return kinds.like(template) if said is None else said


@dataclass
class Known:
    """What is known about the kinds of lines of one log: the answers, and what is usual there."""

    taught: Taught
    app: str = ""
    usual: dict[str, str] = field(default_factory=dict)  # LEVEL|template -> why

    def about(self, level: str, template: str) -> tuple[bool, str] | None:
        said = self.taught.says(template, self.app)
        if said is not None:
            return said, PROBLEM if said else FINE
        why = self.usual.get(f"{level.upper()}|{template}")
        return (False, why) if why else None


def template_of(message: str) -> str:
    return template_key(message.strip())
