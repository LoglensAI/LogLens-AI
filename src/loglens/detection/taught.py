"""What people said about kinds of messages: "this is a problem", "this is fine here".

One answer counts for all lines of that kind, and for its variants. Only a person's "fine" makes
a finding silent for good: that something comes all the time does not mean that it is all right.
"""

from __future__ import annotations

import re
import time
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field

from loglens.detection.kinds import Kinds
from loglens.detection.templates import template_key
from loglens.domain.scoring import needs_a_hand

FINE = "you said that this is fine here"
PROBLEM = "you said that this is a problem"
USUAL = "usual here"
HARMLESS, SIGN = "harmless", "sign of failure"  # what the endings of requests proved


@dataclass(frozen=True)
class Answer:
    template: str
    bad: bool
    sample: str = ""
    app: str = ""  # "" for all programs
    when: float = field(default_factory=time.time)
    family: str = ""  # for all messages that begin with this, such as "pan_ips:"
    part: bool = False  # for all messages that have this text somewhere in them


# "pan_ips: ERROR -- ...", "vipkl(1): ...", "[scheduler] ...", "warning: timer_event: ...": the part
# of a program that speaks.
_FAMILY = re.compile(
    r"(?:\[[a-z][\w.\- ]{1,40}\]:?|[a-z][\w.\-/]{1,40}(?:\(<\w{1,9}>\)|\[<\w{1,9}>\])?:)(?=\s|\[|<)"
)


def family_of(template: str) -> str:
    """Who speaks, if the message says so at its beginning; "" if not."""
    at = 0
    for _ in range(3):
        m = _FAMILY.match(template, at)
        if m is None:
            return ""
        if (name := m[0].strip("[]: ")) not in _NOBODY and not name.endswith(
            "id"
        ):  # "traceid: 4bf9..."
            return template[: m.end()]
        at = m.end()
        while template[at : at + 1] == " ":
            at += 1
    return ""


_NOBODY = frozenset(
    "error warning warn info debug fatal critical notice exception failed failure cause caused message"
    " msg note status result reason alert user host path url time date key value name".split()
)


def has_part(template: str, part: str) -> bool:
    """Is this text in the message, as whole words? "disk quota" is in "disk quota reached"."""
    at = template.find(part)
    while at >= 0:
        end = at + len(part)
        before, after = template[at - 1 : at], template[end : end + 1]
        if not (before.isalnum() and part[:1].isalnum()) and not (
            after.isalnum() and part[-1:].isalnum()
        ):
            return True
        at = template.find(part, at + 1)
    return False


class Taught:
    def __init__(self, answers: Iterable[Answer] = ()) -> None:
        self.answers = list(answers)
        self._by_app: dict[str, tuple[dict[str, bool], Kinds]] = {}
        self._families: dict[tuple[str, str], bool] = {
            (a.app, a.family): a.bad
            for a in sorted(self.answers, key=lambda a: a.when) if a.family
        }  # fmt: skip
        self._parts = sorted((a for a in self.answers if a.part), key=lambda a: -a.when)

    def __len__(self) -> int:
        return len(self.answers)

    def _of(self, app: str) -> tuple[dict[str, bool], Kinds]:
        found = self._by_app.get(app)
        if found is None:
            # The newest answer counts, and one for this program more than one for all.
            mine = [a for a in self.answers if a.app in ("", app) and not a.family and not a.part]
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
        if said is None:
            said = kinds.like(template)
        if said is None and self._parts:
            mine = [a for a in self._parts if a.app in ("", app) and has_part(template, a.template)]
            said = next((a.bad for want in (app, "") for a in mine if a.app == want), None)
            if said is False and needs_a_hand(template):
                return None
        if said is None and self._families and (family := family_of(template)):
            said = self._families.get((app, family), self._families.get(("", family)))
            # "All of these are fine" was said without having seen this one.
            if said is False and needs_a_hand(template):
                return None
        return said


@dataclass
class Known:
    """What is known about the kinds of lines of one log: the answers, and what is usual there."""

    taught: Taught
    app: str = ""
    usual: dict[str, str] = field(default_factory=dict)  # LEVEL|template -> why
    # What the endings of requests say: LEVEL|template -> (is it a problem, why).
    proved: dict[str, tuple[bool, str]] = field(default_factory=dict)
    # Lines that would have been told if nobody had said that they are fine, by template.
    hushed: Counter[str] = field(default_factory=Counter)
    steady: set[str] = field(default_factory=set)  # of these, what is not more frequent than before
    ended_well: frozenset[str] = frozenset()  # requests of this log that got a good answer
    endings: dict | None = None  # what is known now about how requests end, to save
    harmless: Counter[str] = field(default_factory=Counter)  # the same, for what requests proved
    _kinds: dict[str, Kinds] | None = None

    def about(self, level: str, template: str) -> tuple[bool, str] | None:
        said = self.taught.says(template, self.app)
        if said is not None:
            return said, PROBLEM if said else FINE
        kind = f"{level.upper()}|{template}"
        if self.proved:
            if (
                proof := self.proved.get(kind) or self._variant(level.upper(), template)
            ) is not None:
                return proof
        why = self.usual.get(kind)
        return (False, why) if why else None

    def _variant(self, level: str, template: str) -> tuple[bool, str] | None:
        """The same message with another text filled in, such as the answer of a mail server."""
        if self._kinds is None:
            by: dict[str, dict[str, float]] = {}
            for kind, (bad, _why) in self.proved.items():
                of, known = kind.split("|", 1)
                by.setdefault(of, {})[known] = float(bad)
            self._kinds = {of: Kinds.learn(known) for of, known in by.items()}
        kinds = self._kinds.get(level)
        said = kinds.like(template) if kinds is not None else None
        if said is None or (not said and needs_a_hand(template)):
            return None
        return (
            (True, f"{SIGN}: requests with this kind of message failed")
            if said
            else (False, f"{HARMLESS}: requests with this kind of message ended well")
        )


def template_of(message: str) -> str:
    return template_key(message.strip())
