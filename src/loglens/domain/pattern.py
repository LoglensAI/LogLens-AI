"""Regular expressions that people type or other programs send.

Python's own engine tries one way after the other. For a pattern such as ``(a+)+b``, or only
``a*a*a*b``, a line of a few thousand letters keeps it busy for hours, and nothing can stop it.
One search must not stop a server, so these patterns run here: all ways are followed at the
same time, and the time grows with the length of the text and not faster. That is how RE2 does
it, the engine of Grafana's Loki and of Prometheus. Like there, a pattern cannot look back at
what it has matched (``\\1``) or ahead (``(?=...)``).

Python's reader for patterns is used, so the way to write them is the usual one.
"""

from __future__ import annotations

import re
import sys
import warnings
from collections.abc import Callable, Iterator
from typing import Any

if sys.version_info >= (3, 11):
    from re import _parser as _sre  # type: ignore[attr-defined]
else:
    import sre_parse as _sre

LONGEST = 1_000  # letters of a pattern
MOST_WORDS = 5_000
LONGEST_CHOICE = 50_000  # the same for a|b|c: Grafana sends the names of all your containers
STEPS = 1_500  # parts of a pattern, with x{20} as twenty
STEPS_TOGETHER = 10_000  # of all patterns of one search: many big ones take seconds to read
WORK = 10_000_000  # new things to find out for one pattern; a normal one needs a few thousand
_KEPT = 1_000  # states that are remembered

_CHOICE = re.compile(r"(?:[\w/:@ |()?-]|\\[^\w])*")

# What the program for a pattern is made of.
_CHAR, _SPLIT, _JUMP, _SAVE, _AT, _MATCH = range(6)
_START, _WORD, _LINE, _OTHER = range(4)  # what stood before
_END, _LAST_LINE = -1, -2  # what comes: nothing more, or one last end of a line
Test = Callable[[int], bool]


class TooMuchWork(ValueError):
    """The text and the pattern together need too long."""


def _categories(text: bool) -> dict[str, Test]:
    if text:
        digit: Test = lambda c: chr(c).isdecimal()  # noqa: E731
        space: Test = lambda c: chr(c).isspace()  # noqa: E731
        word: Test = lambda c: c == 95 or chr(c).isalnum()  # noqa: E731
    else:
        digit = lambda c: 48 <= c <= 57  # noqa: E731
        space = lambda c: c == 32 or 9 <= c <= 13  # noqa: E731
        word = lambda c: c == 95 or (c < 128 and chr(c).isalnum())  # noqa: E731
    return {"DIGIT": digit, "SPACE": space, "WORD": word}


_KINDS = {True: _categories(True), False: _categories(False)}


class Pattern:
    """A pattern that always ends. ``search`` and ``fullmatch`` only say yes or no;
    ``groups`` has the parts in brackets, for short texts such as labels."""

    def __init__(self, pattern: str, *, text: bool, ignore_case: bool = False):
        self.pattern, self.text = pattern, text
        if len(pattern) > (LONGEST_CHOICE if _CHOICE.fullmatch(pattern) else LONGEST):
            raise ValueError(f"a regular expression can have {LONGEST:,} characters at most")
        try:
            with warnings.catch_warnings():  # about signs that may mean something else one day
                warnings.simplefilter("ignore")
                tree: Any = _sre.parse(pattern if text else pattern.encode())  # type: ignore[arg-type]
            state = getattr(tree, "state", None) or tree.pattern
            self.names: dict[str, int] = dict(state.groupdict)
            self.count: int = state.groups
            self._program: list[list[Any]] = []
            flags = state.flags | (re.IGNORECASE if ignore_case else 0)
            self._words = _only_words(tree, flags)
            if self._words is None or len(pattern) <= LONGEST:
                self._sequence(tree, flags)
                self._add(_MATCH)
        except (re.error, RecursionError, OverflowError) as exc:
            raise ValueError(f"/{pattern}/ is not a regular expression: {exc}") from None
        self._needs, self._fold = _needed(tree, flags, text)
        self._work = 0
        self._begin = self._reset()

    # -- making the program ------------------------------------------------------------- #

    def _add(self, *step: Any) -> int:
        if len(self._program) >= STEPS:
            raise ValueError(f"/{self.pattern[:60]}/ is too big")
        self._program.append(list(step))
        return len(self._program) - 1

    def _sequence(self, items: Any, flags: int) -> None:
        for op, value in items:
            name = str(op)
            if name in ("LITERAL", "NOT_LITERAL", "ANY", "IN"):
                self._add(_CHAR, self._test(name, value, flags))
            elif name in ("MAX_REPEAT", "MIN_REPEAT"):
                least, most, body = value
                self._repeat(least, most, body, flags, greedy=name == "MAX_REPEAT")
            elif name == "SUBPATTERN":
                group, more, less, body = value
                inner = (flags | more) & ~less
                if group is None:
                    self._sequence(body, inner)
                else:
                    self._add(_SAVE, 2 * group)
                    self._sequence(body, inner)
                    self._add(_SAVE, 2 * group + 1)
            elif name == "BRANCH":
                self._branch(value[1], flags)
            elif name == "AT":
                self._add(_AT, self._place(str(value), flags))
            else:
                raise ValueError(f"/{self.pattern}/ looks ahead or back, which is not possible here")  # fmt: skip

    def _branch(self, ways: list[Any], flags: int) -> None:
        ends = []
        for i, way in enumerate(ways):
            if i == len(ways) - 1:
                self._sequence(way, flags)
                break
            split = self._add(_SPLIT, 0, 0)
            self._program[split][1] = len(self._program)
            self._sequence(way, flags)
            ends.append(self._add(_JUMP, 0))
            self._program[split][2] = len(self._program)
        for at in ends:
            self._program[at][1] = len(self._program)

    def _repeat(self, least: int, most: int, body: Any, flags: int, *, greedy: bool) -> None:
        if least > STEPS:
            raise ValueError(f"/{self.pattern[:60]}/ is too big")
        for _ in range(least):
            self._sequence(body, flags)
        skips = []
        if int(most) >= int(_sre.MAXREPEAT):
            split = self._add(_SPLIT, 0, 0)
            self._sequence(body, flags)
            self._add(_JUMP, split)
            skips.append(split)
        else:
            for _ in range(int(most) - least):
                skips.append(self._add(_SPLIT, 0, 0))
                self._sequence(body, flags)
        for split in skips:
            into, past = split + 1, len(self._program)
            self._program[split][1:] = [into, past] if greedy else [past, into]

    def _place(self, name: str, flags: int) -> str:
        lines = bool(flags & re.MULTILINE)
        return {
            "AT_BEGINNING": "line" if lines else "start", "AT_BEGINNING_STRING": "start",
            "AT_END": "line end" if lines else "end", "AT_END_STRING": "very end",
            "AT_BOUNDARY": "edge", "AT_NON_BOUNDARY": "no edge",
        }[name]  # fmt: skip

    def _test(self, name: str, value: Any, flags: int) -> Test:
        if name == "ANY":
            return (lambda c: True) if flags & re.DOTALL else (lambda c: c != 10)
        plain = self._one(name, value)
        if not flags & re.IGNORECASE:
            return plain
        if name == "IN" and value and str(value[0][0]) == "NEGATE":
            inner = self._one("IN", value[1:])
            return lambda c: not any(inner(x) for x in self._cases(c))
        if name == "NOT_LITERAL":
            return lambda c: value not in self._cases(c)
        return lambda c: any(plain(x) for x in self._cases(c))

    def _cases(self, c: int) -> set[int]:
        if not self.text and c > 127:
            return {c}
        letter = chr(c)
        return {c, *(ord(x) for x in (letter.lower(), letter.upper()) if len(x) == 1)}

    def _one(self, name: str, value: Any) -> Test:
        if name == "LITERAL":
            return lambda c: c == value
        if name == "NOT_LITERAL":
            return lambda c: c != value
        kinds, letters = _KINDS[self.text], set()
        tests: list[Any] = []
        wanted = True
        for op, v in value:
            kind = str(op)
            if kind == "NEGATE":
                wanted = False
            elif kind == "LITERAL":
                letters.add(v)
            elif kind == "RANGE":
                tests.append(lambda c, low=v[0], high=v[1]: low <= c <= high)
            else:  # CATEGORY_DIGIT, CATEGORY_NOT_DIGIT ...
                what = str(v).removeprefix("CATEGORY_")
                test = kinds[what.removeprefix("NOT_")]
                tests.append((lambda c, t=test: not t(c)) if what.startswith("NOT_") else test)
        return lambda c: (c in letters or any(t(c) for t in tests)) == wanted

    # -- yes or no ---------------------------------------------------------------------- #

    def _reset(self) -> int:
        """States are sets of places in the program that are reached at the same time. What
        leads from one to the next is found out once and then remembered."""
        self._ids: dict[tuple[frozenset[int], int], int] = {}
        self._states: list[tuple[frozenset[int], int]] = []
        self._next: list[dict[int, int]] = []
        return self._state(frozenset((0,)), _START)

    def _state(self, places: frozenset[int], before: int) -> int:
        known = self._ids.get((places, before))
        if known is None:
            known = self._ids[places, before] = len(self._states)
            self._states.append((places, before))
            self._next.append({})
        return known

    def _holds(self, where: str, before: int, c: int) -> bool:
        if where == "start":
            return before == _START
        if where == "line":
            return before in (_START, _LINE)
        if where == "end":
            return c in (_END, _LAST_LINE)
        if where == "line end":
            return c in (_END, _LAST_LINE, 10)
        if where == "very end":
            return c == _END
        edge = (before == _WORD) != (c >= 0 and _KINDS[self.text]["WORD"](c))
        return edge if where == "edge" else not edge

    def _reach(self, places: Any, before: int, c: int) -> Iterator[int]:
        """The steps that read a letter, or are the end, when ``c`` comes."""
        seen, todo = set(), list(places)
        while todo:
            at = todo.pop()
            if at in seen:
                continue
            seen.add(at)
            step = self._program[at]
            kind = step[0]
            if kind in (_CHAR, _MATCH):
                yield at
            elif kind == _SPLIT:
                todo += step[1:]
            elif kind == _JUMP:
                todo.append(step[1])
            elif kind == _SAVE or self._holds(step[1], before, c):
                todo.append(at + 1)
        self._work += len(seen)
        if self._work > WORK:
            raise TooMuchWork(f"/{self.pattern[:60]}/ takes too long here. Make it simpler.")

    def _go(self, state: int, c: int, again: bool) -> int:
        """The next state, or -1 when the pattern has matched."""
        places, before = self._states[state]
        letter = 10 if c == _LAST_LINE else c
        out = {0} if again else set()
        for at in self._reach(places, before, c):
            step = self._program[at]
            if step[0] == _MATCH:
                if again:
                    return -1
            elif c != _END and step[1](letter):
                out.add(at + 1)
        now = _LINE if letter == 10 else _WORD if letter >= 0 and _KINDS[self.text]["WORD"](letter) else _OTHER  # fmt: skip
        return self._state(frozenset(out), now)

    def _letters(self, given: Any) -> Any:
        return given if not isinstance(given, str) else map(ord, given)

    def _run(self, given: Any, again: bool) -> bool:
        if len(self._states) > _KEPT:
            self._begin = self._reset()
        last = given[-1:] in ("\n", b"\n")
        body = given[:-1] if last else given
        state, following = self._begin, self._next
        for c in self._letters(body):
            to = following[state].get(c)
            if to is None:
                to = self._go(state, c, again)
                if len(self._states) > 4 * _KEPT:  # a text that makes a new one at each letter
                    places, before = self._states[to] if to >= 0 else (frozenset(), _OTHER)
                    self._begin = self._reset()
                    following = self._next
                    to = self._state(places, before) if to >= 0 else -1
                else:
                    following[state][c] = to
            if to < 0:
                return True
            state = to
        if last:
            to = following[state].get(_LAST_LINE)
            if to is None:
                to = following[state][_LAST_LINE] = self._go(state, _LAST_LINE, again)
            if to < 0:
                return True
            state = to
        end = following[state].get(_END)
        if end is None:
            places, before = self._states[state]
            end = int(any(self._program[at][0] == _MATCH for at in self._reach(places, before, _END)))  # fmt: skip
            following[state][_END] = end
        return bool(end)

    def search(self, given: Any) -> bool:
        """Is it anywhere in this text?"""
        if self._needs and self._needs not in (given.lower() if self._fold else given):
            return False
        if not self._program:
            return any(w in given for w in self._words or () if isinstance(w, type(given)))
        # The two ways to ask need states of their own.
        return self._run(given, True)

    def fullmatch(self, given: Any) -> bool:
        """Does the whole text fit?"""
        if self._words is not None:
            return given in self._words
        whole = self.__dict__.get("_whole")
        if whole is None:
            whole = self.__dict__["_whole"] = object.__new__(Pattern)
            whole.__dict__.update({k: v for k, v in self.__dict__.items() if k != "_whole"})
            whole._begin = whole._reset()
        return whole._run(given, False)

    # -- with the parts in brackets ----------------------------------------------------- #

    def groups(self, given: str) -> list[str | None] | None:
        """The whole text and its parts, or None when it does not fit. As in Python and RE2,
        the first way counts that the pattern names."""
        if not self._program:
            raise TooMuchWork(f"/{self.pattern[:60]}.../ is too long to take apart")
        letters = [ord(x) for x in given]
        size, slots = len(letters), (None,) * (2 * self.count)
        now: list[tuple[int, tuple]] = [(0, slots)]
        before = _START
        for i in range(size + 1):
            c = letters[i] if i < size else _END
            if c == 10 and i == size - 1:
                c = _LAST_LINE
            seen: set[int] = set()
            then: list[tuple[int, tuple]] = []
            for at, kept in self._ways(now, before, c, i, seen):
                step = self._program[at]
                if step[0] == _MATCH:
                    if c == _END:
                        kept = (0, size, *kept[2:])
                        return [None if kept[2 * g] is None or kept[2 * g + 1] is None
                                else given[kept[2 * g] : kept[2 * g + 1]] for g in range(self.count)]  # fmt: skip
                elif c != _END and step[1](letters[i]):
                    then.append((at + 1, kept))
            now = then
            letter = letters[i] if i < size else 0
            before = _LINE if letter == 10 else _WORD if _KINDS[True]["WORD"](letter) else _OTHER
        return None

    def _ways(self, places: Any, before: int, c: int, i: int, seen: set[int]) -> Iterator[Any]:
        todo = list(reversed(places))
        while todo:
            at, kept = todo.pop()
            if at in seen:
                continue
            seen.add(at)
            self._work += 1
            step = self._program[at]
            kind = step[0]
            if kind in (_CHAR, _MATCH):
                yield at, kept
            elif kind == _SPLIT:
                todo += [(step[2], kept), (step[1], kept)]
            elif kind == _JUMP:
                todo.append((step[1], kept))
            elif kind == _SAVE:
                slot = step[1]
                todo.append((at + 1, (*kept[:slot], i, *kept[slot + 1 :])))
            elif self._holds(step[1], before, c):
                todo.append((at + 1, kept))
        if self._work > 6 * WORK:
            raise TooMuchWork(f"/{self.pattern[:60]}/ takes too long here. Make it simpler.")


def _needed(tree: Any, flags: int, text: bool) -> tuple[Any, bool]:
    """A word that every text with this pattern has, and whether to ask in small letters. Most
    lines don't have it, and to look for a word is much faster than for a pattern."""
    runs: list[list[int]] = []
    run: list[int] = []
    fold = bool(flags & re.IGNORECASE)
    for op, value in tree:
        if str(op) == "LITERAL" and (value < 128 or not fold):
            run.append(value)
        else:
            runs.append(run)
            run = []
    best = max([*runs, run], key=len)
    word = "".join(map(chr, best)) if text else bytes(best)
    return (word.lower() if fold else word), fold


def _only_words(tree: Any, flags: int) -> frozenset[Any] | None:
    """For a|b|c, which Grafana sends for a choice of names: the names."""
    if flags & re.IGNORECASE or not isinstance(getattr(tree, "data", None), list):
        return None
    words = _spell(tree)
    if words is None:
        return None
    return frozenset("".join(map(chr, w)) for w in words) | frozenset(
        bytes(w) for w in words if max(w, default=0) < 256
    )


def _spell(items: Any) -> list[list[int]] | None:
    """All words that fit, when there are only letters and choices; None otherwise."""
    out: list[list[int]] = [[]]
    for op, value in items:
        name = str(op)
        more: list[list[int]] | None = []
        if name == "LITERAL":
            more = [[value]]
        elif name == "IN" and all(str(kind) == "LITERAL" for kind, _v in value):
            more = [[v] for _kind, v in value]
        elif name == "SUBPATTERN" and not any(value[1:3]):
            more = _spell(value[3])
        elif name == "BRANCH":
            for way in value[1]:
                words = _spell(way)
                if words is None:
                    return None
                more = [*(more or []), *words]
        else:
            return None
        if more is None or len(out) * len(more) > MOST_WORDS:
            return None
        out = [a + b for a in out for b in more]
    return out


class Together:
    """Counts what the patterns of one search need. One is never too much, hundreds can be."""

    def __init__(self) -> None:
        self._left = STEPS_TOGETHER

    def add(self, pattern: Pattern) -> Pattern:
        self._left -= max(10, len(pattern._program), len(pattern.pattern) // 50)
        if self._left < 0:
            raise ValueError("the regular expressions of this search are too big together")
        return pattern


def compile_text(pattern: str, *, ignore_case: bool = False) -> Pattern:
    """For text such as labels. Raises ValueError with a reason that can be shown."""
    return Pattern(pattern, text=True, ignore_case=ignore_case)


def compile_safe(pattern: str, *, ignore_case: bool = False) -> Pattern:
    """The same for lines, as bytes."""
    return Pattern(pattern, text=False, ignore_case=ignore_case)


def durations(text: str, units: dict[str, float]) -> float | None:
    """``1h30m`` in seconds; None when it is not a time."""
    total, at, text = 0.0, 0, text.strip()
    if not text or len(text) > 100:
        return None
    while at < len(text):
        start = at
        while at < len(text) and text[at] in "0123456789.":
            at += 1
        unit = text[at : at + 2] if text[at : at + 2] in units else text[at : at + 1]
        try:
            total += float(text[start:at]) * units[unit]
        except (ValueError, KeyError):
            return None
        at += len(unit)
    return total


def quoted_end(text: str, at: int) -> int:
    """The place after the closing quote of what begins at ``at``; -1 if it is not closed."""
    quote, i = text[at], at + 1
    while i < len(text):
        if text[i] == "\\" and quote != "`":
            i += 1
        elif text[i] == quote:
            return i + 1
        i += 1
    return -1
