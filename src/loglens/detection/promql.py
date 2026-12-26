"""PromQL, so that Grafana can ask LogLens what it would ask Prometheus.

Covers what dashboards use: selectors, ranges, offset, subqueries, arithmetic, comparisons,
and/or/unless, on/ignoring, group_left/group_right, aggregations, and the functions below. The
rules (extrapolation of rates, five minutes of look-back, ranges open on the left) are those of
Prometheus 3; tests/test_promql.py holds answers of the real one.
Not covered, with a clear error: native histograms, the @ modifier and a few rare functions.
"""

from __future__ import annotations

import functools
import math
import re
from bisect import bisect_right
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from loglens.domain.pattern import Pattern, Together, compile_text, durations, quoted_end

Labels = dict[str, str]
Select = Callable[
    [list[tuple[str, str, str]], float, float], list[tuple[Labels, list[float], list[float]]]
]
LOOKBACK = 300.0
MAX_STEPS = 11_000
MAX_POINTS = 20_000_000  # of all subqueries of one query together
LEAST_STEP = 0.001
DEFAULT_STEP = 60.0  # of a subquery such as [1h:]


class PromQLError(ValueError):
    """A query that is wrong, or asks for something that is not covered."""


# --------------------------------------------------------------------------- #
# Parsing
# --------------------------------------------------------------------------- #

_SIGNS = ("=~", "!~", "==", "!=", ">=", "<=")
_LETTERS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_")
_DIGITS = frozenset("0123456789")
_UNITS = {"ms": 0.001, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800, "y": 31536000}
_AGGREGATIONS = {"sum", "avg", "min", "max", "count", "stddev", "stdvar", "group", "topk", "bottomk",
                 "quantile", "count_values"}  # fmt: skip
_LEVELS: list[set[str]] = [{"or"}, {"and", "unless"}, {"==", "!=", "<", ">", "<=", ">="},
                           {"+", "-"}, {"*", "/", "%"}]  # fmt: skip


@dataclass
class Number:
    value: float


@dataclass
class Text:
    value: str


@dataclass
class Selector:
    matchers: list[tuple[str, str, str]]
    span: float = 0.0  # > 0: a range
    offset: float = 0.0


@dataclass
class Subquery:
    inner: Any
    span: float
    step: float
    offset: float = 0.0


@dataclass
class Call:
    name: str
    args: list[Any]


@dataclass
class Aggregate:
    op: str
    inner: Any
    param: Any = None
    labels: list[str] = field(default_factory=list)
    without: bool = False


@dataclass
class Binary:
    op: str
    left: Any
    right: Any
    as_bool: bool = False
    on: list[str] | None = None
    ignoring: list[str] = field(default_factory=list)
    many: str = ""  # "left" or "right" for group_left / group_right
    include: list[str] = field(default_factory=list)


@dataclass
class Negative:
    inner: Any


def duration(text: str) -> float:
    return durations(text, _UNITS) or 0.0


def _number(text: str, at: int) -> tuple[str, int]:
    """What begins with a digit: (duration or number, where it ends)."""
    start = at
    while at < len(text) and (text[at] in _LETTERS or text[at] in _DIGITS or text[at] == "."):
        at += 1
    word = text[start:at]
    if "." not in word and durations(word, _UNITS) is not None:
        return "duration", at
    small = word.lower()
    if small.startswith("0x"):
        good = len(small) > 2 and all(c in "0123456789abcdef" for c in small[2:])
        return "number" if good else "", at
    if small.endswith("e") and text[at : at + 1] in ("+", "-"):  # 1e+5
        at += 1
        while at < len(text) and text[at] in _DIGITS:
            at += 1
        small = text[start:at]
    try:
        float(small)
    except ValueError:
        return "", at
    return "number" if "_" not in small and text[at : at + 1] != ":" else "", at


def _float(text: str) -> float:
    if text[:2].lower() != "0x":
        return float(text)
    number = int(text, 16)
    return float(number) if number < 1 << 1023 else math.inf


def _tokens(text: str) -> list[tuple[str, str]]:
    """Letter by letter, so that no query takes longer than it is long."""
    out: list[tuple[str, str]] = []
    at, size = 0, len(text)
    while at < size:
        c, start, kind = text[at], at, ""
        if c.isspace():
            at += 1
            continue
        if c == "#":  # up to the end of the line
            at = text.find("\n", at) % (size + 1)
            continue
        if c in "\"'`":
            kind, at = "string", quoted_end(text, at)
        elif c in _DIGITS or (c == "." and text[at + 1 : at + 2] in _DIGITS):
            kind, at = _number(text, at)
        elif c in _LETTERS or (c == ":" and text[at + 1 : at + 2] in _LETTERS):
            kind, at = "name", at + 1
            while at < size and (text[at] in _LETTERS or text[at] in _DIGITS or text[at] == ":"):
                at += 1
        elif text[at : at + 2] in _SIGNS or c in "-+*/%^()[]{},:=<>@":
            kind, at = "op", at + (2 if text[at : at + 2] in _SIGNS else 1)
        if not kind or at < 0:
            raise PromQLError(f"can't read the query at {text[start : start + 20]!r}")
        out.append((kind, text[start:at]))
    return out


def _unquote(text: str) -> str:
    if text[0] == "`":
        return text[1:-1]
    known = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "'": "'"}
    return re.sub(r"\\(.)", lambda m: known.get(m[1], "\\" + m[1]), text[1:-1], flags=re.DOTALL)


class _Parser:
    def __init__(self, text: str):
        if len(text) > 20_000:
            raise PromQLError("the query is too long")
        self.tokens = _tokens(text)
        self.at = 0
        self.depth = 0
        self.together = Together()

    def peek(self, ahead: int = 0) -> tuple[str, str]:
        at = self.at + ahead
        return self.tokens[at] if at < len(self.tokens) else ("end", "")

    def next(self) -> tuple[str, str]:
        token = self.peek()
        self.at += 1
        return token

    def take(self, text: str) -> bool:
        if self.peek()[1] == text and self.peek()[0] in ("op", "name"):
            self.at += 1
            return True
        return False

    def need(self, text: str) -> None:
        if not self.take(text):
            raise PromQLError(f"expected {text!r}, found {self.peek()[1] or 'the end'!r}")

    def parse(self) -> Any:
        if not self.tokens:
            raise PromQLError("the query is empty")
        out = self.binary(0)
        if self.peek()[0] != "end":
            raise PromQLError(f"unexpected {self.peek()[1]!r}")
        return out

    def binary(self, level: int) -> Any:
        if level == len(_LEVELS):
            return self.unary()
        left = self.binary(level + 1)
        while self.peek()[1].lower() in _LEVELS[level] and self.peek()[0] in ("op", "name"):
            left = self.operator(left, lambda: self.binary(level + 1))
        return left

    def operator(self, left: Any, right: Callable[[], Any]) -> Binary:
        out = Binary(self.next()[1].lower(), left, None)
        out.as_bool = self.take("bool")
        if self.peek()[1] in ("on", "ignoring") and self.peek(1)[1] == "(":
            kind = self.next()[1]
            if kind == "on":
                out.on = self.names()
            else:
                out.ignoring = self.names()
        if self.peek()[1] in ("group_left", "group_right"):
            out.many = self.next()[1][6:]
            if self.peek()[1] == "(":
                out.include = self.names()
        out.right = right()
        return out

    def unary(self) -> Any:
        self.depth += 1
        if self.depth > 100:
            raise PromQLError("the query is nested too deeply")
        try:
            if self.take("-"):
                return Negative(self.unary())
            if self.take("+"):
                return self.unary()
            left = self.postfix(self.primary())
            if self.peek()[1] == "^":  # binds tighter than a minus, and to the right
                return self.operator(left, self.unary)
            return left
        finally:
            self.depth -= 1

    def names(self) -> list[str]:
        self.need("(")
        out = []
        while not self.take(")"):
            kind, text = self.next()
            if kind != "name":
                raise PromQLError(f"expected a label, found {text or 'the end'!r}")
            out.append(text)
            if not self.take(",") and self.peek()[1] != ")":
                raise PromQLError("expected ',' or ')'")
        return out

    def primary(self) -> Any:
        kind, text = self.next()
        if kind == "number":
            return Number(_float(text))
        if kind == "duration":  # Prometheus 3 lets 5m stand for 300
            return Number(duration(text))
        if kind == "string":
            return Text(_unquote(text))
        if text == "(" and kind == "op":
            inner = self.binary(0)
            self.need(")")
            return inner
        if text == "{" and kind == "op":
            return Selector(self.matchers(""))
        if kind != "name":
            raise PromQLError(f"unexpected {text or 'end'!r}")
        low = text.lower()
        if low in ("inf", "nan") and self.peek()[1] not in ("{", "("):
            return Number(float(low))
        if low in _AGGREGATIONS and self.peek()[1] in ("(", "by", "without"):
            return self.aggregate(low)
        if self.peek()[1] == "(":
            self.next()
            args = []
            while not self.take(")"):
                args.append(self.binary(0))
                if not self.take(",") and self.peek()[1] != ")":
                    raise PromQLError(f"expected ',' or ')', found {self.peek()[1] or 'the end'!r}")
            if text not in _FUNCTIONS:
                raise PromQLError(f"unknown function {text!r}, or one that LogLens does not have")
            low_n, high_n = _FUNCTIONS[text]
            if not low_n <= len(args) <= high_n:
                raise PromQLError(f"{text} was given {len(args)} arguments")
            for i, arg in enumerate(args):
                as_text = i > 0 and text in ("label_replace", "label_join")
                if isinstance(arg, Text) != as_text:
                    raise PromQLError(f"argument {i + 1} of {text} must {'' if as_text else 'not '}be a text")  # fmt: skip
            return Call(text, args)
        return Selector(self.matchers(text) if self.take("{") else [("__name__", "=", text)])

    def aggregate(self, op: str) -> Aggregate:
        out = Aggregate(op, None)

        def grouping() -> None:
            if self.peek()[1] in ("by", "without"):
                out.without = self.next()[1] == "without"
                out.labels = self.names()

        grouping()
        self.need("(")
        first = self.binary(0)
        if self.take(","):
            out.param, first = first, self.binary(0)
        self.need(")")
        out.inner = first
        grouping()
        if (out.param is None) == (op in ("topk", "bottomk", "quantile", "count_values")):
            raise PromQLError(f"wrong number of arguments for {op}")
        if isinstance(first, Text) or isinstance(out.param, Text) != (op == "count_values"):
            raise PromQLError(f"{op} was given a text in place of a number, or the other way round")
        return out

    def matchers(self, name: str) -> list[tuple[str, str, str]]:
        out = [("__name__", "=", name)] if name else []
        fits_nothing = []  # for each: does it fit a label that is not there?
        while not self.take("}"):
            kind, label = self.next()
            if kind == "string" and self.peek()[1] in (",", "}"):  # {"metric.name"}
                out.append(("__name__", "=", _unquote(label)))
            else:
                label = _unquote(label) if kind == "string" else label
                _k, op = self.next()
                kind, value = self.next()
                if op not in ("=", "!=", "=~", "!~") or kind != "string":
                    raise PromQLError(f"can't read the filter on {label!r}")
                value = _unquote(value)
                if op in ("=~", "!~"):
                    try:
                        wanted = self.together.add(compile_text(value))
                        fits_nothing.append(wanted.fullmatch("") == (op == "=~"))
                    except ValueError as exc:
                        raise PromQLError(f"wrong pattern: {exc}") from None
                else:
                    fits_nothing.append((value == "") == (op == "="))
                out.append((label, op, value))
            if not self.take(",") and self.peek()[1] != "}":
                raise PromQLError("expected ',' or '}'")
        if len(fits_nothing) == len(out) and all(fits_nothing):
            raise PromQLError("a query must name a metric, or have a filter that is not empty")
        return out

    def seconds(self) -> float:
        kind, text = self.next()
        if kind == "duration":
            return duration(text)
        if kind == "number":
            return _float(text)
        raise PromQLError(f"expected a duration such as 5m, found {text or 'the end'!r}")

    def postfix(self, node: Any) -> Any:
        while True:
            if self.take("["):
                span = self.seconds()
                if self.take(":"):
                    step = 0.0 if self.peek()[1] == "]" else self.seconds()
                    node = Subquery(node, span, step)
                elif isinstance(node, Selector) and not node.span:
                    node.span = span
                else:
                    raise PromQLError("only a metric can have a range such as [5m]")
                self.need("]")
                if span <= 0:
                    raise PromQLError("a range must be longer than 0")
            elif self.peek()[1] == "offset":
                self.next()
                back = -1 if self.take("-") else 1
                if not isinstance(node, (Selector, Subquery)):
                    raise PromQLError("only a metric can have an offset")
                node.offset = back * self.seconds()
            elif self.peek()[1] == "@":
                raise PromQLError("the @ modifier is not covered")
            else:
                return node


def parse(text: str) -> Any:
    return _Parser(text).parse()


# --------------------------------------------------------------------------- #
# Evaluation
# --------------------------------------------------------------------------- #

Vector = list[tuple[Labels, float]]
Points = tuple[list[float], list[float]]
Matrix = list[tuple[Labels, Points]]


def _key(labels: Labels) -> tuple:
    return tuple(sorted(labels.items()))


def _plain(labels: Labels) -> Labels:
    return {k: v for k, v in labels.items() if k != "__name__"}


def _div(a: float, b: float) -> float:
    if b == 0:
        return (
            math.nan
            if a == 0 or math.isnan(a)
            else math.copysign(math.inf, a) * math.copysign(1, b)
        )
    return a / b


def _pow(a: float, b: float) -> float:
    try:
        out = a**b
        return math.nan if isinstance(out, complex) else out
    except ZeroDivisionError:
        return math.inf
    except OverflowError:
        return math.inf


def _mod(a: float, b: float) -> float:
    try:
        return math.fmod(a, b)
    except ValueError:
        return math.nan


_MATH: dict[str, Callable[[float, float], float]] = {
    "+": lambda a, b: a + b, "-": lambda a, b: a - b, "*": lambda a, b: a * b, "/": _div,
    "%": _mod, "^": _pow,
}  # fmt: skip
_COMPARE: dict[str, Callable[[float, float], bool]] = {
    "==": lambda a, b: a == b, "!=": lambda a, b: a != b, "<": lambda a, b: a < b,
    ">": lambda a, b: a > b, "<=": lambda a, b: a <= b, ">=": lambda a, b: a >= b,
}  # fmt: skip


class Engine:
    def __init__(self, select: Select):
        self.select = select
        self._data: dict[int, list[tuple[Labels, list[float], list[float]]]] = {}
        self._reach: dict[int, tuple[float, float]] = {}
        self._cached: dict[tuple[int, float], Vector] = {}
        self._parts: dict[tuple[str, str], list[str | None] | None] = {}  # of label_replace
        self._patterns: dict[str, Pattern] = {}
        self._together = Together()
        self._points = 0

    # -- entry points ----------------------------------------------------------

    def instant(self, query: str, when: float) -> tuple[str, Any]:
        tree, when = parse(query), float(when)
        if isinstance(tree, Text):
            return "string", tree.value
        self._load(tree, when, when)
        if isinstance(tree, (Subquery,)) or isinstance(tree, Selector) and tree.span:
            return "matrix", self._matrix(tree, when)
        out = self.eval(tree, when)
        if isinstance(out, float):
            return "scalar", out
        if (
            isinstance(tree, Call)
            and tree.name in ("sort", "sort_desc")
            or isinstance(tree, Aggregate)
            and tree.op in ("topk", "bottomk")
        ):
            return "vector", out
        return "vector", sorted(out, key=lambda x: _key(x[0]))

    def range(self, query: str, start: float, end: float, step: float) -> Matrix:
        if step <= 0 or end < start:
            raise PromQLError("the step must be over 0, and the end after the start")
        if (end - start) / step > MAX_STEPS:
            raise PromQLError(f"more than {MAX_STEPS} points per line; choose a larger step")
        tree = parse(query)
        if isinstance(tree, (Text, Subquery)) or isinstance(tree, Selector) and tree.span:
            raise PromQLError("a graph needs a number at each moment, not a range or a text")
        self._load(tree, start, end)
        out: dict[tuple, tuple[Labels, Points]] = {}
        for n in range(int((end - start) / step + 1e-9) + 1):
            when = float(start + n * step)
            value = self.eval(tree, when)
            for labels, v in [({}, value)] if isinstance(value, float) else value:
                times, values = out.setdefault(_key(labels), (labels, ([], [])))[1]
                if times and times[-1] == when:
                    raise PromQLError("several series have the same labels here")
                times.append(when)
                values.append(v)
        return [out[k] for k in sorted(out)]

    def _load(self, node: Any, start: float, end: float) -> None:
        """Read what each selector needs for the whole time, once."""
        if isinstance(node, Selector):
            first = start - node.offset - (node.span or LOOKBACK)
            self._data[id(node)] = self.select(node.matchers, first, end - node.offset)
        elif isinstance(node, Subquery):
            self._load(node.inner, start - node.offset - node.span, end - node.offset)
        elif isinstance(node, Call):
            for a in node.args:
                self._load(a, start, end)
        elif isinstance(node, Aggregate):
            self._load(node.inner, start, end)
            if node.param is not None:
                self._load(node.param, start, end)
        elif isinstance(node, Binary):
            self._load(node.left, start, end)
            self._load(node.right, start, end)
        elif isinstance(node, Negative):
            self._load(node.inner, start, end)

    # -- nodes -----------------------------------------------------------------

    def eval(self, node: Any, when: float) -> Vector | float:
        if isinstance(node, Number):
            return node.value
        if isinstance(node, Selector):
            if node.span:
                raise PromQLError("a range such as [5m] needs a function, for example rate()")
            return self._latest(node, when)
        if isinstance(node, Negative):
            inner = self.eval(node.inner, when)
            return -inner if isinstance(inner, float) else [(_plain(la), -v) for la, v in inner]
        if isinstance(node, Call):
            return self._call(node, when)
        if isinstance(node, Aggregate):
            return self._aggregate(node, when)
        if isinstance(node, Binary):
            return self._binary(node, when)
        raise PromQLError("a text or a range can't stand here")

    def _latest(self, node: Selector, when: float) -> Vector:
        at = when - node.offset
        out = []
        for labels, times, values in self._data[id(node)]:
            i = bisect_right(times, at + 1e-9) - 1
            if i >= 0 and times[i] > at - LOOKBACK:
                out.append((labels, values[i]))
        return out

    def _matrix(self, node: Any, when: float) -> Matrix:
        if isinstance(node, Selector) and node.span:
            end = when - node.offset
            out = []
            for labels, times, values in self._data[id(node)]:
                i = bisect_right(times, end - node.span + 1e-9)
                j = bisect_right(times, end + 1e-9)
                if j > i:
                    out.append((labels, (times[i:j], values[i:j])))
            return out
        if isinstance(node, Subquery):
            end, step = when - node.offset, node.step or DEFAULT_STEP
            found: dict[tuple, tuple[Labels, Points]] = {}
            if step < LEAST_STEP or not abs(end) < 1e11 or node.span / step > MAX_STEPS:
                raise PromQLError("the subquery has too many steps")
            first = math.floor((end - node.span) / step) + 1
            for n in range(first, first + MAX_STEPS + 2):
                at = n * step
                if at > end + 1e-9:
                    break
                key = (id(node), round(at, 3))
                value = self._cached.get(key)
                if value is None:
                    got = self.eval(node.inner, at)
                    value = [({}, got)] if isinstance(got, float) else got
                    if len(self._cached) < 100_000:
                        self._cached[key] = value
                for labels, v in value:
                    times, values = found.setdefault(_key(labels), (labels, ([], [])))[1]
                    times.append(at)
                    values.append(v)
                self._points += len(value) + 10
                if self._points > MAX_POINTS:
                    raise PromQLError("the query needs too many points; choose larger steps")
            return list(found.values())
        raise PromQLError("this function needs a range, for example [5m]")

    def _number(self, node: Any, when: float) -> float:
        value = self.eval(node, when)
        if not isinstance(value, float):
            raise PromQLError("a single number is needed here")
        return value

    def _vector(self, node: Any, when: float) -> Vector:
        value = self.eval(node, when)
        if isinstance(value, float):
            raise PromQLError("a metric is needed here, not a number")
        return value

    def _call(self, node: Call, when: float) -> Vector | float:
        name, args = node.name, node.args
        if name in _OVER_TIME:
            extra = [self._number(a, when) for a in args if not isinstance(a, (Subquery, Selector))]
            ranged = next((a for a in args if isinstance(a, (Subquery, Selector))), None)
            if ranged is None:
                raise PromQLError(f"{name} needs a range, for example [5m]")
            end = when - ranged.offset
            out: Vector = []
            for labels, (times, values) in self._matrix(ranged, when):
                value = _OVER_TIME[name](times, values, end - ranged.span, end, *extra)
                if value is not None:
                    out.append((labels if name == "last_over_time" else _plain(labels), value))
            return out
        if name == "time":
            return when
        if name == "vector":
            return [({}, self._number(args[0], when))]
        if name == "scalar":
            found = self._vector(args[0], when)
            return found[0][1] if len(found) == 1 else math.nan
        if name == "absent":
            if self._vector(args[0], when):
                return []
            same = args[0].matchers if isinstance(args[0], Selector) else []
            return [({k: v for k, op, v in same if op == "=" and k != "__name__"}, 1.0)]
        if name == "histogram_quantile":
            return _histogram_quantile(self._number(args[0], when), self._vector(args[1], when))
        if name == "label_replace":
            return self._label_replace(args, when)
        if name == "label_join":
            into, sep, *sources = [a.value for a in args[1:]]
            joined = [
                ({**la, into: sep.join(la.get(s, "") for s in sources)}, v)
                for la, v in self._vector(args[0], when)
            ]
            return [({k: x for k, x in la.items() if x}, v) for la, v in joined]
        if name == "timestamp":
            if isinstance(args[0], Selector):
                at = when - args[0].offset
                return [(_plain(la), t[bisect_right(t, at + 1e-9) - 1]) for la, t, _v in self._data[id(args[0])]
                        if t[0] <= at and t[bisect_right(t, at + 1e-9) - 1] > at - LOOKBACK]  # fmt: skip
            return [(_plain(la), when) for la, _v in self._vector(args[0], when)]
        if name in ("sort", "sort_desc"):
            found = self._vector(args[0], when)
            sign = -1 if name == "sort_desc" else 1
            return sorted(found, key=lambda x: math.inf if math.isnan(x[1]) else sign * x[1])
        rest = [self._number(a, when) for a in args[1:]]
        return [(_plain(la), _EACH[name](v, *rest)) for la, v in self._vector(args[0], when)]

    def _label_replace(self, args: list[Any], when: float) -> Vector:
        into, replacement, source, pattern = [a.value for a in args[1:]]
        regex = self._patterns.get(pattern)
        if regex is None:
            try:
                regex = self._patterns[pattern] = self._together.add(compile_text(pattern))
            except ValueError as exc:
                raise PromQLError(f"wrong pattern: {exc}") from None
        out: Vector = []
        for labels, v in self._vector(args[0], when):
            about = pattern, labels.get(source, "")
            if about not in self._parts:
                self._parts[about] = regex.groups(about[1])
            parts = self._parts[about]
            if parts is not None:
                parts_by_name = {k: parts[i] for k, i in regex.names.items()}
                text = _REFERENCE.sub(functools.partial(_filled, parts, parts_by_name), replacement)
                labels = {k: x for k, x in {**labels, into: text}.items() if x}
            out.append((labels, v))
        return out

    def _aggregate(self, node: Aggregate, when: float) -> Vector:
        found = self._vector(node.inner, when)
        param: Any = None
        if node.param is not None:
            param = (
                node.param.value if isinstance(node.param, Text) else self._number(node.param, when)
            )
        groups: dict[tuple, tuple[Labels, Vector]] = {}
        for labels, v in found:
            if node.without:
                kept = {k: x for k, x in labels.items() if k not in node.labels and k != "__name__"}
            else:
                kept = {k: labels[k] for k in node.labels if k in labels}
            if node.op == "count_values":
                kept[param] = _number_text(v)
            groups.setdefault(_key(kept), (kept, []))[1].append((labels, v))
        out: Vector = []
        for kept, members in groups.values():
            values = [v for _la, v in members]
            if node.op in ("topk", "bottomk"):
                sign = -1 if node.op == "topk" else 1
                count = 0 if math.isnan(param) or param < 1 else int(min(param, len(members)))
                out += sorted(members, key=lambda x: math.inf if math.isnan(x[1]) else sign * x[1])[
                    :count
                ]  # noqa: B023
            elif node.op == "quantile":
                out.append((kept, _quantile(param, values)))
            else:
                out.append((kept, _AGGREGATE[node.op](values)))
        return out

    def _binary(self, node: Binary, when: float) -> Vector | float:
        left, right = self.eval(node.left, when), self.eval(node.right, when)
        op = node.op
        if op in ("and", "or", "unless"):
            if isinstance(left, float) or isinstance(right, float):
                raise PromQLError(f"{op} needs a metric on both sides")
            signs = {self._signature(node, la) for la, _v in right}
            if op == "and":
                return [x for x in left if self._signature(node, x[0]) in signs]
            if op == "unless":
                return [x for x in left if self._signature(node, x[0]) not in signs]
            mine = {self._signature(node, la) for la, _v in left}
            return left + [x for x in right if self._signature(node, x[0]) not in mine]
        if isinstance(left, float) and isinstance(right, float):
            if op in _COMPARE:
                if not node.as_bool:
                    raise PromQLError("comparing two numbers needs `bool`")
                return float(_COMPARE[op](left, right))
            return float(_MATH[op](left, right))
        if isinstance(left, float) or isinstance(right, float):
            out: Vector = []
            for labels, v in right if isinstance(left, float) else left:  # type: ignore[union-attr]
                a, b = (left, v) if isinstance(left, float) else (v, right)
                result = self._result(op, a, b, node.as_bool, v)  # type: ignore[arg-type]
                if result is not None:
                    keep = op in _COMPARE and not node.as_bool
                    out.append((labels if keep else _plain(labels), result))
            return out
        return self._match(node, left, right)

    @staticmethod
    def _result(op: str, a: float, b: float, as_bool: bool, kept: float) -> float | None:
        if op not in _COMPARE:
            return float(_MATH[op](a, b))
        true = _COMPARE[op](a, b)
        if as_bool:
            return float(true)
        return kept if true else None

    @staticmethod
    def _signature(node: Binary, labels: Labels) -> tuple:
        if node.on is not None:
            return tuple((k, labels[k]) for k in sorted(node.on) if k in labels)
        return tuple(
            (k, v) for k, v in sorted(labels.items()) if k != "__name__" and k not in node.ignoring
        )

    def _match(self, node: Binary, left: Vector, right: Vector) -> Vector:
        swap = node.many == "right"
        many, one = (right, left) if swap else (left, right)
        lookup: dict[tuple, tuple[Labels, float]] = {}
        for labels, v in one:
            sign = self._signature(node, labels)
            if sign in lookup:
                raise PromQLError(
                    "several series on one side fit the same series on the other; use on() or ignoring()"
                )
            lookup[sign] = (labels, v)
        out: Vector = []
        used = set()
        for labels, v in many:
            sign = self._signature(node, labels)
            other = lookup.get(sign)
            if other is None:
                continue
            if not node.many:
                if sign in used:
                    raise PromQLError(
                        "several series fit the same series; use group_left or group_right"
                    )
                used.add(sign)
            a, b = (other[1], v) if swap else (v, other[1])
            result = self._result(node.op, a, b, node.as_bool, a)
            if result is None:
                continue
            keep_name = node.op in _COMPARE and not node.as_bool
            if node.many:
                kept = dict(labels) if keep_name else _plain(labels)
                for name in node.include:
                    kept.pop(name, None)
                    if other[0].get(name):
                        kept[name] = other[0][name]
            else:
                kept = dict(sign)
                if keep_name and node.on is None and "__name__" in labels:
                    kept["__name__"] = labels["__name__"]
            out.append((kept, result))
        return out


_REFERENCE = re.compile(r"\$(?:\{(\w+)\}|(\w+))")


def _filled(parts: list[str | None], names: dict[str, str | None], reference: re.Match) -> str:
    name = reference[1] or reference[2]
    if name.isdigit():
        return (parts[int(name)] if len(name) < 4 and int(name) < len(parts) else "") or ""
    return names.get(name) or ""


def _number_text(v: float) -> str:
    if not math.isfinite(v):  # as Prometheus writes them
        return "NaN" if v != v else "+Inf" if v > 0 else "-Inf"
    return str(int(v)) if v == int(v) else repr(v)


# -- functions ----------------------------------------------------------------


def _rate(
    times: list[float],
    values: list[float],
    start: float,
    end: float,
    counter: bool,
    per_second: bool,
) -> float | None:
    """Prometheus' extrapolated rate: the change between the first and last sample, carried on to
    the edges of the range where the samples come regularly enough."""
    if len(times) < 2:
        return None
    change = values[-1] - values[0]
    if counter:
        for a, b in zip(values, values[1:], strict=False):
            if b < a:
                change += a
    sampled = times[-1] - times[0]
    if sampled <= 0:
        return None
    average = sampled / (len(times) - 1)
    to_start, to_end = times[0] - start, end - times[-1]
    limit = average * 1.1
    if to_start >= limit:
        to_start = average / 2
    if counter and change > 0 and values[0] >= 0:
        to_start = min(to_start, sampled * (values[0] / change))  # it can't have been below 0
    if to_end >= limit:
        to_end = average / 2
    out = change * ((sampled + to_start + to_end) / sampled)
    return out / (end - start) if per_second else out


def _regression(times: list[float], values: list[float], at: float) -> tuple[float, float] | None:
    if len(times) < 2:
        return None
    if all(v == values[0] for v in values):
        return (0.0, values[0]) if math.isfinite(values[0]) else (math.nan, math.nan)
    n = len(times)
    xs = [t - at for t in times]
    mx, my = _sum(xs) / n, _sum(values) / n
    cov = _sum((x - mx) * (y - my) for x, y in zip(xs, values, strict=True))
    var = _sum((x - mx) * (x - mx) for x in xs)
    if var == 0:  # so far away that all times are the same
        return None
    slope = cov / var
    return slope, my - slope * mx


def _quantile(q: float, values: Iterable[float]) -> float:
    ordered = sorted(values, key=lambda v: (not math.isnan(v), v))
    if not ordered or math.isnan(q):
        return math.nan
    if q < 0:
        return -math.inf
    if q > 1:
        return math.inf
    rank = q * (len(ordered) - 1)
    low = max(0, math.floor(rank))
    high = min(len(ordered) - 1, low + 1)
    weight = rank - math.floor(rank)
    return ordered[low] * (1 - weight) + ordered[high] * weight


def _sum(values: Iterable[float]) -> float:
    """fsum is exact, but has no answer when something in it is infinite."""
    values = list(values)
    try:
        return math.fsum(values)
    except (ValueError, OverflowError):
        return float(sum(values))


def _variance(values: list[float]) -> float:
    mean = _sum(values) / len(values)
    return _sum((v - mean) * (v - mean) for v in values) / len(values)


def _low(values: list[float]) -> float:
    real = [v for v in values if not math.isnan(v)]
    return min(real) if real else math.nan


def _high(values: list[float]) -> float:
    real = [v for v in values if not math.isnan(v)]
    return max(real) if real else math.nan


def _predict(t: list[float], v: list[float], _s: float, e: float, ahead: float) -> float | None:
    found = _regression(t, v, e)
    return None if found is None else found[0] * ahead + found[1]


def _deriv(t: list[float], v: list[float], *_edges: float) -> float | None:
    found = _regression(t, v, t[0])
    return None if found is None else found[0]


def _irate(t: list[float], v: list[float], *_edges: float) -> float | None:
    if len(t) < 2 or t[-1] == t[-2]:
        return None
    return (v[-1] - (v[-2] if v[-1] >= v[-2] else 0.0)) / (t[-1] - t[-2])


_OVER_TIME: dict[str, Callable[..., float | None]] = {
    "rate": lambda t, v, s, e: _rate(t, v, s, e, True, True),
    "increase": lambda t, v, s, e: _rate(t, v, s, e, True, False),
    "delta": lambda t, v, s, e: _rate(t, v, s, e, False, False),
    "irate": _irate,
    "idelta": lambda t, v, *_: v[-1] - v[-2] if len(t) > 1 else None,
    "deriv": _deriv,
    "predict_linear": _predict,
    "changes": lambda t, v, *_: float(
        sum(a != b and not (a != a and b != b) for a, b in zip(v, v[1:], strict=False))
    ),
    "resets": lambda t, v, *_: float(sum(b < a for a, b in zip(v, v[1:], strict=False))),
    "avg_over_time": lambda t, v, *_: _sum(v) / len(v),
    "sum_over_time": lambda t, v, *_: _sum(v),
    "min_over_time": lambda t, v, *_: _low(v),
    "max_over_time": lambda t, v, *_: _high(v),
    "count_over_time": lambda t, v, *_: float(len(v)),
    "last_over_time": lambda t, v, *_: v[-1],
    "present_over_time": lambda t, v, *_: 1.0,
    "stddev_over_time": lambda t, v, *_: math.sqrt(_variance(v)),
    "stdvar_over_time": lambda t, v, *_: _variance(v),
    "quantile_over_time": lambda t, v, s, e, q: _quantile(q, v),
}
_AGGREGATE: dict[str, Callable[[list[float]], float]] = {
    "sum": _sum,
    "avg": lambda v: _sum(v) / len(v),
    "min": _low, "max": _high, "count": lambda v: float(len(v)),
    "count_values": lambda v: float(len(v)), "group": lambda v: 1.0,
    "stddev": lambda v: math.sqrt(_variance(v)), "stdvar": _variance,
}  # fmt: skip


def _safe(f: Callable[[float], float], at_zero: float = math.nan) -> Callable[[float], float]:
    def call(v: float) -> float:
        try:
            return f(v)
        except ValueError:
            return at_zero if v == 0 else math.nan
        except OverflowError:
            return math.inf

    return call


def _whole(f: Callable[[float], int]) -> Callable[[float], float]:
    return lambda v: float(f(v)) if math.isfinite(v) else v


def _round(v: float, to: float = 1.0) -> float:
    if not math.isfinite(v):
        return v
    parts = _div(v, to) + 0.5
    return math.floor(parts) * to if math.isfinite(parts) else math.nan


_EACH: dict[str, Callable[..., float]] = {
    "abs": abs, "ceil": _whole(math.ceil), "floor": _whole(math.floor),
    "sqrt": _safe(math.sqrt), "exp": _safe(math.exp), "ln": _safe(math.log, -math.inf),
    "log2": _safe(math.log2, -math.inf), "log10": _safe(math.log10, -math.inf),
    "sgn": lambda v: v if v != v or v == 0 else math.copysign(1.0, v),
    "round": _round,
    "clamp": lambda v, lo, hi: max(lo, min(hi, v)),
    "clamp_min": lambda v, lo: max(lo, v), "clamp_max": lambda v, hi: min(hi, v),
}  # fmt: skip
_FUNCTIONS: dict[str, tuple[int, int]] = {
    **dict.fromkeys(_OVER_TIME, (1, 1)), "quantile_over_time": (2, 2), "predict_linear": (2, 2),
    **dict.fromkeys(_EACH, (1, 1)), "round": (1, 2), "clamp": (3, 3), "clamp_min": (2, 2), "clamp_max": (2, 2),
    "time": (0, 0), "vector": (1, 1), "scalar": (1, 1), "absent": (1, 1), "histogram_quantile": (2, 2),
    "label_replace": (5, 5), "label_join": (3, 99), "timestamp": (1, 1), "sort": (1, 1), "sort_desc": (1, 1),
}  # fmt: skip


def _histogram_quantile(q: float, found: Vector) -> Vector:
    groups: dict[tuple, tuple[Labels, list[tuple[float, float]]]] = {}
    for labels, v in found:
        try:
            bound = float(labels["le"].replace("Inf", "inf"))
        except (KeyError, ValueError):
            continue
        kept = {k: x for k, x in labels.items() if k not in ("le", "__name__")}
        groups.setdefault(_key(kept), (kept, []))[1].append((bound, v))
    out: Vector = []
    for kept, buckets in groups.values():
        buckets.sort()
        out.append((kept, _bucket_quantile(q, buckets)))
    return out


def _bucket_quantile(q: float, buckets: list[tuple[float, float]]) -> float:
    if math.isnan(q):
        return math.nan
    if q < 0:
        return -math.inf
    if q > 1:
        return math.inf
    if len(buckets) < 2 or buckets[-1][0] != math.inf:
        return math.nan
    counts, top = [], 0.0
    for _b, c in buckets:  # counts never go down; repair small errors of rates
        top = max(top, c)
        counts.append(top)
    if counts[-1] == 0:
        return math.nan
    rank = q * counts[-1]
    if math.isnan(rank):
        return math.nan
    i = next(n for n, c in enumerate(counts) if c >= rank)
    if i == len(buckets) - 1:
        return buckets[-2][0]
    if i == 0 and buckets[0][0] <= 0:
        return buckets[0][0]
    low = buckets[i - 1][0] if i else 0.0
    under = counts[i - 1] if i else 0.0
    return low + (buckets[i][0] - low) * _div(rank - under, counts[i] - under)
