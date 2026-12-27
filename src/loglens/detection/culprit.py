"""From an exception to the line that caused it.

A traceback ends where the program noticed the problem. The mistake is often somewhere else:
the ``None`` that has no attribute ``name`` was returned by a function three calls earlier.
This module follows the bad value back, through variables, arguments, return values and
attributes, to the line it comes from.

It reads the source and the frames the exception still holds. It runs none of the program's
code: no properties, no ``__repr__`` of your classes, no calls. What it can't know for sure it
leaves out, so a missing cause means "the line that broke is all there is to say".

Standard library only: `loglens debug` loads this file into programs that don't have LogLens.
"""

from __future__ import annotations

import ast
import builtins
import difflib
import functools
import hashlib
import linecache
import os
import re
import sys
import sysconfig
import types
from collections.abc import Iterator
from dataclasses import dataclass, field
from itertools import islice
from typing import Any

MAX_STEPS = 12
_SECRET = re.compile(
    r"(?i)passw|pwd|secret|token|api_?key|auth|credential|private|cookie|session_?id"
)
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
_MISSING: Any = object()


@dataclass
class Place:
    file: str
    line: int
    func: str = ""
    code: str = ""


@dataclass
class Step:
    place: Place
    what: str


@dataclass
class Diagnosis:
    error: str  # "KeyError: 'id'"
    kind: str
    message: str
    broke: Place | None  # the line of your code where it surfaced
    cause: Place | None = None  # the line it comes from, when that is another one
    why: str = ""
    steps: list[Step] = field(default_factory=list)  # from the cause to where it broke
    values: dict[str, str] = field(default_factory=dict)
    raised_in: str = ""  # the library function that raised it, if it was not your code
    stack: list[Place] = field(default_factory=list)
    fingerprint: str = ""

    def as_dict(self) -> dict[str, Any]:
        def place(p: Place | None) -> dict | None:
            return vars(p).copy() if p else None

        return {
            "error": self.error, "kind": self.kind, "message": self.message,
            "broke": place(self.broke), "cause": place(self.cause), "why": self.why,
            "steps": [{"place": place(s.place), "what": s.what} for s in self.steps],
            "values": self.values, "raised_in": self.raised_in,
            "stack": [place(p) for p in self.stack], "fingerprint": self.fingerprint,
        }  # fmt: skip


# --------------------------------------------------------------------------- #
# Source
# --------------------------------------------------------------------------- #


@functools.lru_cache(maxsize=1)
def _library_folders() -> tuple[str, ...]:
    found = {
        sysconfig.get_paths().get(k, "") for k in ("stdlib", "platstdlib", "purelib", "platlib")
    }
    return tuple(os.path.normcase(os.path.realpath(p)) + os.sep for p in found if p)


@functools.lru_cache(maxsize=2048)
def is_own(file: str) -> bool:
    """Whether a file is the user's code, not Python's or an installed package's."""
    if not file or file.startswith("<") or not os.path.isfile(file):
        return False
    path = os.path.normcase(os.path.realpath(file))
    parts = path.split(os.sep)
    if "site-packages" in parts or "dist-packages" in parts or "loglens_shim" in parts:
        return False
    return not path.startswith(_library_folders())


_trees: dict[str, tuple[float, ast.Module | None]] = {}


def _tree(file: str) -> ast.Module | None:
    try:
        stamp = os.stat(file).st_mtime
    except OSError:
        return None
    known = _trees.get(file)
    if known is None or known[0] != stamp:
        try:
            tree: ast.Module | None = ast.parse("".join(linecache.getlines(file)))
        except (SyntaxError, ValueError, RecursionError):
            tree = None
        if tree is not None:
            for node in ast.walk(tree):
                for child in ast.iter_child_nodes(node):
                    child.parent = node  # type: ignore[attr-defined]
        if len(_trees) > 200:
            _trees.clear()
        known = _trees[file] = (stamp, tree)
    return known[1]


def _up(node: ast.AST) -> Iterator[ast.AST]:
    parent = getattr(node, "parent", None)
    while parent is not None:
        yield parent
        parent = getattr(parent, "parent", None)


def _scope_of(node: ast.AST) -> ast.AST:
    return next(
        (p for p in _up(node) if isinstance(p, (*_FUNCTIONS, ast.ClassDef, ast.Module))), node
    )


def _statement(node: ast.AST) -> ast.AST:
    if isinstance(node, ast.stmt):
        return node
    return next((p for p in _up(node) if isinstance(p, ast.stmt)), node)


def _text(node: ast.AST | None, limit: int = 60) -> str:
    if node is None:
        return ""
    try:
        text = " ".join(ast.unparse(node).split())
    except Exception:  # noqa: BLE001 — only a description
        return ""
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _code(file: str, line: int) -> str:
    return linecache.getline(file, line).strip()[:200]


# --------------------------------------------------------------------------- #
# Values, without running any of the program's code
# --------------------------------------------------------------------------- #

_PLAIN = (int, float, complex, bool, str, bytes, type(None))


def show(value: Any, limit: int = 100, depth: int = 0) -> str:
    kind = type(value)
    if kind in (str, bytes):
        text = repr(value if len(value) <= limit else value[:limit])
        return text if len(value) <= limit else f"{text}… ({len(value)} long)"
    if kind in _PLAIN:
        return repr(value) if kind is not int or value.bit_length() < 500 else "a huge number"
    if kind in (list, tuple, set, frozenset):
        name, size = kind.__name__, len(value)
        if size == 0 or depth:
            return f"empty {name}" if size == 0 else f"{name} of {size}"
        inside = ", ".join(show(v, 30, depth + 1) for v in islice(value, 4))
        return f"{name} of {size}: {inside}" + ("…" if size > 4 else "")
    if kind is dict:
        if not value or depth:
            return "empty dict" if not value else f"dict of {len(value)}"
        inside = ", ".join(
            f"{show(k, 30, 1)}: {'<hidden>' if _is_secret(k) else show(v, 30, 1)}"
            for k, v in islice(value.items(), 5)
        )
        return f"dict of {len(value)}: {inside}" + ("…" if len(value) > 5 else "")
    if isinstance(value, (types.FunctionType, types.MethodType, type, types.ModuleType)):
        return f"{kind.__name__} {getattr(value, '__name__', '?')}"
    return (
        f"{kind.__module__}.{kind.__qualname__} object"
        if kind.__module__ != "builtins"
        else f"{kind.__name__}"
    )


def _is_secret(name: Any) -> bool:
    return isinstance(name, str) and bool(_SECRET.search(name))


def _static_attr(obj: Any, name: str) -> Any:
    """An attribute that lies in the object or its class as plain data or a function."""
    if isinstance(obj, types.ModuleType):
        return vars(obj).get(name, _MISSING)
    try:
        inside = object.__getattribute__(obj, "__dict__")
    except Exception:  # noqa: BLE001 — __slots__, C types
        inside = {}
    if isinstance(inside, dict) and name in inside:
        return inside[name]
    for cls in (obj, *obj.__mro__)[1:] if isinstance(obj, type) else type(obj).__mro__:
        if name in vars(cls):
            found = vars(cls)[name]
            if isinstance(found, types.MemberDescriptorType) and not isinstance(obj, type):
                try:
                    return found.__get__(obj)  # a slot: plain data
                except AttributeError:
                    return _MISSING
            if isinstance(found, (staticmethod, classmethod)):
                return found.__func__
            if isinstance(found, (types.FunctionType, *_PLAIN, list, dict, tuple)):
                return found
            return _MISSING  # a property or the like would run code
    return _MISSING


def _value(node: ast.AST | None, frame: types.FrameType | None) -> Any:
    if isinstance(node, ast.Constant):
        return node.value
    if frame is None or node is None:
        return _MISSING
    if isinstance(node, ast.Name):
        for where in (frame.f_locals, frame.f_globals, vars(builtins)):
            if node.id in where:
                return where[node.id]
        return _MISSING
    if isinstance(node, ast.Attribute):
        obj = _value(node.value, frame)
        return _MISSING if obj is _MISSING else _static_attr(obj, node.attr)
    if isinstance(node, ast.Subscript):
        box, key = _value(node.value, frame), _value(node.slice, frame)
        if box is _MISSING or type(box) not in (dict, list, tuple) or type(key) not in (int, str):
            return _MISSING
        try:
            return box[key]
        except (KeyError, IndexError, TypeError):
            return _MISSING
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        inner = _value(node.operand, frame)
        return -inner if type(inner) in (int, float) else _MISSING
    return _MISSING


def _could_be(node: ast.AST | None, value: Any) -> bool:
    """False when an expression surely has another value than ``value``."""
    if node is None:
        return value is None
    if value is _MISSING:
        return True
    if isinstance(node, ast.Constant):
        return type(node.value) is type(value) and node.value == value
    made = {
        ast.Dict: dict, ast.DictComp: dict, ast.List: list, ast.ListComp: list, ast.Set: set,
        ast.SetComp: set, ast.Tuple: tuple, ast.JoinedStr: str,
    }.get(type(node))  # fmt: skip
    if made is not None:
        if type(value) is not made:
            return False
        if isinstance(node, (ast.List, ast.Dict, ast.Tuple)) and not value:
            return not (node.elts if not isinstance(node, ast.Dict) else node.keys)
        return True
    if isinstance(node, ast.Compare):
        return isinstance(value, bool)
    if isinstance(node, (ast.Lambda, ast.GeneratorExp)):
        return value is not None and type(value) not in _PLAIN
    if isinstance(node, ast.IfExp):
        return _could_be(node.body, value) or _could_be(node.orelse, value)
    return True


# --------------------------------------------------------------------------- #
# The frames of the exception
# --------------------------------------------------------------------------- #


@dataclass
class _Spot:
    """A frame, and the expression in it that was being evaluated."""

    frame: types.FrameType
    line: int
    span: tuple[int, int, int, int] | None = None

    @property
    def file(self) -> str:
        return self.frame.f_code.co_filename

    @functools.cached_property
    def tree(self) -> ast.Module | None:
        return _tree(self.file)

    @functools.cached_property
    def node(self) -> ast.AST | None:
        """The failing expression; without exact positions (Python 3.10) the statement."""
        if self.tree is None:
            return None
        best: ast.AST | None = None
        for node in ast.walk(self.tree):
            if not isinstance(node, (ast.stmt, ast.expr)) or node.end_lineno is None:
                continue
            if self.span is not None and (
                (node.lineno, node.end_lineno, node.col_offset, node.end_col_offset) == self.span
            ):
                return node
            if isinstance(node, ast.stmt) and node.lineno <= self.line <= node.end_lineno:
                if best is None or node.lineno >= best.lineno:  # type: ignore[attr-defined]
                    best = node
        return best

    @functools.cached_property
    def function(self) -> ast.AST | None:
        """The function, class body or module this frame runs."""
        if self.tree is None or self.frame.f_code.co_name == "<module>":
            return self.tree
        first, found = self.frame.f_code.co_firstlineno, None
        for node in ast.walk(self.tree):
            if isinstance(node, (*_FUNCTIONS, ast.ClassDef)):
                start = min([node.lineno, *(d.lineno for d in getattr(node, "decorator_list", []))])
                named = getattr(node, "name", "<lambda>") == self.frame.f_code.co_name
                if named and start <= first <= node.lineno + 1:
                    found = node
        return found if found is not None else (_scope_of(self.node) if self.node else None)

    def place(self, line: int | None = None) -> Place:
        line = line or self.line
        name = self.frame.f_code.co_name
        return Place(self.file, line, "" if name == "<module>" else name, _code(self.file, line))


def _spots(tb: types.TracebackType | None) -> list[_Spot]:
    out: list[_Spot] = []
    while tb is not None and len(out) < 1000:
        span = None
        if sys.version_info >= (3, 11) and tb.tb_lasti >= 0:
            for at, pos in enumerate(tb.tb_frame.f_code.co_positions()):
                if at == tb.tb_lasti // 2:
                    if None not in pos:
                        span = (pos[0], pos[1], pos[2], pos[3])
                    break
        out.append(_Spot(tb.tb_frame, tb.tb_lineno, span))
        tb = tb.tb_next
    return out


def _root(exc: BaseException) -> BaseException:
    """The exception that started it, for `raise X from Y` and `except: raise X(...)`."""
    seen = {id(exc)}
    while True:
        before = exc.__cause__
        if before is None and not exc.__suppress_context__ and exc.__context__ is not None:
            spots = [s for s in _spots(exc.__traceback__) if is_own(s.file)]
            if spots and isinstance(_statement(spots[-1].node or ast.Pass()), ast.Raise):
                before = exc.__context__
        if before is None or id(before) in seen or before.__traceback__ is None:
            return exc
        seen.add(id(before))
        exc = before


# --------------------------------------------------------------------------- #
# Which value was bad?
# --------------------------------------------------------------------------- #


def _all(node: ast.AST | None, *kinds: type) -> list[Any]:
    if node is None:
        return []
    if isinstance(node, (ast.If, ast.While)):  # its body is not what failed
        node = node.test
    elif isinstance(node, (ast.For, ast.AsyncFor)):
        node = node.iter
    elif isinstance(node, (ast.With, ast.AsyncWith)):
        node = ast.Tuple([i.context_expr for i in node.items], ast.Load())
    elif isinstance(node, (*_FUNCTIONS, ast.ClassDef, ast.Try)):
        return []
    return [n for n in ast.walk(node) if isinstance(n, kinds)]


def _same_word(name: Any, names: Any) -> str | None:
    """A key that is the same but for blanks around it or capital letters."""
    if not isinstance(name, str) or not name.strip():
        return None
    plain = name.strip().casefold()
    return next((n for n in names if isinstance(n, str) and n != name and n.strip().casefold() == plain), None)  # fmt: skip


def _near(name: Any, names: Any) -> str:
    if not isinstance(name, str):
        return ""
    if (same := _same_word(name, names)) is not None:
        return f" {same!r} is there: only blanks or capital letters are different."
    close = difflib.get_close_matches(name, [n for n in names if isinstance(n, str)], 1, 0.7)
    return f" Did you mean {close[0]!r}?" if close else ""


def _suspects(exc: BaseException, spot: _Spot, raised_here: bool) -> tuple[list[ast.AST], str]:
    """The expressions whose value explains the error, the likeliest first, and a sentence."""
    node, frame, message = spot.node, spot.frame, str(exc)[:500]
    statement = _statement(node) if node is not None else None
    if raised_here and isinstance(statement, ast.Raise):
        for parent in _up(statement):
            if isinstance(parent, (*_FUNCTIONS, ast.Module)):
                break
            if isinstance(parent, ast.If) and statement in ast.walk(ast.Module(parent.body, [])):
                names = _all(parent.test, ast.Name, ast.Attribute)
                known = [
                    n
                    for n in names
                    if _value(n, frame) is not _MISSING and not callable(_value(n, frame))
                ]
                return known[:1], f"The check `{_text(parent.test)}` was true."
        return [], ""
    if isinstance(exc, UnboundLocalError) or isinstance(exc, NameError):
        name = getattr(exc, "name", None) or (re.findall(r"'([^']+)'", message) or [""])[0]
        if isinstance(exc, UnboundLocalError):
            return [], f"{name} only gets a value on a path that did not run."
        return [], f"There is no {name!r} here." + _near(
            name, [*frame.f_locals, *frame.f_globals, *dir(builtins)]
        )
    if isinstance(exc, AttributeError):
        name = (
            getattr(exc, "name", None) or (re.findall(r"attribute '([^']+)'", message) or [""])[0]
        )
        obj = getattr(exc, "obj", _MISSING)
        for n in _all(node, ast.Attribute) or _all(statement, ast.Attribute):
            value = _value(n.value, frame)
            if n.attr == name and (value is _MISSING or obj is _MISSING or value is obj):
                if value is None or obj is None:
                    return [n.value], f"`{_text(n.value)}` is None."
                kind = type(obj if obj is not _MISSING else value)
                hint = _near(name, [a for c in kind.__mro__ for a in vars(c)])
                return [n.value], f"`{_text(n.value)}` is {_a(kind)}, which has no {name!r}.{hint}"
        return [], ""
    if isinstance(exc, KeyError) and exc.args:
        key = exc.args[0]
        for n in _all(node, ast.Subscript) or _all(statement, ast.Subscript):
            box, wanted = _value(n.value, frame), _value(n.slice, frame)
            if box is os.environ or _text(n.value) == "os.environ":
                return [], f"The environment variable {key} is not set."
            if type(box) is dict and (wanted is _MISSING or wanted == key) and key not in box:
                keys = ", ".join(show(k, 20, 1) for k in list(box)[:6])
                has = f"it has {keys}{'…' if len(box) > 6 else ''}" if box else "it is empty"
                about = f"`{_text(n.value)}` has no {show(key, 40)}; {has}.{_near(key, box)}"
                constant = isinstance(n.slice, ast.Constant)
                if not constant and _same_word(key, box) is not None:
                    return [n.slice], about  # the key is wrong, and not what it was looked up in
                return ([n.value] if constant else [n.slice, n.value]), about
        return [], ""
    if isinstance(exc, IndexError):
        for n in _all(node, ast.Subscript) or _all(statement, ast.Subscript):
            box, at = _value(n.value, frame), _value(n.slice, frame)
            if type(box) in (list, tuple, str):
                if not box:
                    return [n.value], f"`{_text(n.value)}` is empty."
                if type(at) is int and not -len(box) <= at < len(box):
                    about = f"`{_text(n.value)}` has {len(box)} items; the last is number {len(box) - 1}, not {at}."
                    return ([] if isinstance(n.slice, ast.Constant) else [n.slice]) + [
                        n.value
                    ], about
        return [], ""
    if isinstance(exc, ZeroDivisionError):
        for n in _all(node, ast.BinOp, ast.AugAssign) or _all(statement, ast.BinOp, ast.AugAssign):
            if isinstance(n.op, (ast.Div, ast.FloorDiv, ast.Mod)):
                right = n.right if isinstance(n, ast.BinOp) else n.value
                if isinstance(right, ast.Call) and _text(right.func) == "len" and right.args:
                    return [
                        right.args[0]
                    ], f"`{_text(right.args[0])}` is empty, so its length is 0."
                if _value(right, frame) in (0, _MISSING):
                    return [right], f"`{_text(right)}` is 0."
        return [], ""
    if isinstance(exc, TypeError):
        return _type_suspects(node, statement, frame, message)
    if isinstance(exc, AssertionError):
        test = statement.test if isinstance(statement, ast.Assert) else None
        if isinstance(test, ast.Compare) and len(test.ops) == 1:
            left, right = test.left, test.comparators[0]
            a, b = _value(left, frame), _value(right, frame)
            said = " and ".join(
                f"`{_text(n)}` is {show(v, 60)}" for n, v in ((left, a), (right, b))
                if v is not _MISSING and not isinstance(n, ast.Constant)
            )  # fmt: skip
            return [
                n for n in (left, right) if not isinstance(n, ast.Constant)
            ], said and said + "."
        return ([test] if test is not None else []), ""
    # Anything else that a library raised: what was handed to it on this line?
    given: list[ast.AST] = []
    for call in _all(node, ast.Call) or _all(statement, ast.Call):
        for arg in [*call.args, *(k.value for k in call.keywords)]:
            value = _value(arg, frame)
            if value is _MISSING or isinstance(arg, ast.Constant):
                continue
            plain = (
                type(value) in (str, int, float) and str(value).strip() and str(value) in message
            )
            if value is None or plain:
                given.append(arg)
    if given:
        return given[:1], f"`{_text(given[0])}` was {show(_value(given[0], frame), 60)}."
    return [], ""


def _a(kind: type) -> str:
    name = kind.__name__
    return ("an " if name[:1].lower() in "aeiou" else "a ") + name


def _type_suspects(
    node: ast.AST | None, statement: ast.AST | None, frame: types.FrameType, message: str
) -> tuple[list[ast.AST], str]:
    pairs: list[tuple[ast.AST, ...]] = []
    if (
        "unsupported operand" in message
        or "can only concatenate" in message
        or "must be str" in message
    ):
        for n in _all(node, ast.BinOp, ast.AugAssign) or _all(statement, ast.BinOp, ast.AugAssign):
            pairs.append((n.left, n.right) if isinstance(n, ast.BinOp) else (n.target, n.value))
    elif "not supported between" in message:
        pairs = [
            (n.left, *n.comparators)
            for n in _all(node, ast.Compare) or _all(statement, ast.Compare)
        ]
    elif (
        "is not iterable" in message
        or "is not a container" in message
        or "cannot unpack" in message
    ):
        for n in _all(statement, ast.Compare):
            if any(isinstance(op, (ast.In, ast.NotIn)) for op in n.ops):
                pairs.append(tuple(n.comparators))
        if isinstance(statement, (ast.For, ast.AsyncFor)):
            pairs.append((statement.iter,))
        if isinstance(statement, ast.Assign):
            pairs.append((statement.value,))
        pairs += [tuple(n.args) for n in _all(statement, ast.Call)]
        pairs += [
            (g.iter,)
            for n in _all(statement, ast.ListComp, ast.GeneratorExp, ast.DictComp, ast.SetComp)
            for g in n.generators
        ]
    elif (
        "not subscriptable" in message
        or "item assignment" in message
        or "indices must be" in message
    ):
        pairs = [
            (n.value, n.slice) for n in _all(node, ast.Subscript) or _all(statement, ast.Subscript)
        ]
    elif "is not callable" in message:
        pairs = [(n.func,) for n in _all(node, ast.Call) or _all(statement, ast.Call)]
    else:  # a library function did not like an argument
        pairs = [
            (*n.args, *(k.value for k in n.keywords))
            for n in _all(node, ast.Call) or _all(statement, ast.Call)
        ]
    named = re.findall(r"'([\w.]+)'", message)
    groups = [[(n, _value(n, frame)) for n in group] for group in pairs]
    # Without exact positions there are several expressions to choose from: look for the most
    # telling value in all of them before settling for a lesser one.
    for known in groups:
        for n, v in known:
            if v is None:
                return [n], f"`{_text(n)}` is None."
    if "NoneType" in named:  # a value that has no name: the call that gave it
        for known in groups:
            nameless = (ast.Call, ast.Attribute, ast.Subscript)
            calls = [n for n, v in known if v is _MISSING and isinstance(n, nameless)]
            if len(calls) == 1:
                return [calls[0]], f"`{_text(calls[0])}` is None."
    number = "int" in named or "float" in named or "unsupported" in message
    for known in groups:
        for n, v in known:
            if type(v) is str and not isinstance(n, ast.Constant) and "str" in named and number:
                return [n], f"`{_text(n)}` is the text {show(v, 40)}, not a number."
    for known in groups:
        for n, v in known:
            if v is not _MISSING and type(v).__name__ in named and not isinstance(n, ast.Constant):
                return [n], f"`{_text(n)}` is {_a(type(v))}: {show(v, 60)}."
    return [], ""


# --------------------------------------------------------------------------- #
# Where does it come from?
# --------------------------------------------------------------------------- #


def _targets(node: ast.AST) -> Iterator[tuple[ast.AST, ast.AST | None, str]]:
    """(target, value, kind) of every way a statement or expression binds a name."""
    if isinstance(node, ast.Assign):
        for t in node.targets:
            if isinstance(t, (ast.Tuple, ast.List)):
                given = node.value.elts if isinstance(node.value, (ast.Tuple, ast.List)) else []
                for i, part in enumerate(t.elts):
                    if len(given) == len(t.elts):
                        yield part, given[i], "="
                    else:
                        yield part, node.value, "unpack"
            else:
                yield t, node.value, "="
    elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
        yield node.target, node.value, "="
    elif isinstance(node, ast.AugAssign):
        yield node.target, None, "change"
    elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
        parts = (
            node.target.elts if isinstance(node.target, (ast.Tuple, ast.List)) else [node.target]
        )
        for part in parts:
            yield part, node.iter, "loop" if len(parts) == 1 else "unpack"
    elif isinstance(node, (ast.With, ast.AsyncWith)):
        for item in node.items:
            if item.optional_vars is not None:
                yield item.optional_vars, item.context_expr, "with"


def _inside(scope: ast.AST) -> Iterator[ast.AST]:
    """Everything in a function except what is in functions and classes inside it."""
    todo = list(getattr(scope, "body", [])) if not isinstance(scope, ast.Lambda) else [scope.body]
    while todo:
        node = todo.pop()
        yield node
        if not isinstance(node, (*_FUNCTIONS, ast.ClassDef)):
            todo.extend(ast.iter_child_nodes(node))


def _other_branch(a: ast.AST, b: ast.AST) -> bool:
    """Whether ``a`` and ``b`` lie in branches of one `if` of which only one can run."""
    above = {id(p): c for c, p in zip([b, *_up(b)], _up(b), strict=False)}
    child = a
    for parent in _up(a):
        other = above.get(id(parent))
        if other is not None:
            if not isinstance(parent, ast.If) or child is other:
                return False
            in_body = lambda n: any(n is s for s in parent.body)  # noqa: B023, E731
            in_else = lambda n: any(n is s for s in parent.orelse)  # noqa: B023, E731
            return (in_body(child) and in_else(other)) or (in_else(child) and in_body(other))
        child = parent
    return False


def _binding(
    name: str, scope: ast.AST, before: ast.AST | None, line: int, value: Any
) -> tuple | None:
    found = []
    for node in _inside(scope):
        for target, source, kind in _targets(node):
            if isinstance(target, ast.Name) and target.id == name:
                at = target.lineno
                if at > line or (
                    at == line
                    and before is not None
                    and _statement(target) is _statement(before)
                    and kind != "loop"
                ):
                    continue
                if kind == "=" and not _could_be(source, value):
                    continue
                if before is not None and _other_branch(target, before):
                    continue
                found.append((at, target, source, kind))
    return max(found, key=lambda f: f[0]) if found else None


class _Tracer:
    def __init__(self, spots: list[_Spot]):
        self.spots = spots
        self.steps: list[Step] = []
        self.seen: set[tuple[str, int, str]] = set()

    def add(self, file: str, line: int, func: str, what: str) -> bool:
        key = (file, line, what)
        if key in self.seen or len(self.steps) >= MAX_STEPS:
            return False
        self.seen.add(key)
        last = self.steps[-1] if self.steps else None
        if last and (last.place.file, last.place.line) == (file, line):
            last.what = f"{last.what}: {what}"  # one line of code, one step
            return True
        self.steps.append(Step(Place(file, line, func, _code(file, line)), what))
        return True

    def follow(self, node: ast.AST, at: int, value: Any) -> None:
        """Follow the value of ``node``, evaluated in frame number ``at``, back to its source."""
        spot = self.spots[at]
        if value is _MISSING:
            value = _value(node, spot.frame)
        name = spot.frame.f_code.co_name
        func = "" if name == "<module>" else name
        if isinstance(node, ast.Name):
            self._name(node, at, value, func)
        elif isinstance(node, ast.Attribute):
            self._attribute(node, spot, value)
        elif isinstance(node, ast.Call):
            self._call(node, at, value, func)
        elif isinstance(node, ast.Await):
            self.follow(node.value, at, value)
        elif isinstance(node, ast.Subscript):
            if isinstance(node.value, (ast.Name, ast.Attribute)):
                box = _value(node.value, spot.frame)
                if box is not _MISSING:
                    self.follow(node.value, at, box)
        elif isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
            self.follow(node.values[-1], at, value)
        elif isinstance(node, ast.IfExp):
            could = [n for n in (node.body, node.orelse) if _could_be(n, value)]
            if len(could) == 1:
                self.follow(could[0], at, value)

    def _name(self, node: ast.Name, at: int, value: Any, func: str) -> None:
        spot, name = self.spots[at], node.id
        scope = spot.function
        if scope is None or name not in spot.frame.f_locals and name not in spot.frame.f_globals:
            return
        bound = _binding(name, scope, node, max(spot.line, node.lineno), value)
        if bound is None and name in spot.frame.f_locals and isinstance(scope, _FUNCTIONS):
            self._argument(name, scope, at, value)
            return
        where = func
        if bound is None:
            if name in spot.frame.f_locals and spot.frame.f_code.co_name != "<module>":
                return  # comes from an enclosing function
            if spot.tree is None:
                return
            bound, where = _binding(name, spot.tree, None, 10**9, value), ""
            if bound is None:
                return
        line, _target, source, kind = bound
        shown = "<hidden>" if _is_secret(name) else show(value, 50)
        if kind == "loop":
            box = _value(source, spot.frame)
            number = ""
            if type(box) in (list, tuple):
                hit = next((i for i, v in enumerate(box) if v is value), None)
                number = f", item {hit} of {len(box)}" if hit is not None else ""
            self.add(spot.file, line, where, f"{name} is {shown}{number}, from `{_text(source)}`")
            return
        if kind == "unpack":
            self.add(spot.file, line, where, f"{name} is {shown}, a part of `{_text(source)}`")
            return
        if kind == "change":
            self.add(spot.file, line, where, f"{name} was changed here to {shown}")
            return
        verb = "is set to" if isinstance(source, ast.Constant) else "is"
        if (
            self.add(spot.file, line, where, f"{name} {verb} {shown} here")
            and source is not None
            and kind == "="
        ):
            self.follow(source, at, value)

    def _argument(self, name: str, scope: Any, at: int, value: Any) -> None:
        spot, args = self.spots[at], scope.args
        order = [a.arg for a in [*args.posonlyargs, *args.args]]
        if name not in order and name not in [a.arg for a in args.kwonlyargs]:
            return
        shown = "<hidden>" if _is_secret(name) else show(value, 50)
        func = getattr(scope, "name", "<lambda>")
        call = self.spots[at - 1].node if at > 0 else None
        if isinstance(call, ast.Await):
            call = call.value
        if at == 0 or not isinstance(call, ast.Call) or not is_own(self.spots[at - 1].file):
            calls = (
                [
                    c
                    for c in _all(_statement(call), ast.Call)
                    if _text(c.func).split(".")[-1] == func
                ]
                if call is not None and at > 0
                else []
            )
            if len(calls) != 1 or not is_own(self.spots[at - 1].file):
                self.add(spot.file, scope.lineno, func, f"{name} was given as {shown} to {func}()")
                return
            call = calls[0]
        given = next((k.value for k in call.keywords if k.arg == name), None)
        if given is None and any(isinstance(a, ast.Starred) for a in call.args):
            return
        if given is None and name in order:
            place = order.index(name)
            bound = order[0] in ("self", "cls") and not (
                isinstance(call.func, ast.Attribute)
                and isinstance(_value(call.func.value, self.spots[at - 1].frame), type)
                and order[0] == "self"
            )
            place -= bound
            if 0 <= place < len(call.args):
                given = call.args[place]
        if given is None:
            if not any(k.arg is None for k in call.keywords):
                self.add(
                    spot.file,
                    scope.lineno,
                    func,
                    f"{name} was not given, so it has its default, {shown}",
                )
            return
        above = self.spots[at - 1]
        where = above.frame.f_code.co_name
        if self.add(
            above.file,
            call.lineno,
            "" if where == "<module>" else where,
            f"{shown} is given to {func}() as {name}",
        ):
            self.follow(given, at - 1, value)

    def _attribute(self, node: ast.Attribute, spot: _Spot, value: Any) -> None:
        obj = _value(node.value, spot.frame)
        if obj is _MISSING or isinstance(obj, types.ModuleType) or value is _MISSING:
            return
        owner = obj if isinstance(obj, type) else type(obj)
        sets: list[tuple[str, str, int, ast.AST | None]] = []
        for cls in owner.__mro__:
            module = sys.modules.get(cls.__module__)
            file = getattr(module, "__file__", None) or (
                spot.file if cls.__module__ == "__main__" else ""
            )
            tree = _tree(file) if file and is_own(file) else None
            body = (
                next(
                    (
                        n
                        for n in ast.walk(tree)
                        if isinstance(n, ast.ClassDef) and n.name == cls.__name__
                    ),
                    None,
                )
                if tree
                else None
            )
            if body is None:
                continue
            for n in body.body:
                for target, source, kind in _targets(n):
                    if isinstance(target, ast.Name) and target.id == node.attr:
                        sets.append((file, cls.__name__, n.lineno, source if kind == "=" else None))
                if isinstance(n, _FUNCTIONS):
                    for inner in _inside(n):
                        for target, source, _kind in _targets(inner):
                            if (
                                isinstance(target, ast.Attribute)
                                and target.attr == node.attr
                                and _text(target.value) == "self"
                            ):
                                sets.append((file, getattr(n, "name", ""), target.lineno, source))
        fits = [s for s in sets if _could_be(s[3], value)]
        exact = [s for s in fits if isinstance(s[3], ast.Constant)] or fits
        if not exact:
            return
        file, func, line, _source = exact[0]
        what = f"{_text(node)} is {show(value, 50)} from here on"
        others = [
            s
            for s in sets
            if s not in fits or s[3] is not None and not isinstance(s[3], ast.Constant)
        ]
        if value is None and others and others[0] != exact[0]:
            what += f"; only {others[0][1]}() (line {others[0][2]}) gives it a value, and that had not run"
        self.add(file, line, func, what)

    def _call(self, node: ast.Call, at: int, value: Any, func: str) -> None:
        spot = self.spots[at]
        called = _value(node.func, spot.frame)
        text = _text(node.func)
        first = _value(node.args[0], spot.frame) if node.args else _MISSING
        line = node.lineno
        if value is None:
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "get"
                and len(node.args) == 1
            ):
                box = _value(node.func.value, spot.frame)
                if box is os.environ:
                    self.add(spot.file, line, func, f"the environment variable {first} is not set")
                    return
                if type(box) is dict and first is not _MISSING and first not in box:
                    self.add(
                        spot.file,
                        line,
                        func,
                        f"`{_text(node.func.value)}` has no {show(first, 40)}, so .get() gives None.{_near(first, box)}",
                    )
                    return
            if text in ("os.getenv", "getenv"):
                self.add(spot.file, line, func, f"the environment variable {first} is not set")
                return
            if text in ("re.match", "re.search", "re.fullmatch"):
                self.add(spot.file, line, func, "the pattern does not match, so there is no result")
                return
            if text == "shutil.which":
                self.add(spot.file, line, func, f"the program {show(first)} is not installed")
                return
        self._enter(called, value)

    def _enter(self, called: Any, value: Any) -> None:
        """Look for the `return` in one of our own functions that gave ``value``."""
        if isinstance(called, types.MethodType):
            called = called.__func__
        while hasattr(called, "__wrapped__") and isinstance(called, types.FunctionType):
            called = vars(called)["__wrapped__"]
        if not isinstance(called, types.FunctionType) or not is_own(called.__code__.co_filename):
            return
        file = called.__code__.co_filename
        tree = _tree(file)
        body = next(
            (n for n in ast.walk(tree) if isinstance(n, _FUNCTIONS[:2]) and n.name == called.__code__.co_name
             and min([n.lineno, *(d.lineno for d in n.decorator_list)]) <= called.__code__.co_firstlineno <= n.lineno), None,
        ) if tree else None  # fmt: skip
        if body is None or any(isinstance(n, (ast.Yield, ast.YieldFrom)) for n in _inside(body)):
            return
        self._returned(body, file, called, value)

    def _returned(self, body: Any, file: str, called: types.FunctionType, value: Any) -> None:
        returns = sorted(
            (n for n in _inside(body) if isinstance(n, ast.Return)), key=lambda n: n.lineno
        )
        fits = [n for n in returns if _could_be(n.value, value)]
        sure = [n for n in fits if n.value is None or isinstance(n.value, ast.Constant)]
        name = f"{body.name}()"
        if value is None and not sure and _can_fall_through(body.body):
            what = f"{name} ends without a return, so it gives None"
            if returns:
                what = f"{name} gives None when it gets to its end without a return"
            self.add(file, body.lineno, body.name, what)
            return
        hit = (sure or fits)[:1]
        if not hit:
            return
        node = hit[0]
        when = ""
        for parent in _up(node):
            if parent is body:
                break
            if isinstance(parent, ast.ExceptHandler):
                when = f" after catching {_text(parent.type) or 'an error'}"
                break
            if isinstance(parent, ast.If):
                negated = any(node is n for s in parent.orelse for n in ast.walk(s))
                when = f" when `{_text(parent.test)}`" + (" is false" if negated else "")
                break
        many = " (one of several places)" if len(sure or fits) > 1 else ""
        if self.add(
            file, node.lineno, body.name, f"{name} returns {show(value, 50)} here{when}{many}"
        ):
            inner = node.value
            if many:
                return
            if isinstance(inner, ast.Name):
                bound = _binding(inner.id, body, inner, node.lineno, value)
                if not bound or bound[3] != "=" or not _surely_ran(bound[1], node):
                    return
                shown = "<hidden>" if _is_secret(inner.id) else show(value, 50)
                if isinstance(bound[2], ast.Constant):
                    self.add(file, bound[0], body.name, f"{inner.id} is set to {shown} here")
                    return
                inner = bound[2]
                if not isinstance(inner, (ast.Call, ast.Subscript, ast.Attribute)) or not self.add(
                    file, bound[0], body.name, f"`{_text(inner)}` gives {shown}"
                ):
                    return
            # That function has ended and its variables are gone, but its code is still there.
            if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Name):
                self._enter(called.__globals__.get(inner.func.id), value)


def _surely_ran(earlier: ast.AST, later: ast.AST) -> bool:
    """Whether ``earlier`` always ran when ``later`` does: no `if`, loop or `try` around it alone."""
    around = {id(p) for p in _up(later)}
    for parent in _up(earlier):
        if id(parent) in around:
            return True
        if isinstance(parent, ast.stmt) and not isinstance(
            parent, (ast.Assign, ast.AnnAssign, ast.With, ast.AsyncWith)
        ):
            return False
    return False


def _can_fall_through(body: list[ast.stmt]) -> bool:
    if not body:
        return True
    last = body[-1]
    if isinstance(last, (ast.Return, ast.Raise, ast.Continue, ast.Break)):
        return False
    if isinstance(last, ast.If):
        return _can_fall_through(last.body) or _can_fall_through(last.orelse)
    if isinstance(last, (ast.With, ast.AsyncWith)):
        return _can_fall_through(last.body)
    if isinstance(last, ast.Try):
        return _can_fall_through(last.orelse or last.body) or any(
            _can_fall_through(h.body) for h in last.handlers
        )
    return not (isinstance(last, ast.While) and _text(last.test) in ("True", "1"))


# --------------------------------------------------------------------------- #
# All together
# --------------------------------------------------------------------------- #


def diagnose(exc: BaseException) -> Diagnosis:
    """Where an exception broke, where it comes from, and why. Never raises."""
    kind = type(exc).__name__
    try:
        message = str(exc)
    except Exception:  # noqa: BLE001 — a broken __str__
        message = ""
    out = Diagnosis(f"{kind}: {message}" if message else kind, kind, message, None)
    try:
        _fill(out, exc)
    except Exception:  # noqa: BLE001 — a debugger must not add errors of its own
        if os.environ.get("LOGLENS_DEBUG"):
            raise
    return out


def _fill(out: Diagnosis, exc: BaseException) -> None:
    root = _root(exc)
    every = _spots(root.__traceback__)
    out.stack = [s.place() for s in _spots(exc.__traceback__) if is_own(s.file)][-30:]
    own = [i for i, s in enumerate(every) if is_own(s.file)]
    if not own:
        name = every[-1].place() if every else None
        out.broke = name
        out.fingerprint = _fingerprint(out)
        return
    at = own[-1]
    spot = every[at]
    out.broke = spot.place()
    deepest = every[-1]
    if deepest is not spot:
        module = deepest.frame.f_globals.get("__name__", "")
        out.raised_in = f"{module}.{deepest.frame.f_code.co_name}"
    out.values = _values(spot)
    out.fingerprint = _fingerprint(out)
    nodes, out.why = _suspects(root, spot, deepest is spot)
    if root is not exc:
        first = f"{type(root).__name__}: {root}"[:200]
        out.why = f"It began with {first}. {out.why}".strip()
    if "Did you mean" in out.why:
        return  # a typing error: this line is the cause
    for node in nodes:
        tracer = _Tracer(every[: at + 1])
        tracer.follow(node, at, _MISSING if not _is_none_call(node, root) else None)
        if tracer.steps:
            out.steps = tracer.steps[::-1]
            origin = out.steps[0].place
            if (origin.file, origin.line) != (out.broke.file, out.broke.line):
                out.cause = origin
            break


def _is_none_call(node: ast.AST, exc: BaseException) -> bool:
    return isinstance(node, ast.Call) and "NoneType" in str(exc)


def _values(spot: _Spot) -> dict[str, str]:
    """The variables that the failing statement uses."""
    out: dict[str, str] = {}
    statement = _statement(spot.node) if spot.node is not None else None
    for n in _all(statement, ast.Name, ast.Attribute):
        text = _text(n)
        value = _value(n, spot.frame)
        if (
            value is _MISSING
            or callable(value)
            or isinstance(value, types.ModuleType)
            or text in out
        ):
            continue
        out[text] = "<hidden>" if any(_is_secret(p) for p in text.split(".")) else show(value)
        if len(out) >= 10:
            break
    return out


def _fingerprint(out: Diagnosis) -> str:
    """The same for the same mistake, also after lines moved or values changed."""
    b = out.broke
    where = f"{os.path.basename(b.file)}|{b.func}|{b.code}" if b else out.message
    return hashlib.sha256(f"{out.kind}|{where}".encode()).hexdigest()[:16]
