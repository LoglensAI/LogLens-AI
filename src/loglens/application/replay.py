"""A recorded run of a program (`loglens debug --record`), to walk through in both directions.

A step is one line that is about to run, together with every variable as it was at that moment.
The program itself is over: nothing here runs any of its code.
"""

from __future__ import annotations

import ast
import json
import os
from bisect import bisect_right
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from loglens.domain.errors import LogLensError

LINE, CALL, RETURN, RAISED, PAUSED = 0, 1, 2, 3, 4
Value = Any  # a text, or [text, [[name, text], ...]]


class RecordingError(LogLensError):
    pass


def text_of(value: Value) -> str:
    return value if isinstance(value, str) else str(value[0])


def same_file(path: str) -> str:
    return os.path.normcase(os.path.realpath(path))


class Recording:
    def __init__(self, data: dict[str, Any]):
        try:
            if data["version"] != 1:
                raise RecordingError("This recording was made by a newer LogLens. Update it.")
            self.files: list[str] = [str(f) for f in data["files"]]
            self.frames: dict[int, list[Any]] = {int(k): v for k, v in data["frames"].items()}
            self.base: dict[int, dict[str, Value]] = {int(k): v for k, v in data["base"].items()}
            self.events: list[list[Any]] = data["events"]
            self.found: list[tuple[int, dict[str, Any]]] = [(a, f) for a, f in data["found"]]
            self.dropped, self.command = int(data["dropped"]), list(data["command"])
            self.folder = str(data["folder"])
            if not all(e[0] in self.frames for e in self.events):
                raise ValueError
        except (KeyError, TypeError, ValueError, IndexError, AttributeError) as exc:
            raise RecordingError("This is not a recording of loglens debug --record.") from exc
        self._of_frame: dict[int, list[int]] = {}
        self._of_thread: dict[str, list[int]] = {}
        for i, e in enumerate(self.events):
            self._of_frame.setdefault(e[0], []).append(i)
            self._of_thread.setdefault(self.frames[e[0]][3], []).append(i)
        self._same = [same_file(f) for f in self.files]
        self._depth: dict[int, int] = {}
        self.path: Path | None = None

    @classmethod
    def load(cls, path: str | os.PathLike) -> Recording:
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise RecordingError(f"{path} cannot be read: {exc}") from None
        if not isinstance(data, dict):
            raise RecordingError(f"{path} is not a recording.")
        out = cls(data)
        out.path = Path(path)
        return out

    # -- what is at a step --

    def __len__(self) -> int:
        return len(self.events)

    def file(self, step: int) -> str:
        return self.files[self.frames[self.events[step][0]][0]]

    def thread(self, step: int) -> str:
        return self.frames[self.events[step][0]][3]

    def depth(self, frame: int) -> int:
        known = self._depth.get(frame)
        if known is None:
            chain = [frame]
            while (parent := self.frames[chain[-1]][2]) is not None and parent in self.frames:
                chain.append(parent)
            for i, f in enumerate(reversed(chain)):
                self._depth[f] = i
            known = self._depth[frame]
        return known

    def stack(self, step: int) -> list[tuple[int, str, str, int]]:
        """(frame, function, file, line), the innermost first."""
        out: list[tuple[int, str, str, int]] = []
        frame: int | None = self.events[step][0]
        while frame is not None and frame in self.frames and len(out) < 500:
            number, name, parent, _thread = self.frames[frame]
            steps = self._of_frame.get(frame, [])
            at = bisect_right(steps, step) - 1
            if at >= 0:
                out.append((frame, name, self.files[number], self.events[steps[at]][1]))
            frame = parent
        return out

    def variables(self, frame: int, step: int) -> dict[str, Value]:
        out = dict(self.base.get(frame, {}))
        steps = self._of_frame.get(frame, [])
        for i in steps[: bisect_right(steps, step)]:
            for name, value in (self.events[i][3] or {}).items():
                if value is None:
                    out.pop(name, None)
                else:
                    out[name] = value
        return out

    def result(self, step: int) -> dict[str, Value]:
        """What the line of this step changed."""
        steps = self._of_frame[self.events[step][0]]
        at = bisect_right(steps, step)
        return (self.events[steps[at]][3] or {}) if at < len(steps) else {}

    def history(self, frame: int, name: str) -> list[tuple[int, int, Value]]:
        """Every value a variable had: (step, line that set it, value)."""
        out: list[tuple[int, int, Value]] = []
        before = None
        if name in self.base.get(frame, {}):
            out.append((0, 0, self.base[frame][name]))
        for i in self._of_frame.get(frame, []):
            e = self.events[i]
            if name in (e[3] or {}):
                out.append((i, before if before is not None else e[1], e[3][name] or "deleted"))
            before = e[1]
        return out

    def visits(self, step: int) -> tuple[int, int]:
        """This is the n-th of m times that this line ran."""
        file, line = self.file(step), self.events[step][1]
        times = list(self._lines(file, line))
        return bisect_right(times, step), len(times)

    def _lines(self, file: str, line: int) -> Iterator[int]:
        for i, e in enumerate(self.events):
            if e[2] == LINE and e[1] == line and self.files[self.frames[e[0]][0]] == file:
                yield i

    # -- going through it --

    def is_stop(self, step: int) -> bool:
        return self.events[step][2] in (LINE, RAISED)

    def find(self, step: int, way: int, fits: Callable[[int], bool]) -> int | None:
        step += way
        while 0 <= step < len(self.events):
            if self.is_stop(step) and fits(step):
                return step
            step += way
        return None

    def into(self, step: int, way: int = 1) -> int | None:
        thread = self.thread(step)
        return self.find(step, way, lambda i: self.thread(i) == thread)

    def over(self, step: int, way: int = 1) -> int | None:
        thread, depth = self.thread(step), self.depth(self.events[step][0])
        return self.find(
            step, way,
            lambda i: self.thread(i) == thread and self.depth(self.events[i][0]) <= depth,
        )  # fmt: skip

    def out(self, step: int) -> int | None:
        thread, depth = self.thread(step), self.depth(self.events[step][0])
        return self.find(
            step, 1,
            lambda i: self.thread(i) == thread and self.depth(self.events[i][0]) < depth,
        )  # fmt: skip

    def last(self) -> int:
        """The last line that ran."""
        found = self.find(len(self.events), -1, lambda _i: True)
        return found if found is not None else 0

    def error(self, which: int = -1) -> int | None:
        """The step at which an error broke the program."""
        if not self.found:
            return None
        at, found = self.found[which]
        broke = found.get("broke") or {}
        at = min(at, len(self.events))
        return self.find(
            at, -1, lambda i: self.events[i][2] == RAISED and self.is_at(i, broke)
        ) or self.find(at, -1, lambda i: self.events[i][2] == RAISED)

    def cause(self, which: int = -1) -> int | None:
        """The step at which the line ran that the wrong value comes from."""
        at = self.error(which)
        place = self.found[which][1].get("cause") if self.found else None
        if at is None or not place:
            return None
        return self.find(at, -1, lambda i: self.is_at(i, place))

    def is_at(self, step: int, place: dict[str, Any]) -> bool:
        return (
            self.events[step][1] == place.get("line")
            and self._same[self.frames[self.events[step][0]][0]] == same_file(place["file"])
        )  # fmt: skip

    # -- questions --

    def evaluate(self, expression: str, frame: int, step: int) -> Value:
        """Names, their entries, comparisons. Of the recorded values; no code is run."""
        text = expression.strip()
        try:
            tree = ast.parse(text, mode="eval").body
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            raise RecordingError(f"{text[:80]!r} is not an expression.") from None
        return _Look(self.variables(frame, step)).show(tree)


_NOT_HERE = "Only recorded values can be looked at: a name, an entry of it, or a comparison."


class _Look:
    def __init__(self, names: dict[str, Value]):
        self.names = names

    def show(self, node: ast.expr) -> Value:
        if isinstance(node, (ast.Compare, ast.BoolOp, ast.UnaryOp, ast.Constant)):
            return repr(self.value(node))
        return self.recorded(node)

    def recorded(self, node: ast.expr) -> Value:
        if isinstance(node, ast.Name):
            if node.id not in self.names:
                raise RecordingError(f"There is no {node.id} here.")
            return self.names[node.id]
        if isinstance(node, ast.Attribute):
            return self._entry(self.recorded(node.value), node.attr)
        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
            key = node.slice.value
            return self._entry(self.recorded(node.value), str(key), repr(key))
        raise RecordingError(_NOT_HERE)

    @staticmethod
    def _entry(value: Value, *names: str) -> str:
        for name, text in value[1] if not isinstance(value, str) else []:
            if name in names:
                return text
        raise RecordingError(f"{names[-1]} was not recorded.")

    def value(self, node: ast.expr) -> Any:
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.BoolOp):
            parts = (bool(self.value(v)) for v in node.values)
            return all(parts) if isinstance(node.op, ast.And) else any(parts)
        if isinstance(node, ast.UnaryOp):
            inside = self.value(node.operand)
            if isinstance(node.op, ast.Not):
                return not inside
            if isinstance(node.op, ast.USub) and isinstance(inside, (int, float)):
                return -inside
        if isinstance(node, ast.Compare):
            left = self.value(node.left)
            for op, right_node in zip(node.ops, node.comparators, strict=True):
                right = self.value(right_node)
                if not _compare(op, left, right):
                    return False
                left = right
            return True
        text = text_of(self.recorded(node))
        try:
            return ast.literal_eval(text)
        except (ValueError, SyntaxError, MemoryError, RecursionError):
            return text


def _compare(op: ast.cmpop, a: Any, b: Any) -> bool:
    try:
        match op:
            case ast.Eq():
                return bool(a == b)
            case ast.NotEq():
                return bool(a != b)
            case ast.Is():
                return a is b or a == b
            case ast.IsNot():
                return a != b
            case ast.Lt():
                return bool(a < b)
            case ast.LtE():
                return bool(a <= b)
            case ast.Gt():
                return bool(a > b)
            case ast.GtE():
                return bool(a >= b)
            case ast.In():
                return a in b
            case ast.NotIn():
                return a not in b
    except TypeError:
        return False
    raise RecordingError(_NOT_HERE)


def newest(folder: str | os.PathLike) -> Recording | None:
    """Of the processes that were recorded, the one with the error, else the longest."""
    best: Recording | None = None
    for path in sorted(Path(folder).glob("*.json"), key=lambda p: p.stat().st_mtime):
        try:
            one = Recording.load(path)
        except RecordingError:
            continue
        if best is None or (bool(one.found), len(one)) >= (bool(best.found), len(best)):
            best = one
    return best
