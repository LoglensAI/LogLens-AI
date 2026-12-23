"""Which of my changes does the test suite really check?

A change that can be taken out again without any test failing is not tested. ``prove``
takes changes out in groups, in private copies, until every one is known to matter or
not. It also runs new tests against the old code: tests that pass there too do not
prove that the change works.
"""

from __future__ import annotations

import ast
import difflib
import re
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from pathlib import PurePosixPath

from loglens.application.run_memory import RunMemory
from loglens.detection.rundiff import headline
from loglens.infrastructure.project_state import Change, StateError, Workshop, compose

_TEST_FILE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|spec|testing)/|(?:^|/)(?:test_[^/]*|[^/]*_test|conftest)\.\w+$|"
    r"\.(?:test|spec)\.\w+$|(?:^|/)[^/]*Tests?\.(?:java|kt|cs|php)$"
)
_CODE = {
    ".py", ".pyx", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte", ".go", ".rs",
    ".java", ".kt", ".scala", ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".rb", ".php", ".swift",
    ".sh", ".bash", ".sql", ".lua", ".ex", ".exs", ".erl", ".hs", ".dart", ".pl", ".r", ".jl",
}  # fmt: skip
_COMMENT = re.compile(
    rb"^\s*(?:#(?!!)|//|/\*|\*|\*/|--\s|<!--|\"\"\".*\"\"\"$)|^\s*[\])}]*[;,]?\s*$"
)


@dataclass
class Proof:
    command: list[str]
    verdict: str = ""  # "done" | "fails" | "no-change" | "nothing-to-test"
    compared_with: str = ""
    tested: list[Change] = field(default_factory=list)
    untested: list[Change] = field(default_factory=list)
    unknown: list[Change] = field(default_factory=list)  # out of runs
    skipped: int = 0  # comments, documents and settings
    new_tests: int = 0  # changed places in test files
    tests_need_change: bool | None = None
    patches: dict[Change, str] = field(default_factory=dict)
    detail: str = ""
    runs: int = 0
    seconds: float = 0.0


def is_test_file(path: str) -> bool:
    return bool(_TEST_FILE.search(path))


def _matters(memory: RunMemory, change: Change) -> bool:
    """False for documents, settings, comments and blank lines."""
    path = PurePosixPath(change.name)
    if path.suffix.lower() not in _CODE or any(
        x.startswith(".") or x in ("docs", "doc") for x in path.parts[:-1]
    ):
        return False
    if change.kind != "lines" or not (change.span and change.old and change.new):
        return True
    a, an, b, bn = change.span
    old = memory.project.blob(change.old).split(b"\n")[a : a + an]
    new = memory.project.blob(change.new).split(b"\n")[b : b + bn]
    if all(_COMMENT.match(line) for line in [*old, *new]):
        return False
    return not (change.name.endswith(".py") and _same_program(memory, change))


def _same_program(memory: RunMemory, change: Change) -> bool:
    """True when an edit of a Python file touches documentation only."""
    assert change.span and change.old and change.new
    old, new = memory.project.blob(change.old), memory.project.blob(change.new)
    if len(old) > 500_000:
        return False
    try:
        return _program(old) == _program(compose(old, new, [change.span]))
    except (SyntaxError, ValueError, RecursionError):
        return False


def _is_text(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Constant)
        and isinstance(node.value.value, str)
    )


def _program(source: bytes) -> str:
    tree = ast.parse(source)
    for node in ast.walk(tree):
        body = getattr(node, "body", None)
        if isinstance(body, list) and body and _is_text(body[0]):
            node.body = body[1:] or [ast.Pass()]  # type: ignore[attr-defined]
    return ast.dump(tree)


def _indent(line: bytes) -> int:
    return len(line) - len(line.lstrip())


_JOINED = re.compile(
    rb"^\s*(?:[\])}]|else\b|elif\b|except\b|finally\b|catch\b|case\b|default\b|\.)"
)


def _blocks(lines: Sequence[bytes]) -> list[tuple[int, int]]:
    """(first line, number of lines) of the statements side by side in ``lines``."""
    filled = [x for x in lines if x.strip()]
    if not filled:
        return []
    level = min(_indent(x) for x in filled)
    starts = [
        i for i, x in enumerate(lines) if x.strip() and _indent(x) == level and not _JOINED.match(x)
    ]
    if starts and starts[0] > 0 and any(x.strip() for x in lines[: starts[0]]):
        # The end of one function, followed by new ones: two different places.
        first = starts[0]
        rest = [(first + s, n) for s, n in _blocks(lines[first:])]
        return [*_blocks(lines[:first]), *rest]
    # Decorators and comments belong to what follows them.
    heads = [
        i
        for n, i in enumerate(starts)
        if n == 0
        or not re.match(rb"^\s*(?:@|#|//)", lines[starts[n - 1]])
        or i != starts[n - 1] + 1
    ]
    if not heads:
        return [(0, len(lines))]
    heads[0] = 0
    return [(a, b - a) for a, b in zip(heads, [*heads[1:], len(lines)], strict=True)]


def _pieces(memory: RunMemory, change: Change, inside: bool = False) -> list[Change]:
    """Cut an edit into its statements, so that each can be taken out by itself.

    ``inside`` cuts the body of a single statement, such as a new function, instead.
    """
    if change.kind != "lines" or not (change.span and change.new):
        return [change]
    a, an, b, bn = change.span
    lines = memory.project.blob(change.new).split(b"\n")[b : b + bn]
    if inside:
        filled = [i for i, x in enumerate(lines) if x.strip()]
        if len(filled) < 4:
            return [change]
        level = _indent(lines[filled[0]])
        begin = next((i for i in filled[1:] if _indent(lines[i]) > level), None)
        if begin is None:
            return [change]
        end = next((i for i in filled if i > begin and _indent(lines[i]) <= level), bn)
        found = [(begin + s, n) for s, n in _blocks(lines[begin:end])]
        if len(found) < 2:
            return [change]
        cuts = [(0, begin), *found, *([(end, bn - end)] if end < bn else [])]
    else:
        cuts = _blocks(lines)
        if len(cuts) < 2:
            return [change]
    # The lines that were replaced go with the piece that looks most like them.
    carrier = 0
    if an:
        gone = memory.project.blob(change.old or "").split(b"\n")[a : a + an]
        old = b"\n".join(gone).decode("utf-8", "replace")
        alike = [
            difflib.SequenceMatcher(
                None, old, b"\n".join(lines[s : s + n]).decode("utf-8", "replace"), autojunk=False
            ).ratio()
            for s, n in cuts
        ]
        carrier = alike.index(max(alike))
    out = []
    for i, (s, n) in enumerate(cuts):
        at = (a, an) if i == carrier else (a, 0) if i < carrier else (a + an, 0)
        out.append(replace(change, span=(*at, b + s, n)))
    return out


def prove(
    memory: RunMemory,
    argv: Sequence[str],
    shell: bool = False,
    *,
    since: str = "HEAD",
    max_runs: int = 60,
    max_seconds: float = 900.0,
    sealed: bool = False,
    progress: Callable[[str, int], None] = lambda _note, _runs: None,
) -> Proof:
    from loglens.application.run_memory import describe_lines

    project = memory.project
    out = Proof(list(argv))
    started = time.time()
    commit, tree = project.tree_of(since)
    now = project.snapshot(argv)
    out.compared_with = f"commit {commit}"
    tree = project.as_on_disk(tree, now.tree)
    changes = project.file_changes(tree, now.tree, read_project=True)
    if not changes:
        out.verdict = "no-change"
        return out
    changes = [p for c in changes for p in ([c] if is_test_file(c.name) else _pieces(memory, c))]
    tests = [c for c in changes if is_test_file(c.name)]
    code = [c for c in changes if c not in tests]
    checkable = [c for c in code if _matters(memory, c)]
    out.new_tests, out.skipped = len(tests), len(code) - len(checkable)
    if not checkable:
        out.verdict = "nothing-to-test"
        return out

    class _Spent(Exception):
        pass

    with Workshop(
        project, argv, base_tree=tree, changes=changes, prefix=now.prefix,
        overlays=memory.state / "packages", shell=shell, sealed=sealed,
    ) as shop:  # fmt: skip
        limit = 1800.0

        def works_without(removed: Sequence[Change], note: str) -> bool:
            nonlocal limit
            if out.runs >= max_runs or time.time() - started > max_seconds:
                raise _Spent
            out.runs += 1
            progress(note, out.runs)
            gone = set(removed)
            trial = shop.run([c for c in changes if c not in gone], limit)
            if not removed:
                limit = max(30.0, trial.seconds * 5 + 10)
                if trial.code != 0:
                    out.detail = headline(trial.lines)
            return trial.code == 0

        try:
            if not works_without([], "checking that everything passes now"):
                out.verdict = "fails"
                out.seconds = time.time() - started
                return out
            out.verdict = "done"
            waiting = [checkable]
            if tests:
                all_gone = works_without(code, "running your new tests on the old code")
                out.tests_need_change = not all_gone
                if all_gone:  # nothing at all notices that the change is missing
                    out.untested, waiting = checkable, []
            elif works_without(checkable, "taking all changes out"):
                out.untested, waiting = checkable, []
            else:
                waiting = _halves(checkable) if len(checkable) > 1 else [checkable]
            while waiting:
                group = waiting.pop(0)
                try:
                    free = works_without(
                        group, f"{sum(map(len, waiting)) + len(group)} left to check"
                    )
                except _Spent:
                    out.unknown += [*group, *(c for g in waiting for c in g)]
                    break
                if free:
                    out.untested += group
                elif len(group) == 1:
                    inner = _pieces(memory, group[0], inside=True)
                    if len(inner) < 2:
                        out.tested += group
                        continue
                    # Something in it is tested; find out about each of its statements.
                    at = changes.index(group[0])
                    changes[at : at + 1] = inner
                    shop.changes = list(changes)
                    out.tested.append(inner[0])
                    rest = [c for c in inner[1:] if _matters(memory, c)]
                    waiting = _halves(rest) + waiting if len(rest) > 1 else [rest, *waiting]
                else:
                    waiting = _halves(group) + waiting
        except _Spent:
            out.unknown = [c for c in checkable if c not in out.tested + out.untested]
    order = {c: i for i, c in enumerate(changes)}
    for found in (out.tested, out.untested, out.unknown):
        found.sort(key=order.__getitem__)
    out.patches = {c: describe_lines(project, c, limit=8) for c in out.untested}
    out.seconds = time.time() - started
    return out


def _halves(group: list[Change]) -> list[list[Change]]:
    """Split between files where possible: edits of one file often belong together."""
    middle = len(group) // 2
    cuts = [i for i in range(1, len(group)) if group[i].name != group[i - 1].name]
    if cuts:
        middle = min(cuts, key=lambda i: abs(i - middle))
    return [group[:middle], group[middle:]]


__all__ = ["Proof", "StateError", "is_test_file", "prove"]
