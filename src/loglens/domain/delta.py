"""Find the few changes that turn a passing run into a failing one.

This is Zeller's ``dd`` algorithm ("Simplifying and Isolating Failure-Inducing
Input", IEEE TSE 2002). It starts from a state that passes and a state that
fails, and keeps shrinking the difference between them by trying mixtures, until
no smaller step can be found. For one guilty change among N that takes about
log2(N) runs instead of N.

Nothing here knows about files or packages: a change is any hashable value and
``run`` says how a given set of changes behaves.
"""

from __future__ import annotations

from collections.abc import Callable, Hashable, Sequence
from dataclasses import dataclass, field
from typing import Generic, TypeVar

T = TypeVar("T", bound=Hashable)

PASS = "pass"
FAIL = "fail"  # fails with the failure being investigated
UNCLEAR = "unclear"  # fails in some other way, so it proves nothing


class BudgetSpent(Exception):
    """Raised by ``run`` when no more runs are allowed."""


@dataclass
class Isolation(Generic[T]):
    """Result of :func:`isolate`.

    ``without`` passes, ``without + culprit`` fails. ``complete`` is False when
    the budget ran out first; the culprit is then only narrowed down.
    """

    culprit: list[T]
    without: list[T]
    complete: bool = True
    tried: int = 0
    _seen: dict[frozenset[T], str] = field(default_factory=dict, repr=False)


def isolate(
    changes: Sequence[T],
    run: Callable[[list[T]], str],
    *,
    known: dict[frozenset[T], str] | None = None,
) -> Isolation[T]:
    """Shrink the difference between "no change" (passes) and "all" (fails).

    ``run`` receives the changes to apply, in their original order, and returns
    PASS, FAIL or UNCLEAR. The caller has already checked both end points.
    ``known`` holds results that need no new run.
    """
    order = {c: i for i, c in enumerate(changes)}
    seen: dict[frozenset[T], str] = dict(known or {})
    seen[frozenset()] = PASS
    seen[frozenset(changes)] = FAIL
    tried = 0

    def test(subset: set[T]) -> str:
        nonlocal tried
        key = frozenset(subset)
        if key not in seen:
            result = run(sorted(subset, key=order.__getitem__))
            tried += 1
            seen[key] = result
        return seen[key]

    good: set[T] = set()
    bad: set[T] = set(changes)
    parts = 2
    complete = True
    try:
        while True:
            delta = sorted(bad - good, key=order.__getitem__)
            if len(delta) <= 1:
                break
            parts = min(parts, len(delta))
            chunks = _split(delta, parts)
            step = _narrow(good, bad, chunks, test)
            if step is None:
                if parts >= len(delta):
                    break  # every single change was tried: this is minimal
                parts = min(parts * 2, len(delta))
                continue
            good, bad, reset = step
            parts = 2 if reset else max(parts - 1, 2)
    except BudgetSpent:
        complete = False
    return Isolation(
        culprit=sorted(bad - good, key=order.__getitem__),
        without=sorted(good, key=order.__getitem__),
        complete=complete,
        tried=tried,
        _seen=seen,
    )


def _narrow(
    good: set[T], bad: set[T], chunks: list[list[T]], test: Callable[[set[T]], str]
) -> tuple[set[T], set[T], bool] | None:
    """One round over the chunks. Returns the new (good, bad, restart) or None."""
    for chunk in chunks:
        up = good | set(chunk)
        result = test(up)
        if result == FAIL:
            return good, up, True
        if result == PASS:
            return up, bad, len(chunks) == 2
        down = bad - set(chunk)
        result = test(down)
        if result == PASS:
            return down, bad, True
        if result == FAIL:
            return good, down, len(chunks) == 2
    return None


def _split(items: list[T], parts: int) -> list[list[T]]:
    out, start = [], 0
    for i in range(parts):
        end = start + (len(items) - start) // (parts - i)
        out.append(items[start:end])
        start = end
    return [c for c in out if c]
