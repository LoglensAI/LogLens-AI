"""Gradient-boosted decision trees for yes/no questions, in NumPy.

Log data repeats itself: 100,000 lines have a few thousand different feature rows. Rows are put
into bins and equal ones are merged first, with their weight, so training takes seconds and
gives the same trees as training on every line. No randomness: the same data, the same model.
"""

from __future__ import annotations

import math
from collections.abc import Sequence

import numpy as np

BINS = 64


def _edges(column: np.ndarray, weight: np.ndarray, bins: int) -> np.ndarray:
    """Where to cut a column so that each piece has about the same number of lines."""
    values, back = np.unique(column, return_inverse=True)
    if len(values) < 2:
        return np.zeros(0)
    middle = (values[1:] + values[:-1]) / 2
    # Rounding can put the middle of two neighbours on the upper one.
    middle = np.where(middle < values[1:], middle, values[:-1])
    if len(middle) < bins:
        return middle
    share = np.cumsum(np.bincount(back, weights=weight))[:-1]
    at = np.searchsorted(share, np.linspace(0, share[-1], bins + 1)[1:-1])
    return np.unique(middle[np.minimum(at, len(middle) - 1)])


def fit_boost(
    X: np.ndarray,
    y: np.ndarray,
    *,
    weight: np.ndarray | None = None,
    trees: int = 120,
    depth: int = 5,
    rate: float = 0.12,
    min_lines: float = 3.0,
    shrink: float = 1.0,
    balance: float = 0.5,
) -> dict[str, np.ndarray]:
    """Fit and return plain arrays, for :class:`Trees`.

    ``balance`` says how much the rarer answer is lifted: 0 not at all, 1 to equal weight.
    """
    X = np.asarray(X, dtype=np.float32)
    y = np.asarray(y).astype(bool)
    w = np.ones(len(X)) if weight is None else np.asarray(weight, dtype=np.float64)
    if not y.any() or y.all():
        raise ValueError("training needs both normal lines and anomalies")
    n_features = X.shape[1]
    cuts = [_edges(X[:, f], w, BINS) for f in range(n_features)]
    used = [f for f in range(n_features) if len(cuts[f])]
    codes = np.zeros((len(X), max(1, len(used))), dtype=np.uint8)
    for j, f in enumerate(used):
        codes[:, j] = np.searchsorted(cuts[f], X[:, f], side="left")

    key = np.ascontiguousarray(codes).view(np.dtype((np.void, codes.shape[1]))).ravel()
    _, first, back = np.unique(key, return_index=True, return_inverse=True)
    codes = codes[first].astype(np.int64)
    up = np.bincount(back, weights=w * y, minlength=len(first))
    total = np.bincount(back, weights=w, minlength=len(first))
    lift = ((total.sum() - up.sum()) / up.sum()) ** balance
    count = total.copy()  # real lines, for min_lines
    total = total - up + up * lift
    up = up * lift

    base = float(np.log(up.sum() / (total.sum() - up.sum())))
    score = np.full(len(codes), base)
    n_used = codes.shape[1]
    flat = codes + np.arange(n_used) * (BINS + 1)
    feature: list[int] = []
    threshold: list[float] = []
    left: list[int] = []
    right: list[int] = []
    value: list[float] = []
    roots: list[int] = []

    def new_node() -> int:
        feature.append(0)
        threshold.append(0.0)
        left.append(-1)
        right.append(-1)
        value.append(0.0)
        return len(feature) - 1

    for _ in range(trees):
        p = 1.0 / (1.0 + np.exp(-score))
        slope = total * p - up
        curve = np.maximum(total * p * (1 - p), 1e-12)
        root = new_node()
        roots.append(root)
        ids = [root]
        node = np.zeros(len(codes), dtype=np.int64)  # position in ids, -1 when finished
        for level in range(depth + 1):
            live = np.flatnonzero(node >= 0)
            size = len(ids) * n_used * (BINS + 1)
            g_all = np.bincount(node[live], weights=slope[live], minlength=len(ids))
            h_all = np.bincount(node[live], weights=curve[live], minlength=len(ids))
            c_all = np.bincount(node[live], weights=count[live], minlength=len(ids))
            for k, i in enumerate(ids):
                value[i] = float(-rate * g_all[k] / (h_all[k] + shrink))
            if level == depth or not live.size:
                break
            where = (flat[live] + node[live, None] * n_used * (BINS + 1)).ravel()

            def table(v: np.ndarray, where: np.ndarray = where, size: int = size,
                      live: np.ndarray = live, k: int = len(ids)) -> np.ndarray:  # fmt: skip
                filled = np.bincount(where, weights=np.repeat(v[live], n_used), minlength=size)
                return np.cumsum(filled.reshape(k, n_used, BINS + 1), axis=2)[:, :, :-1]

            g, h, c = table(slope), table(curve), table(count)
            G, H, C = g_all[:, None, None], h_all[:, None, None], c_all[:, None, None]
            gain = g * g / (h + shrink) + (G - g) ** 2 / (H - h + shrink) - G * G / (H + shrink)
            gain[(c < min_lines) | (C - c < min_lines)] = -1.0
            gain = gain.reshape(len(ids), -1)
            best = gain.argmax(axis=1)
            following: list[int] = []
            moved = np.full(len(codes), -1, dtype=np.int64)
            for k, i in enumerate(ids):
                if gain[k, best[k]] <= 1e-9:
                    continue
                j, cut = divmod(int(best[k]), BINS)
                feature[i], threshold[i] = used[j], float(cuts[used[j]][cut])
                left[i], right[i] = new_node(), new_node()
                mine = live[node[live] == k]
                low = codes[mine, j] <= cut
                moved[mine[low]], moved[mine[~low]] = len(following), len(following) + 1
                following += [left[i], right[i]]
            # What a finished row gets is the value of the node where it stopped.
            stopped = live[moved[live] < 0]
            score[stopped] += np.asarray(value)[np.asarray(ids)[node[stopped]]]
            node = moved
            ids = following
            if not ids:
                break
        else:
            continue
        rest = np.flatnonzero(node >= 0)
        if rest.size and ids:
            score[rest] += np.asarray(value)[np.asarray(ids)[node[rest]]]

    return {
        "kind": np.asarray("boost"),
        "classes": np.asarray([0, 1], dtype=np.int64),
        "base": np.asarray(base),
        "roots": np.asarray(roots, dtype=np.int64),
        "feature": np.asarray(feature, dtype=np.int32),
        "threshold": np.asarray(threshold, dtype=np.float64),
        "left": np.asarray(left, dtype=np.int32),
        "right": np.asarray(right, dtype=np.int32),
        "value": np.asarray(value, dtype=np.float64),
    }


class Trees:
    """Asks the trees that :func:`fit_boost` made, or that a file holds."""

    def __init__(self, arrays: dict[str, np.ndarray]):
        if str(arrays["kind"]) != "boost":
            raise ValueError("not trees")
        self.arrays = arrays
        self._lists: tuple[list, ...] | None = None

    def one(self, row: Sequence[float]) -> float:
        """:meth:`sure` for a single row, a hundred times faster than as an array of one."""
        if self._lists is None:
            names = ("left", "right", "feature", "threshold", "value", "roots")
            self._lists = tuple(self.arrays[k].tolist() for k in names)
        left, right, feature, threshold, value, roots = self._lists
        total = float(self.arrays["base"])
        for node in roots:
            while (low := left[node]) >= 0:
                node = low if row[feature[node]] <= threshold[node] else right[node]
            total += value[node]
        return 1.0 / (1.0 + math.exp(-total))

    def sure(self, X: np.ndarray) -> np.ndarray:
        """How sure they are of a yes, from 0 to 1, for every row."""
        a = self.arrays
        left, right, feature, threshold, value = (a[k] for k in ("left", "right", "feature", "threshold", "value"))  # fmt: skip
        # Most lines of a log have a row that another line has too.
        X, back = _distinct(np.asarray(X, dtype=np.float32))
        total = np.zeros(len(X), dtype=np.float64)
        for root in a["roots"]:
            node = np.full(len(X), root, dtype=np.int64)
            active = np.arange(len(X))
            while active.size:
                cur = node[active]
                inner = left[cur] >= 0
                active, cur = active[inner], cur[inner]
                go_left = X[active, feature[cur]] <= threshold[cur]
                node[active] = np.where(go_left, left[cur], right[cur])
            total += value[node]
        return (1.0 / (1.0 + np.exp(-(total + float(a["base"])))))[back]


def _distinct(X: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    X = np.ascontiguousarray(X)
    if len(X) < 64:
        return X, np.arange(len(X))
    key = X.view(np.dtype((np.void, X.dtype.itemsize * X.shape[1]))).ravel()
    _, first, back = np.unique(key, return_index=True, return_inverse=True)
    return X[first], back
