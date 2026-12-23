"""Supervised heads stored as plain numbers instead of a pickle.

A pickled scikit-learn model only loads in the scikit-learn it was made with
(give or take): 1.10 changed a constructor and `loglens analyze` stopped working
on every fresh install, because the bundled model no longer unpickled. Loading
a pickle can also run code from the file. This format is a NumPy ``.npz`` of the
fitted trees, or of the linear weights, read with ``allow_pickle=False``.
"""

from __future__ import annotations

import io
import os
import tempfile
from pathlib import Path
from typing import Any

import numpy as np

from loglens import _vault

FORMAT = "loglens.model.v1"
_ZIP_MAGIC = b"PK\x03\x04"


class PortableModel:
    """Predicts with a stored forest or logistic regression, using NumPy only."""

    def __init__(self, arrays: dict[str, np.ndarray]):
        self.arrays = arrays
        self.kind = str(arrays["kind"])
        self.classes_ = arrays["classes"]
        if self.kind not in ("forest", "linear"):
            raise ValueError(f"unknown model kind {self.kind!r}")

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        X = np.asarray(X)
        a = self.arrays
        if self.kind == "linear":
            z = X @ a["coef"] + float(a["intercept"])
            p = 1.0 / (1.0 + np.exp(-z))
            return np.column_stack([1.0 - p, p])
        X = X.astype(np.float32)  # what scikit-learn compares against thresholds
        left, right = a["left"], a["right"]
        feature, threshold, value = a["feature"], a["threshold"], a["value"]
        total = np.zeros((len(X), value.shape[1]), dtype=np.float64)
        rows = np.arange(len(X))
        for root in a["roots"]:
            node = np.full(len(X), root, dtype=np.int64)
            active = rows
            while active.size:
                cur = node[active]
                inner = left[cur] >= 0
                active, cur = active[inner], cur[inner]
                if not active.size:
                    break
                go_left = X[active, feature[cur]] <= threshold[cur]
                node[active] = np.where(go_left, left[cur], right[cur])
            total += value[node]
        return total / len(a["roots"])

    def predict(self, X: np.ndarray) -> np.ndarray:
        return self.classes_[np.argmax(self.predict_proba(X), axis=1)]


def to_portable(clf: Any) -> PortableModel:
    """Convert a fitted RandomForest or binary LogisticRegression."""
    if isinstance(clf, PortableModel):
        return clf
    classes = np.asarray(clf.classes_, dtype=np.int64)
    base = {"format": np.asarray(FORMAT), "classes": classes}
    if hasattr(clf, "coef_"):
        return PortableModel(
            base
            | {
                "kind": np.asarray("linear"),
                "coef": np.asarray(clf.coef_[0], dtype=np.float64),
                "intercept": np.asarray(clf.intercept_[0], dtype=np.float64),
            }
        )
    feature, threshold, left, right, value, roots = [], [], [], [], [], []
    offset = 0
    for est in clf.estimators_:
        t = est.tree_
        roots.append(offset)
        inner = t.children_left >= 0
        left.append(np.where(inner, t.children_left + offset, -1))
        right.append(np.where(inner, t.children_right + offset, -1))
        feature.append(np.where(inner, t.feature, 0))
        threshold.append(t.threshold)
        v = t.value[:, 0, :]
        value.append(v / v.sum(axis=1, keepdims=True))
        offset += t.node_count
    return PortableModel(
        base
        | {
            "kind": np.asarray("forest"),
            "roots": np.asarray(roots, dtype=np.int64),
            "left": np.concatenate(left).astype(np.int32),
            "right": np.concatenate(right).astype(np.int32),
            "feature": np.concatenate(feature).astype(np.int32),
            "threshold": np.concatenate(threshold).astype(np.float64),
            "value": np.concatenate(value).astype(np.float64),
        }
    )


def is_portable(path: str) -> bool:
    with open(path, "rb") as fh:
        head = fh.read(len(_vault.MAGIC))
    return head.startswith(_ZIP_MAGIC) or _vault.is_encrypted(head)


def save_portable(model: PortableModel, path: str, *, encrypted: bool = True) -> None:
    """Write atomically: an interrupted run must not leave a half-written model.

    A model is made from your logs, so it is encrypted unless it is meant to be public.
    """
    if encrypted:
        out = io.BytesIO()
        np.savez_compressed(out, **model.arrays)
        _vault.save(path, out.getvalue(), "model")
        return
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".model-")
    try:
        with os.fdopen(fd, "wb") as fh:
            np.savez_compressed(fh, **model.arrays)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def load_portable(path: str) -> PortableModel:
    bundled = Path(path).resolve().parent == Path(__file__).resolve().parents[1] / "assets"
    data = Path(path).read_bytes() if bundled else _vault.load(path, "model")
    with np.load(io.BytesIO(data), allow_pickle=False) as z:
        arrays = {k: z[k] for k in z.files}
    if str(arrays.get("format", "")) != FORMAT:
        raise ValueError("not a LogLens model file")
    return PortableModel(arrays)
