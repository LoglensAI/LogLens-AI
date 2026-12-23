"""Density clustering (DBSCAN) of unit vectors, in NumPy.

Gives the labels scikit-learn's DBSCAN gives. Distances between vectors of length 1 are matrix
products, so the work is done by the linear algebra library, block by block.
"""

from __future__ import annotations

import numpy as np

_BLOCK = 2048


def _near(a: np.ndarray, b: np.ndarray, eps: float) -> np.ndarray:
    """Whether |a_i - b_j| <= eps, for rows of length 1 (or 0)."""
    aa = np.einsum("ij,ij->i", a, a)[:, None]
    bb = np.einsum("ij,ij->i", b, b)[None, :]
    # A distance equal to eps counts: eps itself is one of the distances.
    return aa + bb - 2.0 * (a @ b.T) <= eps * eps + 1e-6


def kth_neighbour(rows: np.ndarray, k: int) -> np.ndarray:
    """Distance of each row to its k-th nearest, itself being the first."""
    rows = rows.astype(np.float64)
    square = np.einsum("ij,ij->i", rows, rows)
    out = np.empty(len(rows))
    for at in range(0, len(rows), _BLOCK):
        part = rows[at : at + _BLOCK]
        d = square[at : at + _BLOCK, None] + square[None, :] - 2.0 * (part @ rows.T)
        d[np.arange(len(part)), np.arange(at, at + len(part))] = 0.0
        out[at : at + _BLOCK] = np.partition(d, k - 1, axis=1)[:, k - 1]
    return np.sqrt(np.maximum(out, 0.0))


def dbscan(rows: np.ndarray, weight: np.ndarray, eps: float, min_weight: float) -> np.ndarray:
    """Label of each row; -1 is noise. Clusters are numbered by their first dense row."""
    n = len(rows)
    rows = rows.astype(np.float32, copy=False)
    dense = np.empty(n, dtype=bool)
    for at in range(0, n, _BLOCK):
        near = _near(rows[at : at + _BLOCK], rows, eps)
        dense[at : at + _BLOCK] = near @ weight >= min_weight
    labels = np.full(n, -1, dtype=np.int64)
    left = np.flatnonzero(dense)
    cluster = 0
    while left.size:
        front = left[:1]
        labels[front] = cluster
        left = left[1:]
        while front.size and left.size:
            hit = np.zeros(left.size, dtype=bool)
            for at in range(0, front.size, _BLOCK):
                rest = np.flatnonzero(~hit)
                if not rest.size:
                    break
                hit[rest] = _near(rows[front[at : at + _BLOCK]], rows[left[rest]], eps).any(axis=0)
            front, left = left[hit], left[~hit]
            labels[front] = cluster
        cluster += 1
    # A row at the edge belongs to the first cluster that reaches it.
    core = np.flatnonzero(dense)
    core = core[np.argsort(labels[core], kind="stable")]
    edge = np.flatnonzero(~dense)
    if core.size:
        for at in range(0, edge.size, _BLOCK):
            part = edge[at : at + _BLOCK]
            near = _near(rows[part], rows[core], eps)
            first = near.argmax(axis=1)
            labels[part] = np.where(near.any(axis=1), labels[core[first]], -1)
    return labels
