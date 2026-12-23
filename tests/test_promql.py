"""The query language that Grafana uses, against answers of the real Prometheus."""

import gzip
import json
import math
from pathlib import Path

import pytest

from loglens.detection.promql import Engine, PromQLError, parse
from loglens.infrastructure.metrics_store import MetricsStore

DATA = json.loads(
    gzip.decompress((Path(__file__).parent / "data/promql_answers.json.gz").read_bytes())
)


@pytest.fixture(scope="module")
def store(tmp_path_factory):
    store = MetricsStore(tmp_path_factory.mktemp("m") / "m.db")
    store.append((n, la, t, float(v)) for n, la, t, v in DATA["samples"])
    yield store
    store.close()


def close(a, b):
    return (
        a == b
        or (math.isnan(a) and math.isnan(b))
        or math.isclose(a, b, rel_tol=1e-6, abs_tol=1e-6)
    )


def by_labels(items):
    return {json.dumps(labels, sort_keys=True): points for labels, points in items}


@pytest.mark.parametrize(
    ("kind", "query", "when", "answer"),
    DATA["answers"],
    ids=lambda x: x if isinstance(x, str) else "",
)
def test_same_answer_as_prometheus(store, kind, query, when, answer):
    ask = getattr(Engine(store.select), kind)
    if "error" in answer:
        with pytest.raises(PromQLError):
            ask(query, *when)
        return
    result, expected = ask(query, *when), answer["result"]
    if kind == "range":
        got_kind = "matrix"
    else:
        got_kind, result = result
    assert got_kind == answer["resultType"]
    if got_kind == "string":
        assert result == expected[1]
        return
    if got_kind == "scalar":
        assert close(result, float(expected[1]))
        return
    if got_kind == "vector":
        ours = by_labels((la, [(when[0], v)]) for la, v in result)
        theirs = by_labels((x["metric"], [x["value"]]) for x in expected)
    else:
        ours = by_labels((la, list(zip(*points, strict=True))) for la, points in result)
        theirs = by_labels((x["metric"], x["values"]) for x in expected)
    assert ours.keys() == theirs.keys()
    for labels, points in theirs.items():
        assert len(points) == len(ours[labels])
        for (t, v), (t2, v2) in zip(points, ours[labels], strict=True):
            assert abs(t - t2) < 0.002 and close(float(v), v2), labels


@pytest.mark.parametrize("query", ["(" * 5000, "a" * 30_000, "-" * 5000 + "1", "a[5m] @ 3", "'"])
def test_strange_queries_are_refused(query):
    with pytest.raises(PromQLError):
        parse(query)


def test_too_many_points_are_refused(store):
    with pytest.raises(PromQLError, match="points"):
        Engine(store.select).range("temp", 0, 1e9, 1)


def test_store_keeps_series_apart_and_forgets_old_ones(tmp_path):
    import time

    store = MetricsStore(tmp_path / "m.db")
    now = time.time()
    store.append([("a", {"x": "1"}, now, 1), ("a", {"x": "2"}, now, 2), ("b", {}, now - 1e6, 3)])
    assert store.stats()["series"] == 3
    assert [la for la, _t, _v in store.select([("x", "=", "2")], now - 1, now + 1)] == [
        {"__name__": "a", "x": "2"}
    ]
    assert store.purge(1) == 1
    assert store.stats()["series"] == 2
    store.append(
        [("a", {"x": "1"}, now + 1, float("nan")), ("a", {"x": "1"}, now + 2, float("inf"))]
    )
    values = store.select([("x", "=", "1")], now, now + 3)[0][2]
    assert math.isnan(values[1]) and values[2] == math.inf
