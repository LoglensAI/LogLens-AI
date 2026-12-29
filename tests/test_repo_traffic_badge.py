"""Ensure overlapping GitHub Insights snapshots do not inflate traffic."""

import json

import pytest
from scripts.repo_traffic_badge import initialize, merge


def row(day: int, views: int, visitors: int) -> dict:
    return {"timestamp": f"2026-12-{day:02}T00:00:00Z", "count": views, "uniques": visitors}


def snapshot(rows: list[dict], uniques: int) -> dict:
    return {"count": sum(r["count"] for r in rows), "uniques": uniques, "views": rows}


def test_overlapping_snapshots_replace_dates_not_add():
    first, _, _ = merge(snapshot([row(1, 10, 5), row(2, 20, 5)], 7), {})
    result, views, visitors = merge(snapshot([row(2, 22, 6), row(3, 30, 10)], 12), first)
    assert result["recorded_page_views"] == 62
    assert views["message"] == "62"
    assert visitors["message"] == "12"  # not the sum of per-day unique counts
    assert result["first_recorded_day"] == "2026-12-01"
    assert result["last_recorded_day"] == "2026-12-03"
    assert merge(snapshot([row(2, 22, 6), row(3, 30, 10)], 12), result)[0] == result


def test_zero_traffic_preserves_prior_observations():
    first, _, _ = merge(snapshot([row(1, 15, 4)], 4), {})
    result, views, visitors = merge(snapshot([], 0), first)
    assert result["recorded_page_views"] == 15
    assert views["message"] == "15"
    assert visitors["message"] == "0"


@pytest.mark.parametrize(
    "bad",
    [
        {"count": 4, "uniques": 2, "views": [row(1, 3, 2)]},
        snapshot([row(1, 5, 3), row(1, 5, 3)], 3),
        snapshot([row(1, 5, 9)], 3),
        {"count": 2, "uniques": 3, "views": [row(1, 2, 1)]},
    ],
)
def test_invalid_response_fails_closed(bad):
    with pytest.raises(ValueError):
        merge(bad, {})


def test_initialize_creates_pending_badges_without_inventing_counts(tmp_path):
    initialize(tmp_path)
    history = json.loads((tmp_path / "history.json").read_text())
    assert history == {"schema": 1, "days": {}}
    for key, label in (
        ("views", "Recorded repo views"),
        ("visitors", "Unique visitors (14d)"),
    ):
        badge = json.loads((tmp_path / f"{key}.json").read_text())
        assert badge["schemaVersion"] == 1
        assert badge["label"] == label
        assert badge["message"] == "Pending"
    archive, views, visitors = merge(snapshot([row(1, 10, 4)], 4), history)
    assert archive["recorded_page_views"] == 10
    assert views["message"] == "10"
    assert visitors["message"] == "4"


def test_initialize_never_overwrites_existing_data(tmp_path):
    previous = tmp_path / "history.json"
    previous.write_text('{"schema": 1, "days": {"2026-12-01": {"count": 10, "uniques": 4}}}')
    before = previous.read_bytes()
    with pytest.raises(FileExistsError):
        initialize(tmp_path)
    assert previous.read_bytes() == before
    assert not (tmp_path / "views.json").exists()
