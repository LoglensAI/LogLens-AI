"""Archive GitHub's available daily page views, without double-counting days."""

from __future__ import annotations

import argparse
import json
from datetime import date, datetime, timezone
from pathlib import Path


def count(value: object) -> int:
    if type(value) is not int or value < 0:
        raise ValueError("Invalid traffic count")
    return value


def day(value: str) -> str:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise ValueError("Expected UTC traffic timestamp")
    if (parsed.hour, parsed.minute, parsed.second, parsed.microsecond) != (0, 0, 0, 0):
        raise ValueError("Expected a daily traffic timestamp")
    return parsed.date().isoformat()


def merge(payload: dict, previous: dict) -> tuple[dict, dict, dict]:
    """Merge overlapping windows by date, and keep the API's true window uniques."""
    history = dict(previous.get("days", {}))
    for key, entry in history.items():
        if date.fromisoformat(key).isoformat() != key:
            raise ValueError("Invalid historical day")
        if count(entry["uniques"]) > count(entry["count"]):
            raise ValueError("Invalid historical traffic")
    window_count = count(payload["count"])
    window_uniques = count(payload["uniques"])
    if window_uniques > window_count or not isinstance(payload["views"], list):
        raise ValueError("Invalid traffic response")
    incoming: dict[str, dict] = {}
    for row in payload["views"]:
        key = day(row["timestamp"])
        views, uniques = count(row["count"]), count(row["uniques"])
        if key in incoming or uniques > views:
            raise ValueError("Invalid or duplicate daily traffic")
        incoming[key] = {"count": views, "uniques": uniques}
    if sum(row["count"] for row in incoming.values()) != window_count:
        raise ValueError("Traffic response is inconsistent")
    history.update(incoming)
    ordered = dict(sorted(history.items()))
    recorded = sum(row["count"] for row in ordered.values())
    archive = {
        "schema": 1,
        "first_recorded_day": next(iter(ordered), None),
        "last_recorded_day": next(reversed(ordered), None),
        "recorded_page_views": recorded,
        "latest_window_page_views": window_count,
        "latest_window_unique_visitors": window_uniques,
        "days": ordered,
        "note": (
            "Recorded page views include only retained daily observations. "
            "Daily unique counts are not added together as lifetime unique people."
        ),
    }
    views_badge = {
        "schemaVersion": 1,
        "label": "Recorded repo views",
        "message": f"{recorded:,}",
        "color": "2563eb",
    }
    visitors_badge = {
        "schemaVersion": 1,
        "label": "Unique visitors (14d)",
        "message": f"{window_uniques:,}",
        "color": "2563eb",
    }
    return archive, views_badge, visitors_badge


def initialize(output: Path) -> None:
    """Create honest placeholders before the first successful API collection."""
    files = {
        "history.json": {"schema": 1, "days": {}},
        "views.json": {
            "schemaVersion": 1,
            "label": "Recorded repo views",
            "message": "Pending",
            "color": "9ca3af",
        },
        "visitors.json": {
            "schemaVersion": 1,
            "label": "Unique visitors (14d)",
            "message": "Pending",
            "color": "9ca3af",
        },
    }
    output.mkdir(parents=True, exist_ok=True)
    # Never replace an existing archive or a successfully collected badge.
    if any((output / name).exists() for name in files):
        raise FileExistsError("Traffic archive already exists")
    for name, data in files.items():
        (output / name).write_text(json.dumps(data, indent=2) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--initialize", type=Path, metavar="OUTPUT")
    parser.add_argument("snapshot", type=Path, nargs="?")
    parser.add_argument("output", type=Path, nargs="?")
    args = parser.parse_args()
    if args.initialize is not None:
        if args.snapshot is not None or args.output is not None:
            parser.error("--initialize cannot be combined with snapshot/output arguments")
        initialize(args.initialize)
        return
    if args.snapshot is None or args.output is None:
        parser.error("snapshot and output are required for collection")
    history = args.output / "history.json"
    previous = json.loads(history.read_text()) if history.exists() else {}
    if previous and previous.get("schema") != 1:
        raise ValueError("Unsupported traffic archive version")
    result = merge(json.loads(args.snapshot.read_text()), previous)
    args.output.mkdir(parents=True, exist_ok=True)
    for filename, data in zip(("history.json", "views.json", "visitors.json"), result, strict=True):
        (args.output / filename).write_text(json.dumps(data, indent=2) + "\n")


if __name__ == "__main__":
    main()
