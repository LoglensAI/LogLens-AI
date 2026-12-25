"""A large file is cut in slices, and the slices have to agree and add up."""

from __future__ import annotations

import random

from loglens.application.parallel_scan import parallel_analyze_file
from loglens.detection.grouping import group_anomalies
from loglens.detection.parser import parse_line
from loglens.detection.run import run


def _shop(path, seconds: int = 1_800) -> dict[str, int]:
    """Page views, now and then a checkout, and for four minutes no page can be found."""
    rnd, count = random.Random(5), {"missing": 0, "charge": 0}
    with open(path, "w") as out:
        for s in range(seconds):
            stamp = f"2026-12-24T10:{s // 60:02d}:{s % 60:02d}Z"
            for _ in range(3):
                trace = "".join(rnd.choices("0123456789abcdef", k=32))
                steps = ["page asked for", "cart read", "prices read", "page sent"]
                if rnd.random() < 0.05:
                    kind = rnd.choice("abcdefgh")
                    steps += [f"order of {kind}x opened", f"card of {kind}x checked", "order saved"]
                bad = 600 <= s < 840 and rnd.random() < 0.5
                for step in steps:
                    out.write(f"{stamp} INFO [shop] trace_id={trace} {step}\n")
                if bad:
                    count["missing"] += 1
                    out.write(f"{stamp} ERROR [shop] trace_id={trace} product was not found\n")
                if s in (100, 1_500):
                    count["charge"] += 1
                    out.write(f"{stamp} ERROR [pay] trace_id={trace} could not charge the card\n")
    return count


def test_every_line_of_a_problem_is_counted_and_healthy_steps_are_not_listed(tmp_path) -> None:
    log = tmp_path / "shop.log"
    count = _shop(log)
    result = parallel_analyze_file(str(log), workers=2, slice_lines=2_000)
    assert result["slices"] >= 8
    found = {f["sample"].split(" ", 1)[1]: f["count"] for f in result["families"]}
    assert found["product was not found"] == count["missing"]
    assert found["could not charge the card"] == count["charge"]
    assert all(f["level"] == "ERROR" for f in result["families"]), found


def test_the_whole_file_counts_the_same(tmp_path) -> None:
    from loglens.application.problems import problems_of

    log = tmp_path / "shop.log"
    count = _shop(log)
    entries = [e for x in log.read_text().splitlines() if (e := parse_line(x, "STANDARD"))]
    found = run(entries)
    flagged = found.anomalies
    problems = problems_of(flagged, group_anomalies(flagged), entries)
    by_text = {p.text.split(" ", 1)[1]: p.count for p in problems if p.level == "ERROR"}
    assert by_text == {
        "product was not found": count["missing"],
        "could not charge the card": count["charge"],
    }
