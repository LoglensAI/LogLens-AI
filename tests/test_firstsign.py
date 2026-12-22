"""Signs before crashes: found when planted, not invented when absent."""

import random

from loglens.detection.firstsign import Crash, Event, History, merge_crashes

DAY, HOUR = 86400.0, 3600.0


def history(seed, planted, crashes=5, days=90):
    rnd = random.Random(seed)
    events = []
    for i in range(40):
        per_day, at = 10 ** rnd.uniform(-1.5, 1), 0.0
        while (at := at + rnd.expovariate(per_day) * DAY) < days * DAY:
            events.append(Event(at, f"noise{i}", "svc", f"noise {i}"))
    downs = [Crash(d * DAY, "app crashed", "") for d in rnd.sample(range(6, days), crashes)]
    if planted:
        for c in downs:
            events.append(Event(c.time - rnd.uniform(0.2, 4) * HOUR, "disk", "disk", "slow"))
    return History(events, downs)


def test_planted_sign_is_found_first():
    hits = 0
    for seed in range(20):
        h = history(seed, planted=True)
        found = h.explain(h.crashes[-1])
        strong = [e.key for e, s in found.chain if s.strong]
        hits += strong == ["disk"]
    assert hits >= 19


def test_no_sign_is_invented():
    wrong = sum(
        any(s.strong for s in history(seed, planted=False).learn("app crashed"))
        for seed in range(60)
    )
    assert wrong <= 2


def test_seen_before_one_crash_only_is_never_strong():
    h = history(1, planted=True, crashes=1)
    (sign,) = [s for s in h.learn("app crashed") if s.key == "disk"]
    assert not sign.strong
    assert h.warnings() == {}


def test_too_little_history_says_so():
    h = history(1, planted=True, crashes=1, days=8)
    h = History([e for e in h.events if e.time < DAY], [Crash(DAY, "app crashed", "")])
    found = h.explain(h.crashes[0])
    assert not found.enough_history
    assert found.chain == []


def test_message_that_is_always_there_is_not_a_sign():
    h = history(2, planted=False)
    always = [Event(t * HOUR, "beat", "svc", "beat") for t in range(90 * 24)]
    h = History([*h.events, *always], h.crashes)
    assert "beat" not in {s.key for s in h.learn("app crashed")}


def test_backtest_learns_from_the_past_only():
    h = history(3, planted=True, crashes=6)
    result = h.backtest()
    assert result.crashes == 4  # the first two are needed to learn from
    assert result.warned >= 3
    # Planted before the last crash only: nothing earlier could have taught it.
    late = history(3, planted=False, crashes=6)
    last = late.crashes[-1]
    late = History([*late.events, Event(last.time - HOUR, "disk", "d", "x")], late.crashes)
    assert late.backtest().warned == 0


def test_lines_of_one_crash_count_once():
    lines = [Crash(100.0 + i, "app crashed", "") for i in range(5)]
    assert len(merge_crashes([*lines, Crash(5000.0, "app crashed", "")])) == 2


def test_common_message_is_no_sign_even_if_it_precedes_most_crashes():
    """From a real laptop: before 43 of 49 crashes, and on 63% of normal days."""
    rnd = random.Random(5)
    downs = [Crash((d + 0.6) * DAY, "down", "") for d in range(3, 90, 2)]
    events = [Event(h * HOUR, "tick", "svc", "") for h in range(90 * 24)]
    events += [
        Event((d + rnd.random()) * DAY, "common", "dcom", "") for d in range(90) for _ in "123"
    ]
    events += [Event(c.time - HOUR, "common", "dcom", "") for c in downs]
    h = History(events, downs)
    assert not any(s.strong for s in h.learn("down"))
