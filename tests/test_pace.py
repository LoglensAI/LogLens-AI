"""Quiet services that stop."""

import random

from loglens.detection.pace import Pace


def fill(gaps, start=0.0):
    p, t = Pace(), start
    p.come(t)
    for g in gaps:
        t += g
        p.come(t)
    return p


def test_an_hourly_job_is_missed_soon():
    p = fill([3600 + r for r in (3, -4, 8, 1, 0, 5, -6, 2)])
    assert p.regular and 3600 < p.limit() < 1.4 * 3600


def test_nothing_is_said_too_early():
    assert fill([700, 20, 3000]).limit() is None
    assert fill([1.0] * 500).limit() >= 300


def test_an_irregular_service_is_given_more_time():
    r = random.Random(1)
    gaps = [r.expovariate(1 / 120) for _ in range(400)]
    p = fill(gaps)
    assert not p.regular and p.limit() > max(gaps[-60:])


def test_false_alarms_are_rare():
    r, wrong, n = random.Random(2), 0, 0
    for _service in range(40):
        mean, p, t = r.choice([20, 60, 300]), Pace(), 0.0
        for _ in range(1500):
            gap = r.lognormvariate(0, 1) * mean
            limit = p.limit()
            wrong += limit is not None and gap > limit
            n += 1
            t += gap
            p.come(t)
    assert wrong / n < 0.001, wrong


def test_kept_over_a_restart():
    p = fill([60 + i % 3 for i in range(100)])
    again = Pace.of(p.as_list(), p.last)
    assert abs(again.limit() - p.limit()) < 1
    assert Pace.of(["x"], 0).limit() is None and Pace.of(None, 0).limit() is None
