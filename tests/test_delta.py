"""The search for the guilty change, on made-up changes with a known answer."""

import random

import pytest

from loglens.domain.delta import FAIL, PASS, UNCLEAR, BudgetSpent, isolate


def test_one_guilty_change_among_many_takes_few_runs():
    runs = []

    def run(applied):
        runs.append(applied)
        return FAIL if 137 in applied else PASS

    found = isolate(range(200), run)
    assert found.culprit == [137]
    assert found.complete
    assert len(runs) == found.tried <= 9


def test_changes_that_only_work_together_stay_together():
    def run(applied):
        if (3 in applied) != (4 in applied):
            return UNCLEAR  # half a rename: breaks in another way
        return FAIL if 3 in applied else PASS

    assert isolate(range(10), run).culprit == [3, 4]


def test_budget_gives_a_narrowed_down_answer():
    left = iter(range(3))

    def run(applied):
        if next(left, None) is None:
            raise BudgetSpent
        return FAIL if 50 in applied else PASS

    found = isolate(range(64), run)
    assert not found.complete
    assert 50 in found.culprit
    assert len(found.culprit) == 8


@pytest.mark.parametrize("seed", range(5))
def test_result_always_separates_pass_from_fail(seed):
    rnd = random.Random(seed)
    for _ in range(150):
        n = rnd.choice([1, 2, 3, 7, 20, 60])
        guilty = set(rnd.sample(range(n), min(n, rnd.choice([1, 1, 2, 3]))))
        pair = rnd.sample(range(n), 2) if n > 2 and rnd.random() < 0.4 else None

        def run(applied, guilty=guilty, pair=pair):
            s = set(applied)
            if pair and (pair[0] in s) != (pair[1] in s):
                return UNCLEAR
            return FAIL if guilty <= s else PASS

        found = isolate(range(n), run)
        assert run(found.without) == PASS
        assert run(found.without + found.culprit) == FAIL
        if pair is None:
            assert len(found.culprit) == 1
            assert found.culprit[0] in guilty
