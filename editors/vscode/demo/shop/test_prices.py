from prices import total


def test_tea():
    assert total(["tea", "tea"]) == 6


def test_tea_and_cup():
    assert total(["tea", "cup"]) == 10
