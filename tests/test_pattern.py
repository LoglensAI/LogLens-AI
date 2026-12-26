"""Patterns of other people: the same answers as Python's engine, and always an end."""

import random
import re
import time

import pytest

from loglens.application.log_api import LogApiError, _labels, _Reader, _tokens
from loglens.application.log_api import duration as loki_duration
from loglens.detection.promql import PromQLError, parse
from loglens.detection.rundiff import failure_lines
from loglens.domain.pattern import LONGEST, Pattern, compile_safe, compile_text
from loglens.infrastructure.log_store import Query

PIECES = [
    "a", "b", "ab", ".", "[ab]", "[^a]", r"\d", r"\w", r"\W", r"\s", r"\b", "^", "$", "(a|b)",
    "(?:ab|c)", "(a*)", "(b+)?", "a*", "b+?", "a{2,3}", "x?", "(?:a|)", "-", "é", r"\.",
]  # fmt: skip
LETTERS = "aabbcx1 -é.\n"


@pytest.mark.parametrize("seed", range(4))
def test_the_same_answers_as_python(seed):
    rng = random.Random(seed)
    for _ in range(400):
        pattern = "".join(rng.choice(PIECES) for _ in range(rng.randint(1, 5)))
        ignore = rng.random() < 0.3
        ours = Pattern(pattern, text=True, ignore_case=ignore)
        python = re.compile(pattern, re.IGNORECASE if ignore else 0)
        for _ in range(12):
            text = "".join(rng.choice(LETTERS) for _ in range(rng.randint(0, 9)))
            text = text.upper() if rng.random() < 0.2 else text
            assert ours.search(text) == bool(python.search(text)), (pattern, text)
            assert ours.fullmatch(text) == bool(python.fullmatch(text)), (pattern, text)


def test_parts_and_names():
    p = compile_text(r"(?P<host>[^:]+):(\d+)?")
    assert p.groups("shop-1:9090") == ["shop-1:9090", "shop-1", "9090"]
    assert p.groups("shop-1:") == ["shop-1:", "shop-1", None]
    assert p.groups("shop-1") is None and p.names == {"host": 1}


@pytest.mark.parametrize(
    "hard", ["(a+)+b", "(a|a)*b", r"(\w+\s?)*$b", "a*a*a*a*b", "(a?){30}a{30}b", "(.*)(.*)(.*)=b"]
)
def test_nothing_keeps_it_busy(hard):
    begin = time.perf_counter()
    line = "a" * 20_000
    assert not compile_safe(hard).search(line.encode())
    assert not compile_text(hard).fullmatch(line)
    assert time.perf_counter() - begin < 5


@pytest.mark.parametrize(
    "bad", ["[", "(a", r"(a)\1", "(?=a)", "(?<!a)b", "x{5000}", "a.*" * LONGEST, "(a{40}){40}"]
)
def test_what_is_not_possible_is_said(bad):
    with pytest.raises(ValueError):
        compile_text(bad)


def test_a_long_choice_of_names_as_grafana_sends_it():
    names = [f"shop-{i}.pod" for i in range(2_000)]
    p = compile_text("(" + "|".join(map(re.escape, names)) + ")")
    assert p.fullmatch("shop-1999.pod") and not p.fullmatch("shop-2000.pod")
    assert compile_text("(?:" + "|".join(map(re.escape, names)) + ")").fullmatch("shop-3.pod")
    assert p.search("in shop-7.pod now") and not p.search("shop-7-pod")


def _fast(todo, *wrong):
    begin = time.perf_counter()
    try:
        todo()
    except wrong:
        pass
    assert time.perf_counter() - begin < 3


@pytest.mark.parametrize("text", ["0" * 60_000, '="' * 30_000, "\\" * 60_000, '"' * 60_001, " " * 60_000, "1h" * 30_000, "/" * 60_000, "#" * 60_000])  # fmt: skip
def test_no_query_takes_longer_than_it_is_long(text):
    _fast(lambda: _labels("{" + text))
    _fast(lambda: _tokens("{" + text), LogApiError)
    _fast(lambda: loki_duration(text), LogApiError)
    _fast(lambda: parse(text), PromQLError)
    _fast(lambda: parse("up[" + text), PromQLError)
    _fast(lambda: Query.parse(text), ValueError)
    _fast(lambda: failure_lines(["error " + text]))


def test_what_people_type_into_the_search():
    q = Query.parse(r'timeout -"no route" /a\/b \d+/ -/x y/ /not/closed "say \"hi\"" - level:error')
    assert q.words == ["timeout", "/not/closed", 'say "hi"', "-"]
    assert q.without == ["no route"]
    assert [p.pattern for p in q.regex] == [r"a/b \d+"]
    assert [p.pattern for p in q.without_regex] == ["x y"]
    assert q.levels


def test_many_big_patterns_in_one_search_are_refused_at_once():
    big = r"[^\W]{1400}"
    for search in (
        lambda: Query.parse(f"/{big}/ " * 200),
        lambda: _Reader('{app="a"}' + f" !~ `(?i){big}`" * 200).selection(["a"]),
        lambda: parse("m{" + ",".join([f"a=~`(?i){big}`"] * 200) + "}"),
    ):
        begin = time.perf_counter()
        with pytest.raises(ValueError, match="too big together"):
            search()
        assert time.perf_counter() - begin < 3
    assert len(Query.parse(r"/user \d+/ " * 50).regex) == 50
