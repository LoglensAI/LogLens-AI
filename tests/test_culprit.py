"""From an error to the line that caused it."""

import json
import sys
from pathlib import Path

import pytest

from loglens.detection import culprit
from loglens.detection.culprit import diagnose

sys.path.insert(0, str(Path(__file__).parent / "data"))
import culprit_shop as shop  # noqa: E402

LINES = Path(shop.__file__).read_text().splitlines()
ORDERS = [{"qty": 1, "price": 2}, {"qty": 2, "price": None}]


def of(call):
    try:
        call()
    except Exception as exc:  # noqa: BLE001
        return diagnose(exc)
    raise AssertionError("it did not fail")


@pytest.mark.parametrize(
    ("call", "broke", "cause", "said"),
    [
        (lambda: shop.handle(3), 'title + user["name"]', "return None", "`user` is None"),
        (lambda: shop.total(ORDERS), "s += it", "for it in items", "`it['price']` is None"),
        (lambda: shop.average([1, 2]), "/ len(good)", "good = [", "`good` is empty"),
        (shop.limit, "SETTINGS.get", None, "is None"),
        (shop.envy, "key.strip()", "os.getenv", "`key` is None"),
        (lambda: shop.rx("abc"), "m.group", "re.match", "`m` is None"),
        (lambda: shop.add(1), "a + b", "def add", "`b` is None"),
        (lambda: shop.price("milk"), "p * 2.0", "def find_price", "`p` is None"),
        (shop.attr, "self.db.get", "self.db = None", "`self.db` is None"),
        (shop.outer, "raise ValueError", "amount = -5", "`n < 0` was true"),
        (lambda: shop.unb(0), "return x", None, "path that did not run"),
        (shop.nm, "SETINGS", None, "Did you mean 'SETTINGS'"),
        (shop.none_chain, "load_user(9)", "return None", "`load_user(9)` is None"),
        (lambda: shop.idx([1, 2]), "return xs[i]", "i = len(xs)", "has 2 items"),
        (lambda: shop.key(shop.SETTINGS), "currancy", None, "Did you mean 'currency'"),
    ],
)
def test_line_and_cause(call, broke, cause, said):
    d = of(call)
    assert broke in d.broke.code, d
    assert (cause in d.cause.code) if cause else d.cause is None, d.cause
    assert said in d.why, d.why
    json.dumps(d.as_dict())


def test_through_functions_that_have_ended():
    found = of(lambda: shop.welcome(3))
    assert LINES[found.cause.line - 1].strip() == "row = USERS.get(uid)"
    assert found.steps[0].what == "`USERS.get(uid)` gives None"


def test_a_line_that_may_not_have_run_is_not_blamed():
    found = of(shop.use_maybe)
    assert "USERS.get(9)" not in LINES[found.cause.line - 1]


def test_which_method_should_have_run_first():
    assert "only connect() (line" in of(shop.attr).steps[0].what


def test_an_error_raised_from_another_starts_at_the_first():
    d = of(shop.wrap)
    assert d.error.startswith("RuntimeError") and "json.loads" in d.broke.code
    assert "It began with JSONDecodeError" in d.why


def test_an_error_while_handling_another_is_not_blamed_on_it():
    def work():
        try:
            {}["cached"]
        except KeyError:
            return 1 / len([])

    assert "KeyError" not in of(work).why


def test_none_of_the_programs_code_runs():
    ran = []

    class Loud:
        @property
        def price(self):
            ran.append("property")
            return None

        def __repr__(self):
            ran.append("repr")
            return "loud"

        def __eq__(self, other):
            ran.append("eq")
            return True

        __hash__ = None

    def work(thing):
        return thing.prise + 1

    d = of(lambda: work(Loud()))
    assert ran == [] and "Did you mean 'price'" in d.why


def test_secrets_are_hidden():
    def work(password, settings):
        return password + settings

    word = "hunter2"
    d = of(lambda: work(word, {"api_key": "sk-" + "123"}))
    text = json.dumps(d.as_dict())
    assert "hunter2" not in text and "sk-123" not in text


def test_same_mistake_same_fingerprint():
    a, b = of(lambda: shop.handle(3)), of(lambda: shop.handle(4))
    assert a.fingerprint == b.fingerprint != of(lambda: shop.add(1)).fingerprint


def test_strange_exceptions_do_not_break_it():
    class Bad(Exception):
        def __str__(self):
            raise RuntimeError("no text")

    def loop():
        return loop()

    def bare():
        raise Bad

    assert of(bare).kind == "Bad"
    assert of(loop).kind == "RecursionError"
    assert of(lambda: exec("x = None\nx.y")).kind == "AttributeError"
    assert diagnose(ValueError("never raised")).broke is None


def test_branches_that_cannot_have_run_are_not_blamed():
    def work(kind):
        if kind == "a":
            value = None
        else:
            value = {}
            return value["x"]

    d = of(lambda: work("b"))
    assert d.cause is not None and d.cause.code == "value = {}"


def test_values_are_short():
    assert len(culprit.show("x" * 10_000)) < 200
    assert len(culprit.show(dict.fromkeys(range(1000), "y" * 500))) < 400
    assert culprit.show([]) == "empty list"
