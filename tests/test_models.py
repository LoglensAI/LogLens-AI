"""Training for production: honest tests, versions, a gate, going back, files that are safe."""

from __future__ import annotations

import json
import pickle
import random
import re

import numpy as np
import pytest
from typer.testing import CliRunner

from loglens import _vault
from loglens.application import models, stored_data
from loglens.application.models import Registry
from loglens.detection.boost import Trees, fit_boost
from loglens.detection.log_model import LogModel, measure
from loglens.domain.errors import LogLensError
from loglens.domain.models import LogEntry
from loglens.interface.cli import app


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("LOGLENS_DAEMON", "0")
    monkeypatch.setenv("LOGLENS_RESULTS_DIR", str(tmp_path / "results"))


def loglens(*args: object):
    return CliRunner().invoke(app, [str(a) for a in args])


def shop(n: int = 1_200, seed: int = 0) -> tuple[list[LogEntry], np.ndarray]:
    """Here INFO lines can be problems and errors can be harmless: only labels can tell."""
    rng, lines, labels = random.Random(seed), [], []
    for i in range(n):
        kind = rng.random()
        if kind < 0.06:
            lines.append(("INFO", f"payment queue drained by hand for shop {i}"))
        elif kind < 0.16:
            lines.append(("ERROR", f"cache miss for key {i}, reading from disk"))
        else:
            lines.append(("INFO", f"order {i} paid in {rng.randrange(90)} ms"))
        labels.append(kind < 0.06)
    entries = [LogEntry("", lv, "shop", text, f"{lv} {text}") for lv, text in lines]
    return entries, np.array(labels, dtype=int)


def labelled(path, n: int = 1_200, seed: int = 0):
    entries, y = shop(n, seed)
    path.write_text(
        "".join(f"{'X' if k else '-'} {e.raw}\n" for e, k in zip(entries, y, strict=True))
    )
    return path


def test_trees_learn_and_say_the_same_after_saving():
    rng = np.random.default_rng(0)
    X = rng.normal(size=(3_000, 8)).astype(np.float32)
    y = ((X[:, 0] + X[:, 1] * X[:, 2]) > 0.3).astype(int)
    trees = Trees(fit_boost(X[:2_000], y[:2_000]))
    assert ((trees.sure(X[2_000:]) >= 0.5) == y[2_000:]).mean() > 0.9
    # Equal rows are asked once; one by one the answers are the same.
    twice = np.repeat(X[:100], 3, axis=0)
    assert np.allclose(
        trees.sure(twice), np.repeat([trees.sure(X[i : i + 1])[0] for i in range(100)], 3)
    )


def test_it_learns_what_the_labels_say_and_is_tested_on_later_lines():
    entries, y = shop()
    model = LogModel.train(entries, y)
    i = model.info
    assert i.f1 == 1.0 and i.before is not None and i.before < 0.5
    assert i.tested_on.startswith("the last 30%: 360 lines")
    assert measure(model, *shop(600, seed=9)).f1 == 1.0


def test_sessions_are_judged_as_a_whole():
    entries, labels = [], []
    for i in range(300):
        bad = i % 10 == 3
        for step in ("open", "write", *([] if bad else ["check"]), "close"):
            text = f"{step} file for req-{i:08x}-aaaa-bbbb-cccc-{i:012x}"
            entries.append(LogEntry("", "INFO", "fs", text, text))
            labels.append(int(bad))
    model = LogModel.train(entries, labels)
    assert model.info.kind == "sessions" and model.info.f1 == 1.0


def test_same_data_same_model():
    a, b = (LogModel.train(*shop()).to_arrays() for _ in range(2))
    for k in a.keys() - {"info"}:
        assert np.array_equal(a[k], b[k]), k


def test_lines_it_never_saw_are_noticed():
    model = LogModel.train(*shop())
    assert model.strange(shop(100, 3)[0]) == 0
    assert (
        model.strange([LogEntry("", "INFO", "x", f"another program {i}", "") for i in range(9)])
        == 1
    )


def test_a_worse_version_does_not_take_over():
    registry, (entries, y) = Registry(), shop()
    good = LogModel.train(entries, y)
    assert registry.add("shop", good, entries, y).used
    worse = LogModel.train(entries, y)
    worse.info.f1 = 0.4
    done = registry.add("shop", worse, entries, y)
    assert not done.used and "version 1 is better" in done.why and registry.current("shop") == 1
    untested = LogModel.train(entries, y, test=False)
    assert not registry.add("shop", untested, entries, y).used
    assert registry.add("shop", untested, entries, y, force=True).used
    assert registry.current("shop") == 4 and registry.versions("shop") == [1, 2, 3, 4]
    assert registry.rollback("shop") == 1
    with pytest.raises(LogLensError, match="in use"):
        registry.delete("shop", 1)
    assert [h["did"] for h in registry.history("shop")].count("train") == 4


def test_files_are_encrypted_and_hold_no_code(tmp_path):
    registry = Registry()
    registry.add("shop", LogModel.train(*shop()))
    path = registry.path("shop")
    assert _vault.is_encrypted(path.read_bytes())
    assert "model" in [s.name for s in stored_data.stored()]
    for bad in (pickle.dumps({"clf": 1}), b"PK\x03\x04 broken", b"", b"\x93NUMPY\x01\x00"):
        (tmp_path / "x").write_bytes(bad)
        with pytest.raises(LogLensError, match="loglens train"):
            models.read(tmp_path / "x")
    path.write_bytes(path.read_bytes()[:-3] + b"abc")
    with pytest.raises(_vault.VaultError, match="changed or damaged"):
        registry.load("shop")


@pytest.mark.parametrize("name", ["../x", "", "a/b", "a b", ".hidden", "x" * 70])
def test_names_stay_in_the_folder(name):
    with pytest.raises(LogLensError):
        Registry()._dir(name)


def test_the_whole_way_on_the_command_line(tmp_path):
    log = labelled(tmp_path / "shop.log")
    out = loglens("train", log)
    assert out.exit_code == 0 and re.search(r"F1 +\d.\d+ +1\.000", out.output), out.output
    new = tmp_path / "new.log"
    new.write_text("".join(f"{e.raw}\n" for e in shop(300, 5)[0]))
    found = json.loads(loglens("analyze", new, "--model", "shop", "--format", "json").output)
    assert [a["message"].split(" by ")[0] for a in found["anomalies"]] == [
        "INFO payment queue drained"
    ]
    shown = loglens("analyze", new, "--model", "auto").output
    assert "1 problem in" in shown and "your model is 9" in shown
    parallel = loglens("analyze", new, "--model", "shop@1", "--parallel").output
    assert "1 problem in" in parallel
    assert (
        loglens(
            "models", "test", "shop", labelled(tmp_path / "b.log", 500, 2), "--min-f1", "0.99"
        ).exit_code
        == 0
    )
    assert loglens("models", "export", "shop", tmp_path / "m", "--plain").exit_code == 0
    assert not _vault.is_encrypted((tmp_path / "m").read_bytes())
    assert loglens("models", "import", tmp_path / "m", "--name", "copy").exit_code == 0
    assert [r["name"] for r in json.loads(loglens("models", "list", "--json").output)] == [
        "copy",
        "shop",
    ]
    assert loglens("models", "delete", "copy", "--yes").exit_code == 0
    assert loglens("analyze", new, "--model", "copy").exit_code == 1


def test_any_log_with_a_list_of_problems(tmp_path):
    log, problems = tmp_path / "a.log", tmp_path / "problems.txt"
    log.write_text("".join(f"{e.raw}\n" for e in shop()[0]))
    problems.write_text("# by hand\npayment queue drained\n/order 7\\d\\d paid/\n5-6\n")
    result = json.loads(loglens("train", log, "--problems", problems, "--json").output)
    marked = sum(
        "queue" in e.raw or "order 7" in e.raw and len(e.raw.split()[2]) == 3 for e in shop()[0]
    )
    assert abs(result["problems"] - marked) <= 2 and result["version"] == 1
    problems.write_text("5000")
    assert loglens("train", log, "--problems", problems).exit_code == 2


def test_a_log_without_labels_says_what_is_missing(tmp_path):
    log = tmp_path / "a.log"
    log.write_text("2026-01-01 INFO x\n" * 20)
    out = loglens("train", log)
    assert out.exit_code == 0 and "Not switched on" in out.output


def test_training_reads_lines_as_analyze_does(tmp_path, monkeypatch):
    """The service column is only seen over many lines. Reading it in one place and not in the
    other made every line strange to the model."""
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "s"))
    monkeypatch.setenv("LOGLENS_DAEMON", "0")
    rows = []
    for i in range(3000):
        when = f"2026-12-20 {10 + i // 600}:{i // 10 % 60:02d}:{i % 60:02d}"
        rows.append(f"{when} INFO shop order {i} paid in {20 + i % 7} ms")
        if i % 60 == 0:
            rows.append(f"{when} INFO shop card of order {i} declined by the bank, asked twice")
            rows.append(f"{when} ERROR shop newsletter {i} not sent, mailbox is full")
    (tmp_path / "shop.log").write_text("\n".join(rows) + "\n")
    (tmp_path / "problems.txt").write_text("asked twice\n")
    monkeypatch.chdir(tmp_path)
    run = lambda *a: CliRunner().invoke(app, list(a)).output  # noqa: E731
    assert "none left" in run("train", "shop.log", "--problems", "problems.txt", "--name", "shop")
    out = run("analyze", "shop.log", "--model", "shop", "--no-learn")
    assert "never saw" not in out and "50 times" in out and out.count("declined") == 1
    # Without a model nothing stands out, but errors that are always there are not kept secret.
    for mode in ([], ["--turbo"]):
        out = run("analyze", "shop.log", "--no-learn", *mode)
        assert "Nothing new" in out and "✓" not in out and "100 lines of 2 kinds of failures" in out
    assert "newsletter" in run("analyze", "shop.log", "--no-learn", "-v")
    with open("shop.log", "a") as f:
        f.write("2026-12-20 15:10:00 FATAL db disk is full, database stopped\n" * 3)
    out = run("train", "shop.log", "--problems", "problems.txt", "--name", "shop")
    assert "You did not mark these errors" in out and "3 x  disk is full" in out


def test_a_failure_of_a_new_kind_is_not_missed(monkeypatch):
    """A model only knows what it has seen. The rest is left to the detector without training."""
    normal = [
        LogEntry("", "INFO", "shop", f"order {i} paid", f"order {i} paid") for i in range(600)
    ]
    entries, labels = [], []
    for i, e in enumerate(normal):
        entries.append(e)
        labels.append(0)
        if i % 20 == 0:
            entries.append(LogEntry("", "INFO", "shop", f"card {i} asked twice", ""))
            labels.append(1)
    model = LogModel.train(entries, labels)
    later = [LogEntry("", "INFO", "shop", f"order {i} paid", "") for i in range(300)]
    later.append(LogEntry("", "FATAL", "db", "disk is full, database stopped", ""))
    later.append(LogEntry("", "INFO", "shop", "card 7 asked twice", ""))
    flagged, _sure, _new = model.predict(later)
    assert flagged[-2:].tolist() == [True, True] and not flagged[:-2].any()
    strict = LogModel.train(entries, labels, min_precision=0.9)
    for m in (model, strict):  # both would call everything fine
        monkeypatch.setattr(m, "_score", lambda data, rows: np.zeros(len(rows)))
    flagged, _sure, new = model.predict(later)
    assert flagged[-2:].tolist() == new[-2:].tolist() == [True, False] and flagged.sum() == 1
    assert not strict.predict(later)[0].any()


def _shop_log(n: int, start: int = 0) -> tuple[list[LogEntry], np.ndarray]:
    rows, y = [], []
    for i in range(start, start + n):
        text, bad = f"order {i} paid in {20 + i % 7} ms", 0
        if i % 40 == 0:
            text, bad = f"card of order {i} declined by the bank, asked twice", 1
        elif i % 25 == 0:
            text = f"newsletter {i} not sent, mailbox is full"
        rows.append(LogEntry(level="ERROR" if text[0] in "cn" else "INFO", message=text, raw=f"{i} {text}"))  # fmt: skip
        y.append(bad)
    return rows, np.array(y)


def test_a_model_that_does_not_help_is_not_switched_on(tmp_path):
    e, y = _shop_log(3000)
    model = LogModel.train(e, y)
    assert model.info.f1 > model.info.before
    assert (
        model.info.test["fp"]
        == model.info.test["fn"]
        == 0
        < model.info.before_test["fn"] + model.info.before_test["fp"]
    )
    registry = Registry(tmp_path / "m")
    model.info.before = 1.0
    model.info.f1 = 0.4
    done = registry.add("shop", model, e, y)
    assert not done.used and "without it" in done.why
    with pytest.raises(LogLensError, match="not switched on"):
        registry.load("shop")
    registry.use("shop", 1)
    assert registry.load("shop").info.f1 == 0.4


def test_training_again_is_not_compared_on_lines_that_the_old_version_learned(tmp_path):
    registry = Registry(tmp_path / "m")
    e, y = _shop_log(3000)
    first = LogModel.train(e, y)
    first.info.f1 = 0.9
    registry.add("shop", first, e, y)
    again = LogModel.train(e, y)  # the same lines: the two tests are compared
    assert registry.add("shop", again, e, y).used
    more, z = _shop_log(200, 3000)  # nearly all of it was learned from before: nothing to compare
    again = LogModel.train(e + more, np.append(y, z))
    assert registry._on_later_part(registry.load("shop"), again, e + more, np.append(y, z)) is None
    new, z = _shop_log(4000, 5000)
    assert registry._on_later_part(registry.load("shop"), LogModel.train(new, z), new, z) == 1.0


def test_harmless_families_do_not_hide_a_failure():
    rows, y = [], []
    for i in range(600):
        for text, level, bad in (
            (f"order {i} paid", "INFO", 0),
            (f"sensors: ERROR no reading from fan {i % 9}", "ERROR", 0),
            (f"sensors: failed to open bus {i % 5} for polling", "ERROR", 0),
            (f"db: connected to replica {i}", "INFO", 0),
            (f"db: pool has {i} members", "INFO", 0),
            (f"card of order {i} declined by the bank", "ERROR", 1),
        ):
            rows.append(LogEntry(level=level, message=text, raw=text))
            y.append(bad)
    model = LogModel.train(rows, np.array(y), test=False)
    assert model.harmless == {"sensors:"}
    told = lambda text: model.verdict(LogEntry(level="ERROR", message=text, raw=text), 0.9)  # noqa: E731
    assert told("sensors: invalid checksum in table seven of the chip") is False
    assert told("sensors: no space left on device") is None
    assert told("db: connection refused by the primary server") is None
    again = LogModel.from_arrays(model.to_arrays())
    assert again.harmless == model.harmless and again.shapes == model.shapes


def test_sessions_of_a_new_shape_are_left_to_the_detector():
    rows, y = [], []
    for i in range(400):
        bad = i % 10 == 0
        steps = [
            "begins",
            "reads the basket",
            "asks the bank",
            "bank says no" if bad else "is paid",
        ]
        for s in steps:
            rows.append(LogEntry(level="INFO", message=f"blk_{i + 10_000} {s}", raw=s))
            y.append(int(bad))
    model = LogModel.train(rows, np.array(y), test=False)
    assert model.info.kind == "sessions" and model.shapes
    new = ["<id> begins", "something else entirely"]
    sure = model.judge_sessions([new, new], [0.1, 0.9])
    assert sure[0] == 0.0 and sure[1] >= model.info.threshold
