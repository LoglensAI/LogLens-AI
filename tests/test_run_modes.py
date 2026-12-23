import gc

import numpy as np
import pytest

import loglens
from loglens.detection.run import RunConfig, no_gc, run
from loglens.domain.models import LogEntry

LINES = [f"2025-01-01 00:00:{i % 60:02d} INFO web handled request {i}" for i in range(200)]
LINES += ["2025-01-01 00:04:00 FATAL db kernel panic: disk lost"]


def test_turbo_in_the_sdk_is_turbo():
    """mode="turbo" used to run fast mode without a word."""
    fast, turbo = loglens.analyze(lines=LINES), loglens.analyze(lines=LINES, mode="turbo")
    assert "eps" in fast.detection.meta and "eps" not in turbo.detection.meta
    assert [a.message for a in turbo] == [a.message for a in fast]
    assert turbo.groups[0].count == 1 and "panic" in turbo.groups[0].representative.message


def test_turbo_agrees_with_the_command_line_scan(tmp_path):
    from loglens.detection.turbo import scan_file

    path = tmp_path / "a.log"
    path.write_text("\n".join(LINES) + "\n")
    scan = {(t.level, t.template): t.score for t in scan_file(str(path)).templates}
    result = loglens.analyze(str(path), mode="turbo")
    assert max(scan.values()) == pytest.approx(result.anomalies[0].score, abs=1e-3)


def test_unknown_mode_is_an_error():
    with pytest.raises(ValueError, match="turbbo"):
        run([LogEntry(message="x")], RunConfig(mode="turbbo"))


def test_empty_turbo():
    assert len(run([], RunConfig(mode="turbo")).entries) == 0


def test_collector_is_switched_on_again():
    assert gc.isenabled()
    with pytest.raises(ZeroDivisionError), no_gc():
        assert not gc.isenabled()
        1 / 0  # noqa: B018
    assert gc.isenabled()
    gc.disable()
    try:
        with no_gc():
            pass
        assert not gc.isenabled()  # the program had it off: leave it off
    finally:
        gc.enable()


def test_learning_from_templates_equals_learning_from_every_line():
    from loglens.detection.embeddings import EmbeddingEngine
    from loglens.detection.templates import TemplateRegistry

    entries = [LogEntry(message=m) for m in ["db conn lost", "user login ok", "cache miss"] * 20]
    reg = TemplateRegistry(entries)
    a = EmbeddingEngine(use_synonym_cache=False).fit(entries)
    b = EmbeddingEngine(use_synonym_cache=False).fit_templates(entries, reg)
    assert np.allclose(a.embed_group_templates(entries, reg), b.embed_group_templates(entries, reg))
