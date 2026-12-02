"""Inputs with no word tokens must not crash (Stage 1 re-run F-06).

sklearn's TF-IDF raises "empty vocabulary" when no message has a word of 2+
letters/digits - a file of "---" lines, single characters, or empty messages.
`analyze` died with "unexpected error: ValueError", and the parallel scan
misreported it as the host running out of memory.
"""

from __future__ import annotations

import json

import numpy as np
import pytest
from typer.testing import CliRunner

from loglens.detection.embeddings import EmbeddingEngine
from loglens.domain.models import LogEntry
from loglens.interface import cli


def _entries(messages):
    return [LogEntry(level="INFO", service="svc", message=m, raw=m) for m in messages]


@pytest.mark.parametrize(
    "messages",
    [["---"] * 50, ["a"] * 50, ["12345"] * 3, ["!"] * 50 + ["?"], [""] * 20],
    ids=["dashes", "one-char", "digits-few", "symbols", "empty"],
)
def test_embedding_survives_messages_without_words(messages):
    vecs = EmbeddingEngine(use_synonym_cache=False).embed(_entries(messages))
    assert vecs.shape[0] == len(messages)
    assert np.isfinite(vecs).all()


def test_word_vocabulary_still_used_when_present():
    eng = EmbeddingEngine(use_synonym_cache=False)
    eng.embed(_entries(["connection refused by db"] * 20 + ["disk full on node"] * 20))
    assert eng.vectorizer is not None
    assert eng.vectorizer.get_params()["analyzer"] == "word"


@pytest.fixture
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("LOGLENS_DAEMON", "0")
    return tmp_path


@pytest.mark.parametrize(
    "content", ["---\n" * 100, "a\n" * 100, "\n\n  \n"], ids=["dashes", "one-char", "blank"]
)
@pytest.mark.parametrize(
    "extra", [[], ["--turbo"], ["--max-exact-lines", "1"]], ids=["exact", "turbo", "scan"]
)
def test_analyze_handles_wordless_files(isolated, content, extra):
    log = isolated / "x.log"
    log.write_text(content, encoding="utf-8")
    r = CliRunner().invoke(cli.app, ["analyze", str(log), "--no-learn", "--format", "json", *extra])
    assert r.exit_code == 0, r.output
    data = json.loads(r.output[r.output.index("{") :])
    assert data.get("faulted_slices", 0) == 0
