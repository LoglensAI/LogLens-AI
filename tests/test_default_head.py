from __future__ import annotations

import json

import numpy as np
from typer.testing import CliRunner

from loglens.application.api import (
    DEFAULT_HEAD_PROTECT_SCORE,
    default_head_protected,
)
from loglens.domain.models import LogEntry
from loglens.interface import cli


def _e(level: str) -> LogEntry:
    return LogEntry(timestamp="2026-01-01 10:00:00", level=level, service="api", message="m")


def test_protects_confident_errors_when_errors_are_rare():
    entries = [_e("INFO")] * 95 + [_e("ERROR")] * 4 + [_e("CRITICAL")]
    scores = np.array([0.1] * 95 + [0.95, 0.95, 0.5, 0.95, 0.97])
    mask = default_head_protected(entries, scores)
    assert mask.tolist() == [False] * 95 + [True, True, False, True, True]


def test_no_protection_when_errors_are_common():
    # BGL-like: a fifth of the log is ERROR+, so the model's veto stands.
    entries = [_e("INFO")] * 80 + [_e("ERROR")] * 20
    scores = np.full(100, 0.99)
    assert not default_head_protected(entries, scores).any()


def test_info_lines_are_never_protected():
    entries = [_e("INFO")] * 10
    scores = np.full(10, DEFAULT_HEAD_PROTECT_SCORE + 0.05)
    assert not default_head_protected(entries, scores).any()


def test_empty_input():
    assert default_head_protected([], []).shape == (0,)


def _app_log(tmp_path):
    lines = [
        f"2026-01-01 10:00:{i % 60:02d} INFO api request {i} served in 12ms" for i in range(200)
    ]
    lines.append("2026-01-01 10:04:00 ERROR api database connection pool exhausted")
    p = tmp_path / "app.log"
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(p)


def test_default_model_path_reports_the_crash(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    log = _app_log(tmp_path)
    r = CliRunner().invoke(cli.app, ["analyze", log, "--no-learn", "--format", "json"])
    assert r.exit_code == 0, r.output
    data = json.loads(r.output[r.output.index("{") :])
    templates = [a["template"] for a in data["anomalies"]]
    assert any("connection pool exhausted" in t for t in templates), templates


# --- bundled model only in its domain; INFO filter keeps detector findings ---- #
import pathlib  # noqa: E402

import pytest  # noqa: E402

from loglens.application.api import (  # noqa: E402
    AnalysisResult,
    apply_supervised_head,
    default_head_applies,
)

_ROOT = pathlib.Path(__file__).resolve().parents[1]


def test_default_head_applies_only_to_hpc():
    assert default_head_applies("HPC")
    assert default_head_applies("hpc")
    for fmt in ("GENERIC", "JSON", "SYSLOG", "PLAINTEXT", "", None):
        assert not default_head_applies(fmt)


def test_apply_default_head_leaves_other_formats_alone(tmp_path):
    # The bundled model must not even be loaded off-domain: a bogus path proves it.
    res = AnalysisResult(
        anomalies=["sentinel"], entries=[_e("INFO")], detection=None, format="GENERIC"
    )
    out = apply_supervised_head(res, str(tmp_path / "missing.pkl"), is_default=True)
    assert out is res


def _info(msg: str, **scores: float) -> LogEntry:
    e = LogEntry(level="INFO", service="db", message=msg)
    e.metadata["scores"] = scores
    return e


def test_info_filter_keeps_specific_detector_findings():
    keep = cli._keep_info_anomaly
    assert keep(_info("reconnecting to primary", B=0.85))  # rate burst
    assert keep(_info("payload size 9999999", P=0.9))  # parameter outlier
    assert keep(_info("block served", S=0.75))  # session/sequence
    assert keep(_info("request timeout on upstream"))  # keyword rule still works
    assert not keep(_info("user logged in", N=0.95, B=0.2))  # novelty alone: dropped
    assert keep(LogEntry(level="ERROR", message="anything"))  # non-INFO untouched


@pytest.mark.parametrize("name", ["rate_burst.log", "hdfs_sessions.log", "error_burst.log"])
def test_analyze_default_path_finds_labelled_lines(name, tmp_path, monkeypatch):
    """`analyze` with no flags must find what bench-suite finds (re-run F-01)."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("LOGLENS_DAEMON", "0")
    labels = json.loads((_ROOT / "testlogs" / "labels.json").read_text())
    truth = set(labels[name]["anomaly_lines"])
    log = str(_ROOT / "testlogs" / name)
    r = CliRunner().invoke(cli.app, ["analyze", log, "--no-learn", "--format", "json"])
    assert r.exit_code == 0, r.output
    data = json.loads(r.output[r.output.index("{") :])
    got = {ln for a in data["anomalies"] for ln in a["line_numbers"]}
    # Whether the block that stops 60% into the file was cut short or was just not done yet
    # cannot be told; every other labelled line must be found, and nothing else.
    assert got <= truth and len(truth - got) <= (3 if name == "hdfs_sessions.log" else 0)
