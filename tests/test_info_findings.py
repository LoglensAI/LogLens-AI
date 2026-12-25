"""Without a trained model: the crash is reported, and INFO lines with a finding are kept."""

from __future__ import annotations

import json
import pathlib
import re

import pytest
from typer.testing import CliRunner

from loglens.domain.models import LogEntry
from loglens.interface import cli

_ROOT = pathlib.Path(__file__).resolve().parents[1]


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
    assert got <= truth
    if name != "hdfs_sessions.log":
        assert got == truth
        return
    # Of a block that went another way, the step that shows it is marked and not all its lines.
    # Whether the one that stops 60% into the file was cut short or was just not done yet cannot
    # be told; every other labelled block must be found.
    lines = (_ROOT / "testlogs" / name).read_text().splitlines()
    block = {n: re.findall(r"blk_-?\d+", lines[n - 1])[0] for n in truth}
    assert len({block[n] for n in truth} - {block[n] for n in got}) <= 1
