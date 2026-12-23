"""Invalid enum / time option values are usage errors (exit 2), not silently ignored.

Stage 1 re-run finding F-03: 14 such flags exited 0 and ran with a default
instead (e.g. `watch --mode bogus` ran fast mode and printed "mode=bogus").
"""

from __future__ import annotations

import pathlib
import re

import pytest
import typer
from typer.testing import CliRunner

from loglens.interface import cli

LOG = str(pathlib.Path(__file__).resolve().parents[1] / "testlogs" / "point_fatal.log")
BGL = str(pathlib.Path(__file__).resolve().parents[1] / "benchmarks" / "BGL_2k.log")


@pytest.fixture(autouse=True)
def _isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("LOGLENS_DAEMON", "0")


@pytest.mark.parametrize(
    ("args", "flag"),
    [
        (["analyze", LOG, "--no-learn", "--provider", "bogus"], "--provider"),
        (["explain", LOG, "--last", "bogus"], "--last"),
        (["explain", LOG, "--last", "-5h"], "--last"),
        (["explain", LOG, "--last", "0h"], "--last"),
        (["explain", LOG, "--last", "90"], "--last"),
        (["explain", LOG, "--since", "bogus"], "--since"),
        (["explain", LOG, "--until", "2024-13-45"], "--until"),
        (["explain", LOG, "--since", "2024-01-02", "--until", "2024-01-01"], "--since"),
        (["explain", LOG, "--impact", "bogus"], "--impact"),
        (["explain", LOG, "--format", "bogus"], "--format"),
        (["benchmark", BGL, "--format", "bogus"], "--format"),
        (["train", BGL, "--format", "bogus", "--no-cv"], "--format"),
        (["bench", LOG, "--modes", "fast,bogus"], "--modes"),
        (["bench-suite", "--mode", "bogus"], "--mode"),
        (["bench-routineness", "--format", "bogus"], "--format"),
        (["watch", "echo hi", "--mode", "bogus"], "--mode"),
        (["watch", "echo hi", "--sensitivity", "bogus"], "--sensitivity"),
        (["analyze-multi", LOG, "--mode", "bogus"], "--mode"),
        (["analyze-multi", LOG, "--sensitivity", "bogus"], "--sensitivity"),
        (["analyze-multi", LOG, "--format", "bogus"], "--format"),
    ],
)
def test_invalid_value_is_a_usage_error(args, flag):
    r = CliRunner().invoke(cli.app, args)
    assert r.exit_code == 2, r.output
    # On GitHub, Typer colours its messages, with a colour code inside of the flag.
    assert flag in re.sub(r"\x1b\[[\d;]*m", "", r.output)


def test_choice_normalises_case():
    assert cli._choice(" FAST ", cli._MODE_CHOICES, "--mode") == "fast"
    assert cli._choice("", cli._IMPACT_CHOICES, "--impact", allow_empty=True) == ""
    with pytest.raises(typer.BadParameter):
        cli._choice("", cli._MODE_CHOICES, "--mode")


@pytest.mark.parametrize(
    ("value", "seconds"),
    [("24h", 86400), ("90m", 5400), ("2d", 172800), ("1h30m", 5400), ("5 hours", 18000)],
)
def test_last_accepts_documented_durations(value, seconds):
    assert cli._parse_last(value).total_seconds() == seconds


def test_since_accepts_a_bare_date():
    assert cli._parse_bound("2024-01-01", "--since").isoformat() == "2024-01-01T00:00:00"
    assert cli._parse_bound("", "--since") is None


def test_explain_date_only_since_applies_the_window():
    r = CliRunner().invoke(cli.app, ["explain", LOG, "--since", "2024-01-01", "--format", "json"])
    assert r.exit_code == 0, r.output
    assert "no parseable timestamps" not in r.output
