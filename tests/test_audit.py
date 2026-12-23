"""The audit log shows every change to it."""

import json

import pytest
from typer.testing import CliRunner

from loglens.application import audit
from loglens.interface.cli import app


@pytest.fixture(autouse=True)
def log(tmp_path, monkeypatch):
    path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("LOGLENS_AUDIT_FILE", str(path))
    monkeypatch.delenv("LOGLENS_AUDIT_KEY", raising=False)
    for i in range(5):
        audit.record("step", f"target {i}", "ok", number=i)
    return path


def test_whole_chain():
    result = audit.verify()
    assert (result.lines, result.broken_at) == (5, 0)
    assert CliRunner().invoke(app, ["audit"]).exit_code == 0


@pytest.mark.parametrize(
    ("change", "line"),
    [
        (lambda x: x[:2] + x[3:], 3),  # one removed
        (lambda x: [x[0], x[2], x[1], *x[3:]], 2),  # two swapped
        (lambda x: [*x[:3], x[3].replace('"ok"', '"no"'), x[4]], 4),  # one edited
        (lambda x: [*x[:4], "not json"], 5),
    ],
)
def test_changes_are_found(log, change, line):
    log.write_text("\n".join(change(log.read_text().splitlines())) + "\n")
    assert audit.verify().broken_at == line
    assert CliRunner().invoke(app, ["audit"]).exit_code == 1


def test_a_cut_end_is_found_with_a_noted_hash(log):
    noted = audit.verify().last_hash
    log.write_text("\n".join(log.read_text().splitlines()[:3]) + "\n")
    assert audit.verify().broken_at == 0  # the rest is a valid chain
    assert audit.verify(noted).broken_at == 3


def test_a_rebuilt_chain_is_found_when_signed(log, monkeypatch, tmp_path):
    monkeypatch.setenv("LOGLENS_AUDIT_FILE", str(tmp_path / "signed.jsonl"))
    monkeypatch.setenv("LOGLENS_AUDIT_KEY", "right")
    audit.record("step", "a")
    assert audit.verify().broken_at == 0
    monkeypatch.setenv("LOGLENS_AUDIT_KEY", "wrong")
    assert audit.verify().broken_at == 1


def test_secrets_are_masked(log):
    audit.record("run", "deploy --password=hunter22222", "ok", command="token=abcd1234efgh")
    last = json.loads(log.read_text().splitlines()[-1])
    assert "hunter22222" not in str(last)
    assert "abcd1234efgh" not in str(last)


def test_parallel_writers_keep_the_chain():
    from concurrent.futures import ThreadPoolExecutor

    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda i: audit.record("many", str(i)), range(40)))
    result = audit.verify()
    assert (result.lines, result.broken_at) == (45, 0)
