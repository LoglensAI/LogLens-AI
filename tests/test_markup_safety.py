"""Log text must never be parsed as Rich markup.

A log line containing `[/bold]` crashed `analyze` (every mode), `explain` and
`watch` with a MarkupError, and `[red]...` restyled the report. Rich's
highlighter also took 36 s to print one 64 KiB token in `watch`.
"""

from __future__ import annotations

import sys
import time

import pytest
from typer.testing import CliRunner

from loglens.interface import cli

NASTY = [
    "kernel panic [/bold] in [red]module[/red]",
    "out of memory [link=file:///etc/passwd]click[/link]",
    "connection refused [/dim] [/]",
]


@pytest.fixture
def nasty_log(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("LOGLENS_DAEMON", "0")
    lines = [f"2024-01-01 00:00:{i:02d} INFO api request ok {i}" for i in range(40)]
    lines += [
        "2024-01-01 00:01:00 CRITICAL api " + NASTY[0],
        "2024-01-01 00:01:01 FATAL db[/] " + NASTY[1],
        "2024-01-01 00:01:02 ERROR [/yellow] " + NASTY[2],
        "2024-01-01 00:01:03 ERROR c:\\temp\\ disk failure at C:\\data\\",
    ]
    p = tmp_path / "nasty.log"
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(p)


def _has(output: str, text: str) -> bool:
    """`text` appears in `output`, ignoring Rich's line wrapping."""
    return "".join(text.split()) in "".join(output.split())


def test_esc_escapes_and_clips():
    assert cli._esc("[/bold]") == "\\[/bold]"
    assert cli._esc("x" * 10, 4) == "xxxx …[+6 chars]"
    assert cli._esc(None) == ""


@pytest.mark.parametrize(
    "extra",
    [[], ["--turbo"], ["--explain"], ["--max-exact-lines", "1"]],
    ids=["exact", "turbo", "explain", "scan"],
)
def test_analyze_prints_markup_like_lines_literally(nasty_log, extra):
    r = CliRunner().invoke(cli.app, ["analyze", nasty_log, "--no-learn", *extra])
    assert r.exit_code == 0, r.output
    assert "MarkupError" not in r.output
    assert _has(r.output, "[/bold]")


@pytest.mark.parametrize("extra", [[], ["--plain"]])
def test_explain_prints_markup_like_lines_literally(nasty_log, extra):
    r = CliRunner().invoke(cli.app, ["explain", nasty_log, *extra])
    assert r.exit_code == 0, r.output
    assert _has(r.output, NASTY[0])


posix_shell = pytest.mark.skipif(sys.platform == "win32", reason="POSIX shell quoting")


def _py_cat(path: str) -> str:
    return (
        f'"{sys.executable}" -c "import sys; sys.stdout.write(open(sys.argv[1]).read())" "{path}"'
    )


@posix_shell
def test_watch_prints_markup_like_lines_literally(nasty_log):
    r = CliRunner().invoke(cli.app, ["watch", _py_cat(nasty_log)])
    assert r.exit_code == 0, r.output
    assert _has(r.output, NASTY[0])


@posix_shell
def test_watch_huge_token_prints_quickly(tmp_path, monkeypatch):
    monkeypatch.setenv("LOGLENS_DAEMON", "0")
    p = tmp_path / "token.log"
    p.write_text("2024-01-01 00:00:00 ERROR api " + "x" * 70_000 + "\n", encoding="utf-8")
    t0 = time.monotonic()
    r = CliRunner().invoke(cli.app, ["watch", _py_cat(str(p))])
    assert r.exit_code == 0, r.output
    assert "x…" in "".join(r.output.split()) and len(r.output) < 2_000
    assert time.monotonic() - t0 < 20  # was ~36 s in Rich's highlighter
