"""Fewer false alarms: what is told, and what never may be left out because of it."""

from __future__ import annotations

import pytest
from typer.testing import CliRunner

from loglens.application.problems import Problem, by_family
from loglens.detection.run import RunConfig, run
from loglens.domain.models import LogEntry
from loglens.domain.scoring import has_failure, only_counts
from loglens.interface import cli


def _at(second: int, level: str, message: str) -> LogEntry:
    when = f"2026-12-{20 + second // 86_400}T{second // 3600 % 24:02d}:{second // 60 % 60:02d}:{second % 60:02d}Z"
    return LogEntry(when, level, "api", message, raw=f"{when} {level} [api] {message}")


def _told(log: list[LogEntry], mode: str = "fast") -> list[str]:
    done = run(log, RunConfig(mode=mode))
    return [e.message for e, f in zip(log, done.flagged, strict=True) if f]


@pytest.mark.parametrize(
    ("message", "counts"),
    [
        ("last message repeated 3 times", True),
        ("lnet_send() previously skipped 12 similar messages", True),
        ("Suppressed 1234 messages from /system.slice/x", True),
        ("net_ratelimit: 45 callbacks suppressed", True),
        ("message repeated 5 times: [ Failed password for root ]", False),
        ("login failed, repeated tries", False),
        ("3 messages lost", False),
    ],
)
def test_a_line_that_only_counts_others(message: str, counts: bool) -> None:
    assert only_counts(message) is counts


@pytest.mark.parametrize("mode", ["fast", "turbo"])
def test_the_count_is_not_told_but_what_happened_is(mode: str) -> None:
    log = [_at(i * 9, "INFO", f"order {i} paid") for i in range(900)]
    log[500] = _at(4500, "ERROR", "cannot reach the bank: connection refused")
    log[501] = _at(4501, "ERROR", "last message repeated 14 times")
    assert _told(log, mode) == ["cannot reach the bank: connection refused"]


def test_a_dozen_logins_in_a_minute_are_no_news_and_a_storm_is() -> None:
    log = [_at(60 * i, "INFO", f"session opened for user u{i}") for i in range(200)]
    few = [_at(6000 + 4 * i, "INFO", f"session opened for user v{i}") for i in range(12)]
    many = [_at(6000 + i // 3, "INFO", f"session opened for user w{i}") for i in range(120)]
    by_time = lambda rows: sorted(rows, key=lambda e: e.timestamp)  # noqa: E731
    assert not _told(by_time(log + few))
    assert len(_told(by_time(log + many))) > 100


def test_an_error_of_a_few_outages_is_not_called_routine() -> None:
    log = [_at(i, "INFO", f"order {i} paid in {i % 7} ms") for i in range(20_000)]
    for begin in (500, 19_000):
        for i in range(100):
            log[begin + i] = _at(begin + i, "ERROR", f"request {i} failed: no answer of the bank")
    assert len(_told(log)) >= 200


def test_one_part_of_a_program_is_one_problem_in_the_list(tmp_path) -> None:
    rows = [f"2026-12-20T10:{i // 60 % 60:02d}:{i % 60:02d}Z INFO [api] order {i} paid" for i in range(900)]  # fmt: skip
    for i, text in enumerate((
        "fans: ERROR no reading from fan 7", "fans: failed to open bus 4 for polling",
        "fans: invalid checksum in block 2 of the chip", "fans: timeout while waiting for register 9",
        "fans: cannot store: no space left on device",
    )):  # fmt: skip
        rows[100 + 150 * i] = f"2026-12-20T10:{(100 + 150 * i) // 60:02d}:01Z ERROR [api] {text}"
    log = tmp_path / "a.log"
    log.write_text("\n".join(rows) + "\n")
    short = CliRunner().invoke(cli.app, ["analyze", str(log), "--no-learn"]).output
    assert "2 problems" in short and "and 3 more messages from fans, 3 lines" in short
    assert "no space left" in short  # needs a hand, so it has its own place
    every = CliRunner().invoke(cli.app, ["analyze", str(log), "--no-learn", "-v"]).output
    assert "5 problems" in every and "invalid checksum" in every


def test_what_is_new_or_fatal_never_goes_behind_another() -> None:
    kind = lambda i, **k: Problem("ERROR", f"fans: trouble number {'abcdef'[i] * 5} seen", service="api", **k)  # noqa: E731, E501  # fmt: skip
    rows = [kind(i) for i in range(4)]
    rows += [kind(4, new=True), Problem("FATAL", "fans: all of them stand still", service="api")]
    out = by_family(rows)
    assert len(out) == 3 and len(out[0].relatives) == 3 and out[0].family == "fans:"


@pytest.mark.parametrize(
    ("message", "failure"),
    [
        ("Shutting down: Master", False),
        ("shutting down gracefully", False),
        ("server shut down", False),
        ("shutting down due to a lost lease", True),
        ("database system was not properly shut down", True),
        ("the site is down", True),
        ("link went down", True),
    ],
)
def test_the_end_of_a_program_is_not_always_a_failure(message: str, failure: bool) -> None:
    assert has_failure(message) is failure
