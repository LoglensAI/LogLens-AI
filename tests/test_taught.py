"""Learning without labels: what is usual in a log, and what a person says about it."""

from __future__ import annotations

import random
import subprocess
import sys
from datetime import datetime, timedelta, timezone

import pytest
from typer.testing import CliRunner

from loglens import _vault
from loglens.application import teaching
from loglens.application.baseline_store import update_baseline, usual_in
from loglens.detection.detector import USUAL_STEP
from loglens.detection.kinds import Kinds
from loglens.detection.run import RunConfig, run
from loglens.detection.taught import FINE, PROBLEM, Answer, Known, Taught, template_of
from loglens.domain.errors import LogLensError
from loglens.domain.models import LogEntry
from loglens.interface import cli


@pytest.fixture(autouse=True)
def _home(tmp_path, monkeypatch):
    monkeypatch.setenv("LOGLENS_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("LOGLENS_RESULTS_DIR", str(tmp_path / "results"))
    monkeypatch.setenv("LOGLENS_DAEMON", "0")
    teaching._seen = (-1e9, None, Taught())


def _log(day: float = 0, extra: list[tuple[str, str]] | None = None) -> list[LogEntry]:
    rnd, start = random.Random(int(day * 10)), datetime(2026, 12, 1, tzinfo=timezone.utc)
    out = []
    for i in range(600):
        when = (start + timedelta(days=day, seconds=i)).isoformat()
        out.append(LogEntry(when, "INFO", "api", f"GET /cart/{rnd.randrange(999)} done"))
        if i % 60 == 7:
            out.append(LogEntry(when, "WARN", "api", f"cache entry {i} is older than usual, reading it again"))  # fmt: skip
        if i == 309:
            out.append(LogEntry(when, "ERROR", "api", "session file /tmp/a7 not found, made a new one"))  # fmt: skip
    for level, message in extra or []:
        out.append(LogEntry((start + timedelta(days=day, seconds=601)).isoformat(), level, "api", message))  # fmt: skip
    return out


def _flagged(entries: list[LogEntry], known: Known | None, mode: str = "fast") -> set[str]:
    found = run(entries, RunConfig(mode=mode), known=known)
    return {template_of(e.message) for e, f in zip(entries, found.flagged, strict=True) if f}


MISSING = "session file /tmp/a7 not found, made a new one"


@pytest.mark.parametrize("mode", ["fast", "turbo"])
def test_one_answer_counts_for_the_whole_kind(mode: str) -> None:
    kind = template_of(MISSING)
    assert kind in _flagged(_log(), None, mode)
    fine = Known(Taught([Answer(kind, False)]))
    assert kind not in _flagged(_log(), fine, mode)
    quiet = "GET /cart/<num> done"
    bad = Known(Taught([Answer(template_of("GET /cart/5 done"), True)]))
    assert any("cart" in t for t in _flagged(_log(), bad, mode)), quiet


def test_an_answer_counts_for_variants_but_never_hides_something_worse() -> None:
    taught = Taught([Answer(template_of("error loading module alpha of the shop from the cache"), False)])  # fmt: skip
    assert (
        taught.says(template_of("error loading module omega of the shop from the cache")) is False
    )
    assert taught.says(template_of("error loading module alpha of the shop: no space left on device")) is None  # fmt: skip
    assert taught.says(template_of("payment was refused by the bank")) is None


def test_the_newest_answer_and_the_one_for_this_program_win() -> None:
    kind = template_of(MISSING)
    taught = Taught([Answer(kind, True, when=1), Answer(kind, False, when=2), Answer(kind, True, app="pay", when=0)])  # fmt: skip
    assert taught.says(kind, "web") is False
    assert taught.says(kind, "pay") is True


def test_usual_needs_many_parts_of_the_log_over_hours() -> None:
    baseline = None
    for part in range(5):
        entries = _log(part)
        baseline = update_baseline(baseline, entries, [False] * len(entries))
        if part < 3:
            assert usual_in(baseline) == {}
    usual = usual_in(baseline)
    assert any("cache entry" in k for k in usual)
    known = Known(Taught(), usual=usual)
    entries = _log(9)
    run(entries, RunConfig(), known=known)
    scores = [e.anomaly_score for e in entries if "cache entry" in e.message]
    assert max(scores) <= USUAL_STEP


def test_the_same_log_again_teaches_nothing() -> None:
    baseline, entries = None, _log()
    for _ in range(12):
        baseline = update_baseline(baseline, entries, [False] * len(entries))
    assert usual_in(baseline) == {}


@pytest.mark.parametrize(
    ("level", "message"),
    [
        ("CRITICAL", "store seven is gone, stopping"),
        ("ERROR", "write failed: no space left on device"),
        ("ERROR", "payment failed: connection refused by the bank"),
        ("ERROR", "kernel panic - not syncing"),
    ],
)
def test_what_reads_like_a_failure_never_becomes_usual(level: str, message: str) -> None:
    baseline = None
    for part in range(8):
        entries = _log(part, [(level, message)])
        baseline = update_baseline(baseline, entries, [False] * len(entries))
    assert not any(message[:9].lower() in k.lower() for k in usual_in(baseline))


def test_answers_are_kept_encrypted_and_can_be_taken_back() -> None:
    teaching.answer(MISSING, bad=False)
    teaching.answer("the queue is growing without an end", bad=True, app="pay")
    blob = teaching.path().read_bytes()
    assert b"session" not in blob and b"queue" not in blob
    assert teaching.load().says(template_of(MISSING)) is False
    assert teaching.forget(1).bad is False
    assert teaching.load().says(template_of(MISSING)) is None
    with pytest.raises(LogLensError):
        teaching.forget(7)
    with pytest.raises(LogLensError):
        teaching.answer("123 456", bad=True)


def test_a_secret_in_a_message_is_not_kept() -> None:
    said = teaching.answer("login with password=hunter2secret was refused by the server", bad=True)
    assert "hunter2" not in said.sample


def test_questions_are_about_what_was_reported() -> None:
    log = _log()
    teaching.note([e for e in log if e.level == "ERROR"], times=[6])
    teaching.note([LogEntry("", "WARN", "api", "a rare thing happened to the import job")])
    questions = teaching.open_questions()
    assert [q["count"] for q in questions] == [6, 1]
    teaching.answer(MISSING, bad=False)
    assert len(teaching.open_questions()) == 1


def test_many_programs_can_note_and_answer_at_once() -> None:
    code = (
        "import sys; from loglens.application import teaching as t; from loglens.domain.models import LogEntry\n"
        "for i in range(8):\n"
        "    t.answer(f'program {chr(97+int(sys.argv[1]))}{chr(97+i)}x had a strange day', True)\n"
        "    t.note([LogEntry('', 'WARN', 'a', f'odd {chr(97+int(sys.argv[1]))}{chr(97+i)}q thing seen')])\n"
    )
    running = [subprocess.Popen([sys.executable, "-c", code, str(n)]) for n in range(4)]
    assert [p.wait(120) for p in running] == [0] * 4
    assert len(teaching.load()) == 32


def test_the_command(tmp_path) -> None:
    cli_run = CliRunner().invoke
    log = tmp_path / "a.log"
    log.write_text("".join(f"{e.timestamp[:19]}Z {e.level} [api] {e.message}\n" for e in _log()))
    first = cli_run(cli.app, ["analyze", str(log)])
    assert first.exit_code == 0 and "session file" in first.output
    asked = cli_run(cli.app, ["teach"])
    assert asked.exit_code == 0 and "session file" in asked.output
    said = cli_run(cli.app, ["teach", "session file", "--fine"])
    assert said.exit_code == 0 and "Remembered" in said.output
    again = cli_run(cli.app, ["analyze", str(log)])
    assert again.exit_code == 0 and "made a new one" not in again.output
    assert "session file" in cli_run(cli.app, ["teach", "--list"]).output
    assert "Forgotten" in cli_run(cli.app, ["teach", "--forget", "1"]).output
    assert "made a new one" in cli_run(cli.app, ["analyze", str(log), "--no-learn"]).output
    for wrong in (["--fine"], ["x y z", "--fine", "--problem"], ["a b c"], ["--forget", "9"]):
        assert cli_run(cli.app, ["teach", *wrong]).exit_code != 0


def test_kinds_without_anything_learned() -> None:
    assert Kinds.learn({}).like("anything at all here") is None


def test_reasons_are_known_words() -> None:
    assert "you said" in FINE and "you said" in PROBLEM


def test_answers_count_for_a_file_that_is_analysed_in_slices(tmp_path) -> None:
    from loglens.application.parallel_scan import parallel_analyze_file

    log = tmp_path / "a.log"
    log.write_text("".join(f"{e.timestamp[:19]}Z {e.level} [api] {e.message}\n" for e in _log()))
    kind = template_of(MISSING)

    def found(*answers: Answer) -> bool:
        r = parallel_analyze_file(str(log), workers=1, slice_lines=200, answers=answers)
        return any(f["template"] == kind for f in r["families"])

    assert found()
    assert not found(Answer(kind, False))


def test_the_answers_survive_a_new_key_and_are_deleted_with_the_rest() -> None:
    from loglens.application import stored_data

    teaching.answer(MISSING, bad=False)
    assert "taught" in {s.name for s in stored_data.stored() if s.encrypted}
    before = teaching.path().read_bytes()
    _vault.rotate_own_key()
    done, problems = stored_data.encrypt_again()
    assert done >= 1 and not problems
    assert teaching.path().read_bytes() != before
    assert teaching.load().says(template_of(MISSING)) is False
    stored_data.purge(0)
    assert not teaching.path().exists() and len(teaching.load()) == 0
