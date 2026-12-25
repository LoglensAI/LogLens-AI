"""What a person sees: few problems, each once, in plain words, and nothing that is not needed."""

import io
import json
import re

from rich.console import Console
from typer.testing import CliRunner

from loglens.application.problems import SESSION, Problem, in_order, merge, remember
from loglens.domain.wording import plain
from loglens.interface import report
from loglens.interface.cli import app


def seen(*problems: Problem, **more) -> str:
    out = io.StringIO()
    report.show(Console(file=out, width=120, highlight=False), list(problems), lines=100, **more)
    return out.getvalue()


def test_messages_that_differ_in_a_name_are_one_problem():
    users = "root admin oracle ftp guest".split()
    logins = [
        Problem("ERROR", f"Failed password for invalid user {u} from 10.0.0.1 port 22 ssh2", 2, "sshd")
        for u in users
    ]  # fmt: skip
    other = Problem("ERROR", "disk is full", 1, "sshd")
    found = merge([*logins, other])
    assert len(found) == 2
    assert (found[0].count, found[0].variants) == (10, 5)
    assert "5 variants" in seen(*found)


def test_short_messages_are_not_joined():
    assert len(merge([Problem("ERROR", "db failed"), Problem("ERROR", "cache failed")])) == 2


def test_the_worst_comes_first_and_new_ones_before_old():
    a, b, c = (
        Problem("WARN", "w", score=1.0),
        Problem("ERROR", "e", score=0.8),
        Problem("FATAL", "f"),
    )
    d = Problem("ERROR", "n", score=0.1, new=True)
    assert [p.text for p in in_order([a, b, Problem(SESSION, "s", score=0.7), c, d])] == ["f", "n", "e", "w", "s"]  # fmt: skip
    assert [p.text for p in in_order([a, b, c, d])] == ["f", "n", "e", "w"]


def test_new_since_the_last_run():
    first, again, fresh = Problem("ERROR", "a"), Problem("ERROR", "a"), Problem("ERROR", "b")
    known = remember([first], None, 1.0)
    assert not first.new
    remember([again, fresh], known, 2.0)
    assert (again.new, fresh.new) == (False, True)
    text = seen(again, fresh)
    assert "1 new since the last run" in text and text.count("NEW") == 1


def test_reasons_in_plain_words():
    assert plain(["severity ERROR", "failure keyword in severe entry", "unclustered (x)"]) == []
    assert plain(["rate burst (> 4x baseline in 60s window)"]) == ["comes in bursts"]
    assert plain(["trained model: 97%", "globally rare (0.1% of file)"]) == [
        "your model is 97% sure"
    ]
    assert plain(["something new to say"]) == ["something new to say"]


def test_a_line_cannot_control_the_screen():
    text = seen(Problem("ERROR", "bad \x1b[2J\x1b]0;title\x07 [red]x[/red] \u202e", 1, "a"))
    assert "\x1b" not in text and "\u202e" not in text and "[red]x[/red]" in text


def test_time_and_level_are_not_said_twice():
    for line in (
        "2026-01-02T03:04:05.123Z ERROR: disk is full", "Jan  2 03:04:05 disk is full", "ERROR disk is full",
        "1117838570 2005.06.03 R02-M1 2005-06-03-15.42.50.675872 R02-M1 RAS KERNEL FATAL disk is full",
    ):  # fmt: skip
        assert report.essence(line).endswith("disk is full") and "ERROR" not in report.essence(line)
    assert report.essence("ERROR x") == "ERROR x"


def test_analyze_says_little_and_verbose_says_more(tmp_path, monkeypatch):
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "s"))
    monkeypatch.setenv("LOGLENS_DAEMON", "0")
    log = tmp_path / "a.log"
    log.write_text(
        "".join(f"2026-01-01 10:00:{i % 60:02d} INFO web request {i} ok\n" for i in range(200))
        + "2026-01-01 10:05:00 ERROR db connection refused\n"
    )
    run = lambda *a: CliRunner().invoke(app, ["analyze", str(log), *a]).output  # noqa: E731
    out = run()
    assert out.split("\n")[1] == "1 problem in 201 lines"
    assert "LogLens" not in out and "TF-IDF" not in out and len(out.splitlines()) < 8
    assert "Unique templates" in run("--verbose")
    assert json.loads(run("--format", "json"))["lines_parsed"] == 201
    log.write_text("2026-01-01 10:00:00 INFO web fine\n" * 50)
    assert "Nothing unusual" in run()


def test_mistakes_are_answered_in_one_sentence(tmp_path):
    import os
    import subprocess
    import sys

    from tests.test_sdk import _shell_answers

    env = {**os.environ, "LOGLENS_DAEMON": "0", "HOME": str(tmp_path / "home"), "COLUMNS": "200"}
    for args, answer in (
        (["debug"], "No failed command recorded"),
        (["analyze", "http://127.0.0.1:9/x"], "The address cannot be reached"),
        (["watch", "no_such_command_x"], "exited with code"),
        (["benchmark", "nope.log"], "There is no file nope.log."),
        (["agent", "start", "--bogus"], "No such option: --bogus"),
        (["analyze", "a.log", "--limit", "0"], "--limit"),
    ):
        if args[0] == "watch" and not _shell_answers():
            continue
        command = [sys.executable, "-m", "loglens.interface.cli", *args]
        done = subprocess.run(command, cwd=tmp_path, env=env, capture_output=True, text=True)
        said = re.sub(r"\x1b\[[\d;]*m", "", done.stdout + done.stderr)  # GitHub has colours
        assert done.returncode and answer in said and "unexpected" not in said, said


def test_what_is_always_there_comes_last_in_its_level():
    always = Problem("ERROR", "always", 900, reasons=["chronic pattern (900x)"], score=1.0)
    now = Problem("ERROR", "now", 2, reasons=["chronic pattern (9x)", "rate burst (> 4x)"])
    assert [p.text for p in in_order([always, now])] == ["now", "always"]


def test_many_machines_with_one_crash_are_a_few_problems(tmp_path, monkeypatch):
    """The state that a machine prints when it crashes belongs to the crash."""
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "s"))
    monkeypatch.setenv("LOGLENS_DAEMON", "0")
    line = "- 11178{0:05d} 2005.06.03 {1} 2005-06-03-15.{2:02d}.{3:02d}.000001 {1} RAS KERNEL {4}\n"
    rows = [
        line.format(i, f"R{i % 9}", i // 60 % 60, i % 60, "INFO all is fine") for i in range(1500)
    ]
    registers = ["data tlb error......0", "wait state enable....0", "general purpose registers:"]
    registers += [
        f"{r} register: 0x0000{i}" for i, r in enumerate("machine core stack link count".split())
    ]
    for i in range(20):
        for k, text in enumerate(["rts panic! - stopping execution", *registers]):
            rows.append(line.format(1500 + k, f"R{i}", 25, k, f"FATAL {text}"))
    log = tmp_path / "bgl.log"
    log.write_text("".join(rows))
    for mode in ([], ["--turbo"]):
        out = CliRunner().invoke(app, ["analyze", str(log), "--no-learn", *mode]).output
        assert out.split("\n")[1].startswith("1 problem in"), out
        assert "rts panic" in out
        assert mode or "on 20 machines" in out


def test_letters_that_the_output_does_not_know(tmp_path):
    """On Windows the output to a file takes only some letters. That once ended the program."""
    import os
    import subprocess
    import sys

    log = tmp_path / "a.log"
    log.write_text("2026-01-01 10:00:00 INFO web fine\n" * 50 + "2026-01-01 10:00:01 ERROR db 失敗 failed\n", encoding="utf-8")  # fmt: skip
    env = {**os.environ, "PYTHONIOENCODING": "cp1252", "LOGLENS_DAEMON": "0", "LOGLENS_STATE_DIR": str(tmp_path)}  # fmt: skip
    for more in ([], ["-v"], ["--explain"]):
        command = [sys.executable, "-m", "loglens", "analyze", str(log), "--no-learn", *more]
        done = subprocess.run(command, env=env, capture_output=True)
        assert done.returncode == 0 and b"?? failed" in done.stdout, done


def test_the_ids_of_a_request_do_not_stand_before_what_happened():
    from loglens.interface.report import essence

    ids = "TraceID: 8b51e36eaee3265bec099d0c5c63fd37, SpanID: 69f0ab5eab6ab97b "
    assert essence(ids + "Could not charge the card") == "Could not charge the card"
    assert essence("trace_id=8b51e36eaee3265b ok") == "trace_id=8b51e36eaee3265b ok"
    assert essence("request id missing in the header") == "request id missing in the header"
