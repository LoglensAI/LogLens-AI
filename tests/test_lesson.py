"""`loglens teach`: one key per answer, and what every answer really changes."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request

import pytest
from typer.testing import CliRunner

from loglens.application import teaching
from loglens.application.lesson import FAMILY, FINE, RIGHT, SKIP, Lesson, check, rows_in
from loglens.detection.run import run
from loglens.detection.taught import Answer, Known, Taught, family_of
from loglens.domain.models import LogEntry
from loglens.interface import cli, teach_cmd, teach_page, ui

SENSORS = (
    "sensors: ERROR no reading from fan {}",
    "sensors: failed to open bus {} for polling",
    "sensors: invalid checksum in block {} of the chip",
    "sensors: timeout while waiting for register {}",
)


def _entry(i: int, level: str, message: str) -> LogEntry:
    when = f"2026-12-20T{i // 3600 % 24:02d}:{i // 60 % 60:02d}:{i % 60:02d}Z"
    return LogEntry(when, level, "api", message, raw=f"{when} {level} [api] {message}")


def _log() -> list[LogEntry]:
    out = []
    for i in range(2000):
        out.append(_entry(3 * i, "INFO", f"order {i} was paid in {20 + i % 7} ms"))
        if i % 160 == 40:
            out.append(_entry(3 * i + 1, "ERROR", SENSORS[i // 160 % 4].format(i % 9)))
        if i in (700, 1500):
            out.append(_entry(3 * i + 2, "ERROR", f"card of customer {i} was declined twice"))
    return out


def _file(tmp_path):
    log = tmp_path / "shop.log"
    log.write_text("".join(f"{e.raw}\n" for e in _log()))
    return log


@pytest.mark.parametrize(
    ("template", "family"),
    [
        ("pan_ips: error -- no sensor", "pan_ips:"),
        ("thh(<num>): out of entries", "thh(<num>):"),
        ("[scheduler] lost its lock", "[scheduler]"),
        ("warning: timer_event: service is away", "warning: timer_event:"),
        ("error: connection refused", ""),
        ("traceid: <id> spanid: <id> card refused", ""),
        ("user: <id> has no rights", ""),
        ("connection to db:5432 refused", ""),
        ("no colon here", ""),
    ],
)
def test_who_speaks(template: str, family: str) -> None:
    assert family_of(template) == family


def test_an_answer_for_a_family() -> None:
    taught = Taught([Answer("sensors: error no reading from fan <num>", False, family="sensors:")])
    assert taught.says("sensors: something it never said") is False
    assert taught.says("sensors: no space left on device") is None  # nobody has seen this one
    assert taught.says("brakes: something it never said") is None
    newer = Answer("sensors: x", True, family="sensors:", when=9e12)
    assert Taught([*taught.answers, newer]).says("sensors: something it never said") is True


def test_the_effect_that_is_shown_is_the_effect() -> None:
    log = _log()
    lesson = Lesson(rows_in(log))
    assert lesson.start > 8
    q = lesson.next()
    assert q is not None and q.family == "sensors:" and q.relatives == 3
    less = lesson.answer(q, FAMILY)
    assert less > 0 and lesson.told == lesson.start - less
    q = lesson.next()
    assert q is not None and "declined" in q.sample and not q.family
    assert lesson.answer(q, RIGHT) == 0
    assert lesson.next() is None
    effect = check(log, Taught(), lesson.taught)
    assert (effect.before, effect.now) == (lesson.start, lesson.told) == (lesson.start, 2)
    told = run(log, known=Known(lesson.taught))
    assert {e.message[:4] for e, f in zip(log, told.flagged, strict=True) if f} == {"card"}


def test_what_was_silenced_is_counted() -> None:
    log = _log()
    known = Known(Taught([Answer("sensors: x y z", False, family="sensors:")]))
    run(log, known=known)
    assert sum(known.hushed.values()) == sum(e.message.startswith("sensors") for e in log)


def test_undo_and_skip() -> None:
    lesson = Lesson(rows_in(_log()))
    assert lesson.undo() is None
    first = lesson.next()
    lesson.answer(first, FAMILY)
    assert len(teaching.load()) == 2
    assert lesson.undo() == first and len(teaching.load()) == 0
    assert lesson.next() == first and lesson.told == lesson.start
    lesson.answer(first, SKIP)
    assert lesson.next().template != first.template and lesson.answered == 0
    lesson.undo()
    assert lesson.next() == first


def test_one_key_per_answer(tmp_path, monkeypatch, capsys) -> None:
    log = _file(tmp_path)
    monkeypatch.setattr(teach_cmd.sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(teach_cmd.sys.stdout, "isatty", lambda: True, raising=False)
    keys = iter("xauay")  # x is no answer; u takes the first back
    monkeypatch.setattr(teach_cmd, "_key", lambda: next(keys))
    teach_cmd._lesson(log, "", 10, False)
    out = capsys.readouterr().out
    assert "Taken back" in out and "Remembered 2 answers" in out and "looked at again" in out
    assert "2 lines told" in out
    again = CliRunner().invoke(cli.app, ["analyze", str(log)])
    assert "declined" in again.output and "sensors" not in again.output
    assert "Quiet because you said it is fine" in again.output
    turbo = CliRunner().invoke(cli.app, ["analyze", str(log), "--turbo"])
    assert "Quiet because you said it is fine" in turbo.output


def test_after_an_analysis_no_file_is_needed(tmp_path, monkeypatch, capsys) -> None:
    log = _file(tmp_path)
    assert CliRunner().invoke(cli.app, ["analyze", str(log)]).exit_code == 0
    assert teaching.last_log() == str(log)
    monkeypatch.setattr(teach_cmd.sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(teach_cmd.sys.stdout, "isatty", lambda: True, raising=False)
    keys = iter("aq")
    monkeypatch.setattr(teach_cmd, "_key", lambda: next(keys))
    teach_cmd._lesson(None, "", 10, False)
    out = capsys.readouterr().out
    assert "shop.log, looked at again" in out and "2 lines told" in out


def test_a_log_with_nothing_to_ask(tmp_path) -> None:
    log = tmp_path / "calm.log"
    log.write_text("".join(f"{e.raw}\n" for e in _log() if e.level == "INFO"))
    out = CliRunner().invoke(cli.app, ["teach", str(log)])
    assert out.exit_code == 0 and "Nothing to ask" in out.output
    assert CliRunner().invoke(cli.app, ["teach", str(tmp_path / "none.log")]).exit_code == 2


class _Browser:
    def __init__(self, address: str) -> None:
        self.address, self.steps = address, 0

    def post(self, what: str, **headers: str) -> dict:
        body = json.dumps({"what": what, "steps": self.steps}).encode()
        ask = urllib.request.Request(self.address, body, {"Content-Type": "application/json", **headers})  # fmt: skip
        with urllib.request.urlopen(ask, timeout=60) as answer:  # noqa: S310
            state = json.loads(answer.read())
        self.steps = state.get("steps", self.steps)
        return state


def test_in_the_browser(monkeypatch) -> None:
    log = _log()
    lesson, there, address = Lesson(rows_in(log)), threading.Event(), []
    monkeypatch.setattr(teach_page.webbrowser, "open", lambda a: (address.append(a), there.set()))
    monkeypatch.setattr(ui.out, "print", lambda *a, **k: None)
    result: list[dict] = []
    checked = {"answers": 2, "before": 14, "now": 2}
    waits = threading.Thread(target=lambda: result.append(teach_page.serve(lesson, "shop.log", lambda: checked)))  # fmt: skip
    waits.start()
    assert there.wait(20)
    page = _Browser(address[0])
    with urllib.request.urlopen(address[0], timeout=20) as answer:  # noqa: S310
        assert b"Is this a problem?" in answer.read()
        policy = answer.headers["Content-Security-Policy"]
        assert "default-src 'none'" in policy and "unsafe" not in policy
    root = address[0].rsplit("/", 1)[0]
    for wrong in (root + "/", root + "/nobody-knows"):
        with pytest.raises(urllib.error.HTTPError, match="404"):
            urllib.request.urlopen(wrong, timeout=20)  # noqa: S310
    for header in ({"Host": "evil.example"}, {"Content-Type": "text/plain"}):
        with pytest.raises(urllib.error.HTTPError, match="404"):
            page.post(FAMILY, **header)
    state = page.post("state")
    assert state["question"]["family"] == "sensors" and state["told"] == state["start"]
    state = page.post(FAMILY)
    assert state["fewer"] > 0 and state["told"] == 2
    page.steps = 0  # a second click on the first card changes nothing
    assert page.post(FINE)["answered"] == 1 and len(teaching.load()) == 2
    assert page.post("undo")["answered"] == 0
    page.post(FAMILY)
    assert page.post(RIGHT)["question"] is None
    assert page.post("done")["result"] == checked
    waits.join(20)
    assert result == [checked] and not waits.is_alive()
