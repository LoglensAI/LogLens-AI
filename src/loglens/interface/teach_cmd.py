"""``loglens teach``: say once what is a problem and what is fine here."""

from __future__ import annotations

import asyncio
import sys
import time
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

import typer
from rich.markup import escape

from loglens.interface import ui
from loglens.interface.report import clean, essence, spoken

if TYPE_CHECKING:
    from loglens.application.lesson import Lesson, Question

ASK = 10
MOST_LINES = 300_000  # of a file: enough to know it, and read in a few seconds
_WIDE = 24  # of the bar


def _ago(when: float) -> str:
    days = (time.time() - when) / 86_400
    return "today" if days < 1 else f"{days:.0f} day{'s' if days >= 1.5 else ''} ago"


def _n(count: int, what: str) -> str:
    return f"{count:,} {what}{'' if count == 1 else 's'}"


def _show(row: dict[str, Any], number: int) -> None:
    times = f"{row['count']:,} times" if row["count"] > 1 else "once"
    of = f", {escape(row['app'])}" if row["app"] else ""
    ui.out.print(f"\n[bold]{number}[/bold]  {escape(row['level'])}{of}, {times}", highlight=False)
    ui.out.print(f"   {escape(essence(clean(row['sample'])))}", highlight=False, soft_wrap=True)


def teach(
    message: str = typer.Argument(
        "", metavar="[LOG or MESSAGE]",
        help="A log file to go through, or a message that was reported (or a part of it).",
    ),
    fine: bool = typer.Option(False, "--fine", help="The message is fine here. Do not report it."),
    problem: bool = typer.Option(False, "--problem", help="It is a problem. Always report it."),
    web: bool = typer.Option(False, "--web", help="Answer in the browser."),
    app: str = typer.Option("", "--app", help="Only for this program."),
    list_: bool = typer.Option(False, "--list", help="Show what LogLens was told."),
    forget: int = typer.Option(0, "--forget", help="Take back the answer with this number."),
    count: int = typer.Option(ASK, "--count", help="How many questions at most.", min=1, max=500),
) -> None:  # fmt: skip
    """Say what is a problem and what is fine here: one key per question.

    LogLens asks about what it reported, the answers that change most first, and shows after each
    one what it changed. An answer counts for all messages of that kind and for its variants, in
    analyze, watch, serve and agent, from the next few seconds on.

    Example: loglens teach app.log
    In the browser: loglens teach app.log --web
    Without questions: loglens teach "disk quota warning" --fine
    """
    from loglens.application import teaching

    if fine and problem:
        ui.stop("Choose one of --fine and --problem.", 2)
    if list_:
        return _list()
    if forget:
        gone = teaching.forget(forget)
        ui.out.print(f"Forgotten: {escape(gone.sample)}", highlight=False)
        return
    if fine or problem:
        if not message.strip():
            ui.stop('Which message? For example: loglens teach "disk quota" --fine', 2)
        _tell(message, problem, app)
        return
    log = Path(message) if message else None
    if log is not None and not log.is_file():
        ui.stop(f"There is no file {message}. If you mean a message, add --problem or --fine.", 2)
    _lesson(log, app, count, web)


def _tell(message: str, bad: bool, app: str) -> None:
    from loglens.application import teaching

    # A part of a message that was reported stands for the whole of it.
    part = message.strip().lower()
    known = [q for q in teaching.open_questions(1_000, app) if part in q["sample"].lower()]
    if len(known) > 1:
        exact = [q for q in known if q["sample"].strip().lower() == part]
        if not exact:
            for i, q in enumerate(known[:10], 1):
                _show(q, i)
            ui.stop(f"\n{len(known)} messages have this text. Say more of the one you mean.")
        known = exact
    if not known and len(part.split()) < 2:
        ui.stop("No message that was reported has this text. Give more than one word of it.")
    said = teaching.answer(known[0]["sample"] if known else message, bad, app, part=not known)
    what = "a problem: LogLens always reports it" if bad else "fine here: LogLens stays quiet about it"  # fmt: skip
    shown = escape(said.sample) if known else f"Every message with “{escape(said.sample)}” in it"
    ui.out.print(f"{shown}\n[green]Remembered[/green] as {what}.", highlight=False, soft_wrap=True)  # fmt: skip


def _list() -> None:
    from loglens.application import teaching

    answers = teaching.load().answers
    if not answers:
        ui.out.print("Nothing yet. Run [bold]loglens teach[/bold] after an analysis.")
        return
    for i, a in enumerate(answers, 1):
        if a.part:
            a = replace(a, sample=f"… {a.sample} …")
        of = f" ({escape(a.app)})" if a.app else ""
        what = f'everything from "{escape(spoken(a.family))}", such as {escape(a.sample)}' if a.family else escape(a.sample)  # fmt: skip
        ui.out.print(f"{i:3}  {'[red]problem[/red]' if a.bad else '[green]fine[/green]   '}{of}  {what}  [dim]{_ago(a.when)}[/dim]", highlight=False, soft_wrap=True)  # fmt: skip


# --------------------------------------------------------------------------- #
# A lesson
# --------------------------------------------------------------------------- #


def _read(log: Path) -> list[Any]:
    from loglens.interface.cli import _collect_entries, _load

    _load()
    return asyncio.run(_collect_entries(str(log)))[0][-MOST_LINES:]


def _again(log: Path | None) -> Path | None:
    """The log that was analysed last, if it is still there and not too large to look at again."""
    from loglens.application import teaching

    if log is None and (last := teaching.last_log()):
        log = Path(last)
        try:
            if not log.is_file() or log.stat().st_size > 100_000_000:
                return None
        except OSError:
            return None
    return log


def _lesson(log: Path | None, app: str, count: int, web: bool) -> None:
    from loglens.application import teaching
    from loglens.application.lesson import Lesson, rows_in

    entries: list[Any] = []
    if log is not None:
        with ui.err.status(f"Reading {log.name}"):
            entries = _read(log)
            # Under no program's name: that is also how `analyze` looks at a file.
            rows = rows_in(entries)
        lesson = Lesson(rows, "", app)
    else:
        lesson = Lesson(teaching.told(app), app, app)
    if lesson.next() is None:
        if log is not None:
            ui.out.print(f"Nothing to ask about {escape(log.name)}: {_n(len(entries), 'line')}, {lesson.start:,} told as problems.", highlight=False)  # fmt: skip
        else:
            ui.out.print(
                "No open questions. They come from what analyze, watch, serve and agent report.\n"
                "Or go through a log now: [cyan]loglens teach app.log[/cyan]"
            )
        return
    name = log.name if log is not None else "what LogLens reported lately"
    if web:
        from loglens.interface.teach_page import serve

        serve(lesson, name, lambda: _check(lesson, _again(log), entries))
    elif sys.stdin.isatty() and sys.stdout.isatty():
        _ask(lesson, name, count)
        _summary(lesson, _again(log), entries)
    else:
        for i, q in enumerate(teaching.questions(lesson.rows, lesson.taught, count), 1):
            _show(q, i)
        ui.out.print('\nAnswer with: loglens teach "part of the message" --fine (or --problem)')


def _key() -> str:
    """One key, without Enter."""
    return typer.getchar()


def _bar(now: int, start: int) -> str:
    full = round(_WIDE * now / start) if start else 0
    if now and not full:
        full = 1
    return f"[yellow]{'━' * full}[/yellow][dim]{'╌' * (_WIDE - full)}[/dim]"


def _card(q: Question, number: int, of: int) -> None:
    times = f"{q.count:,} times" if q.count > 1 else "once"
    where = f" in {escape(q.app)}" if q.app else ""
    ui.out.print(f"\n[dim]{number} of {of}[/dim]  {escape(q.level)}, {times}{where}", highlight=False)  # fmt: skip
    ui.out.print(f"[bold]{escape(essence(clean(q.sample)))}[/bold]", highlight=False, soft_wrap=True)  # fmt: skip
    keys = "[bold]y[/bold] a problem   [bold]n[/bold] fine here"
    if q.family:
        ui.out.print(
            f'[dim]"{escape(spoken(q.family))}" says {q.relatives} other things as well '
            f"({_n(q.relatives_count, 'line')}).[/dim]", highlight=False,
        )  # fmt: skip
        keys += "   [bold]a[/bold] all of these are fine"
    ui.out.print(f"{keys}   [dim]s skip   u undo   q stop[/dim]", highlight=False)


def _ask(lesson: Lesson, name: str, count: int, key: Callable[[], str] | None = None) -> None:
    from loglens.application.lesson import FAMILY, FINE, RIGHT, SKIP

    key = key or _key
    of = min(count, lesson.left)
    ui.out.print(f"\n{_n(lesson.start, 'line')} of {escape(name)} {'is' if lesson.start == 1 else 'are'} told as problems. Are they?", highlight=False)  # fmt: skip
    shown: Any = None
    while len(lesson.steps) < count:
        q = lesson.next()
        if q is None:
            break
        if shown != (q.template, len(lesson.steps)):
            _card(q, len(lesson.steps) + 1, max(of, len(lesson.steps) + 1))
            shown = (q.template, len(lesson.steps))
        try:
            pressed = key().lower()[:1]
        except (KeyboardInterrupt, EOFError):
            break
        if pressed in ("q", "\x1b", "\x03", "\x04"):
            break
        if pressed == "u":
            back = lesson.undo()
            ui.out.print("[dim]Taken back.[/dim]" if back else "[dim]Nothing to take back.[/dim]")
            shown = None
            continue
        what = {"y": RIGHT, "n": FINE, "s": SKIP}.get(pressed) or (FAMILY if pressed == "a" and q.family else "")  # fmt: skip
        if not what:
            continue
        less = lesson.answer(q, what)
        if what == SKIP:
            ui.out.print("[dim]Skipped.[/dim]")
            continue
        words = {
            RIGHT: "[red]A problem.[/red] It is always told.",
            FINE: "[green]Fine here.[/green]",
            FAMILY: "[green]All fine here.[/green]",
        }[what]
        if less > 0:
            words += f" {_n(less, 'line')} fewer."
        ui.out.print(f"{words}  {_bar(lesson.told, lesson.start)} {lesson.told:,} left", highlight=False)  # fmt: skip


def _check(lesson: Lesson, log: Path | None, entries: list[Any]) -> dict[str, Any]:
    """What the answers did, by looking at the log once more."""
    from loglens.application.lesson import check
    from loglens.detection.taught import Taught

    given = lesson.answers
    out: dict[str, Any] = {"answers": lesson.answered, "before": lesson.start, "now": lesson.told}
    if not given or log is None:
        return out
    try:
        entries = entries or _read(log)
    except OSError:
        return out
    keys = {(a.template, a.app, a.family) for a in given}
    earlier = Taught(a for a in lesson.taught.answers if (a.template, a.app, a.family) not in keys)
    effect = check(entries, earlier, lesson.taught)
    return {
        **out, "log": log.name, "lines": effect.lines, "before": effect.before, "now": effect.now,
        "kinds_before": effect.kinds_before, "kinds_now": effect.kinds_now,
    }  # fmt: skip


def _summary(lesson: Lesson, log: Path | None, entries: list[Any]) -> None:
    if not lesson.answered:
        ui.out.print("\nNothing changed.")
        return
    with ui.err.status("Looking at the log again, with your answers"):
        done = _check(lesson, log, entries)
    ui.out.print(f"\n[green]Remembered {_n(lesson.answered, 'answer')}.[/green]")
    if "log" in done:
        ui.out.print(f"{escape(done['log'])}, looked at again:", highlight=False)
        ui.out.print(f"  before  {_bar(done['before'], done['before'])}  {_n(done['before'], 'line')} told, {_n(done['kinds_before'], 'kind')}", highlight=False)  # fmt: skip
        ui.out.print(f"  now     {_bar(done['now'], done['before'])}  {_n(done['now'], 'line')} told, {_n(done['kinds_now'], 'kind')}", highlight=False)  # fmt: skip
        if done["before"] == done["now"]:
            ui.out.print("What was told was right, so nothing went away. What you called a problem is always told from now on.")  # fmt: skip
    else:
        ui.out.print(f"Of {_n(done['before'], 'line')} that were told, {done['now']:,} would be told now.", highlight=False)  # fmt: skip
    if left := lesson.left:
        ui.out.print(f"[dim]{_n(left, 'more question')}: run it again whenever you like.[/dim]")
    ui.out.print("[dim]See or take back answers: loglens teach --list[/dim]")


def register(app: typer.Typer) -> None:
    app.command("teach")(teach)
