"""``loglens teach``: say once what is a problem and what is fine here."""

from __future__ import annotations

import sys
import time
from typing import Any

import typer
from rich.markup import escape

from loglens.interface import ui
from loglens.interface.report import clean, essence

ASK = 5


def _ago(when: float) -> str:
    days = (time.time() - when) / 86_400
    return "today" if days < 1 else f"{days:.0f} day{'s' if days >= 1.5 else ''} ago"


def _show(row: dict[str, Any], number: int) -> None:
    times = f"{row['count']:,} times" if row["count"] > 1 else "once"
    of = f", {escape(row['app'])}" if row["app"] else ""
    ui.out.print(f"\n[bold]{number}[/bold]  {escape(row['level'])}{of}, {times}", highlight=False)
    ui.out.print(f"   {escape(essence(clean(row['sample'])))}", highlight=False, soft_wrap=True)


def teach(
    message: str = typer.Argument("", help="A message, or a part of one that was reported."),
    fine: bool = typer.Option(False, "--fine", help="It is fine here. Do not report it."),
    problem: bool = typer.Option(False, "--problem", help="It is a problem. Always report it."),
    app: str = typer.Option("", "--app", help="Only for this program."),
    list_: bool = typer.Option(False, "--list", help="Show what LogLens was told."),
    forget: int = typer.Option(0, "--forget", help="Take back the answer with this number."),
    count: int = typer.Option(ASK, "--count", help="How many questions at most.", min=1, max=100),
) -> None:
    """Say what is a problem and what is fine here. LogLens asks, you answer yes or no.

    One answer counts for all messages of that kind and for its variants, in analyze, watch,
    serve and agent, from the next few seconds on. What was never answered is judged as before.

    Example: loglens teach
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
    if message:
        ui.stop("Is it a problem or not? Add --problem or --fine.", 2)
    _ask(count, app)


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
    if not known and len(part.split()) < 3:
        ui.stop("No message that was reported has this text. Give the whole message.")
    said = teaching.answer(known[0]["sample"] if known else message, bad, app)
    what = "a problem: LogLens always reports it" if bad else "fine here: LogLens stays quiet about it"  # fmt: skip
    ui.out.print(f"{escape(said.sample)}\n[green]Remembered[/green] as {what}.", highlight=False, soft_wrap=True)  # fmt: skip


def _list() -> None:
    from loglens.application import teaching

    answers = teaching.load().answers
    if not answers:
        ui.out.print("Nothing yet. Run [bold]loglens teach[/bold] after an analysis.")
        return
    for i, a in enumerate(answers, 1):
        of = f" ({escape(a.app)})" if a.app else ""
        ui.out.print(f"{i:3}  {'[red]problem[/red]' if a.bad else '[green]fine[/green]   '}{of}  {escape(a.sample)}  [dim]{_ago(a.when)}[/dim]", highlight=False, soft_wrap=True)  # fmt: skip


def _ask(count: int, app: str) -> None:
    from loglens.application import teaching

    questions = teaching.open_questions(count, app)
    if not questions:
        ui.out.print(
            "No open questions. They come from what analyze, watch, serve and agent report."
        )
        return
    if not sys.stdin.isatty():
        for i, q in enumerate(questions, 1):
            _show(q, i)
        ui.out.print('\nAnswer with: loglens teach "part of the message" --fine (or --problem)')
        return
    answered = 0
    for i, q in enumerate(questions, 1):
        _show(q, i)
        reply = typer.prompt("   Is this a problem? y / n / s to skip / q to stop", default="s", show_default=False).strip().lower()  # fmt: skip
        if reply.startswith("q"):
            break
        if reply[:1] in ("y", "n"):
            teaching.answer(q["sample"], reply[0] == "y", app)
            answered += 1
    left = len(teaching.open_questions(1_000, app))
    more = f" {left} more to ask about: run it again." if left else ""
    ui.out.print(f"\n[green]Remembered {answered} answer{'' if answered == 1 else 's'}.[/green]{more}")  # fmt: skip


def register(app: typer.Typer) -> None:
    app.command("teach")(teach)
