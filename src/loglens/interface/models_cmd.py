"""``loglens train`` and ``loglens models``: learn from labelled logs, keep every version."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

import typer
from rich.markup import escape

from loglens.domain.errors import LogLensError
from loglens.interface import ui

models_app = typer.Typer(
    help="Models trained on your logs: versions, going back, copies.",
    no_args_is_help=True,
    add_completion=False,
)
_FORMATS = ("auto", "bgl", "jsonl", "labeled")


def _plain_name(path: Path) -> str:
    return re.sub(r"[^A-Za-z0-9_-]+", "-", path.name.split(".")[0]).strip("-") or "model"


def _marked(path: Path, problems: Path) -> tuple[list, Any]:
    """An ordinary log, and a file that says which lines were problems."""
    import numpy as np

    from loglens.detection.parser import (
        _MAX_CONTINUATION,
        attach_continuation,
        is_continuation,
        parse_line,
        sniff_format,
    )
    from loglens.domain.models import LogEntry

    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    y = np.zeros(len(lines), dtype=int)
    for n, rule in enumerate(problems.read_text(encoding="utf-8").splitlines(), 1):
        rule = rule.strip()
        if not rule or rule.startswith("#"):
            continue
        if m := re.fullmatch(r"(\d+)(?:\s*-\s*(\d+))?", rule):
            a, b = int(m[1]), int(m[2] or m[1])
            if not 1 <= a <= b <= len(lines):
                ui.stop(f"{problems}:{n}: {rule} is outside of {path} ({len(lines):,} lines).", 2)
            y[a - 1 : b] = 1
            continue
        try:
            wanted = re.compile(rule[1:-1] if len(rule) > 2 and rule[0] == rule[-1] == "/" else re.escape(rule))  # fmt: skip
        except re.error as exc:
            ui.stop(f"{problems}:{n}: {rule} is not a pattern: {exc}", 2)
        hits = [i for i, line in enumerate(lines) if wanted.search(line)]
        if not hits:
            ui.err.print(
                f"[yellow]{escape(str(problems))}:{n}: no line has {escape(rule)}[/yellow]"
            )
        y[hits] = 1
    # Read as `loglens analyze` reads it: with the rest of a stack trace in the entry before it.
    fmt, _sure, layout = sniff_format(lines[:500])
    entries: list[LogEntry] = []
    labels: list[int] = []
    more = 0
    for line, label in zip(lines, y, strict=True):
        if entries and more < _MAX_CONTINUATION and is_continuation(line):
            attach_continuation(entries[-1], line, into_message=False)
            labels[-1] = max(labels[-1], int(label))
            more += 1
        elif (e := parse_line(line, fmt, layout)) is not None:
            entries.append(e)
            labels.append(int(label))
            more = 0
    return entries, np.asarray(labels, dtype=int)


def _percent(x: float | None) -> str:
    return "–" if x is None else f"{100 * x:.1f}%"


def train(
    dataset: Path = typer.Argument(..., help="Your log, with or without labels."),
    problems: Path = typer.Option(
        None, "--problems", "-p",
        help="Which lines were problems: line numbers (120 or 120-180), a text or a /regex/, "
        "one per row.",
    ),
    name: str = typer.Option("", "--name", "-n", help="Name of the model (default: the file name)."),
    min_precision: float = typer.Option(
        0.0, "--min-precision", min=0.0, max=1.0,
        help="Find as much as possible while at least this share of the alarms is right.",
    ),
    auto: bool = typer.Option(False, "--auto", help="Without labels: learn from how requests ended and from what is always there. The default for a log without labels."),
    given: Path = typer.Option(None, "--endings", help="Which requests failed, if the log does not say it: traces as CSV or JSON lines."),
    force: bool = typer.Option(False, "--force", help="Use it even if the one before is better."),
    out: Path = typer.Option(None, "--out", "-o", help="Also write the model to this file."),
    fmt: str = typer.Option("auto", "--format", help="How labels are written: auto, bgl, jsonl or labeled."),
    limit: int = typer.Option(None, "--limit", min=1, help="Read at most this many lines."),
    no_test: bool = typer.Option(False, "--no-test", "--no-cv", help="Do not measure it (faster)."),
    as_json: bool = typer.Option(False, "--json", help="Print as JSON."),
) -> None:  # fmt: skip
    """Learn from your log. Nobody has to mark anything: LogLens looks at how requests ended.

    Example: loglens train app.log
    With problems that you know, it learns even more: loglens train app.log --problems problems.txt

    LogLens learns from the first part and is tested on what came later, as in real use. Every
    training is a new version; a worse one does not take over. Nothing leaves this computer.

    Example: loglens train app.log --problems problems.txt --name shop
    Then: loglens analyze new.log --model shop
    """
    from loglens.application.models import Registry
    from loglens.detection.benchmark import _guess_label_format, load_labeled
    from loglens.detection.log_model import LogModel

    if fmt not in _FORMATS:
        raise typer.BadParameter(f"{fmt!r} is not one of: {', '.join(_FORMATS)}", param_hint="--format")  # fmt: skip
    if not dataset.is_file():
        ui.stop(f"There is no file {dataset}.")
    if auto or given is not None:
        _by_itself(dataset, given, limit, as_json)
        return
    name = name or _plain_name(dataset)
    began = time.perf_counter()
    if problems is not None:
        if not problems.is_file():
            ui.stop(f"There is no file {problems}.")
        entries, labels = _marked(dataset, problems)
        entries, labels = entries[:limit], labels[:limit]
    else:
        with open(dataset, encoding="utf-8", errors="replace") as fh:
            first = next((x for x in fh if x.strip()), "")
        entries, labels = load_labeled(str(dataset), _guess_label_format(first) if fmt == "auto" else fmt, limit)  # fmt: skip
    found = int(labels.sum())
    if not entries:
        ui.stop(f"{dataset} has no lines.")
    if found in (0, len(entries)):
        if problems is None and fmt == "auto":
            _by_itself(dataset, None, limit, as_json)
            return
        ui.stop(
            "Every line is marked as a problem, so there is nothing to compare them with."
            if found
            else "No line is marked as a problem, so there is nothing to learn.\n"
            f"Without labels: loglens train {dataset} --auto"
        )
    with ui.err.status(f"Learning from {len(entries):,} lines, {found:,} of them problems"):
        try:
            model = LogModel.train(entries, labels, min_precision=min_precision, test=not no_test)
        except ValueError as exc:
            ui.stop(str(exc))
        registry = Registry()
        done = registry.add(name, model, entries, labels, force=force)
    if out is not None:
        registry.export(name, out, done.version)
    i = model.info
    if as_json:
        print(json.dumps({"name": name, "version": done.version, "in_use": done.used,
                          "why": done.why, **_facts(i)}))  # fmt: skip
        return
    say = ui.out.print
    say(f"\n[bold]{escape(name)}[/bold] version {done.version}, learned from {i.lines:,} lines in {time.perf_counter() - began:.0f} s")  # fmt: skip
    if i.f1 is not None:
        _effect(i)
    elif i.note:
        say(f"[yellow]Not tested: {escape(i.note)}.[/yellow]")
    if done.used:
        say(
            f"\nIt is switched on. Use it: [cyan]loglens analyze NEW.log --model {escape(name)}[/cyan]"
        )
    else:
        say(f"\n[yellow]Kept, but not switched on:[/yellow] {escape(done.why)}.")
        if i.f1 is not None and i.before is not None and i.f1 < i.before:
            say("What helps: labels from more days, and from every kind of problem that you have.")
        say(f"Use it anyway: [cyan]loglens models use {escape(name)} {done.version}[/cyan]")
    if problems is not None and i.kind == "lines":
        _not_marked(entries, labels)


def _by_itself(dataset: Path, given: Path | None, limit: int | None, as_json: bool) -> None:
    """Without labels: how requests ended, and what is always there."""
    import asyncio

    from loglens.application import baseline_store, self_training, teaching
    from loglens.interface.cli import _collect_entries, _load

    _load()
    began, say = time.perf_counter(), ui.out.print
    if given is not None and not given.is_file():
        ui.stop(f"There is no file {given}.")
    ended = self_training.read_endings(given) if given is not None else None
    if ended is not None and not ended:
        ui.stop(f"{given} has no column with a request id and one that says whether it failed.")
    key = baseline_store.baseline_key(str(dataset))
    with ui.err.status(f"Learning from {dataset.name}"):
        entries = asyncio.run(_collect_entries(str(dataset)))[0][:limit]
        before = baseline_store.load_baseline(key)
        done = self_training.train(entries, ended, teaching.load(), before)
        if done.helps and done.learned is not None:
            baseline_store.save_baseline(key, done.learned)
    if as_json:
        told = {k: vars(v) if v else None for k, v in (("before", done.before), ("after", done.after))}  # fmt: skip
        print(json.dumps({
            "lines": done.lines, "requests_ended_well": done.well, "requests_failed": done.failed,
            "harmless": done.harmless, "signs": done.signs, "usual": done.usual, **told,
            "in_use": done.helps, "why": done.why,
        }))  # fmt: skip
        return
    say(f"\nLearned from {done.lines:,} lines in {time.perf_counter() - began:.0f} s, without labels")  # fmt: skip
    if done.well or done.failed:
        say(f"  {done.well:,} requests ended well, {done.failed:,} failed")
    for title, rows in (("Goes with failures", done.signs), ("Does no harm", done.harmless)):
        if rows:
            say(f"\n[bold]{title}[/bold]")
            for text, why in rows[:5]:
                say(f"  {escape(' '.join(text.split())[:80])}\n    [dim]{escape(why.partition(': ')[2])}[/dim]", highlight=False)  # fmt: skip
            if len(rows) > 5:
                say(f"  and {len(rows) - 5:,} more kinds")
    if done.usual:
        say(f"\n[bold]Always there[/bold]\n  {len(done.usual):,} kinds of warnings and errors that every part of the log has")  # fmt: skip
    if done.before is not None and done.after is not None:
        _own_proof(done.before, done.after)
    if done.helps:
        say(f"\nIt is switched on for this log. Use it: [cyan]loglens analyze {escape(str(dataset))}[/cyan]")  # fmt: skip
        say("[dim]It goes on learning each time you analyze. Without it: --no-learn[/dim]")
    else:
        say(f"\n[yellow]Not switched on:[/yellow] {escape(done.why)}.")


def _own_proof(a: Any, b: Any) -> None:
    say = ui.out.print
    say("\nTested on the newest 30%, which it had not seen:\n")
    say("[dim]                                  without    with this training[/dim]")
    rows = [(f"failed requests found, of {a.failed:,}", a.found, b.found, True)] if a.failed else []
    if a.in_good or b.in_good:
        rows.append(("false alarms in good requests", a.in_good, b.in_good, False))
    rows.append(("lines told as problems", a.lines, b.lines, b.found > a.found))
    for what, x, y, more in rows:
        good = y > x if more else y < x
        change = "" if x == y else f"{y - x:,} more" if y > x else _less(x, y)
        say(f"  {what:<31} {x:>8,}  {y:>8,}   " + (f"[green]{change}[/green]" if good else change), highlight=False)  # fmt: skip


def _effect(i: Any) -> None:
    """The same lines, judged without and with this training."""
    say = ui.out.print
    say(f"Tested on {i.tested_on}, which it had not seen:\n")
    with_, without = i.test, i.before_test
    if not without:  # a model of an earlier version
        say(f"  finds {_percent(i.recall)} of the problems, {_percent(i.precision)} of its alarms are right, F1 {i.f1:.3f}")  # fmt: skip
        return
    say("[dim]                    without    with this training[/dim]")
    for what, key in (("false alarms", "fp"), ("problems missed", "fn")):
        a, b = without[key], with_[key]
        change = f"   [green]{_less(a, b)}[/green]" if b < a else f"   [yellow]{b - a:,} more[/yellow]" if b > a else ""  # fmt: skip
        say(f"  {what:<16} {a:>8,}  {b:>8,}{change}", highlight=False)
    say(f"  {'F1':<16} {without['f1']:>8.3f}  {with_['f1']:>8.3f}", highlight=False)
    if with_ == without:
        say(
            "\nThis training made no difference here: LogLens judged these lines the same without it."
        )


def _less(a: int, b: int) -> str:
    return "none left" if not b else f"{100 * (a - b) // a}% fewer" if a >= 10 else f"{a - b} fewer"


def _not_marked(entries: list, labels: Any) -> None:
    """The model takes every other line for a normal one, so errors that were only forgotten
    would never be reported again. Say which these are."""
    from loglens.application.problems import Problem, merge, same_text
    from loglens.detection.grouping import program
    from loglens.domain.scoring import threshold_for
    from loglens.domain.severity import get_severity
    from loglens.interface.report import clean, essence

    limit = threshold_for("normal")
    left = merge(same_text(
        Problem(e.level, e.message, 1, program(e.service)) for e, y in zip(entries, labels, strict=True)
        if not y and e.anomaly_score >= limit and get_severity(e.level) <= 3
    ))  # fmt: skip
    if not left:
        return
    left.sort(key=lambda p: -p.count)
    ui.out.print("\n[yellow]You did not mark these errors, so the model takes them for normal lines:[/yellow]")  # fmt: skip
    for p in left[:5]:
        ui.out.print(f"  {p.count:>6,} x  {escape(essence(clean(p.text))[:90])}")
    if len(left) > 5:
        ui.out.print(f"  and {len(left) - 5:,} more kinds")
    ui.out.print("If they matter, add them to the list and train again.")


def _facts(i: Any) -> dict[str, Any]:
    return {
        "judges": i.kind, "lines": i.lines, "problems": i.problems, "precision": i.precision,
        "recall": i.recall, "f1": i.f1, "f1_without_training": i.before,
        "false_alarms": i.test.get("fp"), "false_alarms_without_training": i.before_test.get("fp"),
        "missed": i.test.get("fn"), "missed_without_training": i.before_test.get("fn"),
        "tested_on": i.tested_on,
        "threshold": round(i.threshold, 4), "data": i.data, "trained": int(i.trained),
        "loglens": i.version, "note": i.note,
    }  # fmt: skip


def _split(name: str) -> tuple[str, int]:
    name, _, version = name.partition("@")
    return name, int(version) if version.isdigit() else 0


@models_app.command("list")
def list_models(as_json: bool = typer.Option(False, "--json", help="Print as JSON.")) -> None:
    """All models and how good they were on lines they had not seen."""
    from loglens.application.models import Registry

    registry = Registry()
    rows = []
    for name in registry.names():
        now = registry.current(name)
        rows.append({"name": name, "version": now, "versions": registry.versions(name), **_facts(registry.info(name, now or registry.versions(name)[-1]))})  # fmt: skip
    if as_json:
        print(json.dumps(rows))
        return
    if not rows:
        ui.out.print("No models yet. Make one: [cyan]loglens train app.log --problems problems.txt[/cyan]")  # fmt: skip
        return
    wide = max(4, *(len(r["name"]) for r in rows))
    ui.out.print(f"[dim]{'name':<{wide}}  version  precision  recall  F1     trained[/dim]")
    for r in rows:
        f1 = "–" if r["f1"] is None else f"{r['f1']:.3f}"
        ui.out.print(
            f"{escape(r['name']):<{wide}}  {r['version']:>3} of {len(r['versions']):<2}"
            f" {_percent(r['precision']):>9}  {_percent(r['recall']):>6}  {f1:<5}  "
            f"{time.strftime('%Y-%m-%d', time.localtime(r['trained']))}"
        )


@models_app.command()
def show(
    name: str = typer.Argument(..., help="NAME, or NAME@VERSION."),
    as_json: bool = typer.Option(False, "--json", help="Print as JSON."),
) -> None:
    """One model: what it learned from, how it was tested, and what happened to it."""
    from loglens.application.models import Registry

    registry = Registry()
    name, version = _split(name)
    version = version or registry.current(name)
    info, history = _facts(registry.info(name, version)), registry.history(name)
    if as_json:
        print(json.dumps({"name": name, "version": version, **info, "history": history}))
        return
    ui.out.print(f"[bold]{escape(name)}[/bold] version {version}" + (" (in use)" if version == registry.current(name) else ""))  # fmt: skip
    for key, value in info.items():
        if value not in (None, ""):
            value = time.strftime("%Y-%m-%d %H:%M", time.localtime(value)) if key == "trained" else value  # fmt: skip
            shown = f"{value:.3f}" if isinstance(value, float) else str(value)
            ui.out.print(f"  {key.replace('_', ' '):<20} {escape(shown)}")
    ui.out.print("\n[dim]History[/dim]")
    for h in history[-15:]:
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(h["time"]))
        f1 = f"  F1 {h['f1']:.3f}" if h.get("f1") is not None else ""
        ui.out.print(f"  {when}  {h['did']:<6} version {h['version']}{f1}")


@models_app.command()
def use(name: str, version: int) -> None:
    """Use this version from now on."""
    from loglens.application.models import Registry

    Registry().use(name, version)
    ui.out.print(f"{escape(name)} uses version {version} now.")


@models_app.command()
def rollback(name: str) -> None:
    """Go back to the version that was used before."""
    from loglens.application.models import Registry

    ui.out.print(f"{escape(name)} uses version {Registry().rollback(name)} again.")


@models_app.command()
def test(
    name: str = typer.Argument(..., help="NAME, NAME@VERSION, or a model file."),
    dataset: Path = typer.Argument(..., help="Your log, with or without labels."),
    problems: Path = typer.Option(None, "--problems", "-p", help="As in `loglens train`."),
    fmt: str = typer.Option("auto", "--format", help="auto, bgl, jsonl or labeled."),
    min_f1: float = typer.Option(0.0, "--min-f1", help="Exit 1 below this F1 (for pipelines)."),
    as_json: bool = typer.Option(False, "--json", help="Print as JSON."),
) -> None:
    """Measure a model on labelled lines, for example on the logs of last week."""
    from loglens.application.models import find
    from loglens.detection.benchmark import _guess_label_format, load_labeled
    from loglens.detection.log_model import measure

    model = _found(find, name)
    if problems is not None:
        entries, labels = _marked(dataset, problems)
    else:
        with open(dataset, encoding="utf-8", errors="replace") as fh:
            first = next((x for x in fh if x.strip()), "")
        entries, labels = load_labeled(str(dataset), _guess_label_format(first) if fmt == "auto" else fmt)  # fmt: skip
    m, strange = measure(model, entries, labels), model.strange(entries)
    if as_json:
        print(json.dumps({**m.as_dict(), "unknown_kinds": round(strange, 4)}))
    else:
        ui.out.print(f"F1 {m.f1:.3f}: finds {_percent(m.recall)} of {m.support_pos:,} problems, right in {_percent(m.precision)} of its alarms")  # fmt: skip
        if strange > 0.2:
            ui.out.print(f"[yellow]{strange:.0%} of the lines are of kinds that it never saw. Train it again.[/yellow]")  # fmt: skip
    raise typer.Exit(1 if m.f1 < min_f1 else 0)


def _found(find: Any, name: str) -> Any:
    try:
        return find(name)
    except FileNotFoundError:
        ui.stop(f"There is no model or file {name!r}. See: loglens models list")


@models_app.command("export")
def export_model(
    name: str = typer.Argument(..., help="NAME, or NAME@VERSION."),
    file: Path = typer.Argument(..., help="File to write."),
    plain: bool = typer.Option(False, "--plain", help="Not encrypted, so that another computer can read it. It has words from your logs."),
) -> None:  # fmt: skip
    """Write a copy, for example for a server or a pipeline."""
    from loglens.application.models import Registry

    name, version = _split(name)
    Registry().export(name, file, version, plain=plain)
    if plain:
        ui.err.print("[yellow]Not encrypted: keep it where your logs may be kept.[/yellow]")
    ui.out.print(f"Written: {escape(str(file))}")


@models_app.command("import")
def import_model(
    file: Path, name: str = typer.Option("", "--name", "-n", help="Default: the file name.")
) -> None:
    """Take in a copy from another computer as a new version."""
    from loglens.application.models import Registry

    name = name or _plain_name(file)
    try:
        done = Registry().take_in(name, file)
    except FileNotFoundError:
        ui.stop(f"There is no file {file}.")
    ui.out.print(f"{escape(name)} uses version {done.version} now.")


@models_app.command()
def delete(
    name: str = typer.Argument(..., help="NAME, or NAME@VERSION."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Do not ask."),
) -> None:
    """Delete one version, or a whole model."""
    from loglens.application.models import Registry

    registry = Registry()
    name, version = _split(name)
    if not registry.versions(name):
        raise LogLensError(f"There is no model {name!r}. See: loglens models list")
    what = f"version {version} of {name}" if version else f"{name} with all its versions"
    if not ui.confirm(f"Delete {what}?", yes):
        raise typer.Exit(1)
    registry.delete(name, version)
    ui.out.print(f"Deleted {escape(what)}.")


def register(app: typer.Typer) -> None:
    app.command(rich_help_panel=ui.COMPUTER)(train)
    app.add_typer(models_app, name="models", rich_help_panel=ui.COMPUTER)
