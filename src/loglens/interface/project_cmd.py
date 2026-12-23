"""``loglens check``, ``same``, ``logcheck`` and ``config``."""

from __future__ import annotations

import json
import os
import re
import subprocess
from collections import Counter
from pathlib import Path

import typer
from rich.markup import escape

from loglens.interface import ui
from loglens.interface.run_cmd import _ago, _show_outcome


def _settings():
    from loglens.application.settings import SettingsError, load_settings

    try:
        return load_settings(os.getcwd())
    except SettingsError as exc:
        ui.stop(str(exc), 2)


def check(
    names: list[str] = typer.Argument(None, help="Only these checks."),
    init: bool = typer.Option(
        False, "--init", help="Write a .loglens.toml that fits this project."
    ),
    everything: bool = typer.Option(False, "--all", help="Run checks again that passed unchanged."),
    since: str = typer.Option(
        "", "--since", help="Skip checks whose files are the same as in this commit."
    ),
    accept: bool = typer.Option(
        False, "--accept-warnings", help="Accept the warnings there are now."
    ),
    as_json: bool = typer.Option(False, "--json", help="Print the result as JSON."),
) -> None:
    """Run the project's checks: one command, the same for everyone and in CI.

    The checks are in .loglens.toml. One that passed with exactly these files, packages and
    settings is not run again. With max-new-warnings, old warnings are tolerated and new
    ones are not, so the project gets better without a big clean-up first.

    Example: [cyan]loglens check --init[/cyan], then [cyan]loglens check[/cyan]
    """
    from loglens.application.check import BASELINE, Gate, suggest
    from loglens.infrastructure.project_state import StateError, find_root

    root = find_root(os.getcwd())
    if init:
        _write_config(root, suggest(root))
        return
    rules = _settings().checks
    if not rules:
        ui.stop("No checks yet. `loglens check --init` writes a .loglens.toml for this project.", 2)
    if names:
        unknown = set(names) - {r.name for r in rules}
        if unknown:
            ui.stop(
                f"No check named {', '.join(sorted(unknown))}. There are: {', '.join(r.name for r in rules)}",
                2,
            )
        rules = [r for r in rules if r.name in names]
    gate = Gate(ui.memory(), update_warnings=accept)
    results = []
    marks = {"passed": "[green]✓[/green]", "same": "[green]=[/green]", "not-needed": "[dim]-[/dim]"}
    for rule in rules:
        try:
            if as_json or not ui.err.is_terminal:
                result = gate.run(rule, force=everything, since=since)
            else:
                with ui.err.status(f"{escape(rule.name)}: {escape(rule.run)}"):
                    result = gate.run(rule, force=everything, since=since)
        except StateError as exc:
            ui.stop(str(exc))
        results.append(result)
        if as_json:
            continue
        note = {
            "same": f"nothing changed since it passed {_ago(result.when)}",
            "not-needed": f"its files are the same as in {since}",
            "timeout": f"stopped after {result.seconds:.0f}s",
            "failed": f"{result.seconds:.1f}s",
            "warnings": f"new warnings: {len(result.new_warnings)}",
            "passed": f"{result.seconds:.1f}s"
            + (f", old warnings fixed: {result.gone_warnings}" if result.gone_warnings else ""),
        }[result.status]
        mark = marks.get(result.status, "[yellow]![/yellow]" if rule.optional else "[red]✗[/red]")
        ui.out.print(f"{mark} [bold]{escape(rule.name):<12}[/bold] [dim]{escape(note)}[/dim]")
        if result.status in ("failed", "timeout"):
            for line in result.lines[-40:]:
                ui.out.print(f"    {line}", markup=False)
            if result.outcome:
                _show_outcome(result.outcome)
        for text in result.new_warnings[:10]:
            ui.out.print(f"    [yellow]new:[/yellow] {escape(text)}")
    bad = [r for r in results if not r.ok]
    if as_json:
        print(json.dumps({"ok": not bad, "checks": [_check_json(r) for r in results]}))
    elif any(r.status == "warnings" for r in bad):
        ui.out.print(f"\nFix them, or accept them with --accept-warnings and commit {BASELINE}.")
    raise typer.Exit(1 if bad else 0)


def _check_json(r) -> dict:
    out = {"name": r.rule.name, "status": r.status, "ok": r.ok, "seconds": round(r.seconds, 2)}
    if r.outcome and r.status == "failed":
        out |= {"error": r.outcome.headline, "new_lines": r.outcome.fresh[:100]}
    if r.new_warnings:
        out["new_warnings"] = r.new_warnings
    return out


def _write_config(root: Path, found: list[tuple[str, str]]) -> None:
    path = root / ".loglens.toml"
    if path.exists():
        ui.stop(f"{path} is there already.")
    text = "# Checks for everyone who works on this project. Run them with: loglens check\n"
    for name, run in found or [("tests", "make test")]:
        text += f"\n[check.{name}]\nrun = {json.dumps(run)}\n"
        if name.startswith("tests"):
            text += "max-new-warnings = 0\n"
    text += (
        "\n# Defaults for any LogLens command go in a table with its name, for example:\n"
        "# [analyze]\n# limit = 50\n"
    )
    path.write_text(text, encoding="utf-8")
    if not found:
        ui.out.print(
            f"Wrote {escape(path.name)}, but LogLens does not know how this project is tested."
        )
        ui.out.print(
            "Put your own command in place of `make test`, then run [cyan]loglens check[/cyan]."
        )
        return
    ui.out.print(f"Wrote {escape(path.name)} with: {', '.join(n for n, _ in found)}.")
    ui.out.print("Look it over, then run [cyan]loglens check[/cyan].")


def same(
    save: bool = typer.Option(
        False, "--save", help="Write down this computer as the one that works."
    ),
    strict: bool = typer.Option(
        False, "--strict", help="Also exit 1 for differences that may matter."
    ),
    as_json: bool = typer.Option(False, "--json", help="Print the differences as JSON."),
) -> None:
    """ "It works on my machine": what is different on yours?

    `--save` writes the tools, package versions and names of the settings that the project
    uses to loglens.lock.json. Commit it. A teammate, or CI, then runs `loglens same` and
    sees what is missing or different, worst first. Values of settings are never saved.
    """
    from loglens.application import same as engine
    from loglens.infrastructure.project_state import StateError

    project = ui.memory().project
    path = project.root / engine.FILE_NAME
    try:
        here = engine.describe(project)
    except StateError as exc:
        ui.stop(str(exc))
    if save:
        path.write_text(json.dumps(here, indent=1) + "\n", encoding="utf-8")
        ui.out.print(
            f"Saved {path.name}: {len(here['tools'])} tools, "
            f"{len(here['python-packages']) + len(here['npm-packages'])} packages and "
            f"{len(here['settings'])} settings (names only). Commit it."
        )
        return
    try:
        saved = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        ui.stop(
            f"There is no {path.name} yet. Run `loglens same --save` where the project works.", 2
        )
    except ValueError:
        ui.stop(f"{path.name} is damaged. Save it again with `loglens same --save`.", 2)
    found = engine.compare(saved, here, engine._have_settings(project))
    levels = Counter(d.level for d in found)
    code = int(bool(levels["stops"] or (strict and levels["may matter"])))
    if as_json:
        print(json.dumps({"same": not found, "differences": [vars(d) for d in found]}))
        raise typer.Exit(code)
    if not found:
        ui.out.print("[green]✓[/green] This computer matches the one that works.")
        return
    titles = {
        "stops": ("bold red", "Will stop it"),
        "may matter": ("bold yellow", "May matter"),
        "small": ("dim", "Small differences"),
    }
    for level, (style, title) in titles.items():
        rows = [d for d in found if d.level == level]
        if not rows:
            continue
        ui.out.print(f"\n[{style}]{title}[/{style}]")
        for d in rows[:8] if level == "small" else rows[:30]:
            ui.out.print(f"  {escape(d.what)}: needs {escape(d.wanted)}, here {escape(d.here)}")
            if d.fix and level != "small":
                ui.out.print(f"    [cyan]{escape(d.fix)}[/cyan]")
        if level == "small" and len(rows) > 8:
            ui.out.print(f"  and {len(rows) - 8} more")
    raise typer.Exit(code)


def logcheck(
    paths: list[str] = typer.Argument(None, help="Files or folders. Default: the whole project."),
    baseline: bool = typer.Option(
        False, "--accept", help="Accept what is there now; report only new ones."
    ),
    rules: list[str] = typer.Option([], "--rule", help="Only these rules."),
    high_only: bool = typer.Option(False, "--serious", help="Only secrets and silent errors."),
    as_json: bool = typer.Option(False, "--json", help="Print as JSON."),
) -> None:
    """Does this code write good logs?

    Finds secrets in log lines, errors that vanish, errors without a traceback, messages
    that can't be grouped and messages that say nothing. Python, JavaScript and TypeScript.
    Put `loglens: ok` in a comment to allow a line. Exits 1 if there is something new.
    """
    from loglens.detection.logcheck import HIGH, RULES, check_source
    from loglens.infrastructure.project_state import find_root

    unknown = set(rules) - set(RULES)
    if unknown:
        ui.stop(f"No rule named {', '.join(sorted(unknown))}. There are: {', '.join(RULES)}", 2)
    config = _settings().logcheck
    off = set(config.get("off", []))
    skip = [
        re.compile(p) for p in config.get("skip", [r"(?:^|/)tests?/", r"(?:^|/)test_", r"\.test\."])
    ]
    wanted = set(rules) or (HIGH if high_only else set(RULES) - off)
    root = find_root(os.getcwd())
    found = []
    count = 0
    for path in _source_files(root, paths or []):
        rel = path.relative_to(root).as_posix() if path.is_relative_to(root) else path.as_posix()
        if not paths and any(p.search(rel) for p in skip):
            continue
        try:
            if path.stat().st_size > 2_000_000:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        count += 1
        found += [f for f in check_source(rel, text) if f.rule in wanted]
    file = root / ".loglens-logcheck.json"
    if baseline:
        file.write_text(
            json.dumps(sorted({f.key for f in found}), indent=1) + "\n", encoding="utf-8"
        )
        ui.out.print(
            f"Accepted {len(found)} findings in {file.name}. Commit it; only new ones are reported now."
        )
        return
    try:
        known = set(json.loads(file.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        known = set()
    new = [f for f in found if f.key not in known]
    if as_json:
        print(json.dumps({"files": count, "accepted": len(found) - len(new),
                          "findings": [vars(f) for f in new]}))  # fmt: skip
        raise typer.Exit(1 if new else 0)
    for rule, text in RULES.items():
        rows = [f for f in new if f.rule == rule]
        if not rows:
            continue
        style = "bold red" if rule in HIGH else "bold yellow"
        ui.out.print(f"\n[{style}]{rule}[/{style}]: {text} ({len(rows)})")
        for f in rows[:10]:
            ui.out.print(f"  {escape(f.file)}:{f.line}  [dim]{escape(f.code)}[/dim]")
        if len(rows) > 10:
            ui.out.print(f"  and {len(rows) - 10} more (see --json)")
    left = f", {len(found) - len(new)} accepted earlier" if known else ""
    if not new:
        ui.out.print(f"[green]✓[/green] {count} files, nothing new{left}.")
        return
    ui.out.print(f"\n{len(new)} findings in {count} files{left}. Accept today's with --accept.")
    raise typer.Exit(1)


def _source_files(root: Path, paths: list[str]) -> list[Path]:
    endings = (".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue")
    starts = [Path(p).resolve() for p in paths] or [root]
    out: list[Path] = []
    for start in starts:
        if start.is_file():
            out.append(start)
            continue
        if not start.exists():
            ui.stop(f"{start} does not exist.", 2)
        listed = subprocess.run(
            ["git", "ls-files", "-co", "--exclude-standard", "-z"],
            cwd=start, capture_output=True, check=False,
        )  # fmt: skip
        if listed.returncode == 0:
            files = [start / os.fsdecode(x) for x in listed.stdout.split(b"\0") if x]
        else:
            files = [
                Path(folder) / name
                for folder, dirs, names in os.walk(start)
                if not dirs.sort() and not re.search(r"node_modules|site-packages|[\\/]\.", folder)
                for name in names
            ]
        out += [f for f in files if f.name.endswith(endings) and f.is_file()]
    return sorted(set(out))


def config(
    ctx: typer.Context,
    as_json: bool = typer.Option(False, "--json", help="Print as JSON."),
) -> None:
    """Show which .loglens.toml applies here and what it sets."""
    from loglens.application.settings import SettingsError, option_defaults

    settings = _settings()
    try:  # a name that no command knows is a typing mistake, and must not look as if it worked
        option_defaults(settings, ctx.find_root().command.known_options())  # type: ignore[attr-defined]
    except SettingsError as exc:
        ui.stop(str(exc), 2)
    if as_json:
        print(json.dumps({"file": str(settings.path) if settings.path else None,
                          "defaults": settings.commands, "logcheck": settings.logcheck,
                          "checks": {c.name: c.run for c in settings.checks}}))  # fmt: skip
        return
    if settings.path is None:
        ui.out.print("No .loglens.toml applies here. `loglens check --init` writes one.")
        return
    ui.out.print(f"[bold]{escape(str(settings.path))}[/bold]")
    for command, options in settings.commands.items():
        for name, value in options.items():
            ui.out.print(f"  {command} --{name.replace('_', '-')} = {escape(str(value))}")
    for rule in settings.checks:
        ui.out.print(f"  check {escape(rule.name)}: {escape(rule.run)}")


def register(app: typer.Typer) -> None:
    for command in (check, same, logcheck, config):
        app.command(rich_help_panel=ui.PROJECT)(command)
