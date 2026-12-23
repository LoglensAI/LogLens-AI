"""``loglens review``: the first look at a pull request, before a person takes the second."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

import typer
from rich.markup import escape

from loglens._version import __version__
from loglens.interface import ui


def review(
    since: str = typer.Option(
        "",
        "--since",
        help="Compare with this branch or commit (default: the branch this one leaves from).",
    ),
    pr: int = typer.Option(
        0, "--pr", help="Look at this pull request of origin, without checking it out."
    ),
    fail_on: str = typer.Option(
        "high", "--fail-on", help="Exit 1 from this severity on: high, medium, low or never."
    ),
    sarif: Path = typer.Option(
        None, "--sarif", help="Write the findings here, for GitHub, GitLab, Azure or an editor."
    ),
    markdown: Path = typer.Option(
        None, "--markdown", help="Write a comment for the pull request here."
    ),
    github: bool = typer.Option(
        False, "--github", help="Show findings next to the lines in GitHub Actions."
    ),
    as_json: bool = typer.Option(False, "--json", help="Print everything as JSON."),
    rules: bool = typer.Option(False, "--rules", help="List what is looked for."),
) -> None:
    """Check a change and say what to read first.

    Finds security holes, calls that can't work, names and packages that don't exist, parts that an
    AI assistant left out, tests that check nothing, and callers that a change forgot. Only new
    lines are judged. Nothing is sent anywhere.

    Example: [cyan]loglens review[/cyan], or [cyan]loglens review --pr 42[/cyan]
    """
    from loglens.application import review as r
    from loglens.detection.review import rule_names
    from loglens.infrastructure.git_info import git
    from loglens.infrastructure.git_info import root as git_root

    if rules:
        for name, text in rule_names().items():
            ui.out.print(f"[bold]{name:22}[/bold] {escape(text)}")
        return
    if fail_on not in ("high", "medium", "low", "never"):
        ui.stop("--fail-on must be high, medium, low or never.", 2)
    root = git_root(os.getcwd())
    if root is None:
        ui.stop("There is no git repository here.", 2)
    head = ""
    try:
        if pr:
            if git(root, "fetch", "-q", "origin", f"pull/{pr}/head", timeout=300) is None:
                ui.stop(f"origin has no pull request {pr}, or can't be reached.", 2)
            head = (git(root, "rev-parse", "FETCH_HEAD") or "").strip()
            target = (
                since
                or (
                    git(root, "symbolic-ref", "-q", "--short", "refs/remotes/origin/HEAD")
                    or "origin/main"
                ).strip()
            )
            base = r.merge_base(root, target, head)
        else:
            base = r.merge_base(root, since, "") if since else r.default_base(root)
        result = r.review(root, base, head)
    except r.ReviewError as exc:
        ui.stop(str(exc), 2)
    if sarif:
        sarif.write_text(json.dumps(r.as_sarif(result, __version__), indent=1), encoding="utf-8")
    if markdown:
        markdown.write_text(r.as_markdown(result), encoding="utf-8")
    if github:
        for f in result.findings:
            kind = {"high": "error", "medium": "warning", "low": "notice"}[f.severity]
            text = _command_text(f"{f.message} {f.fix}".strip())
            print(
                f"::{kind} file={_command_value(f.file)},line={f.line},title=LogLens {f.rule}::{text}"
            )
    if as_json:
        print(json.dumps(r.as_dict(result)))
    elif not github:
        _show(result)
    order = ["high", "medium", "low"]
    limit = order.index(fail_on) if fail_on in order else -1
    raise typer.Exit(1 if any(order.index(f.severity) <= limit for f in result.findings) else 0)


def _command_text(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _command_value(text: str) -> str:
    return _command_text(text).replace(":", "%3A").replace(",", "%2C")


def _show(result) -> None:
    added, removed = sum(len(f.added) for f in result.files), sum(f.removed for f in result.files)
    if not result.files:
        ui.out.print("Nothing changed.")
        return
    against = "the last commit" if result.base == "HEAD" else result.base[:8]
    ui.out.print(
        f"{len(result.files)} file{'' if len(result.files) == 1 else 's'}, [green]+{added}[/green] [red]−{removed}[/red], since {against}  [dim]{result.seconds:.1f}s[/dim]"
    )
    if result.assistants:
        who = ", ".join(f"{k} in {v}" for k, v in result.assistants.items())
        ui.out.print(f"[dim]AI assistants named in {result.commits} commits: {escape(who)}[/dim]")
    color = {"high": "bold red", "medium": "yellow", "low": "dim"}
    for f in result.findings[:40]:
        ui.out.print(
            f"\n[{color[f.severity]}]{f.severity:6}[/{color[f.severity]}] [cyan]{escape(f.file)}:{f.line}[/cyan]  [dim]{f.rule}[/dim]"
        )
        ui.out.print(f"       {escape(f.message)}")
        if f.fix:
            ui.out.print(f"       [dim]{escape(f.fix)}[/dim]")
    if len(result.findings) > 40:
        ui.out.print(f"\n… and {len(result.findings) - 40} more. See them all with --json.")
    if not result.findings:
        ui.out.print(
            "\n[green]✓[/green] Nothing found. That does not mean that it does what it should."
        )
    first = [f for f in result.files if not f.skim and f.risk > 0][:7]
    if first:
        ui.out.print("\n[bold]Read first[/bold]")
        for f in first:
            why = f"  [dim]{escape('; '.join(f.why))}[/dim]" if f.why else ""
            ui.out.print(f"  {escape(f.path)}{why}")
    skim = [f for f in result.files if f.skim]
    if skim:
        ui.out.print(f"\n[bold]Needs no close reading[/bold] [dim]({len(skim)})[/dim]")
        for f in skim[:7]:
            ui.out.print(f"  {escape(f.path)}  [dim]{escape(f.skim)}[/dim]")
    if any(re.search(r"\.py$", f.path) for f in first):
        ui.out.print(
            "\n[dim]Which of these edits do the tests check? loglens prove <your tests>[/dim]"
        )


def register(app: typer.Typer) -> None:
    app.command(rich_help_panel=ui.PROJECT)(review)
