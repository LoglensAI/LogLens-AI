"""``loglens fleet`` and ``cluster``."""

from __future__ import annotations

import json
import time
from concurrent.futures import ThreadPoolExecutor

import typer
from rich.markup import escape

from loglens.interface import ui


def _kube_options(namespace: str, context: str) -> tuple[str, ...]:
    from loglens.application.fleet import TargetError, check_targets

    try:
        names = check_targets([x for x in (namespace, context) if x])
    except TargetError as exc:
        ui.stop(str(exc), 2)
    del names
    return (*(("--context", context) if context else ()), *(("-n", namespace) if namespace else ()))


def fleet(
    ctx: typer.Context,
    hosts: list[str] = typer.Option(
        [], "--host", "-H", help="A machine to reach with ssh (repeatable)."
    ),
    hosts_file: str = typer.Option("", "--hosts", help="A file with one machine per line."),
    docker: str = typer.Option("", "--docker", help="Containers whose name contains this."),
    pods: str = typer.Option("", "--pods", help="Kubernetes pods with this label, e.g. app=web."),
    namespace: str = typer.Option("", "--namespace", "-n", help="Kubernetes namespace."),
    context: str = typer.Option("", "--context", help="Kubernetes context."),
    first: int = typer.Option(
        0, "--first", min=0, help="Try this many first; go on only if all worked."
    ),
    max_failures: float = typer.Option(
        100.0, "--max-failures", min=0, max=100, help="Stop when more percent fail."
    ),
    parallel: int = typer.Option(
        20, "--parallel", min=1, max=500, help="How many at the same time."
    ),
    timeout: float = typer.Option(120.0, "--timeout", min=1, help="Seconds for each machine."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Do not ask first."),
    as_json: bool = typer.Option(False, "--json", help="Print the result as JSON."),
) -> None:
    """Run a command on many machines and see which ones differ.

    Instead of 200 outputs you get: 197 are the same, these 3 are not, and this is the
    difference. With --first 2 a bad command stops after two machines.

    Example: [cyan]loglens fleet --hosts servers.txt --first 2 "nginx -v; uptime"[/cyan]
    """
    from loglens.application import audit
    from loglens.application import fleet as engine

    if not ctx.args:
        ui.stop('Say what to run, for example: loglens fleet --hosts servers.txt "uptime"', 2)
    command = " ".join(ctx.args)
    if sum(map(bool, (hosts or hosts_file, docker, pods))) != 1:
        ui.stop("Say where: --host or --hosts, or --docker, or --pods.", 2)
    options = _kube_options(namespace, context)
    try:
        if docker:
            targets = engine.check_targets(engine.docker_targets(docker))
            make = lambda t: engine.docker_command(t, command)  # noqa: E731
        elif pods:
            targets = engine.check_targets(engine.pod_targets(pods, options))
            make = lambda t: engine.kubectl_command(t, command, options)  # noqa: E731
        else:
            listed = list(hosts)
            if hosts_file:
                with open(hosts_file, encoding="utf-8") as fh:
                    listed += [x.split("#", 1)[0].strip() for x in fh]
            targets = engine.check_targets(listed)
            make = lambda t: engine.ssh_command(t, command)  # noqa: E731
    except OSError as exc:
        ui.stop(f"{hosts_file}: {exc.strerror}", 2)
    except engine.TargetError as exc:
        ui.stop(str(exc), 2)
    if not targets:
        ui.stop("No machines match.", 2)
    if not as_json:
        ui.err.print(f"Run on [bold]{len(targets)}[/bold] machines: [bold]{escape(command)}[/bold]")
    if not ui.confirm("Go ahead?", yes):
        raise typer.Exit(1)
    count = 0

    def seen(_reply) -> None:
        nonlocal count
        count += 1
        if status:
            status.update(f"{count} of {len(targets)}")

    status = ui.err.status("starting") if ui.err.is_terminal and not as_json else None
    if status:
        status.start()
    try:
        result = engine.run_fleet(
            targets, make, parallel=parallel, timeout=timeout, first=first,
            max_failures=max_failures, seen=seen,
        )  # fmt: skip
    finally:
        if status:
            status.stop()
    bad = sum(len(g.targets) for g in result.groups if g.code) + len(result.unreachable)
    audit.record("fleet", command, f"{len(targets) - len(result.not_run)} machines, {bad} failed",
                 machines=targets[:200])  # fmt: skip
    if as_json:
        print(json.dumps({
            "command": command, "machines": len(targets), "failed": bad, "stopped": result.stopped,
            "groups": [{"machines": g.targets, "exit_code": g.code, "output": g.lines[:200],
                        "difference": g.difference[:200]} for g in result.groups],
            "unreachable": {r.target: (r.lines or ["timed out"])[-1] for r in result.unreachable},
            "not_run": result.not_run}))  # fmt: skip
        raise typer.Exit(1 if bad or result.not_run else 0)
    for i, group in enumerate(result.groups):
        n = len(group.targets)
        color = "red" if group.code else "green" if i == 0 else "yellow"
        note = f", exit code {group.code}" if group.code else ""
        title = f"{n} the same" if i == 0 else f"{n} different"
        if len(result.groups) == 1:
            title = f"All {n} the same" if n > 1 else group.targets[0]
        ui.out.print(
            f"\n[bold {color}]{escape(title)}{note}[/bold {color}]  [dim]{escape(_names(group.targets))}[/dim]"
        )
        if i == 0:
            for line in group.lines[:20]:
                ui.out.print(f"  {line}", markup=False)
            if len(group.lines) > 20:
                ui.out.print(f"  [dim]and {len(group.lines) - 20} more lines[/dim]")
        else:
            ui.patch("\n".join(group.difference[:20]))
    if result.unreachable:
        ui.out.print(f"\n[bold red]{len(result.unreachable)} not reachable[/bold red]")
        for reply in result.unreachable[:20]:
            ui.out.print(
                f"  {escape(reply.target)}: [dim]{escape((reply.lines or ['timed out'])[-1])}[/dim]"
            )
    if result.stopped:
        ui.out.print(
            f"\n[bold red]Stopped:[/bold red] {escape(result.stopped)}. {len(result.not_run)} machines were not touched."
        )
    raise typer.Exit(1 if bad or result.not_run else 0)


def _names(names: list[str], limit: int = 6) -> str:
    more = f" and {len(names) - limit} more" if len(names) > limit else ""
    return ", ".join(names[:limit]) + more


def cluster(
    selector: str = typer.Option(
        "", "--selector", "-l", help="Only pods with this label, e.g. app=web."
    ),
    namespace: str = typer.Option("", "--namespace", "-n", help="Kubernetes namespace."),
    context: str = typer.Option("", "--context", help="Kubernetes context."),
    docker: str = typer.Option(
        "", "--docker", help="Docker containers whose name contains this instead."
    ),
    since: str = typer.Option("1h", "--since", help="How far back to read, e.g. 30m or 2h."),
    sensitivity: str = typer.Option("normal", "--sensitivity", help="low | normal | high"),
    parallel: int = typer.Option(
        10, "--parallel", min=1, max=100, help="Logs read at the same time."
    ),
    limit: int = typer.Option(15, "--limit", min=1, help="How many problems to show."),
    as_json: bool = typer.Option(False, "--json", help="Print the result as JSON."),
) -> None:
    """Read the logs of a whole cluster and join equal problems across pods.

    Shows each problem once, with the pods it hits: all of them (the service is broken) or
    only a few (those pods are). Restarted pods are read from before their restart too.
    Uses your own kubectl and its rights; nothing is installed in the cluster.

    Example: [cyan]loglens cluster -n shop -l app=checkout --since 30m[/cyan]
    """
    import re

    from loglens.application import fleet as engine

    if not re.fullmatch(r"\d+[smh]", since):
        ui.stop("--since must look like 30m or 2h.", 2)
    if sensitivity not in ("low", "normal", "high"):
        ui.stop("--sensitivity must be low, normal or high.", 2)
    options = _kube_options(namespace, context)
    restarts: dict[str, int] = {}
    try:
        if docker:
            names = engine.check_targets(engine.docker_targets(docker))
            commands = {n: engine.docker_log_command(n, since) for n in names}
        else:
            names = engine.check_targets(engine.pod_targets(selector, options))
            restarts = engine.pod_restarts(selector, options)
            commands = {n: engine.pod_log_command(n, options, since, False) for n in names}
            commands |= {
                f"{n} (before restart)": engine.pod_log_command(n, options, since, True)
                for n in names if n in restarts
            }  # fmt: skip
    except engine.TargetError as exc:
        ui.stop(str(exc), 2)
    if not names:
        ui.stop("No running pods match.", 2)
    if not as_json:
        ui.err.print(f"[dim]Reading {len(commands)} logs[/dim]")
    with ThreadPoolExecutor(parallel) as pool:
        replies = dict(
            zip(
                commands,
                pool.map(lambda c: engine.ask("", c, 300.0), commands.values()),
                strict=True,
            )
        )
    report = engine.analyze_cluster(replies, sensitivity)
    report.restarted = restarts
    if as_json:
        print(json.dumps({"pods": names, "lines": report.lines, "restarted": restarts, "unreadable": report.failed,
                          "problems": [vars(p) for p in report.problems[:200]]}))  # fmt: skip
        return
    ui.out.print(
        f"\n[bold]{len(names)} pods[/bold], {report.lines:,} lines, {len(report.problems)} different problems"
    )
    if restarts:
        ui.out.print(
            "[bold yellow]Restarted:[/bold yellow] "
            + escape(", ".join(f"{p} ({n}x)" for p, n in restarts.items()))
        )
    total = len(replies) - len(report.failed)
    for p in report.problems[:limit]:
        where = (
            "[bold red]every pod[/bold red]"
            if len(p.pods) == total > 1
            else f"[yellow]{len(p.pods)} of {total}[/yellow]"
        )
        first = time.strftime(" since %H:%M:%S", time.gmtime(p.first)) if p.first else ""
        ui.out.print(f"\n[bold]{escape(p.level)}[/bold] {escape(p.message[:200])}")
        ui.out.print(f"  {where}, {p.count} times{first}  [dim]{escape(_names(p.pods, 4))}[/dim]")
    if len(report.problems) > limit:
        ui.out.print(f"\n{len(report.problems) - limit} more with --limit or --json")
    for pod, why in list(report.failed.items())[:10]:
        ui.out.print(f"[dim]not read: {escape(pod)}: {escape(why)}[/dim]")


def register(app: typer.Typer) -> None:
    app.command(context_settings=dict(ui.PASS_THROUGH), rich_help_panel=ui.AUTOMATION)(fleet)
    app.command(rich_help_panel=ui.AUTOMATION)(cluster)
