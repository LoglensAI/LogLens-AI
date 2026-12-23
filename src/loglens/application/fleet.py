"""Run one command on many machines and see which ones differ.

Results are grouped by what they say, not by machine: "197 of 200 are the same, these 3
are not, and this is the difference". A number such as the uptime, which is another one on
every machine, is no difference. A number that most machines agree on is, and so is a
version.
"""

from __future__ import annotations

import difflib
import re
import shlex
import subprocess
import time
from collections import Counter
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field

from loglens.detection.rundiff import normalise, strip_ansi

MAX_OUTPUT = 2_000_000
_SAFE = re.compile(r"^[A-Za-z0-9][\w.@:/\[\]-]*$")  # never starts with "-": no option smuggling


class TargetError(ValueError):
    """A machine name that is not one."""


@dataclass
class Reply:
    target: str
    code: int  # 124 = timed out, 255 = not reachable (ssh)
    lines: list[str]
    seconds: float


@dataclass
class Group:
    targets: list[str]
    code: int
    lines: list[str]  # of the first machine in the group
    difference: list[str] = field(default_factory=list)  # compared with the largest group
    odd: tuple = ()  # lines (by number) that make it differ from replies of the same form


@dataclass
class FleetResult:
    groups: list[Group]
    unreachable: list[Reply]
    not_run: list[str] = field(default_factory=list)
    stopped: str = ""


def check_targets(names: Iterable[str]) -> list[str]:
    out = []
    for name in dict.fromkeys(n.strip() for n in names):
        if not name:
            continue
        if not _SAFE.match(name):
            raise TargetError(f"'{name}' is not a machine name.")
        out.append(name)
    return out


def ssh_command(target: str, command: str) -> list[str]:
    return ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "--", target, command]


def docker_command(target: str, command: str) -> list[str]:
    return ["docker", "exec", target, "sh", "-c", command]


def kubectl_command(target: str, command: str, options: tuple[str, ...] = ()) -> list[str]:
    return ["kubectl", *options, "exec", target, "--", "sh", "-c", command]


def docker_targets(pattern: str) -> list[str]:
    return _listed(["docker", "ps", "--filter", f"name={pattern}", "--format", "{{.Names}}"])


def pod_targets(selector: str, options: tuple[str, ...] = ()) -> list[str]:
    where = ["-l", selector] if selector else []
    found = _listed(
        [
            "kubectl",
            *options,
            "get",
            "pods",
            *where,
            "--field-selector=status.phase=Running",
            "-o",
            "name",
        ]
    )
    return [x.removeprefix("pod/") for x in found]


def _listed(command: list[str]) -> list[str]:
    try:
        done = subprocess.run(command, capture_output=True, timeout=60, check=False)
    except FileNotFoundError:
        raise TargetError(f"{command[0]} is not installed here.") from None
    except subprocess.TimeoutExpired:
        raise TargetError(f"{shlex.join(command[:3])} did not answer.") from None
    if done.returncode != 0:
        raise TargetError(done.stderr.decode("utf-8", "replace").strip()[:300])
    return done.stdout.decode("utf-8", "replace").split()


def ask(target: str, command: list[str], timeout: float) -> Reply:
    started = time.monotonic()
    try:
        done = subprocess.run(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            timeout=timeout, check=False,
        )  # fmt: skip
        code, text = done.returncode, done.stdout[-MAX_OUTPUT:]
    except subprocess.TimeoutExpired as exc:
        code, text = 124, (exc.stdout or b"")[-MAX_OUTPUT:]
    except OSError as exc:
        code, text = 127, str(exc).encode()
    return Reply(
        target, code, text.decode("utf-8", "replace").splitlines(), time.monotonic() - started
    )


def run_fleet(
    targets: list[str],
    make: Callable[[str], list[str]],
    *,
    parallel: int = 20,
    timeout: float = 120.0,
    first: int = 0,
    max_failures: float = 100.0,
    seen: Callable[[Reply], None] = lambda _r: None,
) -> FleetResult:
    """Run on ``first`` machines, and on the others only if those went well."""
    replies: list[Reply] = []
    waves = [targets[:first], targets[first:]] if first else []
    if not waves:  # so that a bad command cannot reach everything before it is noticed
        waves = [targets] if max_failures >= 100 else [
            targets[i : i + parallel] for i in range(0, len(targets), parallel)
        ]  # fmt: skip
    stopped = ""
    with ThreadPoolExecutor(max_workers=max(1, parallel)) as pool:
        for number, wave in enumerate(waves):
            jobs = [pool.submit(ask, t, make(t), timeout) for t in wave]
            for job in as_completed(jobs):
                replies.append(job.result())
                seen(replies[-1])
            bad = sum(r.code != 0 for r in replies)
            if number + 1 == len(waves) or not wave:
                continue
            if first and number == 0 and bad:
                stopped = f"{bad} of the first {len(wave)} failed"
            elif 100 * bad / len(targets) > max_failures:
                stopped = f"{bad} failed, more than the {max_failures:g}% you allow"
            if stopped:
                break
    asked = {r.target for r in replies}
    order = {t: i for i, t in enumerate(targets)}
    replies.sort(key=lambda r: order[r.target])
    result = group_replies(replies)
    result.not_run = [t for t in targets if t not in asked]
    result.stopped = stopped
    return result


def group_replies(replies: list[Reply]) -> FleetResult:
    unreachable = [r for r in replies if r.code in (124, 127, 255) and len(r.lines) <= 3]
    alike: dict[tuple[int, tuple[str, ...]], list[Reply]] = {}
    for reply in replies:
        if reply not in unreachable:
            masked = tuple(normalise(x) for x in _own_lines(reply))
            alike.setdefault((reply.code, masked), []).append(reply)
    groups: dict[tuple, Group] = {}
    for key, members in alike.items():
        for reply, odd in zip(members, _odd_lines(members), strict=True):
            if (key, odd) in groups:
                groups[key, odd].targets.append(reply.target)
            else:
                groups[key, odd] = Group([reply.target], reply.code, reply.lines, odd=odd)
    ordered = sorted(groups.values(), key=lambda g: -len(g.targets))
    for group in ordered[1:]:
        group.difference = _difference(ordered[0], group)
    return FleetResult(ordered, unreachable)


_VERSION = re.compile(
    r"(?<![\d.])v?\d+\.\d+(?:\.\d+)?(?:[-+~][\w.+~-]+)?(?![\d.]|\s*(?:%|[KMGT]i?B?\b|ms\b|s\b))"
)
_VERSION_LINE = re.compile(r"(?i)version|release|\bv\d")


def _own_lines(reply: Reply) -> list[str]:
    # As a whole word only: a machine may be called "a" or "db".
    name = re.compile(rf"(?<![\w-]){re.escape(reply.target)}(?![\w-])")
    lines = (name.sub("<machine>", strip_ansi(x)).strip() for x in reply.lines)
    return [x for x in lines if x]


def _odd_lines(members: list[Reply]) -> list[tuple]:
    """For replies of equal form: what in each one differs from what most of them say."""
    texts = [_own_lines(m) for m in members]
    odd: list[list] = [[] for _ in members]
    for number, column in enumerate(zip(*texts, strict=True)):
        counts = Counter(column)
        if len(counts) == 1:
            continue
        usual, times = counts.most_common(1)[0]
        agreed = times >= 2 and times >= 0.6 * len(members)
        for i, text in enumerate(column):
            if agreed and text != usual:
                odd[i].append((number, text))
            elif not agreed and _VERSION_LINE.search(text):
                odd[i].append((number, tuple(_VERSION.findall(text))))
    return [tuple(x) for x in odd]


def _difference(usual: Group, other: Group) -> list[str]:
    a = _own_lines(Reply(usual.targets[0], 0, usual.lines, 0))
    b = _own_lines(Reply(other.targets[0], 0, other.lines, 0))
    if [normalise(x) for x in a] == [normalise(x) for x in b]:  # only numbers differ
        numbers = sorted({n for n, _text in (*usual.odd, *other.odd)})
        return [line for n in numbers for line in (f"- {a[n]}", f"+ {b[n]}")]
    out = []
    matcher = difflib.SequenceMatcher(
        None, [normalise(x) for x in a], [normalise(x) for x in b], autojunk=False
    )
    for kind, i1, i2, j1, j2 in matcher.get_opcodes():
        if kind != "equal":
            out += [f"- {x}" for x in a[i1:i2]] + [f"+ {x}" for x in b[j1:j2]]
    return out


# --------------------------------------------------------------------------- #
# Logs of a whole cluster
# --------------------------------------------------------------------------- #


@dataclass
class ClusterProblem:
    level: str
    message: str
    count: int
    pods: list[str]
    first: float | None


@dataclass
class ClusterReport:
    pods: list[str]
    lines: int
    problems: list[ClusterProblem]
    failed: dict[str, str]  # pod -> why its log could not be read
    restarted: dict[str, int] = field(default_factory=dict)


def pod_restarts(selector: str, options: tuple[str, ...]) -> dict[str, int]:
    where = ["-l", selector] if selector else []
    path = (
        "{range .items[*]}{.metadata.name}={.status.containerStatuses[*].restartCount}{'\\n'}{end}"
    )
    try:
        rows = subprocess.run(
            ["kubectl", *options, "get", "pods", *where, "-o", f"jsonpath={path}"],
            capture_output=True, timeout=60, check=False,
        ).stdout.decode("utf-8", "replace").splitlines()  # fmt: skip
    except (OSError, subprocess.TimeoutExpired):
        return {}
    out = {}
    for row in rows:
        name, _, counts = row.partition("=")
        total = sum(int(n) for n in counts.split() if n.isdigit())
        if name and total:
            out[name] = total
    return out


def pod_log_command(pod: str, options: tuple[str, ...], since: str, previous: bool) -> list[str]:
    return ["kubectl", *options, "logs", pod, "--all-containers", "--timestamps", f"--since={since}",
            *(["--previous"] if previous else [])]  # fmt: skip


def docker_log_command(name: str, since: str) -> list[str]:
    return ["docker", "logs", "--timestamps", "--since", since, name]


_STAMP = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d+)?(?:Z|[+-]\d\d:\d\d) ?")


def analyze_cluster(logs: dict[str, Reply], sensitivity: str = "normal") -> ClusterReport:
    """Find problems in every log, then join equal ones across all pods."""
    from loglens.application.api import analyze
    from loglens.detection.templates import parse_timestamp, template_key

    failed = {p: (r.lines or ["no answer"])[-1][:200] for p, r in logs.items() if r.code != 0}
    joined: dict[tuple[str, str], ClusterProblem] = {}
    total = 0
    for pod, reply in logs.items():
        if reply.code != 0:
            continue
        lines: list[str] = []
        stamps: dict[str, float | None] = {}
        for line in reply.lines:
            m = _STAMP.match(line)
            text = line[m.end() :] if m else line
            if not text.strip():
                continue
            own = parse_timestamp(text[:40]) is not None or text.lstrip().startswith("{")
            lines.append(text if own or not m else f"{m[1].replace('T', ' ')} {text}")
            if m:
                stamps.setdefault(template_key(text), parse_timestamp(m[1]))
        total += len(lines)
        if not lines:
            continue
        result = analyze(lines=lines, sensitivity=sensitivity)
        for a in result.anomalies:
            key = (a.level.upper(), template_key(a.message))
            when = parse_timestamp(a.timestamp) if a.timestamp else None
            when = when if when is not None else stamps.get(template_key(a.message))
            found = joined.get(key)
            if found is None:
                found = joined[key] = ClusterProblem(a.level.upper(), a.message, 0, [], when)
            found.count += 1
            if pod not in found.pods:
                found.pods.append(pod)
            if when is not None and (found.first is None or when < found.first):
                found.first = when
    from loglens.domain.severity import get_severity

    problems = sorted(
        joined.values(), key=lambda p: (-get_severity(p.level), -len(p.pods), -p.count)
    )
    return ClusterReport(list(logs), total, problems, failed)
