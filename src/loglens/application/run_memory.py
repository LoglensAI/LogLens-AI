"""Remember how a command behaved, and find out what broke it.

``RunMemory.finished`` is called after every ``loglens run``. It stores the
state of the last good run, compares a failing run with it, and notices when a
failure has been fixed. ``find_cause`` then proves which change is to blame by
running the command again in private copies of the project (see
``infrastructure.project_state``), and ``take_out`` removes only that change
from the real project.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path

from loglens.application.baseline_store import default_state_dir
from loglens.detection.rundiff import (
    failed_tests,
    failure_lines,
    headline,
    line_key,
    new_lines,
    same_failure,
    signature,
    strip_ansi,
)
from loglens.domain.delta import FAIL, PASS, UNCLEAR, BudgetSpent, Isolation, isolate
from loglens.domain.redact import redact
from loglens.infrastructure.project_state import (
    Change,
    Project,
    Snapshot,
    StateError,
    Trial,
    Workshop,
    install,
    interpreter,
    remove_tree,
    set_dotenv,
)

MAX_KNOWN = 50_000  # lines remembered per command
GOOD_RUNS = 5  # a line not seen in this many good runs counts as new again
MAX_FIXES = 500
MAX_STATES = 30
MAX_TESTS = 30  # failing tests that are run again on their own
MAX_PATCH = 4_000  # characters of a learned fix
# Ended by Ctrl-C, a closed terminal or a plain `kill`: says nothing about the project.
_STOPPED = {-1, -2, -15, 129, 130, 143}
HISTORY_STEPS = (0, 1, 3, 8, 20, 50)


def run_state_dir() -> Path:
    if os.environ.get("LOGLENS_STATE_DIR"):
        return Path(default_state_dir()) / "run"
    return Path(default_state_dir()).parent / "run"


def _load(path: Path, default):
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, type(default)) else default
    except (OSError, ValueError):
        return default


def tally(state: Path, **add: float) -> None:
    """Add to this year's counters, which `loglens wrapped` shows."""
    path = state / "stats.json"
    stats = _load(path, {})
    year = stats.setdefault(str(time.localtime().tm_year), {})
    for name, amount in add.items():
        year[name] = round(year.get(name, 0) + amount, 1)
    _save(path, stats)


def _save(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh)
    os.replace(tmp, path)


@dataclass
class Outcome:
    """What ``loglens run`` has to say about a finished command."""

    code: int
    seconds: float
    status: str  # "good" | "failed" | "ignored"
    headline: str = ""
    lines: int = 0
    fresh: list[str] = field(default_factory=list)
    had_good: bool = False
    good_when: float = 0.0
    changes: list[Change] = field(default_factory=list)
    past_fix: dict | None = None
    learned: list[str] = field(default_factory=list)
    flaky: int = 0


class RunMemory:
    def __init__(self, cwd: str, state_dir: Path | None = None):
        self.state = state_dir or run_state_dir()
        self.project = Project(cwd, self.state)

    def _key(self, argv: Sequence[str]) -> str:
        where = self.project.cwd.relative_to(self.project.root).as_posix()
        return hashlib.sha256(json.dumps([where, list(argv)]).encode()).hexdigest()[:16]

    def _file(self, argv: Sequence[str]) -> Path:
        return self.project.dir / f"cmd-{self._key(argv)}.json"

    @property
    def fixes_file(self) -> Path:
        return self.state / "fixes.json"

    def finished(
        self,
        argv: Sequence[str],
        shell: bool,
        code: int,
        lines: Sequence[str],
        seconds: float,
        before: Snapshot,
    ) -> Outcome:
        """Store a run and compare it with the earlier ones."""
        if code in _STOPPED:
            return Outcome(code, seconds, "ignored", lines=len(lines))
        path, key = self._file(argv), self._key(argv)
        record = _load(path, {})
        good = record.get("good")
        known: dict[str, int] = record.get("known", {})
        fixes = _load(self.fixes_file, [])
        now = time.time()

        tally(self.state, runs=1, failed=int(code != 0))
        if code == 0:
            out = Outcome(code, seconds, "good", lines=len(lines), had_good=bool(good))
            for broke in record.get("broke", []):
                self._learn(broke, before, argv, fixes, out)
            if out.learned:
                tally(self.state, fixed=1)
            if record.get("broke"):
                _save(self.fixes_file, fixes[-MAX_FIXES:])
            count = record.get("count", 0) + 1
            known.update({line_key(x): count for x in lines[-MAX_KNOWN:]})
            known = {k: n for k, n in known.items() if n > count - GOOD_RUNS}
            self.project.keep(f"good/{key}", before.tree)
            self._remember_state(before.tree, argv, now)
            _save(
                path,
                {
                    "argv": list(argv),
                    "shell": shell,
                    "by": self._who(record),
                    "count": count,
                    "known": known,
                    "good": {"when": now, "seconds": seconds, "snapshot": before.to_json()},
                },
            )
            return out

        sig = signature(lines, known)
        out = Outcome(
            code,
            seconds,
            "failed",
            headline=headline(lines, known),
            lines=len(lines),
            fresh=new_lines(lines, known) if good else failure_lines(lines),
            had_good=bool(good),
        )
        if good:
            out.good_when = good["when"]
            out.changes = self.project.changes(Snapshot.from_json(good["snapshot"]), before)
        out.past_fix = recall(sig, fixes)
        # Each different failure on the way to a working run gets its own fix.
        broke = [b for b in record.get("broke", []) if b["signature"] != sig][-4:]
        broke.append(
            {
                "signature": sig,
                "headline": redact(out.headline),
                "snapshot": before.to_json(),
                "when": now,
            }
        )
        self.project.keep(f"bad/{key}", before.tree)
        record.update(argv=list(argv), shell=shell, broke=broke, by=self._who(record))
        record["failed"] = {
            "seconds": seconds,
            "signature": sig,
            "when": now,
            "code": code,
            "tests": failed_tests(lines)[:MAX_TESTS],
        }
        _save(path, record)
        _save(self.project.dir / "last.json", {"argv": list(argv), "shell": shell})
        return out

    @staticmethod
    def _who(record: dict) -> str:
        """Who may repeat this command: once a person ran it, it stays theirs."""
        person = not os.environ.get("LOGLENS_RUN_BY")
        return "" if person or (record and not record.get("by")) else os.environ["LOGLENS_RUN_BY"]

    # -- going back ---------------------------------------------------------- #

    def _remember_state(self, tree: str, argv: Sequence[str], when: float) -> None:
        """Keep the last states in which something worked, newest first."""
        path = self.project.dir / "states.json"
        states = _load(path, [])
        command = redact(command_text(argv))
        if states and states[0]["tree"] == tree:
            if command not in states[0]["commands"]:
                states[0]["commands"] = [command, *states[0]["commands"]][:5]
            states[0]["when"] = when
        else:
            states.insert(0, {"tree": tree, "commands": [command], "when": when})
        for n, state in enumerate(states[:MAX_STATES]):
            self.project.keep(f"state/{n}", state["tree"])
        _save(path, states[:MAX_STATES])

    def states(self) -> list[dict]:
        found = _load(self.project.dir / "states.json", [])
        return [s for s in found if self.project.has_tree(s["tree"])]

    def rewind(self, tree: str) -> tuple[list[str], str]:
        """Put the project's files back to ``tree``. Returns the files and the tree before.

        Git history, the staging area and ignored files are not touched.
        """
        now = self.project.store_files()
        self.project.keep("before-rewind", now)
        files = self.project.restore(now, tree)
        _save(self.project.dir / "before-rewind.json", {"tree": now, "when": time.time()})
        return files, now

    def before_rewind(self) -> str:
        return str(_load(self.project.dir / "before-rewind.json", {}).get("tree", ""))

    def _learn(
        self, broke: dict, now: Snapshot, argv: Sequence[str], fixes: list, out: Outcome
    ) -> None:
        then = Snapshot.from_json(broke["snapshot"])
        if not broke["signature"]:
            return
        try:
            changes = self.project.changes(then, now)
        except StateError:
            return
        if not changes:
            out.flaky += 1
            return
        what = summarise(changes)
        for fix in fixes:
            if fix["signature"] == broke["signature"] and fix["what"] == what:
                fix["worked"] += 1
                fix["when"] = time.time()
                out.learned = what
                return
        patch = self.project.git("diff", "--no-color", "-U1", then.tree, now.tree, check=False)
        text = redact(patch.decode("utf-8", "replace"))
        fixes.append(
            {
                "signature": broke["signature"],
                "headline": broke["headline"],
                "what": what,
                "patch": text if len(text) <= MAX_PATCH else "",
                "command": redact(" ".join(argv)),
                "project": self.project.root.name,
                "when": time.time(),
                "worked": 1,
            }
        )
        out.learned = what

    def expected_effort(self, argv: Sequence[str], shell: bool) -> tuple[float, int]:
        """(seconds the command took, failing tests that can be run on their own)."""
        failed = _load(self._file(argv), {}).get("failed", {})
        tests = failed.get("tests", [])
        alone = only_these_tests(argv, tests, self.project.cwd) if not shell else None
        return failed.get("seconds", 0.0), len(tests) if alone else 0

    # -- finding the cause --------------------------------------------------- #

    def last_failure(self) -> tuple[list[str], bool]:
        last = _load(self.project.dir / "last.json", {})
        if not last:
            raise StateError(
                "No failed command recorded in this project yet. Run one with `loglens run` first."
            )
        return last["argv"], bool(last.get("shell"))

    def find_cause(
        self,
        argv: Sequence[str],
        shell: bool = False,
        *,
        since: str = "",
        max_runs: int = 60,
        max_seconds: float = 900.0,
        sealed: bool = False,
        progress: Callable[[str, int], None] = lambda _msg, _runs: None,
    ) -> Cause:
        """Prove which change since the last good state makes the command fail."""
        record = _load(self._file(argv), {})
        now = self.project.snapshot(argv)
        known = record.get("known", {})
        good = record.get("good")
        starts: list[tuple[str, str, list[Change]]] = []  # (label, tree, changes)
        if good and not since:
            snap = Snapshot.from_json(good["snapshot"])
            if self.project.has_tree(snap.tree):
                starts.append(("the last good run", snap.tree, self.project.changes(snap, now)))
        if since:
            past = [self.project.tree_of(since)]
        else:
            past = self.project.past_trees(HISTORY_STEPS) if not starts else []
        for commit, committed in past:
            tree = self.project.as_on_disk(committed, now.tree)
            changes = self.project.file_changes(tree, now.tree, read_project=True)
            starts.append((f"commit {commit}", tree, changes))
        cause = Cause(argv=list(argv), started=time.time())
        if not starts:
            cause.verdict = "no-baseline"
            return cause
        seconds = max(record.get(k, {}).get("seconds", 0) for k in ("good", "failed"))
        timeout = max(30.0, seconds * 5 + 10)
        search = _Search(
            self, argv, shell, now, known, timeout, max_runs, max_seconds, progress, cause
        )
        cause.from_commits = not (good and not since) and not since
        search.sealed = sealed
        search.good_head = good["snapshot"].get("head", "") if good and not since else ""
        # A failure seen in the real folder must also be the one seen in the copy.
        recorded = record.get("failed", {}).get("signature")
        broke = record.get("broke") or []
        if not broke or broke[-1]["snapshot"].get("tree") != now.tree:
            recorded = None
        if recorded and not shell:
            search.tests = record["failed"].get("tests", [])
        try:
            search.go(starts, recorded)
        except BudgetSpent:
            cause.verdict = cause.verdict or "budget"
        cause.seconds = time.time() - cause.started
        if cause.verdict == "found":
            tally(self.state, blamed=1, blame_seconds=cause.seconds)
            _save(
                self.project.dir / "cause.json",
                {
                    "argv": list(argv),
                    "shell": shell,
                    "tree": now.tree,
                    "prefix": now.prefix,
                    "changes": [asdict(c) for c in search.changes],
                    "culprits": [asdict(c) for c in [*cause.culprits, *cause.also]],
                    "confirmed": cause.removal_fixes,
                    "check": search.argv if search.tests else None,
                },
            )
            self.project.keep("cause/new", now.tree)
            if (
                good and not since and self.project.has_tree(search.base_tree)
            ):  # else it is one of the user's commits
                self.project.keep("cause/old", search.base_tree)
        return cause

    # -- taking the cause out ------------------------------------------------ #

    def undo_plan(self) -> UndoPlan:
        data = _load(self.project.dir / "cause.json", {})
        if not data:
            raise StateError("Nothing to undo yet. `loglens blame` finds the cause first.")
        to_change = lambda d: Change(**{**d, "span": tuple(d["span"]) if d["span"] else None})  # noqa: E731
        culprits = [to_change(d) for d in data["culprits"]]
        changes = [to_change(d) for d in data["changes"]]
        plan = UndoPlan(data["argv"], data["shell"], data["prefix"], culprits)
        plan.check = data.get("check") or []
        files = self.project.contents_without(culprits, changes)
        for rel, content in files.items():
            path = self.project.root / rel
            expected = next(c.new for c in changes if c.name == rel and c.kind in ("lines", "file"))
            actual = path.read_bytes() if path.exists() else None
            want = self.project.blob(expected) if expected else None
            if actual != want:
                lf = actual.replace(b"\r\n", b"\n") if actual is not None else None
                if lf is None or lf != want:
                    raise StateError(
                        f"{rel} was edited after the check. Run `loglens blame` again."
                    )
                content = content.replace(b"\n", b"\r\n") if content is not None else None
            plan.files[rel] = content
        for c in culprits:
            if c.kind == "dotenv" and c.testable:
                path = self.project.root / c.file
                text = plan.files.get(c.file) or path.read_bytes()
                plan.files[c.file] = set_dotenv(
                    text.decode("utf-8", "replace"), c.name, c.old
                ).encode()
            elif c.kind == "package" and c.old:
                plan.packages.append((c.name, c.old, c.new))
            elif c.kind == "env":
                plan.by_hand.append(c)
        return plan

    def take_out(self, plan: UndoPlan) -> Callable[[], None]:
        """Apply the plan to the real project. Returns a function that reverts it."""
        saved: dict[str, bytes | None] = {}
        backup = self.project.dir / "backup" / time.strftime("%Y%m%d-%H%M%S")

        def write(rel: str, content: bytes | None) -> None:
            path = self.project.root / rel
            if content is None:
                path.unlink(missing_ok=True)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)

        python = interpreter(Path(plan.prefix)) if plan.prefix else None

        def put_back() -> None:
            for rel, content in saved.items():
                write(rel, content)
            pins = [f"{n}=={new}" for n, _old, new in plan.packages if new]
            if pins and python:
                install(python, ["--no-deps", *pins])

        for rel, content in plan.files.items():
            path = self.project.root / rel
            saved[rel] = path.read_bytes() if path.exists() else None
            # A .env file is changed back in place but never copied: it may hold secrets.
            if saved[rel] is not None and not Path(rel).name.startswith(".env"):
                (backup / rel).parent.mkdir(parents=True, exist_ok=True)
                (backup / rel).write_bytes(saved[rel] or b"")
            write(rel, content)
        if plan.packages:
            pins = [f"{n}=={old}" for n, old, _new in plan.packages]
            if not python or not install(python, ["--no-deps", *pins]):
                put_back()
                raise StateError("Could not install " + " ".join(pins) + ". Nothing was changed.")
        plan.backup = str(backup) if backup.exists() else ""
        return put_back

    def forget(self) -> None:
        remove_tree(self.project.dir)


@dataclass
class UndoPlan:
    argv: list[str]
    shell: bool
    prefix: str
    culprits: list[Change]
    files: dict[str, bytes | None] = field(default_factory=dict)
    packages: list[tuple[str, str, str | None]] = field(default_factory=list)
    by_hand: list[Change] = field(default_factory=list)
    backup: str = ""
    check: list[str] = field(default_factory=list)  # only the failing tests


@dataclass
class Cause:
    """Result of :meth:`RunMemory.find_cause`.

    Verdicts: ``found`` (with proof); ``narrowed`` (the cause is probably among
    ``culprits``, but neither check confirmed it); ``passes`` (the current state works in a copy: flaky, or
    already fixed); ``outside`` (the good state fails now too); ``no-change``;
    ``differs`` (the current state fails in another way in a clean copy);
    ``cannot-copy`` (the good state does not work in a copy); ``no-baseline``; ``budget``.
    """

    argv: list[str]
    verdict: str = ""
    culprits: list[Change] = field(default_factory=list)
    patches: list[str] = field(default_factory=list)
    also: list[Change] = field(default_factory=list)  # must be taken out together with them
    compared_with: str = ""
    considered: int = 0
    untestable: list[Change] = field(default_factory=list)
    adding_breaks: bool | None = None  # good state + culprits fails
    removal_fixes: bool | None = None  # current state - culprits passes
    exact: bool = True  # False: the budget ended before the smallest set was found
    headline: str = ""
    detail: str = ""
    runs: int = 0
    seconds: float = 0.0
    started: float = 0.0
    shared: list[str] = field(default_factory=list)
    from_commits: bool = False  # there was no good run; earlier commits were tried
    only_tests: int = 0  # failing tests that were run instead of the whole suite


def only_these_tests(argv: Sequence[str], tests: Sequence[str], cwd: Path) -> list[str] | None:
    """The same pytest command for ``tests`` only, or None if it is not pytest."""
    if not tests:
        return None
    at = next(
        (
            i
            for i, a in enumerate(argv)
            if re.fullmatch(r"(?:py\.?test|pytest-3)(?:\.exe)?", re.split(r"[\\/]", a)[-1])
            and (i == 0 or argv[i - 1] in ("-m", "run", "--"))
        ),
        None,
    )
    if at is None:
        return None
    out = list(argv[: at + 1])
    for i, arg in enumerate(argv[at + 1 :], at + 1):
        value_of = argv[i - 1] if i > at + 1 and argv[i - 1].startswith("-") else ""
        takes_value = value_of in _PYTEST_VALUES
        if arg.startswith("--cov"):  # a coverage floor cannot hold for a few tests
            continue
        if not takes_value and not arg.startswith("-") and (cwd / arg.split("::")[0]).exists():
            continue  # a folder, file or test to run: replaced by the list
        out.append(arg)
    return [*out, *tests]


_PYTEST_VALUES = {
    "-c", "-k", "-m", "-n", "-o", "-p", "-r", "-W", "--basetemp", "--confcutdir", "--deselect",
    "--durations", "--ignore", "--ignore-glob", "--junitxml", "--log-file", "--maxfail",
    "--rootdir", "--tb", "--timeout",
}  # fmt: skip


class _Search:
    def __init__(
        self, memory, argv, shell, now, known, timeout, max_runs, max_seconds, progress, cause
    ):
        self.memory: RunMemory = memory
        self.argv, self.shell, self.now, self.known = argv, shell, now, known
        self.timeout, self.max_runs = timeout, max_runs
        self.deadline = time.time() + max_seconds
        self.progress, self.cause = progress, cause
        self.changes: list[Change] = []
        self.base_tree = ""
        self.sig: list[str] = []
        self.note = ""
        self.output: list[str] = []
        self.good_head = ""
        self.tests: list[str] = []
        self.sealed = False

    def trial(self, shop: Workshop, applied: Sequence[Change]) -> Trial:
        if self.cause.runs >= self.max_runs or time.time() > self.deadline:
            raise BudgetSpent
        self.cause.runs += 1
        self.progress(self.note, self.cause.runs)
        left = max(1.0, self.deadline - time.time())
        shop.argv = list(self.argv)
        trial = shop.run(applied, min(self.timeout, left))
        if trial.code is None and left < self.timeout:
            raise BudgetSpent
        if self.tests and trial.code == 4:
            trial = self._without_missing(shop, applied, trial)
        return trial

    def _without_missing(self, shop: Workshop, applied: Sequence[Change], trial: Trial) -> Trial:
        """pytest refuses to start when one of the listed tests does not exist (yet)."""
        text = "\n".join(x for x in trial.lines if "not found: " in x).replace("\\", "/")
        gone = [t for t in self.tests if t in text or (f"not found: {t.split('::')[0]}" in text)]
        if not gone:
            return trial
        there = [a for a in self.argv if a not in gone]
        if len(gone) == len(self.tests):  # none of the failing tests is there to fail
            return Trial(0, trial.lines, trial.seconds)
        shop.argv = there
        return shop.run(applied, self.timeout)

    def judge(self, trial: Trial) -> str:
        if trial.code == 0:
            return PASS
        if trial.code is None:
            return UNCLEAR
        return FAIL if same_failure(self.sig, signature(trial.lines, self.known)) else UNCLEAR

    def shop(self, tree: str, changes: Sequence[Change]) -> Workshop:
        shop = Workshop(
            self.memory.project,
            self.argv,
            base_tree=tree,
            changes=changes,
            prefix=self.now.prefix,
            overlays=self.memory.state / "packages",
            shell=self.shell,
            sealed=self.sealed,
        )
        self.cause.shared = shop.shared
        return shop

    def go(self, starts, recorded) -> None:
        cause = self.cause
        # 1. The current state must fail in a copy, in the same way.
        label, tree, changes = starts[0]
        self.note = "checking that it fails in a private copy"
        whole = self.argv
        alone = only_these_tests(whole, self.tests, self.memory.project.cwd)
        with self.shop(tree, changes) as shop:
            if alone:
                self.argv = alone
                first = self.trial(shop, changes)
                sig = signature(first.lines, self.known)
                if first.code not in (1, 2) or not same_failure(sig, recorded or []):
                    alone = None  # they only fail together with other tests
            if not alone:
                self.argv, self.tests = whole, []
                first = self.trial(shop, changes)
        cause.only_tests = len(self.tests)
        if first.code == 0:
            cause.verdict = "passes"
            return
        self.output = first.lines
        self.sig = signature(first.lines, self.known)
        cause.headline = headline(first.lines, self.known)
        if first.code is None or (recorded and not same_failure(self.sig, recorded)):
            cause.verdict = "differs"
            cause.detail = cause.headline
            return
        # 2. Some earlier state must pass.
        last = UNCLEAR
        for label, tree, changes in starts:
            testable = [c for c in changes if c.testable]
            cause.untestable = [c for c in changes if not c.testable]
            if not testable:
                last = FAIL
                continue
            self.note = f"checking {label}"
            try:
                with self.shop(tree, changes) as shop:
                    result = self.trial(shop, [])
                    last = self.judge(result)
                if last == PASS:
                    cause.compared_with = label
                    cause.considered = len(testable)
                    tree, changes = self._latest_good_commit(tree, changes)
                    self.changes, self.base_tree = list(changes), tree
                    with self.shop(tree, changes) as shop:
                        self._narrow(shop, [c for c in changes if c.testable])
                    return
                    if last == UNCLEAR:
                        cause.detail = headline(result.lines, self.known)
            except StateError as exc:
                cause.detail, last = str(exc), UNCLEAR
        if not any(c for _l, _t, c in starts):
            cause.verdict = "no-change"
        elif last == FAIL:
            cause.verdict = "outside"
        else:
            cause.verdict = "cannot-copy"

    def _latest_good_commit(self, tree: str, changes: list[Change]) -> tuple[str, list[Change]]:
        """Move the starting point to the newest commit that still works.

        Commits are states that really existed, so unlike mixtures they rarely break
        for reasons of their own.
        """
        project = self.memory.project
        commits = project.commits_after(self.good_head)
        settings = [c for c in changes if c.kind not in ("lines", "file")]

        def attempt(target: str) -> list[Change] | None:
            mine = project.file_changes(target, self.now.tree, read_project=True) + settings
            if not any(c.testable for c in mine):
                return None
            with self.shop(target, mine) as shop:
                return mine if self.judge(self.trial(shop, [])) == PASS else None

        best = (tree, changes)
        self.note = "checking your commits"
        if commits:
            found = attempt(commits[-1])
            if found is not None:
                return commits[-1], found
            low, high = 0, len(commits) - 1
            while low < high:
                middle = (low + high) // 2
                found = attempt(commits[middle])
                if found is not None:
                    best, low = (commits[middle], found), middle + 1
                else:
                    high = middle
        return best

    def _suspects(self, pool: Sequence[Change]) -> list[str]:
        """Changed files that the failure output mentions, last mentioned first."""
        text = "\n".join(strip_ansi(x) for x in self.output).replace("\\", "/")
        files = {c.name for c in pool if c.kind in ("lines", "file")}
        found = {f: text.rfind(f) for f in files}
        return [f for f, at in sorted(found.items(), key=lambda x: -x[1]) if at >= 0][:6]

    def _nearest_first(self, name: str, mine: list[Change]) -> list[Change]:
        """Edits of a file, those closest to a line number in the output first."""
        text = "\n".join(strip_ansi(x) for x in self.output).replace("\\", "/")
        spots = re.findall(re.escape(name) + r"(?::|\(|\"?, line )(\d+)", text)
        lines = [int(x) - 1 for x in spots]

        def distance(c: Change) -> int:
            if not c.span or not lines:
                return 0
            first, last = c.span[2], c.span[2] + max(0, c.span[3] - 1)
            return min(max(first - n, n - last, 0) for n in lines)

        return sorted(mine, key=distance)

    def _isolate(self, shop: Workshop, left: list[Change]):
        """Find the guilty changes in ``left``: likely files first, then all files."""

        def run(applied: Sequence[Change]) -> str:
            chosen = set(applied)
            return self.judge(self.trial(shop, [c for c in left if c in chosen]))

        def group(c: Change) -> tuple[str, str]:
            return ("file", c.name) if c.kind in ("lines", "file") else (c.kind, c.file + c.name)

        groups: dict[tuple[str, str], list[Change]] = {}
        for c in left:
            groups.setdefault(group(c), []).append(c)
        if len(groups) > 1:
            tangled: list[Change] = []
            for name in self._suspects(left):
                mine = groups[("file", name)]
                rest = [c for c in left if c not in mine]
                result = run(rest)
                if result == PASS:
                    found = isolate(mine, lambda some, rest=rest: run([*rest, *some]))  # type: ignore[misc]
                    found.without = [*rest, *found.without]
                    return found
                if result == UNCLEAR and len(mine) > 1:
                    tangled += self._nearest_first(name, mine)
            # The old file does not fit the rest of the code. Take single edits out.
            for c in tangled[:20]:
                rest = [x for x in left if x != c]
                if run(rest) == PASS:
                    return Isolation([c], rest)
            by_file = isolate(list(groups), lambda some: run([c for g in some for c in groups[g]]))
            mine = [c for g in by_file.culprit for c in groups[g]]
            rest = [c for g in by_file.without for c in groups[g]]
            if not by_file.complete or len(mine) == len(left):
                if by_file.complete:
                    return isolate(left, run)
                return Isolation(mine, rest, complete=False)
            found = isolate(mine, lambda some: run([*rest, *some]))
            found.without = [*rest, *found.without]
            return found
        return isolate(left, run)

    def _narrow(self, shop: Workshop, changes: list[Change]) -> None:
        """Isolate causes until taking them all out makes the command pass."""
        cause = self.cause
        cause.verdict = "found"
        pool = list(changes)  # every piece in play; a split block is replaced by its lines
        while len(cause.culprits) < 8:
            left = [c for c in pool if c not in cause.culprits]
            what = "narrowing down" if not cause.culprits else "looking for another cause in"
            self.note = f"{what} {len(left)} change{'s' if len(left) != 1 else ''}"
            try:
                found = self._isolate(shop, left)
            except BudgetSpent:
                found = Isolation(left, [], complete=False)
            if not found.complete:
                cause.exact = False
                cause.culprits += found.culprit
                break
            guilty, pool = self._finer(shop, found.without, found.culprit, pool)
            cause.culprits += guilty
            self.note = "proving it"
            try:
                rest = self.judge(self.trial(shop, [c for c in pool if c not in cause.culprits]))
            except BudgetSpent:
                break
            cause.removal_fixes = rest == PASS
            if rest != FAIL:
                break
        if cause.removal_fixes is False:
            self._widen(shop, pool)
        if cause.exact:
            self.note = "proving it"
            try:
                cause.adding_breaks = self.judge(self.trial(shop, cause.culprits)) == FAIL
            except BudgetSpent:
                pass
        if not cause.adding_breaks and not cause.removal_fixes:
            cause.verdict = "narrowed"  # nothing is claimed without proof
        self.changes = shop.changes
        cause.culprits.sort(key=lambda c: (c.kind != "lines", c.name, c.span or (0,)))
        cause.patches = [describe_lines(self.memory.project, c) for c in cause.culprits]

    def _finer(
        self, shop: Workshop, without: list[Change], guilty: list[Change], pool: list[Change]
    ) -> tuple[list[Change], list[Change]]:
        """Split a guilty block of rewritten lines into single lines."""
        if len(guilty) != 1 or guilty[0].span is None:
            return guilty, pool
        c = guilty[0]
        a, an, b, bn = guilty[0].span
        if an != bn or not 1 < an <= 200:
            return guilty, pool
        project = self.memory.project
        old = project.blob(c.old or "").split(b"\n")
        new = project.blob(c.new or "").split(b"\n")
        lines = [
            Change("lines", c.name, c.old, c.new, span=(a + i, 1, b + i, 1))
            for i in range(an)
            if old[a + i] != new[b + i]
        ]
        before = shop.changes
        shop.changes = _swap(before, c, lines)
        try:
            found = isolate(lines, lambda s: self.judge(self.trial(shop, [*without, *s])))
            if found.complete:
                return found.culprit, _swap(pool, c, lines)
        except BudgetSpent:
            pass
        shop.changes = before
        return guilty, pool

    def _widen(self, shop: Workshop, pool: list[Change]) -> None:
        """Taking the cause out alone breaks something else: try its whole file."""
        cause = self.cause
        files = {c.name for c in cause.culprits if c.kind in ("lines", "file")}
        also = [
            c
            for c in pool
            if c.kind in ("lines", "file") and c.name in files and c not in cause.culprits
        ]
        if not also:
            return
        self.note = "checking what else must go with it"
        rest = [c for c in pool if c not in also and c not in cause.culprits]
        try:
            if self.judge(self.trial(shop, rest)) == PASS:
                cause.also = also
                cause.removal_fixes = True
        except BudgetSpent:
            pass


def _swap(items: Sequence[Change], old: Change, new: Sequence[Change]) -> list[Change]:
    out: list[Change] = []
    for item in items:
        out += new if item == old else [item]
    return out


def describe(c: Change) -> str:
    """One change in a few words."""
    if c.kind in ("package", "npm"):
        return f"{c.name} {c.old or 'not installed'} -> {c.new or 'removed'}"
    if c.kind == "env":
        return f"environment variable {c.name}: {_value(c.old)} -> {_value(c.new)}"
    if c.kind == "dotenv":
        if c.name == c.file:
            return f"{c.file} {'removed' if c.new is None else 'added'}"
        return f"{c.name} in {c.file}: {_value(c.old)} -> {_value(c.new)}"
    if c.kind == "file":
        return f"{c.name} {'added' if c.old is None else 'deleted' if c.new is None else 'changed'}"
    assert c.span
    return f"{c.name} line {c.span[2] + 1}"


def _value(v: str | None) -> str:
    if v is None:
        return "not set"
    return v if len(v) <= 60 else v[:57] + "..."


def summarise(changes: Sequence[Change]) -> list[str]:
    """Short list for the failure panel: packages and settings first, files grouped."""
    files: dict[str, int] = {}
    out = []
    for c in changes:
        if c.kind in ("lines", "file"):
            files[c.name] = files.get(c.name, 0) + 1
        else:
            out.append(describe(c))
    if files:
        names = [f"{f} ({n} places)" if n > 1 else f for f, n in list(files.items())[:4]]
        more = f" and {len(files) - 4} more" if len(files) > 4 else ""
        word = "file" if len(files) == 1 else "files"
        out.append(f"{len(files)} {word} edited: {', '.join(names)}{more}")
    return out


def grouped(culprits: Sequence[Change], patches: Sequence[str]) -> list[tuple[str, str]]:
    """(title, small diff) per culprit, with neighbouring lines joined into one."""
    out: list[tuple[str, str]] = []
    run: list[tuple[Change, str]] = []

    def flush() -> None:
        if not run:
            return
        title = describe(run[0][0])
        if len(run) > 1 and run[0][0].span and run[-1][0].span:
            first, last = run[0][0].span[2] + 1, run[-1][0].span[2] + run[-1][0].span[3]
            title = f"{run[0][0].name} lines {first}-{last}"
        rows = [r for _c, patch in run for r in patch.splitlines()]
        out.append(
            (
                title,
                "\n".join([r for r in rows if r[:1] == "-"] + [r for r in rows if r[:1] != "-"]),
            )
        )
        run.clear()

    for c, patch in zip(culprits, patches, strict=True):
        prev = run[-1][0] if run else None
        joined = (
            prev is not None
            and prev.span
            and c.span
            and prev.name == c.name
            and prev.span[2] + prev.span[3] == c.span[2]
            and prev.span[0] + prev.span[1] == c.span[0]
        )
        if not joined:
            flush()
        run.append((c, patch))
    flush()
    return out


def describe_lines(project: Project, c: Change, limit: int = 12) -> str:
    """The culprit as a small diff."""
    if c.kind != "lines" or not (c.span and c.old and c.new):
        return ""
    a, an, b, bn = c.span
    old = project.blob(c.old).decode("utf-8", "replace").splitlines()[a : a + an]
    new = project.blob(c.new).decode("utf-8", "replace").splitlines()[b : b + bn]
    rows = [f"- {x}" for x in old] + [f"+ {x}" for x in new]
    if len(rows) > limit:
        rows = [*rows[:limit], f"  ... {len(rows) - limit} more lines"]
    return "\n".join(rows)


def recall(sig: Sequence[str], fixes: Sequence[dict]) -> dict | None:
    """The remembered fix that matches a failure best, if one clearly does."""
    seen: dict[str, int] = {}
    for fix in fixes:
        for line in fix["signature"]:
            seen[line] = seen.get(line, 0) + 1
    best: tuple[float, int, float] | None = None
    pick = None
    for fix in fixes:
        common = set(sig) & set(fix["signature"])
        total = sum(1 / seen[x] for x in fix["signature"])
        score = sum(1 / seen[x] for x in common) / total if total else 0.0
        rank = (score, fix.get("worked", 1), fix["when"])
        if score >= 0.5 and (best is None or rank > best):
            best, pick = rank, fix
    return pick


def command_text(argv: Sequence[str]) -> str:
    return " ".join(a if re.fullmatch(r"[\w@%+=:,./\\-]+", a) else repr(a) for a in argv)
