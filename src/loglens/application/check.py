"""One gate for the whole project, the same on every computer and in CI."""

from __future__ import annotations

import fnmatch
import json
import re
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

from loglens.application.run_memory import Outcome, RunMemory, _load, _save
from loglens.application.settings import CheckRule
from loglens.detection.rundiff import normalise, strip_ansi

BASELINE = ".loglens-warnings.json"
_WARNING = re.compile(r"warning\b|\bwarn\b|\bdeprecat", re.IGNORECASE)
_NO_WARNING = re.compile(
    r"^\W*(?:no|<n>|\d+)\s+(?:warnings?|errors?)\b|warnings?\s+in\s|warnings summary|\b0 warnings?\b|"
    r"\bwith \d+ warnings?\b|\b\d+ warnings?\b(?!:)|warnings\.warn\(|filterwarnings|capture-warnings",
    re.IGNORECASE,
)


@dataclass
class Result:
    rule: CheckRule
    status: str  # "passed" | "failed" | "same" | "warnings" | "not-needed" | "timeout"
    seconds: float = 0.0
    outcome: Outcome | None = None
    new_warnings: list[str] = field(default_factory=list)
    gone_warnings: int = 0
    lines: list[str] = field(default_factory=list)
    when: float = 0.0  # "same": when it passed with exactly these files

    @property
    def ok(self) -> bool:
        return self.status in ("passed", "same", "not-needed") or self.rule.optional


def warnings_of(lines: list[str]) -> dict[str, str]:
    """Distinct warnings: normalised text -> the line as it was printed."""
    out: dict[str, str] = {}
    for line in lines:
        text = strip_ansi(line).strip()
        if _WARNING.search(text) and not _NO_WARNING.search(text):
            out.setdefault(normalise(line)[:300], text[:300])
    return out


def _matches(path: str, patterns: tuple[str, ...]) -> bool:
    return any(
        fnmatch.fnmatch(path, p) or fnmatch.fnmatch(path, p.replace("**/", "")) for p in patterns
    )


class Gate:
    def __init__(self, memory: RunMemory, *, update_warnings: bool = False):
        self.memory = memory
        self.update = update_warnings
        self.baseline_path = memory.project.root / BASELINE
        self.baseline: dict[str, list[str]] = _load(self.baseline_path, {})
        self.passed_path = memory.project.dir / "checks.json"
        self.passed: dict[str, dict] = _load(self.passed_path, {})

    def _state(self, rule: CheckRule, argv: list[str]) -> tuple[str, str]:
        """(files, everything else) that decides whether a check could turn out differently."""
        snap = self.memory.project.snapshot(argv)
        rest = [rule.run, snap.packages, snap.npm, snap.prefix, snap.dotenv]
        return snap.tree, json.dumps(rest, sort_keys=True)

    def run(self, rule: CheckRule, *, force: bool = False, since: str = "") -> Result:
        import hashlib

        argv = [rule.run]
        tree, rest = self._state(rule, argv)
        rest = hashlib.sha256(rest.encode()).hexdigest()
        before = self.passed.get(rule.name)
        project = self.memory.project
        if (
            not force
            and before
            and before["rest"] == rest
            and before.get("warnings") == self._limit(rule)
        ):
            if before["tree"] == tree:
                return Result(rule, "same", when=before["when"])
            if project.has_tree(before["tree"]):
                changed = {c.name for c in project.file_changes(before["tree"], tree)}
                # LogLens writes this file itself; what counts in it was compared above.
                changed.discard(BASELINE)
                if not any(_matches(name, rule.files or ("*",)) for name in changed):
                    return Result(rule, "same", when=before["when"])
        if since and rule.files and not force:
            _commit, base = project.tree_of(since)
            changed = {c.name for c in project.file_changes(base, tree, read_project=True)}
            if not any(_matches(name, rule.files) for name in changed):
                return Result(rule, "not-needed")
        snapshot = project.snapshot(argv)
        started = time.monotonic()
        try:
            done = subprocess.run(
                rule.run, shell=True, cwd=project.root, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, timeout=rule.timeout or None, check=False,
            )  # fmt: skip
        except subprocess.TimeoutExpired as exc:
            text = (exc.stdout or b"").decode("utf-8", "replace")
            return Result(rule, "timeout", time.monotonic() - started, lines=text.splitlines())
        seconds = time.monotonic() - started
        lines = done.stdout.decode("utf-8", "replace").splitlines()
        outcome = self.memory.finished(argv, True, done.returncode, lines, seconds, snapshot)
        result = Result(rule, "passed", seconds, outcome, lines=lines)
        if done.returncode != 0:
            result.status = "failed"
            return result
        if rule.max_new_warnings is not None:
            found = warnings_of(lines)
            known = set(self.baseline.get(rule.name, []))
            result.new_warnings = [text for key, text in found.items() if key not in known]
            result.gone_warnings = len(known - set(found))
            if (
                self.update
                or rule.name not in self.baseline
                or (result.gone_warnings and not result.new_warnings)
            ):  # fixed warnings may not come back
                self.baseline[rule.name] = sorted(found)
                result.new_warnings = []
                self._save_baseline()
            elif len(result.new_warnings) > rule.max_new_warnings:
                result.status = "warnings"
                return result
        project.keep(f"check/{re.sub(r'[^A-Za-z0-9_-]', '_', rule.name)}", tree)
        self.passed[rule.name] = {
            "tree": tree, "rest": rest, "when": time.time(), "warnings": self._limit(rule)
        }  # fmt: skip
        _save(self.passed_path, self.passed)
        return result

    def _limit(self, rule: CheckRule) -> list | None:
        """The warnings a check may have; None when it does not look at them."""
        if rule.max_new_warnings is None:
            return None
        return [rule.max_new_warnings, self.baseline.get(rule.name)]

    def _save_baseline(self) -> None:
        text = json.dumps(self.baseline, indent=1, sort_keys=True, ensure_ascii=False)
        self.baseline_path.write_text(text + "\n", encoding="utf-8")


def suggest(root: Path) -> list[tuple[str, str]]:
    """Checks that fit a project, from the files it has."""
    out = []
    has = lambda name: (root / name).exists()  # noqa: E731
    text = lambda name: (root / name).read_text("utf-8", "replace") if has(name) else ""  # noqa: E731
    python = (
        text("pyproject.toml") + text("setup.cfg") + text("requirements-dev.txt") + text("tox.ini")
    )
    if "ruff" in python or has("ruff.toml") or has(".ruff.toml"):
        out.append(("lint", "ruff check ."))
    elif "flake8" in python or has(".flake8"):
        out.append(("lint", "flake8"))
    if "mypy" in python or has("mypy.ini"):
        out.append(("types", "mypy ."))
    tests = [
        f for folder in (root, root / "tests", root / "test") for f in folder.glob("test_*.py")
    ]
    conftest = has("conftest.py") or has("tests/conftest.py")
    if "pytest" in python or tests or conftest or has("pytest.ini"):
        # `python -m` also finds the modules next to the tests.
        out.append(("tests", "python -m pytest -q"))
    if has("package.json"):
        try:
            scripts = json.loads(text("package.json")).get("scripts", {})
        except ValueError:
            scripts = {}
        tool = "pnpm" if has("pnpm-lock.yaml") else "yarn" if has("yarn.lock") else "npm"
        for name in ("lint", "typecheck", "test", "build"):
            if name in scripts and "no test specified" not in scripts[name]:
                out.append((f"js-{name}" if out else name, f"{tool} run {name}"))
    if has("go.mod"):
        out += [("vet", "go vet ./..."), ("tests", "go test ./...")]
    if has("Cargo.toml"):
        out += [("clippy", "cargo clippy"), ("tests", "cargo test")]
    if has("pom.xml"):
        out.append(("tests", "mvn -q test"))
    if has("gradlew"):
        out.append(("tests", "./gradlew test"))
    if not out and re.search(r"^test:", text("Makefile"), re.MULTILINE):
        out.append(("tests", "make test"))
    names: dict[str, int] = {}
    unique = []
    for name, run in out:
        names[name] = names.get(name, 0) + 1
        unique.append((name if names[name] == 1 else f"{name}-{names[name]}", run))
    return unique
