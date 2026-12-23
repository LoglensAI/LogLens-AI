"""A whole change, a pull request for example: what to read first, and what is wrong in it."""

from __future__ import annotations

import dataclasses
import json
import os
import re
import subprocess
import sys
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from loglens import _vault
from loglens.detection import review as rules
from loglens.detection.review import HIGH, LOW, MEDIUM, Finding, ModuleInfo, Signature
from loglens.infrastructure.git_info import git

MAX_FILE = 1_000_000
_ORDER = {HIGH: 0, MEDIUM: 1, LOW: 2}


class ReviewError(Exception):
    """The change can't be read."""


@dataclass
class FileChange:
    path: str
    old_path: str
    added: set[int] = field(default_factory=set)  # line numbers in the new file
    removed: int = 0
    status: str = "M"
    risk: float = 0.0
    why: list[str] = field(default_factory=list)
    skim: str = ""  # why it needs no close reading


@dataclass
class Review:
    base: str
    head: str
    files: list[FileChange]
    findings: list[Finding]
    assistants: dict[str, int] = field(default_factory=dict)  # name -> commits
    commits: int = 0
    seconds: float = 0.0

    def worst(self) -> str:
        return min((f.severity for f in self.findings), key=lambda s: _ORDER[s], default="")


def _git(root: str, *args: str) -> str:
    out = git(root, *args, timeout=120)
    if out is None:
        raise ReviewError(f"git {' '.join(args[:3])} did not work here")
    return out


class Tree:
    """The files of a project at a commit, or as they lie in the folder (``rev`` empty)."""

    def __init__(self, root: str, rev: str):
        self.root, self.rev = root, rev
        self.blobs: dict[str, str] = {}
        listing = _git(root, "ls-tree", "-r", "-z", rev or "HEAD")
        for entry in listing.split("\0"):
            if entry:
                meta, path = entry.split("\t", 1)
                if meta.split()[1] == "blob":
                    self.blobs[path] = meta.split()[2]
        if not rev:
            changed = _git(root, "diff", "--name-only", "-z", "HEAD").split("\0")
            fresh = _git(root, "ls-files", "-z", "-o", "--exclude-standard").split("\0")
            for path in filter(None, [*changed, *fresh]):
                full = Path(root, path)
                if full.is_file():
                    info = full.stat()
                    self.blobs[path] = f"file:{info.st_mtime_ns}:{info.st_size}"
                else:
                    self.blobs.pop(path, None)

    def read(self, paths: Iterable[str]) -> dict[str, str]:
        out, stored = {}, []
        for path in paths:
            blob = self.blobs.get(path)
            if blob is None:
                continue
            if blob.startswith("file:"):
                try:
                    data = Path(self.root, path).read_bytes()
                except OSError:
                    continue
                if len(data) <= MAX_FILE and b"\0" not in data[:8000]:
                    out[path] = data.decode("utf-8", "replace")
            else:
                stored.append((path, blob))
        if stored:
            done = subprocess.run(
                ["git", "-C", self.root, "cat-file", "--batch"], capture_output=True, check=False,
                input="".join(f"{b}\n" for _p, b in stored).encode(),
            )  # fmt: skip
            data, at = done.stdout, 0
            for path, _blob in stored:
                end = data.find(b"\n", at)
                head = data[at:end].split()
                if len(head) != 3:
                    at = end + 1
                    continue
                size = int(head[2])
                body = data[end + 1 : end + 1 + size]
                at = end + size + 2
                if size <= MAX_FILE and b"\0" not in body[:8000]:
                    out[path] = body.decode("utf-8", "replace")
        return out


class Index:
    """What each Python file of the project offers. Kept between runs, by content."""

    VERSION = 1

    def __init__(self, tree: Tree):
        self.tree = tree
        self._file = _vault.home() / "review" / (re.sub(r"\W+", "_", tree.root)[-80:] + ".index")
        known = self._load()
        python = {p: b for p, b in tree.blobs.items() if p.endswith(".py")}
        fresh = [p for p, b in python.items() if b not in known]
        for path, source in tree.read(fresh).items():
            info = rules.module_info(source)
            known[python[path]] = _pack(info) if info else None
        self.info: dict[str, ModuleInfo] = {}
        for path, blob in python.items():
            packed = known.get(blob)
            if packed is not None:
                self.info[path] = _unpack(packed)
        if fresh:
            self._save({b: known.get(b) for b in python.values()})
        self.modules: dict[str, list[str]] = {}
        for path in python:
            parts = path.removesuffix(".py").split("/")
            if parts[-1] == "__init__":
                parts.pop()
            if not parts:
                continue
            top = len(parts) - 1  # up to the first folder that is no package
            while top > 0 and "/".join([*parts[:top], "__init__.py"]) in python:
                top -= 1
            names = {".".join(parts), ".".join(parts[top:]) if top < len(parts) - 1 else ""}
            if parts[0] in ("src", "lib") and len(parts) > 1:
                names.add(".".join(parts[1:]))
            for name in names - {""}:
                self.modules.setdefault(name, []).append(path)
        self.tops = {part for p in python for part in p.removesuffix(".py").split("/")}
        self.bodies: dict[str, list[tuple[str, Signature]]] = {}
        for path, info in self.info.items():
            for s in info.functions.values():
                if s.body:
                    self.bodies.setdefault(s.body, []).append((path, s))

    def lookup(self, module: str) -> ModuleInfo | None:
        if module.split(".")[0] in sys.stdlib_module_names:
            return None
        paths = self.modules.get(module, [])
        if len(paths) > 1:  # the shortest is the package itself, if there is only one such
            shortest = min(p.count("/") for p in paths)
            paths = [p for p in paths if p.count("/") == shortest]
        return self.info.get(paths[0]) if len(paths) == 1 else None

    def local(self, module: str) -> bool:
        return module in self.modules or module.split(".")[0] in self.tops

    def _load(self) -> dict[str, dict | None]:
        try:
            data = json.loads(_vault.load(self._file, "review index"))
            return data["files"] if data.get("version") == self.VERSION else {}
        except (OSError, ValueError, KeyError, _vault.VaultError):
            return {}

    def _save(self, files: dict[str, dict | None]) -> None:
        try:
            text = json.dumps({"version": self.VERSION, "files": files}, separators=(",", ":"))
            _vault.save(self._file, text.encode(), "review index")
        except (OSError, _vault.VaultError):
            pass  # it is only slower next time


def _pack(info: ModuleInfo) -> dict:
    return {
        "f": {k: list(vars(s).values()) for k, s in info.functions.items()},
        "m": {k: list(vars(s).values()) for k, s in info.methods.items()},
        "n": sorted(info.names), "o": info.open_ended,
    }  # fmt: skip


def _unpack(data: dict) -> ModuleInfo:
    return ModuleInfo(
        {k: Signature(*v) for k, v in data["f"].items()}, set(data["n"]),
        {k: Signature(*v) for k, v in data["m"].items()}, data["o"],
    )  # fmt: skip


# --------------------------------------------------------------------------- #
# Which packages does the project have?
# --------------------------------------------------------------------------- #

_IMPORT_NAMES = {
    "pyyaml": "yaml", "pillow": "pil", "scikit-learn": "sklearn", "beautifulsoup4": "bs4", "opencv-python": "cv2",
    "python-dateutil": "dateutil", "python-dotenv": "dotenv", "pyjwt": "jwt", "python-jose": "jose", "attrs": "attr",
    "protobuf": "google", "psycopg2-binary": "psycopg2", "mysqlclient": "mysqldb", "pycryptodome": "crypto",
    "python-multipart": "multipart", "msgpack-python": "msgpack", "pywin32": "win32api", "setuptools": "pkg-resources",
    "djangorestframework": "rest-framework", "pyserial": "serial", "grpcio": "grpc", "faiss-cpu": "faiss",
    "azure-identity": "azure", "google-cloud-storage": "google", "ipython": "ipython", "pytest-asyncio": "pytest-asyncio",
}  # fmt: skip


def packages_of(tree: Tree) -> set[str] | None:
    """Import names that work in the project; None when that can't be told."""
    names: set[str] = set()
    wanted = [
        p
        for p in tree.blobs
        if re.search(
            r"(?:^|/)(?:pyproject\.toml|setup\.py|setup\.cfg|Pipfile|environment\.ya?ml|[\w.-]*requirements[\w.-]*\.(?:txt|in)|constraints[\w.-]*\.txt)$|(?:^|/)requirements/",
            p,
        )
    ]
    for path, text in tree.read(wanted).items():
        lines = (
            text
            if path.endswith((".txt", ".in", ".yml", ".yaml"))
            else "\n".join(
                re.findall(
                    r"[\"']([A-Za-z0-9][\w.\-]*(?:\[[^\]]*\])?\s*(?:[<>=!~;@ ][^\"']*)?)[\"']", text
                )
            )
            + "\n"
            + "\n".join(re.findall(r"(?m)^\s*([A-Za-z0-9][\w.-]*)\s*(?:=|[<>~!]=)", text))
        )
        for name in re.findall(r"(?m)^\s*(?:-\s*)?([A-Za-z0-9][\w.-]*)", lines):
            names.add(rules._normal(name))
    declared = bool(names)
    for known, module in _IMPORT_NAMES.items():
        if known in names:
            names.add(module)
    folders = [Path(tree.root, f) for f in (".venv", "venv", "env")]
    if os.environ.get("VIRTUAL_ENV"):
        folders.append(Path(os.environ["VIRTUAL_ENV"]))
    installed = False
    sites = [
        s
        for f in folders
        if f.is_dir()
        for s in [*f.glob("lib/python*/site-packages"), f / "Lib" / "site-packages"]
    ]
    if sys.prefix != sys.base_prefix and not getattr(sys, "frozen", False):
        sites += [Path(p) for p in sys.path if p.endswith("site-packages")]
    for site in sites:
        if site.is_dir():
            installed = True
            for entry in os.listdir(site):
                names.add(rules._normal(entry.split(".")[0]))
    return names if declared or installed else None


# --------------------------------------------------------------------------- #
# The review
# --------------------------------------------------------------------------- #

_ASSISTANTS = re.compile(
    r"(?im)^(?:co-authored-by|assisted-by|generated-by|tool):?.*?\b(claude|copilot|cursor|codex|chatgpt|gemini|devin|aider|windsurf|jules|amazon q|cody|tabnine)\b"
    r"|generated (?:with|by) \[?(claude|copilot|cursor|codex|chatgpt|gemini|devin|aider|windsurf|jules)"
)
_BOTS = re.compile(
    r"(?i)\b(copilot|devin|cursor|codex|claude|jules|aider)\b.*\[bot\]|(copilot-swe-agent|devin-ai-integration|cursoragent)"
)
_DELICATE = re.compile(
    r"(?i)(?:^|[/_.-])(auth\w*|login|passw\w*|secur\w*|crypt\w*|token\w*|session\w*|permission\w*|payment\w*|billing|invoice\w*|charge\w*|migrat\w*|schema|admin|secrets?|sso|oauth\w*|acl)(?:[/_.-]|$)"
)
_CONTROLS = re.compile(
    r"(?:^|/)(?:\.github/workflows/|Dockerfile|docker-compose|\.gitlab-ci|Jenkinsfile|terraform|.*\.tf$|k8s/|helm/|deploy)"
)


def changes(root: str, base: str, head: str) -> list[FileChange]:
    """The files of a change with their new lines. An empty ``head`` is the working folder."""
    ends = [base, head] if head else [base]
    text = _git(
        root,
        "-c",
        "core.quotepath=off",
        "diff",
        "--no-ext-diff",
        "--no-color",
        "-M",
        "-U0",
        *ends,
        "--",
    )
    out: list[FileChange] = []
    current: FileChange | None = None
    for line in text.splitlines():
        if line.startswith("diff --git "):
            m = re.match(r'diff --git "?a/(.*?)"? "?b/(.*?)"?$', line)
            current = FileChange(m[2] if m else "?", m[1] if m else "?")
            out.append(current)
        elif current is None:
            continue
        elif line.startswith("new file"):
            current.status = "A"
        elif line.startswith("deleted file"):
            current.status = "D"
        elif line.startswith("rename to"):
            current.status = "R"
        elif line.startswith("@@"):
            m = re.match(r"@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", line)
            if m:
                current.removed += int(m[1] or 1)
                start, count = int(m[2]), int(m[3] or 1)
                current.added.update(range(start, start + count))
    if not head:
        for path in filter(
            None, _git(root, "ls-files", "-z", "-o", "--exclude-standard").split("\0")
        ):
            full = Path(root, path)
            try:
                if full.stat().st_size <= MAX_FILE:
                    n = full.read_bytes().count(b"\n") + 1
                    out.append(FileChange(path, path, set(range(1, n + 1)), 0, "A"))
            except OSError:
                continue
    return out


def merge_base(root: str, since: str, head: str) -> str:
    found = git(root, "merge-base", since, head or "HEAD")
    if not found:
        raise ReviewError(
            f"git does not know {since!r}, or it has nothing in common with this branch"
        )
    return found.strip()


def default_base(root: str) -> str:
    """The branch this one will be merged into; the last commit when we are on it."""
    now = (git(root, "rev-parse", "HEAD") or "").strip()
    if not now:
        raise ReviewError("There is no git repository with a commit here.")
    found = (git(root, "symbolic-ref", "-q", "refs/remotes/origin/HEAD") or "").strip()
    for name in filter(None, [found, "origin/main", "origin/master", "main", "master"]):
        commit = (git(root, "rev-parse", "-q", "--verify", f"{name}^{{commit}}") or "").strip()
        if commit and commit != now:
            base = git(root, "merge-base", commit, "HEAD")
            if base and base.strip() != now:
                return base.strip()
    return "HEAD"


def review(root: str, base: str, head: str = "") -> Review:
    started = time.perf_counter()
    files = changes(root, base, head)
    new_tree, old_tree = Tree(root, head), Tree(root, base)
    live = [f for f in files if f.status != "D"]
    new = new_tree.read(f.path for f in live)
    old = old_tree.read(f.old_path for f in files if f.status != "A")
    python = any(f.path.endswith(".py") for f in files)
    index = Index(new_tree) if python else None
    packages = packages_of(new_tree) if python else None
    found: list[Finding] = []
    changed_names: dict[str, set[str]] = {}
    for f in live:
        source = new.get(f.path)
        if source is None:
            f.skim = "not text"
            continue
        before = old.get(f.old_path, "")
        lines = source.splitlines()
        found += rules.review_lines(f.path, lines, f.added)
        if f.path.endswith(".py") and index is not None:
            if before and rules.same_behaviour(before, source):
                f.skim = "only comments, text or layout changed"
            here = rules.review_python(f.path, source, f.added, index.lookup, packages, index.local)
            found += here
            found += _duplicates(f, index)
            if rules.is_test(f.path) and before:
                found += rules.tests_weakened(f.path, before, source)
            gone = _changed_offer(before, index.info.get(f.path))
            if gone:
                changed_names[f.path] = gone
    for f in files:
        if f.status == "D" and f.path.endswith(".py") and f.old_path in old:
            info = rules.module_info(old[f.old_path])
            if info:
                changed_names[f.path] = set(info.functions)
    if index is not None and changed_names:
        found += _broken_callers(
            root, new_tree, index, changed_names, {f.path: f for f in files}, packages
        )
    out = Review(base, head, files, _once(found))
    _rank(root, out, new)
    _history(root, out)
    out.seconds = time.perf_counter() - started
    return out


def _once(found: list[Finding]) -> list[Finding]:
    kept: dict[tuple, Finding] = {}
    for f in found:
        if f.rule == "missing-package":  # one line per package is enough
            kept.setdefault((f.rule, f.message), f)
        else:
            kept.setdefault((f.file, f.line, f.rule), f)
    return sorted(kept.values(), key=lambda f: (_ORDER[f.severity], f.file, f.line))


def _duplicates(f: FileChange, index: Index) -> list[Finding]:
    info = index.info.get(f.path)
    out = []
    for s in info.functions.values() if info else []:
        if not s.body or s.line not in f.added or rules.is_test(f.path):
            continue
        others = [
            (p, o)
            for p, o in index.bodies.get(s.body, [])
            if (p, o.line) != (f.path, s.line) and not rules.is_test(p)
        ]
        if others:
            path, other = others[0]
            out.append(Finding("duplicate-function", MEDIUM, f.path, s.line, f"{s.name}() does the same as {other.name}() in {path}:{other.line}.",
                               "Use the one that is there."))  # fmt: skip
    return out


def _changed_offer(before: str, now: ModuleInfo | None) -> set[str]:
    """Functions that are gone, or that take other arguments now."""
    was = rules.module_info(before) if before else None
    if was is None or now is None or now.open_ended:
        return set()
    shape = lambda s: (s.args, s.required, s.keywords, s.star, s.star_star, s.is_async)  # noqa: E731
    return {
        n
        for n, s in was.functions.items()
        if n not in now.names or n in now.functions and shape(now.functions[n]) != shape(s)
    }


def _broken_callers(
    root: str, tree: Tree, index: Index, names: dict[str, set[str]], files: dict[str, FileChange],
    packages: set[str] | None,
) -> list[Finding]:  # fmt: skip
    """Code outside the change that calls a changed function the old way."""
    every = {n for found in names.values() for n in found}
    pattern = re.compile(r"\b(?:" + "|".join(map(re.escape, sorted(every))) + r")\b")
    listed = (
        _git(
            root,
            "grep",
            "-lwzE",
            "|".join(map(re.escape, sorted(every)[:200])),
            *([tree.rev] if tree.rev else []),
            "--",
            "*.py",
        )
        if _any(root, every, tree.rev)
        else ""
    )
    paths = [p.split(":", 1)[1] if tree.rev else p for p in listed.split("\0") if p]
    out = []
    for path, source in tree.read(paths).items():
        lines = source.splitlines()
        untouched = {n for n, text in enumerate(lines, 1) if pattern.search(text)} - (
            files[path].added if path in files else set()
        )
        # A whole call is looked at when its first line holds the name.
        for f in rules.review_python(path, source, untouched, index.lookup, packages, index.local):
            if f.rule in ("wrong-arguments", "missing-name", "missing-await") and pattern.search(
                f.message
            ):
                f.message += " This change altered it, but not this place."
                out.append(f)
    return out


def _any(root: str, names: set[str], rev: str) -> bool:
    args = [
        "grep",
        "-qwE",
        "|".join(map(re.escape, sorted(names)[:200])),
        *([rev] if rev else []),
        "--",
        "*.py",
    ]
    return git(root, *args) is not None


def _rank(root: str, out: Review, new: dict[str, str]) -> None:
    """Orders the files by how much a careful look at each is worth."""
    tests = {
        re.sub(r"^test_|_test$", "", Path(f.path).stem) for f in out.files if rules.is_test(f.path)
    }
    recent = _fixes(root)
    for f in out.files:
        size = len(f.added) + f.removed / 2
        name = f.path.replace("\\", "/")
        if re.search(
            r"(?:^|/)(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|uv\.lock|Cargo\.lock|go\.sum|composer\.lock)$|\.min\.(?:js|css)$|\.(?:snap|svg|map)$|(?:^|/)(?:dist|build|vendor|node_modules)/",
            name,
        ):
            f.skim = f.skim or "generated"
        elif name.endswith((".md", ".rst", ".txt")):
            f.skim = f.skim or "text"
        elif f.status == "R" and not f.added and not f.removed:
            f.skim = "only renamed"
        elif f.status == "D":
            f.skim = "deleted"
        mine = [x for x in out.findings if x.file == f.path]
        weight = {HIGH: 40, MEDIUM: 12, LOW: 3}
        f.risk = sum(weight[x.severity] for x in mine)
        if mine:
            f.why.append(f"{len(mine)} finding{'s' if len(mine) > 1 else ''}")
        if f.skim:
            continue
        f.risk += min(30.0, size / 10)
        delicate = _DELICATE.search(name)
        if delicate:
            f.risk += 25
            f.why.append(f"about {delicate[1].lower()}")
        if _CONTROLS.search(name):
            f.risk += 20
            f.why.append("decides how things are built or run")
        if recent.get(name, 0) >= 3:
            f.risk += min(20, 4 * recent[name])
            f.why.append(f"fixed {recent[name]} times in the last year")
        code = name.endswith(rules._CODE_FILES) and not rules.is_test(name)
        if code and size >= 20 and Path(name).stem not in tests:
            f.risk += 10
            f.why.append(f"{len(f.added)} new lines, no test changed with them")
        elif size >= 150:
            f.why.append(f"{len(f.added)} new lines")
        if rules.is_test(name):
            f.risk *= 0.5
    out.files.sort(
        key=lambda f: (
            bool(f.skim) and not any(x.file == f.path for x in out.findings),
            -f.risk,
            f.path,
        )
    )


def _fixes(root: str) -> dict[str, int]:
    """How often each file was part of a commit that says it fixes something."""
    text = (
        git(
            root,
            "log",
            "--since=1.year",
            "-n",
            "2000",
            "-i",
            "-E",
            "--grep=\\b(fix|bug|hotfix|regression)",
            "--name-only",
            "--format=",
        )
        or ""
    )
    out: dict[str, int] = {}
    for line in text.splitlines():
        if line:
            out[line] = out.get(line, 0) + 1
    return out


def _history(root: str, out: Review) -> None:
    """Which commits themselves say that an assistant helped. Nothing is guessed from style."""
    if out.base == "HEAD":
        return
    text = git(root, "log", "--format=%x01%an <%ae>%n%B", f"{out.base}..{out.head or 'HEAD'}") or ""
    for entry in text.split("\x01")[1:]:
        out.commits += 1
        author, _, message = entry.partition("\n")
        found = _ASSISTANTS.search(message) or _BOTS.search(author)
        if found:
            name = next(g for g in found.groups() if g).split("-")[0].title()
            out.assistants[name] = out.assistants.get(name, 0) + 1


# --------------------------------------------------------------------------- #
# Forms for other programs
# --------------------------------------------------------------------------- #


def as_dict(r: Review) -> dict:
    return {
        "base": r.base, "head": r.head or "working folder", "seconds": round(r.seconds, 2),
        "commits": r.commits, "assistants": r.assistants,
        "files": [{"path": f.path, "added": len(f.added), "removed": f.removed, "risk": round(f.risk, 1),
                   "why": f.why, "skim": f.skim} for f in r.files],
        "findings": [dataclasses.asdict(f) for f in r.findings],
    }  # fmt: skip


def as_sarif(r: Review, version: str) -> dict:
    """The form that GitHub, GitLab, Azure DevOps and editors show next to the code."""
    level = {HIGH: "error", MEDIUM: "warning", LOW: "note"}
    names = rules.rule_names()
    used = sorted({f.rule for f in r.findings})
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "LogLens", "version": version, "informationUri": "https://loglensai.com",
                "rules": [{"id": u, "shortDescription": {"text": names.get(u, u)}} for u in used]}},
            "results": [{
                "ruleId": f.rule, "level": level[f.severity],
                "message": {"text": f"{f.message} {f.fix}".strip()},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file}, "region": {"startLine": max(1, f.line)}}}],
            } for f in r.findings],
        }],
    }  # fmt: skip


def as_markdown(r: Review) -> str:
    """A comment for the pull request."""
    icon = {HIGH: "🔴", MEDIUM: "🟡", LOW: "⚪"}
    added, removed = sum(len(f.added) for f in r.files), sum(f.removed for f in r.files)
    rows = [f"### LogLens review: {len(r.findings) or 'no'} finding{'' if len(r.findings) == 1 else 's'}", "",
            f"{len(r.files)} files, +{added} −{removed}"]  # fmt: skip
    if r.assistants:
        who = ", ".join(f"{k} ({v})" for k, v in r.assistants.items())
        rows.append(f"Commits that name an AI assistant: {who} of {r.commits}")
    if r.findings:
        rows += ["", "| | Where | What |", "|---|---|---|"]
        for f in r.findings[:50]:
            what = f"{f.message} {f.fix}".strip().replace("|", "\\|").replace("\n", " ")
            rows.append(f"| {icon[f.severity]} | `{f.file}:{f.line}` | {what} |")
        if len(r.findings) > 50:
            rows.append(f"\n… and {len(r.findings) - 50} more.")
    first = [f for f in r.files if not f.skim and f.risk > 0][:5]
    if first:
        rows += [
            "",
            "**Read first:** "
            + ", ".join(f"`{f.path}`" + (f" ({'; '.join(f.why)})" if f.why else "") for f in first),
        ]
    skim = [f for f in r.files if f.skim]
    if skim:
        rows += [
            "",
            f"**Needs no close reading:** {len(skim)} files ("
            + ", ".join(sorted({f.skim for f in skim}))
            + ")",
        ]
    return "\n".join(rows) + "\n"
