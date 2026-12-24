"""Record the state a command ran in, and rebuild any mixture of two states.

The state is everything near a command that commonly breaks it: the project's
files, the Python and npm packages installed for it, and its settings
(environment variables and ``.env`` files).

Files are stored in a private git repository under the LogLens state directory.
The project's own ``.git`` is only ever read. ``.env`` files, keys and
certificates are never stored. For settings, a value is stored only when neither
its name nor its content looks secret; otherwise just a hash is kept.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path

from loglens.domain.errors import LogLensError
from loglens.domain.redact import redact
from loglens.infrastructure import seal

MAX_FILE_BYTES = 20_000_000  # larger files are not stored
MAX_COPY_BYTES = 50_000_000  # larger ignored folders are linked, not copied
MAX_COPY_FILES = 2_000
MAX_TRIAL_OUTPUT = 4_000_000

_CACHES = {
    "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox", ".nox",
    ".hypothesis", ".import_linter_cache", ".DS_Store", ".idea", ".vscode",
}  # fmt: skip
_LINKED = {"node_modules", ".venv", "venv", "env", "vendor", "target", ".gradle", "Pods"}
_EXCLUDE = """\
# written by LogLens: never stored
.env
.env.*
!.env.example
!.env.sample
!.env.template
*.pem
*.key
*.p12
*.pfx
*.keystore
id_rsa*
id_ed25519*
credentials.json
.netrc
.npmrc
.pypirc
node_modules/
.venv/
venv/
__pycache__/
*.pyc
.tox/
.nox/
.pytest_cache/
.mypy_cache/
.ruff_cache/
"""
_SECRET_NAME = re.compile(
    r"(?i)key|secret|token|pass|pwd|auth|cred|private|cookie|session|dsn|salt|signature"
)
_NOISE_ENV = re.compile(
    r"^(?:_|PWD|OLDPWD|SHLVL|COLUMNS|LINES|TERM.*|SSH_.*|DISPLAY|WINDOWID|VTE_.*|WT_.*|XDG_.*|"
    r"DBUS_.*|PS\d|GPG_TTY|LS_COLORS|LOGLENS_.*|PYTEST_CURRENT_TEST|WSL.*|VSCODE_.*|GIT_.*|"
    r"INVOCATION_ID|JOURNAL_STREAM|PROMPT.*|STARSHIP_.*|TMUX.*|SUDO_.*|SESSIONNAME)$"
)
_DOTENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][\w.]*)\s*=\s*(.*?)\s*$")


class StateError(LogLensError):
    """The project's state could not be read or rebuilt."""


@dataclass(frozen=True)
class Change:
    """One difference between two states. ``old``/``new`` are None for "absent"."""

    kind: str  # "lines" | "file" | "package" | "npm" | "env" | "dotenv"
    name: str  # path, package or setting name
    old: str | None = None
    new: str | None = None
    # "lines" only: 0-based start and length in the old and the new file.
    span: tuple[int, int, int, int] | None = None
    file: str = ""  # "dotenv" only
    testable: bool = True


@dataclass
class Snapshot:
    tree: str = ""
    head: str = ""  # the project's own commit at that moment
    prefix: str = ""  # Python environment the packages were read from
    packages: dict[str, str] = field(default_factory=dict)
    npm: dict[str, str] = field(default_factory=dict)
    env: dict[str, list] = field(default_factory=dict)  # name -> [hash, value or None]
    dotenv: dict[str, dict[str, list]] = field(default_factory=dict)

    def to_json(self) -> dict:
        return asdict(self)

    @classmethod
    def from_json(cls, data: dict) -> Snapshot:
        return cls(**{k: data[k] for k in cls.__dataclass_fields__ if k in data})


def _setting(name: str, value: str) -> list:
    digest = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:16]
    opaque = re.search(r"[A-Za-z0-9+/_=-]{24,}", value) and re.search(r"\d", value)
    in_url = re.search(r"://[^/\s]*@", value)
    path_like = os.sep in value and not in_url
    secret = _SECRET_NAME.search(name) or in_url or (opaque and not path_like)
    if secret or redact(value) != value or len(value) > 8_000:
        return [digest, None]
    return [digest, value]


def find_root(cwd: str | os.PathLike[str]) -> Path:
    """The project a command belongs to: its git checkout, else the folder itself."""
    here = Path(cwd).resolve()
    for folder in (here, *here.parents):
        if (folder / ".git").exists():
            return folder
    return here


def python_prefix(argv: Sequence[str], root: Path) -> Path | None:
    """The virtual or conda environment that ``argv`` will use, if any."""
    exe = shutil.which(argv[0]) if argv else None
    candidates = [Path(exe).parent.parent] if exe else []
    for name in ("VIRTUAL_ENV", "CONDA_PREFIX"):
        if os.environ.get(name):
            candidates.append(Path(os.environ[name]))
    candidates += [root / ".venv", root / "venv"]
    for base in candidates:
        if (base / "pyvenv.cfg").exists() or (base / "conda-meta").is_dir():
            return base
    return None


def _site_packages(prefix: Path) -> list[Path]:
    return [*prefix.glob("lib/python*/site-packages"), *prefix.glob("Lib/site-packages")]


def interpreter(prefix: Path) -> str | None:
    for rel in ("bin/python", "Scripts/python.exe", "python.exe"):
        if (prefix / rel).exists():
            return str(prefix / rel)
    return None


class Project:
    """A project folder and its private history."""

    def __init__(self, cwd: str | os.PathLike[str], state_dir: str | os.PathLike[str]):
        self.cwd = Path(cwd).resolve()
        self.root = find_root(cwd)
        if self.root == Path(self.root.anchor) or self.root == Path.home().resolve():
            raise StateError(
                f"{self.root} is too broad to track. Run this inside a project folder."
            )
        digest = hashlib.sha256(str(self.root).encode("utf-8", "replace")).hexdigest()[:12]
        self.dir = Path(state_dir) / f"{re.sub(r'[^A-Za-z0-9_.-]+', '_', self.root.name)}-{digest}"
        self.gitdir = self.dir / "git"
        if shutil.which("git") is None:
            raise StateError("git was not found. Install git to use this command.")

    # -- private git -------------------------------------------------------- #

    def git(
        self,
        *args: str,
        index: str | None = None,
        check: bool = True,
        read_project: bool = False,
        worktree: str | None = None,
        data: bytes | None = None,
    ) -> bytes:
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env["GIT_DIR"] = str(self.gitdir)
        env["GIT_WORK_TREE"] = worktree or str(self.root)
        env["LC_ALL"] = "C"
        if index:
            env["GIT_INDEX_FILE"] = index
        if read_project:  # let read-only commands see the project's own commits
            env["GIT_ALTERNATE_OBJECT_DIRECTORIES"] = self._project_objects()
        cmd = ["git", "-c", "core.autocrlf=false", "-c", "core.quotePath=false",
               "-c", "core.longPaths=true", "-c", "advice.addEmbeddedRepo=false", *args]  # fmt: skip
        r = subprocess.run(
            cmd, cwd=self.root, env=env, capture_output=True, check=False, input=data or b""
        )
        if check and r.returncode != 0:
            raise StateError(r.stderr.decode("utf-8", "replace").strip()[:300] or "git failed")
        return r.stdout

    def project_git(self, *args: str) -> str:
        """Read-only query against the project's own repository."""
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        r = subprocess.run(["git", *args], cwd=self.root, env=env, stdin=subprocess.DEVNULL,
                           capture_output=True, check=False)  # fmt: skip
        return r.stdout.decode("utf-8", "replace").strip() if r.returncode == 0 else ""

    def _project_objects(self) -> str:
        common = self.project_git("rev-parse", "--git-common-dir")
        return str((self.root / common / "objects").resolve()) if common else ""

    def _init(self) -> None:
        if (self.gitdir / "HEAD").exists():
            if self._healthy():
                return
            # A full disk or a power cut can leave it broken. It holds only copies for comparing.
            shutil.rmtree(self.gitdir, ignore_errors=True)
        self.dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.dir, 0o700)
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        r = subprocess.run(
            ["git", "init", "-q", "--bare", str(self.gitdir)],
            env=env, capture_output=True, check=False,
        )  # fmt: skip
        if r.returncode != 0:
            raise StateError(r.stderr.decode("utf-8", "replace").strip()[:300])
        self.git("config", "core.bare", "false")
        self.git("config", "core.compression", "1")
        (self.gitdir / "info").mkdir(exist_ok=True)
        (self.gitdir / "info" / "exclude").write_text(_EXCLUDE, encoding="utf-8")

    def _healthy(self) -> bool:
        try:
            head = (self.gitdir / "HEAD").read_bytes()[:5]
            config = (self.gitdir / "config").read_bytes()
        except OSError:
            return False
        return head == b"ref: " and b"[core]" in config and b"\0" not in config

    def store_files(self) -> str:
        """Store the working files as a tree and return its id."""
        try:
            return self._store_files()
        except (StateError, OSError):
            if not (self.gitdir / "index").exists():
                raise
            # The list of files is damaged. It only saves time, so make it again.
            (self.gitdir / "index").unlink()
            return self._store_files()

    def _store_files(self) -> str:
        self._init()
        main = self.gitdir / "index"
        mine = self.gitdir / f"index.{os.getpid()}.{threading.get_ident()}"
        if main.exists():
            # Keep the timestamp: git compares it with each file's to notice an edit
            # made right after the last snapshot that left the size the same.
            shutil.copy2(main, mine)
        try:
            listed = self.git("ls-files", "-o", "-m", "--exclude-standard", "-z", index=str(mine))
            big = []
            for raw in set(listed.split(b"\0")) - {b""}:
                rel = os.fsdecode(raw)
                try:
                    if os.lstat(self.root / rel).st_size > MAX_FILE_BYTES:
                        big.append(rel)
                except OSError:
                    continue
            if big:
                with open(self.gitdir / "info" / "exclude", "a", encoding="utf-8") as fh:
                    fh.writelines("/" + re.sub(r"([\\*?\[\] ])", r"\\\1", b) + "\n" for b in big)
                self.git("rm", "-q", "--cached", "--ignore-unmatch", "--", *big, index=str(mine))
            self.git("add", "-A", "--ignore-errors", ".", index=str(mine), check=False)
            tree = self.git("write-tree", index=str(mine)).decode().strip()
            os.replace(mine, main)
            return tree
        finally:
            mine.unlink(missing_ok=True)

    def keep(self, name: str, tree: str) -> None:
        """Protect a tree from cleanup until the same name is used again."""
        if tree:
            self.git("update-ref", f"refs/loglens/{name}", tree)

    def has_tree(self, tree: str) -> bool:
        return bool(tree) and self.git("cat-file", "-t", tree, check=False).strip() == b"tree"

    # -- snapshots ---------------------------------------------------------- #

    def snapshot(self, argv: Sequence[str]) -> Snapshot:
        snap = Snapshot(
            tree=self.store_files(), head=self.project_git("rev-parse", "-q", "--verify", "HEAD")
        )
        prefix = python_prefix(argv, self.root)
        if prefix:
            snap.prefix = str(prefix)
            for site in _site_packages(prefix):
                for info in site.glob("*.dist-info"):
                    name, _, version = info.name[: -len(".dist-info")].rpartition("-")
                    if name:
                        snap.packages[re.sub(r"[-_.]+", "-", name).lower()] = version
        lock = self.root / "node_modules" / ".package-lock.json"
        try:
            for key, meta in json.loads(lock.read_text(encoding="utf-8"))["packages"].items():
                snap.npm[key.removeprefix("node_modules/")] = str(meta.get("version", ""))
        except (OSError, ValueError, KeyError, AttributeError):
            pass
        for name, value in os.environ.items():
            if not _NOISE_ENV.match(name):
                snap.env[name] = _setting(name, value)
        for folder in dict.fromkeys((self.root, self.cwd)):
            for path in sorted(folder.glob(".env*")):
                if path.is_file():
                    rel = path.relative_to(self.root).as_posix()
                    snap.dotenv[rel] = {k: _setting(k, v) for k, v in _read_dotenv(path).items()}
        return snap

    def changes(self, old: Snapshot, new: Snapshot) -> list[Change]:
        """Everything that differs, in small pieces that can be mixed freely."""
        out = self.file_changes(old.tree, new.tree)
        if old.prefix == new.prefix:
            for name in sorted(set(old.packages) | set(new.packages)):
                a, b = old.packages.get(name), new.packages.get(name)
                if a != b:
                    # A package that was not there before cannot be hidden again.
                    out.append(Change("package", name, a, b, testable=a is not None))
        for name in sorted(set(old.npm) | set(new.npm)):
            a, b = old.npm.get(name), new.npm.get(name)
            if a != b:
                out.append(Change("npm", name, a, b, testable=False))
        for name in sorted(set(old.env) | set(new.env)):
            change = _setting_change("env", name, old.env.get(name), new.env.get(name))
            if change:
                out.append(change)
        for rel in sorted(set(old.dotenv) & set(new.dotenv)):
            a_map, b_map = old.dotenv[rel], new.dotenv[rel]
            for name in sorted(set(a_map) | set(b_map)):
                change = _setting_change("dotenv", name, a_map.get(name), b_map.get(name), rel)
                if change:
                    out.append(change)
        for rel in sorted(set(old.dotenv) ^ set(new.dotenv)):
            gone = rel in old.dotenv
            out.append(
                Change("dotenv", rel, "present" if gone else None, None if gone else "present",
                       file=rel, testable=False)
            )  # fmt: skip
        return out

    def file_changes(self, old: str, new: str, *, read_project: bool = False) -> list[Change]:
        if not old or not new or old == new:
            return []
        raw = self.git("diff-tree", "-r", "-z", "--raw", "--no-renames", old, new,
                       read_project=read_project).split(b"\0")  # fmt: skip
        files = [(raw[i].split(), os.fsdecode(raw[i + 1])) for i in range(0, len(raw) - 1, 2)]
        diff = self.git("diff", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames",
                        "-U0", old, new, read_project=read_project)  # fmt: skip
        spans: list[list[tuple[int, int, int, int]]] = []
        for line in diff.split(b"\n"):
            if line.startswith(b"diff --git "):
                spans.append([])
            elif line.startswith(b"@@ ") and spans:
                m = re.match(rb"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", line)
                if m:
                    a, al, b, bl = (int(x) if x is not None else 1 for x in m.groups())
                    # git counts from 1, and names the line *before* an empty range.
                    spans[-1].append((a - (al > 0), al, b - (bl > 0), bl))
        out = []
        for n, (meta, path) in enumerate(files):
            old_mode, new_mode, old_id, new_id, status = (x.decode() for x in meta)
            hunks = spans[n] if len(spans) == len(files) else []
            same_type = old_mode.lstrip(":") == new_mode and new_mode.startswith("100")
            if status == "M" and same_type and hunks:
                out += [Change("lines", path, old_id, new_id, span=h) for h in hunks]
            else:
                out.append(
                    Change("file", path, None if status == "A" else old_id,
                           None if status == "D" else new_id)
                )  # fmt: skip
        return out

    def blob(self, sha: str) -> bytes:
        return self.git("cat-file", "blob", sha, read_project=True)

    def restore(self, now: str, target: str) -> list[str]:
        """Change the working files from the state ``now`` to the state ``target``."""
        changed = self.file_changes(now, target, read_project=True)
        done = []
        for change in changed:
            if change.name in done:
                continue
            done.append(change.name)
            path = self.root / change.name
            if change.new is None:
                path.unlink(missing_ok=True)
                with contextlib.suppress(OSError):  # leave no empty folders behind
                    for folder in path.parents:
                        if folder == self.root:
                            break
                        folder.rmdir()
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            mode = self.git("ls-tree", target, "--", change.name, read_project=True)[:6]
            if mode == b"120000":
                path.unlink(missing_ok=True)
                os.symlink(os.fsdecode(self.blob(change.new)), path)
                continue
            path.write_bytes(self.blob(change.new))
            if os.name == "posix":
                rights = stat.S_IMODE(path.stat().st_mode)
                may_run = rights | (rights & 0o444) >> 2  # for everyone who may read it
                os.chmod(path, may_run if mode == b"100755" else rights & ~0o111)
        return done

    def past_trees(self, steps: Iterable[int]) -> list[tuple[str, str]]:
        """(commit, tree) for HEAD~n of the project's own history, where it exists."""
        out = []
        for n in steps:
            line = self.project_git("rev-parse", "-q", "--verify", f"HEAD~{n}^{{tree}}")
            commit = self.project_git("rev-parse", "--short", "-q", "--verify", f"HEAD~{n}")
            if line and commit:
                out.append((commit, line))
        return out

    def commits_after(self, commit: str) -> list[str]:
        """Trees of the commits made after ``commit``, oldest first (none if unrelated)."""
        if not commit:
            return []
        listed = self.project_git(
            "log", "--first-parent", "--reverse", "--format=%T", "-n", "2000", f"{commit}..HEAD"
        )
        return listed.split()

    def tree_of(self, rev: str) -> tuple[str, str]:
        commit = self.project_git("rev-parse", "--short", "-q", "--verify", f"{rev}^{{commit}}")
        tree = self.project_git("rev-parse", "-q", "--verify", f"{rev}^{{tree}}")
        if not tree or rev.startswith("-"):
            raise StateError(f"{rev!r} is not a commit in this project.")
        return commit, tree

    def as_on_disk(self, tree: str, now: str) -> str:
        """The tree of a commit with the line endings its files have in the working folder.

        Git for Windows stores LF and writes CRLF by default. Compared byte by byte, every line
        of every file would have changed.
        """
        if self.project_git("config", "core.autocrlf").lower() != "true":
            return tree
        raw = self.git("diff-tree", "-r", "-z", "--raw", "--no-renames", "--diff-filter=M",
                       tree, now, read_project=True).split(b"\0")  # fmt: skip
        rows = []
        for i in range(0, len(raw) - 1, 2):
            _mode, mode, old, new, _status = raw[i].split()
            if mode.startswith(b"100"):
                rows.append((mode, old, new, raw[i + 1]))
        if not rows:
            return tree
        found = iter(self._blobs([x for _m, old, new, _p in rows for x in (old, new)]))
        lines = []
        for (mode, _old, new, path), before, after in zip(rows, found, found, strict=False):
            if b"\r\n" in before or b"\0" in before or after.count(b"\n") != after.count(b"\r\n"):
                continue
            if b"\r\n" not in after:
                continue
            data = before.replace(b"\n", b"\r\n")
            sha = new
            if data != after:
                sha = self.git("hash-object", "-w", "--stdin", data=data).strip()
            lines.append(b"%s %s\t%s\0" % (mode, sha, path))
        if not lines:
            return tree
        with tempfile.TemporaryDirectory(dir=self.dir) as folder:
            index = os.path.join(folder, "index")
            self.git("read-tree", tree, index=index, read_project=True)
            self.git("update-index", "-z", "--index-info", index=index, read_project=True,
                     data=b"".join(lines))  # fmt: skip
            return self.git("write-tree", index=index, read_project=True).decode().strip()

    def _blobs(self, names: Sequence[bytes]) -> list[bytes]:
        out, at = [], 0
        text = self.git("cat-file", "--batch", read_project=True, data=b"\n".join(names) + b"\n")
        for _ in names:
            end = text.index(b"\n", at)
            size = int(text[at:end].split()[2])
            out.append(text[end + 1 : end + 1 + size])
            at = end + 1 + size + 1
        return out

    # -- editing the real project ------------------------------------------- #

    def contents_without(self, undo: Sequence[Change], all_changes: Sequence[Change]) -> dict:
        """New content per file (None = delete) after taking ``undo`` out."""
        out: dict[str, bytes | None] = {}
        skip = set(undo)
        for path in dict.fromkeys(c.name for c in undo if c.kind in ("lines", "file")):
            mine = [c for c in all_changes if c.name == path and c.kind in ("lines", "file")]
            keep = [c for c in mine if c not in skip]
            out[path] = self._content(mine[0], keep)
        return out

    def _content(self, sample: Change, applied: Sequence[Change]) -> bytes | None:
        if sample.kind == "file":
            sha = sample.new if applied else sample.old
            return self.blob(sha) if sha else None
        assert sample.old and sample.new
        return compose(
            self.blob(sample.old), self.blob(sample.new), [c.span for c in applied if c.span]
        )


def compose(old: bytes, new: bytes, spans: Iterable[tuple[int, int, int, int]]) -> bytes:
    """``old`` with only the given line ranges taken from ``new``."""
    a, b = old.splitlines(keepends=True), new.splitlines(keepends=True)
    if b"\r" in old or b"\r" in new or b"\x0c" in old + new or b"\x0b" in old + new:
        a, b = _git_lines(old), _git_lines(new)
    out: list[bytes] = []
    at = 0
    for a0, an, b0, bn in sorted(spans):
        out += a[at:a0]
        if out and not out[-1].endswith(b"\n") and bn:
            out[-1] += b"\n"
        out += b[b0 : b0 + bn]
        at = a0 + an
    out += a[at:]
    for i, line in enumerate(out[:-1]):  # "no newline at end of file" moved inwards
        if not line.endswith(b"\n"):
            out[i] = line + b"\n"
    return b"".join(out)


def _git_lines(data: bytes) -> list[bytes]:
    parts = data.split(b"\n")
    return [p + b"\n" for p in parts[:-1]] + ([parts[-1]] if parts[-1] else [])


def _read_dotenv(path: Path) -> dict[str, str]:
    out = {}
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            m = _DOTENV_LINE.match(line)
            if m:
                out[m.group(1)] = m.group(2)
    except OSError:
        pass
    return out


def set_dotenv(text: str, name: str, value: str | None) -> str:
    """``text`` with ``name`` set to the raw ``value``, or removed when None."""
    out, done = [], False
    for line in text.splitlines(keepends=True):
        m = _DOTENV_LINE.match(line)
        if m and m.group(1) == name:
            if value is not None and not done:
                out.append(f"{line[: m.start(2)]}{value}{line[m.end(2) :]}")
                done = True
            continue
        out.append(line)
    if value is not None and not done:
        if out and not out[-1].endswith("\n"):
            out[-1] += "\n"
        out.append(f"{name}={value}\n")
    return "".join(out)


def _setting_change(
    kind: str, name: str, old: list | None, new: list | None, file: str = ""
) -> Change | None:
    if (old or [None])[0] == (new or [None])[0]:
        return None
    show = lambda s: None if s is None else (s[1] if s[1] is not None else "<hidden>")  # noqa: E731
    known = old is None or old[1] is not None  # can the earlier value be put back?
    return Change(kind, name, show(old), show(new), file=file, testable=known)


# --------------------------------------------------------------------------- #
# Private copies
# --------------------------------------------------------------------------- #


@dataclass
class Trial:
    code: int | None  # None = timed out
    lines: list[str]
    seconds: float


class Workshop:
    """Builds private copies of a project and runs the command in them."""

    def __init__(
        self,
        project: Project,
        argv: Sequence[str],
        *,
        base_tree: str,
        changes: Sequence[Change],
        prefix: str,
        overlays: Path,
        shell: bool = False,
        sealed: bool = False,
    ):
        self.project = project
        self.argv = list(argv)
        self.shell = shell
        self.sealed = sealed
        self.base_tree = base_tree
        self.changes = list(changes)
        self.prefix = Path(prefix) if prefix else None
        self.overlays = overlays
        self.shared: list[str] = []  # real folders a trial can write to
        self._tmp = Path(tempfile.mkdtemp(prefix="loglens-"))
        self.dir = self._tmp / (project.root.name or "project")
        self._index = str(self._tmp / "index")
        project.git("read-tree", base_tree, index=self._index, read_project=True)
        self._extras = self._ignored_entries()

    def __enter__(self) -> Workshop:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        remove_tree(self._tmp)

    def _ignored_entries(self) -> list[tuple[str, bool]]:
        """Files outside the stored tree that the command may need: (path, link it)."""
        raw = self.project.git(
            "ls-files", "-o", "-i", "--exclude-standard", "--directory", "-z", check=False
        )
        out = []
        for item in raw.split(b"\0"):
            rel = os.fsdecode(item).rstrip("/")
            name = rel.rsplit("/", 1)[-1]
            src = self.project.root / rel
            if not rel or name in _CACHES or name.endswith((".pyc", ".egg-info")) or name == ".git":
                continue
            link = name in _LINKED or (src / "pyvenv.cfg").exists() or not _small(src)
            if link and name not in _LINKED and not (src / "pyvenv.cfg").exists():
                self.shared.append(rel)
            out.append((rel, link))
        return out

    def _build(self, applied: Sequence[Change]) -> dict[str, str]:
        """Create the copy with ``applied`` on top of the base; return its environment."""
        remove_tree(self.dir)
        project, root = self.project, self.project.root
        if (root / ".git").exists():
            subprocess.run(
                ["git", "clone", "-q", "-s", "-n", str(root), str(self.dir)],
                capture_output=True, check=False, env=_plain_env(),
            )  # fmt: skip
            if self.dir.exists():
                subprocess.run(
                    ["git", "reset", "-q"],
                    cwd=self.dir,
                    capture_output=True,
                    check=False,
                    env=_plain_env(),
                )  # fmt: skip
        self.dir.mkdir(parents=True, exist_ok=True)
        project.git(
            "checkout-index", "-a", "-f", f"--prefix={self.dir}{os.sep}",
            index=self._index, read_project=True,
        )  # fmt: skip
        chosen = set(applied)
        for path in dict.fromkeys(c.name for c in applied if c.kind in ("lines", "file")):
            mine = [c for c in self.changes if c.name == path and c.kind in ("lines", "file")]
            data = project._content(mine[0], [c for c in mine if c in chosen])
            target = self.dir / path
            if data is None:
                target.unlink(missing_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            mode = target.stat().st_mode if target.exists() else None
            target.write_bytes(data)
            real = root / path
            if mode is None and real.exists():
                mode = real.stat().st_mode
            if mode is not None:
                os.chmod(target, stat.S_IMODE(mode))
        for rel, link in self._extras:
            _bring(root / rel, self.dir / rel, link)

        env = dict(os.environ)
        overlays = []
        for c in self.changes:
            if c in chosen or not c.testable:
                continue
            if c.kind == "env":
                if c.old is None:
                    env.pop(c.name, None)
                else:
                    env[c.name] = c.old
            elif c.kind == "dotenv":
                target = self.dir / c.file
                if target.exists():
                    text = target.read_text(encoding="utf-8", errors="replace")
                    target.write_text(set_dotenv(text, c.name, c.old), encoding="utf-8")
            elif c.kind == "package" and c.old is not None:
                overlays.append(str(self.package_dir(c.name, c.old)))
        old_path = [self._inside(p) for p in env.get("PYTHONPATH", "").split(os.pathsep) if p]
        python_path = [*overlays, *self._editable_paths(), *old_path]
        if python_path:
            env["PYTHONPATH"] = os.pathsep.join(python_path)
        env["PATH"] = os.pathsep.join(
            self._inside(p) for p in env.get("PATH", "").split(os.pathsep)
        )
        env["PWD"] = str(self.workdir)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return env

    @property
    def workdir(self) -> Path:
        return self.dir / self.project.cwd.relative_to(self.project.root)

    def _inside(self, text: str) -> str:
        """Point a path into the project at the copy instead."""
        root = str(self.project.root)
        if text == root or text.startswith(root + os.sep):
            moved = str(self.dir) + text[len(root) :]
            if os.path.exists(moved):
                return moved
        return text

    def _editable_paths(self) -> list[str]:
        """Folders that an editable install (``pip install -e``) points into the project.

        Without this the copy would import the real files instead of its own.
        """
        if not self.prefix:
            return []
        root = str(self.project.root)
        found: list[str] = []
        for site in _site_packages(self.prefix):
            for pth in [*site.glob("*.pth"), *site.glob("__editable__*.py")]:
                try:
                    source = pth.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                if pth.suffix == ".pth":
                    found += [ln.strip() for ln in source.splitlines() if ln.startswith(root)]
                else:
                    quoted = re.findall(r"['\"]([^'\"\n]+)['\"]", source)
                    paths = [p.replace("\\\\", "\\") for p in quoted]
                    found += [os.path.dirname(p) for p in paths if p.startswith(root + os.sep)]
        moved = (self._inside(p) for p in dict.fromkeys(found))
        return [p for p in moved if p.startswith(str(self.dir))]

    def package_dir(self, name: str, version: str) -> Path:
        """An earlier version of a package, unpacked outside the user's environment."""
        assert self.prefix is not None
        python = interpreter(self.prefix)
        site = next(iter(_site_packages(self.prefix)), None)
        tag = site.parent.name if site else "python"
        target = self.overlays / tag / f"{name}-{version}"
        if target.is_dir():
            return target
        if python is None:
            raise StateError(f"no Python found in {self.prefix}")
        partial = target.with_name(target.name + f".{os.getpid()}")
        remove_tree(partial)
        partial.parent.mkdir(parents=True, exist_ok=True)
        ok = install(python, ["--target", str(partial), "--no-deps", f"{name}=={version}"])
        if not ok or not partial.is_dir():
            remove_tree(partial)
            raise StateError(f"could not download {name} {version} to test it")
        os.replace(partial, target)
        return target

    def run(self, applied: Sequence[Change], timeout: float) -> Trial:
        env = self._build(applied)
        if self.shell:
            root = str(self.project.root)
            command: str | list[str] = self.argv[0].replace(root + os.sep, str(self.dir) + os.sep)
        else:
            command = [self._inside(a) for a in self.argv]
            exe = shutil.which(command[0], path=env["PATH"])
            local = self.workdir / command[0]
            if exe:
                command[0] = exe
            elif local.exists():
                command[0] = str(local)
        shell = self.shell
        if self.sealed:
            command = ["/bin/sh", "-c", command] if isinstance(command, str) else command
            shell = False
            env = seal.clean_env(env)
            # Linked folders lead back to the real ones, which stay read-only.
            command = seal.wrap(command, write=[str(self.dir)])
        t0 = time.monotonic()
        with tempfile.TemporaryFile() as out:
            kwargs: dict = {"start_new_session": True} if os.name == "posix" else {}
            try:
                proc = subprocess.Popen(
                    command, shell=shell, cwd=self.workdir, env=env,
                    stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, **kwargs,
                )  # fmt: skip
            except OSError as exc:
                return Trial(127, [str(exc)], 0.0)
            code: int | None
            try:
                code = proc.wait(timeout)
            except subprocess.TimeoutExpired:
                code = None
            finally:
                _stop(proc)
            size = out.tell() if os.name != "posix" else os.fstat(out.fileno()).st_size
            out.seek(max(0, size - MAX_TRIAL_OUTPUT))
            text = out.read().decode("utf-8", "replace")
        return Trial(code, text.splitlines(), time.monotonic() - t0)


def install(python: str, args: Sequence[str]) -> bool:
    """``pip install`` into the environment of ``python`` (uv is used if pip is absent)."""
    has_pip = subprocess.run([python, "-m", "pip", "--version"], capture_output=True, check=False)
    if has_pip.returncode == 0:
        cmd = [python, "-m", "pip", "install", "-q", "--disable-pip-version-check", *args]
    elif shutil.which("uv"):
        cmd = ["uv", "pip", "install", "-q", "--python", python, *args]
    else:
        return False
    return subprocess.run(cmd, capture_output=True, check=False).returncode == 0


def _plain_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}


def _stop(proc: subprocess.Popen) -> None:
    """End the command and anything it left running."""
    if os.name == "posix":
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    elif proc.poll() is None:
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True)
    proc.wait()


def _small(path: Path) -> bool:
    if not path.is_dir():
        return not path.exists() or path.stat().st_size <= MAX_COPY_BYTES
    files = size = 0
    for folder, _dirs, names in os.walk(path):
        for name in names:
            files += 1
            try:
                size += os.lstat(os.path.join(folder, name)).st_size
            except OSError:
                continue
            if files > MAX_COPY_FILES or size > MAX_COPY_BYTES:
                return False
    return True


def _bring(src: Path, dst: Path, link: bool) -> None:
    if not os.path.lexists(src) or os.path.lexists(dst):
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    try:
        if link:
            try:
                os.symlink(src, dst, target_is_directory=src.is_dir())
            except OSError:
                if os.name != "nt" or not src.is_dir():
                    raise
                subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(dst), str(src)], capture_output=True
                )
        elif src.is_dir():
            shutil.copytree(src, dst, symlinks=True, ignore=shutil.ignore_patterns(*_CACHES))
        else:
            shutil.copy2(src, dst, follow_symlinks=False)
    except (OSError, shutil.Error):
        pass  # an unreadable extra is not worth stopping for; the first check run will tell


def remove_tree(path: Path) -> None:
    if not os.path.lexists(path):
        return

    def retry(func, target, _exc):  # read-only files (git objects on Windows)
        try:
            os.chmod(target, stat.S_IRWXU)
            os.chmod(os.path.dirname(target), stat.S_IRWXU)
            func(target)
        except OSError:
            pass

    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=retry)
    else:
        shutil.rmtree(path, onerror=retry)
