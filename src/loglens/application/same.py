"""What does this project need from a computer, and does this one have it?

``save`` writes down what is there on a computer where the project works. ``compare``
finds the differences on another one. Values of settings are never written down.
"""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from loglens.infrastructure.project_state import (
    Project,
    _read_dotenv,
    _site_packages,
    python_prefix,
)

FILE_NAME = "loglens.lock.json"
# tool -> (arguments that print its version, files that show the project uses it)
_TOOLS = {
    "python": (["--version"], ["pyproject.toml", "setup.py", "requirements.txt", "*.py"]),
    "node": (["--version"], ["package.json"]),
    "npm": (["--version"], ["package-lock.json"]),
    "pnpm": (["--version"], ["pnpm-lock.yaml"]),
    "yarn": (["--version"], ["yarn.lock"]),
    "go": (["version"], ["go.mod"]),
    "cargo": (["--version"], ["Cargo.toml"]),
    "java": (["-version"], ["pom.xml", "build.gradle", "build.gradle.kts"]),
    "ruby": (["--version"], ["Gemfile"]),
    "php": (["--version"], ["composer.json"]),
    "docker": (["--version"], ["Dockerfile", "docker-compose.yml", "compose.yaml"]),
    "terraform": (["version"], ["*.tf"]),
    "make": (["--version"], ["Makefile"]),
    "cc": (["--version"], ["CMakeLists.txt", "*.c", "*.cpp"]),
}
_ENV_USE = re.compile(
    r"os\.environ\[\s*['\"](\w+)['\"]\s*\]|"  # Python: must be set
    r"\$\{([A-Z]\w+):\?|"  # shell: must be set
    r"process\.env\.([A-Z]\w+)(?!\s*(?:\|\||\?\?|\?))|"  # JavaScript without a fallback
    r"os\.LookupEnv\(\"(\w+)\"\)|std::env::var\(\"(\w+)\"\)|ENV\.fetch\(['\"](\w+)['\"]\)"
)
_SCANNED = {".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".go", ".rs", ".rb", ".sh"}
_USUAL = {"PATH", "HOME", "USER", "SHELL", "PWD", "TMPDIR", "TEMP", "CI", "NODE_ENV", "LANG"}


@dataclass(frozen=True)
class Difference:
    level: str  # "stops" | "may matter" | "small"
    what: str
    wanted: str
    here: str
    fix: str = ""


def _version(text: str) -> str:
    m = re.search(r"\d+(?:\.\d+)+", text)
    return m.group() if m else ""


def _tool_versions(root: Path, prefix: Path | None) -> dict[str, str]:
    out = {}
    path = os.environ.get("PATH", "")
    if prefix:
        path = os.pathsep.join([str(prefix / "bin"), str(prefix / "Scripts"), path])
    for tool, (args, signs) in _TOOLS.items():
        if not any(next(iter(root.glob(s)), None) for s in signs):
            continue
        names = ("python", "python3") if tool == "python" else (tool,)
        exe = next((e for n in names if (e := shutil.which(n, path=path))), None)
        version = ""
        if exe:
            try:
                done = subprocess.run(
                    [exe, *args],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    timeout=20,
                    check=False,
                )
                version = _version((done.stdout + done.stderr).decode("utf-8", "replace"))
            except (OSError, subprocess.TimeoutExpired):
                pass
        out[tool] = version
    return out


def _needed_settings(project: Project) -> list[str]:
    """Names of settings without which the code stops, and those in ``.env.example``."""
    found = set()
    listed = project.git("ls-files", "-z").split(b"\0")
    for raw in listed:
        rel = os.fsdecode(raw)
        path = project.root / rel
        if path.suffix not in _SCANNED or re.search(r"(?:^|/)(?:tests?|docs|examples?)/", rel):
            continue
        try:
            if path.stat().st_size > 1_000_000:
                continue
            text = path.read_text("utf-8", "replace")
        except OSError:
            continue
        for match in _ENV_USE.finditer(text):
            before = text[max(0, match.start() - 60) : match.start()].rsplit("\n", 1)[-1]
            after = text[match.end() : match.end() + 6]
            if re.match(r"\s*=[^=]", after) or before.lstrip().startswith(("#", "//", "*")):
                continue  # it is set here, not read
            found.add(next(g for g in match.groups() if g))
    for name in (".env.example", ".env.sample", ".env.template"):
        found |= set(_read_dotenv(project.root / name))
    return sorted(found - _USUAL)


def _packages(prefix: Path | None) -> dict[str, str]:
    out = {}
    for site in _site_packages(prefix) if prefix else []:
        for info in site.glob("*.dist-info"):
            name, _, version = info.name[: -len(".dist-info")].rpartition("-")
            if name and not (info / "direct_url.json").exists():  # not the project itself
                out[re.sub(r"[-_.]+", "-", name).lower()] = version
    return dict(sorted(out.items()))


def describe(project: Project) -> dict:
    project.store_files()
    prefix = python_prefix(["python"], project.root)
    npm = project.root / "node_modules" / ".package-lock.json"
    packages: dict[str, str] = {}
    try:
        for key, meta in json.loads(npm.read_text("utf-8"))["packages"].items():
            packages[key.removeprefix("node_modules/")] = str(meta.get("version", ""))
    except (OSError, ValueError, KeyError):
        pass
    return {
        "about": "Written by `loglens same --save`. Compare with `loglens same`.",
        "system": f"{platform.system()} {platform.machine()}",
        "tools": _tool_versions(project.root, prefix),
        "python-packages": _packages(prefix),
        "npm-packages": packages,
        "settings": _needed_settings(project),
    }


def _have_settings(project: Project) -> set[str]:
    names = set(os.environ)
    for path in project.root.glob(".env*"):
        if path.name not in (".env.example", ".env.sample", ".env.template") and path.is_file():
            names |= {k for k, v in _read_dotenv(path).items() if v.strip("'\"")}
    return names


def _step(a: str, b: str) -> int:
    """0: first number differs, 1: second, 2: a later one."""
    x, y = a.split("."), b.split(".")
    return next((i for i in range(2) if x[i : i + 1] != y[i : i + 1]), 2)


def compare(saved: dict, here: dict, have: set[str]) -> list[Difference]:
    out = []
    for name in saved.get("settings", []):
        if name not in have:
            out.append(
                Difference("stops", f"setting {name}", "set", "not set", f"add {name}=... to .env")
            )
    for tool, wanted in saved.get("tools", {}).items():
        got = here["tools"].get(tool, "")
        if wanted and not got:
            out.append(
                Difference("stops", tool, wanted, "not installed", f"install {tool} {wanted}")
            )
        elif wanted and got and wanted != got and _step(wanted, got) < 2:
            # The second number of Python and Go is a new version of the language.
            big = _step(wanted, got) == 0 or tool in ("python", "go")
            out.append(Difference("may matter" if big else "small", tool, wanted, got))
    for kind, install in (
        ("python-packages", "pip install '{}=={}'"),
        ("npm-packages", "npm install {}@{}"),
    ):
        want, got_all = saved.get(kind, {}), here.get(kind, {})
        if want and not got_all:
            what = "Python packages" if kind.startswith("python") else "npm packages"
            fix = (
                "create a virtual environment and install"
                if kind.startswith("python")
                else "npm ci"
            )
            out.append(Difference("stops", what, f"{len(want)} installed", "none", fix))
            continue
        for name, version in want.items():
            got = got_all.get(name, "")
            if not got:
                out.append(
                    Difference(
                        "stops", name, version, "not installed", install.format(name, version)
                    )
                )
            elif got != version:
                level = (
                    "may matter"
                    if _step(version, got) == 0 or version.startswith("0.")
                    else "small"
                )
                out.append(Difference(level, name, version, got, install.format(name, version)))
    if saved.get("system") and saved["system"] != here["system"]:
        out.append(Difference("may matter", "system", saved["system"], here["system"]))
    order = {"stops": 0, "may matter": 1, "small": 2}
    return sorted(out, key=lambda d: order[d.level])
