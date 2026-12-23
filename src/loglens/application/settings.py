"""``.loglens.toml``: settings a team keeps with its project.

The nearest ``.loglens.toml`` counts, looking from the current folder up to the root of
the git checkout, else ``[tool.loglens]`` in ``pyproject.toml`` on the same way.

A flag on the command line wins over this file, and this file over the built-in default. A project you just downloaded can hold such a file, so
settings that would send data somewhere are not accepted from it.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - same parser under another name
    import tomli as tomllib

from loglens.domain.errors import LogLensError

FILE_NAME = ".loglens.toml"
_OWN_TABLES = {"check", "logcheck"}
# Would send log content away, or run something by itself when a file is opened.
_NOT_FROM_FILE = {
    "api_key", "base_url", "azure_endpoint", "rca", "provider", "alert", "webhook", "yes",
    "allow", "allow_any", "live",
}  # fmt: skip


class SettingsError(LogLensError):
    """The file cannot be used; the message says where and why."""


@dataclass(frozen=True)
class CheckRule:
    name: str
    run: str
    files: tuple[str, ...] = ()  # run only when one of these changed
    max_new_warnings: int | None = None
    timeout: float = 0.0
    optional: bool = False


@dataclass
class Settings:
    path: Path | None = None
    commands: dict[str, dict[str, Any]] = field(default_factory=dict)
    checks: list[CheckRule] = field(default_factory=list)
    logcheck: dict[str, Any] = field(default_factory=dict)


def find_file(start: str | os.PathLike[str]) -> tuple[Path, bool] | None:
    """(file, is it a pyproject.toml) for the settings that apply in ``start``."""
    here = Path(start).resolve()
    for folder in (here, *here.parents):
        own = folder / FILE_NAME
        if own.is_file():
            return own, False
        project = folder / "pyproject.toml"
        if project.is_file() and "[tool.loglens" in project.read_text("utf-8", "replace"):
            return project, True
        if (folder / ".git").exists():
            break
    return None


def load_settings(start: str | os.PathLike[str]) -> Settings:
    found = find_file(start)
    if found is None:
        return Settings()
    path, shared = found
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise SettingsError(f"{path}: {exc}") from None
    if shared:
        data = data.get("tool", {}).get("loglens", {})
    out = Settings(path)
    for name, table in data.items():
        if not isinstance(table, dict):
            raise SettingsError(f"{path}: '{name}' must be a table such as [{name}]")
        if name == "check":
            out.checks = [_check_rule(path, key, value) for key, value in table.items()]
        elif name == "logcheck":
            out.logcheck = table
        else:
            out.commands[name] = {k.replace("-", "_"): v for k, v in table.items()}
    return out


def _check_rule(path: Path, name: str, table: Any) -> CheckRule:
    where = f"{path}: [check.{name}]"
    if isinstance(table, str):
        return CheckRule(name, table)
    if not isinstance(table, dict) or not isinstance(table.get("run"), str):
        raise SettingsError(f'{where} needs run = "your command"')
    known = {"run", "files", "max-new-warnings", "timeout", "optional"}
    if extra := set(table) - known:
        raise SettingsError(f"{where} does not know {', '.join(sorted(extra))}")
    files = table.get("files", [])
    if not isinstance(files, list) or not all(isinstance(f, str) for f in files):
        raise SettingsError(f"{where} files must be a list of patterns")
    limit = table.get("max-new-warnings")
    if limit is not None and (not isinstance(limit, int) or limit < 0):
        raise SettingsError(f"{where} max-new-warnings must be 0 or more")
    return CheckRule(
        name,
        table["run"],
        tuple(files),
        limit,
        parse_duration(table.get("timeout", 0), where),
        bool(table.get("optional", False)),
    )


def parse_duration(value: Any, where: str) -> float:
    """Seconds from ``90``, ``"90s"``, ``"10m"`` or ``"2h"``."""
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    try:
        if isinstance(value, str):
            text = value.strip().lower()
            return float(text[:-1]) * units[text[-1]] if text[-1:] in units else float(text)
        return float(value)
    except (TypeError, ValueError):
        raise SettingsError(f"{where} '{value}' is not a duration like 30s, 10m or 2h") from None


def option_defaults(settings: Settings, known: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Check the tables against the real commands and options and return the defaults.

    ``known`` maps command -> option name -> click parameter. A typing mistake must not
    pass silently: the check it was meant to change would then not run as planned.
    """
    out: dict[str, Any] = {}
    for command, options in settings.commands.items():
        if command not in known:
            raise SettingsError(f"{settings.path}: there is no command '{command}'")
        for name, value in options.items():
            where = f"{settings.path}: [{command}] {name.replace('_', '-')}"
            if name in _NOT_FROM_FILE:
                raise SettingsError(
                    f"{where} is not accepted from a project file, for safety. Use the flag or "
                    "an environment variable."
                )
            param = known[command].get(name)
            if param is None:
                raise SettingsError(f"{where} is not an option of `loglens {command}`")
            if getattr(param, "is_flag", False) != isinstance(value, bool):
                wanted = "true or false" if getattr(param, "is_flag", False) else "a value"
                raise SettingsError(f"{where} must be {wanted}")
            out.setdefault(command, {})[param.name] = value
    return out
