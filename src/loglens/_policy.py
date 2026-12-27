"""Rules that an administrator sets for LogLens on a machine, and that users can't lift.

The file is ``/etc/loglens/policy.toml`` (``%ProgramData%\\LogLens\\policy.toml`` on Windows).
Where there is none, ``LOGLENS_POLICY`` may name one, for example in a container. A rule file
that can't be read or holds an unknown rule stops LogLens: a typing error must not open what
the rule was meant to close.

    [network]
    allow = ["hooks.slack.com", "*.example.com"]  # nothing else is contacted; [] = nothing

    [ai]
    enabled = false                 # nothing goes to a language model

    [data]
    require-encryption = true       # unencrypted models and training data are refused
    require-own-key = true          # the key must not lie next to the data
    keep-days = 90                  # older learned data and results are deleted

    [commands]
    require-seal = true             # run, blame, prove, debug and mcp are always sealed
    autopilot-live = false          # autopilot may only watch
"""

from __future__ import annotations

import fnmatch
import functools
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib


class PolicyError(Exception):
    """Something that the administrator of this machine does not allow."""


@dataclass(frozen=True)
class Policy:
    path: str = ""
    network_allow: tuple[str, ...] | None = None  # None: no rule
    ai_enabled: bool = True
    require_tls: bool = False
    require_encryption: bool = False
    require_own_key: bool = False
    keep_days: int = 0
    require_seal: bool = False
    autopilot_live: bool = True
    raw: dict = field(default_factory=dict, compare=False)


_RULES: dict[tuple[str, str], tuple[str, type]] = {
    ("network", "allow"): ("network_allow", list),
    ("server", "require-tls"): ("require_tls", bool),
    ("ai", "enabled"): ("ai_enabled", bool),
    ("data", "require-encryption"): ("require_encryption", bool),
    ("data", "require-own-key"): ("require_own_key", bool),
    ("data", "keep-days"): ("keep_days", int),
    ("commands", "require-seal"): ("require_seal", bool),
    ("commands", "autopilot-live"): ("autopilot_live", bool),
}


def system_path() -> Path:
    if sys.platform == "win32":
        return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "LogLens" / "policy.toml"
    return Path("/etc/loglens/policy.toml")


def _find() -> Path | None:
    system = system_path()
    if system.exists():
        return system
    named = os.environ.get("LOGLENS_POLICY")
    return Path(named) if named else None


def load() -> Policy:
    path = _find()
    if path is None:
        return Policy()
    try:
        stamp = path.stat().st_mtime_ns
    except OSError as exc:
        raise PolicyError(f"The policy file {path} can't be read: {exc.strerror}") from None
    return _parse(str(path), stamp)


@functools.lru_cache(maxsize=4)
def _parse(path: str, _stamp: int) -> Policy:
    try:
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise PolicyError(f"The policy file {path} can't be read: {exc}") from None
    values: dict[str, Any] = {}
    value: Any
    for table, rules in data.items():
        if not isinstance(rules, dict):
            raise PolicyError(f"{path}: unknown rule {table!r}")
        for name, value in rules.items():
            known = _RULES.get((table, name))
            if known is None:
                raise PolicyError(f"{path}: unknown rule {table}.{name}")
            field_name, kind = known
            if type(value) is not kind or (kind is list and not _only_text(value)):
                raise PolicyError(f"{path}: {table}.{name} must be a {kind.__name__}")
            values[field_name] = _lower(value) if kind is list else value
    return Policy(path=path, raw=data, **values)


def _only_text(value: Any) -> bool:
    return all(isinstance(v, str) for v in value)


def _lower(value: Any) -> tuple[str, ...]:
    return tuple(v.lower() for v in value)


def check_url(url: str) -> None:
    """Raise unless the machine's rules allow contact with this address."""
    allow = load().network_allow
    if allow is None:
        return
    host = (urlsplit(url).hostname or "").lower()
    if not any(fnmatch.fnmatchcase(host, pattern) for pattern in allow):
        raise PolicyError(f"The policy of this machine does not allow contact with {host or url}.")


def check_ai() -> None:
    if not load().ai_enabled:
        raise PolicyError("The policy of this machine does not allow the use of language models.")
