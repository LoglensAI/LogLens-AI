"""The errors of your programs, one entry per mistake, kept encrypted on this computer.

A thousand crashes of one line are one entry with a count of a thousand. Written by the SDK,
by the collector for programs elsewhere, and by `loglens debug`; read by `loglens errors` and
by the editor. With LOGLENS_URL these two also read the errors of that server.
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.request
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from loglens import _net, _vault
from loglens.application.audit import _Lock

MAX_ENTRIES = 2_000  # per program; the ones not seen for the longest time are dropped
_SAFE = re.compile(r"[^\w.-]+")


def events_dir() -> Path:
    return _vault.home() / "events"


def _inside(folder: str | os.PathLike, name: str) -> Path:
    """The names come from other programs; what they say must stay in this folder."""
    base = os.path.abspath(folder)
    path = os.path.normpath(os.path.join(base, name))
    if not path.startswith(base.rstrip(os.sep) + os.sep):
        raise ValueError(f"{name!r} is not a name")
    return Path(path)


class EventStore:
    def __init__(self, app: str, folder: Path | None = None):
        self.app = app
        self.folder = _inside(folder or events_dir(), _SAFE.sub("_", app).lstrip(".")[:80] or "app")

    def _path(self, fingerprint: str) -> Path:
        return _inside(self.folder, f"{_SAFE.sub('_', fingerprint)[:64]}.event")

    def record(self, event: dict[str, Any], times: int = 1) -> dict[str, Any]:
        """Add an error, or count it when it is known. Returns the entry."""
        path = self._path(event["fingerprint"])
        _vault.private_dir(self.folder)
        now = float(event.get("time") or time.time())
        with _Lock(self.folder / "events"):
            old = self._read(path) or {}
            entry = {
                **event, "app": self.app, "count": int(old.get("count", 0)) + times,
                "first": min(old.get("first", now), now), "last": max(old.get("last", now), now),
                # An error that comes back after it was fixed is news.
                "came_back": bool(old.get("fixed")) or bool(old.get("came_back")), "fixed": False,
                "releases": _add(old.get("releases"), event.get("release")),
            }  # fmt: skip
            if not old:
                self._make_room()
            self._write(path, entry)
        return entry

    def mark_fixed(self, fingerprint: str) -> bool:
        path = self._path(fingerprint)
        if not path.exists():
            return False
        with _Lock(self.folder / "events"):
            entry = self._read(path)
            if entry is None:
                return False
            self._write(path, {**entry, "fixed": True, "came_back": False})
        return True

    def entries(self, fixed: bool = False) -> list[dict[str, Any]]:
        """The newest first."""
        found = [e for p in self.folder.glob("*.event") if (e := self._read(p)) is not None]
        found = [e for e in found if fixed or not e.get("fixed")]
        return sorted(found, key=lambda e: -e.get("last", 0))

    def _write(self, path: Path, entry: dict) -> None:
        _vault.save(path, json.dumps(entry, default=str).encode(), "event")

    def _read(self, path: Path) -> dict | None:
        try:
            entry = json.loads(_vault.load(path, "event"))
            return entry if isinstance(entry, dict) else None
        except (OSError, ValueError, _vault.VaultError):
            return None

    def _make_room(self) -> None:
        files = list(self.folder.glob("*.event"))
        if len(files) >= MAX_ENTRIES:
            files.sort(key=lambda p: p.stat().st_mtime)
            for path in files[: len(files) - MAX_ENTRIES + 1]:
                path.unlink(missing_ok=True)


def _add(known: list | None, release: str | None) -> list[str]:
    out = [r for r in known or [] if r != release]
    return [*out, release][-10:] if release else out


def apps() -> Iterator[str]:
    if events_dir().is_dir():
        for folder in sorted(events_dir().iterdir()):
            if any(folder.glob("*.event")):
                yield folder.name


# --------------------------------------------------------------------------- #
# This computer and the server
# --------------------------------------------------------------------------- #


def _ask(path: str, data: dict[str, Any] | None = None, timeout: float = 10) -> Any:
    headers = {"Content-Type": "application/json"}
    if os.environ.get("LOGLENS_TOKEN"):
        headers["Authorization"] = f"Bearer {os.environ['LOGLENS_TOKEN']}"
    servers = _net.Servers(os.environ["LOGLENS_URL"])
    body = None if data is None else json.dumps(data).encode()
    with servers.ask(
        lambda url: urllib.request.Request(url + path, body, headers), timeout=timeout
    ) as answer:
        return json.loads(answer.read(64 * 1024 * 1024))


def of_server() -> list[dict[str, Any]]:
    """Open errors of the server in LOGLENS_URL. Raises OSError or ValueError."""
    if not os.environ.get("LOGLENS_URL"):
        return []
    found = _ask("/v1/events")["events"]
    return [
        {**e, "on_server": True}
        for e in found
        if isinstance(e, dict) and {"app", "error", "fingerprint", "count", "last"} <= e.keys()
    ]


def gather(server: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Open errors of this computer and those of the server, the newest first."""
    out = {(e["app"], e["fingerprint"]): e for a in apps() for e in EventStore(a).entries()}
    for e in server:
        key = (e["app"], e["fingerprint"])
        if key not in out or e["last"] >= out[key]["last"]:
            out[key] = e
    return sorted(out.values(), key=lambda e: -e.get("last", 0))


def mark_fixed(app: str, fingerprint: str) -> bool:
    """Here and on the server."""
    done = EventStore(app).mark_fixed(fingerprint)
    if os.environ.get("LOGLENS_URL"):
        done = _ask("/v1/fixed", {"app": app, "fingerprint": fingerprint})["fixed"] or done
    return done
