"""What LogLens keeps on disk about your logs: list it, change its key, delete it."""

from __future__ import annotations

import os
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from loglens import _policy, _vault
from loglens.application.baseline_store import default_state_dir
from loglens.application.events import events_dir
from loglens.application.models import models_folder
from loglens.infrastructure import log_store
from loglens.infrastructure.detection_spool import acquire_owner

DAY = 86_400


@dataclass
class Stored:
    path: Path
    name: str  # what the vault calls it
    encrypted: bool
    size: int
    age: float  # seconds since it was last written
    pending: bool = False  # acknowledged work, not an ordinary retention candidate


def results_dir() -> Path:
    named = os.environ.get("LOGLENS_RESULTS_DIR")
    return Path(named) if named else Path.home() / ".loglens" / "results"


def stored() -> Iterator[Stored]:
    state = Path(default_state_dir())
    for path in sorted(state.glob("*.json")):
        yield _describe(path, f"baseline {path.stem}")
    for path in sorted((state / "models").glob("*")):  # made by 0.13 and earlier
        yield _describe(path, "training rows" if path.name.endswith(".buffer.npz") else "model")
    for path in sorted(models_folder().glob("*/v*.model")):
        yield _describe(path, "model")
    for path in _vault.home().glob("answers.taught"):  # what `loglens teach` was told
        yield _describe(path, "taught")
    for path in _vault.home().glob("problems.board"):  # what the server told
        yield _describe(path, "problems")
    for path in _vault.home().glob("silence.state"):
        yield _describe(path, "silence")
    for path in _vault.home().glob("rule-state"):
        item = _describe(path, "alert rule state")
        item.pending = True
        yield item
    for folder, ext, purpose in (
        ("detection-pending", ".job", "detection job "),
        ("detection-pending", ".outcome", "detection outcome "),
        ("alert-pending", ".alert", "alert "),
        ("rule-alert-pending", ".alert", "alert "),
    ):
        for path in sorted((_vault.home() / folder).glob("*" + ext)):
            item = _describe(path, purpose + path.stem)
            item.pending = True
            yield item
    for path in sorted((_vault.home() / "usual").glob("*/*.usual")):
        yield _describe(path, "usual")
    for path in sorted((_vault.home() / "logs").glob("*/*-*.*")):
        if path.suffix in (".journal", ".block"):
            info = path.stat()
            yield Stored(path, "log lines", True, info.st_size, time.time() - info.st_mtime)
    for path in sorted(results_dir().glob("*.loglens.json")):
        yield _describe(path, "results")
    for path in sorted(events_dir().glob("*/*.event")):
        yield _describe(path, "event")
    for path in sorted((_vault.home() / "review").glob("*.index")):
        yield _describe(path, "review index")
    for path in sorted((_vault.home() / "cache").glob("synonyms.json")):
        yield _describe(path, "synonyms")
    for path in (_vault.home() / "cache").glob("load.json"):
        yield _describe(path, "load checks")


def _describe(path: Path, name: str) -> Stored:
    with open(path, "rb") as fh:
        encrypted = _vault.is_encrypted(fh.read(len(_vault.MAGIC)))
    info = path.stat()
    return Stored(path, name, encrypted, info.st_size, time.time() - info.st_mtime)


def check(item: Stored) -> None:
    """Raises VaultError when the file is not what LogLens wrote, or the key is not here."""
    if item.name == "log lines":
        for name, body in log_store.sealed_parts(item.path):
            _vault.decrypt(body, name)
    else:
        _vault.decrypt(item.path.read_bytes(), item.name)


def encrypt_again() -> tuple[int, list[str]]:
    """Offline rekey must not race the active detection owner."""
    try:
        with acquire_owner(_vault.home() / "detection-pending"):
            return _encrypt_again()
    except OSError as exc:
        return 0, [str(exc)]


def _encrypt_again() -> tuple[int, list[str]]:
    """Write every file with the current key. Returns how many, and what went wrong."""
    done, problems = 0, []
    for item in list(stored()):
        try:
            times = item.path.stat()
            if item.name == "log lines":
                log_store.encrypt_again(item.path)
            else:
                data = item.path.read_bytes()
                if item.encrypted:
                    data = _vault.decrypt(data, item.name)
                _vault.save(item.path, data, item.name)
            os.utime(item.path, ns=(times.st_atime_ns, times.st_mtime_ns))
            done += 1
        except (OSError, _vault.VaultError) as exc:
            problems.append(f"{item.path}: {exc}")
    return done, problems


def purge(days: float) -> list[Path]:
    """Age retention preserves pending work. An explicit full purge is offline."""
    if days == 0:
        with acquire_owner(_vault.home() / "detection-pending"):
            return _purge(days)
    return _purge(days)


def _purge(days: float) -> list[Path]:
    gone = []
    for item in list(stored()):
        if item.age >= days * DAY and (not item.pending or days == 0):
            item.path.unlink(missing_ok=True)
            gone.append(item.path)
    return gone


def keep_policy() -> None:
    """Delete what is older than the machine's rules allow; looks at most once an hour."""
    days = _policy.load().keep_days
    if days <= 0:
        return
    marker = Path(_vault.private_dir(default_state_dir())) / ".purged"
    if marker.exists() and time.time() - marker.stat().st_mtime < 3600:
        return
    marker.touch()
    gone = purge(days)
    if gone:
        from loglens.application import audit

        audit.record("purge", f"{len(gone)} files", f"older than {days} days")
