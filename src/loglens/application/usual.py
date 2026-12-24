"""Keeps what is usual for a program, encrypted like everything learned from your logs."""

from __future__ import annotations

import json
import re
import zlib
from pathlib import Path

from loglens import _vault
from loglens.detection.normal import Normal
from loglens.domain.errors import LogLensError

_NAME = re.compile(r"[A-Za-z0-9][\w.-]{0,63}")
MOST_BYTES = 200_000_000  # unpacked


def folder() -> Path:
    return _vault.home() / "usual"


def _path(name: str, sort: str) -> Path:
    if not _NAME.fullmatch(name):
        raise LogLensError(f"{name!r} is not a name. Use letters, digits, - and _.")
    return folder() / sort / f"{name}.usual"


def check_name(name: str) -> None:
    _path(name, "named")


def _file_of(app: str) -> str:
    """Programs may have any name, so a number keeps "a/b" and "a_b" apart."""
    plain = re.sub(r"[^\w-]+", "_", app, flags=re.ASCII).strip("_-")[:40] or "app"
    return f"a-{plain}-{zlib.crc32(app.encode()):08x}"


def save(normal: Normal, name: str) -> None:
    _write(_path(name, "named"), normal)


def load(name: str) -> Normal:
    path = _path(name, "named")
    if not path.is_file():
        known = ", ".join(names()) or "none"
        raise LogLensError(
            f"Nothing is saved as {name!r}. Known: {known}. Make it with: loglens watch ... --save-as {name}"
        )
    return _read(path, name)


def names() -> list[str]:
    return sorted(p.stem for p in (folder() / "named").glob("*.usual"))


def remember(normal: Normal, app: str) -> None:
    _write(_path(_file_of(app), "apps"), normal)


def recall(app: str) -> Normal | None:
    """What was usual for this program before a restart. None if that is not known."""
    path = _path(_file_of(app), "apps")
    try:
        return _read(path, app) if path.is_file() else None
    except (OSError, LogLensError, _vault.VaultError):
        return None  # it is learned again


def _write(path: Path, normal: Normal) -> None:
    _vault.private_dir(path.parent)
    data = json.dumps(normal.to_dict(), separators=(",", ":")).encode()
    _vault.save(path, zlib.compress(data, 6), "usual")


def _read(path: Path, name: str) -> Normal:
    data = _vault.load(path, "usual")
    try:
        unpack = zlib.decompressobj()
        text = unpack.decompress(data, MOST_BYTES)
        if unpack.unconsumed_tail:
            raise ValueError("too large")
        return Normal.from_dict(json.loads(text), name)
    except (ValueError, KeyError, TypeError, zlib.error):
        raise LogLensError(
            f"{path} can't be read by this version of LogLens. Save it again."
        ) from None
