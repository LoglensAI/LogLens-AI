"""Everything LogLens learns from your logs is encrypted on disk.

Models, training rows, baselines and saved results are written with AES-256-GCM. Changing a
single bit, or putting one file in the place of another, is noticed when it is read.

The key comes from the first of these that is set:

1. ``LOGLENS_KEY``: 32 bytes as base64 or hex, or a passphrase of 16 characters or more,
2. ``LOGLENS_KEY_FILE``: a file with such a key, for example a mounted secret,
3. ``LOGLENS_KEY_COMMAND``: a command that prints it, for example
   ``aws secretsmanager get-secret-value --secret-id loglens --query SecretString --output text``,
4. a key LogLens makes on first use, in ``~/.loglens/key``, readable by you alone.

The fourth protects copies of the data (backups, a synced folder, a disk image without your
home folder), but not against someone who can read everything your account can read. Use one of
the first three in production.

A key file, ``LOGLENS_KEY`` or the command may give several keys, one per line. The first one
encrypts; the others can still decrypt. That is how a key is changed without losing data.
"""

from __future__ import annotations

import base64
import binascii
import errno
import functools
import hashlib
import os
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from loglens import _policy

MAGIC = b"LGLNSv1\n"
_ID, _NONCE = 8, 12


class VaultError(Exception):
    """An encrypted file could not be read or written."""


class FolderError(VaultError, OSError):
    """The folder for what LogLens keeps cannot be written to."""


class KeyFileError(VaultError):
    """The key that LogLens made for itself cannot be read any more."""


class DamagedError(VaultError):
    """The key is right, but the content is not what LogLens wrote."""


def sync_directory(path: str | os.PathLike) -> None:
    """Persist directory entries on POSIX filesystems. Windows has no portable
    directory fsync API; file contents there are still flushed with fsync."""
    if os.name == "nt":
        return
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def private_dir(path: str | os.PathLike) -> str:
    """Make a folder that only this user can open."""
    path = os.fspath(path)
    if not os.path.isdir(path):
        try:
            missing = []
            current = Path(path).absolute()
            while not current.exists():
                missing.append(current)
                current = current.parent
            os.makedirs(path, mode=0o700, exist_ok=True)
            for created in reversed(missing):
                sync_directory(created.parent)
        except OSError as exc:
            if exc.errno not in (errno.EACCES, errno.EPERM, errno.EROFS):
                raise
            who = f"user {os.getuid()}" if hasattr(os, "getuid") else "this user"
            raise FolderError(
                f"LogLens ({who}) cannot write to {path}. Let it write there (for a volume of a "
                "container: chown it, or set fsGroup), or name another folder in LOGLENS_STATE_DIR."
            ) from None
    return path


def write_private(path: str | os.PathLike, data: bytes) -> None:
    """Write in one step, readable by this user only from the first byte on."""
    path = os.fspath(path)
    folder = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=".loglens-")  # mkstemp gives 0600
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        for wait in (0.01, 0.03, 0.1, 0.3, 1.0):
            try:
                os.replace(tmp, path)
                sync_directory(folder)
                return
            except PermissionError:
                if os.name != "nt":
                    raise
                time.sleep(wait)  # somebody is reading it, or a virus scanner looks at it
        os.replace(tmp, path)
        sync_directory(folder)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def _to_key(text: str) -> bytes:
    text = text.strip()
    for decode in (bytes.fromhex, functools.partial(base64.b64decode, validate=True)):
        try:
            raw = decode(text)
        except (ValueError, binascii.Error):
            continue
        if len(raw) == 32:
            return raw
    if len(text) < 16:
        raise VaultError("The key must be 32 bytes (base64 or hex) or 16 characters or longer.")
    return _from_passphrase(text)


@functools.lru_cache(maxsize=8)
def _from_passphrase(text: str) -> bytes:
    # A fixed salt: the same passphrase must open the files on every machine of a team.
    return hashlib.scrypt(
        text.encode(), salt=b"loglens.vault.v1", n=2**15, r=8, p=1, maxmem=2**26, dklen=32
    )


def home() -> Path:
    state = os.environ.get("LOGLENS_STATE_DIR")
    return Path(state) if state else Path.home() / ".loglens"


def _own_key_file() -> Path:
    return home() / "key"


@functools.lru_cache(maxsize=2)
def _run_key_command(command: str) -> str:
    # It may ask a person for a password, but must not read what is meant for us (editor, pipe).
    typed = sys.stdin is not None and sys.stdin.isatty()
    done = subprocess.run(
        command, shell=True, capture_output=True, text=True, timeout=60,
        stdin=None if typed else subprocess.DEVNULL,
    )  # fmt: skip
    if done.returncode != 0 or not done.stdout.strip():
        raise VaultError(f"LOGLENS_KEY_COMMAND failed: {done.stderr.strip()[-200:]}")
    return done.stdout


def key_source() -> str:
    for name in ("LOGLENS_KEY", "LOGLENS_KEY_FILE", "LOGLENS_KEY_COMMAND"):
        if os.environ.get(name):
            return name
    return str(_own_key_file())


def _keys() -> list[bytes]:
    source = key_source()
    if source == "LOGLENS_KEY":
        text = os.environ[source]
    elif source == "LOGLENS_KEY_FILE":
        try:
            text = Path(os.environ[source]).read_text(encoding="utf-8")
        except OSError as exc:
            raise VaultError(f"LOGLENS_KEY_FILE: {exc.strerror}") from None
    elif source == "LOGLENS_KEY_COMMAND":
        text = _run_key_command(os.environ[source])
    else:
        if _policy.load().require_own_key:
            raise VaultError(
                "The policy of this machine asks for a key of its own: set LOGLENS_KEY, "
                "LOGLENS_KEY_FILE or LOGLENS_KEY_COMMAND."
            )
        text = _make_or_read(Path(source))
    keys = [_to_key(line) for line in text.splitlines() if line.strip()]
    if not keys:
        raise VaultError(f"{source} holds no key.")
    return keys


def _make_or_read(path: Path) -> str:
    try:
        text = path.read_text(encoding="ascii")
        if any(line.strip() for line in text.splitlines()):
            for line in text.splitlines():
                if line.strip():
                    _to_key(line)
            return text
        raise UnicodeError
    except FileNotFoundError:
        pass
    except (UnicodeError, VaultError):
        raise KeyFileError(
            f"The key in {path} is damaged, so what LogLens has stored cannot be read. Put the "
            "file back from a backup, or start again without the old data: loglens vault purge --older-than 0d"
        ) from None
    except OSError as exc:
        raise VaultError(f"{path}: {exc.strerror}") from None
    private_dir(path.parent)
    text = base64.b64encode(secrets.token_bytes(32)).decode() + "\n"
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".key-")
    with os.fdopen(fd, "w") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    try:  # two processes may get here at once: only the first key counts
        os.link(tmp, path)
    except FileExistsError:
        pass
    except OSError:  # a file system without hard links
        if not path.exists():
            os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    sync_directory(path.parent)
    return path.read_text(encoding="ascii")


def new_key() -> str:
    return base64.b64encode(secrets.token_bytes(32)).decode()


def drop_damaged_key() -> bool:
    """Take away the key that LogLens made, if it cannot be read any more. True if it was so."""
    path = _own_key_file()
    if key_source() != str(path) or not path.is_file():
        return False
    try:
        _make_or_read(path)
    except KeyFileError:
        path.unlink()
        return True
    return False


def rotate_own_key() -> None:
    """Put a new key in front of the one LogLens made. Old files stay readable."""
    path = _own_key_file()
    write_private(path, (new_key() + "\n" + _make_or_read(path)).encode())


def forget_old_keys() -> None:
    path = _own_key_file()
    write_private(path, (_make_or_read(path).splitlines()[0] + "\n").encode())


def _key_id(key: bytes) -> bytes:
    return hashlib.sha256(b"id" + key).digest()[:_ID]


def encrypt(data: bytes, name: str) -> bytes:
    """``name`` says what the data is; it must be the same when reading."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    key, nonce = _keys()[0], secrets.token_bytes(_NONCE)
    return MAGIC + _key_id(key) + nonce + AESGCM(key).encrypt(nonce, data, MAGIC + name.encode())


def is_encrypted(blob: bytes) -> bool:
    return blob.startswith(MAGIC)


def decrypt(blob: bytes, name: str) -> bytes:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    if not is_encrypted(blob):
        raise VaultError(f"{name} is not encrypted.")
    at = len(MAGIC)
    wanted, nonce, body = blob[at : at + _ID], blob[at + _ID : at + _ID + _NONCE], blob[at + 20 :]
    key = next((k for k in _keys() if _key_id(k) == wanted), None)
    if key is None:
        raise VaultError(f"{name} was encrypted with a key that is not here ({key_source()}).")
    try:
        return AESGCM(key).decrypt(nonce, body, MAGIC + name.encode())
    except InvalidTag:
        raise DamagedError(f"{name} was changed or damaged after LogLens wrote it.") from None


def save(path: str | os.PathLike, data: bytes, name: str) -> None:
    private_dir(os.path.dirname(os.path.abspath(path)))
    write_private(path, encrypt(data, name))


def load(path: str | os.PathLike, name: str) -> bytes:
    """Read a file written by :func:`save`, or one from before LogLens encrypted (it is
    encrypted the next time it is saved), unless the machine's policy forbids that."""
    with open(path, "rb") as fh:
        blob = fh.read()
    if is_encrypted(blob):
        return decrypt(blob, name)
    if _policy.load().require_encryption:
        raise VaultError(f"{path} is not encrypted, and the policy of this machine asks for it.")
    return blob
