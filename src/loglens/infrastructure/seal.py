"""Run a command in a sealed room: no network, no secrets, no writes outside.

Linux namespaces do the work, so no administrator rights, container or daemon are
needed. Inside the room:

* the network is gone; only a private ``localhost`` is left,
* every file is read-only except the folders named in the plan,
* folders and files that hold keys look empty, and so does ``/run`` (Docker's socket),
* other processes cannot be seen,
* the command cannot get the lost rights back (``no_new_privs``, no capabilities),
* it cannot type into your terminal, or plant something that runs later outside the
  room: git hooks, git settings and editor tasks of the project stay read-only.

If any part cannot be set up, the command does not run. This file is also run on its
own as the helper that builds the room, so it uses the standard library only.
"""

from __future__ import annotations

import ctypes
import functools
import json
import os
import re
import signal
import struct
import subprocess
import sys

_NEWNS, _NEWUTS, _NEWIPC = 0x00020000, 0x04000000, 0x08000000
_NEWUSER, _NEWPID, _NEWNET = 0x10000000, 0x20000000, 0x40000000
_MS_NOSUID, _MS_NODEV, _MS_NOEXEC, _MS_BIND = 2, 4, 8, 4096
_MS_REC, _MS_PRIVATE = 16384, 1 << 18
_ATTR_RDONLY, _AT_FDCWD, _AT_RECURSIVE = 1, -100, 0x8000
_SYS_MOUNT_SETATTR = 442  # the same number on every architecture
FAILED = 125  # exit code when the room could not be built

SECRET_PATHS = (
    ".ssh", ".aws", ".azure", ".gnupg", ".kube", ".docker", ".netrc", ".npmrc", ".pypirc",
    ".git-credentials", ".config/gh", ".config/gcloud", ".config/git/credentials",
    ".local/share/keyrings", ".password-store", ".mozilla", ".config/google-chrome",
    ".config/chromium", ".config/BraveSoftware", ".bash_history", ".zsh_history",
    ".python_history", ".psql_history", ".pgpass", ".my.cnf", ".vault-token", ".terraform.d",
    ".loglens", ".claude.json", ".claude/.credentials.json", ".codex/auth.json",
)  # fmt: skip
# Files of a project that something outside the room would run later.
TRIGGERS = (
    ".git/hooks", ".git/config", ".husky", ".envrc", ".vscode", ".idea", ".loglens.toml",
    ".devcontainer", ".github/workflows",
)  # fmt: skip
_SECRET_NAME = re.compile(
    r"(?i)key|secret|token|pass|pwd|auth|cred|private|cookie|session|dsn|signature"
)
_KEEP = {"SSH_CONNECTION", "XDG_SESSION_TYPE", "XDG_SESSION_CLASS", "GOPRIVATE"}


class SealError(Exception):
    """The sealed room is not available here."""


def clean_env(env: dict[str, str]) -> dict[str, str]:
    """``env`` without anything that looks like a secret or a way out."""
    out = {}
    for name, value in env.items():
        if name in _KEEP:
            out[name] = value
        elif _SECRET_NAME.search(name) or re.search(r"://[^/\s]*:[^/\s]*@", value):
            continue
        elif name in ("DOCKER_HOST", "WSL_INTEROP", "DBUS_SESSION_BUS_ADDRESS", "SSH_AUTH_SOCK"):
            continue
        else:
            out[name] = value
    return out


@functools.lru_cache(maxsize=1)
def available() -> str:
    """Empty when sealed runs work here, otherwise the reason why not."""
    if not sys.platform.startswith("linux"):
        return "Sealed runs need Linux (WSL works too)."
    try:  # the real thing, with a command that does nothing
        done = subprocess.run(
            wrap(["true"], write=[]), capture_output=True, timeout=30, check=False,
            cwd="/",  # not the current folder: one in /tmp is gone inside the room
        )  # fmt: skip
    except (OSError, subprocess.TimeoutExpired):
        return "The helper that builds the sealed room did not start."
    if done.returncode == 0:
        return ""
    text = done.stderr.decode("utf-8", "replace").strip().rsplit(": ", 1)[-1]
    return (
        f"This Linux does not let you create a private room ({text}). On Ubuntu 24.04 and newer "
        "an administrator can allow it: "
        "sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0"
    )


def wrap(
    command: list[str], *, write: list[str], allow_net: bool = False, hide: list[str] | None = None
) -> list[str]:
    """The command line that runs ``command`` sealed. ``write`` lists writable folders."""
    keep = [os.path.join(w, t) for w in write for t in TRIGGERS]
    plan = json.dumps({"write": write, "net": allow_net, "hide": hide or [], "keep": keep})
    if getattr(sys, "frozen", False):
        return [sys.executable, "__seal__", plan, *command]
    return [sys.executable, "-I", os.path.abspath(__file__), plan, *command]


# --------------------------------------------------------------------------- #
# Everything below runs inside the helper process.
# --------------------------------------------------------------------------- #

_libc: ctypes.CDLL | None = None


def _call(name: str, *args) -> int:
    global _libc
    if _libc is None:
        _libc = ctypes.CDLL(None, use_errno=True)
    result = getattr(_libc, name)(*args)
    if result < 0:
        code = ctypes.get_errno()
        raise OSError(code, f"{name}: {os.strerror(code)}")
    return result


class _MountAttr(ctypes.Structure):
    _fields_ = [(n, ctypes.c_uint64) for n in ("set", "clear", "propagation", "userns")]


def _mount_attr(path: str, set_: int, clear: int, recursive: bool = True) -> None:
    attr = _MountAttr(set_, clear, 0, 0)
    flags = _AT_RECURSIVE if recursive else 0
    _call(
        "syscall", _SYS_MOUNT_SETATTR, _AT_FDCWD, os.fsencode(path), flags,
        ctypes.byref(attr), ctypes.c_size_t(ctypes.sizeof(attr)),
    )  # fmt: skip


def _mount(source: str, target: str, kind: str | None, flags: int, data: str = "") -> None:
    _call(
        "mount", os.fsencode(source), os.fsencode(target), kind.encode() if kind else None,
        ctypes.c_ulong(flags), data.encode() or None,
    )  # fmt: skip


def _write(path: str, text: str) -> None:
    fd = os.open(path, os.O_WRONLY)
    try:
        os.write(fd, text.encode())
    finally:
        os.close(fd)


def _enter(allow_net: bool) -> None:
    uid, gid = os.getuid(), os.getgid()
    flags = _NEWUSER | _NEWNS | _NEWPID | _NEWIPC | _NEWUTS | (0 if allow_net else _NEWNET)
    _call("unshare", flags)
    _write("/proc/self/setgroups", "deny")
    _write("/proc/self/uid_map", f"{uid} {uid} 1")
    _write("/proc/self/gid_map", f"{gid} {gid} 1")
    _mount("none", "/", None, _MS_REC | _MS_PRIVATE)


def _loopback_up() -> None:
    import fcntl
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        request = struct.pack("16sH14s", b"lo", 0x1 | 0x40, b"")  # IFF_UP | IFF_RUNNING
        fcntl.ioctl(s.fileno(), 0x8914, request)  # SIOCSIFFLAGS


def _furnish(plan: dict) -> None:
    home = os.path.expanduser("~")
    write = [os.path.realpath(p) for p in plan["write"] if os.path.exists(p)]
    for path in write:  # its own mount, so that it can stay writable
        _mount(path, path, None, _MS_BIND | _MS_REC)
    _mount_attr("/", _ATTR_RDONLY, 0)
    for path in write:
        _mount_attr(path, 0, _ATTR_RDONLY)
    for path in plan.get("keep", []):
        if os.path.exists(path) and not os.path.islink(path):
            _mount(path, path, None, _MS_BIND | _MS_REC)
            _mount_attr(path, _ATTR_RDONLY, 0)
    hide = [os.path.join(home, p) for p in SECRET_PATHS] + ["/run", "/var/run"] + plan["hide"]
    for path in dict.fromkeys(os.path.realpath(p) for p in hide):
        if any(w == path or w.startswith(path + os.sep) for w in write):
            continue  # it holds a folder the command was given
        if os.path.isdir(path):
            _mount(
                "tmpfs", path, "tmpfs", _MS_NOSUID | _MS_NODEV | _MS_NOEXEC, "size=16m,mode=0700"
            )
        elif os.path.exists(path):
            _mount("/dev/null", path, None, _MS_BIND)
    if "/tmp" not in write:  # an empty one of its own, with the given folders put back
        inside = {w: os.open(w, os.O_PATH) for w in write if w.startswith("/tmp/")}
        _mount("tmpfs", "/tmp", "tmpfs", _MS_NOSUID | _MS_NODEV, "mode=1777")
        for path, fd in inside.items():
            os.makedirs(path, exist_ok=True)
            _mount(f"/proc/self/fd/{fd}", path, None, _MS_BIND | _MS_REC)
            os.close(fd)
    _mount("tmpfs", "/dev/shm", "tmpfs", _MS_NOSUID | _MS_NODEV, "mode=1777")
    for device in ("null", "zero", "full", "random", "urandom", "tty"):
        path = f"/dev/{device}"
        if os.path.exists(path):  # writing to a device is not writing to the disk
            _mount(path, path, None, _MS_BIND)
            _mount_attr(path, 0, _ATTR_RDONLY, recursive=False)


def _drop_rights() -> None:
    for capability in range(64):
        try:
            _call("prctl", 24, capability, 0, 0, 0)  # PR_CAPBSET_DROP
        except OSError:
            break
    _call("prctl", 47, 4, 0, 0, 0)  # PR_CAP_AMBIENT, CLEAR_ALL
    _call("prctl", 38, 1, 0, 0, 0)  # PR_SET_NO_NEW_PRIVS


def _exit_like(status: int) -> int:
    return 128 + os.WTERMSIG(status) if os.WIFSIGNALED(status) else os.WEXITSTATUS(status)


def main(argv: list[str]) -> int:
    plan, command = json.loads(argv[0]), argv[1:]
    cwd = os.getcwd()
    try:
        _enter(plan["net"])
        outer = os.fork()  # the first child is process 1 of the room
        if outer:
            for name in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):  # hand them on
                signal.signal(name, lambda *_: os.kill(outer, signal.SIGTERM))
            _pid, status = os.waitpid(outer, 0)
            return _exit_like(status)
        _call("prctl", 1, signal.SIGKILL, 0, 0, 0)  # PR_SET_PDEATHSIG
        if not plan["net"]:
            _loopback_up()
        _mount("proc", "/proc", "proc", _MS_NOSUID | _MS_NODEV | _MS_NOEXEC)
        _furnish(plan)
        os.chdir(cwd)
    except OSError as exc:
        sys.stderr.write(f"[LogLens] could not seal the command, so it was not run: {exc}\n")
        sys.stderr.flush()
        os._exit(FAILED)
    pid = os.fork()
    if pid == 0:
        try:
            os.setsid()  # no controlling terminal: nothing can be typed into it
            _drop_rights()
            os.execvp(command[0], command)
        except OSError as exc:
            sys.stderr.write(f"{command[0]}: {exc.strerror}\n")
            sys.stderr.flush()
            os._exit(127 if exc.errno == 2 else 126)
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, lambda *_: os.kill(-1, signal.SIGINT))
    code = FAILED
    while True:  # process 1 also collects orphans; leaving ends everything in the room
        done, status = os.wait()
        if done == pid:
            code = _exit_like(status)
            break
    os._exit(code)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
