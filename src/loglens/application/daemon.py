from __future__ import annotations

import getpass
import json
import os
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any

import platformdirs

from loglens import __version__, _me, _vault

_STATE_NAME = "daemon.json"
_SOCK_NAME = "daemon.sock"
_IS_WINDOWS = os.name == "nt"
_USE_UNIX = hasattr(socket, "AF_UNIX") and not _IS_WINDOWS

_viable_cache: bool | None = None


def _is_wsl() -> bool:
    try:
        with open("/proc/version", encoding="utf-8", errors="ignore") as fh:
            return "microsoft" in fh.read().lower()
    except OSError:
        return False


def local_ipc_viable() -> bool:
    global _viable_cache
    if _viable_cache is not None:
        return _viable_cache
    _viable_cache = _probe_bind()
    return _viable_cache


def _use_unix() -> bool:
    """A socket's path may have 103 bytes on macOS and 107 on Linux. With a longer one we use a
    port of this machine, as on Windows. Some bytes are left for the name of the probe."""
    return _USE_UNIX and len(os.fsencode(os.path.join(_runtime_dir(), _SOCK_NAME))) <= 90


def _probe_bind() -> bool:
    if _is_wsl():
        return False
    try:
        if _use_unix():
            probe = os.path.join(_runtime_dir(), f".probe.{os.getpid()}.sock")
            try:
                os.remove(probe)
            except OSError:
                pass
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sock.bind(probe)
                return True
            except OSError:
                return False
            finally:
                try:
                    sock.close()
                except OSError:
                    pass
                try:
                    os.remove(probe)
                except OSError:
                    pass
        else:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                sock.bind(("127.0.0.1", 0))
                return True
            except OSError:
                return False
            finally:
                try:
                    sock.close()
                except OSError:
                    pass
    except OSError:
        return False


def _runtime_dir() -> str:
    paths = [platformdirs.user_cache_dir("loglens", "loglens")]
    if not sys.platform.startswith("linux") or os.environ.get("XDG_RUNTIME_DIR"):
        # Without this variable (cron, containers) platformdirs answers with a folder below
        # /tmp whose parent anybody could have made before us, and warns on every command.
        paths.insert(0, platformdirs.user_runtime_dir("loglens", "loglens"))
    for path in paths:
        try:
            return _vault.private_dir(path)
        except OSError:
            continue
    # Last resort: temp dir (still per-user on typical setups).
    path = os.path.join(tempfile.gettempdir(), f"loglens-{getpass.getuser()}")
    _vault.private_dir(path)
    if hasattr(os, "getuid") and os.stat(path).st_uid != os.getuid():
        raise OSError(f"{path} belongs to someone else")  # it could be there to spy on us
    return path


def _state_path() -> str:
    return os.path.join(_runtime_dir(), _STATE_NAME)


def _read_state() -> dict[str, Any] | None:
    try:
        with open(_state_path(), encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def _write_state(state: dict[str, Any]) -> None:
    path = _state_path()
    _vault.write_private(path, json.dumps(state).encode())  # it holds the daemon's token


def _remove_state() -> None:
    for p in (_state_path(), os.path.join(_runtime_dir(), _SOCK_NAME)):
        try:
            os.remove(p)
        except OSError:
            pass


# --- cooldown: if the daemon can't start in this environment (e.g. WSL where
# the loopback socket is filtered), remember that for a few minutes so every
# subsequent command runs in-process immediately instead of re-waiting. --------
_COOLDOWN_NAME = "daemon.nodaemon"
_COOLDOWN_SECS = 300.0


def _cooldown_path() -> str:
    return os.path.join(_runtime_dir(), _COOLDOWN_NAME)


def _in_cooldown() -> bool:
    try:
        age = time.time() - os.path.getmtime(_cooldown_path())
        return age < _COOLDOWN_SECS
    except OSError:
        return False


def _set_cooldown() -> None:
    try:
        with open(_cooldown_path(), "w", encoding="utf-8") as fh:
            fh.write(str(time.time()))
    except OSError:
        pass


def _clear_cooldown() -> None:
    try:
        os.remove(_cooldown_path())
    except OSError:
        pass


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if _IS_WINDOWS:
        return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _send(conn: socket.socket, obj: dict[str, Any]) -> None:
    body = json.dumps(obj).encode("utf-8")
    conn.sendall(struct.pack(">I", len(body)) + body)


def _recv(conn: socket.socket) -> dict[str, Any] | None:
    header = _recv_exactly(conn, 4)
    if header is None:
        return None
    (length,) = struct.unpack(">I", header)
    if length == 0 or length > 512 * 1024 * 1024:  # guard against garbage
        return None
    body = _recv_exactly(conn, length)
    if body is None:
        return None
    try:
        return json.loads(body.decode("utf-8"))
    except ValueError:
        return None


def _recv_exactly(conn: socket.socket, n: int) -> bytes | None:
    chunks: list[bytes] = []
    got = 0
    while got < n:
        chunk = conn.recv(min(n - got, 1 << 20))
        if not chunk:
            return None
        chunks.append(chunk)
        got += len(chunk)
    return b"".join(chunks)


def _open_client(state: dict[str, Any], timeout: float = 5.0) -> socket.socket | None:
    try:
        if state.get("transport") == "unix":
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect(state["path"])
        else:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect(("127.0.0.1", int(state["port"])))
        return sock
    except (OSError, KeyError, ValueError):
        return None


def _request(op: str, timeout: float = 300.0, **payload: Any) -> dict[str, Any] | None:
    state = _read_state()
    if not state or not _pid_alive(int(state.get("pid", 0))):
        return None
    sock = _open_client(state, timeout=timeout)
    if sock is None:
        return None
    try:
        req = {"token": state.get("token", ""), "op": op, **payload}
        _send(sock, req)
        return _recv(sock)
    except OSError:
        return None
    finally:
        try:
            sock.close()
        except OSError:
            pass


def is_running() -> bool:
    resp = _request("ping", timeout=3.0)
    return bool(resp and resp.get("ok") and resp.get("version") == __version__)


def status() -> dict[str, Any] | None:
    resp = _request("ping", timeout=3.0)
    if not resp or not resp.get("ok"):
        return None
    return resp


def health() -> dict[str, Any]:
    """Classify the daemon, for ``loglens daemon status``.

    ``status`` is one of:

    * ``running``  - answers ping with this CLI's version (adds ``latency_ms``)
    * ``outdated`` - answers ping, but is a different LogLens version
    * ``stale``    - a state file exists but nothing answers on its socket
      (crashed or killed daemon, deleted socket, hung process)
    * ``stopped``  - no daemon and no state file
    """
    state = _read_state()
    if state is None:
        return {"status": "stopped"}
    pid = int(state.get("pid", 0) or 0)
    t0 = time.perf_counter()
    resp = _request("ping", timeout=3.0)
    latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    if resp and resp.get("ok"):
        info = {**resp, "latency_ms": latency_ms}
        if resp.get("version") != __version__:
            return {**info, "status": "outdated", "expected_version": __version__}
        return {**info, "status": "running"}
    return {
        "status": "stale",
        "pid": pid,
        "pid_alive": _pid_alive(pid),
        "transport": state.get("transport", "?"),
    }


def repair(wait: float = 5.0) -> bool:
    """Replace a stale or outdated daemon with a fresh one.

    The old state/socket is discarded and a new daemon is spawned. A recent
    failed-start cooldown is ignored, since the user asked for this explicitly.
    A hung process from the stale state is not killed (its pid may since have
    been reused by an unrelated process); the new daemon binds a fresh socket.
    """
    if not local_ipc_viable():
        return False
    h = health()
    if h["status"] == "running":
        return True
    if h["status"] == "outdated":
        stop()
    _remove_state()
    _clear_cooldown()
    return ensure_running(spawn=True, wait=wait)


def stop() -> bool:
    resp = _request("shutdown", timeout=3.0)
    ok = bool(resp and resp.get("ok"))
    if ok:
        for _ in range(20):
            if not is_running():
                break
            time.sleep(0.05)
    return ok


def ensure_running(spawn: bool = True, wait: float = 3.0) -> bool:
    if is_running():
        _clear_cooldown()
        return True
    # Environment can't host the daemon (e.g. WSL) → don't even try; no stall.
    if not local_ipc_viable():
        return False
    # A recent failed start → don't pay the wait again; run in-process now.
    if _in_cooldown():
        return False
    stale = _read_state()
    if stale is not None:
        if stale.get("version") != __version__:
            stop()
        _remove_state()
    if not spawn:
        return False
    _spawn_detached()
    deadline = time.time() + wait
    try:
        while time.time() < deadline:
            if is_running():
                _clear_cooldown()
                return True
            time.sleep(0.1)
    except KeyboardInterrupt:
        _set_cooldown()
        return False
    # Gave the daemon its chance and it didn't answer — remember that.
    _set_cooldown()
    return False


def _spawn_detached() -> None:
    cmd = _me.command("daemon", "start", "--foreground")

    log_path = os.path.join(_runtime_dir(), "daemon.log")
    try:
        logf = open(log_path, "a", encoding="utf-8")  # noqa: SIM115 (kept open for child)
    except OSError:
        logf = subprocess.DEVNULL  # type: ignore[assignment]

    kwargs: dict[str, Any] = {"stdout": logf, "stderr": logf, "stdin": subprocess.DEVNULL}
    if _IS_WINDOWS:
        kwargs["creationflags"] = 0x00000008 | 0x00000200  # DETACHED_PROCESS | NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True
    try:
        subprocess.Popen(cmd, **kwargs)  # noqa: S603
    except OSError:
        pass


def run_via_daemon(argv: list[str], spawn: bool = True) -> int | None:
    if not ensure_running(spawn=spawn):
        return None
    resp = _request(
        "run",
        argv=argv,
        cwd=os.getcwd(),
        env=dict(os.environ),
        tty=sys.stdout.isatty(),
        width=_term_width(),
    )
    if not resp or not resp.get("ok"):
        return None
    sys.stdout.write(resp.get("stdout", ""))
    sys.stdout.flush()
    sys.stderr.write(resp.get("stderr", ""))
    sys.stderr.flush()
    return int(resp.get("exit_code", 0))


def _term_width() -> int:
    try:
        return os.get_terminal_size().columns
    except OSError:
        return int(os.environ.get("COLUMNS", "100") or "100")


def _bind_listener() -> tuple[socket.socket, dict[str, Any]]:
    token = secrets.token_hex(16)
    if _use_unix():
        path = os.path.join(_runtime_dir(), _SOCK_NAME)
        try:
            os.remove(path)
        except OSError:
            pass
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.bind(path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        state = {"transport": "unix", "path": path, "port": 0}
    else:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        state = {"transport": "tcp", "path": "", "port": sock.getsockname()[1]}
    sock.listen(16)
    state.update(
        {
            "pid": os.getpid(),
            "token": token,
            "version": __version__,
            "started": time.time(),
        }
    )
    return sock, state
