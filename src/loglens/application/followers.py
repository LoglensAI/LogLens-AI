"""Where log lines come from: files, containers and the system journal, followed for months.

Every follower remembers how far it got, next to LogLens' other data. After a restart it goes
on there, so nothing is lost and nothing comes twice. What was read counts as done only after
it was taken by the next one (a store on this computer or a LogLens server elsewhere).
"""

from __future__ import annotations

import glob
import http.client
import io
import json
import logging
import os
import queue
import re
import shutil
import socket
import struct
import subprocess
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import IO, Any
from urllib.parse import quote, urlsplit

from loglens import _vault
from loglens.detection.timeutil import epoch

logger = logging.getLogger("loglens.followers")
Sink = Callable[[str, list[bytes], list[float]], None]  # raises OSError when it is not there

CHUNK = 1 << 20
MAX_FILES = 2_000
_CRI = re.compile(rb"^(\d{4}-\d\d-\d\dT\S+) (?:stdout|stderr) ([FP])(?:\S*) (.*)$", re.DOTALL)
_POD = re.compile(r"[/\\]pods[/\\]([^_/\\]+)_([^_/\\]+)_[^/\\]+[/\\]([^/\\]+)[/\\][^/\\]+$")
_RUN = re.compile(r"[/\\]pods[/\\][^_/\\]+_([^_/\\]+)_[^/\\]+[/\\]([^/\\]+)[/\\](\d+)\.log$")
# Ended because somebody asked it to: by itself, with Ctrl-C, or with a request to stop.
_ON_REQUEST = (0, 130, 143)
_PRIORITY = {"0": "FATAL", "1": "FATAL", "2": "FATAL", "3": "ERROR", "4": "WARN", "5": "NOTICE", "6": "INFO", "7": "DEBUG"}  # fmt: skip


class Places:
    """How far every source was read."""

    def __init__(self, path: Path | None = None):
        self.path = path or _vault.home() / "followed.json"
        self._lock = threading.Lock()
        self._saved = 0.0
        try:
            found = json.loads(self.path.read_text(encoding="utf-8"))
            self.known: dict[str, Any] = found if isinstance(found, dict) else {}
        except (OSError, ValueError):
            self.known = {}

    def set(self, source: str, place: Any) -> None:
        with self._lock:
            self.known[source] = place
            due = time.monotonic() - self._saved > 0.2
        if due:
            self.save()

    def forget(self, source: str) -> None:
        with self._lock:
            self.known.pop(source, None)

    def save(self) -> None:
        with self._lock:
            text = json.dumps(self.known)
            self._saved = time.monotonic()
        try:
            _vault.private_dir(self.path.parent)
            _vault.write_private(self.path, text.encode())
        except OSError as exc:
            logger.warning("cannot remember how far the logs were read: %s", exc)


class _File:
    def __init__(self, path: str, app: str, place: Any, from_start: bool):
        self.path, self.app = path, app
        self.fh: IO[bytes] | None = None
        self.rest = b""
        self.partial = b""  # a long line that Kubernetes cut into pieces
        self.first = b""  # what is told before the first line
        self.inode: int = place[0] if place else 0
        self.at: int = place[1] if place else 0 if from_start else -1

    def open(self) -> bool:
        fh = open(self.path, "rb")  # noqa: SIM115 — stays open between rounds
        info = os.fstat(fh.fileno())
        if self.at == -1:
            self.at = info.st_size
        elif info.st_ino != self.inode or info.st_size < self.at:  # another file, or cut
            self.at, self.rest, self.partial = 0, b"", b""
        self.inode = info.st_ino
        fh.seek(self.at)
        self.fh = fh
        return True

    def renamed(self) -> str | None:
        """The file that had our name before, if it was renamed while we were not looking and has
        lines that we have not read."""
        if not self.inode or self.at < 0 or os.stat(self.path).st_ino == self.inode:
            return None
        with os.scandir(os.path.dirname(self.path) or ".") as found:
            for i, x in enumerate(found):
                if i > MAX_FILES:
                    break
                if x.is_file(follow_symlinks=False):
                    info = os.stat(x.path)  # on Windows only this one knows the number of a file
                    if info.st_ino == self.inode and info.st_size > self.at:
                        return x.path
        return None

    def close(self) -> None:
        if self.fh is not None:
            self.fh.close()
            self.fh = None


class FileFollower:
    """Follows all files that fit patterns such as ``shop=/var/log/shop/*.log``."""

    def __init__(
        self, patterns: list[str], places: Places, *, from_start: bool = False,
        kubernetes: bool = False,
    ):  # fmt: skip
        self.patterns: list[tuple[str, str]] = []
        for p in patterns:
            name, eq, pattern = p.partition("=")
            self.patterns.append((name, pattern) if eq and "/" not in name else ("", p))
        if kubernetes:
            self.patterns.append(("", "/var/log/pods/*/*/*.log"))
        self.kubernetes, self.places = kubernetes, places
        self.from_start = from_start
        self.files: dict[str, _File] = {}
        self._next_look = 0.0
        self._first = True

    def _look(self) -> None:
        found: dict[str, str] = {}
        for name, pattern in self.patterns:
            paths = [pattern] if not glob.has_magic(pattern) else glob.glob(pattern, recursive=True)
            for path in paths[:MAX_FILES]:
                if path.endswith((".gz", ".bz2", ".xz", ".zst")) or not os.path.isfile(path):
                    continue
                found[path] = name or self._name(path)
        for path, app in found.items():
            if path not in self.files and not (
                self.kubernetes and app.rpartition("/")[2].startswith("loglens")
            ):
                place = self.places.known.get(f"file {path}")
                # A file that appears later is new, so all of it is.
                start = self.from_start or not self._first
                self.files[path] = _File(path, app, place, start)
                if place is None:
                    self.files[path].first = self._restart(path)
        for path in list(self.files):
            if path not in found and self.files[path].fh is None:
                self.places.forget(f"file {path}")
                del self.files[path]
        self._first = False

    def _restart(self, path: str) -> bytes:
        """A program that was killed, for example for too much memory, can't say so itself. But
        Kubernetes starts another file when it starts a container again, and counts them."""
        run = _RUN.search(path)
        if not run or run[3] == "0":
            return b""
        before = os.path.join(os.path.dirname(path), f"{int(run[3]) - 1}.log")
        if self._first and f"file {before}" not in self.places.known:
            return b""  # it was so before we came
        times = "1 restart" if run[3] == "1" else f"{run[3]} restarts"
        return f"ERROR container {run[2]} of pod {run[1]} ended and was started again, {times} so far".encode()  # fmt: skip

    @staticmethod
    def _name(path: str) -> str:
        pod = _POD.search(path)
        return f"{pod[1]}/{pod[3]}" if pod else Path(path).stem

    def poll(self, sink: Sink) -> int:
        """Read what is new in every file. Returns the number of lines."""
        if time.monotonic() >= self._next_look:
            self._look()
            self._next_look = time.monotonic() + 5
        return sum(self._read(f, sink) for f in list(self.files.values()))

    def _read(self, f: _File, sink: Sink) -> int:
        n = 0
        try:
            if f.first:
                sink(f.app, [f.first], [time.time()])
                f.first = b""
            if f.fh is None:
                f.rest = b""
                old = f.renamed()
                if old:
                    n += self._last_lines(f, old, sink)
                f.open()
            assert f.fh is not None
            while data := f.fh.read(CHUNK):
                n += self._pass(f, f.rest + data, sink)
                if n > 200_000:  # let the others have a turn
                    return n
            if os.name == "nt":  # there, nobody can rename or delete a file that we keep open
                f.close()
            else:
                now = os.stat(f.path)
                if now.st_ino != f.inode or now.st_size < f.at:
                    # What was written between the last look and the renaming, and a last line
                    # without an end: nothing more will come into this file.
                    last = f.rest + f.fh.read()
                    if last and now.st_ino != f.inode:
                        n += self._pass(f, last if last.endswith(b"\n") else last + b"\n", sink)
                    f.close()
        except FileNotFoundError:
            f.close()
        except ConnectionError:  # the receiver is away: go back to the last line that it took
            if f.fh is not None:
                f.fh.seek(f.at)
            f.rest = b""
            raise
        except OSError as exc:
            logger.debug("%s: %s", f.path, exc)
            f.close()  # the next round begins at the last line that was taken
            f.rest = b""
        return n

    def _last_lines(self, f: _File, old: str, sink: Sink) -> int:
        n = 0
        with open(old, "rb") as fh:
            fh.seek(f.at)
            while data := fh.read(CHUNK):
                n += self._pass(f, f.rest + data, sink)
            if f.rest:
                n += self._pass(f, f.rest + b"\n", sink)
        return n

    def _pass(self, f: _File, data: bytes, sink: Sink) -> int:
        end = data.rfind(b"\n") + 1
        if not end and len(data) > CHUNK:
            end = len(data)  # a line without an end
        lines = data[:end].split(b"\n")
        if not lines[-1]:
            lines.pop()
        now = time.time()
        times = [now] * len(lines)
        cut = f.partial
        docker = bool(lines) and lines[0].startswith(b'{"log":') and bool(_POD.search(f.path))
        if docker or f.path.startswith("/var/log/pods/") or (lines and _CRI.match(lines[0])):
            lines, times = (self._docker if docker else self._cri)(f, lines, now)
        else:
            lines = [line.rstrip(b"\r") for line in lines]
        if lines:
            try:
                sink(f.app, lines, times)
            except OSError:
                f.partial = cut
                raise
        f.rest = data[end:]
        f.at = f.at + end
        self.places.set(f"file {f.path}", [f.inode, f.at])
        return len(lines)

    @staticmethod
    def _cri(f: _File, lines: list[bytes], now: float) -> tuple[list[bytes], list[float]]:
        out, times = [], []
        for line in lines:
            m = _CRI.match(line)
            if not m:
                out.append(line)
                times.append(now)
                continue
            f.partial += m[3]
            if m[2] == b"F" or len(f.partial) > CHUNK:
                out.append(f.partial)
                times.append(epoch(m[1].decode()) or now)
                f.partial = b""
        return out, times

    @staticmethod
    def _docker(f: _File, lines: list[bytes], now: float) -> tuple[list[bytes], list[float]]:
        """Nodes whose containers run in Docker keep each line as JSON."""
        out, times = [], []
        for line in lines:
            try:
                told = json.loads(line)
                text, when = told["log"].encode("utf-8", "replace"), told.get("time")
            except (ValueError, KeyError, TypeError, AttributeError):
                text, when = line + b"\n", None
            f.partial += text
            if text.endswith(b"\n") or len(f.partial) > CHUNK:
                out.append(f.partial.rstrip(b"\r\n"))
                times.append((epoch(when) if isinstance(when, str) else None) or now)
                f.partial = b""
        return out, times

    def run(self, sink: Sink, stop: threading.Event) -> None:
        wait = 0.5
        while not stop.is_set():
            try:
                self.poll(sink)
                wait = 0.5
            except ConnectionError as exc:
                logger.warning("logs wait here until they can be sent: %s", exc)
                wait = min(wait * 2, 30)
            stop.wait(wait)
        for f in self.files.values():
            f.close()
        self.places.save()


# --------------------------------------------------------------------------- #
# Containers
# --------------------------------------------------------------------------- #


DOCKER = "npipe:////./pipe/docker_engine" if os.name == "nt" else "unix:///var/run/docker.sock"


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float | None):
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self) -> None:
        if not hasattr(socket, "AF_UNIX"):
            raise OSError("Python for Windows can't open a unix:// address. Docker Desktop has npipe:////./pipe/docker_engine")  # fmt: skip
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self._path)


class _Pipe:
    """The named pipe of Docker on Windows, with as much of a socket as HTTP needs."""

    def __init__(self, path: str):
        for tries in range(20):
            try:
                self._fh = open(path, "r+b", buffering=0)  # noqa: SIM115 — lives as long as the answer
                return
            except OSError as exc:
                if (
                    getattr(exc, "winerror", 0) != 231 or tries == 19
                ):  # all ends of the pipe are busy
                    raise
                time.sleep(0.05)

    def sendall(self, data: bytes) -> None:
        view = memoryview(data)
        while view:
            view = view[self._fh.write(view) or 0 :]

    def makefile(self, *_a: Any, **_k: Any) -> io.BufferedReader:
        return io.BufferedReader(self._fh)

    def close(self) -> None:
        """The answer still reads from it; it is closed together with that."""


class _PipeConnection(http.client.HTTPConnection):
    def __init__(self, path: str):
        super().__init__("localhost")
        self._path = path

    def connect(self) -> None:
        self.sock = _Pipe(self._path)


class DockerFollower:
    """Follows the output of every container on this computer, also of ones that start later.

    The label ``loglens.enable=false`` leaves a container out, ``loglens.name`` names it.
    """

    def __init__(self, places: Places, address: str = "", only: list[str] | None = None):
        self.address = address or os.environ.get("DOCKER_HOST") or DOCKER
        self.places, self.only = places, only or []
        self._running: dict[str, threading.Thread] = {}
        self._began = time.time()
        self._me = _own_container()

    def _ask(self, path: str, timeout: float | None = 10) -> http.client.HTTPResponse:
        where = urlsplit(self.address)
        c: http.client.HTTPConnection
        if where.scheme == "unix":
            c = _UnixConnection(where.path, timeout)
        elif where.scheme == "npipe":
            c = _PipeConnection(where.path.replace("/", "\\"))
        elif where.scheme in ("tcp", "http") and where.hostname:
            c = http.client.HTTPConnection(where.hostname, where.port or 2375, timeout=timeout)
        else:
            raise OSError(f"DOCKER_HOST={self.address} is not understood")
        c.request("GET", path)
        answer = c.getresponse()
        if answer.status >= 400:
            raise OSError(f"Docker: {answer.read(300).decode('utf-8', 'replace')}")
        return answer

    def containers(self) -> list[dict[str, Any]]:
        return json.loads(self._ask("/containers/json").read())

    def name_of(self, c: dict[str, Any]) -> str:
        labels = c.get("Labels") or {}
        plain = (c.get("Names") or ["/" + c["Id"][:12]])[0].lstrip("/")
        return labels.get("loglens.name") or labels.get("com.docker.compose.service") or plain

    def wanted(self, c: dict[str, Any]) -> bool:
        labels, name = c.get("Labels") or {}, self.name_of(c)
        if labels.get("loglens.enable", "").lower() in ("false", "no", "0"):
            return False
        if c["Id"] == self._me or c.get("Image", "").startswith("loglensai/loglens"):
            return False  # LogLens itself: every line about a line would make another one
        return not self.only or name in self.only

    def run(self, sink: Sink, stop: threading.Event) -> None:
        told = False
        while not stop.is_set():
            try:
                for c in self.containers():
                    if self.wanted(c) and c["Id"] not in self._running:
                        t = threading.Thread(target=self._follow, args=(c, sink, stop), daemon=True)
                        self._running[c["Id"]] = t
                        t.start()
                self._running = {k: t for k, t in self._running.items() if t.is_alive()}
                told = False
            except (OSError, ValueError, http.client.HTTPException) as exc:
                if not told:
                    logger.warning("Docker cannot be reached at %s: %s", self.address, exc)
                    told = True
            stop.wait(3)
        until = time.monotonic() + 5  # what was taken must also be remembered
        for t in self._running.values():
            t.join(max(0.0, until - time.monotonic()))

    def _ended_badly(self, container: str, name: str, key: str) -> bytes:
        """A program that was killed can't say so itself, but Docker knows how it ended."""
        state = json.loads(self._ask(f"/containers/{container}/json").read())["State"]
        code, when = int(state.get("ExitCode") or 0), str(state.get("FinishedAt") or "")
        full = bool(state.get("OOMKilled"))
        if (code in _ON_REQUEST and not full) or self.places.known.get(f"{key} end") == when:
            return b""
        self.places.set(f"{key} end", when)
        why = "out of memory: Docker killed it" if full else "it was killed" if code == 137 else f"exit code {code}"  # fmt: skip
        return f"{'WARN' if code == 137 and not full else 'ERROR'} container {name} ended, {why}".encode()  # fmt: skip

    def _follow(self, c: dict[str, Any], sink: Sink, stop: threading.Event) -> None:
        name, key = self.name_of(c), f"docker {c['Id'][:12]}"
        # Of a container that started after LogLens, everything; of others, what comes now.
        born = float(c.get("Created") or 0)
        last = str(self.places.known.get(key) or (born if born >= self._began - 5 else time.time()))
        try:
            tty = json.loads(self._ask(f"/containers/{c['Id']}/json").read())["Config"]["Tty"]
            path = f"/containers/{c['Id']}/logs?follow=1&stdout=1&stderr=1&timestamps=1&since={quote(last)}"
            answer = self._ask(path, timeout=None)
            done = _order(last)
            for lines in _gathered(_docker_lines(answer, tty, stop), stop):
                texts, times, stamp = [], [], last
                for line in lines:
                    when, _, text = line.partition(b" ")
                    seconds = _nanos(when)
                    if seconds and _order(seconds) <= done:
                        continue  # Docker gives the last line again
                    texts.append(text.rstrip(b"\r"))
                    times.append(float(seconds) if seconds else time.time())
                    stamp = seconds or stamp
                if texts and not _give(sink, stop, name, texts, times):
                    return
                last = stamp
                self.places.set(key, last)
            if not stop.is_set() and (why := self._ended_badly(c["Id"], name, key)):
                _give(sink, stop, name, [why], [time.time()])
        except (OSError, ValueError, KeyError, http.client.HTTPException) as exc:
            logger.debug("container %s: %s", name, exc)


def _give(sink: Sink, stop: threading.Event, name: str, lines: list[bytes], times: list[float]) -> bool:  # fmt: skip
    """Waits while the receiver is away. False: they were not taken, so they must not count as
    read; the next start begins with them."""
    while True:
        try:
            sink(name, lines, times)
            return True
        except ConnectionError:
            if stop.wait(5):
                return False


def _own_container() -> str:
    try:
        found = re.search(r"/containers/([0-9a-f]{64})/", Path("/proc/self/mountinfo").read_text())
        return found[1] if found else ""
    except OSError:
        return ""


def _gathered(batches: Iterator[list[bytes]], stop: threading.Event, wait: float = 0.25) -> Iterator[list[bytes]]:  # fmt: skip
    """Lines come one by one; storing them costs less when some are taken together."""
    waiting: queue.Queue[list[bytes] | None] = queue.Queue(maxsize=1_000)

    def read() -> None:
        try:
            for lines in batches:
                waiting.put(lines)
        except (OSError, http.client.HTTPException) as exc:
            logger.debug("a container's output ended: %s", exc)
        finally:
            waiting.put(None)

    threading.Thread(target=read, daemon=True).start()
    while True:
        try:
            first = waiting.get(timeout=0.5)
        except queue.Empty:
            if stop.is_set():
                return
            continue
        if first is None:
            return
        out, end, over = list(first), time.monotonic() + wait, False
        while len(out) < 5_000 and (left := end - time.monotonic()) > 0:
            try:
                more = waiting.get(timeout=left)
            except queue.Empty:
                break
            if more is None:
                over = True
                break
            out += more
        yield out
        if over:
            return


def _order(seconds: str) -> tuple[int, str]:
    """Exact to the nanosecond, which a float is not."""
    whole, _, part = seconds.partition(".")
    return int(whole), part.ljust(9, "0")


def _nanos(stamp: bytes) -> str:
    """2026-01-02T03:04:05.123456789Z as seconds with all digits, which Docker takes back."""
    text = stamp.decode("ascii", "replace")
    whole, _, part = text.rstrip("Z").partition(".")
    found = epoch(whole + "Z")
    return f"{int(found)}.{part or 0}" if found else ""


def _docker_lines(answer: Any, tty: bool, stop: threading.Event) -> Iterator[list[bytes]]:
    """Complete lines, in batches as they come."""
    rest: dict[int, bytes] = {0: b"", 1: b"", 2: b""}
    while not stop.is_set():
        if tty:
            kind, data = 0, answer.read1(1 << 16)
        else:
            head = answer.read(8)
            if len(head) < 8:
                return
            kind, size = struct.unpack(">BxxxL", head)
            data = answer.read(size)
        if not data:
            return
        *lines, rest[kind] = (rest.get(kind, b"") + data).split(b"\n")
        if lines:
            yield lines


# --------------------------------------------------------------------------- #
# The system journal
# --------------------------------------------------------------------------- #


class JournalFollower:
    """Follows the journal of systemd; every unit is a program of its own."""

    def __init__(self, places: Places, units: list[str] | None = None):
        self.places, self.units = places, units or []

    def run(self, sink: Sink, stop: threading.Event) -> None:
        if shutil.which("journalctl") is None:
            logger.warning("there is no journalctl on this computer")
            return
        while not stop.is_set():
            cursor = self.places.known.get("journal")
            command = ["journalctl", "-f", "-o", "json", "--no-pager"]
            command += [f"--after-cursor={cursor}"] if cursor else ["-n", "0"]
            command += [f"--unit={u}" for u in self.units]
            p = subprocess.Popen(
                command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
            )
            threading.Thread(target=lambda p=p: (stop.wait(), p.terminate()), daemon=True).start()
            assert p.stdout is not None
            for line in p.stdout:
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                text = r.get("MESSAGE") or ""
                if isinstance(text, list):  # bytes that are not UTF-8
                    text = bytes(text).decode("utf-8", "replace")
                unit = r.get("_SYSTEMD_UNIT") or r.get("SYSLOG_IDENTIFIER") or "system"
                level = _PRIORITY.get(str(r.get("PRIORITY")), "INFO")
                when = int(r.get("__REALTIME_TIMESTAMP", 0)) / 1e6 or time.time()
                if not _give(sink, stop, str(unit).removesuffix(".service"), [f"{level} {text}".encode()], [when]):  # fmt: skip
                    p.terminate()
                    return
                self.places.set("journal", r.get("__CURSOR"))
            stop.wait(5)
