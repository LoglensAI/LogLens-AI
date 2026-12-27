from __future__ import annotations

import asyncio
import logging
import os
import re
import shlex
import signal
import sys
from collections.abc import AsyncGenerator, AsyncIterator, Callable, Sequence
from contextlib import aclosing

logger = logging.getLogger("loglens.ingestion.command")

CmdType = str | Sequence[str]

_EOF = object()

# A line longer than this is cut, with a marker saying how much was dropped.
# asyncio's own line reader raises on lines over 64 KiB; that killed the reader
# task while the command kept writing, so the pipe filled and `watch` hung
# forever on one long line (Stage 1 re-run F-04, a 10 MB line).
MAX_LINE_BYTES = 1 << 20
_CHUNK = 1 << 16


def _finish_line(buf: bytearray, dropped: int) -> str:
    line = buf.decode("utf-8", "replace").rstrip("\r\n")
    if dropped:
        line += f" …[{dropped:,} bytes truncated]"
    return line


async def iter_capped_lines(
    stream: asyncio.StreamReader, max_bytes: int = MAX_LINE_BYTES
) -> AsyncIterator[str]:
    """Yield decoded lines from ``stream``, each at most ``max_bytes`` long.

    Reads in fixed chunks, so the stream is always drained however long a line
    is; the overflow of a long line is dropped, not buffered.
    """
    buf = bytearray()
    dropped = 0
    while True:
        chunk = await stream.read(_CHUNK)
        if not chunk:
            break
        start = 0
        while start <= len(chunk):
            nl = chunk.find(b"\n", start)
            end = len(chunk) if nl < 0 else nl
            room = max_bytes - len(buf)
            take = min(room, end - start) if room > 0 else 0
            buf += chunk[start : start + take]
            dropped += (end - start) - take
            if nl < 0:
                break
            yield _finish_line(buf, dropped)
            buf, dropped = bytearray(), 0
            start = nl + 1
    if buf or dropped:
        yield _finish_line(buf, dropped)


class CommandError(RuntimeError):
    def __init__(self, cmd: str, returncode: int | None, stderr_tail: str = ""):
        self.cmd = cmd
        self.returncode = returncode
        self.stderr_tail = stderr_tail
        msg = f"command exited with code {returncode}: {cmd}"
        if stderr_tail:
            msg += f"\n{stderr_tail}"
        super().__init__(msg)


# `tail -F` reports rotation, truncation and deletion on stderr ("tail: 'x' has
# become inaccessible: No such file or directory", "...has appeared; following
# new file", "x: file truncated"). Those are tail's diagnostics, not log lines:
# counted as lines they made `watch` totals depend on timing (inotify merges
# rapid events) and could be flagged as ERRORs (Stage 1 re-run F-07).
TOOL_NOTICE_RE = re.compile(r"^tail: ")

# PowerShell has no exit code of its own for this. It says it in the same words in every language.
_NO_SUCH_COMMAND = re.compile(r"FullyQualifiedErrorId\s*:\s*CommandNotFoundException")


class _ClosingProtocol(asyncio.subprocess.SubprocessStreamProtocol):
    """Observe full subprocess transport disconnection, not just child exit."""

    def __init__(self, loop):
        super().__init__(limit=_CHUNK, loop=loop)
        self.closed = asyncio.Event()

    def connection_lost(self, exc):
        try:
            super().connection_lost(exc)
        finally:
            self.closed.set()


async def _windows_process(*args, stderr):
    loop = asyncio.get_running_loop()
    transport, protocol = await loop.subprocess_exec(
        lambda: _ClosingProtocol(loop),
        *args,
        stdin=None,
        stdout=asyncio.subprocess.PIPE,
        stderr=stderr,
    )
    return asyncio.subprocess.Process(transport, protocol, loop)


class AsyncCommandReader:
    def __init__(
        self,
        cmd: CmdType,
        *,
        include_stderr: bool = True,
        kill_timeout: float = 3.0,
        on_notice: Callable[[str], None] | None = None,
    ):
        """``on_notice``: if given, stderr lines from tools such as ``tail -F``
        (see TOOL_NOTICE_RE) go to it instead of being yielded as log lines."""
        self.cmd = cmd
        self.include_stderr = include_stderr
        self.kill_timeout = kill_timeout
        self.on_notice = on_notice
        self.returncode: int | None = None
        self._stderr_tail: list[str] = []

    @property
    def display(self) -> str:
        if isinstance(self.cmd, str):
            return self.cmd
        return " ".join(shlex.quote(p) for p in self.cmd)

    async def _spawn(self) -> asyncio.subprocess.Process:
        stderr = asyncio.subprocess.PIPE if self.include_stderr else asyncio.subprocess.DEVNULL
        if isinstance(self.cmd, str):
            if sys.platform == "win32":
                command = (
                    f"[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); {self.cmd}"
                )
                return await _windows_process(
                    "powershell.exe",
                    "-NoLogo",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    command,
                    stderr=stderr,
                )
            # Own process group, so stopping it also stops what the shell
            # started (`sh -c "a | b"`), not just the shell itself.
            return await asyncio.create_subprocess_shell(
                self.cmd, stdout=asyncio.subprocess.PIPE, stderr=stderr, start_new_session=True
            )
        if sys.platform == "win32":
            return await _windows_process(*self.cmd, stderr=stderr)
        return await asyncio.create_subprocess_exec(
            *self.cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=stderr,
            start_new_session=sys.platform != "win32",
        )

    async def __aiter__(self) -> AsyncGenerator[str, None]:
        try:
            proc = await self._spawn()
        except FileNotFoundError as exc:
            raise CommandError(self.display, 127, str(exc)) from exc

        queue: asyncio.Queue = asyncio.Queue()
        produced_any = False

        async def pump(stream, is_stderr: bool):
            try:
                if stream is not None:
                    async for line in iter_capped_lines(stream):
                        if is_stderr:
                            self._stderr_tail.append(line)
                            if len(self._stderr_tail) > 20:
                                self._stderr_tail.pop(0)
                            if self.on_notice is not None and TOOL_NOTICE_RE.match(line):
                                self.on_notice(line)
                                continue
                        await queue.put(line)
            finally:
                await queue.put(_EOF)

        n_streams = 2 if self.include_stderr else 1
        tasks = [asyncio.ensure_future(pump(proc.stdout, False))]
        if self.include_stderr:
            tasks.append(asyncio.ensure_future(pump(proc.stderr, True)))

        eof_seen = 0
        try:
            while eof_seen < n_streams:
                item = await queue.get()
                if item is _EOF:
                    eof_seen += 1
                    continue
                produced_any = True
                yield item
        finally:
            if eof_seen < n_streams and sys.platform != "win32" and proc.returncode is None:
                # Stopped early: signal before the first await. On Python 3.10
                # Ctrl-C cancels every task twice, and the second cancellation
                # used to skip _terminate and leave the command running.
                self._signal(proc, signal.SIGTERM)
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            if eof_seen >= n_streams:
                # Output ended by itself: the command is exiting, so let it
                # report its status. Signalling it here lost the exit code of
                # about 1 in 6 failing commands, which then looked successful.
                await self._reap(proc, 1.0)
            if sys.platform == "win32":
                await self._finish_windows(proc)
            else:
                await self._terminate(proc)
            self.returncode = proc.returncode
            if self.returncode == 1 and self._powershell_found_nothing():
                self.returncode = 127

        # 126 and 127: the shell could not start it, and only said so.
        if self.returncode in (126, 127) or (self.returncode not in (0, None) and not produced_any):
            raise CommandError(self.display, self.returncode, "\n".join(self._stderr_tail[-5:]))

    def _powershell_found_nothing(self) -> bool:
        if sys.platform != "win32" or not isinstance(self.cmd, str):
            return False
        return any(_NO_SUCH_COMMAND.search(line) for line in self._stderr_tail[-4:])

    @staticmethod
    def _signal(proc: asyncio.subprocess.Process, sig: int) -> bool:
        """Signal the command's whole process group (it leads its own session)."""
        try:
            os.killpg(proc.pid, sig)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            try:
                proc.send_signal(sig)
                return True
            except ProcessLookupError:
                return False

    @staticmethod
    async def _reap(proc: asyncio.subprocess.Process, timeout: float) -> None:
        try:
            await asyncio.wait_for(proc.wait(), timeout=timeout)
        except asyncio.TimeoutError:
            pass

    async def _finish_windows(self, proc: asyncio.subprocess.Process) -> None:
        # A Windows process may have a return code before its Proactor pipes
        # disconnect. The pumps were cancelled above; discard unread bytes
        # during shutdown rather than leaving transports for GC after the
        # event loop closes. Read bounded chunks, never a whole output buffer.
        async def discard(stream: asyncio.StreamReader | None) -> None:
            if stream is not None:
                while await stream.read(_CHUNK):
                    pass

        drains = [asyncio.create_task(discard(stream)) for stream in (proc.stdout, proc.stderr)]
        try:
            await self._terminate(proc)
            _, pending = await asyncio.wait(drains, timeout=self.kill_timeout)
            if pending:
                logger.debug(
                    "Windows command pipes still open after termination; closing transport"
                )
        finally:
            for task in drains:
                task.cancel()
            await asyncio.gather(*drains, return_exceptions=True)
            # asyncio.Process does not expose a public close method. Close its
            # underlying CPython transport while the loop is still alive,
            # including when a descendant keeps a pipe open after taskkill.
            transport = getattr(proc, "_transport", None)
            if transport is not None:
                transport.close()
            protocol = getattr(proc, "_protocol", None)
            if isinstance(protocol, _ClosingProtocol):
                # A Proactor may schedule multiple callbacks after close().
                # Await disconnection while the loop is alive, rather than
                # assuming one sleep(0) is enough on every Python version.
                await asyncio.wait_for(protocol.closed.wait(), timeout=self.kill_timeout)
            else:
                await asyncio.sleep(0)

    async def _terminate(self, proc: asyncio.subprocess.Process) -> None:
        if proc.returncode is not None:
            return
        if sys.platform == "win32":
            try:
                killer = await asyncio.create_subprocess_exec(
                    "taskkill",
                    "/PID",
                    str(proc.pid),
                    "/T",
                    "/F",
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL,
                )
                await killer.wait()
            except ProcessLookupError:
                pass

            await self._reap(proc, self.kill_timeout)
            if proc.returncode is None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                await asyncio.wait_for(proc.wait(), timeout=self.kill_timeout)
            return
        if not self._signal(proc, signal.SIGTERM):
            await self._reap(proc, self.kill_timeout)  # gone, status not collected yet
            return
        try:
            await asyncio.wait_for(proc.wait(), timeout=self.kill_timeout)
        except asyncio.TimeoutError:
            self._signal(proc, signal.SIGKILL)
            try:
                await proc.wait()
            except Exception as exc:
                logger.debug("proc.wait() after kill failed: %s", exc)


async def stream_command(cmd: CmdType, *, include_stderr: bool = True) -> AsyncGenerator[str, None]:
    reader = AsyncCommandReader(cmd, include_stderr=include_stderr)
    async with aclosing(reader.__aiter__()) as lines:
        async for line in lines:
            yield line
