from __future__ import annotations

import asyncio
import logging
import os
import shlex
import signal
import sys
from collections.abc import AsyncIterator, Sequence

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


class AsyncCommandReader:
    def __init__(self, cmd: CmdType, *, include_stderr: bool = True, kill_timeout: float = 3.0):
        self.cmd = cmd
        self.include_stderr = include_stderr
        self.kill_timeout = kill_timeout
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
                return await asyncio.create_subprocess_exec(
                    "powershell.exe",
                    "-NoLogo",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    command,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=stderr,
                )
            # Own process group, so stopping it also stops what the shell
            # started (`sh -c "a | b"`), not just the shell itself.
            return await asyncio.create_subprocess_shell(
                self.cmd, stdout=asyncio.subprocess.PIPE, stderr=stderr, start_new_session=True
            )
        return await asyncio.create_subprocess_exec(
            *self.cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=stderr,
            start_new_session=sys.platform != "win32",
        )

    async def __aiter__(self) -> AsyncIterator[str]:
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
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            await self._terminate(proc)
            self.returncode = proc.returncode

        if self.returncode not in (0, None) and not produced_any:
            raise CommandError(self.display, self.returncode, "\n".join(self._stderr_tail[-5:]))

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

            await proc.wait()
            return
        if not self._signal(proc, signal.SIGTERM):
            return
        try:
            await asyncio.wait_for(proc.wait(), timeout=self.kill_timeout)
        except asyncio.TimeoutError:
            self._signal(proc, signal.SIGKILL)
            try:
                await proc.wait()
            except Exception as exc:
                logger.debug("proc.wait() after kill failed: %s", exc)


async def stream_command(cmd: CmdType, *, include_stderr: bool = True) -> AsyncIterator[str]:
    reader = AsyncCommandReader(cmd, include_stderr=include_stderr)
    async for line in reader:
        yield line
