"""The command reader must survive very long lines (Stage 1 re-run F-04).

asyncio's line iterator raises on lines over 64 KiB; the reader task died
while the command kept writing, the pipe filled, and `watch` hung forever.
"""

from __future__ import annotations

import asyncio
import sys

import pytest

from loglens.detection.ingestion.command import (
    MAX_LINE_BYTES,
    AsyncCommandReader,
    iter_capped_lines,
)


async def _lines(data: bytes, max_bytes: int, chunks: int = 7) -> list[str]:
    stream = asyncio.StreamReader()
    step = max(1, len(data) // chunks)
    for i in range(0, len(data), step):
        stream.feed_data(data[i : i + step])
    stream.feed_eof()
    return [line async for line in iter_capped_lines(stream, max_bytes)]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (b"", []),
        (b"a\n", ["a"]),
        (b"a\n\nb", ["a", "", "b"]),
        (b"x\r\ny\r\n", ["x", "y"]),
        ("café ✓\n".encode(), ["café ✓"]),
    ],
)
async def test_short_lines_unchanged(data, expected):
    assert await _lines(data, 1024) == expected


@pytest.mark.asyncio
async def test_long_line_is_truncated_with_marker_and_next_line_survives():
    data = b"H" * 10 + b"x" * 5000 + b"\nnext\n"
    out = await _lines(data, 100, chunks=13)
    assert out[0] == "H" * 10 + "x" * 90 + " …[4,910 bytes truncated]"
    assert out[1] == "next"


@pytest.mark.asyncio
async def test_long_final_line_without_newline():
    out = await _lines(b"y" * 300, 100)
    assert out == ["y" * 100 + " …[200 bytes truncated]"]


@pytest.mark.asyncio
async def test_command_reader_does_not_hang_on_a_10mb_line():
    script = "import sys; sys.stdout.write('z' * 10_000_000 + '\\nafter\\n'); sys.stdout.flush()"

    async def collect():
        return [line async for line in AsyncCommandReader([sys.executable, "-c", script])]

    out = await asyncio.wait_for(collect(), timeout=60)
    assert len(out) == 2
    assert out[0].startswith("z" * 1000) and out[0].endswith("bytes truncated]")
    assert len(out[0].encode()) < MAX_LINE_BYTES + 64
    assert out[1] == "after"


@pytest.mark.asyncio
async def test_failing_command_always_reports_its_exit_code():
    """The status was read before it was collected: ~1 in 6 failures looked fine."""
    from loglens.detection.ingestion.command import CommandError

    for _ in range(40):
        reader = AsyncCommandReader([sys.executable, "-S", "-c", "raise SystemExit(3)"])
        with pytest.raises(CommandError):
            async for _line in reader:
                pass
        assert reader.returncode == 3
