import io
import os
import tempfile

import pytest

from loglens.detection.ingestion import get_reader
from loglens.detection.ingestion.file import AsyncFileReader
from loglens.detection.ingestion.http import AsyncHTTPReader
from loglens.detection.ingestion.stdin import AsyncStdinReader


def test_get_reader_returns_file_reader():
    reader = get_reader("tests/fixtures/sample.log")
    assert isinstance(reader, AsyncFileReader)


def test_get_reader_returns_stdin_reader():
    reader = get_reader("stdin")
    assert isinstance(reader, AsyncStdinReader)


def test_get_reader_returns_http_reader():
    reader = get_reader("https://example.com/app.log")
    assert isinstance(reader, AsyncHTTPReader)


@pytest.mark.asyncio
async def test_file_reader_streams_lines():
    content = "\n".join([f"INFO [service] log line {i}" for i in range(100)])
    with tempfile.NamedTemporaryFile(mode="w", suffix=".log", delete=False) as f:
        f.write(content)
        tmp_path = f.name

    try:
        lines = []
        async for line in AsyncFileReader(tmp_path):
            lines.append(line)
        assert len(lines) == 100
    finally:
        os.unlink(tmp_path)


@pytest.mark.asyncio
async def test_http_reader(monkeypatch):
    answer = io.BytesIO(b"INFO [nginx] GET /api 200\r\nERROR [app] timeout")
    monkeypatch.setattr("loglens._net.urlopen", lambda *a, **k: answer)
    lines = [line async for line in AsyncHTTPReader("https://fake-url.com/app.log")]
    assert lines == ["INFO [nginx] GET /api 200", "ERROR [app] timeout"]
