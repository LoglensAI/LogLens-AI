"""Random and damaged input for everything that comes from outside.

    python fuzz/fuzz_input.py TARGET -max_total_time=60     # with atheris: pip install atheris
    python fuzz/fuzz_input.py TARGET --plain 20000          # without it: changes known examples

A target may refuse its input with the errors that it promises. Anything else is a bug.
"""

from __future__ import annotations

import json
import random
import re
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

import numpy as np

from loglens import _vault
from loglens.application import log_api, models
from loglens.application.collector import clean_event
from loglens.application.stream import StreamWatch
from loglens.detection import otlp
from loglens.detection.parser import parse_line, sniff_format
from loglens.detection.promql import Engine, PromQLError
from loglens.detection.run import RunConfig, run
from loglens.domain.errors import LogLensError
from loglens.infrastructure.log_block import Block, build, escape
from loglens.infrastructure.log_store import LogStore, Query, encrypt_again
from loglens.interface.report import clean, essence

HERE = Path(tempfile.mkdtemp(prefix="loglens-fuzz-"))


def lines(data: bytes) -> None:
    texts = data.decode("utf-8", "replace").splitlines()[:300]
    fmt, _sure, layout = sniff_format(texts) if texts else ("GENERIC", 0.0, {})
    entries = [e for t in texts if (e := parse_line(t, fmt, layout)) is not None]
    run(entries, RunConfig())
    for t in texts:
        essence(clean(t))
    StreamWatch().feed(data)


def server(data: bytes) -> None:
    for take in (
        lambda: log_api.plain(data, "a", 1.0), lambda: log_api.json_records(data, "a", 1.0),
        lambda: log_api.json_records(data, "", 1.0), lambda: log_api.bulk(data, "", 1.0),
        lambda: log_api.loki_push(data, 1.0), lambda: log_api.loki_push(data, 1.0, "x"),
    ):  # fmt: skip
        try:
            take()
        except (log_api.LogApiError, RecursionError):
            pass
    for kind in ("application/json", "application/x-protobuf"):
        for what in ("metrics", "logs", "traces", "loki", "remote_write"):
            try:
                found = otlp.decode(data, what, kind)
                {"metrics": lambda x: list(otlp.MetricsReader().samples(x, 1.0)), "logs": lambda x: list(otlp.log_records(x, 1.0)),
                 "traces": lambda x: list(otlp.spans(x))}.get(what, str)(found)  # fmt: skip
            except (otlp.OtlpError, RecursionError):
                pass
    try:
        event = json.loads(data)
    except (ValueError, RecursionError):
        return
    if isinstance(event, dict):
        clean_event(event, 1.0)


def query(data: bytes) -> None:
    text = data.decode("utf-8", "replace")
    try:
        wanted = Query.parse(text)
    except ValueError:
        return
    for line in (b"", b"ERROR a 1", data[:200]):
        wanted.on_line(line)


def logql(data: bytes) -> None:
    store = LogStore(HERE / "logs")
    if not store.apps():
        store.append("shop", [b"INFO a", b"ERROR b 1"], [1.0, 2.0])
    text = data.decode("utf-8", "replace")
    for path in ("query", "query_range"):
        try:
            log_api.loki(store, path, {"query": [text], "start": ["0"], "end": ["100"], "step": ["10"]})  # fmt: skip
        except log_api.LogApiError:
            pass


def promql(data: bytes) -> None:
    engine = Engine(lambda *_: [])
    try:
        engine.instant(data.decode("utf-8", "replace"), 1.0)
    except (PromQLError, RecursionError):
        pass


def model(data: bytes) -> None:
    path = HERE / "x.model"
    path.write_bytes(data)
    try:
        models.read(path)
    except (LogLensError, _vault.VaultError):
        pass


def block(data: bytes) -> None:
    rows = [escape(x) for x in data.split(b"\n")]
    blob = b"\n".join(rows) + b"\n"
    head, parts = build(blob, np.arange(len(rows), dtype=np.int64))
    made = Block({**head, "parts": [len(p) for p in parts]}, parts.__getitem__)
    assert made.lines(np.arange(len(rows))) == data.split(b"\n")
    needle = data[:3] or b"a"
    assert made.find(needle).tolist() == [escape(needle) in r for r in rows]
    folder = HERE / "damaged"
    folder.mkdir(exist_ok=True)
    for name in ("new-0000000001.journal", "log-0000000002.block"):
        (folder / name).write_bytes(data)
        try:
            encrypt_again(folder / name)
        except (_vault.VaultError, OSError):
            pass


TARGETS: dict[str, Callable[[bytes], None]] = {f.__name__: f for f in (lines, server, query, logql, promql, model, block)}  # fmt: skip
SEEDS: dict[str, list[bytes]] = {
    "lines": [b"2026-01-02 03:04:05 ERROR db x=1 refused\n" * 3, b'{"level":"info","msg":"a"}\n', b"Jan  2 03:04:05 h sshd[1]: Failed"],
    "server": [b'{"streams":[{"stream":{"app":"a"},"values":[["1","x"]]}]}', b'[{"_timestamp":1,"log":"a"}]',
               b'{"app":"a","time":1767323045,"message":"x"}', b'{"error":"E: x","time":1767323045}',
               b'{"streams":[{"stream":{"app":"a"},"values":[[1767323045,"x"]]}]}',
               b'{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"timeUnixNano":1767323045000000000,"severityNumber":9}]}]}]}',
               b'{"index":{"_index":"a"}}\n{"log":"x"}\n', b'{"error":"E: x","cause":{"file":"a.py","line":3}}',
               b'{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"body":{"stringValue":"a"}}]}]}]}', b"\x0a\x04\x12\x02\x12\x00",
               b'{"resourceMetrics":[{"scopeMetrics":[{"metrics":[{"name":"x","histogram":{"dataPoints":[{"count":"1","sum":2,"explicitBounds":[1],"bucketCounts":["1","2"]}]}}]}]}]}',
               b'{"error":"E: \\ud83d","trace":"File \\"a.py\\", line 3, in f"}'],
    "query": [b'timeout "db 1" -retry level:error /user \\d+/'],
    "logql": [b'{app="shop"} |= "b" != "c"', b'sum by (level) (count_over_time({app=~".+"}[5m]))',
              b'sum(rate({app="shop"} |~ "\\ud83d|b{2}" !~ "x" [5m]))'],
    "promql": [b'sum by (a) (rate(x_total{b="c"}[5m])) / 2 > 1', b"histogram_quantile(0.9, x) or vector(0)",
               b'label_replace(vector(1), "a", "$1", "b", "(.*)")', b'count_values("a", round(vector(2), 5))',
               b"max_over_time(vector(1)[5m:1m] offset 1m)"],
    "model": [b"PK\x03\x04", b"LGLNSv1\n" + b"0" * 60],
    "block": [b"a 1\nb 22\na 003\n", b"\x00\x01\x1d 9\n" * 40],
}  # fmt: skip


NUMBERS = [b"1e999", b"-1e999", b"NaN", b"-1", b"0", b"9" * 25, b"1.5", b"null", b"[]"]


def changed(rng: random.Random, seed: bytes, words: list[bytes]) -> bytes:
    data = bytearray(seed)
    for _ in range(rng.randrange(1, 8)):
        at = rng.randrange(len(data) + 1)
        how = rng.randrange(6)
        if how == 0:
            data[at:at] = rng.randbytes(rng.randrange(1, 5))
        elif how == 1:
            del data[at : at + rng.randrange(1, 9)]
        elif how == 2 and data:
            data[at % len(data)] = rng.randrange(256)
        elif how == 3:
            data[at:at] = rng.choice(words)
        elif how == 4 and (numbers := list(re.finditer(rb"\d+", data))):
            data[slice(*rng.choice(numbers).span())] = rng.choice(NUMBERS)
        else:
            data[at:at] = data[rng.randrange(len(data) + 1) :][: rng.randrange(1, 30)]
    return bytes(data)


def plain(name: str, times: int, seed: int = 0) -> None:
    rng = random.Random(seed)
    words = [b'"', b"{", b"}", b"[", b"]", b"(", b")", b"\\", b"\n", b"0", b"-1", b"1e999", b"NaN", b"null", b"\x00", b"9" * 25, b"/", b"\xff", b"\\ud83d", b"9" * 400]  # fmt: skip
    for _ in range(times):
        data = changed(rng, rng.choice(SEEDS[name]), words)
        try:
            TARGETS[name](data)
        except BaseException:
            print(f"{name}: {data!r}", file=sys.stderr)
            raise


def main() -> None:
    name = sys.argv[1]
    if "--plain" in sys.argv:
        plain(name, int(sys.argv[-1]))
        return
    import atheris

    atheris.instrument_all()
    corpus = HERE / "seeds"
    corpus.mkdir()
    for i, seed in enumerate(SEEDS[name]):
        (corpus / str(i)).write_bytes(seed)
    atheris.Setup([sys.argv[0], str(corpus), *sys.argv[2:]], TARGETS[name])
    atheris.Fuzz()


if __name__ == "__main__":
    main()
