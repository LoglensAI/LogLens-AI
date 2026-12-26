"""OpenTelemetry over gRPC, spoken by a small client of our own on top of h2."""

from __future__ import annotations

import gzip
import json
import random
import socket
import struct
import threading
import time

import h2.config
import h2.connection
import h2.events
import pytest

from loglens.application import otel_grpc
from loglens.application.collector import Collector, also_on, make_server
from loglens.infrastructure.log_store import LogStore
from loglens.infrastructure.metrics_store import MetricsStore

TOKEN, SEND = "0123456789abcdef-token", "fedcba9876543210-send"
LOGS = "/opentelemetry.proto.collector.logs.v1.LogsService/Export"


def field(number: int, value: bytes | str) -> bytes:
    data = value.encode() if isinstance(value, str) else value
    size, out = len(data), bytearray([number << 3 | 2])
    while size > 127:
        out.append(size & 127 | 128)
        size >>= 7
    return bytes(out) + bytes([size]) + data


def logs(app: str, *lines: str) -> bytes:
    resource = field(1, field(1, field(1, "service.name") + field(2, field(1, app))))
    records = b"".join(field(2, field(3, "ERROR") + field(5, field(1, line))) for line in lines)
    return field(1, resource + field(2, records))


class Client:
    def __init__(self, port: int):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.h2 = h2.connection.H2Connection(h2.config.H2Configuration(header_encoding="utf-8"))
        self.h2.initiate_connection()
        self.host, self.left = f"localhost:{port}", False
        self.answers: dict[int, dict[str, str]] = {}
        self.sock.sendall(self.h2.data_to_send())

    def send(self, body: bytes, path=LOGS, token=SEND, packed=False, raw=None, **more) -> int:
        stream = self.h2.get_next_available_stream_id()
        headers = {
            ":method": "POST", ":scheme": "http", ":path": path, ":authority": self.host,
            "content-type": "application/grpc", "te": "trailers",
            **({"authorization": f"Bearer {token}"} if token else {}),
            **({"grpc-encoding": "gzip"} if packed else {}), **more,
        }  # fmt: skip
        data = gzip.compress(body) if packed else body
        whole = raw if raw is not None else struct.pack(">BI", packed, len(data)) + data
        self.h2.send_headers(stream, list(headers.items()))
        self.answers[stream] = {}
        while whole:
            room = min(self.h2.local_flow_control_window(stream), 16_384)
            if not room:
                self.read()
                if self.answers[stream]:
                    return stream  # it was refused before all was sent
                continue
            self.h2.send_data(stream, whole[:room])
            whole = whole[room:]
            self.sock.sendall(self.h2.data_to_send())
        self.h2.end_stream(stream)
        self.sock.sendall(self.h2.data_to_send())
        return stream

    def read(self) -> bool:
        data = self.sock.recv(65_536)
        for event in self.h2.receive_data(data) if data else ():
            if isinstance(event, (h2.events.ResponseReceived, h2.events.TrailersReceived)):
                self.answers[event.stream_id].update(event.headers)
            elif isinstance(event, h2.events.ConnectionTerminated):
                self.left = True
        if out := self.h2.data_to_send():
            self.sock.sendall(out)
        return bool(data)

    def status(self, stream: int) -> int:
        while "grpc-status" not in self.answers[stream] and self.read():
            pass
        return int(self.answers[stream]["grpc-status"])

    def call(self, *args, **kwargs) -> int:
        return self.status(self.send(*args, **kwargs))


@pytest.fixture
def server(tmp_path, monkeypatch):
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "state"))
    collector = Collector(MetricsStore(tmp_path / "m.db"), logs=LogStore(tmp_path / "logs"))
    main = make_server(collector, "127.0.0.1", 0, TOKEN, send_token=SEND)
    second = also_on(main, 0, grpc=True)
    for one in (main, second):
        threading.Thread(target=one.serve_forever, daemon=True).start()
    main.collector, main.second = collector, second
    yield main
    for one in (main, second):
        one.shutdown()
        one.server_close()


def kept(server) -> dict[str, int]:
    return {r["app"]: r["lines"] for r in server.collector.logs.stats()}


def test_logs_arrive_on_both_ports_plain_and_packed(server):
    for port in (server.server_address[1], server.second.server_address[1]):
        client = Client(port)
        assert client.call(logs("shop", "no price for 7", "no price for 8")) == otel_grpc.OK
        assert client.call(logs("shop", "no price for 9"), packed=True) == otel_grpc.OK
    assert kept(server) == {"shop": 6}


def test_many_calls_at_once_and_a_large_one(server):
    client = Client(server.server_address[1])
    streams = [client.send(logs(f"app{i}", *["line"] * 50)) for i in range(20)]
    assert {client.status(s) for s in streams} == {otel_grpc.OK}
    assert client.call(logs("big", *["x" * 1_000] * 5_000)) == otel_grpc.OK  # 5 MB
    assert kept(server) == {**{f"app{i}": 50 for i in range(20)}, "big": 5_000}


def test_metrics_and_traces_are_known_too(server):
    client = Client(server.server_address[1])
    for service in ("metrics.v1.Metrics", "trace.v1.Trace"):
        path = f"/opentelemetry.proto.collector.{service}Service/Export"
        assert client.call(b"", path) == otel_grpc.OK


def test_what_is_wrong_is_said_and_the_connection_goes_on(server):
    client = Client(server.server_address[1])
    good = logs("shop", "a")
    assert client.call(good, token="") == otel_grpc.WHO_ARE_YOU
    assert client.call(good, token="wrong") == otel_grpc.WHO_ARE_YOU
    assert client.call(good, "/grpc.health.v1.Health/Check") == otel_grpc.UNKNOWN_CALL
    assert client.call(b"\xff\xff\xff") == otel_grpc.INVALID
    assert client.call(b"", raw=b"\0\0\0\0\x09abc") == otel_grpc.INVALID
    assert client.call(b"", raw=b"") == otel_grpc.INVALID
    assert client.call(b"", raw=b"\1\0\0\0\3abc", packed=True) == otel_grpc.INVALID
    assert client.call(b"", raw=b"\1\0\0\0\3abc", **{"grpc-encoding": "zstd"}) == 12
    assert client.call(good) == otel_grpc.OK
    assert kept(server) == {"shop": 1}


def test_too_large_is_refused_packed_or_not(server, monkeypatch):
    monkeypatch.setattr("loglens.application.collector.MAX_BODY", 300_000)
    client = Client(server.server_address[1])
    assert client.call(b"x" * 400_000) == otel_grpc.TOO_LARGE
    assert client.call(b"\0" * 5_000_000, packed=True) == otel_grpc.TOO_LARGE
    assert client.call(logs("shop", "a")) == otel_grpc.OK


def test_a_full_server_asks_to_send_again(server, monkeypatch):
    from loglens.application.collector import Busy

    def full():
        raise Busy("more comes in than can be stored")

    client = Client(server.server_address[1])
    monkeypatch.setattr(server.collector, "check_room", full)
    stream = client.send(logs("shop", "a"))
    assert client.status(stream) == otel_grpc.AWAY
    assert client.answers[stream]["grpc-message"] == "more comes in than can be stored"


def test_without_a_token_only_this_computer_may_send(tmp_path):
    collector = Collector(MetricsStore(tmp_path / "m.db"))
    main = make_server(collector, "127.0.0.1", 0)
    threading.Thread(target=main.serve_forever, daemon=True).start()
    try:
        client = Client(main.server_address[1])
        assert client.call(logs("a", "b"), token="") == otel_grpc.OK
        client.host = "evil.example"
        assert client.call(logs("a", "b"), token="") == otel_grpc.REFUSED
    finally:
        main.shutdown()
        main.server_close()


def test_a_crowded_server_lets_go_after_the_answer(server, monkeypatch):
    monkeypatch.setattr("loglens.application.collector.MAX_CONNECTIONS", 1)
    for n in (1, 2):
        client = Client(server.server_address[1])
        assert client.call(logs("shop", "a")) == otel_grpc.OK
        while client.read():
            pass
        assert client.left and kept(server) == {"shop": n}


def test_nonsense_ends_only_its_own_connection(server):
    rng = random.Random(3)
    port = server.server_address[1]
    good = h2.connection.H2Connection()
    good.initiate_connection()
    start = good.data_to_send()
    for _ in range(60):
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            junk = bytearray(start + rng.randbytes(rng.randint(0, 400)))
            for _ in range(rng.randint(0, 5)):
                junk[rng.randrange(16, len(junk))] = rng.randrange(256)
            try:
                sock.sendall(junk)
                sock.shutdown(socket.SHUT_WR)
                while sock.recv(65_536):
                    pass
            except ConnectionError:
                pass
    assert Client(port).call(logs("shop", "still here")) == otel_grpc.OK
    client = Client(port)
    client.send(json.dumps({}).encode())
    client.sock.close()  # it leaves before the answer
    assert Client(port).call(logs("shop", "still here")) == otel_grpc.OK


def test_a_port_that_is_taken_stays_with_its_owner(server):
    with pytest.raises(OSError):
        also_on(server, server.second.server_address[1], grpc=True)


def test_the_server_does_not_hang_up_on_a_sender_that_still_speaks(server, monkeypatch):
    """Closed with unread data in it, a connection is reset, and on macOS the sender may then not
    get the answer that was on its way."""
    monkeypatch.setattr("loglens.application.collector.MAX_CONNECTIONS", 1)
    client = Client(server.server_address[1])
    assert client.call(logs("shop", "a")) == otel_grpc.OK
    while client.read():
        pass
    assert client.left
    for _ in range(5):  # a reset would show from the second one on
        client.sock.sendall(b"still speaking")
        time.sleep(0.05)
    client.sock.close()
