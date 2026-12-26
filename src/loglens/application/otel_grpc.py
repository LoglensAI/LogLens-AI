"""OpenTelemetry over gRPC, which most of its SDKs and collectors use unless told otherwise.

gRPC is a small message in a request of HTTP/2. ``h2`` reads HTTP/2; the messages are the same as
over HTTP, so everything after that is shared. Only what OpenTelemetry calls is here: one message
in, one empty message out, for logs, metrics and traces.
"""

from __future__ import annotations

import gzip
import io
import socket
import struct
import time
import zlib
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.errors import ErrorCodes
from h2.events import ConnectionTerminated, DataReceived, RequestReceived, StreamEnded, StreamReset
from h2.exceptions import ProtocolError
from h2.settings import SettingCodes, Settings

PREFACE = b"PRI * HTTP/2.0\r\n"  # the first line of every such connection
CALLS = {
    f"/opentelemetry.proto.collector.{package}.v1.{service}Service/Export": kind
    for package, service, kind in (
        ("logs", "Logs", "logs"),
        ("metrics", "Metrics", "metrics"),
        ("trace", "Trace", "traces"),
    )
}
OK, INVALID, REFUSED, UNKNOWN_CALL, INTERNAL, TOO_LARGE = 0, 3, 7, 12, 13, 8
AWAY, WHO_ARE_YOU = 14, 16  # AWAY: the sender waits and sends the same again
_AT_ONCE = 32  # calls of one connection
_GOODBYE = 2.0  # seconds for the sender to close its side
_IDLE = 300.0  # seconds until a connection that says nothing is closed

# (kind, headers, message) -> (status, what to say about it)
Answer = Callable[[str, dict[str, str], bytes], tuple[int, str]]


@dataclass
class _Call:
    headers: dict[str, str]
    kind: str
    body: bytearray = field(default_factory=bytearray)


class CallError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


def message(body: bytes, packed_with: str, most: int) -> bytes:
    """The one message of a call: a byte that says if it is packed, four with its size, itself."""
    if len(body) < 5:
        raise CallError(INVALID, "the call has no message")
    packed, size = struct.unpack(">BI", body[:5])
    data = body[5:]
    if packed > 1 or size != len(data):
        raise CallError(INVALID, "damaged message")
    if packed:
        if packed_with != "gzip":
            raise CallError(
                UNKNOWN_CALL, f"compression {packed_with[:20]!r} is not known; use gzip"
            )
        try:  # a small message can unpack to a huge one: stop at the limit
            data = gzip.GzipFile(fileobj=io.BytesIO(data)).read(most + 1)
        except (OSError, EOFError, zlib.error):
            raise CallError(INVALID, "damaged compression") from None
    if len(data) > most:
        raise CallError(TOO_LARGE, "too large")
    return bytes(data)


class Connection:
    """One connection of a sender. It stays open, and its calls are done one after the other."""

    def __init__(
        self, sock: socket.socket, answer: Answer, most: int, crowded: Callable[[], bool]
    ) -> None:
        self.sock, self.answer, self.most, self.crowded = sock, answer, most, crowded
        self.calls: dict[int, _Call] = {}
        self.answered = False
        self.h2 = H2Connection(H2Configuration(client_side=False, header_encoding="utf-8"))
        self.h2.local_settings = Settings(
            client=False,
            initial_values={
                SettingCodes.MAX_CONCURRENT_STREAMS: _AT_ONCE,
                SettingCodes.MAX_HEADER_LIST_SIZE: 32_768,
                SettingCodes.INITIAL_WINDOW_SIZE: 1 << 20,
            },
        )

    def run(self, first: bytes) -> None:
        try:
            self._talk(first)
        finally:
            self._hang_up()

    def _hang_up(self) -> None:
        """Say that nothing more comes, and wait until the sender has heard it. If we just closed
        while something of it is unread, the system would throw away the answer on its way."""
        try:
            self.sock.shutdown(socket.SHUT_WR)
            end = time.monotonic() + _GOODBYE
            while (left := end - time.monotonic()) > 0:
                self.sock.settimeout(left)
                if not self.sock.recv(1 << 16):
                    return
        except (OSError, ValueError):
            pass  # it is gone already

    def _talk(self, first: bytes) -> None:
        self.h2.initiate_connection()
        self.h2.increment_flow_control_window(4 << 20)
        self._flush()
        data, quiet = first, 0.0
        while True:
            if data:
                quiet, self.answered = 0.0, False
                try:
                    events = self.h2.receive_data(data)
                except (ProtocolError, UnicodeDecodeError):  # h2 has written what was wrong
                    self._flush()
                    return
                for event in events:
                    if isinstance(event, ConnectionTerminated):
                        return
                    self._event(event)
                self._flush()
                if self.answered and not self.calls and self.crowded():
                    self._leave()
                    return
            try:
                data = self.sock.recv(1 << 16)
                if not data:
                    return
            except TimeoutError:
                data = b""
                quiet += self.sock.gettimeout() or 30.0
                if self.calls or quiet >= _IDLE or self.crowded():
                    self._leave()
                    return

    def _leave(self) -> None:
        """Say which calls were done. The sender opens another connection for the next one."""
        self.h2.close_connection()
        self._flush()

    def _flush(self) -> None:
        if data := self.h2.data_to_send():
            self.sock.sendall(data)

    def _event(self, event: Any) -> None:
        if isinstance(event, RequestReceived):
            headers = {str(k).lower(): str(v) for k, v in event.headers}
            self._begin(event.stream_id, headers)
        elif isinstance(event, DataReceived):
            if event.flow_controlled_length:
                self.h2.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
            if (call := self.calls.get(event.stream_id)) is not None:
                call.body += event.data
                if sum(len(c.body) for c in self.calls.values()) > self.most + 5:
                    self._end(event.stream_id, TOO_LARGE, "too large")
        elif isinstance(event, StreamEnded):
            if (call := self.calls.get(event.stream_id)) is not None:
                self._end(event.stream_id, *self._do(call))
        elif isinstance(event, StreamReset):
            self.calls.pop(event.stream_id, None)

    def _begin(self, stream: int, headers: dict[str, str]) -> None:
        if not headers.get("content-type", "").startswith("application/grpc"):
            self.h2.send_headers(stream, [(":status", "415")], end_stream=True)
            return
        self.calls[stream] = _Call(headers, CALLS.get(headers.get(":path", ""), ""))
        if not self.calls[stream].kind:
            self._end(stream, UNKNOWN_CALL, "only the logs, metrics and traces of OpenTelemetry")

    def _do(self, call: _Call) -> tuple[int, str]:
        try:
            body = message(bytes(call.body), call.headers.get("grpc-encoding", ""), self.most)
        except CallError as exc:
            return exc.status, str(exc)
        return self.answer(call.kind, call.headers, body)

    def _end(self, stream: int, status: int, said: str) -> None:
        """An empty message means that all was taken. Without one it is an error."""
        self.calls.pop(stream, None)
        self.answered = True
        end = [("grpc-status", str(status))]
        if said:
            end.append(("grpc-message", quote(said[:500], safe=" !#$&'()*+,/:;=?@[]~")))
        head = [
            (":status", "200"),
            ("content-type", "application/grpc"),
            ("grpc-accept-encoding", "identity,gzip"),
        ]
        try:
            if status == OK:
                self.h2.send_headers(stream, head)
                self.h2.send_data(stream, b"\0\0\0\0\0")
                self.h2.send_headers(stream, end, end_stream=True)
            else:
                self.h2.send_headers(stream, [*head, *end], end_stream=True)
                if self.h2.streams.get(stream) and not self.h2.streams[stream].closed:
                    self.h2.reset_stream(stream, ErrorCodes.NO_ERROR)  # it need not send the rest
        except ProtocolError:
            pass  # the sender has given up on this call
