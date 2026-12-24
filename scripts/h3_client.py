#!/usr/bin/env python3
"""HTTP/3 GET для внешнего стенда. Секреты не читает."""

from __future__ import annotations

import asyncio
import ssl
import time
from pathlib import Path

from aioquic.asyncio.client import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated, QuicEvent


class _Stream:
    def __init__(self) -> None:
        self.status = 0
        self.body = b""
        self.content_length: int | None = None
        self.done = asyncio.Event()


class _H3Client(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.http: H3Connection | None = None
        self.streams: dict[int, _Stream] = {}
        self.failed = ""

    def _stream(self, stream_id: int) -> _Stream:
        current = self.streams.get(stream_id)
        if current is None:
            current = _Stream()
            self.streams[stream_id] = current
        return current

    def _maybe_done(self, stream: _Stream, stream_ended: bool) -> None:
        if stream_ended or (
            stream.content_length is not None and len(stream.body) >= stream.content_length
        ):
            stream.done.set()

    def quic_event_received(self, event: QuicEvent) -> None:
        if isinstance(event, ConnectionTerminated):
            if not self.failed:
                self.failed = event.reason_phrase or "quic closed"
            for stream in self.streams.values():
                stream.done.set()
            return
        if self.http is None:
            self.http = H3Connection(self._quic)
        for http_event in self.http.handle_event(event):
            if isinstance(http_event, HeadersReceived):
                stream = self._stream(http_event.stream_id)
                for key, value in http_event.headers:
                    if key == b":status":
                        stream.status = int(value)
                    elif key == b"content-length":
                        stream.content_length = int(value)
                self._maybe_done(stream, http_event.stream_ended)
            elif isinstance(http_event, DataReceived):
                stream = self._stream(http_event.stream_id)
                stream.body += http_event.data
                self._maybe_done(stream, http_event.stream_ended)


def _configuration(cafile: Path) -> QuicConfiguration:
    configuration = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN)
    configuration.load_verify_locations(str(cafile))
    configuration.server_name = "localhost"
    configuration.verify_mode = ssl.CERT_REQUIRED
    return configuration


def _send(client: _H3Client, port: int, path: str) -> int:
    if client.http is None:
        client.http = H3Connection(client._quic)
    stream_id = client._quic.get_next_available_stream_id()
    client._stream(stream_id)
    client.http.send_headers(
        stream_id=stream_id,
        headers=[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", f"localhost:{port}".encode("ascii")),
            (b":path", path.encode("ascii")),
        ],
        end_stream=True,
    )
    return stream_id


async def _wait(client: _H3Client, stream_id: int) -> tuple[int, bytes]:
    stream = client._stream(stream_id)
    await asyncio.wait_for(stream.done.wait(), timeout=8)
    if client.failed and stream.status == 0:
        raise OSError(client.failed)
    return stream.status, stream.body


async def h3_get_async(host: str, port: int, path: str, cafile: Path) -> tuple[int, bytes]:
    async with connect(
        host,
        port,
        configuration=_configuration(cafile),
        create_protocol=_H3Client,
    ) as protocol:
        client = protocol
        assert isinstance(client, _H3Client)
        stream_id = _send(client, port, path)
        client.transmit()
        return await _wait(client, stream_id)


def h3_get(host: str, port: int, path: str, cafile: Path) -> tuple[int, bytes]:
    try:
        return asyncio.run(asyncio.wait_for(h3_get_async(host, port, path, cafile), timeout=10))
    except (OSError, asyncio.TimeoutError, ssl.SSLError, Exception):
        return 0, b""


async def h3_load_async(
    host: str,
    port: int,
    path: str,
    cafile: Path,
    seconds: int,
    streams: int,
    expected: bytes,
) -> tuple[int, int, list[float]]:
    ok = 0
    fail = 0
    samples: list[float] = []
    deadline = time.time() + max(seconds, 1)
    width = max(streams, 1)
    async with connect(
        host,
        port,
        configuration=_configuration(cafile),
        create_protocol=_H3Client,
    ) as protocol:
        client = protocol
        assert isinstance(client, _H3Client)
        while time.time() < deadline:
            started = time.perf_counter()
            ids = [_send(client, port, path) for _ in range(width)]
            client.transmit()
            try:
                results = [await _wait(client, stream_id) for stream_id in ids]
            except (OSError, asyncio.TimeoutError):
                fail += width
                break
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            for status, body in results:
                samples.append(elapsed_ms)
                if status == 200 and body == expected:
                    ok += 1
                else:
                    fail += 1
            for stream_id in ids:
                client.streams.pop(stream_id, None)
    return ok, fail, samples


def h3_load(
    host: str,
    port: int,
    path: str,
    cafile: Path,
    seconds: int,
    streams: int,
    expected: bytes,
) -> tuple[int, int, list[float]]:
    try:
        return asyncio.run(
            h3_load_async(host, port, path, cafile, seconds, streams, expected)
        )
    except (OSError, asyncio.TimeoutError, ssl.SSLError, Exception):
        return 0, 1, []
