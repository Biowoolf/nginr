#!/usr/bin/env python3
"""Короткий HTTP/3 GET для внешнего стенда. Секреты не читает."""

from __future__ import annotations

import asyncio
import ssl
from pathlib import Path

from aioquic.asyncio.client import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated, QuicEvent


class _H3Client(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.http: H3Connection | None = None
        self.status = 0
        self.body = b""
        self.content_length: int | None = None
        self.done = asyncio.Event()
        self.failed = ""

    def _maybe_done(self, stream_ended: bool) -> None:
        if stream_ended or (
            self.content_length is not None and len(self.body) >= self.content_length
        ):
            self.done.set()

    def quic_event_received(self, event: QuicEvent) -> None:
        if isinstance(event, ConnectionTerminated):
            if not self.done.is_set():
                self.failed = event.reason_phrase or "quic closed"
                self.done.set()
            return
        if self.http is None:
            self.http = H3Connection(self._quic)
        for http_event in self.http.handle_event(event):
            if isinstance(http_event, HeadersReceived):
                for key, value in http_event.headers:
                    if key == b":status":
                        self.status = int(value)
                    elif key == b"content-length":
                        self.content_length = int(value)
                self._maybe_done(http_event.stream_ended)
            elif isinstance(http_event, DataReceived):
                self.body += http_event.data
                self._maybe_done(http_event.stream_ended)


async def h3_get_async(host: str, port: int, path: str, cafile: Path) -> tuple[int, bytes]:
    configuration = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN)
    configuration.load_verify_locations(str(cafile))
    configuration.server_name = "localhost"
    configuration.verify_mode = ssl.CERT_REQUIRED
    async with connect(
        host,
        port,
        configuration=configuration,
        create_protocol=_H3Client,
    ) as protocol:
        client = protocol
        assert isinstance(client, _H3Client)
        if client.http is None:
            client.http = H3Connection(client._quic)
        stream_id = client._quic.get_next_available_stream_id()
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
        client.transmit()
        await asyncio.wait_for(client.done.wait(), timeout=8)
        if client.failed and client.status == 0:
            raise OSError(client.failed)
        return client.status, client.body


def h3_get(host: str, port: int, path: str, cafile: Path) -> tuple[int, bytes]:
    try:
        return asyncio.run(asyncio.wait_for(h3_get_async(host, port, path, cafile), timeout=10))
    except (OSError, asyncio.TimeoutError, ssl.SSLError, Exception):
        return 0, b""
