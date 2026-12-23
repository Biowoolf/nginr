#!/usr/bin/env python3
"""Именованный HTTP-апстрим для стенда балансировки.

Отвечает телом из BACKEND_NAME. Нужен, чтобы клиент видел, какой узел
обработал запрос. Секретов не читает и не пишет.
"""

from __future__ import annotations

import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


NAME = os.environ.get("BACKEND_NAME", "backend").encode("ascii")
HOST = os.environ.get("BACKEND_HOST", "0.0.0.0")
PORT = int(os.environ.get("BACKEND_PORT", "8080"))
DELAY = float(os.environ.get("BACKEND_DELAY_MS", "0")) / 1000.0


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if DELAY > 0:
            time.sleep(DELAY)
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(NAME)))
        self.send_header("X-Backend", NAME.decode("ascii"))
        self.end_headers()
        self.wfile.write(NAME)

    def do_HEAD(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(NAME)))
        self.send_header("X-Backend", NAME.decode("ascii"))
        self.end_headers()

    def log_message(self, _format: str, *_args: object) -> None:
        return


def main() -> None:
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    server.serve_forever()


if __name__ == "__main__":
    main()
