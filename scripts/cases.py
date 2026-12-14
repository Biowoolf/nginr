"""Ожидаемые ответы сравнения. Тела короткие и одинаковые у nginx и nginr."""

from pathlib import Path

WWW = Path(__file__).resolve().parents[1] / "configs" / "compare" / "www"

CASES = {
    "http": {
        "kind": "http",
        "method": "GET",
        "path": "/hello.txt",
        "status": 200,
        "body": (WWW / "hello.txt").read_bytes(),
    },
    "reply": {
        "kind": "http",
        "method": "GET",
        "path": "/range.txt",
        "status": 206,
        "headers": {"Range": "bytes=0-3"},
        "body": b"abcd",
    },
    "proxy": {
        "kind": "http",
        "method": "GET",
        "path": "/",
        "status": 200,
        "body": b"proxied",
    },
    "proxy_pooled": {
        "kind": "http",
        "method": "GET",
        "path": "/",
        "status": 200,
        "body": b"proxied",
    },
    "grpc": {
        "kind": "http",
        "method": "POST",
        "path": "/svc",
        "status": 200,
        "headers": {"Content-Type": "application/grpc"},
        "request_body": b"\x00\x00\x00\x00\x00",
        "body": b"grpc-ok",
    },
    "apps": {
        "kind": "http",
        "method": "GET",
        "path": "/",
        "status": 200,
        "body": b"pong",
    },
    "tls": {
        "kind": "http",
        "tls": True,
        "method": "GET",
        "path": "/",
        "status": 200,
        "body": b"tls-ok",
    },
    "access": {
        "kind": "http",
        "method": "GET",
        "path": "/",
        "status": 200,
        "body": b"open",
    },
    "vars": {
        "kind": "http",
        "method": "GET",
        "path": "/",
        "status": 200,
        "body": b"ping",
    },
    "extra": {
        "kind": "http",
        "method": "GET",
        "path": "/clip.bin",
        "status": 200,
        "body": (WWW / "clip.bin").read_bytes(),
    },
    "acme": {
        "kind": "http",
        "method": "GET",
        "path": "/.well-known/acme-challenge/idle",
        "status": 200,
        "body": b"idle",
    },
    "stream": {
        "kind": "tcp",
        "request": "TCP байт 5a",
        "payload": b"Z",
    },
    "mail": {
        "kind": "smtp",
        "request": "SMTP greeting",
        "greeting": b"220 compare.local ESMTP ready\r\n",
    },
}

ORDER = [
    "http",
    "reply",
    "proxy",
    "proxy_pooled",
    "grpc",
    "apps",
    "tls",
    "access",
    "vars",
    "extra",
    "acme",
    "stream",
    "mail",
]

# Имя сценария -> основа имён файлов в configs/compare. Исторически
# proxy-pooled.*.conf названы с дефисом, а сценарий и locust-файл — с '_'.
CONFIG_STEMS = {
    "proxy_pooled": "proxy-pooled",
}


def config_stem(name):
    return CONFIG_STEMS.get(name, name)
