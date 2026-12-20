#!/usr/bin/env python3
"""TRACE-PERF-01: воспроизводимый A/B стенд overhead трассировки nginr.

Стенд использует только стандартную библиотеку для коллектора/замеров.
Локальный OTLP/HTTP-коллектор (JSON и protobuf) работает в контейнере из
указанного bench-образа; nginr и (при необходимости) апстрим compare_backends
поднимаются в отдельной Docker-сети. Нагрузку создаёт Locust из репозитория,
поэтому на хосте должен быть установлен Locust (для сценариев с апстримом —
ещё h2/hpack/hyperframe).

Пример:

    python scripts/bench_trace.py --image nginr-bench:trace-perf-46245f0 ^
        --scenario grpc --modes disabled,errors1,off1 ^
        --protocols json,protobuf --repeats 5 --seconds 30 --warmup 10 ^
        --drain 3 --users 100 --wait-quiet-cpu --cpuset 4-7 ^
        --backend-cpuset 8-11 --out tmp/trace-perf/grpc

Замеры идут в отдельные файлы out/summary.json, out/runs.csv, out/summary.csv
и out/runs.json; сырые логи/метрики складываются рядом. По умолчанию это
ограниченный один повтор каждого режима; полный A/B — явный --repeats 5.
"""

from __future__ import annotations

import argparse
import contextlib
import csv
import ctypes
import datetime as dt
import importlib.metadata
import importlib.util
import ipaddress
import json
import os
import platform
import random
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable, Iterable, Iterator


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = Path(__file__).resolve().parent
COLLECTOR_PORT = 4318
METRICS_PORT = 9898
SERVER_PORT = 8080
TRACE_ENDPOINT_TEMPLATE = "http://{host}:4318/v1/traces"
LOCAL_COLLECTOR_PROTOCOLS = ("json", "protobuf")
SUPPORTED_SCENARIOS = ("http", "grpc", "proxy_pooled")
DEFAULT_MODES = "disabled,errors1,off1"
DEFAULT_PROTOCOLS = "json"
MAX_VALID_ERROR_RATE = 0.001  # тот же порог валидности, что у compare_backends
MAX_COLLECTOR_BODY = 64 * 1024 * 1024
DEFAULT_QUIET_THRESHOLD = 15.0
DEFAULT_QUIET_WINDOW = 3.0
DEFAULT_QUIET_MAX_WAIT = 120.0
TRACE_ADDITIVE_FIELDS = (
    "enqueued_traces",
    "exported_traces",
    "dropped_traces",
    "failed_exports",
    "export_retries",
    "export_retry_exhausted",
    "dropped_spans",
    "exported_spans",
    "batches",
    "batches_size",
    "batches_interval",
    "batches_shutdown",
    "batch_spans_total",
)
TRACE_AFTER_ONLY_FIELDS = (
    "enabled",
    "queued_traces",
    "queued_spans",
    "queue_high_water",
    "queued_spans_high_water",
    "max_batch_spans",
    "batch_spans_last",
)
TRACE_FORBIDDEN_OVERRIDES = {
    "NGINR_TRACE_SAMPLE_PERCENT",
    "NGINR_TRACE_TAIL",
    "NGINR_TRACE_PROTOCOL",
    "NGINR_TRACE_ENDPOINT",
}


class BenchError(RuntimeError):
    """Ошибка настройки/запуска стенда; выводится без traceback."""


class QuietCpuTimeout(BenchError):
    """Не дождались окна тихого хоста."""


class ProtoError(BenchError):
    """Некорректный OTLP protobuf."""


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace(
        "+00:00", "Z"
    )


def write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    os.replace(tmp, path)


def mean(values: Iterable[float | None]) -> float | None:
    clean = [float(value) for value in values if value is not None]
    return sum(clean) / len(clean) if clean else None


def percentile(values: Iterable[float], percent: float) -> float | None:
    ordered = sorted(float(value) for value in values)
    if not ordered:
        return None
    if len(ordered) == 1:
        return ordered[0]
    rank = (len(ordered) - 1) * max(0.0, min(100.0, percent)) / 100.0
    low = int(rank)
    high = min(low + 1, len(ordered) - 1)
    fraction = rank - low
    return ordered[low] + (ordered[high] - ordered[low]) * fraction


def summarize_cpu(samples: Iterable[float | None]) -> dict:
    clean = [float(value) for value in samples if value is not None]
    if not clean:
        return {"samples": 0, "mean_pct": None, "max_pct": None, "p95_pct": None}
    return {
        "samples": len(clean),
        "mean_pct": mean(clean),
        "max_pct": max(clean),
        "p95_pct": percentile(clean, 95),
    }


def wait_for_quiet_cpu(
    sample_cpu: Callable[[], float | None],
    threshold_pct: float = DEFAULT_QUIET_THRESHOLD,
    window_seconds: float = DEFAULT_QUIET_WINDOW,
    timeout_seconds: float = DEFAULT_QUIET_MAX_WAIT,
    poll_seconds: float = 0.5,
    monotonic: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> dict:
    """Ждёт непрерывное окно, где каждый sample не выше threshold_pct.

    ``sample_cpu`` может вернуть None для первого/недоступного sample — такое
    окно считается незавершённым. По таймауту бросается QuietCpuTimeout.
    """
    if window_seconds < 0 or timeout_seconds < 0 or poll_seconds <= 0:
        raise ValueError("window_seconds/timeout_seconds/poll_seconds должны быть >= 0")
    started = monotonic()
    quiet_since: float | None = None
    samples: list[float] = []
    quiet_samples: list[float] = []
    while True:
        value = sample_cpu()
        now = monotonic()
        if value is not None:
            samples.append(float(value))
            if float(value) <= threshold_pct:
                quiet_samples.append(float(value))
                if quiet_since is None:
                    quiet_since = now
                if now - quiet_since >= window_seconds:
                    summary = summarize_cpu(quiet_samples)
                    summary.update(
                        {
                            "threshold_pct": threshold_pct,
                            "window_seconds": window_seconds,
                            "waited_seconds": now - started,
                            "total_samples": len(samples),
                            "satisfied": True,
                            "skipped": False,
                        }
                    )
                    return summary
            else:
                quiet_since = None
                quiet_samples = []
        if now - started >= timeout_seconds:
            summary = summarize_cpu(samples)
            summary.update(
                {
                            "threshold_pct": threshold_pct,
                            "window_seconds": window_seconds,
                            "waited_seconds": now - started,
                            "total_samples": len(samples),
                            "satisfied": False,
                            "skipped": False,
                        }
            )
            raise QuietCpuTimeout(
                "не найдено тихого окна CPU хоста: "
                + json.dumps(summary, ensure_ascii=False, sort_keys=True)
            )
        sleep(poll_seconds)


# ---------------------------------------------------------------------------
# Хост CPU: ctypes GetSystemTimes на Windows, /proc/stat на Linux.


class HostCpuSampler:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._prev: tuple[int, int, int] | None = None
        if os.name == "nt":
            from ctypes import wintypes

            class FILETIME(ctypes.Structure):
                _fields_ = [
                    ("dwLowDateTime", wintypes.DWORD),
                    ("dwHighDateTime", wintypes.DWORD),
                ]

            self._FILETIME = FILETIME
            self._kernel32 = ctypes.windll.kernel32
            self._kernel32.GetSystemTimes.argtypes = [
                ctypes.POINTER(FILETIME),
                ctypes.POINTER(FILETIME),
                ctypes.POINTER(FILETIME),
            ]
            self._kernel32.GetSystemTimes.restype = wintypes.BOOL
        self._read_raw()  # prime; первый sample() вернёт None

    @staticmethod
    def _filetime_to_int(value: object) -> int:
        return (int(value.dwHighDateTime) << 32) | int(value.dwLowDateTime)  # type: ignore[attr-defined]

    def _read_raw(self) -> tuple[int, int, int] | None:
        if os.name == "nt":
            idle = self._FILETIME()
            kernel = self._FILETIME()
            user = self._FILETIME()
            ok = self._kernel32.GetSystemTimes(
                ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)
            )
            if not ok:
                return None
            return (
                self._filetime_to_int(idle),
                self._filetime_to_int(kernel),
                self._filetime_to_int(user),
            )
        try:
            line = Path("/proc/stat").read_text(encoding="ascii").splitlines()[0]
            fields = [int(value) for value in line.split()[1:]]
        except (OSError, ValueError, IndexError):
            return None
        if len(fields) < 4:
            return None
        # user nice system idle iowait irq softirq steal [guest guest_nice]
        idle = fields[3] + (fields[4] if len(fields) > 4 else 0)
        kernel = sum(fields[2:8]) if len(fields) >= 8 else fields[2] + fields[3]
        user = fields[0] + fields[1]
        return idle, kernel, user

    def sample(self) -> float | None:
        with self._lock:
            current = self._read_raw()
            previous = self._prev
            self._prev = current
        if current is None or previous is None:
            return None
        d_idle = current[0] - previous[0]
        d_kernel = current[1] - previous[1]
        d_user = current[2] - previous[2]
        if d_kernel < 0 or d_user < 0 or d_idle < 0:
            return None
        total = d_kernel + d_user
        if total <= 0:
            return None
        idle = max(0, min(total, d_idle))
        return max(0.0, min(100.0, (total - idle) * 100.0 / total))


class CpuMonitor:
    """Фоновые samples CPU хоста на время окна нагрузки."""

    def __init__(self, interval: float) -> None:
        self.interval = max(0.05, interval)
        self.sampler = HostCpuSampler()
        self.samples: list[float] = []
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def _run(self) -> None:
        while not self._stop.is_set():
            value = self.sampler.sample()
            if value is not None:
                self.samples.append(value)
            self._stop.wait(self.interval)

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="host-cpu", daemon=True)
        self._thread.start()

    def stop(self) -> list[float]:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
        value = self.sampler.sample()
        if value is not None:
            self.samples.append(value)
        return list(self.samples)


class RssMonitor:
    """Фоновые samples VmRSS контейнера на время окна нагрузки."""

    def __init__(self, container: str, interval: float, reader=None) -> None:
        self.container = container
        self.interval = max(0.05, interval)
        self.reader = reader or read_process_status
        self.samples: list[dict] = []
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._started = 0.0

    def _sample(self) -> None:
        status = self.reader(self.container)
        rss = status.get("vm_rss_bytes") if isinstance(status, dict) else None
        self.samples.append({
            "elapsed_seconds": round(time.monotonic() - self._started, 3),
            "vm_rss_bytes": rss,
            "vm_hwm_bytes": status.get("vm_hwm_bytes") if isinstance(status, dict) else None,
        })

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            self._sample()

    def start(self) -> None:
        self._started = time.monotonic()
        self._sample()
        self._thread = threading.Thread(target=self._run, name="rss-series", daemon=True)
        self._thread.start()

    def stop(self) -> list[dict]:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
        self._sample()
        return list(self.samples)


def summarize_rss_series(samples: list[dict]) -> dict:
    values = [item.get("vm_rss_bytes") for item in samples if item.get("vm_rss_bytes") is not None]
    if not values:
        return {"samples": len(samples), "min_bytes": None, "max_bytes": None, "last_bytes": None}
    return {
        "samples": len(samples),
        "min_bytes": min(values),
        "max_bytes": max(values),
        "last_bytes": values[-1],
    }


def sample_host_cpu_for(seconds: float, interval: float) -> list[float]:
    sampler = HostCpuSampler()
    samples: list[float] = []
    deadline = time.monotonic() + max(0.0, seconds)
    time.sleep(min(0.2, max(0.02, interval)))
    while True:
        value = sampler.sample()
        if value is not None:
            samples.append(value)
        if time.monotonic() >= deadline:
            break
        time.sleep(interval)
    return samples


# ---------------------------------------------------------------------------
# OTLP/HTTP collector: настоящий HTTP-сервер, JSON + protobuf, без зависимостей.


def _read_varint(data: bytes, pos: int, end: int) -> tuple[int, int]:
    value = 0
    shift = 0
    while pos < end and shift <= 63:
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7
    raise ProtoError("varint/truncated protobuf")


def iter_proto_fields(data: bytes) -> Iterator[tuple[int, int, int | bytes]]:
    pos = 0
    end = len(data)
    while pos < end:
        key, pos = _read_varint(data, pos, end)
        field = key >> 3
        wire = key & 7
        if field == 0:
            raise ProtoError("protobuf field number 0")
        if wire == 0:
            value, pos = _read_varint(data, pos, end)
            yield field, wire, value
        elif wire == 1:
            if pos + 8 > end:
                raise ProtoError("truncated fixed64")
            yield field, wire, data[pos : pos + 8]
            pos += 8
        elif wire == 2:
            length, pos = _read_varint(data, pos, end)
            if length < 0 or pos + length > end:
                raise ProtoError("truncated length-delimited field")
            yield field, wire, data[pos : pos + length]
            pos += length
        elif wire == 5:
            if pos + 4 > end:
                raise ProtoError("truncated fixed32")
            yield field, wire, data[pos : pos + 4]
            pos += 4
        else:
            raise ProtoError(f"unsupported wire type {wire}")


def _require_bytes(wire: int, field: str) -> None:
    if wire != 2:
        raise ProtoError(f"{field}: ожидался length-delimited wire type 2")


def _count_span(buf: bytes, trace_ids: set[str]) -> int:
    trace_id = ""
    for field, wire, value in iter_proto_fields(buf):
        if field == 1:
            _require_bytes(wire, "Span.trace_id")
            trace_id = bytes(value).hex()  # type: ignore[arg-type]
        elif field == 2:
            _require_bytes(wire, "Span.span_id")
    if trace_id:
        trace_ids.add(trace_id)
    return 1


def _count_scope_spans(buf: bytes, trace_ids: set[str]) -> int:
    spans = 0
    for field, wire, value in iter_proto_fields(buf):
        if field == 2:
            _require_bytes(wire, "ScopeSpans.spans")
            spans += _count_span(bytes(value), trace_ids)  # type: ignore[arg-type]
    return spans


def _count_resource_spans(buf: bytes, trace_ids: set[str]) -> int:
    spans = 0
    for field, wire, value in iter_proto_fields(buf):
        if field == 2:
            _require_bytes(wire, "ResourceSpans.scope_spans")
            spans += _count_scope_spans(bytes(value), trace_ids)  # type: ignore[arg-type]
    return spans


def count_otlp_protobuf(data: bytes) -> tuple[int, set[str]]:
    """Считает Span и уникальные trace_id в ExportTraceServiceRequest."""
    trace_ids: set[str] = set()
    spans = 0
    for field, wire, value in iter_proto_fields(data):
        if field == 1:
            _require_bytes(wire, "ExportTraceServiceRequest.resource_spans")
            spans += _count_resource_spans(bytes(value), trace_ids)  # type: ignore[arg-type]
    return spans, trace_ids


def count_otlp_json(payload: bytes) -> tuple[int, set[str]]:
    """Считает Span и traceId в OTLP/HTTP JSON ExportTraceServiceRequest."""
    try:
        document = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"некорректный OTLP JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise ValueError("OTLP JSON: ожидался объект")
    resource_spans = document.get("resourceSpans", [])
    if not isinstance(resource_spans, list):
        raise ValueError("OTLP JSON: resourceSpans не список")
    spans = 0
    trace_ids: set[str] = set()
    for resource_span in resource_spans:
        if not isinstance(resource_span, dict):
            raise ValueError("OTLP JSON: resourceSpans[] не объект")
        scope_spans = resource_span.get("scopeSpans")
        if scope_spans is None:
            scope_spans = resource_span.get("instrumentationLibrarySpans", [])
        if not isinstance(scope_spans, list):
            raise ValueError("OTLP JSON: scopeSpans не список")
        for scope_span in scope_spans:
            if not isinstance(scope_span, dict):
                raise ValueError("OTLP JSON: scopeSpans[] не объект")
            span_list = scope_span.get("spans", [])
            if not isinstance(span_list, list):
                raise ValueError("OTLP JSON: spans не список")
            for span in span_list:
                if not isinstance(span, dict):
                    raise ValueError("OTLP JSON: spans[] не объект")
                spans += 1
                trace_id = span.get("traceId")
                if isinstance(trace_id, str) and trace_id:
                    trace_ids.add(trace_id.lower())
    return spans, trace_ids


class CollectorState:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        with self._lock:
            self.started_at = utc_now()
            self.updated_at = self.started_at
            self.posts = 0
            self.accepted_posts = 0
            self.rejected_posts = 0
            self.request_bytes = 0
            self.accepted_bytes = 0
            self.spans = 0
            self.traces = 0
            self.by_content_type: Counter[str] = Counter()
            self._seen_trace_ids: set[str] = set()

    def begin_post(self, content_type: str, size: int) -> None:
        with self._lock:
            self.posts += 1
            self.request_bytes += size
            self.by_content_type[content_type or "<missing>"] += 1
            self.updated_at = utc_now()

    def accept(self, spans: int, trace_ids: set[str], accepted_bytes: int) -> None:
        with self._lock:
            self.accepted_posts += 1
            self.accepted_bytes += accepted_bytes
            self.spans += spans
            new_ids = trace_ids - self._seen_trace_ids
            self.traces += len(new_ids)
            self._seen_trace_ids.update(trace_ids)
            self.updated_at = utc_now()

    def reject(self) -> None:
        with self._lock:
            self.rejected_posts += 1
            self.updated_at = utc_now()

    def stats(self) -> dict:
        with self._lock:
            return {
                "ok": True,
                "started_at": self.started_at,
                "updated_at": self.updated_at,
                "posts": self.posts,
                "accepted_posts": self.accepted_posts,
                "rejected_posts": self.rejected_posts,
                "errors": self.rejected_posts,
                "request_bytes": self.request_bytes,
                "accepted_bytes": self.accepted_bytes,
                "spans": self.spans,
                "traces": self.traces,
                "by_content_type": dict(self.by_content_type),
            }


def _read_http_body(handler: BaseHTTPRequestHandler) -> bytes:
    transfer_encoding = handler.headers.get("Transfer-Encoding", "").lower()
    if "chunked" in transfer_encoding:
        chunks: list[bytes] = []
        total = 0
        while True:
            line = handler.rfile.readline(65536)
            if not line:
                raise ValueError("chunked: unexpected EOF")
            try:
                size = int(line.split(b";", 1)[0].strip(), 16)
            except ValueError as exc:
                raise ValueError("chunked: плохой размер") from exc
            if size == 0:
                while True:
                    trailer = handler.rfile.readline(65536)
                    if trailer in (b"\r\n", b"\n", b""):
                        break
                break
            total += size
            if total > MAX_COLLECTOR_BODY:
                raise ValueError("body too large")
            chunk = handler.rfile.read(size)
            if len(chunk) != size:
                raise ValueError("chunked: обрезанный chunk")
            chunks.append(chunk)
            handler.rfile.read(2)  # CRLF
        return b"".join(chunks)
    raw_length = handler.headers.get("Content-Length")
    if raw_length is None:
        return b""
    try:
        length = int(raw_length)
    except ValueError as exc:
        raise ValueError("плохой Content-Length") from exc
    if length < 0 or length > MAX_COLLECTOR_BODY:
        raise ValueError("body too large")
    body = handler.rfile.read(length)
    if len(body) != length:
        raise ValueError("обрезанное тело")
    return body


class CollectorHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "nginr-trace-perf-collector/1"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _response(
        self, status: int, body: bytes = b"", content_type: str = "application/json"
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body and self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, payload: object) -> None:
        body = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
        self._response(status, body)

    def do_GET(self) -> None:  # noqa: N802
        path = urllib.parse.urlsplit(self.path).path
        if path == "/stats":
            self._json(200, self.server.collector.stats())  # type: ignore[attr-defined]
        elif path == "/healthz":
            self._json(200, {"ok": True})
        elif path == "/v1/traces":
            self._json(405, {"error": "method not allowed; use POST"})
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        path = urllib.parse.urlsplit(self.path).path
        collector: CollectorState = self.server.collector  # type: ignore[attr-defined]
        if path == "/-/reset":
            try:
                _read_http_body(self)
            except ValueError:
                pass
            collector.reset()
            self._json(200, collector.stats())
            return
        if path != "/v1/traces":
            self._json(404, {"error": "not found"})
            return
        try:
            body = _read_http_body(self)
        except ValueError as exc:
            self.close_connection = True
            self._json(400, {"error": str(exc)})
            return
        content_type = (
            self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        )
        collector.begin_post(content_type, len(body))
        try:
            if content_type == "application/json":
                spans, trace_ids = count_otlp_json(body)
            elif content_type == "application/x-protobuf":
                spans, trace_ids = count_otlp_protobuf(body)
            else:
                raise ValueError(f"unsupported Content-Type: {content_type or '<missing>'}")
        except (ValueError, ProtoError) as exc:
            collector.reject()
            self._json(400, {"error": str(exc)})
            return
        collector.accept(spans, trace_ids, len(body))
        if content_type == "application/x-protobuf":
            self._response(200, b"", "application/x-protobuf")
        else:
            self._response(200, b"{}", "application/json")

    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()


class CollectorHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_collector_server(host: str, port: int) -> CollectorHTTPServer:
    server = CollectorHTTPServer((host, port), CollectorHandler)
    server.collector = CollectorState()  # type: ignore[attr-defined]
    return server


def run_local_collector(host: str, port: int) -> None:
    server = make_collector_server(host, port)
    print(
        f"OTLP/HTTP collector listening on http://{host}:{port} "
        "(POST /v1/traces; GET /stats; POST /-/reset)",
        flush=True,
    )
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


# ---------------------------------------------------------------------------
# Разбор метрик/логов, конфигурация режимов и детерминированное расписание.


def parse_locust_stats(path: Path) -> dict:
    try:
        with path.open(newline="", encoding="utf-8") as handle:
            rows = list(csv.DictReader(handle))
    except OSError as exc:
        raise BenchError(f"не читается Locust CSV {path}: {exc}") from exc
    if not rows:
        raise BenchError(f"пустой Locust CSV {path}")
    chosen = next((row for row in rows if row.get("Name") == "Aggregated"), None)
    if chosen is None:
        chosen = rows[-1]
    try:
        requests = int(float(chosen["Request Count"]))
        failures = int(float(chosen["Failure Count"]))
        rps = float(chosen["Requests/s"])
        p50 = float(chosen["Median Response Time"])
        p95 = float(chosen["95%"])
        p99 = float(chosen["99%"])
    except (KeyError, TypeError, ValueError) as exc:
        raise BenchError(f"в Locust CSV нет ожидаемых колонок ({path}): {exc}") from exc
    return {
        "requests": requests,
        "failures": failures,
        "error_rate": (failures / requests) if requests else None,
        "rps": rps,
        "p50_ms": p50,
        "p95_ms": p95,
        "p99_ms": p99,
        "average_ms": float(chosen.get("Average Response Time") or 0.0),
        "locust_csv": str(path),
    }


def read_status_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def extract_trace_metrics(snapshot: object) -> dict:
    if not isinstance(snapshot, dict) or not isinstance(snapshot.get("trace"), dict):
        raise BenchError("в /metrics JSON нет top-level trace")
    trace = snapshot["trace"]
    if "enabled" not in trace or "exported_spans" not in trace:
        raise BenchError("в /metrics JSON неполный объект trace")
    return dict(trace)


def trace_delta(before: dict, after: dict) -> dict:
    delta: dict[str, object] = {"enabled": bool(after.get("enabled", False))}
    for field in TRACE_ADDITIVE_FIELDS:
        if field in after or field in before:
            delta[field] = int(after.get(field, 0)) - int(before.get(field, 0))
    return delta


def parse_cpu_list(raw: str | None) -> set[int]:
    if raw is None:
        return set()
    result: set[int] = set()
    for chunk in raw.strip().split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start_text, end_text = chunk.split("-", 1)
            start, end = int(start_text), int(end_text)
            if start < 0 or end < start:
                raise ValueError(f"плохой cpu range: {chunk!r}")
            result.update(range(start, end + 1))
        else:
            number = int(chunk)
            if number < 0:
                raise ValueError(f"плохой cpu: {chunk!r}")
            result.add(number)
    return result


def cpuset_matches(requested: str | None, effective: str | None) -> bool | None:
    if not requested:
        return None
    try:
        return parse_cpu_list(requested) == parse_cpu_list(effective)
    except (TypeError, ValueError):
        return False


def parse_size_bytes(raw: str) -> int | None:
    match = re.match(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([A-Za-z]+)?\s*$", raw or "")
    if not match:
        return None
    value = float(match.group(1))
    unit = (match.group(2) or "B").lower()
    factors = {
        "b": 1,
        "kb": 1000,
        "mb": 1000**2,
        "gb": 1000**3,
        "kib": 1024,
        "mib": 1024**2,
        "gib": 1024**3,
        "tb": 1000**4,
        "tib": 1024**4,
    }
    factor = factors.get(unit)
    return int(value * factor) if factor is not None else None


def parse_docker_stats(raw: str) -> dict:
    try:
        payload = json.loads(raw)
    except (TypeError, ValueError) as exc:
        raise BenchError(f"docker stats не JSON: {raw[:120]!r}") from exc
    mem_usage = str(payload.get("MemUsage", ""))
    used_text = mem_usage.split("/", 1)[0].strip()
    cpu = str(payload.get("CPUPerc", "")).rstrip("%").strip()
    return {
        "mem_usage_raw": mem_usage,
        "mem_usage_bytes": parse_size_bytes(used_text),
        "cpu_percent_instant": float(cpu) if cpu else None,
        "pids": payload.get("PIDs"),
        "net_io": payload.get("NetIO"),
        "block_io": payload.get("BlockIO"),
    }


def parse_vmrss_status(raw: str | None) -> dict:
    if not raw:
        return {"vm_rss_bytes": None, "vm_hwm_bytes": None, "threads": None}
    values: dict[str, int] = {}
    for line in raw.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        parts = value.split()
        if not parts:
            continue
        try:
            number = int(parts[0])
        except ValueError:
            continue
        if len(parts) > 1 and parts[1].lower() == "kb":
            number *= 1024
        values[key.strip()] = number
    return {
        "vm_rss_bytes": values.get("VmRSS"),
        "vm_hwm_bytes": values.get("VmHWM"),
        "threads": values.get("Threads"),
    }


def parse_cpu_max(raw: str | None) -> dict:
    if not raw:
        return {"cpu_max_raw": raw, "cpu_quota_us": None, "cpu_period_us": None}
    parts = raw.split()
    quota = None if parts and parts[0] == "max" else (int(parts[0]) if parts else None)
    period = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
    return {"cpu_max_raw": raw.strip(), "cpu_quota_us": quota, "cpu_period_us": period}


def parse_cgroup_cpu_text(raw: str | None) -> dict:
    if not raw:
        return {"source": "unavailable", "usage_seconds": None}
    if raw.strip().isdigit():
        usage_ns = int(raw.strip())
        return {
            "source": "cgroup-v1",
            "usage_ns": usage_ns,
            "usage_seconds": usage_ns / 1e9,
        }
    values: dict[str, int] = {}
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].isdigit():
            values[parts[0]] = int(parts[1])
    if "usage_usec" in values:
        result: dict[str, object] = {
            "source": "cgroup-v2",
            "usage_usec": values["usage_usec"],
            "usage_seconds": values["usage_usec"] / 1e6,
        }
        for key in ("user_usec", "system_usec", "nr_periods", "nr_throttled", "throttled_usec"):
            if key in values:
                result[key] = values[key]
        return result
    return {"source": "unavailable", "usage_seconds": None}


def parse_mode_name(name: str) -> dict:
    if name == "disabled":
        return {"name": "disabled", "base": "disabled", "sample_percent": 0,
                "tail": None, "enabled": False}
    match = re.fullmatch(r"(errors|off)([0-9]{1,3})", name)
    if not match:
        raise ValueError(
            f"неизвестный режим {name!r}; допустимы disabled, errors<N>, off<N>"
        )
    percent = int(match.group(2))
    if percent < 1 or percent > 100:
        raise ValueError(f"режим {name!r}: sampling должен быть 1..100")
    return {"name": name, "base": name, "sample_percent": percent,
            "tail": match.group(1), "enabled": True}


def _split_csv_argument(raw: str | Iterable[str]) -> list[str]:
    tokens = raw.split(",") if isinstance(raw, str) else list(raw)
    return [token.strip() for token in tokens if token.strip()]


def parse_protocols(raw: str | Iterable[str]) -> list[str]:
    protocols: list[str] = []
    for token in _split_csv_argument(raw):
        if token not in LOCAL_COLLECTOR_PROTOCOLS:
            raise ValueError(
                f"протокол {token!r} не поддерживается локальным OTLP/HTTP коллектором; "
                "допустимы json и protobuf (grpc в эту фазу не входит)"
            )
        if token not in protocols:
            protocols.append(token)
    if not protocols:
        raise ValueError("нужен хотя бы один протокол: json или protobuf")
    return protocols


def expand_modes(raw_modes: str | Iterable[str], raw_protocols: str | Iterable[str]) -> list[dict]:
    protocols = parse_protocols(raw_protocols)
    expanded: list[dict] = []
    seen: set[str] = set()
    for name in _split_csv_argument(raw_modes):
        base = parse_mode_name(name)
        if not base["enabled"]:
            candidates = [dict(base, protocol=None)]
        else:
            candidates = [
                dict(
                    base,
                    name=name if protocol == "json" else f"{name}-{protocol}",
                    protocol=protocol,
                )
                for protocol in protocols
            ]
        for candidate in candidates:
            if candidate["name"] in seen:
                continue
            seen.add(candidate["name"])
            expanded.append(candidate)
    if not expanded:
        raise ValueError("нужен хотя бы один режим (--modes)")
    return expanded


def parse_trace_overrides(values: Iterable[str] | None) -> dict[str, str]:
    overrides: dict[str, str] = {}
    for assignment in values or []:
        if "=" not in assignment:
            raise ValueError(f"--trace-env ожидает KEY=VALUE, получено {assignment!r}")
        key, value = assignment.split("=", 1)
        if not re.fullmatch(r"NGINR_TRACE_[A-Z0-9_]+", key):
            raise ValueError(f"--trace-env: недопустимый ключ {key!r}")
        if key in TRACE_FORBIDDEN_OVERRIDES:
            raise ValueError(
                f"--trace-env {key}: режим/sampling/tail/protocol/endpoint задаются --modes/--protocols"
            )
        if not value:
            raise ValueError(f"--trace-env {key}: пустое значение")
        overrides[key] = value
    return overrides


def build_server_env(
    mode: dict,
    collector_hostname: str,
    metrics_token: str,
    rust_log: str = "warn",
    trace_overrides: dict[str, str] | None = None,
) -> dict[str, str]:
    env: dict[str, str] = {
        "RUST_LOG": rust_log,
        "NGINR_METRICS_LISTEN": f"0.0.0.0:{METRICS_PORT}",
        "NGINR_METRICS_TOKEN": metrics_token,
    }
    if mode["enabled"]:
        env.update(
            {
                "NGINR_TRACE_SAMPLE_PERCENT": str(mode["sample_percent"]),
                "NGINR_TRACE_TAIL": str(mode["tail"]),
                "NGINR_TRACE_PROTOCOL": str(mode["protocol"]),
                "NGINR_TRACE_ENDPOINT": TRACE_ENDPOINT_TEMPLATE.format(
                    host=collector_hostname
                ),
            }
        )
    else:
        env["NGINR_TRACE_SAMPLE_PERCENT"] = "0"
    if trace_overrides:
        env.update(trace_overrides)
    return env


def redact_env(env: dict[str, str]) -> dict[str, str]:
    redacted = dict(env)
    if "NGINR_METRICS_TOKEN" in redacted:
        redacted["NGINR_METRICS_TOKEN"] = "<ephemeral>"
    return redacted


def build_schedule(mode_names: list[str], repeats: int, seed: int) -> list[list[str]]:
    """Детерминированное перемешивание внутри каждого repeat (каждый режим раз)."""
    if repeats < 1:
        raise ValueError("repeats должен быть >= 1")
    rng = random.Random(seed)
    schedule: list[list[str]] = []
    for _ in range(repeats):
        order = list(mode_names)
        rng.shuffle(order)
        schedule.append(order)
    return schedule


def aggregate_runs(runs: list[dict]) -> dict:
    groups: dict[str, list[dict]] = defaultdict(list)
    for run in runs:
        groups[str(run.get("mode"))].append(run)
    aggregate: dict[str, dict] = {}
    for mode_name, mode_runs in sorted(groups.items()):
        valid = [run for run in mode_runs if run.get("valid")]
        chosen = valid or []

        def avg(key: str) -> float | None:
            return mean(run.get(key) for run in chosen)

        def total(key: str) -> int:
            return sum(int(run.get(key) or 0) for run in chosen)

        rss_values = [run.get("rss_bytes") for run in chosen if run.get("rss_bytes") is not None]
        aggregate[mode_name] = {
            "n_total": len(mode_runs),
            "n_valid": len(valid),
            "n_clean_exports": sum(1 for run in mode_runs if run.get("clean_exports")),
            "mean_rps": avg("rps"),
            "median_rps": _median([float(run["rps"]) for run in chosen]) if chosen else None,
            "mean_p50_ms": avg("p50_ms"),
            "mean_p95_ms": avg("p95_ms"),
            "mean_p99_ms": avg("p99_ms"),
            "mean_rss_bytes": mean(rss_values),
            "max_rss_bytes": max(rss_values) if rss_values else None,
            "mean_cpu_seconds": avg("cgroup_cpu_seconds"),
            "mean_avg_cpu_cores": avg("avg_cpu_cores"),
            "mean_cpu_us_per_request": avg("cpu_us_per_request"),
            "total_requests": total("requests"),
            "total_failures": total("failures"),
            "trace_exported_spans_sum": total("trace_exported_spans"),
            "trace_dropped_traces_sum": total("trace_dropped_traces"),
            "trace_failed_exports_sum": total("trace_failed_exports"),
            "collector_spans_sum": total("collector_spans"),
            "collector_traces_sum": total("collector_traces"),
            "collector_posts_sum": total("collector_posts"),
            "collector_bytes_sum": total("collector_bytes"),
            "collector_errors_sum": total("collector_errors"),
        }
    return aggregate


def _median(values: list[float]) -> float | None:
    ordered = sorted(values)
    if not ordered:
        return None
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2


def compute_comparisons(runs: list[dict]) -> dict:
    """Парные deltas к disabled по тому же repeat (только валидные прогоны)."""
    baseline = {
        run.get("repeat"): run
        for run in runs
        if run.get("mode") == "disabled" and run.get("valid")
    }
    result: dict[str, dict] = {}
    modes = sorted({str(run.get("mode")) for run in runs if run.get("mode") != "disabled"})
    for mode in modes:
        pairs: list[tuple[dict, dict]] = []
        seen_repeats: set[object] = set()
        for run in runs:
            repeat = run.get("repeat")
            base = baseline.get(repeat)
            if run.get("mode") != mode or not run.get("valid") or base is None:
                continue
            if repeat in seen_repeats:
                continue
            seen_repeats.add(repeat)
            pairs.append((base, run))
        rps_delta_pct = [
            (float(mode_run["rps"]) / float(base["rps"]) - 1.0) * 100.0
            for base, mode_run in pairs
            if base.get("rps") and mode_run.get("rps") is not None
        ]
        p95_delta_ms = [
            float(mode_run["p95_ms"]) - float(base["p95_ms"]) for base, mode_run in pairs
        ]
        p95_delta_pct = [
            (float(mode_run["p95_ms"]) / float(base["p95_ms"]) - 1.0) * 100.0
            for base, mode_run in pairs
            if base.get("p95_ms")
        ]
        result[mode] = {
            "n_pairs": len(pairs),
            "repeats": sorted(seen_repeats),
            "mean_delta_rps_pct": mean(rps_delta_pct),
            "mean_delta_p95_ms": mean(p95_delta_ms),
            "mean_delta_p95_pct": mean(p95_delta_pct),
            "paired_delta_rps_pct": rps_delta_pct,
            "paired_delta_p95_ms": p95_delta_ms,
        }
    return result


def validity_reasons(run: dict) -> list[str]:
    reasons: list[str] = []
    requests = int(run.get("requests") or 0)
    if requests <= 0:
        reasons.append("no_requests")
    error_rate = run.get("error_rate")
    if error_rate is None and requests > 0:
        error_rate = float(run.get("failures") or 0) / requests
    if error_rate is not None and error_rate > MAX_VALID_ERROR_RATE:
        reasons.append("request_error_rate_above_0.1pct")
    if not run.get("host_quiet_ok"):
        reasons.append("host_not_quiet")
    if run.get("trace_enabled_expected") != run.get("trace_enabled_actual"):
        reasons.append("trace_enabled_mismatch")
    if run.get("trace_enabled_expected"):
        if run.get("collector_spans") != run.get("trace_exported_spans"):
            reasons.append("collector_spans_vs_exported_spans_mismatch")
        if int(run.get("collector_errors") or 0) != 0:
            reasons.append("collector_rejected_posts")
    else:
        if int(run.get("collector_spans") or 0) != 0 or int(run.get("collector_traces") or 0) != 0:
            reasons.append("disabled_mode_but_collector_received_traces")
    if run.get("cpuset_matches") is False:
        reasons.append("cpuset_not_effective")
    if not run.get("cgroup_cpu_available"):
        reasons.append("cgroup_cpu_unavailable")
    return reasons


def flatten_run(run: dict, meta: dict) -> dict:
    mode = run.get("mode_config") or {}
    return {
        "timestamp": run.get("finished_at") or run.get("started_at"),
        "commit": meta.get("git", {}).get("commit"),
        "git_dirty": meta.get("git", {}).get("dirty"),
        "image": meta.get("image", {}).get("ref"),
        "image_id": meta.get("image", {}).get("id"),
        "scenario": run.get("scenario"),
        "mode": run.get("mode"),
        "protocol": mode.get("protocol"),
        "sample_percent": mode.get("sample_percent"),
        "tail": mode.get("tail"),
        "repeat": run.get("repeat"),
        "run_index": run.get("run_index"),
        "env_json": json.dumps(run.get("env") or {}, sort_keys=True, separators=(",", ":")),
        "requested_seconds": run.get("requested_seconds"),
        "warmup_seconds": run.get("warmup_seconds"),
        "drain_seconds": run.get("drain_seconds"),
        "users": run.get("users"),
        "rps": run.get("rps"),
        "requests": run.get("requests"),
        "failures": run.get("failures"),
        "error_rate": run.get("error_rate"),
        "p50_ms": run.get("p50_ms"),
        "p95_ms": run.get("p95_ms"),
        "p99_ms": run.get("p99_ms"),
        "rss_bytes": run.get("rss_bytes"),
        "vm_hwm_bytes": run.get("vm_hwm_bytes"),
        "docker_mem_usage_bytes": run.get("docker_mem_usage_bytes"),
        "cgroup_memory_current_bytes": run.get("cgroup_memory_current_bytes"),
        "cgroup_cpu_seconds": run.get("cgroup_cpu_seconds"),
        "avg_cpu_cores": run.get("avg_cpu_cores"),
        "cpu_us_per_request": run.get("cpu_us_per_request"),
        "cpuset_requested": run.get("cpuset_requested"),
        "cpuset_effective": run.get("cpuset_effective"),
        "trace_enabled": run.get("trace_enabled_actual"),
        "trace_enqueued_traces": run.get("trace_enqueued_traces"),
        "trace_exported_traces": run.get("trace_exported_traces"),
        "trace_dropped_traces": run.get("trace_dropped_traces"),
        "trace_failed_exports": run.get("trace_failed_exports"),
        "trace_exported_spans": run.get("trace_exported_spans"),
        "trace_dropped_spans": run.get("trace_dropped_spans"),
        "trace_queued_traces": run.get("trace_queued_traces"),
        "trace_queued_spans": run.get("trace_queued_spans"),
        "trace_queue_high_water": run.get("trace_queue_high_water"),
        "collector_posts": run.get("collector_posts"),
        "collector_spans": run.get("collector_spans"),
        "collector_traces": run.get("collector_traces"),
        "collector_bytes": run.get("collector_bytes"),
        "collector_errors": run.get("collector_errors"),
        "collector_spans_match": run.get("collector_spans") == run.get("trace_exported_spans"),
        "host_cpu_pre_pct": run.get("host_cpu_pre_pct"),
        "host_cpu_pre_max_pct": run.get("host_cpu_pre_max_pct"),
        "host_cpu_mean_pct": run.get("host_cpu_mean_pct"),
        "host_cpu_max_pct": run.get("host_cpu_max_pct"),
        "valid": run.get("valid"),
        "clean_exports": run.get("clean_exports"),
        "invalid_reasons": ";".join(run.get("invalid_reasons") or []),
    }


RUN_CSV_FIELDS = [
    "timestamp", "commit", "git_dirty", "image", "image_id", "scenario", "mode",
    "protocol", "sample_percent", "tail", "repeat", "run_index", "env_json",
    "requested_seconds", "warmup_seconds", "drain_seconds", "users", "rps",
    "requests", "failures", "error_rate", "p50_ms", "p95_ms", "p99_ms", "rss_bytes",
    "vm_hwm_bytes", "docker_mem_usage_bytes", "cgroup_memory_current_bytes",
    "cgroup_cpu_seconds", "avg_cpu_cores", "cpuset_requested", "cpuset_effective",
    "cpu_us_per_request",
    "trace_enabled", "trace_enqueued_traces", "trace_exported_traces",
    "trace_dropped_traces", "trace_failed_exports", "trace_exported_spans",
    "trace_dropped_spans", "trace_queued_traces", "trace_queued_spans",
    "trace_queue_high_water", "collector_posts", "collector_spans",
    "collector_traces", "collector_bytes", "collector_errors", "collector_spans_match",
    "host_cpu_pre_pct", "host_cpu_pre_max_pct", "host_cpu_mean_pct",
    "host_cpu_max_pct", "valid", "clean_exports", "invalid_reasons",
]

SUMMARY_CSV_FIELDS = [
    "timestamp", "commit", "git_dirty", "image", "image_id", "scenario", "mode",
    "protocol", "sample_percent", "tail", "n_total", "n_valid", "n_clean_exports",
    "mean_rps", "median_rps", "mean_p50_ms", "mean_p95_ms", "mean_p99_ms",
    "mean_rss_bytes", "max_rss_bytes", "mean_cpu_seconds", "mean_avg_cpu_cores",
    "mean_cpu_us_per_request",
    "total_requests", "total_failures", "trace_exported_spans_sum",
    "trace_dropped_traces_sum", "trace_failed_exports_sum", "collector_spans_sum",
    "collector_traces_sum", "collector_posts_sum", "collector_bytes_sum",
    "collector_errors_sum", "paired_n", "mean_delta_rps_pct",
    "mean_delta_p95_ms", "mean_delta_p95_pct",
]


def _write_csv(path: Path, fields: list[str], rows: Iterable[dict]) -> None:
    tmp = path.with_name(path.name + ".tmp")
    with tmp.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({field: row.get(field) for field in fields})
    os.replace(tmp, path)


def summary_csv_rows(summary: dict) -> list[dict]:
    meta = summary.get("metadata", {})
    aggregate = summary.get("aggregate", {})
    comparisons = summary.get("comparisons", {})
    modes = summary.get("modes", [])
    rows: list[dict] = []
    for mode in modes:
        name = mode["name"]
        agg = aggregate.get(name, {})
        comp = comparisons.get(name, {})
        rows.append(
            {
                "timestamp": summary.get("finished_at") or summary.get("created_at"),
                "commit": meta.get("git", {}).get("commit"),
                "git_dirty": meta.get("git", {}).get("dirty"),
                "image": meta.get("image", {}).get("ref"),
                "image_id": meta.get("image", {}).get("id"),
                "scenario": summary.get("config", {}).get("scenario"),
                "mode": name,
                "protocol": mode.get("protocol"),
                "sample_percent": mode.get("sample_percent"),
                "tail": mode.get("tail"),
                "paired_n": comp.get("n_pairs"),
                "mean_delta_rps_pct": comp.get("mean_delta_rps_pct"),
                "mean_delta_p95_ms": comp.get("mean_delta_p95_ms"),
                "mean_delta_p95_pct": comp.get("mean_delta_p95_pct"),
                **agg,
            }
        )
    return rows


def write_outputs(out: Path, summary: dict, runs: list[dict]) -> None:
    write_json(out / "summary.json", summary)
    write_json(out / "runs.json", runs)
    meta = summary.get("metadata", {})
    _write_csv(out / "runs.csv", RUN_CSV_FIELDS, [flatten_run(run, meta) for run in runs])
    _write_csv(out / "summary.csv", SUMMARY_CSV_FIELDS, summary_csv_rows(summary))


# ---------------------------------------------------------------------------
# Docker/Locust orchestration.


def run_cmd(
    args: list[str],
    timeout: float = 120.0,
    check: bool = True,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    try:
        completed = subprocess.run(
            args,
            cwd=str(cwd) if cwd else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except FileNotFoundError as exc:
        raise BenchError(f"исполняемый файл не найден: {args[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise BenchError(f"команда не завершилась за {timeout}с: {' '.join(args[:4])}") from exc
    if check and completed.returncode != 0:
        raise BenchError(
            f"команда завершилась с кодом {completed.returncode}: {' '.join(args[:5])}\n"
            f"stdout: {completed.stdout[-1500:]}\nstderr: {completed.stderr[-1500:]}"
        )
    return completed


def docker(args: list[str], timeout: float = 120.0, check: bool = True) -> subprocess.CompletedProcess[str]:
    return run_cmd(["docker", *args], timeout=timeout, check=check)


def docker_logs(name: str, timeout: float = 20.0) -> str:
    result = docker(["logs", name], timeout=timeout, check=False)
    return (result.stdout or "") + (result.stderr or "")


def reserve_host_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_tcp(host: str, port: int, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def http_json(
    url: str,
    timeout: float = 5.0,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> dict:
    request = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read()
            return json.loads(raw.decode("utf-8"))
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise BenchError(f"{method} {url}: {exc}") from exc


def wait_http_json(
    url: str,
    timeout: float,
    headers: dict[str, str] | None = None,
    method: str = "GET",
    body: bytes | None = None,
) -> dict:
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            return http_json(url, timeout=2.0, method=method, headers=headers, body=body)
        except BenchError as exc:
            last_error = exc
            time.sleep(0.15)
    raise BenchError(f"не дождались {method} {url}: {last_error}")


def wait_container_tcp(container: str, port: int, timeout: float) -> bool:
    probe = (
        "import socket,sys;s=socket.socket();s.settimeout(0.5);"
        f"rc=s.connect_ex(('127.0.0.1',{port}));s.close();sys.exit(0 if rc==0 else 1)"
    )
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = docker(["exec", container, "python3", "-c", probe], timeout=5, check=False)
        if result.returncode == 0:
            return True
        time.sleep(0.1)
    return False


def read_container_text(container: str, path: str) -> str | None:
    try:
        result = docker(["exec", container, "sh", "-c", f"cat {path} 2>/dev/null"], timeout=10, check=False)
    except BenchError:
        return None
    return result.stdout if result.returncode == 0 and result.stdout.strip() else None


def read_cgroup_cpu(container: str) -> dict:
    raw = read_container_text(container, "/sys/fs/cgroup/cpu.stat")
    parsed = parse_cgroup_cpu_text(raw)
    if parsed.get("source") != "unavailable":
        parsed["raw"] = raw
        return parsed
    raw_v1 = read_container_text(container, "/sys/fs/cgroup/cpuacct/cpuacct.usage")
    parsed = parse_cgroup_cpu_text(raw_v1)
    if parsed.get("source") == "unavailable":
        raw_v1 = read_container_text(container, "/sys/fs/cgroup/cpu,cpuacct/cpuacct.usage")
        parsed = parse_cgroup_cpu_text(raw_v1)
    parsed["raw"] = raw_v1
    return parsed


def read_cgroup_info(container: str) -> dict:
    cpu_max = read_container_text(container, "/sys/fs/cgroup/cpu.max")
    cpuset = read_container_text(container, "/sys/fs/cgroup/cpuset.cpus.effective")
    if not cpuset:
        cpuset = read_container_text(container, "/sys/fs/cgroup/cpuset/cpuset.cpus")
    memory_max = read_container_text(container, "/sys/fs/cgroup/memory.max")
    if not memory_max:
        memory_max = read_container_text(container, "/sys/fs/cgroup/memory/memory.limit_in_bytes")
    memory_current = read_container_text(container, "/sys/fs/cgroup/memory.current")
    if not memory_current:
        memory_current = read_container_text(container, "/sys/fs/cgroup/memory/memory.usage_in_bytes")
    return {
        "cpuset_effective": cpuset.strip() if cpuset else None,
        **parse_cpu_max(cpu_max),
        "memory_max": memory_max.strip() if memory_max else None,
        "memory_current_bytes": int(memory_current.strip())
        if memory_current and memory_current.strip().isdigit()
        else None,
    }


def read_process_status(container: str) -> dict:
    return parse_vmrss_status(read_container_text(container, "/proc/1/status"))


def read_docker_stats(container: str) -> tuple[dict, dict]:
    result = docker(["stats", "--no-stream", "--format", "{{json .}}", container], timeout=30, check=False)
    if result.returncode != 0 or not result.stdout.strip():
        return {}, {"error": result.stderr[-300:]}
    try:
        raw = json.loads(result.stdout.strip().splitlines()[-1])
        parsed = parse_docker_stats(json.dumps(raw))
        parsed["raw"] = raw
        return parsed, {}
    except (ValueError, BenchError) as exc:
        return {}, {"error": str(exc)}


def h2_mounts() -> list[str]:
    mounts: list[str] = []
    for package in ("h2", "hpack", "hyperframe"):
        spec = importlib.util.find_spec(package)
        if spec is None or not spec.submodule_search_locations:
            raise BenchError(
                f"для --scenario grpc/proxy_pooled нужен Python-пакет {package} на хосте"
            )
        package_dir = Path(next(iter(spec.submodule_search_locations))).resolve()
        mounts.extend(["-v", f"{package_dir}:/pylibs/{package}:ro"])
    return mounts


def container_image_env(image: str) -> dict:
    result = docker(["image", "inspect", image, "--format", "{{json .}}"], timeout=30, check=False)
    if result.returncode != 0:
        raise BenchError(f"нет Docker-образа {image}: {result.stderr.strip()}")
    try:
        raw = json.loads(result.stdout)
    except ValueError as exc:
        raise BenchError(f"docker image inspect вернул не JSON: {exc}") from exc
    config = raw.get("Config") or {}
    return {
        "ref": image,
        "id": raw.get("Id"),
        "created": raw.get("Created"),
        "architecture": raw.get("Architecture"),
        "os": raw.get("Os"),
        "repo_tags": raw.get("RepoTags"),
        "entrypoint": config.get("Entrypoint"),
        "working_dir": config.get("WorkingDir"),
    }


def git_info() -> dict:
    root = ROOT
    try:
        commit = run_cmd(["git", "-C", str(root), "rev-parse", "HEAD"], timeout=15).stdout.strip()
        short = run_cmd(["git", "-C", str(root), "rev-parse", "--short", "HEAD"], timeout=15).stdout.strip()
        branch = run_cmd(["git", "-C", str(root), "branch", "--show-current"], timeout=15, check=False).stdout.strip()
        status = run_cmd(["git", "-C", str(root), "status", "--porcelain"], timeout=15).stdout
        lines = [line for line in status.splitlines() if line.strip()]
    except BenchError:
        return {"commit": None, "commit_short": None, "branch": None, "dirty": None, "status": []}
    return {
        "commit": commit or None,
        "commit_short": short or None,
        "branch": branch or None,
        "dirty": bool(lines),
        "status": lines[:100],
    }


def package_version(name: str) -> str | None:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return None


def docker_metadata() -> dict:
    version = docker(["version", "--format", "{{.Server.Version}}"], timeout=30, check=False)
    if version.returncode != 0:
        raise BenchError(
            "Docker недоступен (docker version): "
            + (version.stderr or version.stdout).strip()[-1000:]
        )
    info: dict = {}
    info_result = docker(["info", "--format", "{{json .}}"], timeout=30, check=False)
    if info_result.returncode == 0 and info_result.stdout.strip():
        try:
            raw = json.loads(info_result.stdout)
            info = {
                "ncpu": raw.get("NCPU"),
                "mem_total": raw.get("MemTotal"),
                "os_type": raw.get("OSType"),
                "architecture": raw.get("Architecture"),
                "operating_system": raw.get("OperatingSystem"),
                "server_version": raw.get("ServerVersion"),
            }
        except ValueError:
            info = {}
    return {"server_version": version.stdout.strip(), **info}


def collect_metadata(image: str) -> dict:
    docker_info = docker_metadata()
    return {
        "generated_at": utc_now(),
        "git": git_info(),
        "image": container_image_env(image),
        "docker": docker_info,
        "host": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "hostname": platform.node(),
            "cpu_count": os.cpu_count(),
            "locust_version": package_version("locust"),
            "h2_version": package_version("h2"),
            "server_python_expected": "python3 in bench image",
        },
    }


def generate_nginx_config(scenario: str, bench_dir: Path, backend_name: str) -> Path:
    stem = "proxy-pooled" if scenario == "proxy_pooled" else scenario
    template = ROOT / "configs" / "compare" / f"{stem}.nginr.conf"
    try:
        text = template.read_text(encoding="utf-8")
    except OSError as exc:
        raise BenchError(f"нет шаблона конфигурации {template}: {exc}") from exc
    text = text.replace("listen 127.0.0.1:18081;", "listen 0.0.0.0:8080;")
    text = text.replace("127.0.0.1:19080", f"{backend_name}:19080")
    text = text.replace("127.0.0.1:19081", f"{backend_name}:19081")
    if "listen 0.0.0.0:8080;" not in text or "127.0.0.1:1908" in text:
        raise BenchError(f"не удалось адаптировать шаблон {template}")
    bench_dir.mkdir(parents=True, exist_ok=True)
    destination = bench_dir / f"{scenario}.nginr.conf"
    destination.write_text(text, encoding="utf-8")
    return destination


def container_ipv4(name: str) -> str:
    """IPv4 контейнера в его Docker-сети (nginr не принимает hostname в grpc_pass)."""
    result = docker(
        ["inspect", name, "--format",
         "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}"],
        timeout=20,
    )
    for token in result.stdout.split():
        try:
            address = ipaddress.ip_address(token)
        except ValueError:
            continue
        if address.version == 4:
            return str(address)
    raise BenchError(f"не найден IPv4 контейнера {name}: {result.stdout.strip()!r}")


def docker_env_args(env: dict[str, str]) -> list[str]:
    args: list[str] = []
    for key, value in env.items():
        args.extend(["-e", f"{key}={value}"])
    return args


def start_collector_container(
    image: str, name: str, network: str, host_port: int, scripts_dir: Path,
    cpuset: str | None,
) -> None:
    args = [
        "run", "-d", "--name", name, "--network", network,
        "-p", f"127.0.0.1:{host_port}:{COLLECTOR_PORT}",
    ]
    if cpuset:
        args.extend(["--cpuset-cpus", cpuset])
    args.extend([
        "--entrypoint", "python3",
        "-v", f"{scripts_dir}:/repo/scripts:ro",
        image, "/repo/scripts/bench_trace.py", "collector",
        "--listen", f"0.0.0.0:{COLLECTOR_PORT}",
    ])
    docker(args, timeout=60)


def start_backend_container(
    image: str, name: str, network: str, scripts_dir: Path, cpuset: str | None
) -> None:
    args = ["run", "-d", "--name", name, "--network", network]
    if cpuset:
        args.extend(["--cpuset-cpus", cpuset])
    www_dir = ROOT / "configs" / "compare" / "www"
    args.extend([
        "--entrypoint", "python3",
        "-e", "PYTHONPATH=/pylibs",
        "-v", f"{scripts_dir}:/repo/scripts:ro",
        "-v", f"{www_dir}:/repo/configs/compare/www:ro",
    ])
    args.extend(h2_mounts())
    args.extend([image, "/repo/scripts/compare_backends.py", "serve"])
    docker(args, timeout=60)


def stop_container(name: str, timeout: float = 30.0) -> None:
    with contextlib.suppress(BenchError):
        docker(["rm", "-f", name], timeout=timeout, check=False)


def run_locust(
    scenario: str,
    host: str,
    users: int,
    seconds: int,
    prefix: Path,
    log_path: Path,
    status_path: Path,
    timeout: float,
) -> dict:
    prefix.parent.mkdir(parents=True, exist_ok=True)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    host_env = os.environ.copy()
    host_env["NGINR_STATUS_PATH"] = str(status_path)
    command = [
        sys.executable, "-m", "locust", "-f", str(ROOT / "locust" / f"{scenario}.py"),
        "--headless", "-u", str(users), "-r", str(users), "-t", f"{seconds}s",
        "--host", host, "--csv", str(prefix), "--only-summary",
        "--stop-timeout", "10", "--exit-code-on-error", "0",
    ]
    with log_path.open("w", encoding="utf-8") as log_handle:
        try:
            completed = subprocess.run(
                command, cwd=str(ROOT), env=host_env, stdout=log_handle,
                stderr=subprocess.STDOUT, timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise BenchError(f"Locust не завершился за {timeout:.0f}с; лог {log_path}") from exc
    stats_path = Path(str(prefix) + "_stats.csv")
    if not stats_path.exists():
        tail = log_path.read_text(encoding="utf-8", errors="replace")[-2000:]
        raise BenchError(
            f"Locust не создал {stats_path} (код {completed.returncode}):\n{tail}"
        )
    stats = parse_locust_stats(stats_path)
    stats["status_codes"] = read_status_json(status_path)
    return stats


def fetch_metrics(host_port: int, token: str) -> dict:
    return http_json(
        f"http://127.0.0.1:{host_port}/metrics",
        timeout=5.0,
        headers={"Authorization": f"Bearer {token}"},
    )


def benchmark_main(args: argparse.Namespace) -> int:
    if args.seconds < 5:
        raise BenchError("--seconds должен быть >= 5")
    if args.warmup < 0 or args.drain < 0:
        raise BenchError("--warmup/--drain должны быть >= 0")
    if args.repeats < 1 or args.repeats > 50:
        raise BenchError("--repeats должен быть 1..50")
    if args.users < 1:
        raise BenchError("--users должен быть >= 1")
    if args.scenario not in SUPPORTED_SCENARIOS:
        raise BenchError(f"--scenario: допустимы {', '.join(SUPPORTED_SCENARIOS)}")
    if args.cpu_sample_interval <= 0 or args.quiet_poll <= 0:
        raise BenchError("интервалы CPU должны быть > 0")
    if args.quiet_window < 0 or args.quiet_max_wait < 0:
        raise BenchError("quiet window/max-wait должны быть >= 0")
    modes = expand_modes(args.modes, args.protocols)
    trace_overrides = parse_trace_overrides(args.trace_env)
    if args.cpuset and args.backend_cpuset and parse_cpu_list(args.cpuset) & parse_cpu_list(args.backend_cpuset):
        raise BenchError("--cpuset и --backend-cpuset пересекаются; дайте серверу отдельные CPU")
    out = Path(args.out).resolve()
    if out.exists() and any(out.iterdir()) and not args.overwrite:
        raise BenchError(f"каталог {out} не пуст; выберите новый --out или --overwrite")
    out.mkdir(parents=True, exist_ok=True)
    (out / "logs").mkdir(exist_ok=True)
    (out / "locust").mkdir(exist_ok=True)
    (out / "bench").mkdir(exist_ok=True)

    started_at = utc_now()
    meta = collect_metadata(args.image)
    # Locust обязателен до создания Docker-сети, чтобы не оставить мусор.
    locust_check = run_cmd([sys.executable, "-c", "import locust"], timeout=20, check=False)
    if locust_check.returncode != 0:
        raise BenchError("в текущем Python нет Locust (python -m locust); установите зависимости стенда")

    run_token = f"{int(time.time()):x}-{os.getpid():x}"
    network = f"nginr-tp-{run_token}"
    collector_name = f"{network}-collector"
    backend_name = f"{network}-backend"
    metrics_token = secrets.token_hex(16)
    collector_host_port = reserve_host_port()
    public_modes = [
        {
            "name": mode["name"], "base": mode["base"],
            "sample_percent": mode["sample_percent"], "tail": mode["tail"],
            "protocol": mode["protocol"], "enabled": mode["enabled"],
        }
        for mode in modes
    ]
    schedule = build_schedule([mode["name"] for mode in modes], args.repeats, args.seed)
    mode_by_name = {mode["name"]: mode for mode in modes}
    server_env_by_mode = {
        mode["name"]: redact_env(
            build_server_env(
                mode, "<collector-ip>", metrics_token, args.rust_log, trace_overrides
            )
        )
        for mode in modes
    }
    public_config = {
        "scenario": args.scenario,
        "image": args.image,
        "modes": public_modes,
        "protocols": parse_protocols(args.protocols),
        "repeats": args.repeats,
        "seed": args.seed,
        "seconds": args.seconds,
        "warmup_seconds": args.warmup,
        "drain_seconds": args.drain,
        "users": args.users,
        "rust_log": args.rust_log,
        "cpuset": args.cpuset,
        "backend_cpuset": args.backend_cpuset,
        "wait_quiet_cpu": args.wait_quiet_cpu,
        "quiet_threshold_pct": args.quiet_threshold,
        "quiet_window_seconds": args.quiet_window,
        "quiet_max_wait_seconds": args.quiet_max_wait,
        "cpu_sample_interval": args.cpu_sample_interval,
        "trace_env_overrides": trace_overrides,
        "schedule": schedule,
        "collector": {
            "kind": "local OTLP/HTTP JSON+protobuf",
            "endpoint_template": TRACE_ENDPOINT_TEMPLATE,
            "protocols_supported": list(LOCAL_COLLECTOR_PROTOCOLS),
            "grpc_supported": False,
        },
        "server_env_by_mode": server_env_by_mode,
        "note": "NGINR_METRICS_TOKEN is ephemeral and redacted in outputs",
    }
    summary: dict = {
        "schema": 1,
        "tool": "scripts/bench_trace.py",
        "task": "TRACE-PERF-01 phase1",
        "created_at": started_at,
        "finished_at": None,
        "metadata": meta,
        "config": public_config,
        "modes": public_modes,
        "runs": [],
        "aggregate": {},
        "comparisons": {},
        "limits": [
            "one Docker VM; --cpuset is inside the Linux VM and may not pin host cores on Windows",
            "host CPU is sampled and optionally awaited; a busy host can invalidate runs",
            "Host Locust is not isolated in a container/cgroup",
            "local collector supports OTLP/HTTP json and protobuf, not gRPC",
        ],
    }
    runs: list[dict] = []
    collector_url = f"http://127.0.0.1:{collector_host_port}"
    live_servers: list[str] = []
    infrastructure_started = False
    run_index = 0
    collector_ip: str | None = None
    try:
        docker(["network", "create", network], timeout=30)
        infrastructure_started = True
        start_collector_container(
            args.image, collector_name, network, collector_host_port, SCRIPTS,
            args.backend_cpuset,
        )
        wait_http_json(f"{collector_url}/stats", timeout=30)
        collector_ip = container_ipv4(collector_name)
        summary["config"]["server_env_by_mode"] = {
            mode["name"]: redact_env(
                build_server_env(
                    mode, collector_ip, metrics_token, args.rust_log, trace_overrides
                )
            )
            for mode in modes
        }
        if args.scenario in ("grpc", "proxy_pooled"):
            start_backend_container(
                args.image, backend_name, network, SCRIPTS, args.backend_cpuset
            )
            backend_port = 19081 if args.scenario == "grpc" else 19080
            if not wait_container_tcp(backend_name, backend_port, timeout=30):
                logs = docker_logs(backend_name)
                (out / "logs" / "backend-startup.log").write_text(logs, encoding="utf-8")
                raise BenchError(f"backend не слушает {backend_port}:\n{logs[-2000:]}")
            upstream_host = container_ipv4(backend_name)
        else:
            upstream_host = collector_ip  # не используется шаблоном http
        generate_nginx_config(args.scenario, out / "bench", upstream_host)
        for repeat_index, order in enumerate(schedule, start=1):
            for mode_name in order:
                run_index += 1
                mode = mode_by_name[mode_name]
                run_id = f"r{run_index:03d}-rep{repeat_index}-{mode_name}"
                server_name = f"{network}-srv-{run_index:03d}"
                app_port = reserve_host_port()
                metrics_port = reserve_host_port()
                env = build_server_env(
                    mode, collector_ip, metrics_token, args.rust_log, trace_overrides
                )
                run_started = utc_now()
                server_started = False
                print(
                    f"[{run_index}] repeat={repeat_index}/{args.repeats} "
                    f"mode={mode_name} scenario={args.scenario}",
                    flush=True,
                )
                record: dict = {
                    "run_id": run_id,
                    "run_index": run_index,
                    "repeat": repeat_index,
                    "mode": mode_name,
                    "mode_config": {
                        "sample_percent": mode["sample_percent"],
                        "tail": mode["tail"],
                        "protocol": mode["protocol"],
                        "enabled": mode["enabled"],
                    },
                    "scenario": args.scenario,
                    "started_at": run_started,
                    "finished_at": None,
                    "requested_seconds": args.seconds,
                    "warmup_seconds": args.warmup,
                    "drain_seconds": args.drain,
                    "users": args.users,
                    "env": redact_env(env),
                    "host_ports": {"app": app_port, "metrics": metrics_port},
                    "cpuset_requested": args.cpuset,
                    "backend_cpuset_requested": args.backend_cpuset,
                    "invalid_reasons": [],
                    "valid": False,
                }
                try:
                    server_args = [
                        "run", "-d", "--name", server_name, "--network", network,
                        "-p", f"127.0.0.1:{app_port}:{SERVER_PORT}",
                        "-p", f"127.0.0.1:{metrics_port}:{METRICS_PORT}",
                    ]
                    if args.cpuset:
                        server_args.extend(["--cpuset-cpus", args.cpuset])
                    server_args.extend(docker_env_args(env))
                    server_args.extend([
                        "-v", f"{ROOT / 'configs' / 'compare'}:/compare:ro",
                        "-v", f"{out / 'bench'}:/bench:ro",
                        "-w", "/compare", args.image, f"/bench/{args.scenario}.nginr.conf",
                    ])
                    docker(server_args, timeout=60)
                    server_started = True
                    live_servers.append(server_name)
                    if not wait_tcp("127.0.0.1", app_port, 40):
                        logs = docker_logs(server_name)
                        (out / "logs" / f"{run_id}-server-startup.log").write_text(logs, encoding="utf-8")
                        raise BenchError(f"nginr не открыл app-порт {app_port}:\n{logs[-2000:]}")
                    wait_http_json(
                        f"http://127.0.0.1:{metrics_port}/metrics", timeout=30,
                        headers={"Authorization": f"Bearer {metrics_token}"},
                    )
                    cgroup_start = read_cgroup_info(server_name)
                    record["cpuset_effective"] = cgroup_start.get("cpuset_effective")
                    record["cpuset_matches"] = cpuset_matches(
                        args.cpuset, cgroup_start.get("cpuset_effective")
                    )
                    record["cgroup_start_info"] = cgroup_start

                    if args.warmup > 0:
                        warm_prefix = out / "locust" / f"{run_id}-warmup"
                        warm_stats = run_locust(
                            args.scenario, f"http://127.0.0.1:{app_port}", args.users,
                            args.warmup, warm_prefix, out / "logs" / f"{run_id}-warmup.log",
                            out / "logs" / f"{run_id}-warmup-status.json",
                            timeout=args.warmup + 45,
                        )
                        record["warmup"] = warm_stats
                    else:
                        record["warmup"] = None

                    before_snapshot = fetch_metrics(metrics_port, metrics_token)
                    trace_before = extract_trace_metrics(before_snapshot)
                    write_json(out / "logs" / f"{run_id}-metrics-before.json", before_snapshot)
                    record["trace_before"] = trace_before

                    # Сбрасываем коллектор после warmup: receipt относится только к измеренному окну.
                    wait_http_json(
                        f"{collector_url}/-/reset", timeout=10, method="POST", body=b""
                    )
                    cgroup_before = read_cgroup_cpu(server_name)
                    record["cgroup_cpu_before"] = cgroup_before
                    if args.wait_quiet_cpu:
                        sampler = HostCpuSampler()
                        quiet = wait_for_quiet_cpu(
                            sampler.sample, threshold_pct=args.quiet_threshold,
                            window_seconds=args.quiet_window,
                            timeout_seconds=args.quiet_max_wait,
                            poll_seconds=args.quiet_poll,
                        )
                        record["host_cpu_wait"] = quiet
                        record["host_cpu_pre_pct"] = quiet.get("mean_pct")
                        record["host_cpu_pre_max_pct"] = quiet.get("max_pct")
                        pre_quiet = True
                    else:
                        pre_samples = sample_host_cpu_for(
                            1.0, args.cpu_sample_interval
                        )
                        pre_summary = summarize_cpu(pre_samples)
                        record["host_cpu_wait"] = {
                            **pre_summary,
                            "threshold_pct": args.quiet_threshold,
                            "skipped": True,
                            "satisfied": pre_summary.get("mean_pct") is not None
                            and pre_summary["mean_pct"] <= args.quiet_threshold,
                        }
                        record["host_cpu_pre_pct"] = pre_summary.get("mean_pct")
                        record["host_cpu_pre_max_pct"] = pre_summary.get("max_pct")
                        pre_quiet = bool(
                            pre_summary.get("mean_pct") is not None
                            and pre_summary["mean_pct"] <= args.quiet_threshold
                        )
                    record["host_quiet_ok"] = pre_quiet

                    measured_prefix = out / "locust" / f"{run_id}-measured"
                    monitor = CpuMonitor(args.cpu_sample_interval)
                    rss_monitor = RssMonitor(server_name, args.rss_sample_interval)
                    load_started = time.monotonic()
                    monitor.start()
                    rss_monitor.start()
                    try:
                        measured = run_locust(
                            args.scenario, f"http://127.0.0.1:{app_port}", args.users,
                            args.seconds, measured_prefix,
                            out / "logs" / f"{run_id}-measured.log",
                            out / "logs" / f"{run_id}-measured-status.json",
                            timeout=args.seconds + 45,
                        )
                    finally:
                        host_samples = monitor.stop()
                        rss_series = rss_monitor.stop()
                    record["rss_series"] = rss_series
                    record["rss_series_summary"] = summarize_rss_series(rss_series)
                    record["status_codes"] = measured.get("status_codes")
                    for key in ("requests", "failures", "error_rate", "rps", "p50_ms",
                                "p95_ms", "p99_ms", "average_ms"):
                        record[key] = measured.get(key)
                    record["locust_csv"] = measured.get("locust_csv")
                    if args.drain > 0:
                        time.sleep(args.drain)
                    load_window = time.monotonic() - load_started
                    record["load_window_seconds"] = load_window
                    host_summary = summarize_cpu(host_samples)
                    record["host_cpu_during"] = {**host_summary, "samples": host_samples}
                    record["host_cpu_mean_pct"] = host_summary.get("mean_pct")
                    record["host_cpu_max_pct"] = host_summary.get("max_pct")

                    cgroup_after = read_cgroup_cpu(server_name)
                    record["cgroup_cpu_after"] = cgroup_after
                    before_cpu = cgroup_before.get("usage_seconds")
                    after_cpu = cgroup_after.get("usage_seconds")
                    record["cgroup_cpu_available"] = before_cpu is not None and after_cpu is not None
                    record["cgroup_cpu_seconds"] = (
                        float(after_cpu) - float(before_cpu)
                        if record["cgroup_cpu_available"] else None
                    )
                    record["avg_cpu_cores"] = (
                        record["cgroup_cpu_seconds"] / load_window
                        if record["cgroup_cpu_seconds"] is not None and load_window > 0
                        else None
                    )
                    record["cpu_us_per_request"] = (
                        record["cgroup_cpu_seconds"] / record["requests"] * 1e6
                        if record["cgroup_cpu_seconds"] is not None
                        and record.get("requests")
                        else None
                    )
                    after_snapshot = fetch_metrics(metrics_port, metrics_token)
                    trace_after = extract_trace_metrics(after_snapshot)
                    write_json(out / "logs" / f"{run_id}-metrics-after.json", after_snapshot)
                    record["trace_after"] = trace_after
                    delta = trace_delta(trace_before, trace_after)
                    record["trace_delta"] = delta
                    record["trace_enabled_expected"] = bool(mode["enabled"])
                    record["trace_enabled_actual"] = bool(trace_after.get("enabled"))
                    record["trace_enqueued_traces"] = delta.get("enqueued_traces")
                    record["trace_exported_traces"] = delta.get("exported_traces")
                    record["trace_dropped_traces"] = delta.get("dropped_traces")
                    record["trace_failed_exports"] = delta.get("failed_exports")
                    record["trace_exported_spans"] = delta.get("exported_spans")
                    record["trace_dropped_spans"] = delta.get("dropped_spans")
                    record["trace_queued_traces"] = trace_after.get("queued_traces")
                    record["trace_queued_spans"] = trace_after.get("queued_spans")
                    record["trace_queue_high_water"] = trace_after.get("queue_high_water")
                    record["trace_batches"] = delta.get("batches")
                    record["trace_after_snapshot"] = trace_after

                    collector_stats = http_json(f"{collector_url}/stats", timeout=5.0)
                    record["collector"] = collector_stats
                    record["collector_posts"] = collector_stats.get("posts")
                    record["collector_accepted_posts"] = collector_stats.get("accepted_posts")
                    record["collector_spans"] = collector_stats.get("spans")
                    record["collector_traces"] = collector_stats.get("traces")
                    record["collector_bytes"] = collector_stats.get("accepted_bytes")
                    record["collector_request_bytes"] = collector_stats.get("request_bytes")
                    record["collector_errors"] = collector_stats.get("rejected_posts")

                    docker_stats, docker_stats_error = read_docker_stats(server_name)
                    record["docker_stats"] = docker_stats
                    if docker_stats_error:
                        record["docker_stats_error"] = docker_stats_error
                    record["docker_mem_usage_bytes"] = docker_stats.get("mem_usage_bytes")
                    process_status = read_process_status(server_name)
                    record["process_status"] = process_status
                    record["rss_bytes"] = process_status.get("vm_rss_bytes")
                    record["vm_hwm_bytes"] = process_status.get("vm_hwm_bytes")
                    record["threads_after_drain"] = process_status.get("threads")
                    cgroup_after_info = read_cgroup_info(server_name)
                    record["cgroup_after_info"] = cgroup_after_info
                    record["cgroup_memory_current_bytes"] = cgroup_after_info.get(
                        "memory_current_bytes"
                    )

                    if mode["enabled"]:
                        record["clean_exports"] = (
                            int(record["trace_dropped_traces"] or 0) == 0
                            and int(record["trace_failed_exports"] or 0) == 0
                            and int(record["collector_errors"] or 0) == 0
                        )
                    else:
                        record["clean_exports"] = (
                            int(record["collector_errors"] or 0) == 0
                        )
                    record["invalid_reasons"] = validity_reasons(record)
                    record["valid"] = not record["invalid_reasons"]
                    record["finished_at"] = utc_now()
                    if not args.wait_quiet_cpu and not pre_quiet:
                        print(
                            "  WARN: хост не был тихим до окна; прогон помечен valid=false "
                            "(см. host_cpu_pre_pct)",
                            flush=True,
                        )
                finally:
                    if server_started:
                        log_text = docker_logs(server_name)
                        (out / "logs" / f"{run_id}-server.log").write_text(
                            log_text, encoding="utf-8"
                        )
                        # После снятия метрик/статистики останавливаем nginr; -t 5 даёт
                        # trace::shutdown шанс слить очередь, не влияя на уже снятые цифры.
                        with contextlib.suppress(BenchError):
                            docker(["stop", "-t", "5", server_name], timeout=20, check=False)
                        stop_container(server_name)
                        if server_name in live_servers:
                            live_servers.remove(server_name)
                runs.append(record)
                summary["runs"] = runs
                summary["aggregate"] = aggregate_runs(runs)
                summary["comparisons"] = compute_comparisons(runs)
                write_outputs(out, summary, runs)
                print(
                    f"  rps={record.get('rps')} p95={record.get('p95_ms')}ms "
                    f"valid={record.get('valid')} clean={record.get('clean_exports')} "
                    f"spans={record.get('collector_spans')} "
                    f"reasons={','.join(record.get('invalid_reasons') or []) or '-'}",
                    flush=True,
                )
    finally:
        for name in list(live_servers):
            stop_container(name)
        if infrastructure_started:
            with contextlib.suppress(BenchError):
                collector_log = docker_logs(collector_name)
                (out / "logs" / "collector.log").write_text(collector_log, encoding="utf-8")
            if args.scenario in ("grpc", "proxy_pooled"):
                with contextlib.suppress(BenchError):
                    backend_log = docker_logs(backend_name)
                    (out / "logs" / "backend.log").write_text(backend_log, encoding="utf-8")
            stop_container(backend_name)
            stop_container(collector_name)
            with contextlib.suppress(BenchError):
                docker(["network", "rm", network], timeout=30, check=False)
        summary["runs"] = runs
        summary["aggregate"] = aggregate_runs(runs)
        summary["comparisons"] = compute_comparisons(runs)
        summary["finished_at"] = utc_now()
        write_outputs(out, summary, runs)
    print(f"готово: {out / 'summary.json'} ({len(runs)} прогонов)", flush=True)
    return 0


# ---------------------------------------------------------------------------
# CLI.


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bench_trace.py",
        description="TRACE-PERF-01: локальный A/B overhead трассировки nginr",
    )
    parser.add_argument("--image", default="nginr-bench:iter41", help="nginr bench image (entrypoint=nginr)")
    parser.add_argument("--scenario", choices=SUPPORTED_SCENARIOS, default="grpc")
    parser.add_argument("--modes", default=DEFAULT_MODES, help="disabled,errors1,off1 (можно errors5/off5/...); <N>=1..100")
    parser.add_argument("--protocols", default=DEFAULT_PROTOCOLS, help="json,protobuf (локальный OTLP/HTTP)")
    parser.add_argument("--repeats", type=int, default=1, help="повторов каждого режима (полный A/B: 5)")
    parser.add_argument("--seconds", type=int, default=30, help="измеренное окно Locust, с")
    parser.add_argument("--warmup", type=int, default=10, help="warmup перед окном, с")
    parser.add_argument("--drain", type=float, default=3.0, help="пауза после Locust до снятия метрик, с")
    parser.add_argument("--users", type=int, default=100)
    parser.add_argument("--seed", type=int, default=46245, help="seed детерминированного расписания")
    parser.add_argument("--rust-log", default="warn")
    parser.add_argument("--trace-env", action="append", default=[], metavar="KEY=VALUE",
                        help="доп. NGINR_TRACE_* без sample/tail/protocol/endpoint; можно повторять")
    parser.add_argument("--cpuset", default=None, help="docker --cpuset-cpus для nginr (например 4-7)")
    parser.add_argument("--backend-cpuset", default=None, help="docker --cpuset-cpus для backend/collector")
    parser.add_argument("--wait-quiet-cpu", action="store_true",
                        help="блокировать запуск до окна тихого хоста (иначе хост только измеряется)")
    parser.add_argument("--quiet-threshold", type=float, default=DEFAULT_QUIET_THRESHOLD, help="порог CPU хоста, %%")
    parser.add_argument("--quiet-window", type=float, default=DEFAULT_QUIET_WINDOW, help="длина тихого окна, с")
    parser.add_argument("--quiet-max-wait", type=float, default=DEFAULT_QUIET_MAX_WAIT, help="максимум ожидания, с")
    parser.add_argument("--quiet-poll", type=float, default=0.5)
    parser.add_argument("--cpu-sample-interval", type=float, default=0.5)
    parser.add_argument("--rss-sample-interval", type=float, default=30.0,
                        help="интервал ряда VmRSS во время окна, с")
    parser.add_argument("--out", default="tmp/trace-perf")
    parser.add_argument("--overwrite", action="store_true", help="разрешить непустой --out")
    return parser


def collector_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="bench_trace.py collector")
    parser.add_argument("--listen", default=f"0.0.0.0:{COLLECTOR_PORT}")
    return parser


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "collector":
        args = collector_parser().parse_args(argv[1:])
        host, _, port_text = args.listen.rpartition(":")
        if not host:
            host = "0.0.0.0"
        try:
            port = int(port_text)
        except ValueError:
            print(f"плохой --listen {args.listen!r}", file=sys.stderr)
            return 2
        run_local_collector(host, port)
        return 0
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return benchmark_main(args)
    except (BenchError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
