"""Фоны для сравнения и клиент потока и почты. Locust сюда не входит."""

import argparse
import asyncio
import contextlib
import csv
import http.client
import json
import math
import os
import socket
import ssl
import struct
import threading
import time
from pathlib import Path

import h2.config
import h2.connection
import h2.events

from cases import CASES, ORDER, config_stem

ROOT = Path(__file__).resolve().parents[1]
COMPARE = ROOT / "configs" / "compare"

# Порог O0: строка пригодна для вердикта, только если доля ошибок у обоих
# серверов не выше 0,1% (не 1%: это критерий приёмки стенда из плана O0).
# При 10 000 запросах допускается не более 10 ошибок, при 100 000 — 100.
MAX_VALID_ERROR_RATE = 0.001
MAX_VALID_ERROR_RATE_LABEL = "0,1%"

# O0: нагрузка считается выдержанной, только если завершённые запросы
# покрывают не менее 90% заданного окна, а в последней пятой части окна
# ещё был хотя бы один прирост Total Request Count.
MIN_ACTIVE_FRACTION = 0.9
TAIL_IDLE_FRACTION = 0.2


def show(status, body):
    if not isinstance(status, int):
        return str(status)
    text = body[:200].decode("utf-8", "replace")
    text = text.replace("\\", "\\\\").replace("\r", "\\r").replace("\n", "\\n")
    return f"{status} {text}"


def http_exchange(port, case):
    try:
        if case.get("tls"):
            context = ssl.create_default_context(
                cafile=str(COMPARE / "pki" / "cert.pem")
            )
            # Контекст — create_default_context с тестовым CA, имя localhost совпадает с CN.
            conn = http.client.HTTPSConnection(  # nosemgrep: python.lang.security.audit.httpsconnection-detected.httpsconnection-detected
                "localhost", port, context=context, timeout=8
            )
        else:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
        headers = dict(case.get("headers") or {})
        conn.request(
            case["method"],
            case["path"],
            body=case.get("request_body"),
            headers=headers,
        )
        response = conn.getresponse()
        data = response.read()
        status = response.status
        conn.close()
        return status, data
    except (OSError, http.client.HTTPException, ssl.SSLError) as err:
        return f"обрыв {type(err).__name__}", b""


def tcp_exchange(port, case, host="127.0.0.1"):
    try:
        sock = socket.create_connection((host, port), 5)
        sock.settimeout(5)
        if case["kind"] == "smtp":
            data = read_line(sock)
            sock.close()
            ok = data == case["greeting"]
            return ok, data
        sock.sendall(case["payload"])
        got = recv_exact(sock, len(case["payload"]))
        sock.close()
        return got == case["payload"], got
    except OSError as err:
        return False, f"обрыв {type(err).__name__}".encode()


def read_line(sock, limit=512):
    """Прочитать строку до \\n, не делая recv(1) на каждый байт."""
    data = b""
    while b"\n" not in data and len(data) < limit:
        chunk = sock.recv(min(4096, limit - len(data)))
        if not chunk:
            break
        data += chunk
    newline = data.find(b"\n")
    if newline != -1:
        return data[: newline + 1]
    return data[:limit]


def recv_exact(sock, size):
    chunks = []
    remaining = size
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def abortive_close(sock):
    """Закрыть клиентский сокет RST, не оставляя TIME_WAIT на bench-хосте.

    Нужно для mail, где каждый замер — новое SMTP-соединение: обычный close
    после FIN исчерпывает эфемерные порты Windows задолго до конца окна
    (в iter9 оба сервера получили ~26.8k успешных greeting и затем лавину
    ошибок connect). Greeting уже прочитан и проверен до закрытия.
    """
    try:
        linger = (
            struct.pack("hh", 1, 0) if os.name == "nt" else struct.pack("ii", 1, 0)
        )
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger)
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass


def probe_result(name, nginx_port, nginr_port, nginx_host="127.0.0.1", nginr_host="127.0.0.1"):
    case = CASES[name]
    if case["kind"] == "http":
        left = http_exchange(nginx_port, case)
        right = http_exchange(nginr_port, case)
        match = left == right
        request = f"{case['method']} {case['path']}"
        return {
            "match": match,
            "request": request,
            "nginx_sample": show(*left),
            "nginr_sample": show(*right),
        }
    _left_ok, left = tcp_exchange(nginx_port, case, nginx_host)
    _right_ok, right = tcp_exchange(nginr_port, case, nginr_host)
    return {
        "match": left == right,
        "request": case["request"],
        "nginx_sample": left.decode("utf-8", "replace"),
        "nginr_sample": right.decode("utf-8", "replace"),
    }


def percentile(values, percent):
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(1, math.ceil(percent / 100 * len(ordered)))
    return float(ordered[rank - 1])


LOAD_CONNECT_TIMEOUT = 5.0
LOAD_IO_TIMEOUT = 5.0


def _load_result(latencies, errors, label, elapsed):
    total = len(latencies)
    statuses = {label: total - errors}
    if errors:
        statuses["ошибка"] = errors
    return {
        "rps": total / elapsed,
        "median_ms": percentile(latencies, 50),
        "p95_ms": percentile(latencies, 95),
        "errors": errors,
        "total": total,
        "statuses": statuses,
    }


async def _stream_load_async(port, payload, seconds, users, host="127.0.0.1"):
    """Persistent TCP echo на пользователя: 1 соединение, много обменов.

    Раньше load_tcp открывал новое TCP-соединение на каждый байт и закрывал
    его активным FIN. На Windows это оставляло десятки тысяч сокетов в
    TIME_WAIT за минуту и после ~26.8k соединений оба сервера (включая nginx)
    получали лавину ошибок connect. Теперь stream меряет пропускную
    способность установленного TCP-туннеля без churn эфемерных портов.
    """
    loop = asyncio.get_running_loop()
    stop_at = loop.time() + seconds
    latencies = []
    errors = 0

    async def worker():
        nonlocal errors
        reader = None
        writer = None

        async def close_connection():
            nonlocal reader, writer
            if writer is not None:
                writer.close()
                with contextlib.suppress(OSError, ConnectionError):
                    await writer.wait_closed()
            reader = None
            writer = None

        try:
            while loop.time() < stop_at:
                if writer is None:
                    started = time.perf_counter()
                    try:
                        reader, writer = await asyncio.wait_for(
                            asyncio.open_connection(host, port),
                            timeout=LOAD_CONNECT_TIMEOUT,
                        )
                    except (asyncio.TimeoutError, OSError, ConnectionError):
                        errors += 1
                        latencies.append((time.perf_counter() - started) * 1000.0)
                        await asyncio.sleep(0.005)
                        continue
                started = time.perf_counter()
                try:
                    writer.write(payload)
                    await asyncio.wait_for(writer.drain(), timeout=LOAD_IO_TIMEOUT)
                    got = await asyncio.wait_for(
                        reader.readexactly(len(payload)), timeout=LOAD_IO_TIMEOUT
                    )
                    latencies.append((time.perf_counter() - started) * 1000.0)
                    if got != payload:
                        errors += 1
                        await close_connection()
                except (
                    asyncio.TimeoutError,
                    OSError,
                    ConnectionError,
                    asyncio.IncompleteReadError,
                ):
                    errors += 1
                    latencies.append((time.perf_counter() - started) * 1000.0)
                    await close_connection()
                    await asyncio.sleep(0.001)
        finally:
            await close_connection()

    started = time.perf_counter()
    await asyncio.gather(*(worker() for _ in range(users)))
    elapsed = max(time.perf_counter() - started, 0.001)
    return latencies, errors, elapsed


def load_tcp(name, port, seconds, users, host="127.0.0.1"):
    case = CASES[name]
    if case["kind"] == "tcp":
        latencies, errors, elapsed = asyncio.run(
            _stream_load_async(port, case["payload"], seconds, users, host)
        )
        return _load_result(latencies, errors, "байт", elapsed)
    if case["kind"] != "smtp":
        raise ValueError(f"неизвестный kind {case['kind']}")

    latencies = []
    errors = 0
    lock = threading.Lock()
    stop_at = time.perf_counter() + seconds

    def smtp_worker():
        nonlocal errors
        while time.perf_counter() < stop_at:
            started = time.perf_counter()
            sock = None
            ok = False
            try:
                sock = socket.create_connection((host, port), LOAD_CONNECT_TIMEOUT)
                sock.settimeout(LOAD_IO_TIMEOUT)
                data = read_line(sock)
                ok = data == case["greeting"]
            except OSError:
                ok = False
            elapsed = (time.perf_counter() - started) * 1000.0
            if sock is not None:
                abortive_close(sock)
            with lock:
                latencies.append(elapsed)
                if not ok:
                    errors += 1

    threads = [
        threading.Thread(target=smtp_worker, daemon=True) for _ in range(users)
    ]
    started = time.perf_counter()
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    elapsed = max(time.perf_counter() - started, 0.001)
    return _load_result(latencies, errors, "220", elapsed)


def read_history(path):
    """Точки (Timestamp, Total Request Count) строк Aggregated из history."""
    points = []
    with open(path, newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            if row.get("Name") != "Aggregated":
                continue
            try:
                ts = float(row["Timestamp"])
                total = float(row["Total Request Count"])
            except (KeyError, TypeError, ValueError):
                continue
            points.append((ts, total))
    points.sort(key=lambda item: item[0])
    return points


def history_activity(path, window_seconds=None):
    """Активность завершённых запросов по _stats_history.csv или None.

    active_seconds — от первой строки истории до последнего прироста
    Total Request Count (не больше окна). increase_span_seconds — между
    первым и последним приростом, справочно. Нет файла/Aggregated — None.
    """
    try:
        points = read_history(path)
    except OSError:
        return None
    if not points:
        return None
    start = points[0][0]
    high = points[0][1]
    first_increase = None
    last_increase = None
    for ts, count in points[1:]:
        if count > high:
            if first_increase is None:
                first_increase = ts
            last_increase = ts
            high = count
    active = None if last_increase is None else max(0.0, last_increase - start)
    if active is not None and window_seconds is not None:
        active = min(active, float(window_seconds))
    span = None
    if first_increase is not None and last_increase is not None:
        span = max(0.0, last_increase - first_increase)
    return {
        "start": start,
        "first_increase": first_increase,
        "last_increase": last_increase,
        "active_seconds": active,
        "increase_span_seconds": span,
    }


def annotate_activity(side, seconds, history_path=None):
    """Дополнить side полями window/active/observed/stalled (Locust-строка).

    Если есть история, активность и простой в хвосте окна считаются по ней.
    Без истории — запасной вариант observed = total / rps: Locust считает RPS
    только до последнего завершённого запроса, поэтому при зависании это
    время фактической активности, а не всё окно. Без seconds поля не
    добавляются (старые строки читаются как раньше).
    """
    if seconds is None:
        return side
    window = float(seconds)
    if window <= 0:
        return side
    side["window_seconds"] = window
    total = int(side.get("total") or 0)
    rps = float(side.get("rps") or 0.0)
    observed = None
    if rps > 0 and total > 0:
        observed = total / rps
        side["observed_seconds"] = observed
    history = history_activity(history_path, window) if history_path else None
    if history is not None:
        active = history["active_seconds"]
        if active is None:
            active = 0.0
        active = float(active)
        side["active_seconds"] = active
        tail_start = history["start"] + window * (1.0 - TAIL_IDLE_FRACTION)
        last = history["last_increase"]
        stalled = last is None or last < tail_start
        if active < window * MIN_ACTIVE_FRACTION:
            stalled = True
    elif observed is not None:
        active = min(window, observed)
        side["active_seconds"] = active
        stalled = active < window * MIN_ACTIVE_FRACTION
    else:
        side["active_seconds"] = 0.0
        stalled = True
    side["stalled"] = bool(stalled)
    return side


def locust_stats(path, seconds=None, history=None):
    with open(path, newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    chosen = next((row for row in rows if row.get("Name") == "Aggregated"), None)
    if chosen is None:
        chosen = rows[-1]
    total = int(float(chosen["Request Count"]))
    failures = int(float(chosen["Failure Count"]))
    result = {
        "rps": float(chosen["Requests/s"]),
        "median_ms": float(chosen["Median Response Time"]),
        "p95_ms": float(chosen["95%"]),
        "errors": failures,
        "total": total,
    }
    if result["rps"] > 0 and total > 0:
        # Locust считает Requests/s как total / (last_request_ts - start):
        # это фактическое время, за которое завершились запросы.
        result["observed_seconds"] = total / result["rps"]
    if seconds is not None:
        annotate_activity(result, seconds, history)
    return result


def read_status(path):
    file = Path(path)
    if not file.exists():
        return {}
    return json.loads(file.read_text(encoding="utf-8"))


def empty_side():
    return {
        "rps": 0.0,
        "median_ms": 0.0,
        "p95_ms": 0.0,
        "errors": 0,
        "total": 0,
        "statuses": {},
    }


def set_nodelay(conn):
    """Убирает задержку Nagle/delayed-ACK на коротком обмене с апстримом."""
    try:
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass


# Стендовые апстримы должны быть доступны контейнерам через интерфейс
# Docker-хоста. Для изоляции можно задать NGINR_BACKEND_HOST=127.0.0.1
# (например, при локальных запусках без контейнеров).
BACKEND_HOST = os.environ.get("NGINR_BACKEND_HOST", "0.0.0.0")
# Backlog listen-очереди asyncio-серверов (раньше HTTP был 5/1024, а
# самописные accept — 1024). Это не заменяет немедленный accept event loop.
BACKEND_BACKLOG = 4096
BACKEND_IO_LIMIT = 65536

# Один write на заголовки и тело: меньше syscalls/пакетов на горячем пути.
PROXY_RESPONSE = (
    b"HTTP/1.1 200 OK\r\n"
    b"Content-Type: text/plain\r\n"
    b"Content-Length: 7\r\n"
    b"\r\n"
    b"proxied"
)
SCGI_RESPONSE = (
    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
    b"Content-Length: 4\r\nConnection: close\r\n\r\npong"
)


def parse_http_head(head):
    """Разобрать HTTP/1.x заголовки для стендового proxy-апстрима."""
    lines = head.split(b"\r\n")
    if not lines or not lines[0]:
        raise ValueError("пустой HTTP-запрос")
    request = lines[0].split()
    if len(request) != 3:
        raise ValueError("не разобрана строка запроса")
    method, target, version = request
    headers = {}
    for line in lines[1:]:
        if not line or b":" not in line:
            continue
        name, value = line.split(b":", 1)
        headers[name.strip().lower()] = value.strip().lower()
    return method, target, version, headers


async def _close_writer(writer):
    try:
        writer.close()
    except Exception:
        pass
    with contextlib.suppress(OSError, ConnectionError):
        await writer.wait_closed()


async def _handle_http(reader, writer):
    """Асинхронный HTTP/1.1 keep-alive апстрим для proxy/прокси-пула."""
    set_nodelay(writer.get_extra_info("socket"))
    try:
        while True:
            head = await reader.readuntil(b"\r\n\r\n")
            _method, _target, version, headers = parse_http_head(head)
            length = int(headers.get(b"content-length", b"0") or b"0")
            if length > 0:
                await reader.readexactly(length)
            connection = headers.get(b"connection", b"")
            chunked = headers.get(b"transfer-encoding", b"") == b"chunked"
            close = (
                connection == b"close"
                or chunked
                or (version == b"HTTP/1.0" and connection != b"keep-alive")
            )
            writer.write(PROXY_RESPONSE)
            await writer.drain()
            if close:
                break
    except (
        asyncio.IncompleteReadError,
        asyncio.LimitOverrunError,
        asyncio.TimeoutError,
        ConnectionError,
        OSError,
        ValueError,
    ):
        pass
    finally:
        await _close_writer(writer)


async def _handle_scgi(reader, writer):
    """SCGI-апстрим (apps): один запрос на соединение, ответ pong."""
    set_nodelay(writer.get_extra_info("socket"))
    try:
        prefix = await asyncio.wait_for(reader.readuntil(b":"), timeout=30)
        if len(prefix) > 21:
            return
        length = int(prefix[:-1])
        if length < 0:
            return
        await asyncio.wait_for(reader.readexactly(length + 1), timeout=30)
        writer.write(SCGI_RESPONSE)
        await writer.drain()
    except (
        asyncio.IncompleteReadError,
        asyncio.LimitOverrunError,
        asyncio.TimeoutError,
        ValueError,
        ConnectionError,
        OSError,
    ):
        pass
    finally:
        await _close_writer(writer)


async def _handle_echo(reader, writer):
    """TCP echo для stream: эхо каждого chunk, соединение живёт до EOF."""
    set_nodelay(writer.get_extra_info("socket"))
    try:
        while True:
            data = await reader.read(BACKEND_IO_LIMIT)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionError, OSError):
        pass
    finally:
        await _close_writer(writer)


def grpc_reply(h2c, stream_id, replied):
    if stream_id in replied:
        return
    replied.add(stream_id)
    h2c.send_headers(
        stream_id,
        [
            (":status", "200"),
            ("content-type", "application/grpc"),
            ("grpc-status", "0"),
        ],
    )
    h2c.send_data(stream_id, b"grpc-ok", end_stream=True)


async def _handle_grpc(reader, writer):
    """Асинхронный HTTP/2 gRPC-апстрим: h2 state machine на соединение."""
    set_nodelay(writer.get_extra_info("socket"))
    config = h2.config.H2Configuration(client_side=False, header_encoding="utf-8")
    h2c = h2.connection.H2Connection(config=config)
    h2c.initiate_connection()
    replied = set()
    try:
        writer.write(h2c.data_to_send())
        await writer.drain()
        while True:
            data = await reader.read(BACKEND_IO_LIMIT)
            if not data:
                break
            events = h2c.receive_data(data)
            for event in events:
                if isinstance(event, h2.events.RequestReceived):
                    if getattr(event, "stream_ended", False):
                        grpc_reply(h2c, event.stream_id, replied)
                elif isinstance(event, h2.events.DataReceived):
                    h2c.acknowledge_received_data(
                        event.flow_controlled_length, event.stream_id
                    )
                elif isinstance(event, h2.events.StreamEnded):
                    grpc_reply(h2c, event.stream_id, replied)
            out = h2c.data_to_send()
            if out:
                writer.write(out)
                await writer.drain()
    except (ConnectionError, OSError, h2.exceptions.H2Error):
        pass
    finally:
        await _close_writer(writer)


async def start_backend_servers(host, ports=None, backlog=BACKEND_BACKLOG):
    """Поднять все четыре стендовых апстрима в одном asyncio event loop."""
    if ports is None:
        ports = (19080, 19081, 19082, 19083)
    proxy_port, grpc_port, scgi_port, echo_port = ports
    servers = [
        await asyncio.start_server(
            _handle_http,
            host,
            proxy_port,
            backlog=backlog,
            limit=BACKEND_IO_LIMIT,
            reuse_address=True,
        ),
        await asyncio.start_server(
            _handle_grpc,
            host,
            grpc_port,
            backlog=backlog,
            limit=BACKEND_IO_LIMIT,
            reuse_address=True,
        ),
        await asyncio.start_server(
            _handle_scgi,
            host,
            scgi_port,
            backlog=backlog,
            limit=BACKEND_IO_LIMIT,
            reuse_address=True,
        ),
        await asyncio.start_server(
            _handle_echo,
            host,
            echo_port,
            backlog=backlog,
            limit=BACKEND_IO_LIMIT,
            reuse_address=True,
        ),
    ]
    return servers


async def _serve_backends():
    servers = await start_backend_servers(BACKEND_HOST)
    try:
        await asyncio.Event().wait()
    finally:
        for server in servers:
            server.close()
        for server in servers:
            await server.wait_closed()


def command_serve(_args):
    try:
        asyncio.run(_serve_backends())
    except KeyboardInterrupt:
        pass


def command_probe(args):
    result = probe_result(args.scenario, args.nginx_port, args.nginr_port)
    payload = result
    if args.row:
        payload = {
            "scenario": args.scenario,
            "request": result["request"],
            "match": result["match"],
            "nginx_sample": result["nginx_sample"],
            "nginr_sample": result["nginr_sample"],
            "nginx": empty_side(),
            "nginr": empty_side(),
            "loaded": False,
            "skipped": None,
        }
    Path(args.out).write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    print(args.scenario, "MATCH" if result["match"] else "DIFF", result["request"])
    if not result["match"]:
        print("nginx", result["nginx_sample"])
        print("nginr", result["nginr_sample"])


def command_load(args):
    nginx_host = getattr(args, "nginx_host", "127.0.0.1")
    nginr_host = getattr(args, "nginr_host", "127.0.0.1")
    probe = probe_result(
        args.scenario,
        args.nginx_port,
        args.nginr_port,
        nginx_host=nginx_host,
        nginr_host=nginr_host,
    )
    nginx = load_tcp(
        args.scenario, args.nginx_port, args.seconds, args.users, host=nginx_host
    )
    nginr = load_tcp(
        args.scenario, args.nginr_port, args.seconds, args.users, host=nginr_host
    )
    row = {
        "scenario": args.scenario,
        "request": probe["request"],
        "match": probe["match"],
        "nginx_sample": probe["nginx_sample"],
        "nginr_sample": probe["nginr_sample"],
        "nginx": nginx,
        "nginr": nginr,
        "loaded": True,
        "skipped": None,
    }
    Path(args.out).write_text(json.dumps(row, ensure_ascii=False), encoding="utf-8")


def command_row(args):
    probe = json.loads(Path(args.probe).read_text(encoding="utf-8"))
    seconds = getattr(args, "seconds", None)
    nginx = locust_stats(
        args.nginx_csv, seconds, getattr(args, "nginx_history", None)
    )
    nginr = locust_stats(
        args.nginr_csv, seconds, getattr(args, "nginr_history", None)
    )
    nginx["statuses"] = read_status(args.nginx_status)
    nginr["statuses"] = read_status(args.nginr_status)
    row = {
        "scenario": args.scenario,
        "request": probe["request"],
        "match": probe["match"],
        "nginx_sample": probe["nginx_sample"],
        "nginr_sample": probe["nginr_sample"],
        "nginx": nginx,
        "nginr": nginr,
        "loaded": True,
        "skipped": None,
    }
    if seconds is not None:
        row["seconds"] = seconds
    row["stalled"] = bool(nginx.get("stalled") or nginr.get("stalled"))
    Path(args.out).write_text(json.dumps(row, ensure_ascii=False), encoding="utf-8")


def command_check(_args):
    for name in ORDER:
        stem = config_stem(name)
        left_path = COMPARE / f"{stem}.nginx.conf"
        right_path = COMPARE / f"{stem}.nginr.conf"
        if not left_path.is_file() or not right_path.is_file():
            raise SystemExit(
                f"{name}: нет пары конфигов {left_path.name} / {right_path.name}"
            )
        left = left_path.read_text(encoding="utf-8")
        right = right_path.read_text(encoding="utf-8")
        folded_left = left.replace("127.0.0.1:18080", "PORT")
        folded_right = right.replace("127.0.0.1:18081", "PORT")
        if folded_left != folded_right:
            raise SystemExit(f"{name}: файлы отличаются не только портом")
        if "127.0.0.1" not in left or "127.0.0.1" not in right:
            raise SystemExit(f"{name}: адрес не 127.0.0.1")


def command_modules(args):
    text = Path(args.vfile).read_text(encoding="utf-8", errors="replace").lower()
    missing = [
        label
        for label, token in (
            ("image filter", "image_filter"),
            ("xslt", "xslt"),
            ("geoip", "geoip"),
            ("otel", "otel"),
        )
        if token not in text
    ]
    skip = {}
    if "--with-mail" not in text:
        skip["mail"] = "mail"
    if "--with-stream" not in text:
        skip["stream"] = "stream"
    print(json.dumps({"missing": missing, "skip": skip}, ensure_ascii=False))


def command_skip(args):
    row = {
        "scenario": args.scenario,
        "request": "—",
        "match": True,
        "nginx_sample": "",
        "nginr_sample": "",
        "nginx": empty_side(),
        "nginr": empty_side(),
        "loaded": False,
        "skipped": args.module,
    }
    Path(args.out).write_text(json.dumps(row, ensure_ascii=False), encoding="utf-8")


def normalize_scenarios(values=None, order=None):
    """Проверяет имена сценариев и возвращает их в каноническом порядке ORDER.

    values может быть None (все сценарии), строкой "proxy,grpc" или списком
    строк (в том числе с запятыми/пробелами). Неизвестное имя или пустой
    выбор — ValueError. Дубликаты схлопываются, регистр не важен.
    """
    expected = list(ORDER if order is None else order)
    if values is None:
        return expected
    if isinstance(values, str):
        values = [values]
    lookup = {str(name).lower(): name for name in expected}
    chosen = set()
    for raw in values:
        for part in str(raw).split(","):
            name = part.strip().lower()
            if not name:
                continue
            if name not in lookup:
                raise ValueError(
                    f"неизвестный сценарий '{part.strip()}'; допустимы: "
                    + ", ".join(expected)
                )
            chosen.add(lookup[name])
    if not chosen:
        raise ValueError(
            "не выбран ни один сценарий; допустимы: " + ", ".join(expected)
        )
    return [name for name in expected if name in chosen]


def load_rows(directory, scenarios=None):
    """Читает <scenario>.json для выбранных сценариев; отсутствующие — пропуск.

    Файлы сценариев вне выбора игнорируются (в общей папке прогона могут
    остаться строки прошлого полного запуска). Порядок строк — как в ORDER.
    """
    rows = []
    for name in normalize_scenarios(scenarios):
        path = Path(directory) / f"{name}.json"
        if path.exists():
            rows.append(json.loads(path.read_text(encoding="utf-8")))
    return rows


def command_docs(args):
    note = Path(args.note).read_text(encoding="utf-8")
    try:
        rows = load_rows(args.dir, getattr(args, "scenarios", None))
    except ValueError as err:
        raise SystemExit(str(err))
    fixes = collect_fixes(rows)
    write_report(Path(args.report), rows, note, args.users, args.seconds)
    write_fixes(Path(args.fixes), fixes)
    if fixes:
        raise SystemExit(1)


def fmt_num(value):
    return f"{value:.1f}"


def fmt_share(side):
    total = side["total"]
    if total <= 0:
        return "0"
    return f"{100.0 * side['errors'] / total:.2f}%"


def fmt_codes(side):
    statuses = side.get("statuses") or {}
    if not statuses:
        return "—"
    parts = [f"{code} {count}" for code, count in sorted(statuses.items())]
    return ", ".join(parts)


def nginr_worse_by_errors(row):
    """True, если доля ошибок nginr больше доли nginx.

    При равной доле ошибок строка тоже попадает в исправления, когда эта
    доля выше порога 0,1% (оба сервера невалидны и nginr не лучше). Равные
    нулевые или допустимые (<= 0,1%) доли ошибок регрессией не считаются.
    Сравниваются доли, а не абсолютные счётчики: total у сторон разный.
    """
    nginx_rate = error_rate(row["nginx"])
    nginr_rate = error_rate(row["nginr"])
    if nginr_rate > nginx_rate:
        return True
    return nginr_rate == nginx_rate and nginr_rate > MAX_VALID_ERROR_RATE


def fmt_errors(side):
    return (
        f"ошибок {side['errors']} из {side['total']} ({fmt_share(side)}), "
        f"goodput {fmt_num(goodput(side))} запр/с"
    )


def fmt_window(value):
    return f"{float(value):g}"


def _stalled_message(active, window):
    if window is not None and active is not None:
        return (
            "нагрузка не выдержана: запросы перестали завершаться примерно через "
            f"{float(active):.1f} с из {fmt_window(window)}"
        )
    return "нагрузка не выдержана: запросы перестали завершаться раньше конца окна"


def side_activity_reason(side):
    """Причина неполного окна по полям одной стороны или None.

    Старые строки без active_seconds/window_seconds/stalled причиной не
    считаются. Если поля есть, короткое окно (<90%) тоже даёт причину даже
    без явного stalled.
    """
    window = side.get("window_seconds")
    active = side.get("active_seconds")
    if active is None:
        active = side.get("observed_seconds")
    stalled = bool(side.get("stalled"))
    if not stalled and window is not None and active is not None:
        stalled = float(active) < float(window) * MIN_ACTIVE_FRACTION
    if not stalled:
        return None
    return _stalled_message(active, window)


def activity_reason(row, name):
    """Причина неполного окна для row[name] с учётом row['seconds']."""
    side = row[name]
    if side.get("window_seconds") is None and row.get("seconds") is not None:
        merged = dict(side)
        merged["window_seconds"] = float(row["seconds"])
        return side_activity_reason(merged)
    return side_activity_reason(side)


def fmt_activity(row, name):
    """Ячейка отчёта «активность»: сколько секунд окна завершались запросы."""
    side = row[name]
    window = side.get("window_seconds", row.get("seconds"))
    active = side.get("active_seconds")
    if active is None:
        active = side.get("observed_seconds")
    if window is None or active is None:
        return "—"
    text = f"{float(active):.1f} из {fmt_window(window)}"
    if activity_reason(row, name):
        text += " (неполное)"
    return text


def collect_fixes(rows):
    """Строки, которые должны попасть в locust-fixes.md.

    - расхождение выборочного probe (match=false) — всегда;
    - загруженная строка, где nginr хуже по доле ошибок;
    - загруженная строка, где nginr не выдержал окно (stalled/короткое окно),
      даже если ошибок 0;
    - пропущенные по модулю и незагруженные строки — нет;
    - более низкая скорость при одинаковом качестве ответа — нет.
    """
    fixes = []
    for row in rows:
        if row.get("skipped"):
            continue
        if not row.get("match", True):
            fixes.append(
                {
                    "scenario": row["scenario"],
                    "request": row["request"],
                    "nginx_sample": row["nginx_sample"],
                    "nginr_sample": row["nginr_sample"],
                }
            )
            continue
        if not row.get("loaded"):
            continue
        nginr_stalled = activity_reason(row, "nginr")
        if nginr_worse_by_errors(row) or nginr_stalled:
            nginx_sample = fmt_errors(row["nginx"])
            nginr_sample = fmt_errors(row["nginr"])
            nginx_stalled = activity_reason(row, "nginx")
            if nginx_stalled:
                nginx_sample += "; " + nginx_stalled
            if nginr_stalled:
                nginr_sample += "; " + nginr_stalled
            fixes.append(
                {
                    "scenario": row["scenario"],
                    "request": row["request"] + " под нагрузкой",
                    "nginx_sample": nginx_sample,
                    "nginr_sample": nginr_sample,
                }
            )
    return fixes


def error_rate(side):
    """Доля ошибочных запросов в side (0..1). Нет запросов — 0."""
    total = int(side.get("total") or 0)
    errors = int(side.get("errors") or 0)
    if total <= 0:
        return 0.0
    return errors / total


def goodput(side):
    """Оценка успешных запросов в секунду: rps * (total - errors) / total."""
    total = int(side.get("total") or 0)
    if total <= 0:
        return 0.0
    rps = float(side.get("rps") or 0.0)
    errors = int(side.get("errors") or 0)
    return max(0.0, rps * (total - errors) / total)


def invalid_reasons(row):
    """Почему строку нельзя использовать для вердикта (пусто — можно)."""
    reasons = []
    if not row.get("match", True):
        reasons.append("образцы ответов различаются")
    bad = []
    if error_rate(row["nginx"]) > MAX_VALID_ERROR_RATE:
        bad.append("nginx")
    if error_rate(row["nginr"]) > MAX_VALID_ERROR_RATE:
        bad.append("nginr")
    if bad:
        reasons.append(
            f"ошибки выше {MAX_VALID_ERROR_RATE_LABEL} у " + ", ".join(bad)
        )
    for name in ("nginx", "nginr"):
        stall = activity_reason(row, name)
        if stall:
            reasons.append(f"{stall} ({name})")
    return reasons


def verdict(row):
    """Вердикт по goodput; ошибки и неполное окно нагрузки не сравниваются."""
    if row.get("skipped") or not row.get("loaded"):
        return "—"
    nginx = row["nginx"]
    nginr = row["nginr"]
    reasons = invalid_reasons(row)
    if reasons:
        return "невалидно: " + "; ".join(reasons)
    if int(nginx.get("total") or 0) <= 0 or int(nginr.get("total") or 0) <= 0:
        return "нет данных"
    nginx_rate = error_rate(nginx)
    nginr_rate = error_rate(nginr)
    nginx_goodput = round(goodput(nginx), 1)
    nginr_goodput = round(goodput(nginr), 1)
    if nginx_goodput > nginr_goodput:
        winner = "nginx"
    elif nginr_goodput > nginx_goodput:
        winner = "nginr"
    else:
        winner = "одинаково"
    if nginx_rate != nginr_rate:
        worse = "nginr" if nginr_rate > nginx_rate else "nginx"
        return f"{winner} (goodput; ошибок больше у {worse})"
    return winner


def faster(row):
    """Старое имя для совместимости: теперь это verdict() по goodput."""
    return verdict(row)


def write_report(path, rows, note, users, seconds):
    lines = [
        "# Сравнение nginr и nginx",
        "",
        f"Дата: 2026-12-14. Нагрузка: {users} пользователей, {seconds} секунд, по одному сценарию.",
        "",
        note.strip(),
        "",
        "Поток и почта сняты клиентом Python в том же прогоне. Locust их не открывал.",
        "Вердикт выносится по goodput — оценке успешных запросов в секунду: RPS × (1 − доля ошибок) = (total − errors) / elapsed, где RPS = total / elapsed.",
        f"Строка участвует в сравнении, только если доля ошибок у обоих серверов не выше {MAX_VALID_ERROR_RATE_LABEL} (критерий O0). Иначе вердикт «невалидно…»: победитель по сырому RPS не объявляется, строка несопоставима.",
        "Если доли ошибок различаются и обе в пределах порога, к вердикту по goodput добавляется пометка, у кого ошибок больше.",
        "Goodput — оценка по агрегированным счётчикам успешных и ошибочных запросов; корректность каждого ответа под нагрузкой отдельно не проверяется, её подтверждает только выборочный probe (match).",
        "Активность — сколько секунд из заданного окна завершались запросы: по _stats_history.csv от начала истории до последнего прироста Total Request Count (если истории нет — total / RPS).",
        f"Если активность меньше {int(MIN_ACTIVE_FRACTION * 100)}% окна или в последней {int(TAIL_IDLE_FRACTION * 100)}% окна не было прироста завершённых запросов, строка невалидна: «нагрузка не выдержана…», победитель не объявляется. У Locust RPS считается только до последнего завершённого запроса и не показывает простой. Для stream/mail активность не измеряется (—): клиент Python уже ждёт всё окно и считает зависания ошибками.",
        "Более низкая скорость при том же ответе — только число в этой таблице; в список исправлений попадают расхождения ответов, строки, где у nginr ошибок больше, и строки, где nginr не выдержал окно нагрузки.",
        "Plus не начат.",
        "",
        "| Сценарий | Вердикт | nginx, запр/с | nginr, запр/с | nginx, goodput, запр/с | nginr, goodput, запр/с | nginx, активность, с | nginr, активность, с | nginx, медиана, мс | nginr, медиана, мс | nginx, 95%, мс | nginr, 95%, мс | nginx, доля ошибок | nginr, доля ошибок | nginx, коды | nginr, коды |",
        "|" + "|".join(["---", "---"] + ["---:"] * 12 + ["---", "---"]) + "|",
    ]
    for row in rows:
        if row.get("skipped"):
            dashes = " | ".join(["—"] * 12)
            lines.append(
                f"| {row['scenario']} | пропущен | {dashes} | нет модуля {row['skipped']} | нет модуля {row['skipped']} |"
            )
            continue
        nginx = row["nginx"]
        nginr = row["nginr"]
        lines.append(
            "| {scenario} | {verdict} | {nrps} | {rrps} | {ngp} | {rgp} | {nact} | {ract} | {nmed} | {rmed} | {np95} | {rp95} | {nerr} | {rerr} | {ncodes} | {rcodes} |".format(
                scenario=row["scenario"],
                verdict=verdict(row),
                nrps=fmt_num(nginx["rps"]),
                rrps=fmt_num(nginr["rps"]),
                ngp=fmt_num(goodput(nginx)),
                rgp=fmt_num(goodput(nginr)),
                nact=fmt_activity(row, "nginx"),
                ract=fmt_activity(row, "nginr"),
                nmed=fmt_num(nginx["median_ms"]),
                rmed=fmt_num(nginr["median_ms"]),
                np95=fmt_num(nginx["p95_ms"]),
                rp95=fmt_num(nginr["p95_ms"]),
                nerr=fmt_share(nginx),
                rerr=fmt_share(nginr),
                ncodes=fmt_codes(nginx),
                rcodes=fmt_codes(nginr),
            )
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_fixes(path, fixes):
    if not fixes:
        text = (
            "# Список исправлений\n\n"
            "Открытых строк нет. Более низкая скорость при том же ответе сюда не входит.\n"
        )
        path.write_text(text, encoding="utf-8")
        return
    lines = [
        "# Список исправлений",
        "",
        "| Сценарий | Запрос | Ответ nginx | Ответ nginr |",
        "|---|---|---|---|",
    ]
    for row in fixes:
        lines.append(
            "| {scenario} | {request} | {nginx} | {nginr} |".format(
                scenario=escape_cell(row["scenario"]),
                request=escape_cell(row["request"]),
                nginx=escape_cell(row["nginx_sample"]),
                nginr=escape_cell(row["nginr_sample"]),
            )
        )
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def escape_cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("serve")
    sub.add_parser("check")

    skip = sub.add_parser("skip")
    skip.add_argument("--scenario", required=True)
    skip.add_argument("--module", required=True)
    skip.add_argument("--out", required=True)

    probe = sub.add_parser("probe")
    probe.add_argument("--scenario", required=True)
    probe.add_argument("--nginx-port", type=int, required=True)
    probe.add_argument("--nginr-port", type=int, required=True)
    probe.add_argument("--out", required=True)
    probe.add_argument("--row", action="store_true")

    load = sub.add_parser("load")
    load.add_argument("--scenario", required=True)
    load.add_argument("--nginx-port", type=int, required=True)
    load.add_argument("--nginr-port", type=int, required=True)
    load.add_argument("--seconds", type=int, default=20)
    load.add_argument("--users", type=int, default=10)
    load.add_argument("--nginx-host", default="127.0.0.1")
    load.add_argument("--nginr-host", default="127.0.0.1")
    load.add_argument("--out", required=True)

    row = sub.add_parser("row")
    row.add_argument("--scenario", required=True)
    row.add_argument("--probe", required=True)
    row.add_argument("--nginx-csv", required=True)
    row.add_argument("--nginr-csv", required=True)
    row.add_argument("--nginx-status", required=True)
    row.add_argument("--nginr-status", required=True)
    row.add_argument("--out", required=True)
    row.add_argument(
        "--seconds",
        type=float,
        default=None,
        help="заданное окно нагрузки Locust, с; без него activity-поля не считаются",
    )
    row.add_argument("--nginx-history", default=None, help="_stats_history.csv nginx")
    row.add_argument("--nginr-history", default=None, help="_stats_history.csv nginr")

    modules = sub.add_parser("modules")
    modules.add_argument("--vfile", required=True)

    docs = sub.add_parser("docs")
    docs.add_argument("--dir", required=True)
    docs.add_argument("--note", required=True)
    docs.add_argument("--report", required=True)
    docs.add_argument("--fixes", required=True)
    docs.add_argument(
        "--scenarios",
        default=None,
        help="необязательно: имена сценариев через запятую; отсутствующие .json пропускаются",
    )
    docs.add_argument("--users", type=int, default=100)
    docs.add_argument("--seconds", type=int, default=60)

    args = parser.parse_args()
    {
        "serve": command_serve,
        "check": command_check,
        "skip": command_skip,
        "probe": command_probe,
        "load": command_load,
        "row": command_row,
        "modules": command_modules,
        "docs": command_docs,
    }[args.command](args)


if __name__ == "__main__":
    main()
