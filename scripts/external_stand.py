#!/usr/bin/env python3
"""Внешний стенд: Docker, одинаковые сценарии, nginx / nginr / Caddy / HAProxy.

Секреты не читает. Результаты пишет в --out, по умолчанию tmp/external.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import h2.config
import h2.connection
import h2.events
import h2.exceptions

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = Path(__file__).resolve().parent
COMPARE = ROOT / "configs" / "compare"
PEERS = json.loads((COMPARE / "peers.json").read_text(encoding="utf-8"))

if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from cases import CASES, ORDER, config_stem  # noqa: E402
from compare_backends import http_exchange, load_tcp, tcp_exchange  # noqa: E402

NETWORK = "nginr-external-net"
IMAGE = os.environ.get("NGINR_BENCH_IMAGE", "nginr-bench:external")
HTTP_SCENARIOS = [name for name in ORDER if CASES[name]["kind"] == "http"]
CADDY_SCENARIOS = ("http", "tls", "proxy", "lb", "lb_iphash", "lb_weight", "lb_least", "h2", "h3")
HAPROXY_SCENARIOS = ("lb", "lb_iphash", "lb_weight", "lb_least", "stream")
LB_VARIANTS = {
    "lb": "lb",
    "lb_iphash": "lb-iphash",
    "lb_weight": "lb-weight",
    "lb_least": "lb-least",
}
DEFAULT_SCENARIOS = ",".join([*ORDER, "lb", "lb_iphash", "lb_weight", "lb_least", "reload", "h2", "h3"])
EXTRA_BODIES = {"h2": b"h2-ok", "h3": b"h3-ok"}


class StandError(RuntimeError):
    """Стенд не смог выполнить сценарий."""


def run(cmd: list[str], check: bool = True, timeout: int | None = None) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(
        cmd,
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if check and completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        raise StandError(f"{' '.join(cmd)}: {detail}")
    return completed


def docker(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return run(["docker", *args], check=check)


def ensure_www() -> None:
    www = COMPARE / "www"
    www.mkdir(parents=True, exist_ok=True)
    files = {
        "hello.txt": b"hello\n",
        "range.txt": b"abcdefghij",
        "clip.bin": b"clip-body",
    }
    for name, body in files.items():
        path = www / name
        if not path.is_file():
            path.write_bytes(body)


def ensure_pki(run_dir: Path) -> None:
    pki = COMPARE / "pki"
    pki.mkdir(parents=True, exist_ok=True)
    key = pki / "key.pem"
    cert = pki / "cert.pem"
    if key.is_file() and cert.is_file():
        inspected = subprocess.run(
            ["openssl", "x509", "-in", str(cert), "-noout", "-text"],
            check=False,
            capture_output=True,
            text=True,
        )
        if inspected.returncode == 0 and "DNS:localhost" in (inspected.stdout or ""):
            cert.chmod(0o644)
            key.chmod(0o644)
            return
    log = run_dir / "openssl.txt"
    completed = subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "2",
            "-nodes",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    log.write_text((completed.stdout or "") + (completed.stderr or ""), encoding="utf-8")
    if completed.returncode != 0:
        raise StandError("openssl не выпустил сертификат")
    cert.chmod(0o644)
    key.chmod(0o644)


def rewrite_nginx_like(text: str, upstream_host: str) -> str:
    text = text.replace("\r", "")
    text = text.replace("listen 127.0.0.1:18080", "listen 0.0.0.0:8080")
    text = text.replace("listen 127.0.0.1:18081", "listen 0.0.0.0:8080")
    text = text.replace("127.0.0.1:1908", f"{upstream_host}:1908")
    text = text.replace("127.0.0.1:19101", "backend-a:8080")
    text = text.replace("127.0.0.1:19102", "backend-b:8080")
    text = text.replace("root www;", "root /compare/www;")
    text = text.replace("pki/cert.pem", "/compare/pki/cert.pem")
    text = text.replace("pki/key.pem", "/compare/pki/key.pem")
    allow = (
        "allow 127.0.0.1;\n"
        "            allow 10.0.0.0/8;\n"
        "            allow 172.16.0.0/12;\n"
        "            allow 192.168.0.0/16;"
    )
    return text.replace("allow 127.0.0.1;", allow)


def h2_mounts() -> list[str]:
    mounts: list[str] = []
    for name in ("h2", "hpack", "hyperframe"):
        module = __import__(name)
        mounts.extend(["-v", f"{Path(module.__file__).resolve().parent}:/pylibs/{name}:ro"])
    return mounts


def wait_tcp(host: str, port: int, seconds: int = 40) -> None:
    deadline = time.time() + seconds
    last = ""
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), 1):
                return
        except OSError as err:
            last = str(err)
            time.sleep(0.25)
    raise StandError(f"{host}:{port} не открылся: {last}")


def wait_container_tcp(name: str, port: int, seconds: int = 40) -> None:
    deadline = time.time() + seconds
    probe = (
        "import socket,sys; s=socket.socket(); s.settimeout(1); "
        f"rc=s.connect_ex(('127.0.0.1',{port})); s.close(); sys.exit(0 if rc==0 else 1)"
    )
    while time.time() < deadline:
        completed = docker("exec", name, "python3", "-c", probe, check=False)
        if completed.returncode == 0:
            return
        time.sleep(0.25)
    logs = docker("logs", name, check=False)
    raise StandError(f"{name} не слушает {port}: {(logs.stderr or logs.stdout)[-800:]}")


def published_port(name: str, proto: str = "tcp") -> int:
    mapped = docker("port", name, f"8080/{proto}", check=False)
    raw = (mapped.stdout or "").strip()
    if mapped.returncode != 0 or not raw:
        logs = docker("logs", name, check=False)
        raise StandError(
            f"{name} не опубликовал 8080/{proto}: {(logs.stderr or logs.stdout or mapped.stderr)[-800:]}"
        )
    # 0.0.0.0:xxxxx or [::]:xxxxx
    return int(raw.rsplit(":", 1)[-1])


def free_tcp_udp_port() -> int:
    for _ in range(40):
        tcp = socket.socket()
        tcp.bind(("127.0.0.1", 0))
        port = int(tcp.getsockname()[1])
        tcp.close()
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            udp.bind(("127.0.0.1", port))
            udp.close()
            return port
        except OSError:
            udp.close()
    raise StandError("нет свободного порта TCP/UDP")


def http_get(url: str, tls: bool = False, headers: dict[str, str] | None = None) -> tuple[int, bytes]:
    context = None
    if tls:
        context = ssl.create_default_context(cafile=str(COMPARE / "pki" / "cert.pem"))
    request = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(request, context=context, timeout=8) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()
    except (TimeoutError, urllib.error.URLError, OSError):
        return 0, b""


def retry_tcp(port: int, case: dict[str, object], attempts: int = 5) -> tuple[bool, object]:
    last: tuple[bool, object] = (False, b"")
    for _ in range(attempts):
        last = tcp_exchange(port, case)
        if last[0]:
            return last
        time.sleep(0.3)
    return last


def probe_http(port: int, scenario: str) -> dict[str, object]:
    case = CASES[scenario]
    expected_body = case["body"]
    if isinstance(expected_body, str):
        expected_body = expected_body.encode()
    last: dict[str, object] = {"match": False, "status": 0, "body": ""}
    for _ in range(8):
        status, body = http_exchange(port, case)
        match = status == case["status"] and body == expected_body
        last = {
            "match": match,
            "status": status,
            "body": body.decode("utf-8", "replace")[:200] if isinstance(body, (bytes, bytearray)) else str(body),
        }
        if match:
            return last
        time.sleep(0.25)
    return last


VERSION_STREAMS = 4


class H2Conn:
    def __init__(self, port: int) -> None:
        context = ssl.create_default_context(cafile=str(COMPARE / "pki" / "cert.pem"))
        context.set_alpn_protocols(["h2"])
        raw = socket.create_connection(("127.0.0.1", port), 8)
        self.sock = context.wrap_socket(raw, server_hostname="localhost")
        self.sock.settimeout(8)
        config = h2.config.H2Configuration(client_side=True, header_encoding="utf-8")
        self.client = h2.connection.H2Connection(config=config)
        self.client.initiate_connection()
        self.sock.sendall(self.client.data_to_send())
        self.next_stream = 1

    def get_many(self, count: int) -> list[tuple[int, bytes]]:
        pending: dict[int, dict[str, object]] = {}
        for _ in range(max(count, 1)):
            stream_id = self.next_stream
            self.next_stream += 2
            self.client.send_headers(
                stream_id,
                [
                    (":method", "GET"),
                    (":scheme", "https"),
                    (":authority", f"localhost:{self.sock.getpeername()[1]}"),
                    (":path", "/"),
                ],
                end_stream=True,
            )
            pending[stream_id] = {"status": 0, "body": b"", "ended": False}
        self.sock.sendall(self.client.data_to_send())
        deadline = time.time() + 8
        while not all(bool(item["ended"]) for item in pending.values()) and time.time() < deadline:
            data = self.sock.recv(65535)
            if not data:
                break
            for event in self.client.receive_data(data):
                stream_id = getattr(event, "stream_id", None)
                slot = pending.get(stream_id) if isinstance(stream_id, int) else None
                if slot is None:
                    continue
                if isinstance(event, h2.events.ResponseReceived):
                    headers = dict(event.headers)
                    slot["status"] = int(headers.get(":status") or headers.get(b":status") or 0)
                elif isinstance(event, h2.events.DataReceived):
                    slot["body"] = bytes(slot["body"]) + event.data
                    self.client.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                elif isinstance(event, h2.events.StreamEnded):
                    slot["ended"] = True
            outbound = self.client.data_to_send()
            if outbound:
                self.sock.sendall(outbound)
        if not all(bool(item["ended"]) for item in pending.values()):
            raise OSError("h2 stream did not finish")
        return [(int(pending[stream_id]["status"]), bytes(pending[stream_id]["body"])) for stream_id in pending]

    def close(self) -> None:
        self.sock.close()


def h2_exchange(port: int) -> tuple[int, bytes]:
    conn: H2Conn | None = None
    try:
        conn = H2Conn(port)
        results = conn.get_many(1)
        return results[0] if results else (0, b"")
    except (OSError, ssl.SSLError, h2.exceptions.ProtocolError):
        return 0, b""
    finally:
        if conn is not None:
            conn.close()


def probe_h2(port: int) -> dict[str, object]:
    last: dict[str, object] = {"match": False, "status": 0, "body": ""}
    for _ in range(8):
        status, body = h2_exchange(port)
        last = {"match": status == 200 and body == EXTRA_BODIES["h2"], "status": status, "body": body.decode("utf-8", "replace")}
        if last["match"]:
            return last
        time.sleep(0.25)
    return last


def probe_h3(port: int) -> dict[str, object]:
    from h3_client import h3_get

    last: dict[str, object] = {"match": False, "status": 0, "body": ""}
    for _ in range(8):
        status, body = h3_get("127.0.0.1", port, "/", COMPARE / "pki" / "cert.pem")
        last = {"match": status == 200 and body == EXTRA_BODIES["h3"], "status": status, "body": body.decode("utf-8", "replace")}
        if last["match"]:
            return last
        time.sleep(0.25)
    return last


def cleanup() -> None:
    names = [
        "nginr-ext-upstream",
        "nginr-ext-nginx",
        "nginr-ext-nginr",
        "nginr-ext-caddy",
        "nginr-ext-haproxy",
        "nginr-ext-backend-a",
        "nginr-ext-backend-b",
        "nginr-ext-load",
    ]
    for name in names:
        docker("rm", "-f", name, check=False)


def ensure_network() -> None:
    inspected = docker("network", "inspect", NETWORK, check=False)
    if inspected.returncode != 0:
        docker("network", "create", NETWORK)


def start_upstream() -> str:
    docker("rm", "-f", "nginr-ext-upstream", check=False)
    docker(
        "run",
        "-d",
        "--name",
        "nginr-ext-upstream",
        "--network",
        NETWORK,
        "--entrypoint",
        "python3",
        "-e",
        "PYTHONPATH=/pylibs",
        "-v",
        f"{SCRIPTS}:/repo/scripts:ro",
        "-v",
        f"{COMPARE / 'www'}:/repo/configs/compare/www:ro",
        *h2_mounts(),
        IMAGE,
        "/repo/scripts/compare_backends.py",
        "serve",
    )
    wait_container_tcp("nginr-ext-upstream", 19080)
    ip = docker(
        "inspect",
        "-f",
        "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
        "nginr-ext-upstream",
    ).stdout.strip()
    if not ip:
        raise StandError("нет IPv4 у nginr-ext-upstream")
    return ip


def start_named_backend(slot: str, name: str, delay_ms: int = 0) -> None:
    container = f"nginr-ext-backend-{slot}"
    docker("rm", "-f", container, check=False)
    docker(
        "run",
        "-d",
        "--name",
        container,
        "--network",
        NETWORK,
        "--network-alias",
        f"backend-{slot}",
        "--entrypoint",
        "python3",
        "-e",
        f"BACKEND_NAME={name}",
        "-e",
        f"BACKEND_DELAY_MS={delay_ms}",
        "-v",
        f"{SCRIPTS}:/repo/scripts:ro",
        IMAGE,
        "/repo/scripts/named_backend.py",
    )
    wait_container_tcp(container, 8080)


def start_nginx_like(kind: str, conf: Path, quic: bool = False) -> int:
    container = f"nginr-ext-{kind}"
    docker("rm", "-f", container, check=False)
    bench = conf.parent
    host_port = free_tcp_udp_port() if quic else None
    publish = (
        ["-p", f"127.0.0.1:{host_port}:8080", "-p", f"127.0.0.1:{host_port}:8080/udp"]
        if quic
        else ["-p", "127.0.0.1::8080"]
    )
    common = [
        "run",
        "-d",
        "--name",
        container,
        "--network",
        NETWORK,
        *publish,
        "-v",
        f"{COMPARE}:/compare:ro",
        "-v",
        f"{bench}:/bench:ro",
        "--sysctl",
        "net.ipv4.tcp_tw_reuse=1",
        "--sysctl",
        "net.ipv4.ip_local_port_range=1024 65535",
    ]
    if kind == "nginx":
        docker(
            *common,
            "--entrypoint",
            "nginx",
            PEERS["nginx"],
            "-g",
            "daemon off;",
            "-e",
            "/dev/stderr",
            "-c",
            f"/bench/{conf.name}",
        )
    else:
        docker(
            *common,
            "-e",
            "RUST_LOG=warn",
            "-w",
            "/compare",
            IMAGE,
            f"/bench/{conf.name}",
        )
    port = host_port if quic else published_port(container)
    wait_tcp("127.0.0.1", port)
    return port


def start_caddy(caddyfile: Path, quic: bool = False) -> int:
    docker("rm", "-f", "nginr-ext-caddy", check=False)
    host_port = free_tcp_udp_port() if quic else None
    publish = (
        ["-p", f"127.0.0.1:{host_port}:8080", "-p", f"127.0.0.1:{host_port}:8080/udp"]
        if quic
        else ["-p", "127.0.0.1::8080"]
    )
    docker(
        "run",
        "-d",
        "--name",
        "nginr-ext-caddy",
        "--network",
        NETWORK,
        *publish,
        "-v",
        f"{COMPARE}:/compare:ro",
        "-v",
        f"{caddyfile}:/etc/caddy/Caddyfile:ro",
        PEERS["caddy"],
    )
    port = host_port if quic else published_port("nginr-ext-caddy")
    wait_tcp("127.0.0.1", port)
    return port


def start_haproxy(cfg: Path) -> int:
    docker("rm", "-f", "nginr-ext-haproxy", check=False)
    docker(
        "run",
        "-d",
        "--name",
        "nginr-ext-haproxy",
        "--network",
        NETWORK,
        "-p",
        "127.0.0.1::8080",
        "-v",
        f"{cfg}:/usr/local/etc/haproxy/haproxy.cfg:ro",
        PEERS["haproxy"],
    )
    port = published_port("nginr-ext-haproxy")
    wait_tcp("127.0.0.1", port)
    return port


def write_rewritten(src: Path, dest: Path, upstream_host: str) -> None:
    dest.write_text(rewrite_nginx_like(src.read_text(encoding="utf-8"), upstream_host), encoding="utf-8")


def locust_load(scenario: str, port: int, users: int, seconds: int, csv_prefix: Path) -> dict[str, object]:
    scheme = "https" if CASES.get(scenario, {}).get("tls") or scenario in {"h2", "h3"} else "http"
    locust_file = ROOT / "locust" / f"{scenario}.py"
    if not locust_file.is_file():
        raise StandError(f"нет Locust-сценария {locust_file.name}")
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "locust",
            "-f",
            str(locust_file),
            "--headless",
            "-u",
            str(users),
            "-r",
            str(users),
            "-t",
            f"{seconds}s",
            "--host",
            f"{scheme}://127.0.0.1:{port}",
            "--csv",
            str(csv_prefix),
            "--only-summary",
            "--stop-timeout",
            "10",
            "--exit-code-on-error",
            "0",
        ],
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )
    stats = Path(f"{csv_prefix}_stats.csv")
    if completed.returncode != 0 or not stats.is_file():
        raise StandError(f"locust {scenario}: {(completed.stderr or completed.stdout)[-800:]}")
    return read_locust_totals(stats)


def read_locust_totals(stats: Path) -> dict[str, object]:
    import csv

    with stats.open(encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    total = next((row for row in rows if row.get("Name") == "Aggregated"), rows[-1] if rows else {})
    requests = float(total.get("Request Count") or 0)
    failures = float(total.get("Failure Count") or 0)
    rps = float(total.get("Requests/s") or 0)
    p95 = float(total.get("95%") or 0)
    error_rate = (failures / requests) if requests else 1.0
    return {
        "requests": requests,
        "failures": failures,
        "rps": rps,
        "p95_ms": p95,
        "error_rate": error_rate,
    }


def lb_sample(port: int, count: int = 20) -> dict[str, object]:
    seen: dict[str, int] = {}
    errors = 0
    for _ in range(count):
        status, body = http_get(f"http://127.0.0.1:{port}/")
        if status != 200:
            errors += 1
            continue
        name = body.decode("utf-8", "replace")
        seen[name] = seen.get(name, 0) + 1
    return {
        "seen": seen,
        "errors": errors,
        "both": set(seen) >= {"a", "b"},
        "match": errors == 0 and set(seen) >= {"a", "b"},
    }


def lb_failover(port: int) -> dict[str, object]:
    docker("stop", "nginr-ext-backend-a")
    time.sleep(2)
    ok = 0
    names: set[str] = set()
    for _ in range(12):
        status, body = http_get(f"http://127.0.0.1:{port}/")
        if status == 200 and body == b"b":
            ok += 1
            names.add("b")
        elif status == 200:
            names.add(body.decode("utf-8", "replace"))
    docker("start", "nginr-ext-backend-a")
    wait_container_tcp("nginr-ext-backend-a", 8080)
    time.sleep(2)
    return {"ok": ok, "names": sorted(names), "match": ok >= 8 and names == {"b"}}


def build_image(skip_build: bool) -> None:
    if skip_build:
        return
    run(
        ["docker", "build", "-f", str(ROOT / "docker" / "bench" / "Dockerfile"), "-t", IMAGE, str(ROOT)],
        timeout=1800,
    )


def run_compare(args: argparse.Namespace, run_dir: Path, bench: Path, upstream_host: str) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    scenarios = [item.strip() for item in args.scenarios.split(",") if item.strip()]
    for name in scenarios:
        if name in LB_VARIANTS:
            rows.append(run_lb(args, run_dir, bench, upstream_host, name))
            continue
        if name == "reload":
            rows.append(run_reload(bench))
            continue
        if name in {"h2", "h3"}:
            rows.append(run_http_version(args, bench, name))
            continue
        if name not in ORDER:
            raise StandError(f"неизвестный сценарий {name}")
        stem = config_stem(name)
        nginx_conf = bench / f"{name}.nginx.conf"
        nginr_conf = bench / f"{name}.nginr.conf"
        write_rewritten(COMPARE / f"{stem}.nginx.conf", nginx_conf, upstream_host)
        write_rewritten(COMPARE / f"{stem}.nginr.conf", nginr_conf, upstream_host)
        nginx_port = start_nginx_like("nginx", nginx_conf)
        nginr_port = start_nginx_like("nginr", nginr_conf)
        row: dict[str, object] = {"scenario": name, "peers": {}}
        if CASES[name]["kind"] == "http":
            nginx_probe = probe_http(nginx_port, name)
            nginr_probe = probe_http(nginr_port, name)
            row["peers"]["nginx"] = {"probe": nginx_probe}
            row["peers"]["nginr"] = {"probe": nginr_probe}
            row["match"] = bool(nginx_probe["match"] and nginr_probe["match"])
            if args.mode in {"load", "all"} and name in HTTP_SCENARIOS:
                row["peers"]["nginx"]["load"] = locust_load(
                    name, nginx_port, args.users, args.seconds, run_dir / f"{name}-nginx"
                )
                row["peers"]["nginr"]["load"] = locust_load(
                    name, nginr_port, args.users, args.seconds, run_dir / f"{name}-nginr"
                )
        else:
            case = CASES[name]
            nginx_ok, nginx_sample = retry_tcp(nginx_port, case)
            nginr_ok, nginr_sample = retry_tcp(nginr_port, case)
            row["peers"]["nginx"] = {"probe": {"match": nginx_ok, "sample": str(nginx_sample)}}
            row["peers"]["nginr"] = {"probe": {"match": nginr_ok, "sample": str(nginr_sample)}}
            row["match"] = bool(nginx_ok and nginr_ok)
            if args.mode in {"load", "all"}:
                row["peers"]["nginx"]["load"] = load_tcp(name, nginx_port, args.seconds, args.users)
                row["peers"]["nginr"]["load"] = load_tcp(name, nginr_port, args.seconds, args.users)
        if name in CADDY_SCENARIOS and name != "lb":
            caddy_src = COMPARE / "caddy" / f"{name}.Caddyfile"
            caddy_dst = bench / f"{name}.Caddyfile"
            caddy_dst.write_text(
                caddy_src.read_text(encoding="utf-8").replace("UPSTREAM_HOST", upstream_host),
                encoding="utf-8",
            )
            caddy_port = start_caddy(caddy_dst)
            probe = probe_http(caddy_port, name)
            peer: dict[str, object] = {"probe": probe}
            if args.mode in {"load", "all"} and (ROOT / "locust" / f"{name}.py").is_file():
                peer["load"] = locust_load(name, caddy_port, args.users, args.seconds, run_dir / f"{name}-caddy")
            row["peers"]["caddy"] = peer
            row["match"] = bool(row["match"] and probe["match"])
            docker("rm", "-f", "nginr-ext-caddy", check=False)
        if name in HAPROXY_SCENARIOS and name != "lb":
            cfg_src = COMPARE / "haproxy" / f"{name}.cfg"
            cfg_dst = bench / f"{name}.haproxy.cfg"
            cfg_dst.write_text(
                cfg_src.read_text(encoding="utf-8").replace("UPSTREAM_HOST", upstream_host),
                encoding="utf-8",
            )
            haproxy_port = start_haproxy(cfg_dst)
            haproxy_ok, haproxy_sample = retry_tcp(haproxy_port, CASES[name])
            peer = {"probe": {"match": haproxy_ok, "sample": str(haproxy_sample)}}
            if args.mode in {"load", "all"}:
                peer["load"] = load_tcp(name, haproxy_port, args.seconds, args.users)
            row["peers"]["haproxy"] = peer
            row["match"] = bool(row["match"] and haproxy_ok)
            docker("rm", "-f", "nginr-ext-haproxy", check=False)
        docker("rm", "-f", "nginr-ext-nginx", check=False)
        docker("rm", "-f", "nginr-ext-nginr", check=False)
        rows.append(row)
        print(name, "MATCH" if row.get("match") else "DIFF", flush=True)
        if not row.get("match"):
            print(json.dumps(row, ensure_ascii=False), flush=True)
    return rows


def _p95_ms(samples: list[float]) -> float:
    if not samples:
        return 0.0
    ordered = sorted(samples)
    index = min(len(ordered) - 1, max(0, int(round(0.95 * (len(ordered) - 1)))))
    return ordered[index]


def version_load(name: str, port: int, users: int, seconds: int) -> dict[str, object]:
    expected = EXTRA_BODIES[name]
    lock = threading.Lock()
    ok = 0
    fail = 0
    samples: list[float] = []
    started = time.time()
    deadline = started + max(seconds, 1)

    def note(results: list[tuple[int, bytes]], elapsed_ms: float) -> None:
        nonlocal ok, fail
        with lock:
            for status, body in results:
                samples.append(elapsed_ms)
                if status == 200 and body == expected:
                    ok += 1
                else:
                    fail += 1

    def h2_worker() -> None:
        conn: H2Conn | None = None
        while time.time() < deadline:
            began = time.perf_counter()
            results: list[tuple[int, bytes]] | None = None
            for _ in range(2):
                try:
                    if conn is None:
                        conn = H2Conn(port)
                    results = conn.get_many(VERSION_STREAMS)
                    break
                except (OSError, ssl.SSLError, h2.exceptions.ProtocolError):
                    if conn is not None:
                        try:
                            conn.close()
                        except OSError:
                            pass
                        conn = None
            if results is None:
                note([(0, b"")] * VERSION_STREAMS, (time.perf_counter() - began) * 1000.0)
                continue
            note(results, (time.perf_counter() - began) * 1000.0)
        if conn is not None:
            conn.close()

    def h3_worker() -> None:
        from h3_client import h3_load

        while time.time() < deadline:
            remain = max(1, int(deadline - time.time()))
            local_ok, local_fail, local_samples = h3_load(
                "127.0.0.1",
                port,
                "/",
                COMPARE / "pki" / "cert.pem",
                remain,
                VERSION_STREAMS,
                expected,
            )
            with lock:
                nonlocal ok, fail
                ok += local_ok
                fail += local_fail
                samples.extend(local_samples)
            if local_ok == 0:
                time.sleep(0.05)

    worker = h3_worker if name == "h3" else h2_worker
    threads = [threading.Thread(target=worker) for _ in range(max(users, 1))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    elapsed = max(time.time() - started, 0.001)
    total = ok + fail
    return {
        "requests": total,
        "failures": fail,
        "rps": ok / elapsed,
        "p95_ms": _p95_ms(samples),
        "error_rate": (fail / total) if total else 1.0,
        "keepalive": True,
        "streams": VERSION_STREAMS,
    }


def run_http_version(args: argparse.Namespace, bench: Path, name: str) -> dict[str, object]:
    nginx_conf = bench / f"{name}.nginx.conf"
    nginr_conf = bench / f"{name}.nginr.conf"
    write_rewritten(COMPARE / f"{name}.nginx.conf", nginx_conf, "unused")
    write_rewritten(COMPARE / f"{name}.nginr.conf", nginr_conf, "unused")
    caddy_dst = bench / f"{name}.Caddyfile"
    shutil.copyfile(COMPARE / "caddy" / f"{name}.Caddyfile", caddy_dst)
    quic = name == "h3"
    probe = probe_h3 if quic else probe_h2
    ports = {
        "nginx": start_nginx_like("nginx", nginx_conf, quic=quic),
        "nginr": start_nginx_like("nginr", nginr_conf, quic=quic),
        "caddy": start_caddy(caddy_dst, quic=quic),
    }
    peers: dict[str, object] = {}
    match = True
    for peer, port in ports.items():
        result = probe(port)
        item: dict[str, object] = {"probe": result}
        if args.mode in {"load", "all"}:
            item["load"] = version_load(name, port, args.users, args.seconds)
        peers[peer] = item
        match = match and bool(result["match"])
    docker("rm", "-f", "nginr-ext-nginx", "nginr-ext-nginr", "nginr-ext-caddy", check=False)
    print(name, "MATCH" if match else "DIFF", flush=True)
    if not match:
        print(json.dumps(peers, ensure_ascii=False), flush=True)
    return {"scenario": name, "peers": peers, "match": match}


def lb_names(port: int, count: int) -> dict[str, int]:
    seen: dict[str, int] = {}
    for _ in range(count):
        status, body = http_get(f"http://127.0.0.1:{port}/")
        if status == 200:
            name = body.decode("utf-8", "replace")
            seen[name] = seen.get(name, 0) + 1
    return seen


def lb_concurrent(port: int, workers: int = 8, each: int = 4) -> dict[str, int]:
    seen: dict[str, int] = {}
    lock = __import__("threading").Lock()

    def worker() -> None:
        local: dict[str, int] = {}
        for _ in range(each):
            status, body = http_get(f"http://127.0.0.1:{port}/")
            if status == 200:
                name = body.decode("utf-8", "replace")
                local[name] = local.get(name, 0) + 1
        with lock:
            for name, count in local.items():
                seen[name] = seen.get(name, 0) + count

    threads = [__import__("threading").Thread(target=worker) for _ in range(workers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return seen


def run_lb(
    args: argparse.Namespace,
    run_dir: Path,
    bench: Path,
    upstream_host: str,
    scenario: str = "lb",
) -> dict[str, object]:
    stem = LB_VARIANTS[scenario]
    delay_a = 250 if scenario == "lb_least" else 0
    start_named_backend("a", "a", delay_a)
    start_named_backend("b", "b")
    nginx_conf = bench / f"{stem}.nginx.conf"
    nginr_conf = bench / f"{stem}.nginr.conf"
    write_rewritten(COMPARE / f"{stem}.nginx.conf", nginx_conf, upstream_host)
    write_rewritten(COMPARE / f"{stem}.nginr.conf", nginr_conf, upstream_host)
    caddy_dst = bench / f"{stem}.Caddyfile"
    shutil.copyfile(COMPARE / "caddy" / f"{stem}.Caddyfile", caddy_dst)
    haproxy_dst = bench / f"{stem}.haproxy.cfg"
    shutil.copyfile(COMPARE / "haproxy" / f"{stem}.cfg", haproxy_dst)
    ports = {
        "nginx": start_nginx_like("nginx", nginx_conf),
        "nginr": start_nginx_like("nginr", nginr_conf),
        "caddy": start_caddy(caddy_dst),
        "haproxy": start_haproxy(haproxy_dst),
    }
    peers: dict[str, object] = {}
    match = True
    samples: dict[str, dict[str, object]] = {}
    for name, port in ports.items():
        if scenario == "lb":
            samples[name] = lb_sample(port)
        elif scenario == "lb_iphash":
            seen = lb_names(port, 12)
            samples[name] = {"seen": seen, "match": len(seen) == 1 and set(seen) <= {"a", "b"}}
        elif scenario == "lb_weight":
            seen = lb_names(port, 40)
            samples[name] = {
                "seen": seen,
                "match": seen.get("b", 0) > seen.get("a", 0) and seen.get("a", 0) > 0,
            }
        else:
            seen = lb_concurrent(port)
            samples[name] = {
                "seen": seen,
                "match": seen.get("b", 0) > seen.get("a", 0) and seen.get("b", 0) > 0,
            }
    for name, port in ports.items():
        sample = samples[name]
        peer: dict[str, object] = {"sample": sample}
        peer_ok = bool(sample["match"])
        if args.mode in {"load", "all"} and scenario == "lb":
            peer["load"] = locust_load("lb", port, args.users, args.seconds, run_dir / f"lb-{name}")
        if scenario == "lb":
            failover = lb_failover(port)
            peer["failover"] = failover
            peer_ok = peer_ok and bool(failover["match"])
        peers[name] = peer
        match = match and peer_ok
        print(scenario, name, "MATCH" if peer_ok else "DIFF", sample["seen"])
    docker("rm", "-f", "nginr-ext-nginx", "nginr-ext-nginr", "nginr-ext-caddy", "nginr-ext-haproxy", check=False)
    docker("rm", "-f", "nginr-ext-backend-a", "nginr-ext-backend-b", check=False)
    return {"scenario": scenario, "peers": peers, "match": match}


def keepalive_get(port: int, conn: object | None = None) -> tuple[object, int, bytes]:
    import http.client

    client = conn or http.client.HTTPConnection("127.0.0.1", port, timeout=8)
    client.request("GET", "/")
    response = client.getresponse()
    body = response.read()
    return client, response.status, body


def run_reload(bench: Path) -> dict[str, object]:
    live = bench / "reload.live.conf"
    write_rewritten(COMPARE / "reload.nginr.conf", live, "unused")
    docker("rm", "-f", "nginr-ext-nginr", check=False)
    docker(
        "run",
        "-d",
        "--name",
        "nginr-ext-nginr",
        "--network",
        NETWORK,
        "-p",
        "127.0.0.1::8080",
        "-v",
        f"{COMPARE}:/compare:ro",
        "-v",
        f"{bench}:/bench",
        IMAGE,
        "/bench/reload.live.conf",
    )
    port = published_port("nginr-ext-nginr")
    wait_tcp("127.0.0.1", port)
    conn, status, body = keepalive_get(port)
    first_ok = status == 200 and body == b"one"
    live.write_text(live.read_text(encoding="utf-8").replace('return 200 "one";', 'return 200 "two";'), encoding="utf-8")
    docker("kill", "-s", "HUP", "nginr-ext-nginr")
    seen = b""
    alive = b""
    for _ in range(20):
        _, status, alive = keepalive_get(port, conn)
        fresh = http_get(f"http://127.0.0.1:{port}/")
        if status == 200 and fresh == (200, b"two"):
            seen = b"two"
            break
        time.sleep(0.2)
    reload_ok = status == 200 and alive == b"one" and seen == b"two"
    live.write_text("broken config\n", encoding="utf-8")
    docker("kill", "-s", "HUP", "nginr-ext-nginr")
    time.sleep(0.5)
    _, status, kept_alive = keepalive_get(port, conn)
    kept = http_get(f"http://127.0.0.1:{port}/")
    broken_ok = status == 200 and kept_alive == b"one" and kept == (200, b"two")
    conn.close()
    docker("rm", "-f", "nginr-ext-nginr", check=False)
    match = first_ok and reload_ok and broken_ok
    print("reload", "MATCH" if match else "DIFF", body, alive, seen, kept)
    return {
        "scenario": "reload",
        "peers": {
            "nginr": {
                "first": body.decode(),
                "keepalive": alive.decode(),
                "after": seen.decode(),
                "broken": kept[1].decode(),
            }
        },
        "match": match,
    }


def write_report(run_dir: Path, rows: list[dict[str, object]], args: argparse.Namespace) -> None:
    payload = {
        "mode": args.mode,
        "users": args.users,
        "seconds": args.seconds,
        "peers": PEERS,
        "rows": rows,
        "ok": all(bool(row.get("match")) for row in rows),
    }
    (run_dir / "report.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    history = {
        "tag": os.environ.get("GITHUB_REF_NAME", ""),
        "commit": os.environ.get("GITHUB_SHA", ""),
        "peers": PEERS,
        "mode": args.mode,
        "rows": rows,
    }
    (run_dir / "history.json").write_text(json.dumps(history, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = [
        "# Внешний стенд",
        "",
        f"Режим: {args.mode}. Пользователи: {args.users}. Окно: {args.seconds} с.",
        "",
        "| Сценарий | Совпало |",
        "|---|---|",
    ]
    for row in rows:
        lines.append(f"| {row['scenario']} | {'да' if row.get('match') else 'нет'} |")
    (run_dir / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("probe", "load", "all"), default="probe")
    parser.add_argument(
        "--scenarios",
        default=DEFAULT_SCENARIOS,
        help="сценарии через запятую; lb — два апстрима, h2 и h3 — версии HTTP",
    )
    parser.add_argument("--users", type=int, default=10)
    parser.add_argument("--seconds", type=int, default=8)
    parser.add_argument("--out", default=str(ROOT / "tmp" / "external"))
    parser.add_argument("--skip-build", action="store_true")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    run_dir = Path(args.out)
    if not run_dir.is_absolute():
        run_dir = ROOT / run_dir
    run_dir.mkdir(parents=True, exist_ok=True)
    bench = run_dir / "bench"
    bench.mkdir(parents=True, exist_ok=True)
    cleanup()
    try:
        ensure_www()
        ensure_pki(run_dir)
        build_image(args.skip_build)
        ensure_network()
        upstream_host = start_upstream()
        rows = run_compare(args, run_dir, bench, upstream_host)
        write_report(run_dir, rows, args)
        return 0 if all(bool(row.get("match")) for row in rows) else 1
    finally:
        cleanup()
        docker("network", "rm", NETWORK, check=False)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except StandError as err:
        print(err, file=sys.stderr)
        raise SystemExit(1)
