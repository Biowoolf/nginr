#!/usr/bin/env python3
"""Linux/Docker smoke реального PHP-FPM. Секреты не читает."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
WWW = HERE / "www"
POOL = HERE / "php-fpm" / "pool.conf"
TEST_CONFIGS = (
    "minimal-tcp.conf",
    "safe-tcp.conf",
    "split-path.conf",
    "static-index.conf",
    "front-controller-plain.conf",
    "front-controller-args.conf",
    "stock-params.conf",
    "stock-params-extra.conf",
    "debian-12/site.conf",
    "direct-host.conf",
    "unix-socket.conf",
)


class SmokeError(RuntimeError):
    """Проверка PHP-FPM не прошла."""


def run(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(cmd, check=False, capture_output=True, text=True)
    if check and completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        raise SmokeError(f"{' '.join(cmd)}: {detail}")
    return completed


def docker(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return run(["docker", *args], check=check)


def http(
    url: str,
    data: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, str]:
    request = urllib.request.Request(url, data=data, headers=headers or {}, method="POST" if data is not None else "GET")
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8", "replace")


def expect(condition: bool, message: str) -> None:
    if not condition:
        raise SmokeError(message)
    print(f"PASS: {message}")


def published_port(name: str) -> int:
    raw = docker("port", name, "18080/tcp").stdout.strip()
    return int(raw.rsplit(":", 1)[-1])


def start_nginr(image: str, network: str, volume: str, name: str, config: str) -> int:
    docker("rm", "-f", name, check=False)
    docker(
        "run",
        "-d",
        "--name",
        name,
        "--network",
        network,
        "-p",
        "127.0.0.1::18080",
        "-v",
        f"{HERE}:/test:ro",
        "-v",
        f"{WWW}:/var/www/html:ro",
        "-v",
        f"{volume}:/run/php",
        image,
        f"/test/conf/{config}",
    )
    port = published_port(name)
    deadline = time.time() + 20
    while time.time() < deadline:
        try:
            status, body = http(f"http://127.0.0.1:{port}/plain.txt")
            if status == 200 and "STATIC_OK" in body:
                return port
        except OSError:
            pass
        try:
            status, body = http(f"http://127.0.0.1:{port}/index.php")
            if status == 200 and "PHP_OK " in body:
                return port
        except OSError:
            pass
        time.sleep(0.4)
    logs = docker("logs", name, check=False)
    raise SmokeError(f"nginr не ответил ({config}): {(logs.stderr or logs.stdout)[-800:]}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--nginr-image", default=os.environ.get("NGINR_BENCH_IMAGE", "nginr-bench:external"))
    parser.add_argument("--php-image", default="php:8.3-fpm")
    args = parser.parse_args()
    suffix = uuid.uuid4().hex[:8]
    network = f"nginr-php-smoke-net-{suffix}"
    volume = f"nginr-php-smoke-run-{suffix}"
    fpm = f"nginr-php-smoke-fpm-{suffix}"
    nginr = f"nginr-php-smoke-nginr-{suffix}"
    docker("image", "inspect", args.nginr_image)
    docker("image", "inspect", args.php_image, check=False)
    if docker("image", "inspect", args.php_image, check=False).returncode != 0:
        docker("pull", args.php_image)
    docker("network", "create", network)
    docker("volume", "create", volume)
    try:
        docker(
            "run",
            "-d",
            "--name",
            fpm,
            "--network",
            network,
            "--network-alias",
            "php-fpm",
            "-v",
            f"{WWW}:/var/www/html:ro",
            "-v",
            f"{POOL}:/usr/local/etc/php-fpm.d/zz-nginr-test.conf:ro",
            "-v",
            f"{volume}:/run/php",
            args.php_image,
        )
        ready = False
        for _ in range(20):
            logs = docker("logs", fpm, check=False)
            text = (logs.stdout or "") + (logs.stderr or "")
            if "ready to handle connections" in text:
                ready = True
                break
            time.sleep(0.5)
        expect(ready, "PHP-FPM reports ready to handle connections")

        for cfg in TEST_CONFIGS:
            checked = docker(
                "run",
                "--rm",
                "--network",
                network,
                "--entrypoint",
                "/src/target/release/nginr",
                "-v",
                f"{HERE}:/test:ro",
                args.nginr_image,
                "--test",
                f"/test/conf/{cfg}",
            )
            expect(checked.returncode == 0 and "nginr:" in (checked.stdout + checked.stderr), f"nginr --test {cfg}")

        port = start_nginr(args.nginr_image, network, volume, nginr, "safe-tcp.conf")
        base = f"http://127.0.0.1:{port}"
        status, body = http(f"{base}/index.php?x=1")
        expect(status == 200 and "PHP_OK " in body, "GET /index.php is executed by PHP-FPM")
        expect("QUERY_STRING=x=1" in body and "SCRIPT_FILENAME=/var/www/html/index.php" in body, "query string reaches PHP")

        status, body = http(
            f"{base}/index.php?x=1&y=two",
            data=b"a=hello+world&x=7",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Cookie": "sid=abc123",
                "X-Test": "marker-value",
            },
        )
        expect("POST_A=hello world" in body and "COOKIE_SID=abc123" in body, "POST form body reaches PHP")
        expect("HTTP_X_TEST=marker-value" in body and "INPUT=a=hello+world&x=7" in body, "cookie and raw body reach PHP")

        status, body = http(f"{base}/")
        expect(status == 200 and "PHP_OK " in body and "<?php" not in body, "GET / executes index.php")
        status, body = http(f"{base}/foo/bar")
        expect(status == 404 and "<?php" not in body, "unknown non-PHP path is 404")

        port = start_nginr(args.nginr_image, network, volume, nginr, "static-index.conf")
        base = f"http://127.0.0.1:{port}"
        status, body = http(f"{base}/")
        expect(status == 200 and "PHP_OK " in body and "<?php" not in body, "static-index.conf: GET / executes index.php")
        status, body = http(f"{base}/plain.txt")
        expect(status == 200 and "STATIC_OK" in body, "static-index.conf: static file still works")

        port = start_nginr(args.nginr_image, network, volume, nginr, "front-controller-plain.conf")
        base = f"http://127.0.0.1:{port}"
        status, body = http(f"{base}/foo/bar?x=1")
        expect(status == 200 and "PHP_OK " in body and "<?php" not in body, "front-controller-plain.conf: fallback reaches PHP")

        port = start_nginr(args.nginr_image, network, volume, nginr, "front-controller-args.conf")
        base = f"http://127.0.0.1:{port}"
        status, body = http(f"{base}/foo/bar?x=1&y=two")
        expect("QUERY_STRING=x=1&y=two" in body and "REQUEST_URI=/foo/bar?x=1&y=two" in body, "front-controller-args.conf: query survives fallback")

        port = start_nginr(args.nginr_image, network, volume, nginr, "stock-params-extra.conf")
        base = f"http://127.0.0.1:{port}"
        status, body = http(f"{base}/index.php?x=stock")
        expect(status == 200 and "PHP_OK " in body, "stock-params-extra.conf executes PHP")
        expect("SERVER_PROTOCOL=HTTP/1.1" in body and "REQUEST_SCHEME=http" in body, "stock fastcgi_params protocol/scheme")
        expect("ALT_SCHEME=http" in body and "REAL_ROOT=/var/www/html" in body, "stock extras request_scheme and realpath_root")

        port = start_nginr(args.nginr_image, network, volume, nginr, "debian-12/site.conf")
        status, body = http(f"http://127.0.0.1:{port}/index.php?x=snippet")
        expect(status == 200 and "PHP_OK " in body and "QUERY_STRING=x=snippet" in body, "debian-12 snippet executes PHP")

        port = start_nginr(args.nginr_image, network, volume, nginr, "direct-host.conf")
        status, body = http(f"http://127.0.0.1:{port}/index.php?x=host")
        expect(status == 200 and "PHP_OK " in body and "QUERY_STRING=x=host" in body, "direct-host.conf works")

        port = start_nginr(args.nginr_image, network, volume, nginr, "unix-socket.conf")
        status, body = http(f"http://127.0.0.1:{port}/index.php?x=unix")
        expect(status == 200 and "PHP_OK " in body and "QUERY_STRING=x=unix" in body, "unix-socket.conf works")
        status, body = http(
            f"http://127.0.0.1:{port}/index.php?x=unixpost",
            data=b"a=unix+post",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        expect("REQUEST_METHOD=POST" in body and "POST_A=unix post" in body, "unix socket POST reaches PHP")
        print("SMOKE OK")
        return 0
    finally:
        docker("rm", "-f", nginr, fpm, check=False)
        docker("network", "rm", network, check=False)
        docker("volume", "rm", volume, check=False)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SmokeError as err:
        print(err, file=sys.stderr)
        raise SystemExit(1)
