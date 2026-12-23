#!/usr/bin/env python3
"""Установка собранного deb/rpm в контейнере и запрос к nginr.

Бинарник берётся из образа стенда или из --binary. Секреты не читает.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = os.environ.get("NGINR_BENCH_IMAGE", "nginr-bench:external")
NFPM_ARCHIVE = ROOT / "packaging" / "vendor" / "nfpm_2.49.2_Linux_x86_64.tar.gz"


def cargo_version() -> str:
    data = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
    version = data.get("package", {}).get("version")
    if not isinstance(version, str) or not version:
        raise SmokeError("Cargo.toml: package.version is missing")
    return version


class SmokeError(RuntimeError):
    """Пакет не установился или сервер не ответил."""


def run(cmd: list[str], check: bool = True, cwd: Path | None = None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(cmd, check=False, capture_output=True, text=True, cwd=cwd, env=env)
    if check and completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        raise SmokeError(f"{' '.join(cmd)}: {detail}")
    return completed


def docker(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return run(["docker", *args], check=check)


def extract_binary(dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    created = docker("create", IMAGE)
    container = created.stdout.strip()
    try:
        docker("cp", f"{container}:/src/target/release/nginr", str(dest))
    finally:
        docker("rm", "-f", container, check=False)


def unpack_nfpm(work: Path) -> Path:
    nfpm = work / "nfpm"
    with tarfile.open(NFPM_ARCHIVE, "r:gz") as archive:
        member = next(item for item in archive.getmembers() if Path(item.name).name == "nfpm")
        archive.extract(member, work)
        extracted = work / member.name
        if extracted != nfpm:
            extracted.replace(nfpm)
    nfpm.chmod(0o755)
    return nfpm


def nfpm_package(packager: str, dest: Path, work: Path, binary: Path) -> Path:
    dest.mkdir(parents=True, exist_ok=True)
    version = cargo_version()
    env_flags = [
        "-e",
        f"NGINR_VERSION={version}",
        "-e",
        "NGINR_RELEASE=1",
        "-e",
        "NGINR_ARCH=amd64",
    ]
    if os.name != "nt":
        nfpm = unpack_nfpm(work)
        target = ROOT / "target" / "release"
        target.mkdir(parents=True, exist_ok=True)
        shutil.copy2(binary, target / "nginr")
        env = os.environ.copy()
        env.update({"NGINR_VERSION": version, "NGINR_RELEASE": "1", "NGINR_ARCH": "amd64"})
        run(
            [str(nfpm), "package", "--config", "packaging/nfpm.yaml", "--packager", packager, "--target", str(dest)],
            cwd=ROOT,
            env=env,
        )
    else:
        docker(
            "run",
            "--rm",
            "-v",
            f"{ROOT}:/src",
            "-v",
            f"{binary.parent}:/binin:ro",
            "-v",
            f"{work}:/work",
            "-v",
            f"{dest}:/dist",
            "-w",
            "/src",
            *env_flags,
            "ubuntu:24.04",
            "bash",
            "-lc",
            "mkdir -p target/release && cp /binin/nginr target/release/nginr && "
            "tar -xzf packaging/vendor/nfpm_2.49.2_Linux_x86_64.tar.gz -C /work && "
            "chmod +x /work/nfpm && "
            f"/work/nfpm package --config packaging/nfpm.yaml --packager {packager} --target /dist",
        )
    matches = list(dest.glob(f"*.{packager}"))
    if not matches:
        raise SmokeError(f"nFPM не собрал {packager}")
    return matches[0]


DEB_SCRIPT = r"""
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq ca-certificates curl >/dev/null
dpkg -i /pkg/*.deb
test -x /usr/sbin/nginr
mkdir -p /var/lib/nginr/www /var/log/nginr
printf 'pkg-ok\n' > /var/lib/nginr/www/index.html
cat > /tmp/nginr.conf <<'EOF'
events { worker_connections 64; }
http {
    server {
        listen 127.0.0.1:8080;
        root /var/lib/nginr/www;
        location / { }
    }
}
EOF
NGINR_METRICS_LISTEN=127.0.0.1:9090 /usr/sbin/nginr /tmp/nginr.conf >/tmp/nginr.log 2>&1 &
for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
  if curl -fsS http://127.0.0.1:8080/ | grep -q pkg-ok && curl -fsS http://127.0.0.1:9090/healthz | grep -q ok; then
    echo PACKAGE_OK
    exit 0
  fi
  sleep 0.4
done
cat /tmp/nginr.log
exit 1
"""

RPM_SCRIPT = r"""
set -eu
if ! command -v curl >/dev/null 2>&1; then
  dnf install -y -q curl-minimal >/dev/null
fi
rpm -i /pkg/*.rpm
test -x /usr/sbin/nginr
mkdir -p /var/lib/nginr/www /var/log/nginr
printf 'pkg-ok\n' > /var/lib/nginr/www/index.html
cat > /tmp/nginr.conf <<'EOF'
events { worker_connections 64; }
http {
    server {
        listen 127.0.0.1:8080;
        root /var/lib/nginr/www;
        location / { }
    }
}
EOF
NGINR_METRICS_LISTEN=127.0.0.1:9090 /usr/sbin/nginr /tmp/nginr.conf >/tmp/nginr.log 2>&1 &
for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
  if curl -fsS http://127.0.0.1:8080/ | grep -q pkg-ok && curl -fsS http://127.0.0.1:9090/healthz | grep -q ok; then
    echo PACKAGE_OK
    exit 0
  fi
  sleep 0.4
done
cat /tmp/nginr.log
exit 1
"""


def install_and_probe(image: str, packages: Path, script: str) -> None:
    result = docker("run", "--rm", "-v", f"{packages}:/pkg:ro", image, "bash", "-lc", script)
    if "PACKAGE_OK" not in (result.stdout or ""):
        raise SmokeError((result.stdout or "") + (result.stderr or ""))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--skip-rpm", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        binary = args.binary or (work / "nginr")
        if args.binary is None:
            extract_binary(binary)
        nfpm_package("deb", work / "deb", work, binary)
        install_and_probe("ubuntu:24.04", work / "deb", DEB_SCRIPT)
        print("deb PACKAGE_OK")
        if not args.skip_rpm:
            nfpm_package("rpm", work / "rpm", work, binary)
            install_and_probe("rockylinux:9", work / "rpm", RPM_SCRIPT)
            print("rpm PACKAGE_OK")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SmokeError as err:
        print(err, file=sys.stderr)
        raise SystemExit(1)
