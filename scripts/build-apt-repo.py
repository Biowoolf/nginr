#!/usr/bin/env python3
"""Build a local Debian flat repository from .deb packages.

The script writes Packages, Packages.gz and Release.  It does not generate
keys, does not sign metadata and does not publish anything.  Signing is a
separate step that requires an operator key outside this checkout.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import os
import sys
import tarfile
from datetime import datetime, timezone
from email.utils import format_datetime
from pathlib import Path


SUITES = ("stable", "rc", "security")


class AptRepoError(ValueError):
    """Raised when a package or output directory cannot be used."""


def _sha(algorithm: str, data: bytes) -> str:
    digest = hashlib.new(algorithm)
    digest.update(data)
    return digest.hexdigest()


def _file_hashes(path: Path) -> tuple[int, str, str, str]:
    data = path.read_bytes()
    return len(data), _sha("md5", data), _sha("sha1", data), _sha("sha256", data)


def _read_ar_members(path: Path) -> dict[str, bytes]:
    raw = path.read_bytes()
    if not raw.startswith(b"!<arch>\n"):
        raise AptRepoError(f"{path.name}: not a Debian package")
    offset = 8
    members: dict[str, bytes] = {}
    while offset + 60 <= len(raw):
        header = raw[offset : offset + 60]
        offset += 60
        name = header[0:16].decode("ascii", "replace").strip()
        size_text = header[48:58].decode("ascii", "replace").strip()
        try:
            size = int(size_text)
        except ValueError as exc:
            raise AptRepoError(f"{path.name}: broken ar header") from exc
        payload = raw[offset : offset + size]
        if len(payload) != size:
            raise AptRepoError(f"{path.name}: truncated ar member {name}")
        offset += size
        if size % 2 == 1:
            offset += 1
        members[name.rstrip("/")] = payload
    if not members:
        raise AptRepoError(f"{path.name}: empty ar archive")
    return members


def _control_text(members: dict[str, bytes], package: Path) -> str:
    control_name = next(
        (name for name in members if name.startswith("control.tar")),
        None,
    )
    if control_name is None:
        raise AptRepoError(f"{package.name}: missing control.tar")
    blob = members[control_name]
    mode = "r:gz" if control_name.endswith(".gz") else "r:"
    if control_name.endswith(".xz"):
        mode = "r:xz"
    try:
        with tarfile.open(fileobj=io.BytesIO(blob), mode=mode) as archive:
            for member in archive.getmembers():
                if Path(member.name).name == "control" and member.isfile():
                    extracted = archive.extractfile(member)
                    if extracted is None:
                        break
                    return extracted.read().decode("utf-8")
    except tarfile.TarError as exc:
        raise AptRepoError(f"{package.name}: cannot read control.tar") from exc
    raise AptRepoError(f"{package.name}: control file missing")


def parse_control(text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    current: str | None = None
    for line in text.splitlines():
        if not line:
            continue
        if line[0] in " \t" and current is not None:
            fields[current] += "\n" + line
            continue
        if ":" not in line:
            raise AptRepoError(f"invalid control line: {line}")
        key, value = line.split(":", 1)
        current = key
        fields[key] = value.strip()
    return fields


def package_stanza(path: Path, filename: str) -> str:
    members = _read_ar_members(path)
    fields = parse_control(_control_text(members, path))
    required = ("Package", "Version", "Architecture", "Maintainer", "Description")
    missing = [name for name in required if name not in fields]
    if missing:
        raise AptRepoError(f"{path.name}: missing {', '.join(missing)}")
    size, md5, sha1, sha256 = _file_hashes(path)
    lines = [
        f"Package: {fields['Package']}",
        f"Version: {fields['Version']}",
        f"Architecture: {fields['Architecture']}",
        f"Maintainer: {fields['Maintainer']}",
    ]
    for optional in ("Installed-Size", "Depends", "Section", "Priority", "Homepage"):
        if optional in fields:
            lines.append(f"{optional}: {fields[optional]}")
    lines.extend(
        [
            f"Filename: {filename}",
            f"Size: {size}",
            f"MD5sum: {md5}",
            f"SHA1: {sha1}",
            f"SHA256: {sha256}",
            f"Description: {fields['Description']}",
            "",
        ]
    )
    return "\n".join(lines)


def _release_date() -> str:
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch:
        stamp = datetime.fromtimestamp(int(epoch), tz=timezone.utc)
    else:
        stamp = datetime.now(timezone.utc)
    return format_datetime(stamp, usegmt=True)


def build_apt_repo(
    packages: list[Path],
    output: Path,
    suite: str = "rc",
    origin: str = "nginr",
    label: str = "nginr",
) -> Path:
    if suite not in SUITES:
        raise AptRepoError(f"suite must be one of {', '.join(SUITES)}")
    if not packages:
        raise AptRepoError("no .deb packages given")
    output.mkdir(parents=True, exist_ok=True)
    stanzas: list[str] = []
    copied: list[Path] = []
    for package in packages:
        package = Path(package)
        if package.suffix != ".deb" or not package.is_file():
            raise AptRepoError(f"not a .deb file: {package}")
        target = output / package.name
        if package.resolve() != target.resolve():
            target.write_bytes(package.read_bytes())
        copied.append(target)
        stanzas.append(package_stanza(target, package.name))
    packages_text = "\n".join(stanzas)
    packages_path = output / "Packages"
    packages_path.write_text(packages_text, encoding="utf-8", newline="\n")
    gz_path = output / "Packages.gz"
    with gz_path.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as handle:
            handle.write(packages_text.encode("utf-8"))
    release_lines = [
        f"Origin: {origin}",
        f"Label: {label}",
        f"Suite: {suite}",
        f"Codename: {suite}",
        "Architectures: amd64",
        "Components: main",
        "Description: local nginr apt repository",
        f"Date: {_release_date()}",
    ]
    for algorithm, key in (("md5", "MD5Sum"), ("sha1", "SHA1"), ("sha256", "SHA256")):
        release_lines.append(f"{key}:")
        for name in ("Packages", "Packages.gz"):
            path = output / name
            size, md5, sha1, sha256 = _file_hashes(path)
            digest = {"md5": md5, "sha1": sha1, "sha256": sha256}[algorithm]
            release_lines.append(f" {digest} {size} {name}")
    (output / "Release").write_text("\n".join(release_lines) + "\n", encoding="utf-8", newline="\n")
    return output


def _collect_packages(paths: list[Path]) -> list[Path]:
    found: list[Path] = []
    for path in paths:
        if path.is_dir():
            found.extend(sorted(path.glob("*.deb")))
        else:
            found.append(path)
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("packages", nargs="+", type=Path, help=".deb files or a directory")
    parser.add_argument("--out", required=True, type=Path, help="output directory")
    parser.add_argument("--suite", default="rc", choices=SUITES)
    parser.add_argument("--origin", default="nginr")
    parser.add_argument("--label", default="nginr")
    args = parser.parse_args(argv)
    try:
        build_apt_repo(
            _collect_packages(args.packages),
            args.out,
            suite=args.suite,
            origin=args.origin,
            label=args.label,
        )
    except AptRepoError as exc:
        print(f"build-apt-repo: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
