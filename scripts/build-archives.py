#!/usr/bin/env python3
"""Build deterministic release archives (tar.gz / zip) for nginr binaries.

The archive has one top-level directory, ``nginr-v<version>-<target>/``,
containing ``bin/nginr`` (``bin/nginr.exe`` for Windows targets), the README,
``docs/user.md``, the manual pages, the example configuration and the
available legal/changelog files.  Everything is read from the repository this
script lives in (or from ``--repo-root``).

Only the Python standard library is used.  Every mutable piece of metadata is
normalised so that running the script twice, at different wall-clock times,
from different output directories and with different source-file mtimes,
produces byte-identical archives:

* tar members are sorted, owned by uid/gid 0 (``root``/``root``), have one
  fixed mtime (``--commit-epoch`` or ``SOURCE_DATE_EPOCH``) and fixed modes;
* the gzip wrapper uses ``mtime=0`` and an empty file name, so its header does
  not contain a timestamp or the output path;
* zip entries use a fixed DOS timestamp derived from the same epoch, Unix
  permission bits, forward-slash names and deflate level 9.

``LICENSE`` at the repository root is required: without it the build fails
with a clear error.  ``--allow-missing-license`` is an explicit escape hatch
for non-publishable prototype/rehearsal archives only; it never invents a
license file.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import os
import re
import sys
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path


DEFAULT_REPO_ROOT = Path(__file__).resolve().parents[1]

# 1980-01-01T00:00:00Z, the earliest timestamp a DOS zip header can store.
# Used only when neither --commit-epoch nor SOURCE_DATE_EPOCH is provided; it
# is a fixed value so that an unconfigured build is still reproducible.
DEFAULT_EPOCH = 315532800
# 2100-01-01T00:00:00Z.  Keeps tar/PAX, zip clamping and time.gmtime on every
# supported platform in a well-defined range.
MAX_EPOCH = 4102444800

TARGET_FORMATS = {
    "x86_64-unknown-linux-gnu": "tar.gz",
    "aarch64-unknown-linux-gnu": "tar.gz",
    "x86_64-unknown-linux-musl": "tar.gz",
    "aarch64-unknown-linux-musl": "tar.gz",
    "i686-unknown-linux-gnu": "tar.gz",
    "armv7-unknown-linux-gnueabihf": "tar.gz",
    "x86_64-pc-windows-msvc": "zip",
    "aarch64-pc-windows-msvc": "zip",
    "i686-pc-windows-msvc": "zip",
}
FORMATS = ("tar.gz", "zip")

# SemVer-ish: MAJOR.MINOR.PATCH with optional -prerelease / +build.  A single
# leading "v" (git-tag style) is accepted and stripped.
_SEMVER_RE = re.compile(
    r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
_COMMIT_RE = re.compile(r"[0-9A-Fa-f]{7,64}")
_EPOCH_RE = re.compile(r"[0-9]+")

_BINARY_MODE = 0o755
_DOC_MODE = 0o644
_DIR_MODE = 0o755

# Files that must be present in the repository root.
_REQUIRED_DOCS = ("README.md", "docs/user.md")
# Files copied when present.  CHANGELOG* is optional in this repository.
_OPTIONAL_ROOT_FILES = (
    "CHANGELOG.md",
    "CHANGELOG",
    "CHANGELOG.txt",
    "NOTICE",
    "config.example.conf",
    "config.example.toml",
)
_MAN_DIR = "docs/man"


class ArchiveError(ValueError):
    """Raised for invalid inputs or a repository that cannot be archived."""


class MissingLicenseError(ArchiveError):
    """Raised when the repository has no root LICENSE and no prototype flag."""


class _Entry:
    __slots__ = ("arcname", "source", "mode", "is_dir")

    def __init__(
        self, arcname: str, source: Path | None, mode: int, is_dir: bool = False
    ) -> None:
        self.arcname = arcname
        self.source = source
        self.mode = mode
        self.is_dir = is_dir


def validate_version(version: str) -> str:
    """Return the version without a leading ``v`` or raise ArchiveError."""
    if not isinstance(version, str) or not version:
        raise ArchiveError("version must be a non-empty SemVer string like 0.1.0")
    candidate = version[1:] if version.startswith("v") else version
    if not _SEMVER_RE.fullmatch(candidate):
        raise ArchiveError(
            f"invalid version {version!r}: expected SemVer MAJOR.MINOR.PATCH "
            "with optional -prerelease/+build (for example 0.1.0 or 0.1.0-rc.1)"
        )
    return candidate


def validate_target(target: str) -> str:
    """Return ``target`` when it is an allow-listed release target."""
    if not isinstance(target, str) or target not in TARGET_FORMATS:
        supported = ", ".join(sorted(TARGET_FORMATS))
        raise ArchiveError(
            f"unsupported target {target!r}; supported targets: {supported}"
        )
    return target


def resolve_format(target: str, archive_format: str | None = None) -> str:
    """Return the explicit format or the default for an allow-listed target."""
    validate_target(target)
    if archive_format is None:
        return TARGET_FORMATS[target]
    if archive_format not in FORMATS:
        raise ArchiveError(
            f"unsupported archive format {archive_format!r}; expected one of {', '.join(FORMATS)}"
        )
    return archive_format


def validate_commit(commit: str | None) -> str | None:
    """Validate an optional hex commit id (7..64 chars); return it lowercased."""
    if commit is None:
        return None
    if not isinstance(commit, str) or not _COMMIT_RE.fullmatch(commit):
        raise ArchiveError(
            f"invalid commit {commit!r}: expected 7 to 64 hexadecimal characters"
        )
    return commit.lower()


def parse_epoch(value: int | str) -> int:
    """Parse a Unix timestamp within the supported range or raise ArchiveError."""
    if isinstance(value, bool):
        raise ArchiveError(f"invalid epoch {value!r}: expected a non-negative integer")
    if isinstance(value, int):
        epoch = value
    elif isinstance(value, str) and _EPOCH_RE.fullmatch(value):
        epoch = int(value)
    else:
        raise ArchiveError(f"invalid epoch {value!r}: expected a non-negative integer")
    if epoch < 0 or epoch > MAX_EPOCH:
        raise ArchiveError(
            f"invalid epoch {value!r}: expected 0..{MAX_EPOCH} seconds since 1970-01-01 UTC"
        )
    return epoch


def resolve_epoch(commit_epoch: int | str | None = None) -> int:
    """Resolve the archive mtime: --commit-epoch, then SOURCE_DATE_EPOCH, then default."""
    if commit_epoch is not None:
        return parse_epoch(commit_epoch)
    environment = os.environ.get("SOURCE_DATE_EPOCH")
    if environment is not None and environment.strip():
        try:
            return parse_epoch(environment.strip())
        except ArchiveError as exc:
            raise ArchiveError(f"invalid SOURCE_DATE_EPOCH: {exc}") from exc
    return DEFAULT_EPOCH


def sha256_file(path: Path | str) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_file(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


def _binary_arcname(target: str) -> str:
    return "bin/nginr.exe" if "windows" in target else "bin/nginr"


def _collect_files(
    binary: Path, target: str, repo_root: Path, allow_missing_license: bool
) -> dict[str, tuple[Path, int]]:
    """Map archive-relative POSIX names to (source path, mode)."""
    files: dict[str, tuple[Path, int]] = {}

    def add(relative: str, source: Path, mode: int) -> None:
        if relative in files:
            raise ArchiveError(f"duplicate archive member {relative!r}")
        files[relative] = (source, mode)

    if not binary.is_file():
        raise ArchiveError(f"binary does not exist or is not a regular file: {binary}")
    add(_binary_arcname(target), binary, _BINARY_MODE)

    for relative in _REQUIRED_DOCS:
        source = repo_root / relative
        if not _is_file(source):
            raise ArchiveError(
                f"required documentation file not found: {source} "
                "(run from a full repository checkout)"
            )
        add(relative, source, _DOC_MODE)

    license_path = repo_root / "LICENSE"
    if _is_file(license_path):
        add("LICENSE", license_path, _DOC_MODE)
    elif not allow_missing_license:
        raise MissingLicenseError(
            f"LICENSE not found at {license_path}: refusing to build a release "
            "archive without the project license. The owner must add LICENSE "
            "before release. For a non-publishable prototype/rehearsal only, "
            "pass --allow-missing-license (no license file will be invented)."
        )

    for relative in _OPTIONAL_ROOT_FILES:
        source = repo_root / relative
        if _is_file(source):
            add(relative, source, _DOC_MODE)

    man_root = repo_root / _MAN_DIR
    if man_root.is_dir():
        for directory, dirnames, filenames in os.walk(man_root, followlinks=False):
            dirnames.sort()
            filenames.sort()
            for filename in filenames:
                source = Path(directory) / filename
                if source.is_symlink() or not source.is_file():
                    continue
                relative = source.relative_to(repo_root).parts
                add("/".join(relative), source, _DOC_MODE)

    return files


def _entries(
    files: dict[str, tuple[Path, int]], prefix: str
) -> list[_Entry]:
    """Return sorted directory and file entries with the top-level prefix."""
    directories = {""}
    for relative in files:
        parts = relative.split("/")
        for index in range(1, len(parts)):
            directories.add("/".join(parts[:index]))

    entries: list[_Entry] = []
    for directory in sorted(directories):
        arcname = prefix if not directory else f"{prefix}/{directory}"
        entries.append(_Entry(arcname, None, _DIR_MODE, is_dir=True))
    for relative in sorted(files):
        source, mode = files[relative]
        entries.append(_Entry(f"{prefix}/{relative}", source, mode))

    entries.sort(key=lambda entry: entry.arcname)
    names = [entry.arcname for entry in entries]
    if len(names) != len(set(names)):
        raise ArchiveError("archive member names are not unique")
    for entry in entries:
        if (
            entry.arcname.startswith("/")
            or "\\" in entry.arcname
            or ".." in entry.arcname.split("/")
        ):
            raise ArchiveError(f"unsafe archive member name: {entry.arcname!r}")
    return entries


def zip_date_time(epoch: int) -> tuple[int, int, int, int, int, int]:
    """Return a deterministic DOS timestamp (UTC, even seconds) for ``epoch``."""
    epoch = parse_epoch(epoch)
    if epoch < DEFAULT_EPOCH:
        return (1980, 1, 1, 0, 0, 0)
    moment = time.gmtime(epoch)
    if moment.tm_year > 2107:
        return (2107, 12, 31, 23, 59, 58)
    return (
        moment.tm_year,
        moment.tm_mon,
        moment.tm_mday,
        moment.tm_hour,
        moment.tm_min,
        moment.tm_sec - (moment.tm_sec % 2),
    )


def _write_tar_gz(destination: Path, entries: list[_Entry], epoch: int) -> None:
    with destination.open("wb") as raw:
        # filename="" is essential: the default would copy the output path into
        # the gzip FNAME field.  mtime=0 keeps the wrapper header time-neutral;
        # the archive members carry the requested epoch instead.
        with gzip.GzipFile(
            filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=9
        ) as compressed:
            with tarfile.open(
                fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT
            ) as archive:
                for entry in entries:
                    info = tarfile.TarInfo(entry.arcname)
                    info.mtime = epoch
                    info.mode = entry.mode
                    info.uid = 0
                    info.gid = 0
                    info.uname = "root"
                    info.gname = "root"
                    info.type = tarfile.DIRTYPE if entry.is_dir else tarfile.REGTYPE
                    info.pax_headers = {}
                    if entry.is_dir:
                        info.size = 0
                        archive.addfile(info)
                    else:
                        assert entry.source is not None
                        with entry.source.open("rb") as source:
                            info.size = os.fstat(source.fileno()).st_size
                            archive.addfile(info, source)


def _write_zip(destination: Path, entries: list[_Entry], epoch: int) -> None:
    date_time = zip_date_time(epoch)
    with zipfile.ZipFile(
        destination,
        mode="w",
        compression=zipfile.ZIP_DEFLATED,
        compresslevel=9,
    ) as archive:
        for entry in entries:
            if entry.is_dir:
                info = zipfile.ZipInfo(entry.arcname + "/", date_time=date_time)
                info.create_system = 3  # Unix, so external_attr carries modes
                info.compress_type = zipfile.ZIP_STORED
                info.external_attr = ((0o040000 | entry.mode) << 16) | 0x10
                info.comment = b""
                info.extra = b""
                archive.writestr(
                    info, b"", compress_type=zipfile.ZIP_STORED, compresslevel=0
                )
            else:
                assert entry.source is not None
                info = zipfile.ZipInfo(entry.arcname, date_time=date_time)
                info.create_system = 3
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = (0o100000 | entry.mode) << 16
                info.comment = b""
                info.extra = b""
                archive.writestr(
                    info,
                    entry.source.read_bytes(),
                    compress_type=zipfile.ZIP_DEFLATED,
                    compresslevel=9,
                )


def build_archive(
    binary: Path | str,
    version: str,
    target: str,
    out_dir: Path | str,
    *,
    commit: str | None = None,
    commit_epoch: int | str | None = None,
    archive_format: str | None = None,
    allow_missing_license: bool = False,
    repo_root: Path | str | None = None,
) -> Path:
    """Build the deterministic release archive and return its path.

    ``archive_format`` defaults to ``tar.gz`` for Linux targets and ``zip``
    for Windows targets.  ``commit`` is validated (hex, 7..64 chars) but is
    not embedded or used to compute the epoch; pass ``commit_epoch`` (or set
    SOURCE_DATE_EPOCH) for a timestamp tied to the source revision.
    """
    normalized_version = validate_version(version)
    validate_commit(commit)  # validated only; the archive layout has no commit file
    resolved_target = validate_target(target)
    resolved_format = resolve_format(resolved_target, archive_format)
    epoch = resolve_epoch(commit_epoch)

    root = DEFAULT_REPO_ROOT if repo_root is None else Path(repo_root)
    if not root.is_dir():
        raise ArchiveError(f"repository root does not exist or is not a directory: {root}")
    binary_path = Path(binary)
    files = _collect_files(binary_path, resolved_target, root, allow_missing_license)
    prefix = f"nginr-v{normalized_version}-{resolved_target}"
    entries = _entries(files, prefix)

    output_dir = Path(out_dir)
    if output_dir.exists() and not output_dir.is_dir():
        raise ArchiveError(f"output path exists and is not a directory: {output_dir}")
    destination = output_dir / f"{prefix}.{resolved_format}"
    if destination.exists() and destination.is_dir():
        raise ArchiveError(f"output archive path is a directory: {destination}")
    output_dir.mkdir(parents=True, exist_ok=True)

    handle, temporary_name = tempfile.mkstemp(
        prefix=destination.name + ".", suffix=".tmp", dir=output_dir
    )
    os.close(handle)
    temporary = Path(temporary_name)
    try:
        if resolved_format == "tar.gz":
            _write_tar_gz(temporary, entries, epoch)
        else:
            _write_zip(temporary, entries, epoch)
        os.chmod(temporary, 0o644)
        os.replace(temporary, destination)
    except BaseException:
        try:
            temporary.unlink()
        except OSError:
            pass
        raise
    return destination


def _argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Build a deterministic nginr release archive (tar.gz for Linux "
            "targets, zip for Windows targets). Repository docs, man pages, "
            "LICENSE/NOTICE/CHANGELOG and examples are copied when present; "
            "a root LICENSE is required unless --allow-missing-license is set."
        ),
        epilog=(
            "The archive timestamp is --commit-epoch, else SOURCE_DATE_EPOCH, "
            f"else the fixed fallback {DEFAULT_EPOCH} (1980-01-01 UTC). "
            "The gzip header always has mtime=0 and no file name. Exit code 2 "
            "means validation or packaging failed."
        ),
    )
    parser.add_argument("--binary", required=True, type=Path, help="path to the built nginr binary")
    parser.add_argument("--version", required=True, help="SemVer version (X.Y.Z, optional leading v)")
    parser.add_argument("--target", required=True, help="Rust target triple, e.g. x86_64-unknown-linux-gnu")
    parser.add_argument("--out", required=True, type=Path, help="output directory (created if missing)")
    parser.add_argument(
        "--format",
        dest="archive_format",
        choices=FORMATS,
        default=None,
        help="archive format (default: tar.gz for Linux, zip for Windows targets)",
    )
    parser.add_argument(
        "--commit",
        default=None,
        help="optional hex commit id (7..64 chars): validated and echoed in the summary",
    )
    parser.add_argument(
        "--commit-epoch",
        default=None,
        help="Unix timestamp of the source commit; overrides SOURCE_DATE_EPOCH",
    )
    parser.add_argument(
        "--allow-missing-license",
        action="store_true",
        help="prototype only: allow an archive without LICENSE (never invents one)",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=None,
        help="repository root to read docs/legal files from (default: script's repository)",
    )
    output = parser.add_mutually_exclusive_group()
    output.add_argument(
        "--print-sha256",
        "--sha256",
        action="store_true",
        help="print only the archive SHA-256 on stdout",
    )
    output.add_argument("--quiet", action="store_true", help="print nothing on success")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _argument_parser().parse_args(argv)
    try:
        normalized_commit = validate_commit(args.commit)
        epoch = resolve_epoch(args.commit_epoch)
        archive = build_archive(
            args.binary,
            args.version,
            args.target,
            args.out,
            commit=normalized_commit,
            commit_epoch=epoch,
            archive_format=args.archive_format,
            allow_missing_license=args.allow_missing_license,
            repo_root=args.repo_root,
        )
        digest = sha256_file(archive)
    except (ArchiveError, OSError) as exc:
        print(f"build-archives.py: error: {exc}", file=sys.stderr)
        return 2

    root = DEFAULT_REPO_ROOT if args.repo_root is None else Path(args.repo_root)
    if args.allow_missing_license and not (root / "LICENSE").is_file():
        print(
            "build-archives.py: warning: LICENSE is missing; this is a "
            "non-publishable prototype archive built with --allow-missing-license",
            file=sys.stderr,
        )

    if args.quiet:
        return 0
    if args.print_sha256:
        print(digest)
        return 0
    version = validate_version(args.version)
    target = validate_target(args.target)
    archive_format = resolve_format(target, args.archive_format)
    print(f"archive: {archive}")
    print(f"sha256: {digest}")
    print(f"format: {archive_format}")
    print(f"version: {version}")
    print(f"target: {target}")
    print(f"epoch: {epoch}")
    if normalized_commit is not None:
        print(f"commit: {normalized_commit}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
