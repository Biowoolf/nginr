#!/usr/bin/env python3
"""Write deterministic SHA-256 checksum lines for a release artifact directory.

Lines have the ``sha256sum -c`` format (``<hex>  <relative/path>``), are sorted
by the POSIX-style relative path and end with LF.  Only regular files are
included.  Checksum files and the output file itself are never checksummed.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import stat
import sys
from pathlib import Path


_CHUNK_SIZE = 1024 * 1024
_CHECKSUM_NAMES = frozenset(
    {
        "sha256sums",
        "sha256sums.txt",
        "sha256sum",
        "sha256sum.txt",
    }
)
_CHECKSUM_SUFFIXES = (
    ".sha256",
    ".sha256sum",
    ".sha256sums",
    ".sha256.txt",
)


class ChecksumError(ValueError):
    """Raised when the artifact directory or an artifact name is unusable."""


def is_checksum_file(name: str) -> bool:
    """Return True for conventional SHA-256 checksum file names."""
    lowered = name.lower()
    return lowered in _CHECKSUM_NAMES or lowered.endswith(_CHECKSUM_SUFFIXES)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(_CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _normalized(path: Path) -> str:
    return os.path.normcase(os.path.realpath(os.path.abspath(path)))


def generate_checksums(
    artifact_dir: Path | str, output: Path | str | None = None
) -> str:
    """Return the checksum file contents for ``artifact_dir``.

    ``output`` (if given) is excluded even when it does not have a checksum-like
    name.  It may be located inside or outside ``artifact_dir``.
    """
    root = Path(artifact_dir)
    if not root.is_dir():
        raise ChecksumError(f"artifact directory does not exist or is not a directory: {root}")
    excluded_output: str | None = None
    if output is not None and str(output) != "-":
        excluded_output = _normalized(Path(output))

    entries: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        for filename in filenames:
            path = Path(dirpath) / filename
            if is_checksum_file(filename):
                continue
            if excluded_output is not None and _normalized(path) == excluded_output:
                continue
            try:
                mode = path.lstat().st_mode
            except OSError as exc:
                raise ChecksumError(f"cannot stat artifact {path}: {exc}") from exc
            if not stat.S_ISREG(mode):
                continue
            relative = path.relative_to(root).as_posix()
            if "\n" in relative or "\r" in relative:
                raise ChecksumError(
                    f"artifact name contains a line break and cannot be listed: {relative!r}"
                )
            entries.append((relative, path))

    entries.sort(key=lambda item: item[0])
    return "".join(
        f"{sha256_file(path)}  {relative}\n" for relative, path in entries
    )


def write_checksums(
    artifact_dir: Path | str, output: Path | str | None = None
) -> None:
    """Write the checksum listing to ``output`` or stdout when output is None/'-'."""
    data = generate_checksums(artifact_dir, output).encode("utf-8")
    if output is None or str(output) == "-":
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
        return
    output_path = Path(output)
    if output_path.parent != Path(""):
        output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(data)


def _argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Write deterministic SHA-256 checksums for regular files in an "
            "artifact directory (output and checksum files are excluded)."
        )
    )
    parser.add_argument(
        "artifacts",
        type=Path,
        help="directory containing release artifacts (searched recursively)",
    )
    parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="output file (default or '-': write to stdout)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _argument_parser().parse_args(argv)
    try:
        write_checksums(args.artifacts, args.output)
    except (OSError, ChecksumError) as exc:
        print(f"release_checksums.py: error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
