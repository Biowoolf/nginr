#!/usr/bin/env python3
"""Build a local RPM repository from .rpm packages.

The script copies packages and runs createrepo_c.  It does not generate keys,
does not sign repomd.xml and does not publish anything.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path


SUITES = ("stable", "rc", "security")


class RpmRepoError(ValueError):
    """Raised when packages or createrepo_c cannot be used."""


def build_rpm_repo(packages: list[Path], output: Path, suite: str = "rc") -> Path:
    if suite not in SUITES:
        raise RpmRepoError(f"suite must be one of {', '.join(SUITES)}")
    if not packages:
        raise RpmRepoError("no .rpm packages given")
    createrepo = shutil.which("createrepo_c") or shutil.which("createrepo")
    if createrepo is None:
        raise RpmRepoError("createrepo_c is required")
    output.mkdir(parents=True, exist_ok=True)
    for package in packages:
        package = Path(package)
        if package.suffix != ".rpm" or not package.is_file():
            raise RpmRepoError(f"not a .rpm file: {package}")
        target = output / package.name
        if package.resolve() != target.resolve():
            shutil.copy2(package, target)
    command = [createrepo, "--quiet", str(output)]
    completed = subprocess.run(command, check=False, capture_output=True, text=True)
    if completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip() or "createrepo failed"
        raise RpmRepoError(detail)
    (output / "SUITE").write_text(suite + "\n", encoding="utf-8", newline="\n")
    return output


def _collect_packages(paths: list[Path]) -> list[Path]:
    found: list[Path] = []
    for path in paths:
        if path.is_dir():
            found.extend(sorted(path.glob("*.rpm")))
        else:
            found.append(path)
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("packages", nargs="+", type=Path, help=".rpm files or a directory")
    parser.add_argument("--out", required=True, type=Path, help="output directory")
    parser.add_argument("--suite", default="rc", choices=SUITES)
    args = parser.parse_args(argv)
    try:
        build_rpm_repo(_collect_packages(args.packages), args.out, suite=args.suite)
    except RpmRepoError as exc:
        print(f"build-rpm-repo: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
