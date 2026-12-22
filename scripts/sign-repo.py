#!/usr/bin/env python3
"""Sign local apt/rpm repository metadata with an external GPG home.

The script never generates, prints or stores key material.  GNUPGHOME must
live outside this checkout.  Nothing is uploaded.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
_KEY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@+-]*$")


class SignRepoError(ValueError):
    """Raised when signing cannot proceed safely."""


def _inside_repo(path: Path) -> bool:
    try:
        path.resolve().relative_to(REPO_ROOT.resolve())
    except ValueError:
        return False
    return True


def _validate_key_id(key_id: str) -> str:
    if not _KEY_ID_RE.fullmatch(key_id):
        raise SignRepoError("invalid key id")
    return key_id


def _gpg(gpg_home: Path, args: list[str]) -> None:
    if _inside_repo(gpg_home):
        raise SignRepoError("GPG home must live outside this repository")
    env = os.environ.copy()
    env["GNUPGHOME"] = str(gpg_home)
    command = ["gpg", "--batch", "--yes", "--pinentry-mode", "loopback"]
    passphrase_file = os.environ.get("NGINR_GPG_PASSPHRASE_FILE", "")
    passphrase = os.environ.get("NGINR_GPG_PASSPHRASE", "")
    passphrase_path: Path | None = None
    passphrase_fd: int | None = None
    try:
        if passphrase_file:
            command.extend(["--passphrase-file", passphrase_file])
        elif passphrase:
            passphrase_fd, name = tempfile.mkstemp(
                prefix=".nginr-passphrase-",
                dir=gpg_home,
            )
            passphrase_path = Path(name)
            os.fchmod(passphrase_fd, 0o600)
            data = passphrase.encode("utf-8")
            offset = 0
            while offset < len(data):
                offset += os.write(passphrase_fd, data[offset:])
            os.lseek(passphrase_fd, 0, os.SEEK_SET)
            command.extend(["--passphrase-fd", str(passphrase_fd)])
        try:
            completed = subprocess.run(
                [*command, *args],
                check=False,
                capture_output=True,
                text=True,
                env=env,
                pass_fds=(passphrase_fd,) if passphrase_fd is not None else (),
            )
        except OSError as exc:
            raise SignRepoError(f"gpg failed: {exc}") from exc
    finally:
        if passphrase_path is not None:
            passphrase_path.unlink(missing_ok=True)
        if passphrase_fd is not None:
            os.close(passphrase_fd)
    if completed.returncode != 0:
        detail = completed.stderr.strip() or "gpg failed"
        raise SignRepoError(detail)


def sign_apt_repo(repo: Path, gpg_home: Path, key_id: str) -> None:
    key_id = _validate_key_id(key_id)
    if _inside_repo(gpg_home):
        raise SignRepoError("GPG home must live outside this repository")
    release = repo / "Release"
    if not release.is_file():
        raise SignRepoError(f"missing {release}")
    inrelease = repo / "InRelease"
    release_gpg = repo / "Release.gpg"
    if inrelease.exists():
        inrelease.unlink()
    if release_gpg.exists():
        release_gpg.unlink()
    _gpg(
        gpg_home,
        [
            "--local-user",
            key_id,
            "--clearsign",
            "--output",
            str(inrelease),
            str(release),
        ],
    )
    _gpg(
        gpg_home,
        [
            "--local-user",
            key_id,
            "--detach-sign",
            "--armor",
            "--output",
            str(release_gpg),
            str(release),
        ],
    )


def sign_rpm_repo(repo: Path, gpg_home: Path, key_id: str) -> None:
    key_id = _validate_key_id(key_id)
    if _inside_repo(gpg_home):
        raise SignRepoError("GPG home must live outside this repository")
    repomd = repo / "repodata" / "repomd.xml"
    if not repomd.is_file():
        raise SignRepoError(f"missing {repomd}")
    signature = repo / "repodata" / "repomd.xml.asc"
    if signature.exists():
        signature.unlink()
    _gpg(
        gpg_home,
        [
            "--local-user",
            key_id,
            "--detach-sign",
            "--armor",
            "--output",
            str(signature),
            str(repomd),
        ],
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=("apt", "rpm"))
    parser.add_argument("repo", type=Path)
    parser.add_argument("--gpg-home", default=os.environ.get("GNUPGHOME", ""))
    parser.add_argument("--key-id", default=os.environ.get("NGINR_REPO_KEY_ID", ""))
    args = parser.parse_args(argv)
    try:
        if not args.gpg_home:
            raise SignRepoError("GNUPGHOME or --gpg-home is required")
        if not args.key_id:
            raise SignRepoError("NGINR_REPO_KEY_ID or --key-id is required")
        _validate_key_id(args.key_id)
        gpg_home = Path(args.gpg_home)
        if not gpg_home.is_dir():
            raise SignRepoError(f"GPG home does not exist: {gpg_home}")
        if _inside_repo(gpg_home):
            raise SignRepoError("GPG home must live outside this repository")
        if args.kind == "apt":
            sign_apt_repo(args.repo, gpg_home, args.key_id)
        else:
            sign_rpm_repo(args.repo, gpg_home, args.key_id)
    except SignRepoError as exc:
        print(f"sign-repo: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
