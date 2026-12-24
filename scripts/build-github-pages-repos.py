#!/usr/bin/env python3
"""Build GitHub Pages apt/rpm trees from downloaded release packages.

The helper classifies packages into stable, rc and security, writes repository
metadata and can sign that metadata with an external GPG home. It never
uploads, never generates keys and never prints secret values.
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import re
import subprocess
import sys
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = Path(__file__).resolve().parent
SUITES = ("stable", "rc", "security")
_DEB_RE = re.compile(
    r"^nginr_(?P<version>.+)-(?P<release>[1-9]\d*)_(?P<arch>[A-Za-z0-9]+)\.deb$"
)
_RPM_RE = re.compile(
    r"^nginr-(?P<version>.+)-(?P<release>[1-9]\d*)\.(?P<arch>[A-Za-z0-9_]+)\.rpm$"
)
_TAG_RE = re.compile(r"^v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-rc\.[1-9]\d*)?$")
_KEY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@+-]*$")


class PagesRepoError(ValueError):
    """Raised when Pages repositories cannot be assembled safely."""


def _load(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / filename)
    if spec is None or spec.loader is None:
        raise PagesRepoError(f"cannot load {filename}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _package_match(name: str):
    match = _DEB_RE.fullmatch(name) or _RPM_RE.fullmatch(name)
    if match is None:
        raise PagesRepoError(f"unexpected package name: {name}")
    return match


def package_version(name: str) -> str:
    return _package_match(name).group("version")


def package_release(name: str) -> int:
    return int(_package_match(name).group("release"))


def suite_for_package(name: str, tag: str, version: str | None = None) -> str:
    """Classify a package by its own tag and file name.

    ``version`` is the current crate version. Historical tags keep their own
    channel; the current version is checked separately by ``build_pages_repos``.
    """
    del version
    policy = _load("nginr_release_policy", "release_policy.py")
    try:
        return policy.repo_suite(tag, package_version(name), package_release(name))
    except policy.PolicyError as exc:
        raise PagesRepoError(str(exc)) from exc


def _inside_repo(path: Path) -> bool:
    try:
        path.resolve().relative_to(REPO_ROOT.resolve())
    except ValueError:
        return False
    return True


def collect_packages(assets: Path) -> list[tuple[str, Path]]:
    if not assets.is_dir():
        raise PagesRepoError(f"assets directory does not exist: {assets}")
    found: list[tuple[str, Path]] = []
    children = sorted(assets.iterdir())
    tag_dirs = [path for path in children if path.is_dir() and _TAG_RE.fullmatch(path.name)]
    if tag_dirs:
        for tag_dir in tag_dirs:
            for package in sorted(tag_dir.iterdir()):
                if package.suffix in {".deb", ".rpm"}:
                    found.append((tag_dir.name, package))
        return found
    raise PagesRepoError("assets must contain tag directories such as v0.1.0")


def _write_index(output: Path) -> None:
    docs = _load("nginr_pages_docs", "pages_docs.py")
    docs.write_site(output)


def _validate_key_id(key_id: str) -> str:
    if not _KEY_ID_RE.fullmatch(key_id):
        raise PagesRepoError("invalid key id")
    return key_id


def _export_public_key(gpg_home: Path, key_id: str, dest: Path) -> None:
    key_id = _validate_key_id(key_id)
    completed = subprocess.run(
        [
            "gpg",
            "--homedir",
            str(gpg_home),
            "--batch",
            "--armor",
            "--export",
            key_id,
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0 or "BEGIN PGP PUBLIC KEY BLOCK" not in completed.stdout:
        raise PagesRepoError("cannot export the release public key")
    dest.write_text(completed.stdout, encoding="utf-8", newline="\n")


def build_pages_repos(
    assets: Path,
    output: Path,
    version: str,
    *,
    gpg_home: Path | None = None,
    key_id: str = "",
    require_sign: bool = False,
) -> Path:
    policy = _load("nginr_release_policy", "release_policy.py")
    apt = _load("nginr_build_apt_repo", "build-apt-repo.py")
    rpm = _load("nginr_build_rpm_repo", "build-rpm-repo.py")
    sign = _load("nginr_sign_repo", "sign-repo.py")
    policy.check_version(version)

    grouped: dict[str, dict[str, list[Path]]] = {
        suite: {"deb": [], "rpm": []} for suite in SUITES
    }
    current_present = False
    for tag, package in collect_packages(assets):
        suite = suite_for_package(package.name, tag)
        try:
            policy.check_tag(tag, version)
        except policy.PolicyError:
            pass
        else:
            current_present = True
        kind = "deb" if package.suffix == ".deb" else "rpm"
        grouped[suite][kind].append(package)
    if not current_present:
        raise PagesRepoError(
            f"assets do not contain a release matching Cargo.toml version {version}"
        )

    if require_sign and (gpg_home is None or not key_id):
        raise PagesRepoError("signing requires --gpg-home and --key-id")
    if key_id:
        _validate_key_id(key_id)
    if gpg_home is not None and key_id and _inside_repo(gpg_home):
        raise PagesRepoError("GPG home must live outside this repository")

    output.mkdir(parents=True, exist_ok=True)
    built = False
    for suite in SUITES:
        debs = grouped[suite]["deb"]
        rpms = grouped[suite]["rpm"]
        if debs:
            apt_dir = output / "apt" / suite
            apt.build_apt_repo(debs, apt_dir, suite=suite)
            if gpg_home is not None and key_id:
                sign.sign_apt_repo(apt_dir, gpg_home, key_id)
            built = True
        if rpms:
            rpm_dir = output / "rpm" / suite
            rpm.build_rpm_repo(rpms, rpm_dir, suite=suite)
            if gpg_home is not None and key_id:
                sign.sign_rpm_repo(rpm_dir, gpg_home, key_id)
            built = True
    if not built:
        raise PagesRepoError("no .deb or .rpm packages found")
    if gpg_home is not None and key_id:
        _export_public_key(gpg_home, key_id, output / "nginr-archive-keyring.asc")
    _write_index(output)
    return output


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assets", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--version", required=True)
    parser.add_argument("--gpg-home", default=os.environ.get("GNUPGHOME", ""))
    parser.add_argument("--key-id", default=os.environ.get("NGINR_REPO_KEY_ID", ""))
    parser.add_argument("--require-sign", action="store_true")
    args = parser.parse_args(argv)
    try:
        gpg_home = Path(args.gpg_home) if args.gpg_home else None
        build_pages_repos(
            args.assets,
            args.out,
            args.version,
            gpg_home=gpg_home,
            key_id=args.key_id,
            require_sign=args.require_sign,
        )
    except (PagesRepoError, ValueError) as exc:
        print(f"build-github-pages-repos: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
