#!/usr/bin/env python3
"""SemVer, tag and security-rebuild checks for nginr releases.

The helper reads Cargo.toml and rust-toolchain.toml. It never creates a git
tag, never signs and never publishes. A security rebuild keeps the same
upstream version and only increments the package revision.
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MANIFEST = REPO_ROOT / "Cargo.toml"
DEFAULT_TOOLCHAIN = REPO_ROOT / "rust-toolchain.toml"
PINNED_TOOLCHAIN = "1.100.1"

_CORE = r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)"
_VERSION_RE = re.compile(rf"^{_CORE}(?:-rc\.[1-9]\d*)?$")
_STABLE_TAG_RE = re.compile(rf"^v({_CORE})$")
_RC_TAG_RE = re.compile(rf"^v({_CORE})-rc\.([1-9]\d*)$")
_CHANNEL_RE = re.compile(r'(?m)^channel\s*=\s*"([^"]+)"\s*$')


class PolicyError(ValueError):
    """Raised when a version, tag, toolchain or rebuild plan is rejected."""


def cargo_version(manifest: Path = DEFAULT_MANIFEST) -> str:
    data = tomllib.loads(manifest.read_text(encoding="utf-8"))
    version = data.get("package", {}).get("version")
    if not isinstance(version, str) or not version:
        raise PolicyError(f"{manifest}: package.version is missing")
    check_version(version)
    return version


def check_version(version: str) -> str:
    if not _VERSION_RE.fullmatch(version):
        raise PolicyError(
            f"version {version!r} is not SemVer X.Y.Z or X.Y.Z-rc.N"
        )
    return version


def repo_suite(tag: str, version: str, release: int = 1) -> str:
    """Return the apt/rpm channel for a tag and package revision."""
    kind = check_tag(tag, version)
    if parse_release(str(release)) >= 2:
        return "security"
    return kind


def check_tag(tag: str, version: str) -> str:
    check_version(version)
    stable = _STABLE_TAG_RE.fullmatch(tag)
    rc = _RC_TAG_RE.fullmatch(tag)
    if stable:
        if version != stable.group(1):
            raise PolicyError(
                f"tag {tag} does not match Cargo.toml version {version}"
            )
        return "stable"
    if rc:
        base, _n = rc.group(1), rc.group(2)
        if version == base or version == f"{base}-rc.{rc.group(2)}":
            return "rc"
        raise PolicyError(
            f"tag {tag} does not match Cargo.toml version {version}"
        )
    raise PolicyError(
        f"tag {tag!r} must be vX.Y.Z or vX.Y.Z-rc.N"
    )


def toolchain_channel(path: Path = DEFAULT_TOOLCHAIN) -> str:
    text = path.read_text(encoding="utf-8")
    match = _CHANNEL_RE.search(text)
    if match is None:
        raise PolicyError(f"{path}: channel is missing")
    return match.group(1)


def check_toolchain(path: Path = DEFAULT_TOOLCHAIN) -> str:
    channel = toolchain_channel(path)
    if channel != PINNED_TOOLCHAIN:
        raise PolicyError(
            f"toolchain channel {channel!r} is not pinned {PINNED_TOOLCHAIN}"
        )
    return channel


def parse_release(value: str) -> int:
    if not re.fullmatch(r"[1-9]\d*", value):
        raise PolicyError(f"package release {value!r} must be an integer >= 1")
    return int(value)


def next_release(current: int) -> int:
    if current < 1:
        raise PolicyError("package release must be >= 1")
    return current + 1


def rebuild_plan(
    version: str,
    release: int,
    *,
    security: bool,
) -> dict[str, str | int | bool]:
    check_version(version)
    if release < 1:
        raise PolicyError("package release must be >= 1")
    if security and release < 2:
        raise PolicyError(
            "security rebuild keeps the same version and needs package release >= 2"
        )
    return {
        "version": version,
        "release": release,
        "security": security,
        "tag_moved": False,
        "publishes": False,
    }


def _print_plan(plan: dict[str, str | int | bool]) -> None:
    print(f"NGINR_VERSION={plan['version']}")
    print(f"NGINR_RELEASE={plan['release']}")
    print("tag_moved=false")
    print("publishes=false")
    if plan["security"]:
        print("kind=security-rebuild")
    else:
        print("kind=package-build")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check nginr SemVer, release tags and security rebuilds."
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=DEFAULT_MANIFEST,
        help="Cargo.toml path",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("check-version", help="accept Cargo.toml SemVer")
    tag_parser = sub.add_parser("check-tag", help="match a git tag to Cargo.toml")
    tag_parser.add_argument("--tag", required=True)
    suite_parser = sub.add_parser(
        "suite", help="print apt/rpm channel for a tag and package revision"
    )
    suite_parser.add_argument("--tag", required=True)
    suite_parser.add_argument("--release", default="1")
    toolchain_parser = sub.add_parser(
        "check-toolchain", help="require the pinned rust-toolchain channel"
    )
    toolchain_parser.add_argument(
        "--file",
        type=Path,
        default=DEFAULT_TOOLCHAIN,
    )
    next_parser = sub.add_parser(
        "next-release", help="print the next package revision"
    )
    next_parser.add_argument("--current", required=True)
    plan_parser = sub.add_parser(
        "rebuild-plan",
        help="print a same-version package rebuild; never tags or publishes",
    )
    plan_parser.add_argument("--release", required=True)
    plan_parser.add_argument(
        "--security",
        action="store_true",
        help="require release >= 2 and keep the upstream version",
    )

    args = parser.parse_args(argv)
    try:
        if args.command == "check-version":
            print(cargo_version(args.manifest))
        elif args.command == "check-tag":
            version = cargo_version(args.manifest)
            kind = check_tag(args.tag, version)
            print(f"{kind} {args.tag} matches {version}")
        elif args.command == "suite":
            version = cargo_version(args.manifest)
            print(repo_suite(args.tag, version, parse_release(args.release)))
        elif args.command == "check-toolchain":
            print(check_toolchain(args.file))
        elif args.command == "next-release":
            print(next_release(parse_release(args.current)))
        elif args.command == "rebuild-plan":
            version = cargo_version(args.manifest)
            plan = rebuild_plan(
                version,
                parse_release(args.release),
                security=args.security,
            )
            _print_plan(plan)
        else:
            raise PolicyError(f"unknown command {args.command}")
    except PolicyError as exc:
        print(exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
