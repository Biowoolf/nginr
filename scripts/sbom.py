#!/usr/bin/env python3
"""Deterministic CycloneDX 1.5 SBOM generator for nginr.

The SBOM is built from Cargo.lock and Cargo.toml only.  It does not run Cargo,
does not touch the network and has no third-party dependencies.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tomllib
import uuid
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote


REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_LOCKFILE = REPO_ROOT / "Cargo.lock"
DEFAULT_MANIFEST = REPO_ROOT / "Cargo.toml"

SBOM_TOOL_NAME = "nginr-sbom"
SBOM_TOOL_VERSION = "1.0.0"
SUPPORTED_LOCK_VERSIONS = frozenset({3, 4})

_DEPENDENCY_RE = re.compile(r"^(\S+)(?: (\S+))?(?: \((.+)\))?$")
_CHECKSUM_RE = re.compile(r"^[0-9a-f]{64}$")


class SbomError(ValueError):
    """Raised when Cargo.lock/Cargo.toml cannot be turned into an SBOM."""


@dataclass(frozen=True)
class LockPackage:
    name: str
    version: str
    source: str | None
    checksum: str | None
    dependencies: tuple[str, ...]


def purl(name: str, version: str) -> str:
    """Return a canonical package URL for a Cargo package."""
    return f"pkg:cargo/{quote(name, safe='._-~')}@{quote(version, safe='._-~')}"


def _load_toml(data: bytes, label: str) -> dict[str, Any]:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SbomError(f"{label}: not valid UTF-8: {exc}") from exc
    try:
        document = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise SbomError(f"{label}: invalid TOML: {exc}") from exc
    if not isinstance(document, dict):  # pragma: no cover - tomllib invariant
        raise SbomError(f"{label}: top-level TOML value is not a table")
    return document


def _parse_lock_packages(lock: dict[str, Any]) -> list[LockPackage]:
    lock_version = lock.get("version")
    if lock_version not in SUPPORTED_LOCK_VERSIONS:
        raise SbomError(
            f"Cargo.lock: unsupported lockfile version {lock_version!r} "
            f"(supported: {', '.join(str(v) for v in sorted(SUPPORTED_LOCK_VERSIONS))})"
        )
    raw_packages = lock.get("package")
    if not isinstance(raw_packages, list) or not raw_packages:
        raise SbomError("Cargo.lock: no [[package]] entries found")

    packages: list[LockPackage] = []
    for index, raw in enumerate(raw_packages):
        where = f"Cargo.lock: package[{index}]"
        if not isinstance(raw, dict):
            raise SbomError(f"{where}: entry is not a table")
        name = raw.get("name")
        version = raw.get("version")
        if not isinstance(name, str) or not name.strip():
            raise SbomError(f"{where}: missing or empty name")
        if name != name.strip():
            raise SbomError(f"{where}: name has surrounding whitespace")
        if not isinstance(version, str) or not version.strip():
            raise SbomError(f"{where}: missing or empty version")
        if version != version.strip():
            raise SbomError(f"{where}: version has surrounding whitespace")

        source = raw.get("source")
        if source is not None and (not isinstance(source, str) or not source):
            raise SbomError(f"{where}: source must be a non-empty string when present")
        checksum = raw.get("checksum")
        if checksum is not None:
            if not isinstance(checksum, str) or not _CHECKSUM_RE.fullmatch(checksum):
                raise SbomError(f"{where}: checksum must be 64 lowercase hex characters")

        raw_dependencies = raw.get("dependencies", [])
        if not isinstance(raw_dependencies, list) or not all(
            isinstance(item, str) and item.strip() for item in raw_dependencies
        ):
            raise SbomError(f"{where}: dependencies must be a list of non-empty strings")

        packages.append(
            LockPackage(
                name=name,
                version=version,
                source=source,
                checksum=checksum,
                dependencies=tuple(raw_dependencies),
            )
        )
    return packages


def _parse_dependency_spec(spec: str) -> tuple[str, str | None, str | None]:
    """Parse a Cargo.lock dependency string: name [version [ (source) ]]."""
    match = _DEPENDENCY_RE.fullmatch(spec.strip())
    if match is None:
        raise SbomError(f"Cargo.lock: malformed dependency reference {spec!r}")
    name, version, source = match.groups()
    if source is not None and not source.strip():
        raise SbomError(f"Cargo.lock: malformed dependency reference {spec!r}")
    return name, version, source


def _find_root_package(packages: list[LockPackage], root_name: str) -> LockPackage:
    roots = [pkg for pkg in packages if pkg.name == root_name and pkg.source is None]
    if len(roots) != 1:
        raise SbomError(
            f"Cargo.lock: expected exactly one local root package named {root_name!r} "
            f"without source, found {len(roots)}"
        )
    return roots[0]


def build_sbom(
    lock_bytes: bytes,
    manifest_bytes: bytes,
    version: str | None = None,
) -> dict[str, Any]:
    """Build the CycloneDX 1.5 document as a JSON-serialisable dict.

    ``version`` overrides ``[package].version`` from Cargo.toml for the
    metadata component.  No timestamp, host name, checkout path or other
    machine-specific data is written into the document.
    """
    lock_sha256 = hashlib.sha256(lock_bytes).hexdigest()
    lock = _load_toml(lock_bytes, "Cargo.lock")
    manifest = _load_toml(manifest_bytes, "Cargo.toml")

    manifest_package = manifest.get("package")
    if not isinstance(manifest_package, dict):
        raise SbomError("Cargo.toml: missing [package] table")
    root_name = manifest_package.get("name")
    manifest_version = manifest_package.get("version")
    if not isinstance(root_name, str) or not root_name.strip():
        raise SbomError("Cargo.toml: missing or empty [package].name")
    if not isinstance(manifest_version, str) or not manifest_version.strip():
        raise SbomError("Cargo.toml: missing or empty [package].version")
    if root_name != root_name.strip() or manifest_version != manifest_version.strip():
        raise SbomError("Cargo.toml: package name/version has surrounding whitespace")

    component_name = root_name
    if version is not None:
        if not isinstance(version, str) or not version.strip():
            raise SbomError("--version must not be empty")
        component_version = version.strip()
    else:
        component_version = manifest_version

    packages = sorted(
        _parse_lock_packages(lock),
        key=lambda pkg: (
            pkg.name,
            pkg.version,
            pkg.source or "",
            pkg.checksum or "",
            pkg.dependencies,
        ),
    )
    identities = [(pkg.name, pkg.version, pkg.source or "") for pkg in packages]
    if len(set(identities)) != len(identities):
        raise SbomError("Cargo.lock: duplicate package identity (name, version, source)")

    root_package = _find_root_package(packages, root_name)
    root_ref = purl(component_name, component_version)
    purl_counts = Counter(purl(pkg.name, pkg.version) for pkg in packages)

    refs_by_identity: dict[tuple[str, str, str], str] = {}
    for pkg in packages:
        identity = (pkg.name, pkg.version, pkg.source or "")
        base_purl = purl(pkg.name, pkg.version)
        if pkg is root_package:
            ref = root_ref
        elif purl_counts[base_purl] == 1 and base_purl != root_ref:
            ref = base_purl
        else:
            # Same name/version from different sources (or colliding with the
            # root component): add a stable identity suffix to keep bom-refs unique.
            digest = hashlib.sha256(
                "\0".join(identity).encode("utf-8")
            ).hexdigest()[:16]
            ref = f"{base_purl}#{digest}"
        refs_by_identity[identity] = ref

    by_name: dict[str, list[LockPackage]] = defaultdict(list)
    for pkg in packages:
        by_name[pkg.name].append(pkg)

    def resolve_dependency(spec: str, owner: LockPackage) -> str:
        dep_name, dep_version, dep_source = _parse_dependency_spec(spec)
        candidates = [pkg for pkg in by_name.get(dep_name, []) if pkg is not owner]
        if dep_version is not None:
            candidates = [pkg for pkg in candidates if pkg.version == dep_version]
        if dep_source is not None:
            candidates = [pkg for pkg in candidates if pkg.source == dep_source]
        if not candidates:
            raise SbomError(
                f"Cargo.lock: cannot resolve dependency {spec!r} "
                f"of {owner.name} {owner.version}"
            )
        if len(candidates) != 1:
            raise SbomError(
                f"Cargo.lock: ambiguous dependency {spec!r} "
                f"of {owner.name} {owner.version}"
            )
        target = candidates[0]
        return refs_by_identity[(target.name, target.version, target.source or "")]

    dependency_refs: dict[str, set[str]] = {root_ref: set()}
    for owner in packages:
        owner_ref = refs_by_identity[(owner.name, owner.version, owner.source or "")]
        dependency_refs.setdefault(owner_ref, set())
        for spec in owner.dependencies:
            dependency_refs[owner_ref].add(resolve_dependency(spec, owner))

    components: list[dict[str, Any]] = []
    for pkg in packages:
        if pkg is root_package:
            continue
        identity = (pkg.name, pkg.version, pkg.source or "")
        component: dict[str, Any] = {
            "type": "library",
            "bom-ref": refs_by_identity[identity],
            "name": pkg.name,
            "version": pkg.version,
            "purl": purl(pkg.name, pkg.version),
        }
        if pkg.checksum is not None:
            component["hashes"] = [{"alg": "SHA-256", "content": pkg.checksum}]
        if pkg.source is not None:
            component["properties"] = [
                {"name": "nginr:cargo:source", "value": pkg.source}
            ]
        components.append(component)

    root_component: dict[str, Any] = {
        "type": "application",
        "bom-ref": root_ref,
        "name": component_name,
        "version": component_version,
        "purl": purl(component_name, component_version),
    }

    dependencies = [
        {"ref": ref, "dependsOn": sorted(depends_on)}
        for ref, depends_on in sorted(dependency_refs.items())
    ]
    serial = uuid.uuid5(
        uuid.NAMESPACE_URL,
        f"nginr-sbom:{lock_sha256}:{component_name}:{component_version}",
    )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": SBOM_TOOL_NAME,
                        "version": SBOM_TOOL_VERSION,
                    }
                ]
            },
            "component": root_component,
            "properties": [
                {"name": "nginr:cargo-lock:sha256", "value": lock_sha256},
                {"name": "nginr:cargo-lock:file", "value": "Cargo.lock"},
                {"name": "nginr:license-status", "value": "pending-owner-decision"},
            ],
        },
        "components": components,
        "dependencies": dependencies,
    }


def render_sbom(document: dict[str, Any]) -> str:
    """Render a document deterministically (sorted keys, LF, trailing newline)."""
    return json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def generate_sbom(
    lockfile: Path = DEFAULT_LOCKFILE,
    manifest: Path = DEFAULT_MANIFEST,
    version: str | None = None,
) -> str:
    """Read the two inputs from disk and return the rendered SBOM."""
    return render_sbom(
        build_sbom(Path(lockfile).read_bytes(), Path(manifest).read_bytes(), version)
    )


def _argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Generate a deterministic CycloneDX 1.5 SBOM for nginr from "
            "Cargo.lock and Cargo.toml."
        )
    )
    parser.add_argument(
        "--lockfile",
        type=Path,
        default=DEFAULT_LOCKFILE,
        help="path to Cargo.lock (default: Cargo.lock next to the repository root)",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=DEFAULT_MANIFEST,
        help="path to Cargo.toml (default: Cargo.toml next to the repository root)",
    )
    parser.add_argument(
        "--version",
        default=None,
        help="override [package].version from Cargo.toml for the metadata component",
    )
    parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="output file (default or '-': write UTF-8 JSON to stdout)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _argument_parser().parse_args(argv)
    try:
        rendered = generate_sbom(args.lockfile, args.manifest, args.version)
        data = rendered.encode("utf-8")
        if args.output is None or args.output == "-":
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
        else:
            output = Path(args.output)
            if output.parent != Path(""):
                output.parent.mkdir(parents=True, exist_ok=True)
            output.write_bytes(data)
    except (OSError, SbomError) as exc:
        print(f"sbom.py: error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
