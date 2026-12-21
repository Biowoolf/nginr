#!/usr/bin/env python3
"""Check relative Markdown links in the repository documentation."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

LINK = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
SKIP_PREFIXES = ("http://", "https://", "mailto:", "file:", "#")
HISTORICAL = {
    "docs/optimization-log.md",
    "docs/optimization-plan.md",
    "docs/code-health-plan.md",
    "docs/next-steps.md",
}


def repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def markdown_files(root: Path) -> list[Path]:
    files = [root / "README.md", root / "CONTRIBUTING.md", root / "SECURITY.md"]
    files.extend(sorted((root / "docs").rglob("*.md")))
    files.extend(sorted((root / "packaging").rglob("*.md")))
    return [path for path in files if path.is_file()]


def target_path(source: Path, raw: str) -> Path | None:
    href = raw.strip()
    if not href or href.startswith(SKIP_PREFIXES):
        return None
    href = href.split()[0]
    href = href.split("#", 1)[0]
    if not href:
        return None
    return (source.parent / href).resolve()


def check(root: Path) -> list[str]:
    missing: list[str] = []
    root = root.resolve()
    for source in markdown_files(root):
        relative = source.relative_to(root).as_posix()
        if relative in HISTORICAL:
            continue
        text = source.read_text(encoding="utf-8")
        for match in LINK.finditer(text):
            target = target_path(source, match.group(1))
            if target is None:
                continue
            try:
                target.relative_to(root)
            except ValueError:
                missing.append(f"{source.relative_to(root)}: ссылка вне репозитория {match.group(1)}")
                continue
            if not target.exists():
                missing.append(f"{source.relative_to(root)}: нет файла {match.group(1)}")
    return missing


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=repo_root())
    args = parser.parse_args()
    missing = check(args.root)
    if missing:
        print("битые относительные ссылки:")
        for item in missing:
            print(f"  {item}")
        return 1
    print("относительные ссылки документации на месте")
    return 0


if __name__ == "__main__":
    sys.exit(main())
