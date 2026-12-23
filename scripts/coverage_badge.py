#!/usr/bin/env python3
"""Собрать coverage.json для бейджа Shields endpoint.

Читает итог cargo-llvm-cov --json или готовый процент. Секреты не пишет.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def color_for(percent: float) -> str:
    if percent >= 80:
        return "brightgreen"
    if percent >= 60:
        return "green"
    if percent >= 40:
        return "yellow"
    return "red"


def percent_from_llvm(path: Path) -> float:
    payload = json.loads(path.read_text(encoding="utf-8"))
    totals = payload["data"][0]["totals"]["lines"]
    count = float(totals["count"])
    covered = float(totals["covered"])
    if count <= 0:
        return 0.0
    return 100.0 * covered / count


def badge_payload(percent: float) -> dict[str, object]:
    return {
        "schemaVersion": 1,
        "label": "coverage",
        "message": f"{percent:.1f}%",
        "color": color_for(percent),
    }


def stand_payload(matched: int, total: int) -> dict[str, object]:
    if total <= 0:
        raise ValueError("нет сценариев стенда")
    return {
        "schemaVersion": 1,
        "label": "stand",
        "message": f"{matched}/{total}",
        "color": "brightgreen" if matched == total else "red",
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--llvm-json", type=Path)
    parser.add_argument("--percent", type=float)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.llvm_json is not None:
        percent = percent_from_llvm(args.llvm_json)
    elif args.percent is not None:
        percent = args.percent
    else:
        raise SystemExit("нужен --llvm-json или --percent")
    payload = badge_payload(percent)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, ensure_ascii=False) + "\n", encoding="utf-8")
    print(payload["message"])


if __name__ == "__main__":
    main()
