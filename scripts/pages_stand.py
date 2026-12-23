#!/usr/bin/env python3
"""Собрать дерево GitHub Pages: apt/rpm, бейдж покрытия и история стенда.

Живой сайт скачивается целиком. Если на нём есть apt/rpm, пустое дерево
публиковать нельзя. Секреты не читает.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LIVE = "https://biowoolf.github.io/nginr/"


class PagesError(RuntimeError):
    """Дерево Pages нельзя собрать безопасно."""


def url_ok(url: str) -> bool:
    request = urllib.request.Request(url, method="HEAD")
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return 200 <= response.status < 300
    except urllib.error.URLError:
        return False


def live_has_packages(base: str = LIVE) -> bool:
    return url_ok(base + "apt/stable/Release") or url_ok(base + "rpm/stable/repodata/repomd.xml")


def fetch_live(dest: Path, base: str = LIVE) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    wget = shutil.which("wget")
    if wget is None:
        raise PagesError("для скачивания живого Pages нужен wget")
    completed = subprocess.run(
        [
            wget,
            "-r",
            "-np",
            "-nH",
            "--cut-dirs=1",
            "-P",
            str(dest),
            base,
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0 and not (dest / "index.html").is_file():
        raise PagesError((completed.stderr or completed.stdout or "wget не скачал Pages")[-800:])


def copy_tree(src: Path, dest: Path) -> None:
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(src, dest)


def has_packages(tree: Path) -> bool:
    return (tree / "apt").is_dir() or (tree / "rpm").is_dir()


def append_history(history_path: Path, report: dict[str, object]) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    if history_path.is_file():
        rows = json.loads(history_path.read_text(encoding="utf-8"))
    peers = report.get("peers") or {}
    for row in report.get("rows") or []:
        if not isinstance(row, dict):
            continue
        for peer, payload in (row.get("peers") or {}).items():
            if not isinstance(payload, dict):
                continue
            load = payload.get("load") or {}
            rows.append(
                {
                    "tag": report.get("tag") or "",
                    "commit": report.get("commit") or "",
                    "scenario": row.get("scenario"),
                    "peer": peer,
                    "peer_version": peers.get(peer, peer),
                    "rps": load.get("rps"),
                    "p95_ms": load.get("p95_ms"),
                    "errors": load.get("failures", load.get("errors")),
                    "match": row.get("match"),
                }
            )
    history_path.parent.mkdir(parents=True, exist_ok=True)
    history_path.write_text(json.dumps(rows, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return rows


def write_index(bench_dir: Path, rows: list[dict[str, object]]) -> None:
    lines = [
        "<!DOCTYPE html>",
        '<html lang="ru"><head><meta charset="utf-8"><title>Сравнение nginr</title></head><body>',
        "<h1>История сравнения</h1>",
        "<table border=1><tr><th>Тег</th><th>Сценарий</th><th>Участник</th><th>RPS</th><th>p95</th><th>Ошибки</th></tr>",
    ]
    for row in rows[-200:]:
        lines.append(
            "<tr>"
            f"<td>{row.get('tag') or 'ветка'}</td>"
            f"<td>{row.get('scenario')}</td>"
            f"<td>{row.get('peer')}</td>"
            f"<td>{row.get('rps') if row.get('rps') is not None else '—'}</td>"
            f"<td>{row.get('p95_ms') if row.get('p95_ms') is not None else '—'}</td>"
            f"<td>{row.get('errors') if row.get('errors') is not None else '—'}</td>"
            "</tr>"
        )
    lines.append("</table></body></html>")
    (bench_dir / "index.html").write_text("\n".join(lines) + "\n", encoding="utf-8")


def assemble(
    out: Path,
    live_dir: Path | None,
    coverage: Path | None,
    report: Path | None,
    require_packages: bool,
) -> None:
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    if live_dir is not None and live_dir.is_dir():
        for item in live_dir.iterdir():
            target = out / item.name
            if item.is_dir():
                shutil.copytree(item, target)
            else:
                shutil.copy2(item, target)
    if require_packages and not has_packages(out):
        raise PagesError("живой Pages содержит apt/rpm, а в дереве их нет")
    if coverage is not None and coverage.is_file():
        shutil.copy2(coverage, out / "coverage.json")
    bench = out / "bench"
    bench.mkdir(exist_ok=True)
    rows: list[dict[str, object]] = []
    if report is not None and report.is_file():
        payload = json.loads(report.read_text(encoding="utf-8"))
        rows = append_history(bench / "history.json", payload)
        shutil.copy2(report, bench / "latest.json")
    elif (bench / "history.json").is_file():
        rows = json.loads((bench / "history.json").read_text(encoding="utf-8"))
    write_index(bench, rows)
    (out / ".nojekyll").write_text("", encoding="utf-8")
    if not (out / "index.html").is_file():
        (out / "index.html").write_text(
            "<!DOCTYPE html><html lang=\"ru\"><body><p><a href=\"bench/\">Сравнение</a></p>"
            "<p><a href=\"coverage.json\">Покрытие</a></p></body></html>\n",
            encoding="utf-8",
        )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--live-dir", type=Path)
    parser.add_argument("--fetch-live", action="store_true")
    parser.add_argument("--coverage", type=Path)
    parser.add_argument("--report", type=Path)
    parser.add_argument("--keep-stand", type=Path, help="уже собранное дерево Pages, откуда взять bench и coverage")
    args = parser.parse_args()
    live_dir = args.live_dir
    require_packages = False
    fetched = None
    try:
        if args.fetch_live:
            require_packages = live_has_packages()
            fetched = args.out.parent / "live-pages"
            fetch_live(fetched)
            live_dir = fetched
            if require_packages and not has_packages(fetched):
                raise PagesError("не удалось сохранить apt/rpm с живого Pages")
        assemble(args.out, live_dir, args.coverage, args.report, require_packages)
        if args.keep_stand is not None and args.keep_stand.is_dir():
            for name in ("bench", "coverage.json"):
                src = args.keep_stand / name
                dest = args.out / name
                if src.is_dir():
                    copy_tree(src, dest)
                elif src.is_file():
                    shutil.copy2(src, dest)
    except PagesError as err:
        print(err, file=sys.stderr)
        return 1
    print(args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
