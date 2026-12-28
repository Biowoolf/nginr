#!/usr/bin/env python3
"""Собрать дерево GitHub Pages: документация, apt/rpm, бейджи, графики покрытия и сравнения.

Живой сайт скачивается целиком. Если на нём есть apt/rpm, пустое дерево
публиковать нельзя. Секреты не читает.
"""

from __future__ import annotations

import argparse
import ctypes
import gzip
import html
import json
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = Path(__file__).resolve().parent
LIVE = "https://biowoolf.github.io/nginr/"
PACKAGE_SUITES = ("stable", "rc", "security")
LIVE_STAND_FILES = (
    "coverage.json",
    "stand.json",
    ".nojekyll",
    "coverage/index.html",
    "coverage/chart.svg",
    "bench/index.html",
    "bench/chart.svg",
    "bench/rps.svg",
    "bench/history.json",
    "bench/latest.json",
)

if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import coverage_badge  # noqa: E402
import pages_docs  # noqa: E402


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


def download_live_file(base: str, relative: str, dest: Path) -> bool:
    url = base.rstrip("/") + "/" + relative.lstrip("/")
    target = dest / relative
    request = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            if not (200 <= response.status < 300):
                return False
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(response.read())
            return True
    except urllib.error.URLError:
        return False


def fetch_live_stand_files(dest: Path, base: str = LIVE) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    for relative in LIVE_STAND_FILES:
        download_live_file(base, relative, dest)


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
    fetch_live_stand_files(dest, base)
    fetch_live_packages(dest, base)


def safe_relative(path: str) -> str:
    text = path.strip().replace("\\", "/")
    if not text or text.startswith("/") or ":" in text:
        raise PagesError(f"недопустимый путь пакета: {path}")
    parts = [part for part in text.split("/") if part not in ("", ".")]
    if not parts or any(part == ".." for part in parts):
        raise PagesError(f"недопустимый путь пакета: {path}")
    return "/".join(parts)


def download_required(base: str, relative: str, dest: Path) -> None:
    if not download_live_file(base, relative, dest):
        raise PagesError(f"не удалось скачать {relative}")


def download_optional(base: str, relative: str, dest: Path) -> bool:
    return download_live_file(base, relative, dest)


def decompress_zstd(data: bytes) -> bytes:
    zstd = shutil.which("zstd")
    if zstd is not None:
        completed = subprocess.run(
            [zstd, "-d", "-c", "-q"],
            input=data,
            capture_output=True,
            check=False,
        )
        if completed.returncode == 0:
            return completed.stdout
        detail = completed.stderr.decode("utf-8", "replace") if completed.stderr else "zstd не разжал метаданные"
        raise PagesError(detail[-800:])
    for name in ("libzstd.so.1", "libzstd.so", "zstd", "libzstd.dll"):
        try:
            library = ctypes.CDLL(name)
        except OSError:
            continue
        library.ZSTD_getFrameContentSize.restype = ctypes.c_ulonglong
        library.ZSTD_getFrameContentSize.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        library.ZSTD_decompress.restype = ctypes.c_size_t
        library.ZSTD_decompress.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_size_t,
        ]
        library.ZSTD_isError.restype = ctypes.c_uint
        library.ZSTD_isError.argtypes = [ctypes.c_size_t]
        source = ctypes.create_string_buffer(data, len(data))
        size = int(library.ZSTD_getFrameContentSize(source, len(data)))
        if size <= 0 or size > 64 * 1024 * 1024:
            raise PagesError("размер rpm primary неизвестен")
        dest = ctypes.create_string_buffer(size)
        written = int(library.ZSTD_decompress(dest, size, source, len(data)))
        if library.ZSTD_isError(written):
            raise PagesError("не удалось разжать rpm primary")
        return dest.raw[:written]
    raise PagesError("для чтения rpm primary нужен zstd")


def decompress_metadata(data: bytes, name: str) -> bytes:
    if name.endswith(".gz"):
        return gzip.decompress(data)
    if name.endswith(".zst"):
        return decompress_zstd(data)
    return data


def release_files(text: str) -> list[str]:
    names: list[str] = []
    section = False
    for line in text.splitlines():
        if line.startswith("MD5Sum:") or line.startswith("SHA1:") or line.startswith("SHA256:"):
            section = True
            continue
        if section:
            if not line.startswith(" "):
                section = False
                continue
            parts = line.split()
            if len(parts) >= 3:
                names.append(safe_relative(parts[-1]))
    return names


def package_filenames(text: str) -> list[str]:
    names: list[str] = []
    for line in text.splitlines():
        if line.startswith("Filename:"):
            names.append(safe_relative(line.split(":", 1)[1]))
    return names


def rpm_locations(xml_text: str) -> list[str]:
    root = ET.fromstring(xml_text)
    names: list[str] = []
    for node in root.iter():
        if node.tag.endswith("location"):
            href = node.attrib.get("href")
            if href:
                names.append(safe_relative(href))
    return names


def fetch_apt_suite(dest: Path, base: str, suite: str) -> None:
    prefix = f"apt/{suite}"
    if not download_optional(base, f"{prefix}/Release", dest):
        return
    for extra in ("Release.gpg", "InRelease"):
        download_optional(base, f"{prefix}/{extra}", dest)
    release = (dest / prefix / "Release").read_text(encoding="utf-8")
    indexes = release_files(release)
    if "Packages" not in indexes and "Packages.gz" not in indexes:
        raise PagesError(f"{prefix}/Release не перечисляет Packages")
    for name in indexes:
        download_required(base, f"{prefix}/{name}", dest)
    packages_path = dest / prefix / "Packages"
    if packages_path.is_file():
        packages_text = packages_path.read_text(encoding="utf-8")
    else:
        packages_text = gzip.decompress((dest / prefix / "Packages.gz").read_bytes()).decode("utf-8")
    for name in package_filenames(packages_text):
        download_required(base, f"{prefix}/{name}", dest)


def fetch_rpm_suite(dest: Path, base: str, suite: str) -> None:
    prefix = f"rpm/{suite}"
    repomd_rel = f"{prefix}/repodata/repomd.xml"
    if not download_optional(base, repomd_rel, dest):
        return
    download_optional(base, f"{prefix}/repodata/repomd.xml.asc", dest)
    repomd = (dest / prefix / "repodata" / "repomd.xml").read_text(encoding="utf-8")
    primary_name = None
    for name in rpm_locations(repomd):
        download_required(base, f"{prefix}/{name}", dest)
        if name.endswith("primary.xml") or name.endswith("primary.xml.gz") or name.endswith("primary.xml.zst"):
            primary_name = name
    if primary_name is None:
        raise PagesError(f"{repomd_rel} не указывает primary")
    primary = decompress_metadata((dest / prefix / primary_name).read_bytes(), primary_name)
    for name in rpm_locations(primary.decode("utf-8")):
        download_required(base, f"{prefix}/{name}", dest)


def fetch_live_packages(dest: Path, base: str = LIVE) -> None:
    """Скачать apt/rpm: страница пакетов называет их только текстом, wget их не обходит."""
    dest.mkdir(parents=True, exist_ok=True)
    for suite in PACKAGE_SUITES:
        fetch_apt_suite(dest, base, suite)
        fetch_rpm_suite(dest, base, suite)


def copy_tree(src: Path, dest: Path) -> None:
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(src, dest)


def has_packages(tree: Path) -> bool:
    return (tree / "apt").is_dir() or (tree / "rpm").is_dir()


def read_json(path: Path) -> object | None:
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None


def coverage_percent(path: Path) -> float | None:
    payload = read_json(path)
    if not isinstance(payload, dict):
        return None
    message = str(payload.get("message") or "")
    if not message.endswith("%"):
        return None
    try:
        return float(message[:-1])
    except ValueError:
        return None


def stand_counts(report: dict[str, object] | None) -> tuple[int, int] | None:
    if not report:
        return None
    rows = [row for row in (report.get("rows") or []) if isinstance(row, dict)]
    if not rows:
        return None
    matched = sum(1 for row in rows if row.get("match"))
    return matched, len(rows)


def svg_escape(text: object) -> str:
    return html.escape(str(text), quote=True)


def empty_chart(title: str) -> str:
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" width="720" height="120" role="img">'
        f"<title>{svg_escape(title)}</title>"
        '<rect width="720" height="120" fill="#f6f8fa"/>'
        f'<text x="24" y="68" font-size="20" fill="#57606a">{svg_escape(title)}: данных ещё нет</text>'
        "</svg>\n"
    )


def coverage_chart(percent: float | None) -> str:
    if percent is None:
        return empty_chart("Покрытие")
    width = max(0.0, min(percent, 100.0)) * 6.4
    color = "#1a7f37" if percent >= 60 else "#9a6700" if percent >= 40 else "#cf222e"
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" width="720" height="140" role="img">'
        "<title>Покрытие строк</title>"
        '<rect width="720" height="140" fill="#f6f8fa"/>'
        '<text x="24" y="36" font-size="20" fill="#24292f">Покрытие строк</text>'
        '<rect x="24" y="60" width="640" height="28" fill="#d0d7de"/>'
        f'<rect x="24" y="60" width="{width:.1f}" height="28" fill="{color}"/>'
        f'<text x="24" y="118" font-size="18" fill="#24292f">{percent:.1f}%</text>'
        "</svg>\n"
    )


def latest_scenario_rows(report: dict[str, object] | None) -> list[dict[str, object]]:
    if not report:
        return []
    return [row for row in (report.get("rows") or []) if isinstance(row, dict)]


def compare_chart(report: dict[str, object] | None) -> str:
    rows = latest_scenario_rows(report)
    if not rows:
        return empty_chart("Сравнение")
    height = 56 + len(rows) * 28
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="720" height="{height}" role="img">',
        "<title>Совпадение сценариев стенда</title>",
        f'<rect width="720" height="{height}" fill="#f6f8fa"/>',
        '<text x="24" y="32" font-size="20" fill="#24292f">Совпадение сценариев</text>',
    ]
    for index, row in enumerate(rows):
        y = 52 + index * 28
        matched = bool(row.get("match"))
        color = "#1a7f37" if matched else "#cf222e"
        label = "совпало" if matched else "расхождение"
        parts.append(f'<text x="24" y="{y + 16}" font-size="14" fill="#24292f">{svg_escape(row.get("scenario"))}</text>')
        parts.append(f'<rect x="180" y="{y}" width="360" height="20" fill="{color}"/>')
        parts.append(f'<text x="552" y="{y + 16}" font-size="14" fill="#24292f">{label}</text>')
    parts.append("</svg>\n")
    return "".join(parts)


def rps_chart(report: dict[str, object] | None) -> str | None:
    rows = latest_scenario_rows(report)
    points: list[tuple[str, str, float]] = []
    for row in rows:
        for peer, payload in (row.get("peers") or {}).items():
            if not isinstance(payload, dict):
                continue
            load = payload.get("load") or {}
            if not isinstance(load, dict) or load.get("rps") is None:
                continue
            points.append((str(row.get("scenario")), str(peer), float(load["rps"])))
    if not points:
        return None

    def family(scenario: str) -> str:
        if scenario in {"stream", "mail"}:
            return scenario
        if scenario in {"h2", "h3"}:
            return "h2/h3"
        return "http"

    peaks: dict[str, float] = {}
    for scenario, _, value in points:
        key = family(scenario)
        peaks[key] = max(peaks.get(key, 0.0), value)
    height = 56 + len(points) * 24
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="720" height="{height}" role="img">',
        "<title>RPS сравнения</title>",
        f'<rect width="720" height="{height}" fill="#f6f8fa"/>',
        '<text x="24" y="32" font-size="20" fill="#24292f">RPS последнего прогона, шкала внутри семейства</text>',
    ]
    for index, (scenario, peer, value) in enumerate(points):
        y = 52 + index * 24
        peak = peaks.get(family(scenario), 1.0) or 1.0
        width = 360.0 * value / peak
        parts.append(
            f'<text x="24" y="{y + 14}" font-size="13" fill="#24292f">{svg_escape(scenario)} {svg_escape(peer)}</text>'
        )
        parts.append(f'<rect x="220" y="{y}" width="{width:.1f}" height="16" fill="#0969da"/>')
        parts.append(f'<text x="592" y="{y + 14}" font-size="13" fill="#24292f">{value:.1f}</text>')
    parts.append("</svg>\n")
    return "".join(parts)


def append_history(history_path: Path, report: dict[str, object]) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    existing = read_json(history_path)
    if isinstance(existing, list):
        rows = existing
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
                    "peer_version": peers.get(peer, peer) if isinstance(peers, dict) else peer,
                    "rps": load.get("rps") if isinstance(load, dict) else None,
                    "p95_ms": load.get("p95_ms") if isinstance(load, dict) else None,
                    "errors": (load.get("failures", load.get("errors")) if isinstance(load, dict) else None),
                    "match": row.get("match"),
                }
            )
    history_path.parent.mkdir(parents=True, exist_ok=True)
    history_path.write_text(json.dumps(rows, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return rows


def write_coverage_pages(out: Path, percent: float | None) -> None:
    coverage_dir = out / "coverage"
    coverage_dir.mkdir(exist_ok=True)
    (coverage_dir / "chart.svg").write_text(coverage_chart(percent), encoding="utf-8")
    if percent is None:
        body = "<p>Данных о покрытии ещё нет.</p>"
    else:
        body = f"<p>Покрытие строк: {percent:.1f}%.</p><p><img src=\"chart.svg\" alt=\"График покрытия\"></p>"
    (coverage_dir / "index.html").write_text(
        pages_docs.wrap_page(
            "Покрытие nginr",
            f"<h1>Покрытие</h1>{body}<p><a href=\"../bench/\">Сравнение</a></p>",
            "coverage/index.html",
        ),
        encoding="utf-8",
    )


def format_metric(value: object) -> str:
    if value is None:
        return "—"
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return f"{value:.1f}"
    text = str(value).strip()
    return text or "—"


def write_index(bench_dir: Path, rows: list[dict[str, object]], report: dict[str, object] | None) -> None:
    (bench_dir / "chart.svg").write_text(compare_chart(report), encoding="utf-8")
    rps = rps_chart(report)
    if rps is not None:
        (bench_dir / "rps.svg").write_text(rps, encoding="utf-8")
    lines = [
        "<h1>История сравнения</h1>",
    ]
    if report is None and not rows:
        lines.append("<p>Данных о сравнении ещё нет.</p>")
    else:
        lines.append('<p><img src="chart.svg" alt="График совпадения сценариев"></p>')
        if rps is not None:
            lines.append('<p><img src="rps.svg" alt="График RPS"></p>')
    lines.append(
        "<table border=1><tr><th>Тег</th><th>Сценарий</th><th>Участник</th><th>RPS</th><th>p95</th><th>Ошибки</th></tr>"
    )
    for row in rows[-200:]:
        lines.append(
            "<tr>"
            f"<td>{html.escape(str(row.get('tag') or 'ветка'))}</td>"
            f"<td>{html.escape(str(row.get('scenario')))}</td>"
            f"<td>{html.escape(str(row.get('peer')))}</td>"
            f"<td>{html.escape(format_metric(row.get('rps')))}</td>"
            f"<td>{html.escape(format_metric(row.get('p95_ms')))}</td>"
            f"<td>{html.escape(format_metric(row.get('errors')))}</td>"
            "</tr>"
        )
    lines.append('</table><p><a href="../coverage/">Покрытие</a></p>')
    (bench_dir / "index.html").write_text(
        pages_docs.wrap_page("Сравнение nginr", "\n".join(lines), "bench/index.html"),
        encoding="utf-8",
    )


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
    apply_stand_to_tree(out, coverage, report)
    try:
        pages_docs.write_site(out)
    except pages_docs.PagesDocsError as err:
        raise PagesError(str(err)) from err
    (out / ".nojekyll").write_text("", encoding="utf-8")


def copy_stand_artifacts(src_root: Path, dest_root: Path) -> None:
    dest_root.mkdir(parents=True, exist_ok=True)
    for name in ("bench", "coverage", "coverage.json", "stand.json"):
        src = src_root / name
        dest = dest_root / name
        if src.is_dir():
            copy_tree(src, dest)
        elif src.is_file():
            shutil.copy2(src, dest)


def apply_stand_to_tree(
    out: Path,
    coverage: Path | None,
    report: Path | None,
) -> None:
    if coverage is not None and coverage.is_file():
        shutil.copy2(coverage, out / "coverage.json")
    bench = out / "bench"
    bench.mkdir(exist_ok=True)
    rows: list[dict[str, object]] = []
    payload: dict[str, object] | None = None
    if report is not None and report.is_file():
        loaded = read_json(report)
        if isinstance(loaded, dict):
            payload = loaded
            rows = append_history(bench / "history.json", payload)
            shutil.copy2(report, bench / "latest.json")
        else:
            raise PagesError("отчёт стенда должен быть объектом JSON")
    elif (bench / "history.json").is_file():
        existing = read_json(bench / "history.json")
        if isinstance(existing, list):
            rows = existing
        latest = read_json(bench / "latest.json")
        if isinstance(latest, dict):
            payload = latest
    percent = coverage_percent(out / "coverage.json") if (out / "coverage.json").is_file() else None
    write_coverage_pages(out, percent)
    counts = stand_counts(payload)
    if counts is not None:
        matched, total = counts
        (out / "stand.json").write_text(
            json.dumps(coverage_badge.stand_payload(matched, total), ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    write_index(bench, rows, payload)
    (out / ".nojekyll").write_text("", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--live-dir", type=Path)
    parser.add_argument("--fetch-live", action="store_true")
    parser.add_argument("--download-live", action="store_true")
    parser.add_argument("--apply-stand", action="store_true")
    parser.add_argument("--coverage", type=Path)
    parser.add_argument("--report", type=Path)
    parser.add_argument("--keep-stand", type=Path, help="уже собранное дерево Pages, откуда взять bench и coverage")
    parser.add_argument(
        "--copy-stand-from",
        type=Path,
        help="скачанное дерево Pages: заменить bench, coverage и бейджи, не пересобирая apt/rpm",
    )
    args = parser.parse_args()
    if args.download_live:
        try:
            fetch_live(args.out)
        except PagesError as err:
            print(err, file=sys.stderr)
            return 1
        print(args.out)
        return 0
    if args.apply_stand:
        try:
            if not args.out.is_dir():
                raise PagesError(f"нет каталога {args.out}")
            apply_stand_to_tree(args.out, args.coverage, args.report)
        except PagesError as err:
            print(err, file=sys.stderr)
            return 1
        print(args.out)
        return 0
    if args.copy_stand_from is not None:
        if not args.copy_stand_from.is_dir():
            print(f"нет каталога {args.copy_stand_from}", file=sys.stderr)
            return 1
        copy_stand_artifacts(args.copy_stand_from, args.out)
        print(args.out)
        return 0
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
            copy_stand_artifacts(args.keep_stand, args.out)
    except PagesError as err:
        print(err, file=sys.stderr)
        return 1
    print(args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
