#!/usr/bin/env python3
"""Собрать читаемую HTML-документацию для GitHub Pages.

Исходники остаются Markdown в репозитории. Скрипт пишет главную страницу,
страницы документации и каталог пакетов. Секреты не читает.
"""

from __future__ import annotations

import argparse
import html
import posixpath
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKIP_PREFIXES = ("http://", "https://", "mailto:", "file:")
HEADING = re.compile(r"^(#{1,6})\s+(.*)$")
ORDERED = re.compile(r"^(\d+)\.\s+(.*)$")
UNORDERED = re.compile(r"^[-*]\s+(.*)$")
TABLE_SEP = re.compile(r"^\s*\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)+\|?\s*$")
FENCE = re.compile(r"^```(.*)$")
LINK = re.compile(r"(!?)\[([^\]]*)\]\(([^)]+)\)")
SITE_NAV = (
    ("Документация", "docs/"),
    ("Пакеты", "packages/"),
    ("Покрытие", "coverage/"),
    ("Сравнение", "bench/"),
)
CSS = """\
:root { color-scheme: light; }
body { margin: 0; font: 16px/1.55 "Segoe UI", sans-serif; color: #24292f; background: #fff; }
header, main, footer { max-width: 980px; margin: 0 auto; padding: 0 20px; }
header { padding-top: 20px; }
nav { display: flex; flex-wrap: wrap; gap: 12px 18px; padding: 12px 0 18px; border-bottom: 1px solid #d0d7de; }
nav a { color: #0969da; text-decoration: none; }
nav a:hover { text-decoration: underline; }
main { padding: 24px 20px 48px; }
h1, h2, h3, h4 { line-height: 1.25; }
h1 { font-size: 2rem; }
h2 { margin-top: 2rem; border-bottom: 1px solid #d0d7de; padding-bottom: 0.3rem; }
a { color: #0969da; }
code, pre { font-family: Consolas, "Courier New", monospace; }
code { background: #f6f8fa; padding: 0.1em 0.35em; border-radius: 4px; }
pre { background: #f6f8fa; padding: 12px 14px; overflow: auto; border-radius: 6px; }
pre code { background: none; padding: 0; }
table { border-collapse: collapse; width: 100%; margin: 1rem 0; display: block; overflow: auto; }
th, td { border: 1px solid #d0d7de; padding: 6px 10px; text-align: left; vertical-align: top; }
th { background: #f6f8fa; }
img { max-width: 100%; height: auto; }
.lead { font-size: 1.05rem; }
.badges img { height: 20px; }
footer { color: #57606a; padding-bottom: 32px; }
"""


class PagesDocsError(ValueError):
    """HTML-документацию нельзя собрать безопасно."""


def markdown_sources(root: Path) -> list[Path]:
    files = [
        root / "README.md",
        root / "CONTRIBUTING.md",
        root / "SECURITY.md",
        root / "CHANGELOG.md",
    ]
    files.extend(sorted((root / "docs").rglob("*.md")))
    files.extend(sorted((root / "packaging").rglob("*.md")))
    return [path for path in files if path.is_file()]


def html_name(path: Path, root: Path | None = None) -> str:
    if path.name == "_index.md":
        return "index.html"
    if path.name == "README.md":
        if root is not None and path.resolve() == (root / "README.md").resolve():
            return "README.html"
        return "index.html"
    return path.with_suffix(".html").name


def html_rel(source: Path, root: Path) -> str:
    relative = source.relative_to(root)
    parent = relative.parent.as_posix()
    name = html_name(source, root)
    if parent == ".":
        return name
    return f"{parent}/{name}"


def page_prefix(page_rel: str) -> str:
    depth = page_rel.count("/")
    return "../" * depth


def slugify(text: str) -> str:
    cleaned = re.sub(r"[`*_]", "", text).strip().lower()
    cleaned = re.sub(r"[^\w\s-]", "", cleaned, flags=re.UNICODE)
    cleaned = re.sub(r"\s+", "-", cleaned)
    return cleaned or "section"


def unique_slug(text: str, used: dict[str, int]) -> str:
    base = slugify(text)
    count = used.get(base, 0)
    used[base] = count + 1
    if count == 0:
        return base
    return f"{base}-{count}"


def split_table_row(line: str) -> list[str]:
    text = line.strip()
    if text.startswith("|"):
        text = text[1:]
    if text.endswith("|"):
        text = text[:-1]
    cells: list[str] = []
    current: list[str] = []
    in_code = False
    escaped = False
    for char in text:
        if escaped:
            current.append(char)
            escaped = False
            continue
        if char == "\\":
            current.append(char)
            escaped = True
            continue
        if char == "`":
            in_code = not in_code
            current.append(char)
            continue
        if char == "|" and not in_code:
            cells.append("".join(current).strip().replace("\\|", "|"))
            current = []
            continue
        current.append(char)
    cells.append("".join(current).strip().replace("\\|", "|"))
    return cells


def rewrite_href(href: str, source: Path, root: Path, published: dict[Path, str]) -> str:
    raw = href.strip()
    if not raw or raw.startswith("#") or raw.startswith(SKIP_PREFIXES):
        return raw
    path_part, fragment = (raw.split("#", 1) + [""])[:2]
    path_part = path_part.split()[0]
    if not path_part:
        return raw
    target = (source.parent / path_part).resolve()
    try:
        target.relative_to(root.resolve())
    except ValueError as exc:
        raise PagesDocsError(f"{source.relative_to(root)}: ссылка вне репозитория {href}") from exc
    if not target.exists():
        raise PagesDocsError(f"{source.relative_to(root)}: нет файла {href}")
    if target in published:
        dest = published[target]
    elif target.is_dir():
        index = target / "README.md"
        if index in published:
            dest = published[index]
        else:
            dest = target.relative_to(root).as_posix() + "/"
    else:
        dest = target.relative_to(root).as_posix()
    source_html = published[source]
    relative = posixpath.relpath(dest, posixpath.dirname(source_html) or ".")
    if relative.endswith("/index.html"):
        relative = relative[: -len("index.html")]
    elif relative == "index.html":
        relative = "./"
    if fragment:
        return f"{relative}#{fragment}"
    return relative


INLINE = re.compile(
    r"\[!\[([^\]]*)\]\(([^)]+)\)\]\(([^)]+)\)"
    r"|(!?)\[([^\]]*)\]\(([^)]+)\)"
    r"|`([^`]+)`"
)


def render_inline(text: str, source: Path, root: Path, published: dict[Path, str]) -> str:
    pieces: list[str] = []
    cursor = 0
    for match in INLINE.finditer(text):
        pieces.append(_render_emphasis(html.escape(text[cursor:match.start()])))
        if match.group(1) is not None:
            img = html.escape(rewrite_href(match.group(2), source, root, published), quote=True)
            href = html.escape(rewrite_href(match.group(3), source, root, published), quote=True)
            alt = html.escape(match.group(1), quote=True)
            pieces.append(f'<a href="{href}"><img src="{img}" alt="{alt}"></a>')
        elif match.group(5) is not None:
            label = render_inline(match.group(5), source, root, published)
            href = html.escape(rewrite_href(match.group(6), source, root, published), quote=True)
            if match.group(4) == "!":
                pieces.append(f'<img src="{href}" alt="{html.escape(match.group(5), quote=True)}">')
            else:
                pieces.append(f'<a href="{href}">{label}</a>')
        else:
            pieces.append(f"<code>{html.escape(match.group(7))}</code>")
        cursor = match.end()
    pieces.append(_render_emphasis(html.escape(text[cursor:])))
    return "".join(pieces)


def _render_emphasis(text: str) -> str:
    text = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", text)
    return text


def render_markdown(text: str, source: Path, root: Path, published: dict[Path, str]) -> str:
    lines = text.replace("\r\n", "\n").split("\n")
    out: list[str] = []
    used: dict[str, int] = {}
    index = 0
    while index < len(lines):
        line = lines[index]
        fence = FENCE.match(line)
        if fence:
            lang = fence.group(1).strip()
            index += 1
            block: list[str] = []
            while index < len(lines) and not lines[index].startswith("```"):
                block.append(lines[index])
                index += 1
            if index >= len(lines):
                raise PagesDocsError(f"{source.relative_to(root)}: незакрытый блок кода")
            css = f' class="language-{html.escape(lang, quote=True)}"' if lang else ""
            out.append(f"<pre><code{css}>{html.escape(chr(10).join(block))}</code></pre>")
            index += 1
            continue
        heading = HEADING.match(line)
        if heading:
            level = len(heading.group(1))
            title = heading.group(2).strip()
            ident = unique_slug(title, used)
            out.append(
                f'<h{level} id="{html.escape(ident, quote=True)}">'
                f"{render_inline(title, source, root, published)}</h{level}>"
            )
            index += 1
            continue
        if TABLE_SEP.match(lines[index + 1]) if index + 1 < len(lines) and "|" in line else False:
            headers = split_table_row(line)
            index += 2
            rows: list[list[str]] = []
            while index < len(lines) and "|" in lines[index] and lines[index].strip():
                rows.append(split_table_row(lines[index]))
                index += 1
            out.append("<table><thead><tr>")
            out.extend(f"<th>{render_inline(cell, source, root, published)}</th>" for cell in headers)
            out.append("</tr></thead><tbody>")
            for row in rows:
                out.append("<tr>")
                padded = row + [""] * (len(headers) - len(row))
                out.extend(
                    f"<td>{render_inline(cell, source, root, published)}</td>"
                    for cell in padded[: len(headers)]
                )
                out.append("</tr>")
            out.append("</tbody></table>")
            continue
        ordered = ORDERED.match(line)
        unordered = UNORDERED.match(line)
        if ordered or unordered:
            tag = "ol" if ordered else "ul"
            out.append(f"<{tag}>")
            while index < len(lines):
                item = ORDERED.match(lines[index]) if ordered else UNORDERED.match(lines[index])
                if item is None:
                    break
                body = item.group(2) if ordered else item.group(1)
                out.append(f"<li>{render_inline(body, source, root, published)}</li>")
                index += 1
            out.append(f"</{tag}>")
            continue
        if line.strip() == "---":
            out.append("<hr>")
            index += 1
            continue
        if not line.strip():
            index += 1
            continue
        paragraph = [line.strip()]
        index += 1
        while index < len(lines) and lines[index].strip() and not _starts_block(lines, index):
            paragraph.append(lines[index].strip())
            index += 1
        out.append(f"<p>{render_inline(' '.join(paragraph), source, root, published)}</p>")
    return "\n".join(out) + "\n"


def _starts_block(lines: list[str], index: int) -> bool:
    line = lines[index]
    if FENCE.match(line) or HEADING.match(line) or ORDERED.match(line) or UNORDERED.match(line):
        return True
    if line.strip() == "---":
        return True
    if index + 1 < len(lines) and "|" in line and TABLE_SEP.match(lines[index + 1]):
        return True
    return False


def nav_html(page_rel: str) -> str:
    prefix = page_prefix(page_rel) or "./"
    links = [f'<a href="{prefix}">{html.escape("nginr")}</a>']
    for label, target in SITE_NAV:
        links.append(f'<a href="{prefix}{target}">{html.escape(label)}</a>')
    return "<nav>" + "".join(links) + "</nav>"


def wrap_page(title: str, body: str, page_rel: str) -> str:
    prefix = page_prefix(page_rel)
    return (
        "<!DOCTYPE html>\n"
        '<html lang="ru">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"  <title>{html.escape(title)}</title>\n"
        f'  <link rel="stylesheet" href="{prefix}assets/docs.css">\n'
        "</head>\n"
        "<body>\n"
        f"<header>{nav_html(page_rel)}</header>\n"
        f"<main>\n{body}</main>\n"
        "<footer>Документация nginr</footer>\n"
        "</body>\n"
        "</html>\n"
    )


def first_heading(text: str, fallback: str) -> str:
    for line in text.splitlines():
        match = HEADING.match(line)
        if match:
            return re.sub(r"[`*_]", "", match.group(2)).strip() or fallback
    return fallback


def collect_local_targets(text: str, source: Path, root: Path) -> list[Path]:
    found: list[Path] = []
    for match in LINK.finditer(text):
        href = match.group(3).strip()
        if not href or href.startswith("#") or href.startswith(SKIP_PREFIXES):
            continue
        path_part = href.split("#", 1)[0].split()[0]
        if not path_part:
            continue
        target = (source.parent / path_part).resolve()
        try:
            target.relative_to(root.resolve())
        except ValueError:
            continue
        if target.is_file() and target.suffix.lower() != ".md":
            found.append(target)
    return found


def write_packages_page(out: Path) -> None:
    packages = out / "packages"
    packages.mkdir(parents=True, exist_ok=True)
    if (out / "nginr-archive-keyring.asc").is_file():
        key_line = (
            '<p>Открытый ключ: <a href="../nginr-archive-keyring.asc">'
            "nginr-archive-keyring.asc</a>.</p>"
        )
    else:
        key_line = "<p>Открытый ключ появится вместе с подписанными пакетами.</p>"
    body = (
        "<h1>Пакеты nginr</h1>\n"
        "<p>Каналы: <code>stable</code>, <code>rc</code> и <code>security</code>.</p>\n"
        f"{key_line}\n"
        "<p>Debian/Ubuntu:</p>\n"
        "<pre>deb [signed-by=/usr/share/keyrings/nginr-archive-keyring.gpg] "
        "https://biowoolf.github.io/nginr/apt/stable ./</pre>\n"
        "<p>Fedora/RHEL:</p>\n"
        "<pre>baseurl=https://biowoolf.github.io/nginr/rpm/stable\n"
        "gpgcheck=1\n"
        "repo_gpgcheck=1\n"
        "gpgkey=https://biowoolf.github.io/nginr/nginr-archive-keyring.asc</pre>\n"
    )
    (packages / "index.html").write_text(
        wrap_page("Пакеты nginr", body, "packages/index.html"),
        encoding="utf-8",
        newline="\n",
    )


def write_stub_section(out: Path, name: str, title: str, text: str) -> None:
    directory = out / name
    directory.mkdir(exist_ok=True)
    index = directory / "index.html"
    if index.is_file():
        return
    body = f"<h1>{html.escape(title)}</h1>\n<p>{html.escape(text)}</p>\n"
    index.write_text(wrap_page(title, body, f"{name}/index.html"), encoding="utf-8", newline="\n")


def homepage_body(out: Path, root: Path, published: dict[Path, str]) -> str:
    readme_path = (root / "README.md").resolve()
    docs_path = (root / "docs" / "README.md").resolve()
    readme = readme_path.read_text(encoding="utf-8")
    docs = docs_path.read_text(encoding="utf-8")
    intro: list[str] = []
    for line in readme.splitlines():
        if line.startswith("## "):
            break
        intro.append(line)
    docs_lines: list[str] = []
    capture = False
    for line in docs.splitlines():
        if line.startswith("## Содержание"):
            capture = True
            docs_lines.append(line)
            continue
        if capture and line.startswith("## "):
            break
        if capture:
            docs_lines.append(line)
    published_home = dict(published)
    published_home[readme_path] = "index.html"
    published_home[docs_path] = "index.html"
    lead = render_markdown("\n".join(intro), readme_path, root, published_home)
    toc = render_markdown("\n".join(docs_lines), docs_path, root, published_home)
    charts = []
    if (out / "coverage" / "chart.svg").is_file():
        charts.append('<p><img src="coverage/chart.svg" alt="График покрытия строк"></p>')
    if (out / "bench" / "chart.svg").is_file():
        charts.append('<p><img src="bench/chart.svg" alt="График совпадения сценариев"></p>')
    if (out / "bench" / "rps.svg").is_file():
        charts.append('<p><img src="bench/rps.svg" alt="График RPS сравнения"></p>')
    return (
        lead
        + '<p><a href="README.html">Полное описание проекта</a></p>\n'
        + toc
        + ("\n".join(charts) + "\n" if charts else "")
    )


def check_html_links(out: Path) -> list[str]:
    missing: list[str] = []
    hrefs = re.compile(r"""(?:href|src)=["']([^"']+)["']""")
    for page in sorted(out.rglob("*.html")):
        text = page.read_text(encoding="utf-8")
        for match in hrefs.finditer(text):
            href = match.group(1)
            if href.startswith(SKIP_PREFIXES) or href.startswith("#"):
                continue
            path_part = href.split("#", 1)[0]
            if not path_part:
                continue
            target = (page.parent / path_part).resolve()
            try:
                target.relative_to(out.resolve())
            except ValueError:
                missing.append(f"{page.relative_to(out)}: ссылка вне сайта {href}")
                continue
            if path_part.endswith("/") or target.is_dir():
                target = target / "index.html"
            if not target.exists():
                missing.append(f"{page.relative_to(out)}: нет файла {href}")
    return missing


def write_site(out: Path, root: Path = ROOT) -> None:
    sources = markdown_sources(root)
    if not sources:
        raise PagesDocsError("нет Markdown-документации")
    published = {path.resolve(): html_rel(path, root) for path in sources}
    assets = out / "assets"
    assets.mkdir(parents=True, exist_ok=True)
    (assets / "docs.css").write_text(CSS, encoding="utf-8", newline="\n")
    copied: set[Path] = set()
    root_resolved = root.resolve()
    for source in sources:
        resolved = source.resolve()
        text = resolved.read_text(encoding="utf-8")
        dest_rel = published[resolved]
        dest = out / dest_rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        title = first_heading(text, source.stem)
        body = render_markdown(text, resolved, root_resolved, published)
        dest.write_text(wrap_page(title, body, dest_rel), encoding="utf-8", newline="\n")
        for target in collect_local_targets(text, resolved, root_resolved):
            if target in copied:
                continue
            relative = target.relative_to(root_resolved)
            copy_to = out / relative
            copy_to.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(target, copy_to)
            copied.add(target)
    write_packages_page(out)
    write_stub_section(out, "coverage", "Покрытие", "Данных о покрытии ещё нет.")
    write_stub_section(out, "bench", "Сравнение", "Данных о сравнении ещё нет.")
    (out / "index.html").write_text(
        wrap_page("nginr", homepage_body(out, root_resolved, published), "index.html"),
        encoding="utf-8",
        newline="\n",
    )
    (out / ".nojekyll").write_text("", encoding="utf-8")
    missing = check_html_links(out)
    if missing:
        raise PagesDocsError("битые ссылки HTML:\n" + "\n".join(missing))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args(argv)
    try:
        args.out.mkdir(parents=True, exist_ok=True)
        write_site(args.out, args.root)
    except PagesDocsError as exc:
        print(f"pages_docs: {exc}", file=sys.stderr)
        return 2
    print(args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
