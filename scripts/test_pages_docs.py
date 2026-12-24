"""Tests for GitHub Pages documentation assembly.

Run from the repository root:

    python -m unittest scripts.test_pages_docs -v
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scripts import pages_docs


ROOT = Path(__file__).resolve().parents[1]


class PagesDocsTests(unittest.TestCase):
    def test_homepage_opens_project_docs_and_packages_live_apart(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "pages"
            pages_docs.write_site(out, ROOT)
            home = (out / "index.html").read_text(encoding="utf-8")
            self.assertIn("веб-сервер и обратный прокси", home)
            self.assertIn("Документация", home)
            self.assertIn("Пакеты", home)
            self.assertIn('href="docs/user.html"', home)
            self.assertIn('href="docs/directives/"', home)
            self.assertIn("img.shields.io/endpoint", home)
            self.assertNotIn("![coverage", home)
            (out / "bench" / "rps.svg").write_text("<svg></svg>", encoding="utf-8")
            pages_docs.write_site(out, ROOT)
            home = (out / "index.html").read_text(encoding="utf-8")
            self.assertIn('src="bench/rps.svg"', home)
            self.assertIn("packages/", home)
            packages = (out / "packages" / "index.html").read_text(encoding="utf-8")
            self.assertIn("apt/stable", packages)
            self.assertIn("rpm/stable", packages)
            user = (out / "docs" / "user.html").read_text(encoding="utf-8")
            self.assertIn("<h1", user)
            self.assertIn("<table>", (out / "docs" / "directives" / "http.html").read_text(encoding="utf-8"))
            self.assertIn("<pre><code", user)
            self.assertTrue((out / "docs" / "index.html").is_file())
            self.assertTrue((out / "assets" / "docs.css").is_file())

    def test_relative_markdown_links_become_html(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "pages"
            pages_docs.write_site(out, ROOT)
            user = (out / "docs" / "user.html").read_text(encoding="utf-8")
            self.assertIn('href="directives/"', user)
            self.assertNotIn('href="directives/README.md"', user)
            self.assertTrue((out / "config.example.conf").is_file())
            self.assertIn('href="../config.example.conf"', user)
            self.assertNotIn("[<code>config.example.conf</code>]", user)

    def test_missing_markdown_target_stops_build(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            (root / "docs").mkdir(parents=True)
            (root / "packaging").mkdir()
            (root / "README.md").write_text("# nginr\n\n[нет](docs/missing.md)\n", encoding="utf-8")
            (root / "CONTRIBUTING.md").write_text("# Участие\n", encoding="utf-8")
            (root / "SECURITY.md").write_text("# Безопасность\n", encoding="utf-8")
            (root / "CHANGELOG.md").write_text("# История\n", encoding="utf-8")
            (root / "docs" / "README.md").write_text("# Документация\n\n## Содержание\n\n1. [нет](missing.md)\n", encoding="utf-8")
            with self.assertRaises(pages_docs.PagesDocsError):
                pages_docs.write_site(Path(tmp) / "pages", root)

    def test_table_keeps_pipe_inside_code(self) -> None:
        cells = pages_docs.split_table_row("| `on` \\| `off` | флаг |")
        self.assertEqual(cells[0], "`on` | `off`")
        self.assertEqual(cells[1], "флаг")


if __name__ == "__main__":
    unittest.main()
