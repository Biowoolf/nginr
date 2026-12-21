"""Tests for scripts/check_docs_links.py."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scripts import check_docs_links


class CheckDocsLinksTests(unittest.TestCase):
    def test_missing_relative_target_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs").mkdir()
            (root / "packaging").mkdir()
            (root / "README.md").write_text("[нет](docs/missing.md)\n", encoding="utf-8")
            (root / "CONTRIBUTING.md").write_text("ok\n", encoding="utf-8")
            (root / "SECURITY.md").write_text("ok\n", encoding="utf-8")
            missing = check_docs_links.check(root)
            self.assertTrue(any("docs/missing.md" in item for item in missing))

    def test_existing_relative_target_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs").mkdir()
            (root / "packaging").mkdir()
            (root / "docs" / "user.md").write_text("ok\n", encoding="utf-8")
            (root / "README.md").write_text("[user](docs/user.md)\n", encoding="utf-8")
            (root / "CONTRIBUTING.md").write_text("ok\n", encoding="utf-8")
            (root / "SECURITY.md").write_text("ok\n", encoding="utf-8")
            self.assertEqual(check_docs_links.check(root), [])


if __name__ == "__main__":
    unittest.main()
