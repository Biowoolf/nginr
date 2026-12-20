"""Tests for the OCI vulnerability scan helpers.

Run from the repository root:

    python -m unittest scripts.test_scan_oci -v
"""

from __future__ import annotations

import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SH = ROOT / "scripts" / "scan-oci.sh"
PS1 = ROOT / "scripts" / "scan-oci.ps1"
PINNED = (
    "aquasec/trivy@sha256:"
    "ab70a02200597efa04748f210f793936eb647cbcdb0ea69cc30b226d6f5a22c7"
)


class ScanOciScriptTests(unittest.TestCase):
    def test_scripts_pin_trivy_and_scan_vulnerabilities_only(self) -> None:
        for path in (SH, PS1):
            text = path.read_text(encoding="utf-8")
            with self.subTest(path=path.name):
                self.assertIn(PINNED, text)
                self.assertIn("--scanners vuln", text)
                self.assertIn("docker.sock", text)
                self.assertNotIn("docker push", text)
                self.assertNotIn("cosign", text)

    def test_scripts_refuse_a_missing_image(self) -> None:
        sh = SH.read_text(encoding="utf-8")
        ps1 = PS1.read_text(encoding="utf-8")
        self.assertIn("is not present locally", sh)
        self.assertIn("is not present locally", ps1)
        self.assertIn("exit 2", sh)


if __name__ == "__main__":
    unittest.main()
