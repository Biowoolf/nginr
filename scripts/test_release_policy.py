"""Tests for SemVer, tag and security-rebuild policy.

Run from the repository root:

    python -m unittest scripts.test_release_policy -v
"""

from __future__ import annotations

import importlib.util
import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
SCRIPT = SCRIPTS / "release_policy.py"


def _load():
    spec = importlib.util.spec_from_file_location("nginr_release_policy", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


policy = _load()


def _write_manifest(root: Path, version: str) -> Path:
    path = root / "Cargo.toml"
    path.write_text(
        f'[package]\nname = "nginr"\nversion = "{version}"\n',
        encoding="utf-8",
    )
    return path


class ReleasePolicyTests(unittest.TestCase):
    def test_repo_version_and_toolchain_are_pinned(self) -> None:
        version = policy.cargo_version()
        self.assertEqual(policy.check_version(version), version)
        self.assertEqual(policy.check_toolchain(), "1.100.1")

    def test_stable_and_rc_tags_match_plain_version(self) -> None:
        self.assertEqual(policy.check_tag("v0.1.0", "0.1.0"), "stable")
        self.assertEqual(policy.check_tag("v0.1.0-rc.1", "0.1.0"), "rc")
        self.assertEqual(policy.check_tag("v0.1.0-rc.2", "0.1.0-rc.2"), "rc")
        self.assertEqual(policy.repo_suite("v0.1.0", "0.1.0", 1), "stable")
        self.assertEqual(policy.repo_suite("v0.1.0-rc.1", "0.1.0", 1), "rc")
        self.assertEqual(policy.repo_suite("v0.1.0", "0.1.0", 2), "security")

    def test_mismatched_and_malformed_tags_are_rejected(self) -> None:
        rejected = (
            ("v0.1.1", "0.1.0"),
            ("v0.1.0-rc.1", "0.1.1"),
            ("v0.1.0-rc.2", "0.1.0-rc.1"),
            ("0.1.0", "0.1.0"),
            ("v0.1.0-rc.0", "0.1.0"),
            ("v0.1.0+build", "0.1.0"),
            ("v0.1", "0.1.0"),
        )
        for tag, version in rejected:
            with self.subTest(tag=tag, version=version):
                with self.assertRaises(policy.PolicyError):
                    policy.check_tag(tag, version)

    def test_invalid_versions_are_rejected(self) -> None:
        for version in ("0.1", "v0.1.0", "0.1.0+build", "01.0.0", "0.1.0-beta.1"):
            with self.subTest(version=version):
                with self.assertRaises(policy.PolicyError):
                    policy.check_version(version)

    def test_security_rebuild_keeps_version_and_needs_release_two(self) -> None:
        with self.assertRaises(policy.PolicyError):
            policy.rebuild_plan("0.1.0", 1, security=True)
        plan = policy.rebuild_plan("0.1.0", 2, security=True)
        self.assertEqual(plan["version"], "0.1.0")
        self.assertEqual(plan["release"], 2)
        self.assertFalse(plan["tag_moved"])
        self.assertFalse(plan["publishes"])
        self.assertEqual(policy.next_release(1), 2)

    def test_cli_check_tag_and_rebuild_plan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = _write_manifest(Path(tmp), "0.1.0")
            ok = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--manifest",
                    str(manifest),
                    "check-tag",
                    "--tag",
                    "v0.1.0-rc.1",
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertIn("rc v0.1.0-rc.1 matches 0.1.0", ok.stdout)

            bad = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--manifest",
                    str(manifest),
                    "rebuild-plan",
                    "--release",
                    "1",
                    "--security",
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(bad.returncode, 1)
            self.assertIn("package release >= 2", bad.stderr)

            plan = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--manifest",
                    str(manifest),
                    "rebuild-plan",
                    "--release",
                    "2",
                    "--security",
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(plan.returncode, 0, plan.stderr)
            self.assertIn("NGINR_VERSION=0.1.0", plan.stdout)
            self.assertIn("NGINR_RELEASE=2", plan.stdout)
            self.assertIn("tag_moved=false", plan.stdout)
            self.assertIn("publishes=false", plan.stdout)

    def test_helper_source_never_creates_a_git_tag(self) -> None:
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn("import subprocess", source)
        self.assertNotIn("git tag -", source)
        with mock.patch("subprocess.run") as run:
            stdout = io.StringIO()
            with mock.patch("sys.stdout", stdout):
                code = policy.main(["check-version"])
        self.assertEqual(code, 0)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
