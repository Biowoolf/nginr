"""Tests for GitHub Pages apt/rpm repository assembly.

Run from the repository root:

    python -m unittest scripts.test_github_pages_repos -v
"""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
SCRIPT = SCRIPTS / "build-github-pages-repos.py"


def _load(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / filename)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


pages = _load("nginr_github_pages_repos", "build-github-pages-repos.py")
repo_tools = _load("nginr_repo_tools_for_pages", "test_repo_tools.py")


class GithubPagesRepoTests(unittest.TestCase):
    def test_classifies_stable_rc_and_security_packages(self) -> None:
        self.assertEqual(
            pages.suite_for_package("nginr_0.1.0-1_amd64.deb", "v0.1.0", "0.1.0"),
            "stable",
        )
        self.assertEqual(
            pages.suite_for_package("nginr-0.1.0-1.x86_64.rpm", "v0.1.0-rc.1", "0.1.0"),
            "rc",
        )
        self.assertEqual(
            pages.suite_for_package("nginr_0.1.0-2_amd64.deb", "v0.1.0", "0.1.0"),
            "security",
        )

    def test_builds_unsigned_apt_suite_from_tag_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            assets = root / "assets" / "v0.1.0"
            assets.mkdir(parents=True)
            deb = assets / "nginr_0.1.0-1_amd64.deb"
            repo_tools.write_minimal_deb(deb)
            out = root / "pages"
            pages.build_pages_repos(root / "assets", out, "0.1.0")
            release = (out / "apt" / "stable" / "Release").read_text(encoding="utf-8")
            self.assertIn("Suite: stable\n", release)
            self.assertTrue((out / "index.html").is_file())
            self.assertTrue((out / "packages" / "index.html").is_file())
            self.assertTrue((out / "docs" / "user.html").is_file())
            self.assertTrue((out / ".nojekyll").is_file())
            home = (out / "index.html").read_text(encoding="utf-8")
            self.assertIn("Документация", home)
            self.assertIn("Пакеты", home)
            packages = (out / "packages" / "index.html").read_text(encoding="utf-8")
            self.assertIn("apt/stable", packages)
            self.assertFalse((out / "nginr-archive-keyring.asc").exists())

    def test_require_sign_refuses_gpg_home_inside_repository(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            assets = root / "assets" / "v0.1.0"
            assets.mkdir(parents=True)
            repo_tools.write_minimal_deb(assets / "nginr_0.1.0-1_amd64.deb")
            with self.assertRaises(pages.PagesRepoError) as raised:
                pages.build_pages_repos(
                    root / "assets",
                    root / "pages",
                    "0.1.0",
                    gpg_home=ROOT / "scripts",
                    key_id="0123456789ABCDEF",
                    require_sign=True,
                )
            self.assertIn("outside this repository", str(raised.exception))

    def test_refuses_gpg_home_inside_repository_without_require_sign(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            assets = root / "assets" / "v0.1.0"
            assets.mkdir(parents=True)
            repo_tools.write_minimal_deb(assets / "nginr_0.1.0-1_amd64.deb")
            with self.assertRaises(pages.PagesRepoError) as raised:
                pages.build_pages_repos(
                    root / "assets",
                    root / "pages",
                    "0.1.0",
                    gpg_home=ROOT / "scripts",
                    key_id="0123456789ABCDEF",
                )
            self.assertIn("outside this repository", str(raised.exception))


class GithubWorkflowSecretTests(unittest.TestCase):
    def test_release_workflow_names_secrets_and_does_not_embed_keys(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text(
            encoding="utf-8"
        )
        for name in (
            "NGINR_GPG_PRIVATE_KEY",
            "NGINR_GPG_PASSPHRASE",
            "NGINR_COSIGN_KEY",
            "NGINR_COSIGN_PUB",
            "NGINR_COSIGN_PASSWORD",
            "DOCKERHUB_USER",
            "DOCKERHUB_TOKEN",
        ):
            self.assertIn(name, workflow)
        self.assertNotIn("BEGIN PGP PRIVATE KEY", workflow)
        self.assertNotIn("BEGIN PRIVATE KEY", workflow)
        self.assertIn("workflow_dispatch", workflow)
        self.assertIn("publish", workflow)
        self.assertIn("environment: secrets", workflow)
        self.assertNotIn("rpmsign createrepo-c", workflow)

    def test_pages_helper_never_prints_secret_values(self) -> None:
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn("print(completed.stdout", source)
        self.assertNotIn("NGINR_GPG_PRIVATE_KEY", source)
        self.assertNotIn("DOCKERHUB_TOKEN", source)


if __name__ == "__main__":
    unittest.main()
