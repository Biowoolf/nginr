"""Tests for GitLab package signing helper.

Run from the repository root:

    python -m unittest scripts.test_ci_sign_packages -v
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SIGN = ROOT / "scripts" / "ci-sign-packages.sh"
CI = ROOT / "packaging" / "ci" / "release.gitlab-ci.yml"

_AMBIENT_RELEASE_VARS = (
    "GNUPGHOME",
    "NGINR_RELEASE_KEYDIR",
    "NGINR_GPG_PRIVATE_KEY",
    "NGINR_GPG_PASSPHRASE",
    "NGINR_GPG_PASSPHRASE_FILE",
    "NGINR_COSIGN_KEY",
    "NGINR_COSIGN_PUB",
    "NGINR_COSIGN_KEY_REF",
    "NGINR_COSIGN_PUB_REF",
    "NGINR_COSIGN_PASSWORD",
    "NGINR_COSIGN_PASSWORD_FILE",
    "NGINR_DEB_KEY_ID",
    "NGINR_RPM_KEY_ID",
    "COSIGN_PASSWORD",
    "CI_DEBUG_TRACE",
)


def _bash() -> str | None:
    for name in ("bash", "sh"):
        path = shutil.which(name)
        if not path:
            continue
        try:
            probe = subprocess.run(
                [path, "-c", "exit 0"],
                check=False,
                capture_output=True,
                timeout=5,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        if probe.returncode == 0:
            return path
    return None


def _run(args: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    for name in _AMBIENT_RELEASE_VARS:
        merged.pop(name, None)
    merged.update(env)
    return subprocess.run(
        args,
        cwd=ROOT,
        env=merged,
        check=False,
        capture_output=True,
        text=True,
    )


class CiSignPackagesSourceTests(unittest.TestCase):
    def test_release_jobs_sign_and_do_not_publish(self) -> None:
        text = CI.read_text(encoding="utf-8")
        self.assertIn('sh scripts/ci-sign-packages.sh "$NGINR_PACKAGE"', text)
        self.assertIn("sh scripts/ci-fetch-nfpm.sh /tmp/nginr-nfpm", text)
        self.assertIn('NGINR_PACKAGE: "deb"', text)
        self.assertIn('NGINR_PACKAGE: "rpm"', text)
        self.assertIn("CI_COMMIT_BRANCH", text)
        self.assertNotIn("docker push", text)
        self.assertNotIn("twine upload", text)
        self.assertNotIn("gh release", text)

    def test_rpm_sign_uses_extra_args_on_modern_rpm(self) -> None:
        source = (ROOT / "scripts" / "sign-release.sh").read_text(encoding="utf-8")
        self.assertIn("_gpg_sign_cmd_extra_args", source)
        self.assertIn("--passphrase-file", source)
        docker = (ROOT / "scripts" / "ci-sign-packages.sh").read_text(encoding="utf-8")
        self.assertIn("_gpg_sign_cmd_extra_args", docker)

    def test_helper_refuses_debug_trace(self) -> None:
        if not _bash():
            self.skipTest("needs sh")
        result = _run(
            [_bash() or "sh", str(SIGN), "deb", "missing.deb"],
            {"CI_DEBUG_TRACE": "true"},
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("CI_DEBUG_TRACE", result.stderr)


@unittest.skipUnless(_bash() and shutil.which("gpg") and shutil.which("base64"), "needs sh, gpg and base64")
class CiSignPackagesLiveTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="nginr-ci-sign-"))
        self.gnupg = self.tmp / "src-gnupg"
        self.gnupg.mkdir()
        os.chmod(self.gnupg, 0o700)
        self.passphrase = "test-passphrase-not-a-secret"
        batch = self.tmp / "batch"
        batch.write_text(
            "\n".join(
                [
                    "Key-Type: RSA",
                    "Key-Length: 2048",
                    "Key-Usage: sign",
                    "Name-Real: nginr test",
                    "Name-Email: test@example.invalid",
                    "Expire-Date: 0",
                    f"Passphrase: {self.passphrase}",
                    "%commit",
                    "",
                ]
            ),
            encoding="ascii",
        )
        generated = _run(
            [
                "gpg",
                "--homedir",
                str(self.gnupg),
                "--batch",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                self.passphrase,
                "--generate-key",
                str(batch),
            ],
            {},
        )
        self.assertEqual(generated.returncode, 0, generated.stderr)
        exported = _run(
            [
                "gpg",
                "--homedir",
                str(self.gnupg),
                "--batch",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                self.passphrase,
                "--armor",
                "--export-secret-keys",
            ],
            {},
        )
        self.assertEqual(exported.returncode, 0, exported.stderr)
        self.private_armor = exported.stdout
        self.cosign_key = "-----BEGIN ENCRYPTED SIGSTORE PRIVATE KEY-----\ndGVzdA==\n-----END ENCRYPTED SIGSTORE PRIVATE KEY-----\n"
        self.cosign_pub = "-----BEGIN PUBLIC KEY-----\ndGVzdA==\n-----END PUBLIC KEY-----\n"
        self.cosign_password = "test-cosign-password-not-a-secret"

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_signs_deb_without_printing_secrets(self) -> None:
        deb = self.tmp / "pkg.deb"
        deb.write_bytes(b"not-a-real-deb")
        signed = _run(
            [_bash() or "sh", str(SIGN), "deb", str(deb)],
            {
                "NGINR_RELEASE_KEYDIR": str(self.tmp / "loaded"),
                "NGINR_GPG_PRIVATE_KEY": self.private_armor,
                "NGINR_GPG_PASSPHRASE": self.passphrase,
                "NGINR_COSIGN_KEY": self.cosign_key,
                "NGINR_COSIGN_PUB": self.cosign_pub,
                "NGINR_COSIGN_PASSWORD": self.cosign_password,
            },
        )
        self.assertEqual(signed.returncode, 0, signed.stderr)
        self.assertTrue(Path(str(deb) + ".asc").is_file())
        self.assertIn("signed deb packages: 1", signed.stdout)
        self.assertNotIn(self.private_armor, signed.stdout)
        self.assertNotIn(self.private_armor, signed.stderr)
        self.assertNotIn(self.passphrase, signed.stdout)
        self.assertNotIn(self.passphrase, signed.stderr)
        self.assertNotIn(self.cosign_password, signed.stdout)
        self.assertNotIn(self.cosign_password, signed.stderr)

    def test_rejects_missing_private_key(self) -> None:
        deb = self.tmp / "pkg.deb"
        deb.write_bytes(b"not-a-real-deb")
        signed = _run(
            [_bash() or "sh", str(SIGN), "deb", str(deb)],
            {
                "NGINR_RELEASE_KEYDIR": str(self.tmp / "loaded-missing"),
                "NGINR_GPG_PASSPHRASE": self.passphrase,
                "NGINR_COSIGN_KEY": self.cosign_key,
                "NGINR_COSIGN_PUB": self.cosign_pub,
                "NGINR_COSIGN_PASSWORD": self.cosign_password,
            },
        )
        self.assertEqual(signed.returncode, 2)
        self.assertIn("NGINR_GPG_PRIVATE_KEY is required", signed.stderr)
        self.assertFalse(Path(str(deb) + ".asc").exists())


if __name__ == "__main__":
    unittest.main()
