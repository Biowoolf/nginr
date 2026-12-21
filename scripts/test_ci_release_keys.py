"""Tests for GitLab release-key loading.

Run from the repository root:

    python -m unittest scripts.test_ci_release_keys -v
"""

from __future__ import annotations

import base64
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
LOADER = ROOT / "scripts" / "ci-load-release-keys.sh"
VERIFY = ROOT / "scripts" / "ci-verify-release-keys.sh"
SIGN = ROOT / "scripts" / "sign-release.sh"

# GitLab injects the real release variables into every job, including python-tests.
# Throwaway test keys must not inherit those values.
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
    "DOCKERHUB_USER",
    "DOCKERHUB_TOKEN",
)


def _bash() -> str | None:
    return shutil.which("bash") or shutil.which("sh")


def _run(args: list[str], env: dict[str, str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    for name in _AMBIENT_RELEASE_VARS:
        merged.pop(name, None)
    merged.update(env)
    return subprocess.run(
        args,
        cwd=cwd or ROOT,
        env=merged,
        check=False,
        capture_output=True,
        text=True,
    )


@unittest.skipUnless(_bash() and shutil.which("gpg") and shutil.which("base64"), "needs sh, gpg and base64")
class CiReleaseKeyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="nginr-ci-keys-"))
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

    def _load(self, extra: dict[str, str]) -> subprocess.CompletedProcess[str]:
        keydir = self.tmp / "loaded"
        env = {
            "NGINR_RELEASE_KEYDIR": str(keydir),
            "NGINR_GPG_PASSPHRASE": self.passphrase,
            "NGINR_COSIGN_KEY": self.cosign_key,
            "NGINR_COSIGN_PUB": self.cosign_pub,
            "NGINR_COSIGN_PASSWORD": self.cosign_password,
        }
        env.update(extra)
        return _run([_bash() or "sh", str(LOADER)], env)

    def test_load_accepts_base64_and_does_not_print_secrets(self) -> None:
        encoded = base64.b64encode(self.private_armor.encode("ascii")).decode("ascii")
        loaded = self._load({"NGINR_GPG_PRIVATE_KEY": encoded})
        self.assertEqual(loaded.returncode, 0, loaded.stderr)
        self.assertNotIn(self.private_armor, loaded.stdout)
        self.assertNotIn(self.private_armor, loaded.stderr)
        self.assertNotIn(self.passphrase, loaded.stdout)
        self.assertNotIn(self.passphrase, loaded.stderr)
        self.assertNotIn(self.cosign_password, loaded.stdout)
        self.assertNotIn(self.cosign_password, loaded.stderr)
        self.assertNotIn(encoded, loaded.stdout)
        self.assertIn("export GNUPGHOME=", loaded.stdout)
        self.assertIn("export NGINR_COSIGN_PASSWORD_FILE=", loaded.stdout)
        self.assertTrue((self.tmp / "loaded" / "gpg-private.asc").is_file())
        mode = (self.tmp / "loaded" / "gpg-private.asc").stat().st_mode
        self.assertEqual(stat.S_IMODE(mode), 0o600)

    def test_load_accepts_gitlab_file_path(self) -> None:
        key_file = self.tmp / "gitlab-file-var"
        key_file.write_text(self.private_armor, encoding="ascii")
        loaded = self._load({"NGINR_GPG_PRIVATE_KEY": str(key_file)})
        self.assertEqual(loaded.returncode, 0, loaded.stderr)
        self.assertNotIn("BEGIN PGP PRIVATE KEY BLOCK", loaded.stdout)

    def test_load_accepts_raw_armored_env_text(self) -> None:
        loaded = self._load({"NGINR_GPG_PRIVATE_KEY": self.private_armor})
        self.assertEqual(loaded.returncode, 0, loaded.stderr)
        self.assertIn("export GNUPGHOME=", loaded.stdout)
        self.assertNotIn(self.private_armor, loaded.stdout)
        self.assertNotIn(self.private_armor, loaded.stderr)
        self.assertNotIn(self.passphrase, loaded.stdout)
        self.assertNotIn(self.passphrase, loaded.stderr)
        written = (self.tmp / "loaded" / "gpg-private.asc").read_text(encoding="ascii")
        self.assertIn("BEGIN PGP PRIVATE KEY BLOCK", written)
        self.assertIn("\n", written)

    def test_load_accepts_armored_env_text_with_literal_newlines(self) -> None:
        escaped = self.private_armor.replace("\n", "\\n")
        self.assertNotIn("\n", escaped)
        loaded = self._load(
            {
                "NGINR_GPG_PRIVATE_KEY": escaped,
                "NGINR_COSIGN_KEY": self.cosign_key.replace("\n", "\\n"),
                "NGINR_COSIGN_PUB": self.cosign_pub.replace("\n", "\\n"),
            }
        )
        self.assertEqual(loaded.returncode, 0, loaded.stderr)
        self.assertIn("export GNUPGHOME=", loaded.stdout)
        self.assertNotIn(self.private_armor, loaded.stdout)
        self.assertNotIn(self.private_armor, loaded.stderr)
        self.assertNotIn(escaped, loaded.stdout)
        self.assertNotIn(self.passphrase, loaded.stdout)
        self.assertNotIn(self.passphrase, loaded.stderr)
        written = (self.tmp / "loaded" / "gpg-private.asc").read_text(encoding="ascii")
        self.assertIn("BEGIN PGP PRIVATE KEY BLOCK", written)
        self.assertIn("\n", written)

    def test_load_accepts_passphrase_file_path(self) -> None:
        pass_file = self.tmp / "gitlab-passphrase-var"
        pass_file.write_text(self.passphrase + "\n", encoding="ascii")
        loaded = self._load(
            {
                "NGINR_GPG_PRIVATE_KEY": self.private_armor,
                "NGINR_GPG_PASSPHRASE": str(pass_file),
            }
        )
        self.assertEqual(loaded.returncode, 0, loaded.stderr)
        self.assertNotIn(self.passphrase, loaded.stdout)
        self.assertNotIn(self.passphrase, loaded.stderr)

    def test_load_rejects_missing_cosign_password(self) -> None:
        loaded = self._load(
            {
                "NGINR_GPG_PRIVATE_KEY": self.private_armor,
                "NGINR_COSIGN_PASSWORD": "",
            }
        )
        self.assertEqual(loaded.returncode, 2)
        self.assertIn("NGINR_COSIGN_PASSWORD is required", loaded.stderr)
        self.assertNotIn(self.private_armor, loaded.stderr)
        self.assertNotIn(self.cosign_password, loaded.stderr)

    def test_load_accepts_cosign_password_file_path(self) -> None:
        pass_file = self.tmp / "gitlab-cosign-password-var"
        pass_file.write_text(self.cosign_password + "\n", encoding="ascii")
        loaded = self._load(
            {
                "NGINR_GPG_PRIVATE_KEY": self.private_armor,
                "NGINR_COSIGN_PASSWORD": str(pass_file),
            }
        )
        self.assertEqual(loaded.returncode, 0, loaded.stderr)
        self.assertNotIn(self.cosign_password, loaded.stdout)
        self.assertNotIn(self.cosign_password, loaded.stderr)
        written = (self.tmp / "loaded" / "cosign-password").read_text(encoding="ascii")
        self.assertEqual(written, self.cosign_password)

    def test_sign_cosign_requires_password_for_encrypted_key(self) -> None:
        key = self.tmp / "cosign.key"
        key.write_text(self.cosign_key, encoding="ascii")
        signed = _run(
            [
                _bash() or "sh",
                str(SIGN),
                "--dry-run",
                "cosign-image",
                "registry.example/nginr@sha256:" + ("a" * 64),
            ],
            {"NGINR_COSIGN_KEY_REF": str(key)},
        )
        self.assertEqual(signed.returncode, 2)
        self.assertIn("encrypted cosign key needs COSIGN_PASSWORD or NGINR_COSIGN_PASSWORD", signed.stderr)

    def test_load_rejects_missing_passphrase(self) -> None:
        loaded = self._load(
            {
                "NGINR_GPG_PRIVATE_KEY": self.private_armor,
                "NGINR_GPG_PASSPHRASE": "",
            }
        )
        self.assertEqual(loaded.returncode, 2)
        self.assertIn("NGINR_GPG_PASSPHRASE is required", loaded.stderr)
        self.assertNotIn(self.private_armor, loaded.stderr)

    def test_load_accepts_visible_passphrase_when_key_was_created_with_cr(self) -> None:
        gnupg = self.tmp / "cr-gnupg"
        gnupg.mkdir()
        os.chmod(gnupg, 0o700)
        batch = self.tmp / "cr-batch"
        batch.write_text(
            "\n".join(
                [
                    "Key-Type: RSA",
                    "Key-Length: 2048",
                    "Key-Usage: sign",
                    "Name-Real: nginr cr test",
                    "Name-Email: cr@example.invalid",
                    "Expire-Date: 0",
                    "%commit",
                    "",
                ]
            ),
            encoding="ascii",
        )
        pass_file = self.tmp / "cr-passphrase.txt"
        pass_file.write_bytes(self.passphrase.encode("ascii") + b"\r\n")
        generated = _run(
            [
                "gpg",
                "--homedir",
                str(gnupg),
                "--batch",
                "--pinentry-mode",
                "loopback",
                "--passphrase-file",
                str(pass_file),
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
                str(gnupg),
                "--batch",
                "--pinentry-mode",
                "loopback",
                "--passphrase-file",
                str(pass_file),
                "--armor",
                "--export-secret-keys",
            ],
            {},
        )
        self.assertEqual(exported.returncode, 0, exported.stderr)
        probe = self.tmp / "cr-probe"
        probe.write_text("probe\n", encoding="ascii")
        clean_unlock = _run(
            [
                "gpg",
                "--homedir",
                str(gnupg),
                "--batch",
                "--yes",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                self.passphrase,
                "--detach-sign",
                "--output",
                str(self.tmp / "cr-probe.clean.sig"),
                str(probe),
            ],
            {},
        )
        self.assertNotEqual(clean_unlock.returncode, 0)
        loaded = self._load(
            {
                "NGINR_GPG_PRIVATE_KEY": exported.stdout,
                "NGINR_GPG_PASSPHRASE": self.passphrase,
            }
        )
        self.assertEqual(loaded.returncode, 0, loaded.stderr)
        self.assertNotIn(self.passphrase, loaded.stdout)
        self.assertNotIn(self.passphrase, loaded.stderr)

    def test_load_rejects_wrong_passphrase(self) -> None:
        loaded = self._load(
            {
                "NGINR_GPG_PRIVATE_KEY": self.private_armor,
                "NGINR_GPG_PASSPHRASE": "wrong-passphrase-value",
            }
        )
        self.assertEqual(loaded.returncode, 2)
        self.assertIn("does not unlock the imported GPG key", loaded.stderr)
        self.assertNotIn("wrong-passphrase-value", loaded.stdout)
        self.assertNotIn("wrong-passphrase-value", loaded.stderr)

    def test_load_refuses_directory_inside_checkout(self) -> None:
        loaded = self._load(
            {
                "NGINR_GPG_PRIVATE_KEY": self.private_armor,
                "NGINR_RELEASE_KEYDIR": str(ROOT / "tmp-should-not-exist-keys"),
            }
        )
        self.assertEqual(loaded.returncode, 2)
        self.assertIn("inside the repository", loaded.stderr)
        self.assertFalse((ROOT / "tmp-should-not-exist-keys").exists())

    def test_sign_deb_uses_passphrase_without_printing_it(self) -> None:
        loaded = self._load({"NGINR_GPG_PRIVATE_KEY": self.private_armor})
        self.assertEqual(loaded.returncode, 0, loaded.stderr)
        exports = dict(
            line.split("=", 1) for line in loaded.stdout.splitlines() if line.startswith("export ")
        )
        gnupg = exports["export GNUPGHOME"]
        listing = _run(
            ["gpg", "--homedir", gnupg, "--batch", "--list-secret-keys", "--with-colons"],
            {},
        )
        key_id = ""
        for line in listing.stdout.splitlines():
            if line.startswith("fpr:"):
                key_id = line.split(":")[9]
                break
        self.assertTrue(key_id)
        deb = self.tmp / "pkg.deb"
        deb.write_bytes(b"not-a-real-deb")
        signed = _run(
            [_bash() or "sh", str(SIGN), "deb", str(deb)],
            {
                "GNUPGHOME": gnupg,
                "NGINR_DEB_KEY_ID": key_id,
                "NGINR_GPG_PASSPHRASE": self.passphrase,
            },
        )
        self.assertEqual(signed.returncode, 0, signed.stderr)
        self.assertTrue(deb.with_suffix(".deb.asc").is_file())
        self.assertNotIn(self.passphrase, signed.stdout)
        self.assertNotIn(self.passphrase, signed.stderr)

    def test_verify_signs_probe_without_printing_secrets(self) -> None:
        docker = self.tmp / "bin"
        docker.mkdir()
        stub = docker / "docker"
        stub.write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" = login ]; then cat >/dev/null; exit 0; fi\n"
            "if [ \"$1\" = logout ]; then exit 0; fi\n"
            "exit 1\n",
            encoding="ascii",
        )
        stub.chmod(0o755)
        encoded = base64.b64encode(self.private_armor.encode("ascii")).decode("ascii")
        previous = {
            name: os.environ.get(name)
            for name in ("NGINR_DEB_KEY_ID", "NGINR_RPM_KEY_ID")
        }
        os.environ["NGINR_DEB_KEY_ID"] = "5992165D01DC7166"
        os.environ["NGINR_RPM_KEY_ID"] = "5992165D01DC7166"
        try:
            verified = _run(
                [_bash() or "sh", str(VERIFY)],
                {
                    "PATH": str(docker) + os.pathsep + os.environ.get("PATH", ""),
                    "NGINR_GPG_PRIVATE_KEY": encoded,
                    "NGINR_GPG_PASSPHRASE": self.passphrase,
                    "NGINR_COSIGN_KEY": self.cosign_key,
                    "NGINR_COSIGN_PUB": self.cosign_pub,
                    "NGINR_COSIGN_PASSWORD": self.cosign_password,
                    "DOCKERHUB_USER": "ci-user",
                    "DOCKERHUB_TOKEN": "ci-token-not-a-secret",
                },
            )
        finally:
            for name, value in previous.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertIn("release key check: ok", verified.stdout)
        self.assertNotIn(self.private_armor, verified.stdout)
        self.assertNotIn(self.private_armor, verified.stderr)
        self.assertNotIn(self.passphrase, verified.stdout)
        self.assertNotIn(self.passphrase, verified.stderr)
        self.assertNotIn(self.cosign_password, verified.stdout)
        self.assertNotIn(self.cosign_password, verified.stderr)
        self.assertNotIn("ci-token-not-a-secret", verified.stdout)
        self.assertNotIn("ci-token-not-a-secret", verified.stderr)


if __name__ == "__main__":
    unittest.main()
