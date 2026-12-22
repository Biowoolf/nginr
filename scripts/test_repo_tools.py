"""Tests for local apt/rpm repository helpers.

Run from the repository root:

    python -m unittest scripts.test_repo_tools -v
"""

from __future__ import annotations

import gzip
import hashlib
import importlib.util
import io
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"


def _load(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / filename)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


build_apt_repo = _load("nginr_build_apt_repo", "build-apt-repo.py")
build_rpm_repo = _load("nginr_build_rpm_repo", "build-rpm-repo.py")
sign_repo = _load("nginr_sign_repo", "sign-repo.py")


def _ar_member(name: str, payload: bytes) -> bytes:
    header = (
        f"{name:<16}{'0':<12}{'0':<6}{'0':<6}{'100644':<8}{len(payload):<10}`\n"
    ).encode("ascii")
    padding = b"\n" if len(payload) % 2 else b""
    return header + payload + padding


def write_minimal_deb(path: Path, package: str = "nginr", version: str = "0.1.0-1") -> None:
    control = (
        f"Package: {package}\n"
        f"Version: {version}\n"
        "Architecture: amd64\n"
        "Maintainer: nginr maintainers PLACEHOLDER <maintainer@example.invalid>\n"
        "Installed-Size: 12\n"
        "Depends: libc6 (>= 2.34)\n"
        "Section: httpd\n"
        "Priority: optional\n"
        "Description: local test package\n"
    ).encode("utf-8")
    control_tar = io.BytesIO()
    with tarfile.open(fileobj=control_tar, mode="w:gz") as archive:
        info = tarfile.TarInfo("./control")
        info.size = len(control)
        archive.addfile(info, io.BytesIO(control))
    data_tar = io.BytesIO()
    with tarfile.open(fileobj=data_tar, mode="w:gz") as archive:
        payload = b"nginr-test\n"
        info = tarfile.TarInfo("./usr/sbin/nginr")
        info.size = len(payload)
        archive.addfile(info, io.BytesIO(payload))
    blob = b"!<arch>\n"
    blob += _ar_member("debian-binary", b"2.0\n")
    blob += _ar_member("control.tar.gz", control_tar.getvalue())
    blob += _ar_member("data.tar.gz", data_tar.getvalue())
    path.write_bytes(blob)


class AptRepoTests(unittest.TestCase):
    def test_builds_packages_and_release_for_suite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            deb = root / "nginr_0.1.0-1_amd64.deb"
            write_minimal_deb(deb)
            out = root / "apt"
            build_apt_repo.build_apt_repo([deb], out, suite="rc")
            packages = (out / "Packages").read_text(encoding="utf-8")
            self.assertIn("Package: nginr\n", packages)
            self.assertIn("Filename: nginr_0.1.0-1_amd64.deb\n", packages)
            digest = hashlib.sha256(deb.read_bytes()).hexdigest()
            self.assertIn(f"SHA256: {digest}\n", packages)
            with gzip.open(out / "Packages.gz", "rb") as handle:
                self.assertEqual(handle.read().decode("utf-8"), packages)
            release = (out / "Release").read_text(encoding="utf-8")
            self.assertIn("Suite: rc\n", release)
            self.assertIn("SHA256:\n", release)
            self.assertTrue((out / "nginr_0.1.0-1_amd64.deb").is_file())

    def test_rejects_unknown_suite_and_empty_input(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "apt"
            with self.assertRaises(build_apt_repo.AptRepoError):
                build_apt_repo.build_apt_repo([], out, suite="rc")
            deb = Path(tmp) / "pkg.deb"
            write_minimal_deb(deb)
            with self.assertRaises(build_apt_repo.AptRepoError):
                build_apt_repo.build_apt_repo([deb], out, suite="nightly")

    def test_cli_rejects_missing_package(self) -> None:
        result = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS / "build-apt-repo.py"),
                "missing.deb",
                "--out",
                "unused",
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("not a .deb file", result.stderr)


class SignRepoTests(unittest.TestCase):
    PASSPHRASE = "test-passphrase-not-a-secret"

    def _mock_run_success(self, observed: dict[str, object]):
        def run(command, **kwargs):
            self.assertIn("--passphrase-fd", command)
            fd = int(command[command.index("--passphrase-fd") + 1])
            self.assertIn(fd, kwargs["pass_fds"])
            os.lseek(fd, 0, os.SEEK_SET)
            observed["passphrase"] = os.read(fd, 4096).decode("utf-8")
            observed["entries"] = sorted(os.listdir(observed["gpg_home"]))
            for entry in observed["entries"]:
                if entry != ".nginr-passphrase":
                    path = Path(observed["gpg_home"]) / entry
                    observed["mode"] = path.stat().st_mode & 0o777
                    observed["name"] = entry
            return subprocess.CompletedProcess(command, 0, "", "")

        return run

    def test_passphrase_file_is_private_unique_and_removed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gpg_home = Path(tmp) / "gnupg"
            gpg_home.mkdir()
            victim = Path(tmp) / "victim"
            victim.write_text("untouched", encoding="utf-8")
            (gpg_home / ".nginr-passphrase").symlink_to(victim)
            observed: dict[str, object] = {"gpg_home": str(gpg_home)}
            with mock.patch.dict(
                os.environ,
                {
                    "NGINR_GPG_PASSPHRASE": self.PASSPHRASE,
                    "NGINR_GPG_PASSPHRASE_FILE": "",
                },
            ), mock.patch.object(
                sign_repo.subprocess,
                "run",
                side_effect=self._mock_run_success(observed),
            ):
                sign_repo._gpg(gpg_home, ["--version"])
            self.assertEqual(observed["passphrase"], self.PASSPHRASE)
            self.assertEqual(observed["mode"], 0o600)
            self.assertNotEqual(observed["name"], ".nginr-passphrase")
            self.assertEqual(victim.read_text(encoding="utf-8"), "untouched")
            self.assertEqual(sorted(os.listdir(gpg_home)), [".nginr-passphrase"])

    def test_temp_passphrase_file_removed_on_gpg_missing_or_failure(self) -> None:
        for side_effect, returncode in ((FileNotFoundError("gpg"), None), (None, 1)):
            with self.subTest(returncode=returncode):
                with tempfile.TemporaryDirectory() as tmp:
                    gpg_home = Path(tmp)
                    run_args: dict[str, object] = {}
                    if side_effect is not None:
                        run_args["side_effect"] = side_effect
                    else:
                        run_args["return_value"] = subprocess.CompletedProcess(
                            [], returncode, "", "gpg failed"
                        )
                    with mock.patch.dict(
                        os.environ,
                        {
                            "NGINR_GPG_PASSPHRASE": self.PASSPHRASE,
                            "NGINR_GPG_PASSPHRASE_FILE": "",
                        },
                    ), mock.patch.object(
                        sign_repo.subprocess, "run", **run_args
                    ):
                        with self.assertRaises(sign_repo.SignRepoError):
                            sign_repo._gpg(gpg_home, ["--version"])
                    self.assertEqual(os.listdir(gpg_home), [])

    def test_passphrase_file_from_environment_still_supported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gpg_home = Path(tmp) / "gnupg"
            gpg_home.mkdir()
            pass_file = Path(tmp) / "passphrase"
            pass_file.write_text(self.PASSPHRASE, encoding="utf-8")
            with mock.patch.dict(
                os.environ,
                {
                    "NGINR_GPG_PASSPHRASE": "",
                    "NGINR_GPG_PASSPHRASE_FILE": str(pass_file),
                },
            ), mock.patch.object(
                sign_repo.subprocess,
                "run",
                return_value=subprocess.CompletedProcess([], 0, "", ""),
            ) as run:
                sign_repo._gpg(gpg_home, ["--version"])
            command = run.call_args.args[0]
            self.assertIn("--passphrase-file", command)
            self.assertEqual(
                command[command.index("--passphrase-file") + 1], str(pass_file)
            )
            self.assertEqual(os.listdir(gpg_home), [])

    def test_refuses_gpg_home_inside_repository(self) -> None:
        result = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS / "sign-repo.py"),
                "apt",
                str(ROOT / "tmp"),
                "--gpg-home",
                str(ROOT / "scripts"),
                "--key-id",
                "0123456789ABCDEF",
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("outside this repository", result.stderr)

    def test_apt_signer_refuses_gpg_home_inside_repository(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "apt"
            repo.mkdir()
            (repo / "Release").write_text("Suite: stable\n", encoding="utf-8")
            with self.assertRaises(sign_repo.SignRepoError) as raised:
                sign_repo.sign_apt_repo(
                    repo, ROOT / "scripts", "0123456789ABCDEF"
                )
            self.assertIn("outside this repository", str(raised.exception))
            self.assertFalse((repo / "InRelease").exists())

    def test_rpm_signer_refuses_gpg_home_inside_repository(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "rpm"
            (repo / "repodata").mkdir(parents=True)
            (repo / "repodata" / "repomd.xml").write_text(
                "<repomd/>", encoding="utf-8"
            )
            with self.assertRaises(sign_repo.SignRepoError) as raised:
                sign_repo.sign_rpm_repo(
                    repo, ROOT / "scripts", "0123456789ABCDEF"
                )
            self.assertIn("outside this repository", str(raised.exception))
            self.assertFalse((repo / "repodata" / "repomd.xml.asc").exists())

    def test_gpg_helper_refuses_gpg_home_inside_repository(self) -> None:
        with self.assertRaises(sign_repo.SignRepoError) as raised:
            sign_repo._gpg(ROOT / "scripts", ["--version"])
        self.assertIn("outside this repository", str(raised.exception))

    def test_refuses_missing_key_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = os.environ.copy()
            env.pop("NGINR_REPO_KEY_ID", None)
            result = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS / "sign-repo.py"),
                    "apt",
                    tmp,
                    "--gpg-home",
                    tmp,
                ],
                check=False,
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("key-id", result.stderr)


class RpmRepoTests(unittest.TestCase):
    def test_requires_createrepo_or_builds_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rpm = Path(tmp) / "nginr-0.1.0-1.x86_64.rpm"
            rpm.write_bytes(b"not-a-real-rpm")
            out = Path(tmp) / "rpm"
            if shutil.which("createrepo_c") or shutil.which("createrepo"):
                with self.assertRaises(build_rpm_repo.RpmRepoError):
                    build_rpm_repo.build_rpm_repo([rpm], out, suite="rc")
            else:
                with self.assertRaises(build_rpm_repo.RpmRepoError) as raised:
                    build_rpm_repo.build_rpm_repo([rpm], out, suite="rc")
                self.assertIn("createrepo_c", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
