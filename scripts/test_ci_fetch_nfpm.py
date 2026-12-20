"""Tests for GitLab nFPM fetch helper.

Run from the repository root:

    python -m unittest scripts.test_ci_fetch_nfpm -v
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
FETCH = ROOT / "scripts" / "ci-fetch-nfpm.sh"
CI = ROOT / "packaging" / "ci" / "release.gitlab-ci.yml"
VENDOR = ROOT / "packaging" / "vendor" / "nfpm_2.49.2_Linux_x86_64.tar.gz"
PINNED_SHA256 = "494554fc9105c0bcea5c5e8e6cb9b4ac155ff5b22f27501c9e9e8d8803ca1c15"
ARCHIVE_NAME = "nfpm_2.49.2_Linux_x86_64.tar.gz"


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
    for name in ("github_token", "GITHUB_TOKEN", "CI_DEBUG_TRACE"):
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


def _pinned_tarball() -> Path | None:
    candidates = [
        Path(os.environ.get("NGINR_NFPM_TARBALL", "")),
        VENDOR,
        Path(tempfile.gettempdir()) / ARCHIVE_NAME,
        ROOT / ".cache" / "nfpm" / ARCHIVE_NAME,
    ]
    for path in candidates:
        if not path.is_file():
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if digest == PINNED_SHA256:
            return path
    return None


class CiFetchNfpmSourceTests(unittest.TestCase):
    def test_release_jobs_fetch_nfpm_through_helper(self) -> None:
        text = CI.read_text(encoding="utf-8")
        self.assertIn("sh scripts/ci-fetch-nfpm.sh /tmp/nginr-nfpm", text)
        self.assertNotIn("curl -fsSL -o /tmp/nginr-nfpm/nfpm.tar.gz", text)
        helper = FETCH.read_text(encoding="utf-8")
        self.assertIn("packaging/vendor", helper)
        self.assertIn("GitHub unavailable, using vendored", helper)
        self.assertIn("github_token", helper)
        self.assertIn("CI_DEBUG_TRACE", helper)
        self.assertIn(PINNED_SHA256, helper)
        self.assertTrue(VENDOR.is_file())
        digest = hashlib.sha256(VENDOR.read_bytes()).hexdigest()
        self.assertEqual(digest, PINNED_SHA256)


class CiFetchNfpmLiveTests(unittest.TestCase):
    def setUp(self) -> None:
        self.bash = _bash()
        if not self.bash:
            self.skipTest("needs sh")
        self.tarball = _pinned_tarball()
        if self.tarball is None:
            self.skipTest("needs the pinned nFPM tarball")
        self.tmp = Path(tempfile.mkdtemp(prefix="nginr-nfpm-fetch-"))
        self.cache = self.tmp / "cache"
        self.dest = self.tmp / "dest"
        self.cache.mkdir()
        shutil.copy2(self.tarball, self.cache / ARCHIVE_NAME)

    def tearDown(self) -> None:
        if hasattr(self, "tmp"):
            shutil.rmtree(self.tmp, ignore_errors=True)

    def _stub_curl(self, body: str) -> Path:
        stub_dir = self.tmp / "bin"
        stub_dir.mkdir(exist_ok=True)
        stub = stub_dir / "curl"
        stub.write_text(body, encoding="utf-8")
        stub.chmod(0o755)
        return stub_dir

    def test_github_download_is_preferred(self) -> None:
        stub_dir = self._stub_curl(
            "#!/bin/sh\n"
            "out=\n"
            "while [ $# -gt 0 ]; do\n"
            "  if [ \"$1\" = -o ]; then out=$2; shift; fi\n"
            "  shift\n"
            "done\n"
            f"cp '{self.tarball}' \"$out\"\n"
        )
        result = _run(
            [self.bash or "sh", str(FETCH), str(self.dest)],
            {
                "NGINR_NFPM_CACHE": str(self.tmp / "download-cache"),
                "PATH": str(stub_dir) + os.pathsep + os.environ.get("PATH", ""),
            },
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("downloaded", result.stdout)
        self.assertNotIn("using vendored", result.stdout)
        self.assertTrue((self.dest / "nfpm").is_file())

    def test_github_token_is_sent_and_not_printed(self) -> None:
        token = "ghp_" + "T" * 32
        marker = self.tmp / "auth-seen"
        stub_dir = self._stub_curl(
            "#!/bin/sh\n"
            "out=\n"
            "config=\n"
            "while [ $# -gt 0 ]; do\n"
            "  if [ \"$1\" = -o ]; then out=$2; shift; fi\n"
            "  if [ \"$1\" = --config ]; then config=$2; shift; fi\n"
            "  shift\n"
            "done\n"
            f"grep -F 'Authorization: Bearer {token}' \"$config\" >/dev/null\n"
            f"printf 'auth-ok' > '{marker}'\n"
            f"cp '{self.tarball}' \"$out\"\n"
        )
        result = _run(
            [self.bash or "sh", str(FETCH), str(self.dest)],
            {
                "github_token": token,
                "NGINR_NFPM_CACHE": str(self.tmp / "token-cache"),
                "PATH": str(stub_dir) + os.pathsep + os.environ.get("PATH", ""),
            },
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(marker.is_file())
        self.assertNotIn(token, result.stdout)
        self.assertNotIn(token, result.stderr)
        self.assertTrue((self.dest / "nfpm").is_file())

    def test_debug_trace_refuses_github_token(self) -> None:
        token = "ghp_" + "T" * 32
        result = _run(
            [self.bash or "sh", str(FETCH), str(self.dest)],
            {
                "github_token": token,
                "CI_DEBUG_TRACE": "true",
                "NGINR_NFPM_CACHE": str(self.tmp / "trace-cache"),
            },
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("CI_DEBUG_TRACE", result.stderr)
        self.assertNotIn(token, result.stdout)
        self.assertNotIn(token, result.stderr)
        self.assertFalse((self.dest / "nfpm").exists())

    def test_vendored_tarball_used_when_download_fails(self) -> None:
        stub_dir = self._stub_curl("#!/bin/sh\necho curl-failed >&2\nexit 35\n")
        result = _run(
            [self.bash or "sh", str(FETCH), str(self.dest)],
            {
                "NGINR_NFPM_CACHE": str(self.tmp / "empty-cache"),
                "PATH": str(stub_dir) + os.pathsep + os.environ.get("PATH", ""),
            },
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("using vendored", result.stdout)
        self.assertTrue((self.dest / "nfpm").is_file())

    def test_cached_tarball_used_when_download_fails(self) -> None:
        stub_dir = self._stub_curl("#!/bin/sh\necho curl-failed >&2\nexit 35\n")
        result = _run(
            [self.bash or "sh", str(FETCH), str(self.dest)],
            {
                "NGINR_NFPM_CACHE": str(self.cache),
                "NGINR_NFPM_VENDOR": "none",
                "PATH": str(stub_dir) + os.pathsep + os.environ.get("PATH", ""),
            },
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("using cached", result.stdout)
        self.assertTrue((self.dest / "nfpm").is_file())

    def test_hash_mismatch_is_rejected(self) -> None:
        stub_dir = self._stub_curl(
            "#!/bin/sh\n"
            "out=\n"
            "while [ $# -gt 0 ]; do\n"
            "  if [ \"$1\" = -o ]; then out=$2; shift; fi\n"
            "  shift\n"
            "done\n"
            "printf 'tampered' > \"$out\"\n"
        )
        result = _run(
            [self.bash or "sh", str(FETCH), str(self.dest)],
            {
                "NGINR_NFPM_CACHE": str(self.tmp / "bad-cache"),
                "NGINR_NFPM_VENDOR": "none",
                "PATH": str(stub_dir) + os.pathsep + os.environ.get("PATH", ""),
            },
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("SHA-256 does not match", result.stderr)
        self.assertFalse((self.dest / "nfpm").exists())


if __name__ == "__main__":
    unittest.main()
