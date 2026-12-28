"""Автономные тесты внешнего стенда. Docker не нужен."""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import collect_release_stand  # noqa: E402
import coverage_badge  # noqa: E402
import external_stand  # noqa: E402
import pages_stand  # noqa: E402


class RewriteTests(unittest.TestCase):
    def test_listen_root_pki_and_upstream_are_rewritten(self) -> None:
        text = (
            "listen 127.0.0.1:18081;\n"
            "root www;\n"
            "ssl_certificate pki/cert.pem;\n"
            "proxy_pass http://127.0.0.1:19080;\n"
            "allow 127.0.0.1;\n"
        )
        got = external_stand.rewrite_nginx_like(text, "10.0.0.8")
        self.assertIn("listen 0.0.0.0:8080;", got)
        self.assertIn("root /compare/www;", got)
        self.assertIn("/compare/pki/cert.pem", got)
        self.assertIn("10.0.0.8:19080", got)
        self.assertIn("allow 10.0.0.0/8;", got)

    def test_lb_backends_become_compose_names(self) -> None:
        text = "server 127.0.0.1:19101;\nserver 127.0.0.1:19102;\n"
        got = external_stand.rewrite_nginx_like(text, "10.0.0.8")
        self.assertIn("backend-a:8080", got)
        self.assertIn("backend-b:8080", got)


class ConfigPairTests(unittest.TestCase):
    def test_lb_pair_differs_only_by_listen_port(self) -> None:
        left = (ROOT / "configs" / "compare" / "lb.nginx.conf").read_text(encoding="utf-8")
        right = (ROOT / "configs" / "compare" / "lb.nginr.conf").read_text(encoding="utf-8")
        self.assertEqual(
            left.replace("127.0.0.1:18080", "PORT"),
            right.replace("127.0.0.1:18081", "PORT"),
        )
        self.assertIn("proxy_connect_timeout 2s;", left)
        self.assertIn("proxy_next_upstream error timeout http_502;", right)

    def test_h3_nginr_uses_single_quic_listen(self) -> None:
        text = (ROOT / "configs" / "compare" / "h3.nginr.conf").read_text(encoding="utf-8")
        self.assertIn("listen 127.0.0.1:18081 quic ssl;", text)
        self.assertEqual(text.count("listen "), 1)

    def test_h2_pair_differs_only_by_listen_port(self) -> None:
        left = (ROOT / "configs" / "compare" / "h2.nginx.conf").read_text(encoding="utf-8")
        right = (ROOT / "configs" / "compare" / "h2.nginr.conf").read_text(encoding="utf-8")
        self.assertEqual(
            left.replace("127.0.0.1:18080", "PORT"),
            right.replace("127.0.0.1:18081", "PORT"),
        )
        self.assertIn("http2 on;", left)

    def test_h2_load_keeps_connection_and_several_streams(self) -> None:
        import inspect

        source = inspect.getsource(external_stand.run_http_version)
        self.assertIn("version_load", source)
        self.assertNotIn("timed_probe", source)
        self.assertGreaterEqual(external_stand.VERSION_STREAMS, 2)
        load = inspect.getsource(external_stand.version_load)
        self.assertIn("H2Conn", load)
        self.assertIn("h3_load", load)
        self.assertIn("keepalive", load)

    def test_rps_chart_scales_within_scenario_families(self) -> None:
        svg = pages_stand.rps_chart(
            {
                "rows": [
                    {
                        "scenario": "http",
                        "peers": {"nginx": {"load": {"rps": 2000}}, "nginr": {"load": {"rps": 1900}}},
                    },
                    {
                        "scenario": "stream",
                        "peers": {"nginx": {"load": {"rps": 33000}}, "nginr": {"load": {"rps": 32000}}},
                    },
                    {
                        "scenario": "h2",
                        "peers": {"nginx": {"load": {"rps": 470}}, "nginr": {"load": {"rps": 450}}},
                    },
                ]
            }
        )
        self.assertIsNotNone(svg)
        assert svg is not None
        self.assertIn("шкала внутри семейства", svg)
        self.assertIn('width="360.0"', svg)

    def test_default_scenarios_cover_compare_and_lb(self) -> None:
        names = external_stand.DEFAULT_SCENARIOS.split(",")
        self.assertEqual(names[: len(external_stand.ORDER)], list(external_stand.ORDER))
        self.assertEqual(names[-7:], ["lb", "lb_iphash", "lb_weight", "lb_least", "reload", "h2", "h3"])

    def test_peer_images_are_pinned(self) -> None:
        peers = json.loads((ROOT / "configs" / "compare" / "peers.json").read_text(encoding="utf-8"))
        self.assertEqual(set(peers), {"nginx", "caddy", "haproxy"})
        for image in peers.values():
            self.assertIn(":", image)
            self.assertNotEqual(image.split(":", 1)[1], "latest")


class CoverageBadgeTests(unittest.TestCase):
    def test_percent_and_color(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "llvm.json"
            src.write_text(
                json.dumps({"data": [{"totals": {"lines": {"count": 200, "covered": 150}}}]}),
                encoding="utf-8",
            )
            self.assertEqual(coverage_badge.percent_from_llvm(src), 75.0)
            self.assertEqual(coverage_badge.color_for(75.0), "green")
            self.assertEqual(coverage_badge.color_for(20.0), "red")


class PagesStandTests(unittest.TestCase):
    def test_keeps_packages_and_writes_history(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            live = root / "live"
            (live / "apt" / "stable").mkdir(parents=True)
            (live / "index.html").write_text("apt/stable", encoding="utf-8")
            (live / "apt" / "stable" / "Release").write_text("ok", encoding="utf-8")
            coverage = root / "coverage.json"
            coverage.write_text('{"schemaVersion":1,"label":"coverage","message":"70.0%","color":"green"}\n', encoding="utf-8")
            report = root / "history.json"
            report.write_text(
                json.dumps(
                    {
                        "tag": "external-tests",
                        "commit": "abc",
                        "peers": {"nginx": "nginx:stable"},
                        "rows": [{"scenario": "http", "match": True, "peers": {"nginx": {"load": {"rps": 10, "p95_ms": 2, "failures": 0}}}}],
                    }
                ),
                encoding="utf-8",
            )
            out = root / "out"
            pages_stand.assemble(out, live, coverage, report, True)
            self.assertTrue((out / "apt" / "stable" / "Release").is_file())
            self.assertTrue((out / "coverage.json").is_file())
            self.assertTrue((out / "stand.json").is_file())
            self.assertTrue((out / "coverage" / "chart.svg").is_file())
            self.assertTrue((out / "bench" / "chart.svg").is_file())
            self.assertTrue((out / "bench" / "rps.svg").is_file())
            self.assertIn("70.0%", (out / "coverage" / "index.html").read_text(encoding="utf-8"))
            stand = json.loads((out / "stand.json").read_text(encoding="utf-8"))
            self.assertEqual(stand["message"], "1/1")
            self.assertTrue((out / "bench" / "history.json").is_file())

    def test_missing_inputs_do_not_invent_badge_numbers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            pages_stand.assemble(out, None, None, None, False)
            self.assertFalse((out / "coverage.json").is_file())
            self.assertFalse((out / "stand.json").is_file())
            self.assertIn("данных ещё нет", (out / "coverage" / "chart.svg").read_text(encoding="utf-8"))
            self.assertIn("данных ещё нет", (out / "bench" / "chart.svg").read_text(encoding="utf-8"))
            self.assertIn("Данных о покрытии ещё нет", (out / "coverage" / "index.html").read_text(encoding="utf-8"))
            self.assertIn("Данных о сравнении ещё нет", (out / "bench" / "index.html").read_text(encoding="utf-8"))

    def test_refuses_empty_tree_when_packages_required(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            with self.assertRaises(pages_stand.PagesError):
                pages_stand.assemble(out, None, None, None, True)

    def test_copy_stand_replaces_existing_stub_directories(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            live = root / "live"
            dest = root / "pages"
            (live / "bench").mkdir(parents=True)
            (live / "coverage").mkdir(parents=True)
            (dest / "bench").mkdir(parents=True)
            (dest / "coverage").mkdir(parents=True)
            (live / "bench" / "index.html").write_text("live-bench", encoding="utf-8")
            (live / "coverage" / "index.html").write_text("live-coverage", encoding="utf-8")
            (live / "coverage.json").write_text('{"message":"70.0%"}\n', encoding="utf-8")
            (live / "stand.json").write_text('{"message":"1/1"}\n', encoding="utf-8")
            (dest / "bench" / "index.html").write_text("stub-bench", encoding="utf-8")
            (dest / "coverage" / "index.html").write_text("stub-coverage", encoding="utf-8")
            pages_stand.copy_stand_artifacts(live, dest)
            self.assertEqual(
                (dest / "bench" / "index.html").read_text(encoding="utf-8"),
                "live-bench",
            )
            self.assertEqual(
                (dest / "coverage" / "index.html").read_text(encoding="utf-8"),
                "live-coverage",
            )
            self.assertFalse((dest / "bench" / "bench").exists())
            self.assertFalse((dest / "coverage" / "coverage").exists())
            self.assertEqual(
                (dest / "coverage.json").read_text(encoding="utf-8"),
                '{"message":"70.0%"}\n',
            )
            self.assertEqual(
                (dest / "stand.json").read_text(encoding="utf-8"),
                '{"message":"1/1"}\n',
            )

    def test_replaced_stand_pages_keep_docs_stylesheet_links(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest = root / "pages"
            live = root / "live"
            pages_stand.pages_docs.write_site(dest, ROOT)
            live.mkdir()
            pages_stand.copy_tree(dest / "bench", live / "bench")
            pages_stand.copy_tree(dest / "coverage", live / "coverage")
            (dest / "bench" / "index.html").write_text("stale-stub", encoding="utf-8")
            pages_stand.copy_stand_artifacts(live, dest)
            pages_stand.pages_docs.write_site(dest, ROOT)
            self.assertFalse((dest / "bench" / "bench").exists())
            self.assertFalse((dest / "coverage" / "coverage").exists())
            self.assertEqual(pages_stand.pages_docs.check_html_links(dest), [])

    def test_apply_stand_writes_load_numbers_and_keeps_packages(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "pages"
            (out / "apt" / "stable").mkdir(parents=True)
            (out / "apt" / "stable" / "Release").write_text("ok", encoding="utf-8")
            coverage = root / "coverage.json"
            coverage.write_text(
                '{"schemaVersion":1,"label":"coverage","message":"90.2%","color":"brightgreen"}\n',
                encoding="utf-8",
            )
            report = root / "history.json"
            report.write_text(
                json.dumps(
                    {
                        "tag": "v0.2.0",
                        "commit": "abc",
                        "peers": {"nginx": "nginx:stable", "caddy": "caddy:2"},
                        "rows": [
                            {
                                "scenario": "http",
                                "match": True,
                                "peers": {
                                    "nginx": {"load": {"rps": 1427.7, "p95_ms": 30, "failures": 0}},
                                    "nginr": {"load": {"rps": 1356.1, "p95_ms": 32, "failures": 0}},
                                    "caddy": {"load": {"rps": 1424.6, "p95_ms": 30, "failures": 0}},
                                },
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            pages_stand.apply_stand_to_tree(out, coverage, report)
            self.assertTrue((out / "apt" / "stable" / "Release").is_file())
            bench = (out / "bench" / "index.html").read_text(encoding="utf-8")
            self.assertIn("1427.7", bench)
            self.assertIn("1356.1", bench)
            self.assertIn("caddy", bench)
            self.assertTrue((out / "bench" / "rps.svg").is_file())
            stand = json.loads((out / "stand.json").read_text(encoding="utf-8"))
            self.assertEqual(stand["message"], "1/1")
            coverage_badge_payload = json.loads((out / "coverage.json").read_text(encoding="utf-8"))
            self.assertEqual(coverage_badge_payload["message"], "90.2%")

    def test_fetch_live_stand_files_downloads_unlinked_json(self) -> None:
        files = {
            "/coverage.json": b'{"message":"90.2%"}\n',
            "/stand.json": b'{"message":"20/20"}\n',
            "/bench/history.json": b"[]\n",
            "/bench/latest.json": b"{}\n",
        }

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                payload = files.get(self.path)
                if payload is None:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, format: str, *args: object) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                dest = Path(tmp)
                base = f"http://127.0.0.1:{server.server_address[1]}/"
                pages_stand.fetch_live_stand_files(dest, base)
                self.assertEqual((dest / "coverage.json").read_bytes(), files["/coverage.json"])
                self.assertEqual((dest / "stand.json").read_bytes(), files["/stand.json"])
                self.assertTrue((dest / "bench" / "history.json").is_file())
                self.assertTrue((dest / "bench" / "latest.json").is_file())
                self.assertFalse((dest / "bench" / "rps.svg").exists())
        finally:
            server.shutdown()
            server.server_close()

    def test_fetch_live_packages_downloads_unlinked_repositories(self) -> None:
        packages = (
            "Package: nginr\n"
            "Filename: nginr_0.2.2-1_amd64.deb\n"
        )
        release = (
            "Suite: stable\n"
            "SHA256:\n"
            " 00 1 Packages\n"
        )
        primary = (
            '<?xml version="1.0"?>\n'
            '<metadata><package><location href="nginr-0.2.2-1.x86_64.rpm"/></package></metadata>\n'
        )
        repomd = (
            '<?xml version="1.0"?>\n'
            '<repomd><data type="primary"><location href="repodata/primary.xml"/></data></repomd>\n'
        )
        files = {
            "/apt/stable/Release": release.encode(),
            "/apt/stable/Packages": packages.encode(),
            "/apt/stable/nginr_0.2.2-1_amd64.deb": b"deb",
            "/rpm/stable/repodata/repomd.xml": repomd.encode(),
            "/rpm/stable/repodata/primary.xml": primary.encode(),
            "/rpm/stable/nginr-0.2.2-1.x86_64.rpm": b"rpm",
        }

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                payload = files.get(self.path)
                if payload is None:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, format: str, *args: object) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                dest = Path(tmp)
                base = f"http://127.0.0.1:{server.server_address[1]}/"
                pages_stand.fetch_live_packages(dest, base)
                self.assertEqual(
                    (dest / "apt" / "stable" / "nginr_0.2.2-1_amd64.deb").read_bytes(),
                    b"deb",
                )
                self.assertEqual(
                    (dest / "rpm" / "stable" / "nginr-0.2.2-1.x86_64.rpm").read_bytes(),
                    b"rpm",
                )
                self.assertFalse((dest / "apt" / "rc").exists())
        finally:
            server.shutdown()
            server.server_close()

    def test_package_path_rejects_parent_segments(self) -> None:
        with self.assertRaises(pages_stand.PagesError):
            pages_stand.safe_relative("../secret.deb")


class CollectReleaseStandTests(unittest.TestCase):
    def test_extract_named_file_from_artifact_zip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive_path = root / "artifact.zip"
            with collect_release_stand.zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("history.json", '{"tag":"v0.2.0"}\n')
            dest = root / "out" / "history.json"
            with collect_release_stand.zipfile.ZipFile(archive_path) as archive:
                collect_release_stand.extract_named_file(archive, "history.json", dest)
            self.assertEqual(dest.read_text(encoding="utf-8"), '{"tag":"v0.2.0"}\n')

    def test_resolve_coverage_prefers_live_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            live = root / "live"
            live.mkdir()
            (live / "coverage.json").write_text('{"message":"90.2%"}\n', encoding="utf-8")
            dest = root / "coverage.json"
            got = collect_release_stand.resolve_coverage(live, "Biowoolf/nginr", "token", "abc", dest)
            self.assertEqual(got, dest)
            self.assertEqual(dest.read_text(encoding="utf-8"), '{"message":"90.2%"}\n')


if __name__ == "__main__":
    unittest.main()
