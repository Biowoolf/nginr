"""Автономные тесты внешнего стенда. Docker не нужен."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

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


if __name__ == "__main__":
    unittest.main()
