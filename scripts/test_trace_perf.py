"""Unit-тесты TRACE-PERF-01 стенда scripts/bench_trace.py.

Docker, nginr и Locust здесь не запускаются. Локальный in-process HTTP-коллектор
проверяется на loopback; это тест разбора OTLP, а не нагрузочный прогон.

Запуск из корня проекта:

    python -m unittest scripts.test_trace_perf -v
"""

from __future__ import annotations

import csv
import io
import json
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import bench_trace as bt


def varint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def field_bytes(number: int, payload: bytes) -> bytes:
    return varint((number << 3) | 2) + varint(len(payload)) + payload


def proto_span(trace_id: bytes, span_id: bytes) -> bytes:
    return field_bytes(1, trace_id) + field_bytes(2, span_id) + field_bytes(5, b"span")


def proto_request(spans: list[bytes]) -> bytes:
    scope = b"".join(field_bytes(2, span) for span in spans)
    resource = field_bytes(2, scope)
    return field_bytes(1, resource)


def otlp_json(traces: list[tuple[str, int]]) -> bytes:
    return json.dumps(
        {
            "resourceSpans": [
                {
                    "scopeSpans": [
                        {
                            "spans": [
                                {"traceId": trace_id, "spanId": f"{index:016x}"}
                                for index in range(count)
                            ]
                        }
                    ]
                }
                for trace_id, count in traces
            ]
        }
    ).encode("utf-8")


class FakeClock:
    def __init__(self, start: float = 0.0) -> None:
        self.now = start

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


def locust_csv(rows: list[dict], delimiter: str = ",") -> str:
    fields = [
        "Type", "Name", "Request Count", "Failure Count", "Median Response Time",
        "Average Response Time", "Min Response Time", "Max Response Time",
        "Average Content Size", "Requests/s", "Failures/s", "50%", "66%", "75%",
        "80%", "90%", "95%", "98%", "99%", "99.9%", "100%",
    ]
    stream = io.StringIO()
    writer = csv.DictWriter(stream, fieldnames=fields, delimiter=delimiter)
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    return stream.getvalue()


class ParseTests(unittest.TestCase):
    def test_percentile_and_cpu_summary(self) -> None:
        self.assertEqual(bt.percentile([], 95), None)
        self.assertEqual(bt.percentile([10], 95), 10.0)
        self.assertAlmostEqual(bt.percentile([10, 20, 30, 40], 50), 25.0)
        self.assertAlmostEqual(bt.percentile([10, 20, 30, 40], 95), 38.5)
        summary = bt.summarize_cpu([10, None, 20, 30, 40])
        self.assertEqual(summary["samples"], 4)
        self.assertAlmostEqual(summary["mean_pct"], 25.0)
        self.assertEqual(summary["max_pct"], 40.0)
        self.assertEqual(bt.summarize_cpu([None])["samples"], 0)

    def test_parse_locust_stats_aggregated_and_fallback(self) -> None:
        rows = [
            {"Type": "GET", "Name": "/hello.txt", "Request Count": 1, "Failure Count": 0,
             "Median Response Time": 1, "Average Response Time": 1, "Requests/s": 1,
             "50%": 1, "95%": 1, "99%": 1},
            {"Type": "", "Name": "Aggregated", "Request Count": "90366", "Failure Count": "2",
             "Median Response Time": "45", "Average Response Time": "48.5", "Requests/s": "1500.3",
             "50%": "45", "95%": "59", "99%": "75.3"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "x_stats.csv"
            path.write_text(locust_csv(rows), encoding="utf-8")
            stats = bt.parse_locust_stats(path)
            self.assertEqual(stats["requests"], 90366)
            self.assertEqual(stats["failures"], 2)
            self.assertAlmostEqual(stats["rps"], 1500.3)
            self.assertEqual(stats["p50_ms"], 45.0)
            self.assertEqual(stats["p95_ms"], 59.0)
            self.assertEqual(stats["p99_ms"], 75.3)
            self.assertAlmostEqual(stats["error_rate"], 2 / 90366)

            fallback = [dict(rows[0], Name="fallback", **{"Request Count": 7, "Failure Count": 0})]
            path.write_text(locust_csv(fallback), encoding="utf-8")
            self.assertEqual(bt.parse_locust_stats(path)["requests"], 7)

            path.write_text("Type,Name\nGET,foo\n", encoding="utf-8")
            with self.assertRaises(bt.BenchError):
                bt.parse_locust_stats(path)
            with self.assertRaises(bt.BenchError):
                bt.parse_locust_stats(Path(tmp) / "missing.csv")

    def test_trace_extract_and_delta(self) -> None:
        before = {
            "enabled": True,
            "enqueued_traces": 10,
            "exported_traces": 8,
            "dropped_traces": 1,
            "failed_exports": 1,
            "exported_spans": 80,
            "dropped_spans": 0,
            "queued_traces": 1,
            "queue_high_water": 5,
            "max_batch_spans": 64,
        }
        after = {
            "enabled": True,
            "enqueued_traces": 25,
            "exported_traces": 20,
            "dropped_traces": 3,
            "failed_exports": 4,
            "exported_spans": 200,
            "dropped_spans": 7,
            "queued_traces": 0,
            "queue_high_water": 9,
            "max_batch_spans": 70,
        }
        snapshot = {"trace": after, "histograms": {}}
        self.assertEqual(bt.extract_trace_metrics(snapshot), after)
        delta = bt.trace_delta(before, after)
        self.assertEqual(delta["enqueued_traces"], 15)
        self.assertEqual(delta["exported_spans"], 120)
        self.assertEqual(delta["failed_exports"], 3)
        self.assertEqual(delta["dropped_spans"], 7)
        self.assertTrue(delta["enabled"])
        self.assertNotIn("queue_high_water", delta)
        with self.assertRaises(bt.BenchError):
            bt.extract_trace_metrics({"http": {}})
        with self.assertRaises(bt.BenchError):
            bt.extract_trace_metrics({"trace": {"enabled": True}})

    def test_cgroup_cpu_cpuset_and_sizes(self) -> None:
        v2 = bt.parse_cgroup_cpu_text(
            "usage_usec 123456\nuser_usec 1000\nsystem_usec 200\nnr_periods 4\n"
            "nr_throttled 1\nthrottled_usec 500\n"
        )
        self.assertEqual(v2["source"], "cgroup-v2")
        self.assertAlmostEqual(v2["usage_seconds"], 0.123456)
        self.assertEqual(v2["nr_throttled"], 1)
        v1 = bt.parse_cgroup_cpu_text("2500000000\n")
        self.assertEqual(v1["source"], "cgroup-v1")
        self.assertAlmostEqual(v1["usage_seconds"], 2.5)
        self.assertEqual(bt.parse_cgroup_cpu_text(None)["usage_seconds"], None)
        self.assertEqual(bt.parse_cgroup_cpu_text("garbage")["source"], "unavailable")

        self.assertEqual(bt.parse_cpu_list("0-2,5"), {0, 1, 2, 5})
        self.assertEqual(bt.parse_cpu_list(""), set())
        with self.assertRaises(ValueError):
            bt.parse_cpu_list("3-1")
        self.assertTrue(bt.cpuset_matches("4-5", "4,5"))
        self.assertFalse(bt.cpuset_matches("4-5", "4"))
        self.assertIsNone(bt.cpuset_matches(None, "0-3"))
        self.assertFalse(bt.cpuset_matches("4-5", None))
        cpu_max = bt.parse_cpu_max("200000 100000")
        self.assertEqual(cpu_max["cpu_quota_us"], 200000)
        self.assertEqual(cpu_max["cpu_period_us"], 100000)
        self.assertIsNone(bt.parse_cpu_max("max 100000")["cpu_quota_us"])

        self.assertEqual(bt.parse_size_bytes("12.5MiB"), int(12.5 * 1024 * 1024))
        self.assertEqual(bt.parse_size_bytes("1kB"), 1000)
        self.assertIsNone(bt.parse_size_bytes("?"))
        stats = bt.parse_docker_stats(json.dumps({
            "MemUsage": "24.5MiB / 15.5GiB", "CPUPerc": "41.25%", "PIDs": "12",
            "NetIO": "1MB / 2MB", "BlockIO": "0B / 0B",
        }))
        self.assertEqual(stats["mem_usage_bytes"], int(24.5 * 1024 * 1024))
        self.assertAlmostEqual(stats["cpu_percent_instant"], 41.25)
        self.assertEqual(stats["pids"], "12")
        status = bt.parse_vmrss_status(
            "Name:\tnginr\nVmHWM:\t  30000 kB\nVmRSS:\t  25000 kB\nThreads:\t33\n"
        )
        self.assertEqual(status["vm_rss_bytes"], 25000 * 1024)
        self.assertEqual(status["vm_hwm_bytes"], 30000 * 1024)
        self.assertEqual(status["threads"], 33)
        self.assertEqual(bt.parse_vmrss_status(None)["vm_rss_bytes"], None)

    def test_rss_monitor_records_series_and_summary(self) -> None:
        readings = [10, 14, 13]
        state = {"n": 0}

        def reader(_name: str) -> dict:
            index = min(state["n"], len(readings) - 1)
            state["n"] += 1
            return {"vm_rss_bytes": readings[index], "vm_hwm_bytes": 16}

        monitor = bt.RssMonitor("nginr", 0.05, reader=reader)
        monitor.start()
        time.sleep(0.12)
        series = monitor.stop()
        self.assertGreaterEqual(len(series), 3)
        summary = bt.summarize_rss_series(series)
        self.assertEqual(summary["min_bytes"], 10)
        self.assertEqual(summary["max_bytes"], 14)
        self.assertEqual(summary["last_bytes"], series[-1]["vm_rss_bytes"])


class ProtoAndCollectorTests(unittest.TestCase):
    def test_otlp_protobuf_counts_spans_and_distinct_traces(self) -> None:
        trace_a = bytes.fromhex("11" * 16)
        trace_b = bytes.fromhex("22" * 16)
        request = proto_request([
            proto_span(trace_a, b"\x01" * 8),
            proto_span(trace_a, b"\x02" * 8),
            proto_span(trace_b, b"\x03" * 8),
        ])
        spans, trace_ids = bt.count_otlp_protobuf(request)
        self.assertEqual(spans, 3)
        self.assertEqual(trace_ids, {trace_a.hex(), trace_b.hex()})
        self.assertEqual(bt.count_otlp_protobuf(b"")[0], 0)
        with self.assertRaises(bt.ProtoError):
            bt.count_otlp_protobuf(b"\x0a\x05ab")
        with self.assertRaises(bt.ProtoError):
            bt.count_otlp_protobuf(b"\x0b")  # wire type 3 (groups unsupported)

    def test_otlp_json_counts_and_validation(self) -> None:
        spans, trace_ids = bt.count_otlp_json(otlp_json([("AA" * 16, 2), ("bb" * 16, 1)]))
        self.assertEqual(spans, 3)
        self.assertEqual(trace_ids, {"aa" * 16, "bb" * 16})
        self.assertEqual(bt.count_otlp_json(b'{"resourceSpans":[]}'), (0, set()))
        self.assertEqual(bt.count_otlp_json(b'{"resourceSpans":[{}]}'), (0, set()))
        for bad in (b"not json", b"[]", b'{"resourceSpans":{}}', b'{"resourceSpans":[{"scopeSpans":{}}]}'):
            with self.assertRaises((ValueError, TypeError)):
                bt.count_otlp_json(bad)

    def test_local_collector_accepts_json_protobuf_and_resets(self) -> None:
        server = bt.make_collector_server("127.0.0.1", 0)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_address[1]}"
        try:
            self.assertEqual(bt.http_json(f"{base}/stats")["posts"], 0)

            json_body = otlp_json([("cc" * 16, 2)])
            request = urllib.request.Request(
                f"{base}/v1/traces", data=json_body, method="POST",
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(request, timeout=3) as response:
                self.assertEqual(response.status, 200)
                self.assertEqual(response.read(), b"{}")

            trace_id = bytes.fromhex("dd" * 16)
            proto_body = proto_request([
                proto_span(trace_id, b"\x01" * 8),
                proto_span(trace_id, b"\x02" * 8),
            ])
            request = urllib.request.Request(
                f"{base}/v1/traces", data=proto_body, method="POST",
                headers={"Content-Type": "application/x-protobuf"},
            )
            with urllib.request.urlopen(request, timeout=3) as response:
                self.assertEqual(response.status, 200)
                self.assertEqual(response.read(), b"")

            # Тот же traceId во втором запросе не должен повторно увеличить traces.
            request = urllib.request.Request(
                f"{base}/v1/traces", data=proto_body, method="POST",
                headers={"Content-Type": "application/x-protobuf"},
            )
            with urllib.request.urlopen(request, timeout=3):
                pass
            stats = bt.http_json(f"{base}/stats")
            self.assertEqual(stats["posts"], 3)
            self.assertEqual(stats["accepted_posts"], 3)
            self.assertEqual(stats["rejected_posts"], 0)
            self.assertEqual(stats["spans"], 2 + 2 + 2)
            self.assertEqual(stats["traces"], 2)  # cc и dd
            self.assertEqual(stats["accepted_bytes"], len(json_body) + 2 * len(proto_body))
            self.assertEqual(stats["by_content_type"]["application/json"], 1)
            self.assertEqual(stats["by_content_type"]["application/x-protobuf"], 2)

            bad = urllib.request.Request(
                f"{base}/v1/traces", data=b"{bad", method="POST",
                headers={"Content-Type": "application/json"},
            )
            with self.assertRaises(urllib.error.HTTPError) as caught:
                urllib.request.urlopen(bad, timeout=3)
            self.assertEqual(caught.exception.code, 400)
            unsupported = urllib.request.Request(
                f"{base}/v1/traces", data=b"{}", method="POST",
                headers={"Content-Type": "text/plain"},
            )
            with self.assertRaises(urllib.error.HTTPError) as caught:
                urllib.request.urlopen(unsupported, timeout=3)
            self.assertEqual(caught.exception.code, 400)
            stats = bt.http_json(f"{base}/stats")
            self.assertEqual(stats["posts"], 5)
            self.assertEqual(stats["rejected_posts"], 2)
            self.assertEqual(stats["errors"], 2)
            self.assertEqual(stats["spans"], 6)

            reset = bt.http_json(f"{base}/-/reset", method="POST", body=b"")
            self.assertEqual(reset["posts"], 0)
            self.assertEqual(reset["spans"], 0)
            self.assertEqual(reset["traces"], 0)
            with self.assertRaises(urllib.error.HTTPError) as caught:
                urllib.request.urlopen(f"{base}/v1/traces", timeout=3)
            self.assertEqual(caught.exception.code, 405)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)


class ConfigTests(unittest.TestCase):
    def test_expand_modes_and_protocols(self) -> None:
        modes = bt.expand_modes("disabled,errors1,off1", "json,protobuf")
        self.assertEqual(
            [mode["name"] for mode in modes],
            ["disabled", "errors1", "errors1-protobuf", "off1", "off1-protobuf"],
        )
        self.assertEqual(modes[0]["sample_percent"], 0)
        self.assertIsNone(modes[0]["protocol"])
        self.assertEqual(modes[1]["tail"], "errors")
        self.assertEqual(modes[1]["protocol"], "json")
        self.assertEqual(modes[2]["protocol"], "protobuf")
        self.assertEqual(modes[3]["tail"], "off")
        # дубликаты имён режимов/протоколов не создают лишних строк
        self.assertEqual(
            [mode["name"] for mode in bt.expand_modes("disabled,disabled", "json,json")],
            ["disabled"],
        )
        self.assertEqual(bt.expand_modes("errors5", "protobuf")[0]["sample_percent"], 5)
        for bad in ("errors0", "errors101", "unknown", "off-1", "errors1x"):
            with self.assertRaises(ValueError):
                bt.expand_modes(bad, "json")
        with self.assertRaises(ValueError):
            bt.expand_modes("disabled", "grpc")
        with self.assertRaises(ValueError):
            bt.expand_modes("", "json")

    def test_server_env_per_mode_and_redaction(self) -> None:
        disabled = bt.parse_mode_name("disabled")
        env = bt.build_server_env(disabled, "collector", "secret-token")
        self.assertEqual(env["NGINR_TRACE_SAMPLE_PERCENT"], "0")
        self.assertNotIn("NGINR_TRACE_ENDPOINT", env)
        self.assertNotIn("NGINR_TRACE_PROTOCOL", env)
        self.assertNotIn("NGINR_TRACE_TAIL", env)
        self.assertEqual(env["NGINR_METRICS_LISTEN"], "0.0.0.0:9898")
        self.assertEqual(env["RUST_LOG"], "warn")
        self.assertEqual(bt.redact_env(env)["NGINR_METRICS_TOKEN"], "<ephemeral>")
        self.assertEqual(env["NGINR_METRICS_TOKEN"], "secret-token")

        errors = bt.expand_modes("errors1", "json")[0]
        env = bt.build_server_env(errors, "collector", "t", trace_overrides={"NGINR_TRACE_QUEUE_CAPACITY": "256"})
        self.assertEqual(env["NGINR_TRACE_SAMPLE_PERCENT"], "1")
        self.assertEqual(env["NGINR_TRACE_TAIL"], "errors")
        self.assertEqual(env["NGINR_TRACE_PROTOCOL"], "json")
        self.assertEqual(env["NGINR_TRACE_ENDPOINT"], "http://collector:4318/v1/traces")
        self.assertEqual(env["NGINR_TRACE_QUEUE_CAPACITY"], "256")
        protoff = bt.expand_modes("off1", "protobuf")[0]
        env = bt.build_server_env(protoff, "collector", "t")
        self.assertEqual(env["NGINR_TRACE_TAIL"], "off")
        self.assertEqual(env["NGINR_TRACE_PROTOCOL"], "protobuf")

    def test_trace_env_overrides_are_restricted(self) -> None:
        self.assertEqual(
            bt.parse_trace_overrides(["NGINR_TRACE_QUEUE_CAPACITY=256", "NGINR_TRACE_BATCH_SPANS=32"]),
            {"NGINR_TRACE_QUEUE_CAPACITY": "256", "NGINR_TRACE_BATCH_SPANS": "32"},
        )
        for bad in (
            "NGINR_TRACE_SAMPLE_PERCENT=1",
            "NGINR_TRACE_TAIL=off",
            "NGINR_TRACE_PROTOCOL=json",
            "NGINR_TRACE_ENDPOINT=http://x",
            "RUST_LOG=debug",
            "NGINR_TRACE_QUEUE_CAPACITY=",
            "NGINR_TRACE_QUEUE_CAPACITY",
        ):
            with self.assertRaises(ValueError):
                bt.parse_trace_overrides([bad])

    def test_schedule_is_deterministic_and_balanced(self) -> None:
        names = ["disabled", "errors1", "errors1-protobuf", "off1", "off1-protobuf"]
        first = bt.build_schedule(names, 5, 46245)
        second = bt.build_schedule(names, 5, 46245)
        self.assertEqual(first, second)
        self.assertEqual(len(first), 5)
        for order in first:
            self.assertEqual(sorted(order), sorted(names))
        other = bt.build_schedule(names, 5, 123)
        self.assertNotEqual(first, other)
        with self.assertRaises(ValueError):
            bt.build_schedule(names, 0, 1)

    def test_generate_nginx_config_from_repo_templates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for scenario in bt.SUPPORTED_SCENARIOS:
                path = bt.generate_nginx_config(scenario, Path(tmp), "172.18.0.5")
                text = path.read_text(encoding="utf-8")
                self.assertIn("listen 0.0.0.0:8080;", text)
                self.assertNotIn("18081", text)
                self.assertNotIn("127.0.0.1:1908", text)
                if scenario != "http":
                    self.assertIn("172.18.0.5:1908", text)


class QuietCpuTests(unittest.TestCase):
    def test_wait_for_quiet_cpu_success_and_none_samples(self) -> None:
        clock = FakeClock()
        values = iter([None, 80.0, 10.0, 10.0, 10.0])
        result = bt.wait_for_quiet_cpu(
            lambda: next(values), threshold_pct=20.0, window_seconds=1.0,
            timeout_seconds=20.0, poll_seconds=1.0,
            monotonic=clock.monotonic, sleep=clock.sleep,
        )
        self.assertTrue(result["satisfied"])
        self.assertEqual(result["samples"], 2)
        self.assertLessEqual(result["max_pct"], 20.0)
        self.assertEqual(result["total_samples"], 3)
        self.assertGreaterEqual(result["waited_seconds"], 1.0)

    def test_wait_for_quiet_cpu_times_out(self) -> None:
        clock = FakeClock()
        with self.assertRaises(bt.QuietCpuTimeout):
            bt.wait_for_quiet_cpu(
                lambda: 90.0, threshold_pct=20.0, window_seconds=1.0,
                timeout_seconds=2.5, poll_seconds=1.0,
                monotonic=clock.monotonic, sleep=clock.sleep,
            )
        self.assertGreaterEqual(clock.now, 2.5)
        with self.assertRaises(ValueError):
            bt.wait_for_quiet_cpu(lambda: 0.0, poll_seconds=0.0)


class AggregateAndValidityTests(unittest.TestCase):
    @staticmethod
    def make_run(mode: str, repeat: int, rps: float, p95: float,
                 *, valid: bool = True, exported_spans: int = 10) -> dict:
        return {
            "mode": mode,
            "repeat": repeat,
            "valid": valid,
            "clean_exports": valid,
            "rps": rps, "p50_ms": p95 - 10, "p95_ms": p95, "p99_ms": p95 + 10,
            "rss_bytes": 20 * 1024 * 1024, "cgroup_cpu_seconds": 2.0,
            "avg_cpu_cores": 0.5, "requests": 1000, "failures": 0,
            "error_rate": 0.0, "trace_exported_spans": exported_spans,
            "trace_dropped_traces": 0, "trace_failed_exports": 0,
            "collector_spans": exported_spans, "collector_traces": 10,
            "collector_posts": 2, "collector_bytes": 500, "collector_errors": 0,
            "host_quiet_ok": True, "trace_enabled_expected": mode != "disabled",
            "trace_enabled_actual": mode != "disabled", "cpuset_matches": None,
            "cgroup_cpu_available": True,
        }

    def test_aggregate_uses_valid_runs_and_median(self) -> None:
        runs = [
            self.make_run("disabled", 1, 100.0, 20.0),
            self.make_run("disabled", 2, 110.0, 22.0),
            self.make_run("disabled", 3, 1000.0, 999.0, valid=False),
            self.make_run("errors1", 1, 90.0, 21.0),
            self.make_run("errors1", 2, 121.0, 23.0),
        ]
        aggregate = bt.aggregate_runs(runs)
        self.assertEqual(aggregate["disabled"]["n_total"], 3)
        self.assertEqual(aggregate["disabled"]["n_valid"], 2)
        self.assertAlmostEqual(aggregate["disabled"]["mean_rps"], 105.0)
        self.assertAlmostEqual(aggregate["disabled"]["median_rps"], 105.0)
        self.assertAlmostEqual(aggregate["disabled"]["mean_rss_bytes"], 20 * 1024 * 1024)
        self.assertEqual(aggregate["disabled"]["total_requests"], 2000)
        self.assertAlmostEqual(aggregate["errors1"]["mean_rps"], 105.5)
        self.assertEqual(aggregate["errors1"]["n_clean_exports"], 2)
        self.assertEqual(aggregate["errors1"]["collector_spans_sum"], 20)

    def test_paired_comparisons_only_valid_same_repeat(self) -> None:
        runs = [
            self.make_run("disabled", 1, 100.0, 20.0),
            self.make_run("disabled", 2, 200.0, 30.0),
            self.make_run("errors1", 1, 90.0, 21.0),
            self.make_run("errors1", 2, 220.0, 31.0),
            self.make_run("errors1", 3, 999.0, 99.0),  # нет disabled для repeat 3
            self.make_run("off1", 1, 150.0, 25.0, valid=False),
        ]
        comparisons = bt.compute_comparisons(runs)
        errors = comparisons["errors1"]
        self.assertEqual(errors["n_pairs"], 2)
        self.assertAlmostEqual(errors["mean_delta_rps_pct"], 0.0)
        self.assertEqual(errors["repeats"], [1, 2])
        self.assertAlmostEqual(errors["paired_delta_rps_pct"][0], -10.0)
        self.assertAlmostEqual(errors["paired_delta_rps_pct"][1], 10.0)
        self.assertAlmostEqual(errors["mean_delta_p95_ms"], 1.0)
        self.assertEqual(comparisons["off1"]["n_pairs"], 0)

    def test_validity_reasons(self) -> None:
        good = self.make_run("errors1", 1, 100.0, 20.0)
        # aggregate fields above are не все поля flat-run, но validity их не требует
        self.assertEqual(bt.validity_reasons(good), [])
        mutated = dict(good, requests=0)
        self.assertIn("no_requests", bt.validity_reasons(mutated))
        mutated = dict(good, failures=5, error_rate=0.005, requests=1000)
        self.assertIn("request_error_rate_above_0.1pct", bt.validity_reasons(mutated))
        mutated = dict(good, host_quiet_ok=False)
        self.assertIn("host_not_quiet", bt.validity_reasons(mutated))
        mutated = dict(good, trace_enabled_actual=False)
        self.assertIn("trace_enabled_mismatch", bt.validity_reasons(mutated))
        mutated = dict(good, collector_spans=9)
        self.assertIn("collector_spans_vs_exported_spans_mismatch", bt.validity_reasons(mutated))
        mutated = dict(good, collector_errors=1, collector_spans=0, trace_exported_spans=0)
        self.assertIn("collector_rejected_posts", bt.validity_reasons(mutated))
        mutated = dict(good, cpuset_matches=False)
        self.assertIn("cpuset_not_effective", bt.validity_reasons(mutated))
        mutated = dict(good, cgroup_cpu_available=False)
        self.assertIn("cgroup_cpu_unavailable", bt.validity_reasons(mutated))
        disabled_bad = self.make_run("disabled", 1, 100.0, 20.0)
        disabled_bad.update(trace_enabled_expected=False, trace_enabled_actual=False,
                            collector_spans=1, trace_exported_spans=0)
        self.assertIn("disabled_mode_but_collector_received_traces",
                      bt.validity_reasons(disabled_bad))

    def test_flat_csv_rows_and_deterministic_outputs(self) -> None:
        runs = [
            self.make_run("disabled", 1, 100.0, 20.0),
            self.make_run("errors1", 1, 99.0, 21.0),
        ]
        meta = {
            "git": {"commit": "abc123", "dirty": False},
            "image": {"ref": "nginr-bench:test", "id": "sha256:deadbeef"},
        }
        flat = bt.flatten_run(runs[0], meta)
        self.assertEqual(set(flat), set(bt.RUN_CSV_FIELDS))
        self.assertEqual(flat["commit"], "abc123")
        self.assertEqual(flat["image"], "nginr-bench:test")
        self.assertEqual(json.loads(flat["env_json"]), {})
        summary = {
            "created_at": "2026-12-16T00:00:00Z",
            "finished_at": "2026-12-16T00:00:01Z",
            "metadata": meta,
            "config": {"scenario": "grpc"},
            "modes": [
                {"name": "disabled", "protocol": None, "sample_percent": 0, "tail": None},
                {"name": "errors1", "protocol": "json", "sample_percent": 1, "tail": "errors"},
            ],
            "aggregate": bt.aggregate_runs(runs),
            "comparisons": bt.compute_comparisons(runs),
        }
        rows = bt.summary_csv_rows(summary)
        self.assertEqual(len(rows), 2)
        self.assertEqual(set(rows[0]), set(bt.SUMMARY_CSV_FIELDS))
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            bt.write_outputs(out, summary, runs)
            first = {name: (out / name).read_bytes() for name in
                     ("summary.json", "runs.json", "runs.csv", "summary.csv")}
            bt.write_outputs(out, summary, runs)
            second = {name: (out / name).read_bytes() for name in first}
            self.assertEqual(first, second)
            with (out / "runs.csv").open(newline="", encoding="utf-8") as handle:
                reader = csv.DictReader(handle)
                self.assertEqual(reader.fieldnames, bt.RUN_CSV_FIELDS)
                self.assertEqual(len(list(reader)), 2)
            with (out / "summary.csv").open(newline="", encoding="utf-8") as handle:
                reader = csv.DictReader(handle)
                self.assertEqual(reader.fieldnames, bt.SUMMARY_CSV_FIELDS)
                parsed = list(reader)
                self.assertEqual(parsed[0]["mean_rps"], "100.0")
                self.assertAlmostEqual(float(parsed[1]["mean_delta_rps_pct"]), -1.0)


if __name__ == "__main__":
    unittest.main()
