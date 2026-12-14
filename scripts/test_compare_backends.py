"""Автономные unit-тесты стенда compare_backends.

Docker, nginx, nginr и Locust не нужны. Запуск из корня проекта:

    python -m unittest scripts.test_compare_backends -v
"""

import http.client
import json
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from argparse import Namespace
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import compare_backends as cb  # noqa: E402


def side(rps=100.0, errors=0, total=1000, **extra):
    payload = {
        "rps": float(rps),
        "median_ms": 10.0,
        "p95_ms": 20.0,
        "errors": int(errors),
        "total": int(total),
        "statuses": {},
    }
    payload.update(extra)
    return payload


def make_row(
    scenario="http",
    nginx=None,
    nginr=None,
    match=True,
    loaded=True,
    skipped=None,
    request="GET /",
):
    return {
        "scenario": scenario,
        "request": request,
        "match": match,
        "nginx_sample": "200 ok",
        "nginr_sample": "200 ok",
        "nginx": side() if nginx is None else nginx,
        "nginr": side() if nginr is None else nginr,
        "loaded": loaded,
        "skipped": skipped,
    }


def proxy_row():
    # Числа из docs/locust-report.md: ошибок много у обоих, у nginr доля выше.
    return make_row(
        scenario="proxy",
        nginx=side(rps=646.7, errors=10569, total=38801),
        nginr=side(rps=1372.4, errors=2303, total=6095),
        request="GET /",
    )


def write_stats(path, total=1000, errors=0, rps=100.0):
    path.write_text(
        "Type,Name,Request Count,Failure Count,Requests/s,Median Response Time,95%\n"
        f",Aggregated,{total},{errors},{rps},10,20\n",
        encoding="utf-8",
    )


def write_history(path, points, name="Aggregated"):
    lines = ["Timestamp,User Count,Type,Name,Requests/s,Total Request Count"]
    for ts, total in points:
        lines.append(f"{ts},100,,{name},0,{total}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def report_cells(line):
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


class ErrorRateAndGoodputTests(unittest.TestCase):
    def test_error_rate_uses_errors_over_total(self):
        self.assertEqual(cb.error_rate(side(errors=0, total=1000)), 0.0)
        self.assertAlmostEqual(cb.error_rate(side(errors=25, total=1000)), 0.025)
        self.assertAlmostEqual(cb.error_rate(side(errors=2303, total=6095)), 2303 / 6095)

    def test_error_rate_without_requests_is_zero(self):
        self.assertEqual(cb.error_rate(side(errors=0, total=0, rps=0)), 0.0)
        self.assertEqual(cb.error_rate({}), 0.0)

    def test_goodput_discounts_errors(self):
        self.assertAlmostEqual(cb.goodput(side(rps=200.0, errors=100, total=1000)), 180.0)
        self.assertAlmostEqual(cb.goodput(side(rps=200.0, errors=0, total=1000)), 200.0)
        self.assertEqual(cb.goodput(side(rps=200.0, errors=1000, total=1000)), 0.0)
        self.assertEqual(cb.goodput(side(rps=200.0, errors=0, total=0)), 0.0)

    def test_goodput_is_total_minus_errors_over_elapsed(self):
        total, errors, rps = 38801, 10569, 646.7
        elapsed = total / rps
        expected = (total - errors) / elapsed
        self.assertAlmostEqual(cb.goodput(side(rps=rps, errors=errors, total=total)), expected)


class VerdictTests(unittest.TestCase):
    def test_valid_win_nginr(self):
        row = make_row(nginx=side(rps=100.0), nginr=side(rps=150.0))
        self.assertEqual(cb.verdict(row), "nginr")
        self.assertEqual(cb.faster(row), "nginr")

    def test_valid_win_nginx(self):
        row = make_row(nginx=side(rps=150.0), nginr=side(rps=100.0))
        self.assertEqual(cb.verdict(row), "nginx")

    def test_goodput_win_and_error_difference_are_reported(self):
        # Сырой RPS одинаковый; у nginr ноль ошибок, у nginx одна ошибка из 1000.
        row = make_row(
            nginx=side(rps=100.0, errors=1, total=1000),
            nginr=side(rps=100.0, errors=0, total=1000),
        )
        self.assertEqual(cb.verdict(row), "nginr (goodput; ошибок больше у nginx)")

    def test_win_with_more_own_errors_still_reflects_them(self):
        # nginr быстрее по goodput, но ошибок у него больше (обе доли в пороге).
        row = make_row(
            nginx=side(rps=100.0, errors=0, total=1000),
            nginr=side(rps=120.0, errors=1, total=1000),
        )
        self.assertEqual(cb.verdict(row), "nginr (goodput; ошибок больше у nginr)")

    def test_tie(self):
        row = make_row(nginx=side(rps=100.0), nginr=side(rps=100.0))
        self.assertEqual(cb.verdict(row), "одинаково")
        row = make_row(
            nginx=side(rps=100.0, errors=1, total=10000),
            nginr=side(rps=100.0, errors=1, total=10000),
        )
        self.assertEqual(cb.verdict(row), "одинаково")

    def test_goodput_tie_with_different_error_rates_is_annotated(self):
        # 100.1 * (1 - 0.001) = 99.9999 -> после округления ничья с 100.0.
        row = make_row(
            nginx=side(rps=100.0, errors=0, total=1000),
            nginr=side(rps=100.1, errors=1, total=1000),
        )
        self.assertEqual(cb.verdict(row), "одинаково (goodput; ошибок больше у nginr)")

    def test_threshold_is_inclusive_0_1_percent(self):
        okay = make_row(
            nginx=side(rps=100.0, errors=0, total=1000),
            nginr=side(rps=150.0, errors=1, total=1000),  # ровно 0,1%
        )
        self.assertTrue(cb.verdict(okay).startswith("nginr"))
        too_many = make_row(
            nginx=side(rps=100.0, errors=0, total=1000),
            nginr=side(rps=150.0, errors=2, total=1000),  # 0,2%
        )
        self.assertTrue(cb.verdict(too_many).startswith("невалидно"))

    def test_invalid_proxy_no_winner_by_raw_rps(self):
        row = proxy_row()
        text = cb.verdict(row)
        self.assertTrue(text.startswith("невалидно"))
        self.assertIn("0,1%", text)
        self.assertIn("nginx", text)
        self.assertIn("nginr", text)
        self.assertNotIn("победитель", text)
        # Сырой RPS у nginr почти вдвое выше, но вердикта в его пользу нет.
        self.assertGreater(row["nginr"]["rps"], row["nginx"]["rps"])
        self.assertNotEqual(text, "nginr")

    def test_invalid_only_nginr_errors(self):
        row = make_row(
            nginx=side(rps=100.0, errors=0, total=10000),
            nginr=side(rps=500.0, errors=20, total=10000),  # 0,2%
        )
        text = cb.verdict(row)
        self.assertTrue(text.startswith("невалидно"))
        self.assertIn("у nginr", text)
        self.assertNotIn("у nginx", text)

    def test_invalid_only_nginx_errors(self):
        row = make_row(
            nginx=side(rps=100.0, errors=20, total=10000),  # 0,2%
            nginr=side(rps=50.0, errors=0, total=10000),
        )
        text = cb.verdict(row)
        self.assertTrue(text.startswith("невалидно"))
        self.assertIn("у nginx", text)
        self.assertNotIn("у nginr", text)

    def test_invalid_when_both_above_threshold(self):
        row = make_row(
            nginx=side(rps=100.0, errors=100, total=1000),
            nginr=side(rps=200.0, errors=100, total=1000),
        )
        text = cb.verdict(row)
        self.assertTrue(text.startswith("невалидно"))
        self.assertIn("у nginx, nginr", text)

    def test_probe_mismatch_is_not_a_winner(self):
        row = make_row(match=False)
        text = cb.verdict(row)
        self.assertTrue(text.startswith("невалидно"))
        self.assertIn("образцы ответов различаются", text)

    def test_skipped_and_unloaded_rows_have_no_verdict(self):
        self.assertEqual(cb.verdict(make_row(skipped="mail", loaded=False)), "—")
        self.assertEqual(cb.verdict(make_row(loaded=False)), "—")

    def test_no_data_rows_have_no_winner(self):
        row = make_row(
            nginx=side(rps=0.0, errors=0, total=0),
            nginr=side(rps=0.0, errors=0, total=0),
        )
        self.assertEqual(cb.verdict(row), "нет данных")
        row = make_row(
            nginx=side(rps=100.0, errors=0, total=1000),
            nginr=side(rps=0.0, errors=0, total=0),
        )
        self.assertEqual(cb.verdict(row), "нет данных")


class ReportTests(unittest.TestCase):
    def build_rows(self):
        http_row = make_row(
            scenario="http",
            nginx=side(rps=100.0),
            nginr=side(rps=150.0),
        )
        skip = make_row(
            scenario="mail",
            loaded=False,
            skipped="mail",
            nginx=side(rps=0.0, errors=0, total=0),
            nginr=side(rps=0.0, errors=0, total=0),
        )
        return [http_row, proxy_row(), skip]

    def test_write_report_has_verdict_goodput_columns_and_explanation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.md"
            cb.write_report(path, self.build_rows(), "Заметка стенда.", 100, 60)
            text = path.read_text(encoding="utf-8")
        self.assertNotIn("Быстрее", text)
        self.assertIn("| Сценарий | Вердикт | nginx, запр/с | nginr, запр/с | nginx, goodput, запр/с | nginr, goodput, запр/с | nginx, активность, с | nginr, активность, с |", text)
        self.assertIn("0,1%", text)
        self.assertIn("RPS × (1 − доля ошибок)", text)
        self.assertIn("невалидно", text)
        self.assertIn("Активность — сколько секунд", text)
        self.assertIn("нагрузка не выдержана", text)

        table = [line for line in text.splitlines() if line.startswith("|")]
        self.assertEqual(report_cells(table[0])[1], "Вердикт")
        self.assertEqual(len(report_cells(table[0])), 16)
        for line in table:
            self.assertEqual(len(report_cells(line)), 16, line)

        rows = {report_cells(line)[0]: report_cells(line) for line in table[2:]}
        http_cells = rows["http"]
        self.assertEqual(http_cells[1], "nginr")
        self.assertEqual(http_cells[2:6], ["100.0", "150.0", "100.0", "150.0"])
        self.assertEqual(http_cells[6], "—")
        self.assertEqual(http_cells[7], "—")

        proxy_cells = rows["proxy"]
        self.assertTrue(proxy_cells[1].startswith("невалидно: ошибки выше 0,1%"))
        row = proxy_row()
        self.assertEqual(proxy_cells[4], cb.fmt_num(cb.goodput(row["nginx"])))
        self.assertEqual(proxy_cells[5], cb.fmt_num(cb.goodput(row["nginr"])))
        self.assertNotEqual(proxy_cells[4], "646.7")
        self.assertNotEqual(proxy_cells[5], "1372.4")

        mail_cells = rows["mail"]
        self.assertEqual(mail_cells[1], "пропущен")
        self.assertEqual(mail_cells[14], "нет модуля mail")
        self.assertEqual(mail_cells[15], "нет модуля mail")

    def test_report_shows_activity_and_stalled_verdict(self):
        nginx = cb.annotate_activity(
            side(rps=481.727, errors=550, total=28782), 60
        )
        nginr = cb.annotate_activity(side(rps=1252.3, errors=0, total=4734), 60)
        row = make_row(scenario="proxy", nginx=nginx, nginr=nginr)
        row["seconds"] = 60
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.md"
            cb.write_report(path, [row], "Заметка.", 100, 60)
            text = path.read_text(encoding="utf-8")
        table = [line for line in text.splitlines() if line.startswith("|")]
        cells = report_cells(table[2])
        self.assertTrue(cells[1].startswith("невалидно:"))
        self.assertIn("нагрузка не выдержана", cells[1])
        self.assertIn("(nginr)", cells[1])
        self.assertEqual(cells[7], "3.8 из 60 (неполное)")
        self.assertTrue(cells[6].endswith("из 60"))
        self.assertNotIn("(неполное)", cells[6])


class FixesTests(unittest.TestCase):
    def test_write_fixes_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixes.md"
            cb.write_fixes(path, [])
            text = path.read_text(encoding="utf-8")
        self.assertIn("Открытых строк нет", text)

    def test_write_fixes_table_escapes_cells(self):
        fixes = [
            {
                "scenario": "proxy|x",
                "request": "GET /a|b\nc",
                "nginx_sample": "a|b",
                "nginr_sample": "c\nd",
            }
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixes.md"
            cb.write_fixes(path, fixes)
            text = path.read_text(encoding="utf-8")
        lines = text.splitlines()
        self.assertEqual(lines[0], "# Список исправлений")
        self.assertEqual(len(lines), 5)  # заголовок, пустая, шапка, разделитель, строка
        self.assertIn(r"| proxy\|x | GET /a\|b c | a\|b | c d |", lines[4])

    def test_collect_fixes_includes_proxy_when_nginr_error_rate_higher(self):
        rows = [
            make_row(
                scenario="http",
                nginx=side(rps=100.0),
                nginr=side(rps=150.0),
            ),
            proxy_row(),
            make_row(scenario="mail", loaded=False, skipped="mail"),
        ]
        fixes = cb.collect_fixes(rows)
        self.assertEqual([fix["scenario"] for fix in fixes], ["proxy"])
        proxy = fixes[0]
        self.assertEqual(proxy["request"], "GET / под нагрузкой")
        self.assertIn("ошибок 10569 из 38801 (27.24%)", proxy["nginx_sample"])
        self.assertIn("ошибок 2303 из 6095 (37.79%)", proxy["nginr_sample"])
        self.assertIn("goodput", proxy["nginx_sample"])

    def test_collect_fixes_compares_rates_not_absolute_error_counts(self):
        # Абсолютных ошибок у nginr меньше (5 против 10), но total тоже меньше,
        # поэтому доля ошибок nginr выше и строка обязана попасть в исправления.
        worse_rate = make_row(
            scenario="grpc",
            nginx=side(rps=100.0, errors=10, total=10000),  # 0,10%
            nginr=side(rps=500.0, errors=5, total=1000),  # 0,50%
        )
        self.assertEqual(
            [fix["scenario"] for fix in cb.collect_fixes([worse_rate])], ["grpc"]
        )
        # Обратный случай: ошибок у nginr больше абсолютно, но доля ниже.
        better_rate = make_row(
            scenario="apps",
            nginx=side(rps=100.0, errors=50, total=1000),  # 5%
            nginr=side(rps=100.0, errors=20, total=10000),  # 0,2% (тоже невалидно)
        )
        self.assertEqual(cb.collect_fixes([better_rate]), [])

    def test_collect_fixes_equal_error_rates(self):
        equal_invalid = make_row(
            scenario="mail",
            nginx=side(rps=100.0, errors=100, total=1000),  # 10%
            nginr=side(rps=100.0, errors=100, total=1000),  # 10%, оба невалидны
        )
        self.assertEqual(
            [fix["scenario"] for fix in cb.collect_fixes([equal_invalid])], ["mail"]
        )
        equal_valid = make_row(
            scenario="mail",
            nginx=side(rps=100.0, errors=1, total=10000),  # 0,01%
            nginr=side(rps=100.0, errors=1, total=10000),
        )
        equal_zero = make_row(scenario="tls")
        self.assertEqual(cb.collect_fixes([equal_valid, equal_zero]), [])

    def test_collect_fixes_probe_mismatch_uses_sample_fields(self):
        mismatch = make_row(scenario="reply", match=False)
        mismatch["nginx_sample"] = "206 abcd"
        mismatch["nginr_sample"] = "200 abcd"
        fixes = cb.collect_fixes([mismatch])
        self.assertEqual(len(fixes), 1)
        self.assertEqual(fixes[0]["request"], "GET /")
        self.assertEqual(fixes[0]["nginx_sample"], "206 abcd")
        self.assertEqual(fixes[0]["nginr_sample"], "200 abcd")

    def test_collect_fixes_ignores_skipped_and_unloaded_rows(self):
        rows = [
            make_row(scenario="mail", loaded=False, skipped="mail"),
            make_row(scenario="stream", loaded=False),
        ]
        self.assertEqual(cb.collect_fixes(rows), [])


class ScenarioSelectionTests(unittest.TestCase):
    def test_none_selects_all_scenarios_in_order(self):
        self.assertEqual(cb.normalize_scenarios(None), cb.ORDER)
        self.assertEqual(cb.normalize_scenarios(), cb.ORDER)

    def test_comma_string_list_trims_dedupes_and_ignores_case(self):
        self.assertEqual(
            cb.normalize_scenarios(" proxy , GRPC,proxy "), ["proxy", "grpc"]
        )
        self.assertEqual(
            cb.normalize_scenarios(["grpc", "http, proxy"]),
            ["http", "proxy", "grpc"],
        )

    def test_unknown_scenario_is_rejected(self):
        with self.assertRaises(ValueError) as caught:
            cb.normalize_scenarios("proxy,bogus")
        self.assertIn("bogus", str(caught.exception))

    def test_empty_selection_is_rejected(self):
        for value in ("", " , ", []):
            with self.assertRaises(ValueError, msg=repr(value)):
                cb.normalize_scenarios(value)

    def test_custom_order_is_used_for_result(self):
        self.assertEqual(
            cb.normalize_scenarios("b,a,b", ["a", "b", "c"]), ["a", "b"]
        )

    def test_load_rows_skips_missing_and_ignores_stale_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            for name in ["http", "grpc", "proxy"]:
                (directory / f"{name}.json").write_text(
                    json.dumps({"scenario": name}), encoding="utf-8"
                )
            # mail.json отсутствует — пропускается; grpc.json устарел и не выбран.
            rows = cb.load_rows(directory, "proxy,http,mail")
            self.assertEqual([row["scenario"] for row in rows], ["http", "proxy"])
            # Без фильтра читаются все существующие файлы в порядке ORDER.
            all_rows = cb.load_rows(directory)
            self.assertEqual(
                [row["scenario"] for row in all_rows], ["http", "proxy", "grpc"]
            )

    def test_load_rows_rejects_unknown_before_reading(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                cb.load_rows(tmp, "http,bogus")


class CommandDocsTests(unittest.TestCase):
    def write_fixture(self, directory, rows, scenarios=None):
        for row in rows:
            (directory / f"{row['scenario']}.json").write_text(
                json.dumps(row, ensure_ascii=False), encoding="utf-8"
            )
        note = directory / "note.md"
        note.write_text("Заметка для теста.", encoding="utf-8")
        return Namespace(
            dir=str(directory),
            note=str(note),
            report=str(directory / "report.md"),
            fixes=str(directory / "fixes.md"),
            scenarios=scenarios,
            users=100,
            seconds=60,
        )

    def test_docs_with_proxy_regression_exits_1_and_lists_proxy(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            rows = [
                make_row(scenario="http", nginr=side(rps=150.0)),
                proxy_row(),
                make_row(scenario="mail", loaded=False, skipped="mail"),
            ]
            args = self.write_fixture(directory, rows)
            with self.assertRaises(SystemExit) as caught:
                cb.command_docs(args)
            self.assertEqual(caught.exception.code, 1)
            report = (directory / "report.md").read_text(encoding="utf-8")
            fixes = (directory / "fixes.md").read_text(encoding="utf-8")
        self.assertIn("| proxy | невалидно: ошибки выше 0,1%", report)
        self.assertIn("| proxy | GET / под нагрузкой |", fixes)
        self.assertIn("37.79%", fixes)
        self.assertNotIn("| http |", fixes)
        self.assertNotIn("| mail |", fixes)

    def test_docs_with_only_valid_rows_writes_empty_fixes(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            rows = [
                make_row(scenario="http", nginr=side(rps=150.0)),
                make_row(scenario="mail", loaded=False, skipped="mail"),
            ]
            args = self.write_fixture(directory, rows)
            cb.command_docs(args)  # не должен бросать SystemExit
            fixes = (directory / "fixes.md").read_text(encoding="utf-8")
            report = (directory / "report.md").read_text(encoding="utf-8")
        self.assertIn("Открытых строк нет", fixes)
        self.assertIn("| http | nginr |", report)
        self.assertIn("| mail | пропущен |", report)

    def test_docs_scenarios_only_selected_and_skip_absent_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            rows = [
                make_row(scenario="http", nginr=side(rps=150.0)),
                make_row(scenario="grpc", nginr=side(rps=150.0)),
                proxy_row(),
            ]
            # http/grpc — устаревшие строки прошлого полного прогона; mail и
            # остальных файлов нет вовсе. В отчёт должен попасть только proxy.
            args = self.write_fixture(directory, rows, scenarios="proxy")
            with self.assertRaises(SystemExit) as caught:
                cb.command_docs(args)
            self.assertEqual(caught.exception.code, 1)
            report = (directory / "report.md").read_text(encoding="utf-8")
            fixes = (directory / "fixes.md").read_text(encoding="utf-8")
        self.assertIn("| proxy | невалидно: ошибки выше 0,1%", report)
        self.assertIn("| proxy | GET / под нагрузкой |", fixes)
        self.assertNotIn("| http |", report)
        self.assertNotIn("| grpc |", report)
        self.assertNotIn("| mail |", report)
        self.assertNotIn("| http |", fixes)
        self.assertNotIn("| grpc |", fixes)

    def test_docs_scenarios_missing_files_are_silently_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            rows = [make_row(scenario="http", nginr=side(rps=150.0))]
            args = self.write_fixture(directory, rows, scenarios="http,grpc,mail")
            cb.command_docs(args)  # не должен бросать SystemExit
            report = (directory / "report.md").read_text(encoding="utf-8")
            fixes = (directory / "fixes.md").read_text(encoding="utf-8")
        self.assertIn("| http | nginr |", report)
        self.assertNotIn("| grpc |", report)
        self.assertNotIn("| mail |", report)
        self.assertIn("Открытых строк нет", fixes)

    def test_docs_scenarios_invalid_name_exits_with_message(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            rows = [make_row(scenario="http", nginr=side(rps=150.0))]
            args = self.write_fixture(directory, rows, scenarios="http,bogus")
            with self.assertRaises(SystemExit) as caught:
                cb.command_docs(args)
            self.assertIn("bogus", str(caught.exception))
            self.assertFalse((directory / "report.md").exists())
            self.assertFalse((directory / "fixes.md").exists())

    def test_docs_without_scenarios_attribute_reads_all_files(self):
        # Совместимость со старыми вызовами command_docs без args.scenarios.
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            rows = [make_row(scenario="http", nginr=side(rps=150.0))]
            args = self.write_fixture(directory, rows)
            del args.scenarios
            cb.command_docs(args)
            report = (directory / "report.md").read_text(encoding="utf-8")
        self.assertIn("| http | nginr |", report)


class DocsCliTests(unittest.TestCase):
    def test_cli_docs_scenarios_filters_rows_and_keeps_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            note = directory / "note.md"
            note.write_text("Заметка для CLI.", encoding="utf-8")
            for row in [
                make_row(scenario="http", nginr=side(rps=150.0)),
                proxy_row(),
            ]:
                (directory / f"{row['scenario']}.json").write_text(
                    json.dumps(row, ensure_ascii=False), encoding="utf-8"
                )
            report = directory / "report.md"
            fixes = directory / "fixes.md"
            completed = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS / "compare_backends.py"),
                    "docs",
                    "--dir",
                    str(directory),
                    "--note",
                    str(note),
                    "--scenarios",
                    "proxy",
                    "--report",
                    str(report),
                    "--fixes",
                    str(fixes),
                ],
                cwd=str(SCRIPTS.parent),
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
            )
            self.assertEqual(completed.returncode, 1, completed.stderr)
            report_text = report.read_text(encoding="utf-8")
            fixes_text = fixes.read_text(encoding="utf-8")
        self.assertIn("| proxy | невалидно: ошибки выше 0,1%", report_text)
        self.assertNotIn("| http |", report_text)
        self.assertIn("| proxy | GET / под нагрузкой |", fixes_text)
        self.assertNotIn("| http |", fixes_text)


class ActivityTests(unittest.TestCase):
    def test_stalled_nginr_proxy_is_invalid_and_in_fixes(self):
        # Реальные значения tmp/iter2-proxy-grpc: nginr завершил 4734 запроса
        # и замолчал; Locust RPS=1252.3 даёт observed=3.78 с, а не 60 с.
        nginx = cb.annotate_activity(
            side(rps=481.727, errors=550, total=28782), 60
        )
        nginr = cb.annotate_activity(side(rps=1252.3, errors=0, total=4734), 60)
        self.assertFalse(nginx["stalled"])
        self.assertTrue(nginr["stalled"])
        self.assertAlmostEqual(nginr["active_seconds"], 4734 / 1252.3, places=6)
        self.assertAlmostEqual(nginr["observed_seconds"], 4734 / 1252.3, places=6)
        self.assertEqual(nginr["window_seconds"], 60.0)
        row = make_row(scenario="proxy", nginx=nginx, nginr=nginr, request="GET /")
        row["seconds"] = 60
        row["stalled"] = True
        text = cb.verdict(row)
        self.assertTrue(text.startswith("невалидно:"))
        self.assertIn("ошибки выше 0,1% у nginx", text)
        self.assertIn("нагрузка не выдержана", text)
        self.assertIn("(nginr)", text)
        self.assertIn("3.8 с из 60", text)
        self.assertNotEqual(text, "nginr")

        fixes = cb.collect_fixes([row])
        self.assertEqual([fix["scenario"] for fix in fixes], ["proxy"])
        self.assertIn("ошибок 0 из 4734", fixes[0]["nginr_sample"])
        self.assertIn("нагрузка не выдержана", fixes[0]["nginr_sample"])
        self.assertIn("ошибок 550 из 28782", fixes[0]["nginx_sample"])

    def test_nginr_stalled_with_zero_errors_and_valid_nginx_still_in_fixes(self):
        nginx = cb.annotate_activity(side(rps=400.0, errors=0, total=23600), 60)
        nginr = cb.annotate_activity(side(rps=1252.3, errors=0, total=4734), 60)
        self.assertFalse(nginx["stalled"])
        self.assertTrue(nginr["stalled"])
        row = make_row(scenario="proxy", nginx=nginx, nginr=nginr)
        row["seconds"] = 60
        text = cb.verdict(row)
        self.assertTrue(text.startswith("невалидно: нагрузка не выдержана"))
        self.assertIn("(nginr)", text)
        self.assertNotIn("ошибки выше", text)
        fixes = cb.collect_fixes([row])
        self.assertEqual([fix["scenario"] for fix in fixes], ["proxy"])
        self.assertIn("ошибок 0 из 4734", fixes[0]["nginr_sample"])
        self.assertIn("нагрузка не выдержана", fixes[0]["nginr_sample"])

    def test_full_window_valid_verdict_by_goodput(self):
        nginx = cb.annotate_activity(
            side(rps=458.34856, errors=0, total=27285), 60
        )
        nginr = cb.annotate_activity(
            side(rps=1526.95675, errors=0, total=90981), 60
        )
        self.assertFalse(nginx["stalled"])
        self.assertFalse(nginr["stalled"])
        self.assertGreater(nginr["active_seconds"], 54)
        row = make_row(scenario="grpc", nginx=nginx, nginr=nginr)
        row["seconds"] = 60
        self.assertEqual(cb.verdict(row), "nginr")
        self.assertEqual(cb.collect_fixes([row]), [])
        self.assertEqual(cb.fmt_activity(row, "nginx"), "59.5 из 60")
        self.assertEqual(cb.fmt_activity(row, "nginr"), "59.6 из 60")

    def test_stalled_nginx_invalid_without_winner(self):
        nginx = cb.annotate_activity(side(rps=1500.0, errors=0, total=6000), 60)
        nginr = cb.annotate_activity(side(rps=1000.0, errors=0, total=59000), 60)
        self.assertTrue(nginx["stalled"])
        self.assertFalse(nginr["stalled"])
        row = make_row(scenario="proxy", nginx=nginx, nginr=nginr)
        row["seconds"] = 60
        text = cb.verdict(row)
        self.assertTrue(text.startswith("невалидно: нагрузка не выдержана"))
        self.assertIn("(nginx)", text)
        self.assertNotIn("(nginr)", text)
        # nginr не завис и лучше по качеству: в список исправлений nginr не идёт.
        self.assertEqual(cb.collect_fixes([row]), [])

    def test_active_threshold_is_90_percent_of_window(self):
        okay = cb.annotate_activity(side(rps=100.0, total=5400), 60)
        self.assertAlmostEqual(okay["active_seconds"], 54.0)
        self.assertFalse(okay["stalled"])
        short = cb.annotate_activity(side(rps=100.0, total=5390), 60)
        self.assertAlmostEqual(short["active_seconds"], 53.9)
        self.assertTrue(short["stalled"])

    def test_missing_activity_fields_are_backward_compatible(self):
        # Старая строка: нет seconds/active_seconds/stalled — невалидной по
        # активности не становится, вердикт по-прежнему по goodput.
        row = make_row(nginx=side(rps=100.0), nginr=side(rps=150.0))
        self.assertNotIn("seconds", row)
        self.assertNotIn("stalled", row["nginr"])
        self.assertEqual(cb.verdict(row), "nginr")
        self.assertEqual(cb.collect_fixes([row]), [])
        self.assertEqual(cb.fmt_activity(row, "nginr"), "—")

    def test_python_tcp_load_row_without_fields_is_not_stalled(self):
        row = make_row(
            scenario="stream",
            nginx=side(rps=100.0, errors=0, total=6000),
            nginr=side(rps=147.0, errors=0, total=6900),
        )
        self.assertNotIn("stalled", row["nginr"])
        self.assertEqual(cb.verdict(row), "nginr")
        self.assertEqual(cb.fmt_activity(row, "nginr"), "—")

    def test_history_activity_stalled_full_and_non_aggregated_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            stalled_path = directory / "stalled.csv"
            # t0=1000, рост до t4=1004 (4734), затем 56 секунд плато.
            stalled_points = [
                (1000 + t, min(1184 * t, 4734)) for t in range(0, 61)
            ]
            write_history(stalled_path, stalled_points)
            with stalled_path.open("a", encoding="utf-8") as handle:
                handle.write("99999,100,,Other,0,999999999\n")
            stalled = cb.history_activity(stalled_path, 60)
            self.assertAlmostEqual(stalled["active_seconds"], 4.0)
            self.assertAlmostEqual(stalled["increase_span_seconds"], 3.0)
            self.assertEqual(stalled["last_increase"], 1004.0)

            normal_path = directory / "normal.csv"
            normal_points = [(2000 + t, 1500 * t) for t in range(0, 60)]
            write_history(normal_path, normal_points)
            normal = cb.history_activity(normal_path, 60)
            self.assertAlmostEqual(normal["active_seconds"], 59.0)
            self.assertAlmostEqual(normal["increase_span_seconds"], 58.0)

            self.assertIsNone(cb.history_activity(directory / "missing.csv", 60))

    def test_locust_stats_with_history_detects_stall_and_full_window(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            stalled_stats = directory / "nginr_stats.csv"
            write_stats(stalled_stats, total=4734, errors=0, rps=1252.3)
            stalled_history = directory / "nginr_history.csv"
            write_history(
                stalled_history,
                [(1000 + t, min(1184 * t, 4734)) for t in range(0, 61)],
            )
            stalled = cb.locust_stats(
                stalled_stats, seconds=60, history=stalled_history
            )
            self.assertTrue(stalled["stalled"])
            self.assertAlmostEqual(stalled["active_seconds"], 4.0)
            self.assertAlmostEqual(stalled["observed_seconds"], 4734 / 1252.3)
            self.assertEqual(stalled["window_seconds"], 60.0)

            full_stats = directory / "nginx_stats.csv"
            write_stats(full_stats, total=27285, errors=0, rps=458.34856)
            full_history = directory / "nginx_history.csv"
            write_history(
                full_history, [(2000 + t, 458 * t) for t in range(0, 60)]
            )
            full = cb.locust_stats(full_stats, seconds=60, history=full_history)
            self.assertFalse(full["stalled"])
            self.assertAlmostEqual(full["active_seconds"], 59.0)

    def test_locust_stats_without_history_falls_back_to_observed(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            stats = directory / "nginr_stats.csv"
            write_stats(stats, total=4734, errors=0, rps=1252.3)
            result = cb.locust_stats(stats, seconds=60, history=directory / "nope.csv")
            self.assertTrue(result["stalled"])
            self.assertAlmostEqual(result["active_seconds"], 4734 / 1252.3, places=6)
            normal_stats = directory / "nginx_stats.csv"
            write_stats(normal_stats, total=27285, errors=0, rps=458.34856)
            normal = cb.locust_stats(normal_stats, seconds=60)
            self.assertFalse(normal["stalled"])
            self.assertGreater(normal["active_seconds"], 54)

    def test_locust_stats_without_seconds_keeps_old_compatible_shape(self):
        with tempfile.TemporaryDirectory() as tmp:
            stats = Path(tmp) / "stats.csv"
            write_stats(stats, total=4734, errors=0, rps=1252.3)
            result = cb.locust_stats(stats)
        for key in ("window_seconds", "active_seconds", "stalled"):
            self.assertNotIn(key, result)
        self.assertAlmostEqual(result["observed_seconds"], 4734 / 1252.3)
        row = make_row(
            nginx=side(rps=400.0, errors=0, total=23600), nginr=result
        )
        self.assertEqual(cb.verdict(row), "nginr")

    def test_command_row_writes_seconds_and_activity_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            probe = directory / "probe.json"
            probe.write_text(
                json.dumps(
                    {
                        "request": "GET /",
                        "match": True,
                        "nginx_sample": "200 proxied",
                        "nginr_sample": "200 proxied",
                    }
                ),
                encoding="utf-8",
            )
            nginx_csv = directory / "nginx_stats.csv"
            nginr_csv = directory / "nginr_stats.csv"
            write_stats(nginx_csv, total=23600, errors=0, rps=400.0)
            write_stats(nginr_csv, total=4734, errors=0, rps=1252.3)
            nginx_history = directory / "nginx_history.csv"
            nginr_history = directory / "nginr_history.csv"
            write_history(
                nginx_history, [(1000 + t, 400 * t) for t in range(0, 60)]
            )
            write_history(
                nginr_history,
                [(2000 + t, min(1184 * t, 4734)) for t in range(0, 61)],
            )
            nginx_status = directory / "nginx_status.json"
            nginr_status = directory / "nginr_status.json"
            nginx_status.write_text("{}", encoding="utf-8")
            nginr_status.write_text("{}", encoding="utf-8")
            out = directory / "row.json"
            args = Namespace(
                scenario="proxy",
                probe=str(probe),
                nginx_csv=str(nginx_csv),
                nginr_csv=str(nginr_csv),
                nginx_status=str(nginx_status),
                nginr_status=str(nginr_status),
                out=str(out),
                seconds=60.0,
                nginx_history=str(nginx_history),
                nginr_history=str(nginr_history),
            )
            cb.command_row(args)
            row = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(row["seconds"], 60.0)
        self.assertTrue(row["stalled"])
        self.assertFalse(row["nginx"]["stalled"])
        self.assertTrue(row["nginr"]["stalled"])
        self.assertAlmostEqual(row["nginx"]["active_seconds"], 59.0)
        self.assertAlmostEqual(row["nginr"]["active_seconds"], 4.0)
        self.assertAlmostEqual(row["nginr"]["observed_seconds"], 4734 / 1252.3, places=6)
        text = cb.verdict(row)
        self.assertTrue(text.startswith("невалидно: нагрузка не выдержана"))
        self.assertIn("(nginr)", text)
        fixes = cb.collect_fixes([row])
        self.assertEqual([fix["scenario"] for fix in fixes], ["proxy"])


class ScenarioConfigTests(unittest.TestCase):
    def test_order_has_13_scenarios_with_proxy_pooled_after_proxy(self):
        self.assertEqual(len(cb.ORDER), 13)
        self.assertEqual(len(set(cb.ORDER)), 13)
        self.assertIn("proxy_pooled", cb.ORDER)
        self.assertEqual(
            cb.ORDER.index("proxy_pooled"), cb.ORDER.index("proxy") + 1
        )
        case = cb.CASES["proxy_pooled"]
        self.assertEqual(case["kind"], "http")
        self.assertEqual(case["method"], "GET")
        self.assertEqual(case["path"], "/")
        self.assertEqual(case["status"], 200)
        self.assertEqual(case["body"], b"proxied")
        self.assertTrue((cb.ROOT / "locust" / "proxy_pooled.py").is_file())

    def test_every_order_scenario_has_nginx_and_nginr_config_pair(self):
        for name in cb.ORDER:
            stem = cb.config_stem(name)
            for side in ("nginx", "nginr"):
                path = cb.COMPARE / f"{stem}.{side}.conf"
                self.assertTrue(path.is_file(), f"нет {path} для сценария {name}")

    def test_proxy_pooled_configs_differ_only_by_listen_port(self):
        stem = cb.config_stem("proxy_pooled")
        self.assertEqual(stem, "proxy-pooled")
        left = (cb.COMPARE / f"{stem}.nginx.conf").read_text(encoding="utf-8")
        right = (cb.COMPARE / f"{stem}.nginr.conf").read_text(encoding="utf-8")
        folded_left = left.replace("127.0.0.1:18080", "PORT")
        folded_right = right.replace("127.0.0.1:18081", "PORT")
        self.assertEqual(folded_left, folded_right)
        for text in (left, right):
            self.assertIn("keepalive 32;", text)
            self.assertIn("proxy_http_version 1.1;", text)
            self.assertIn("proxy_set_header Connection \"\";", text)
            self.assertIn("127.0.0.1:19080", text)

    def test_command_check_accepts_all_scenarios_including_pooled(self):
        cb.command_check(None)  # не должен бросать SystemExit
        stem = cb.config_stem("proxy_pooled")
        self.assertTrue((cb.COMPARE / f"{stem}.nginx.conf").is_file())
        self.assertTrue((cb.COMPARE / f"{stem}.nginr.conf").is_file())


class ProxyServerTests(unittest.TestCase):
    def test_proxy_server_hardening_settings(self):
        self.assertEqual(cb.ProxyServer.request_queue_size, 1024)
        self.assertTrue(cb.ProxyServer.daemon_threads)
        self.assertTrue(cb.ProxyServer.allow_reuse_address)
        self.assertIn(b"Content-Length: 7\r\n", cb.ProxyHandler.PROXY_RESPONSE)
        self.assertTrue(cb.ProxyHandler.PROXY_RESPONSE.endswith(b"\r\n\r\nproxied"))

    def test_proxy_server_http11_keepalive_and_client_disconnect(self):
        server = cb.ProxyServer(("127.0.0.1", 0), cb.ProxyHandler)
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        thread.start()
        try:
            port = server.server_address[1]
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                for _ in range(3):
                    conn.request("GET", "/", headers={"Host": "127.0.0.1"})
                    response = conn.getresponse()
                    self.assertEqual(response.status, 200)
                    self.assertEqual(response.read(), b"proxied")
            finally:
                conn.close()

            # Клиент оборвал соединение сразу после запроса: сервер не должен
            # упасть и обязан обслужить следующий запрос.
            raw = socket.create_connection(("127.0.0.1", port), timeout=3)
            try:
                raw.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            finally:
                raw.close()

            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                conn.request("GET", "/", headers={"Host": "127.0.0.1"})
                response = conn.getresponse()
                self.assertEqual(response.status, 200)
                self.assertEqual(response.read(), b"proxied")
            finally:
                conn.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(5)
            self.assertFalse(thread.is_alive())


if __name__ == "__main__":
    unittest.main()
