"""Автономные тесты locust/common.py без запуска Locust/серверов.

Запуск из корня проекта:

    python -m unittest scripts.test_locust_common -v
"""

import importlib.util
import sys
import types
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))


class _Events:
    """Минимальный стенд locust.events: нужны только декораторы-листенеры."""

    def __init__(self):
        self.request = self
        self.quitting = self

    def add_listener(self, func=None, *args, **kwargs):
        if callable(func):
            return func
        return lambda inner: inner


_fake_locust = types.ModuleType("locust")
_fake_locust.events = _Events()

# common.py лежит в locust/, но одноимённый пакет locust установлен из pip.
# Грузим файл по пути и подменяем locust только на время импорта: реальный
# locust тянет gevent monkey-patch, который конфликтует с уже импортированным
# ssl в общем процессе unittest. Тесты проверяют чистую логику common.
_SPEC = importlib.util.spec_from_file_location(
    "nginr_locust_common", ROOT / "locust" / "common.py"
)
_previous_locust = sys.modules.get("locust")
sys.modules["locust"] = _fake_locust
try:
    common = importlib.util.module_from_spec(_SPEC)
    _SPEC.loader.exec_module(common)
finally:
    if _previous_locust is None:
        sys.modules.pop("locust", None)
    else:
        sys.modules["locust"] = _previous_locust


class ReadTimeout(Exception):
    """Подмена ReadTimeout по имени типа."""


class ConnectionError(Exception):
    """Подмена ConnectionError по имени типа."""


class FakeResponse:
    def __init__(self, status_code=200, content=b"", error=None, content_raises=None):
        self.status_code = status_code
        self._content = content
        self.error = error
        self._content_raises = content_raises
        self.results = []

    @property
    def content(self):
        if self._content_raises is not None:
            raise self._content_raises
        return self._content

    def success(self):
        self.results.append(("success", None))

    def failure(self, message):
        self.results.append(("failure", str(message)))


class FakeRequestContext:
    def __init__(self, response):
        self.response = response

    def __enter__(self):
        return self.response

    def __exit__(self, exc_type, exc, tb):
        return False


class FakeClient:
    def __init__(self, response):
        self.response = response
        self.calls = []

    def request(self, method, path, **kwargs):
        self.calls.append((method, path, kwargs))
        return FakeRequestContext(self.response)


class DescribeFailureTests(unittest.TestCase):
    def test_success_returns_none(self):
        response = FakeResponse(status_code=200, content=b"proxied")
        self.assertIsNone(common.describe_failure(response, 200, b"proxied"))

    def test_response_without_error_attribute_success(self):
        response = SimpleNamespace(status_code=200, content=b"proxied")
        self.assertIsNone(common.describe_failure(response, 200, b"proxied"))

    def test_request_exception_with_status_zero_and_none_content(self):
        error = ReadTimeout("Read timed out.")
        response = FakeResponse(status_code=0, content=None, error=error)
        text = common.describe_failure(response, 200, b"proxied")
        self.assertIsNotNone(text)
        self.assertIn("ошибка запроса", text)
        self.assertIn("ReadTimeout", text)
        self.assertIn("Read timed out.", text)
        self.assertNotIn("TypeError", text)

    def test_request_exception_with_content_raising_is_safe(self):
        error = ConnectionError("connection reset")
        response = FakeResponse(
            status_code=0,
            content=None,
            error=error,
            content_raises=TypeError("'NoneType' object is not subscriptable"),
        )
        text = common.describe_failure(response, 200, b"proxied")
        self.assertIn("ConnectionError", text)
        self.assertIn("connection reset", text)

    def test_request_exception_with_empty_text_still_has_type(self):
        error = ReadTimeout()
        response = FakeResponse(status_code=0, content=None, error=error)
        text = common.describe_failure(response, 200, b"proxied")
        self.assertIn("ReadTimeout", text)

    def test_wrong_status(self):
        response = FakeResponse(status_code=502, content=b"bad gateway")
        text = common.describe_failure(response, 200, b"proxied")
        self.assertIn("502", text)
        self.assertIn("200", text)
        self.assertIn("bad gateway", text)

    def test_wrong_body(self):
        response = FakeResponse(status_code=200, content=b"wrong")
        text = common.describe_failure(response, 200, b"proxied")
        self.assertIn("wrong", text)
        self.assertIn("proxied", text)

    def test_status_zero_without_error_mentions_status_and_body(self):
        response = FakeResponse(status_code=0, content=None)
        text = common.describe_failure(response, 200, b"proxied")
        self.assertIn("0", text)
        self.assertIn("200", text)
        self.assertIn("b''", text)

    def test_body_is_truncated_in_message(self):
        body = b"x" * 500
        response = FakeResponse(status_code=200, content=body)
        text = common.describe_failure(response, 200, b"proxied")
        self.assertNotIn("x" * 161, text)
        self.assertIn("x" * 160, text)


class CheckTests(unittest.TestCase):
    def test_success_for_proxy_pooled_marks_success_and_passes_timeout(self):
        response = FakeResponse(status_code=200, content=b"proxied")
        client = FakeClient(response)
        common.check(client, "proxy_pooled")
        self.assertEqual(response.results, [("success", None)])
        self.assertEqual(len(client.calls), 1)
        method, path, kwargs = client.calls[0]
        self.assertEqual((method, path), ("GET", "/"))
        self.assertTrue(kwargs["catch_response"])
        self.assertEqual(kwargs["timeout"], common.REQUEST_TIMEOUT)
        self.assertGreater(kwargs["timeout"], 0)
        self.assertEqual(kwargs["name"], "/")
        self.assertNotIn("headers", kwargs)
        self.assertNotIn("data", kwargs)

    def test_request_exception_registers_failure_not_type_error(self):
        error = ReadTimeout("Read timed out.")
        response = FakeResponse(status_code=0, content=None, error=error)
        client = FakeClient(response)
        common.check(client, "proxy_pooled")  # не должен бросить TypeError
        self.assertEqual(len(response.results), 1)
        kind, message = response.results[0]
        self.assertEqual(kind, "failure")
        self.assertIn("ReadTimeout", message)
        self.assertIn("Read timed out.", message)
        self.assertEqual(client.calls[0][2]["timeout"], common.REQUEST_TIMEOUT)

    def test_exception_with_content_property_raising_still_failure(self):
        error = ConnectionError("connection reset")
        response = FakeResponse(
            status_code=0,
            content=None,
            error=error,
            content_raises=TypeError("'NoneType' object is not subscriptable"),
        )
        client = FakeClient(response)
        common.check(client, "proxy_pooled")
        self.assertEqual(response.results[0][0], "failure")
        self.assertIn("ConnectionError", response.results[0][1])

    def test_wrong_status_via_check_is_failure(self):
        response = FakeResponse(status_code=502, content=b"bad gateway")
        common.check(FakeClient(response), "proxy_pooled")
        self.assertEqual(len(response.results), 1)
        self.assertEqual(response.results[0][0], "failure")
        self.assertIn("502", response.results[0][1])

    def test_wrong_body_via_check_is_failure(self):
        response = FakeResponse(status_code=200, content=b"not-proxied")
        common.check(FakeClient(response), "proxy_pooled")
        self.assertEqual(len(response.results), 1)
        self.assertEqual(response.results[0][0], "failure")
        self.assertIn("not-proxied", response.results[0][1])


if __name__ == "__main__":
    unittest.main()
