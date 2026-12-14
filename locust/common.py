"""Общий разбор одного запроса и счётчик кодов. Не сценарий Locust."""

import json
import os
import sys
from collections import Counter
from pathlib import Path

import urllib3
from locust import events

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import cases

urllib3.disable_warnings()

CODES = Counter()

# Конечный таймаут, чтобы зависший запрос стал ReadTimeout/failure, а не
# бесконечным in-flight. Connect/read timeout задаётся в секундах.
REQUEST_TIMEOUT = 5.0


@events.request.add_listener
def count_status(response, exception, **_kwargs):
    if exception is not None or response is None:
        CODES["ошибка"] += 1
        return
    CODES[str(response.status_code)] += 1


@events.quitting.add_listener
def dump_status(environment, **_kwargs):
    path = os.environ.get("NGINR_STATUS_PATH")
    if not path:
        return
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(dict(CODES), handle, ensure_ascii=False)


def _response_body(response):
    """Безопасно достать тело ответа (у error-response бывает None/исключение)."""
    try:
        content = response.content
    except Exception:
        return b""
    if content is None:
        return b""
    if isinstance(content, bytes):
        return content
    if isinstance(content, str):
        return content.encode("utf-8", "replace")
    try:
        return bytes(content)
    except (TypeError, ValueError):
        return str(content).encode("utf-8", "replace")


def describe_failure(response, expected_status, expected_body):
    """Текст для response.failure(...) или None, если статус и тело совпали.

    RequestException в Locust приходит как response.error (status_code=0,
    content=None/может бросать при чтении). Тип и текст этой ошибки важнее
    попытки прочитать тело; None в content безопасно превращается в b''.
    """
    error = getattr(response, "error", None)
    if error is not None:
        kind = type(error).__name__
        text = str(error).strip()
        if text:
            return f"ошибка запроса: {kind}: {text}"
        return f"ошибка запроса: {kind}"

    status = getattr(response, "status_code", None)
    body = _response_body(response)
    if isinstance(expected_body, bytes):
        expected = expected_body
    else:
        expected = str(expected_body).encode("utf-8", "replace")
    if status == expected_status and body == expected:
        return None
    shown = repr(body[:160])
    if status == expected_status:
        return f"неожиданное тело {shown}, ожидалось {expected[:160]!r}"
    return f"статус {status}, ожидался {expected_status}; тело {shown}"


def check(client, name):
    case = cases.CASES[name]
    kwargs = {
        "name": case["path"],
        "catch_response": True,
        "timeout": case.get("timeout", REQUEST_TIMEOUT),
    }
    if "headers" in case:
        kwargs["headers"] = case["headers"]
    if "request_body" in case:
        kwargs["data"] = case["request_body"]
    with client.request(case["method"], case["path"], **kwargs) as response:
        failure = describe_failure(response, case["status"], case["body"])
        if failure is None:
            response.success()
        else:
            response.failure(failure)
