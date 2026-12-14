# -*- coding: utf-8 -*-
"""Снимает указатель директив nginx.org и раскладывает его по файлам этой папки."""

from __future__ import annotations

import html
import re
import time
import urllib.request
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RAW = ROOT / "raw"
MODULES = RAW / "modules"
BASE = "https://nginx.org/en/docs/"
TODAY = "2026-12-12"

MEMORY_EXACT = {
    "aio",
    "aio_write",
    "client_body_in_single_buffer",
    "client_header_buffer_size",
    "connection_pool_size",
    "db_buffer_size",
    "directio",
    "directio_alignment",
    "f4f_buffer_size",
    "gzip_buffers",
    "gunzip_buffers",
    "hls_buffers",
    "hls_mp4_buffer_size",
    "hls_mp4_max_buffer_size",
    "http2_body_preread_size",
    "http2_recv_buffer_size",
    "http3_stream_buffer_size",
    "image_filter_buffer",
    "imap_client_buffer",
    "js_fetch_buffer_size",
    "js_fetch_max_response_buffer_size",
    "large_client_header_buffers",
    "mp4_buffer_size",
    "mp4_max_buffer_size",
    "mqtt_buffers",
    "mqtt_rewrite_buffer_size",
    "open_file_cache",
    "open_file_cache_errors",
    "open_file_cache_min_uses",
    "open_file_cache_valid",
    "open_log_file_cache",
    "output_buffers",
    "postpone_output",
    "preread_buffer_size",
    "proxy_buffer",
    "read_ahead",
    "request_pool_size",
    "send_lowat",
    "sendfile",
    "sendfile_max_chunk",
    "smtp_client_buffer",
    "ssi_min_file_chunk",
    "ssl_buffer_size",
    "subrequest_output_buffer_size",
    "zone_sync_buffers",
    "zone_sync_recv_buffer_size",
    "fastcgi_send_lowat",
    "proxy_send_lowat",
    "tunnel_send_lowat",
}
MEMORY_SUFFIXES = (
    "_buffers",
    "_buffer_size",
    "_busy_buffers_size",
    "_temp_file_write_size",
    "_hash_bucket_size",
    "_hash_max_size",
    "_pool_size",
    "_socket_rcvbuf",
    "_socket_sndbuf",
)
PROCESS_EXACT = {
    "accept_mutex",
    "accept_mutex_delay",
    "daemon",
    "debug_connection",
    "debug_points",
    "env",
    "events",
    "google_perftools_profiles",
    "lock_file",
    "master_process",
    "multi_accept",
    "pcre_jit",
    "pid",
    "ssl_object_cache_inheritable",
    "tcp_nopush",
    "thread_pool",
    "timer_resolution",
    "use",
    "worker_aio_requests",
    "worker_cpu_affinity",
    "worker_priority",
    "worker_rlimit_core",
    "worker_rlimit_nofile",
    "working_directory",
}
RUNTIME_EXACT = {
    "load_module",
    "perl",
    "perl_modules",
    "perl_require",
    "perl_set",
    "quic_bpf",
    "quic_gso",
    "ssl_engine",
}

CUT_LABEL = {
    "memory": "снят: память и буферы",
    "process": "снят: процесс и цикл событий",
    "runtime": "снят: чужой рантайм",
    None: "остаётся",
}


def cut_of(name: str) -> str | None:
    if name in PROCESS_EXACT:
        return "process"
    if name in RUNTIME_EXACT or name == "ssl_conf_command" or name.endswith("_ssl_conf_command"):
        return "runtime"
    if name.startswith("js_"):
        return "runtime"
    if name in MEMORY_EXACT or name.endswith(MEMORY_SUFFIXES):
        return "memory"
    return None


def fetch(url: str, dest: Path) -> str:
    if dest.exists() and dest.stat().st_size > 0:
        return dest.read_text(encoding="utf-8")
    if not url.startswith("https://nginx.org/"):
        raise ValueError(f"неожиданный адрес: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "nginx-docs-notes"})
    # Скрипт съёма документации ходит только на https://nginx.org/.
    with urllib.request.urlopen(req, timeout=60) as resp:  # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
        data = resp.read()
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    time.sleep(0.05)
    return data.decode("utf-8", "replace")


def strip_tags(fragment: str) -> str:
    text = re.sub(r"<br\s*/?>", " ", fragment, flags=re.I)
    text = re.sub(r"<[^>]+>", "", text)
    text = html.unescape(text)
    return re.sub(r"\s+", " ", text).strip()


def cell(block: str, label: str) -> str:
    match = re.search(
        rf"<th>\s*{label}:?\s*</th>\s*<td>(.*?)</td>",
        block,
        flags=re.I | re.S,
    )
    return strip_tags(match.group(1)) if match else ""


def plain_text(fragment: str) -> str:
    return strip_tags(fragment)


def module_note(plain: str) -> str:
    patterns = (
        r"This module is available as part of our commercial subscription\.?",
        r"This module was available as part of our commercial subscription until [^.]+\.",
        r"The source code of the module is available here\..{0,500}?commercial subscription since [^.]+\.",
    )
    for pattern in patterns:
        match = re.search(pattern, plain)
        if match:
            return re.sub(r"\s+", " ", match.group(0)).strip()
    return ""


def commercial_flags(text: str) -> tuple[bool, bool, bool]:
    now = (
        "This directive is available as part of our commercial subscription" in text
        or "This functionality is available as part of our commercial subscription" in text
    )
    was = "was available" in text and "commercial subscription" in text
    without_history = re.sub(
        r".{0,160}was available.{0,80}commercial subscription",
        "",
        text,
    )
    extra = "commercial subscription" in without_history and not now
    return now, was, extra


def absorb(meta: dict, text: str) -> None:
    now, was, extra = commercial_flags(text)
    meta["now"] = meta["now"] or now
    meta["was"] = meta["was"] or was
    meta["extra"] = meta["extra"] or extra


def parse_module(page: str) -> tuple[str, str, dict[str, dict]]:
    parts = re.split(r'<a name="([^"]+)"></a>', page)
    plain = plain_text(page)
    note = module_note(plain)
    if "This module is available as part of our commercial subscription" in plain:
        kind = "plus-module"
    elif "This module was available as part of our commercial subscription" in plain:
        kind = "retired-plus"
    elif "The source code of the module is available here." in plain and "commercial subscription" in plain:
        kind = "oss-package"
    else:
        kind = "oss"
    directives: dict[str, dict] = {}
    current: str | None = None
    for _name, chunk in zip(parts[1::2], parts[2::2]):
        text = plain_text(chunk)
        if chunk.lstrip().startswith('<div class="directive">'):
            block = chunk.split("</div>", 1)[0]
            directives[_name] = {
                "syntax": cell(block, "Syntax"),
                "default": cell(block, "Default"),
                "context": cell(block, "Context"),
                "now": False,
                "was": False,
                "extra": False,
                "on_page": True,
            }
            absorb(directives[_name], text)
            current = _name
        elif current is not None:
            absorb(directives[current], text)
    return kind, note, directives


def edition_label(kind: str, now: bool, was: bool, extra: bool) -> str:
    if kind == "plus-module":
        return "NGINX Plus"
    if kind == "retired-plus":
        return "исторический Plus, модуль заменён"
    if now:
        return "директива только в NGINX Plus"
    if was and extra:
        return "открытый код, раньше только Plus, часть ещё в Plus"
    if was:
        return "открытый код, раньше только Plus"
    if extra:
        return "открытый код, в описании есть возможности Plus"
    if kind == "oss-package":
        return "открытый код, пакет есть и в Plus"
    return "открытый код"


def main() -> None:
    RAW.mkdir(parents=True, exist_ok=True)
    index_html = fetch(BASE + "dirindex.html", RAW / "dirindex.html")
    var_html = fetch(BASE + "varindex.html", RAW / "varindex.html")
    links = re.findall(r'href="([^"]+)#([^"]+)"[^>]*>([^<]+)</a>', index_html)
    by_module: dict[str, list[str]] = defaultdict(list)
    seen: set[tuple[str, str]] = set()
    for href, anchor, text in links:
        name = strip_tags(text)
        key = (href, name)
        if key in seen:
            continue
        seen.add(key)
        by_module[href].append(name)

    rows: list[dict] = []
    for href in sorted(by_module):
        page_name = href.split("/")[-1]
        print("page", page_name, flush=True)
        page = fetch(BASE + href, MODULES / page_name)
        kind, note, parsed = parse_module(page)
        module = page_name.replace(".html", "")
        url = BASE + href
        names = list(by_module[href])
        for extra in parsed:
            if extra not in names:
                names.append(extra)
        for name in names:
            meta = parsed.get(name, {})
            cut = cut_of(name)
            rows.append(
                {
                    "module": module,
                    "href": href,
                    "url": url,
                    "kind": kind,
                    "note": note,
                    "name": name,
                    "cut": cut,
                    "edition": edition_label(
                    kind,
                    bool(meta.get("now")),
                    bool(meta.get("was")),
                    bool(meta.get("extra")),
                ),
                    "syntax": meta.get("syntax", ""),
                    "default": meta.get("default", ""),
                    "context": meta.get("context", ""),
                    "documented": bool(meta),
                }
            )

    write_tsv(ROOT / "directives.tsv", rows)
    write_markdown(rows)
    write_variables(var_html)
    write_readme(rows)
    print("directives", len(rows), flush=True)


def write_tsv(path: Path, rows: list[dict]) -> None:
    header = [
        "module",
        "directive",
        "edition",
        "cut",
        "syntax",
        "default",
        "context",
        "url",
    ]
    lines = ["\t".join(header)]
    for row in rows:
        values = [
            row["module"],
            row["name"],
            row["edition"],
            CUT_LABEL[row["cut"]],
            row["syntax"],
            row["default"],
            row["context"],
            row["url"] + "#" + row["name"],
        ]
        lines.append("\t".join(value.replace("\t", " ").replace("\n", " ") for value in values))
    path.write_text("\ufeff" + "\n".join(lines) + "\n", encoding="utf-8")


def render_module(module: str, items: list[dict], only_cut: set[str] | None) -> str:
    head = items[0]
    body = [f"## {module}", ""]
    body.append(f"Страница: {head['url']}")
    if head["note"]:
        body.append("")
        body.append(f"Пометка на странице: {head['note']}")
    body.append("")
    for row in items:
        if only_cut is not None and (row["cut"] or "") not in only_cut:
            continue
        syntax = row["syntax"] or "синтаксис со страницы не снялся"
        default = row["default"] or "—"
        context = row["context"] or "—"
        body.append(
            f"- `{row['name']}` — {CUT_LABEL[row['cut']]} — {row['edition']}. "
            f"Синтаксис: `{syntax}` По умолчанию: {default}. Контекст: {context}."
        )
    body.append("")
    return "\n".join(body)


def grouped(rows: list[dict]) -> list[tuple[str, list[dict]]]:
    order: list[str] = []
    bucket: dict[str, list[dict]] = defaultdict(list)
    for row in rows:
        if row["module"] not in bucket:
            order.append(row["module"])
        bucket[row["module"]].append(row)
    return [(module, bucket[module]) for module in order]


def write_markdown(rows: list[dict]) -> None:
    groups = grouped(rows)
    inventory = [
        "# Директивы nginx",
        "",
        f"Снято со страниц nginx.org {TODAY}. Источник списка — [алфавитный указатель](https://nginx.org/en/docs/dirindex.html). Синтаксис, значение по умолчанию и контекст взяты со страницы модуля. Сырой HTML лежит в `raw/`.",
        "",
        "Колонка среза — первый проход: снято то, что настраивает память, цикл событий и чужие рантаймы. Правило и списки — в `dropped.md`. Оставшееся — в `kept.md`.",
        "",
        f"Всего записей: {len(rows)}.",
        "",
    ]
    kept = ["# Что остаётся", "", "Поведение для клиента, апстрима и оператора. Память, процесс и чужие рантаймы вынуты, коммерческие директивы оставлены и помечены.", ""]
    dropped = {
        "memory": ["# Снято: память и буферы", "", "Размеры пулов, хэш-бакетов, сокетов и внутренних буферов, sendfile, directio, aio, кэш открытых файлов. Лимиты вроде `client_max_body_size` и `proxy_max_temp_file_size` сюда не входят: это ограничение для клиента, а не раскладка памяти.", ""],
        "process": ["# Снято: процесс и цикл событий", "", "Выбор `epoll`/`kqueue`, `accept_mutex`, демон, pid, привязка к ядрам, лимиты процесса, gperftools. Ёмкость остаётся тремя директивами в `kept.md`: `worker_processes`, `worker_connections`, `worker_shutdown_timeout`.", ""],
        "runtime": ["# Снято: чужой рантайм", "", "Встраиваемый Perl, njs, динамические модули `.so`, команда прямо в OpenSSL, аппаратный engine OpenSSL, eBPF и GSO для QUIC. Скриптовые хуки на запросе этим не запрещены: запрещён перенос именно этих директив.", ""],
    }
    for module, items in groups:
        inventory.append(render_module(module, items, None))
        if any(row["cut"] is None for row in items):
            kept.append(render_module(module, items, {""}))
        for key in dropped:
            if any(row["cut"] == key for row in items):
                dropped[key].append(render_module(module, items, {key}))
    (ROOT / "inventory.md").write_text("\n".join(inventory), encoding="utf-8")
    (ROOT / "kept.md").write_text("\n".join(kept), encoding="utf-8")
    parts = []
    for key in ("memory", "process", "runtime"):
        parts.append("\n".join(dropped[key]))
    (ROOT / "dropped.md").write_text("\n".join(parts), encoding="utf-8")


def write_variables(page: str) -> None:
    links = re.findall(r'href="([^"]+)#([^"]+)"[^>]*>([^<]+)</a>', page)
    seen: set[tuple[str, str]] = set()
    lines = [
        "# Переменные nginx",
        "",
        f"Снято {TODAY} с [алфавитного указателя переменных](https://nginx.org/en/docs/varindex.html). Это не опции конфига, а поля запроса, которые директивы подставляют в строки.",
        "",
    ]
    rows = ["name\tmodule\turl"]
    for href, anchor, text in links:
        name = strip_tags(text)
        key = (href, name)
        if key in seen:
            continue
        seen.add(key)
        module = href.split("/")[-1].replace(".html", "")
        url = BASE + href + "#" + anchor
        lines.append(f"- `{name}` — {module}")
        rows.append(f"{name}\t{module}\t{url}")
    lines.append("")
    lines.append(f"Всего: {len(seen)}.")
    lines.append("")
    (ROOT / "variables.md").write_text("\n".join(lines), encoding="utf-8")
    (ROOT / "variables.tsv").write_text("\ufeff" + "\n".join(rows) + "\n", encoding="utf-8")


def write_readme(rows: list[dict]) -> None:
    counts = {key: sum(1 for row in rows if row["cut"] == key) for key in ("memory", "process", "runtime")}
    kept_n = sum(1 for row in rows if row["cut"] is None)
    editions: dict[str, int] = defaultdict(int)
    for row in rows:
        editions[row["edition"]] += 1
    edition_lines = "\n".join(f"- {name}: {count}" for name, count in sorted(editions.items()))
    text = f"""# NGINX, разбор директив

Снято: {TODAY}
Источник: [nginx.org/en/docs/dirindex.html](https://nginx.org/en/docs/dirindex.html) и страницы модулей, на которые указывает указатель.

Указатель на сайте смешивает открытый nginx и NGINX Plus. Издание стоит у каждой директивы.

## Файлы

| Файл | Что внутри |
|---|---|
| `inventory.md` | все директивы: синтаксис, умолчание, контекст, издание, срез |
| `kept.md` | то, что осталось после первого среза |
| `dropped.md` | снятая память, процесс и чужие рантаймы |
| `directives.tsv` | то же, что указатель, таблицей |
| `variables.md` | переменные `$...`, это не опции |
| `raw/` | сохранённый HTML указателей и страниц модулей |
| `rebuild.py` | как это собрано, чтобы список можно было снять заново |

Записей директив: {len(rows)}. Остаётся: {kept_n}. Снято как память и буферы: {counts['memory']}. Снято как процесс и цикл событий: {counts['process']}. Снято как чужой рантайм: {counts['runtime']}.

Издание, как написано на странице модуля:

{edition_lines}

## Правило среза

Снято то, что в Rust не является поведением сервера.

Память и буферы. Пулы соединений и запроса, размеры хэш-таблиц, число и размер внутренних буферов, буферы сокетов, `sendfile`, `directio`, `aio`, кэш открытых файлов. В Rust это аллокатор, `HashMap` и выбор ввода-вывода внутри рантайма. Лимит для клиента (`client_max_body_size`, максимальный размер заголовка как ограничение, а не как число буферов, `proxy_max_temp_file_size`) остаётся.

Процесс и цикл событий. `use epoll`, `accept_mutex`, `multi_accept`, демон, pid-файл, привязка воркера к ядру, core dump, gperftools. Мастер и несколько процессов — устройство nginx. Остаются три ручки ёмкости: сколько рабочих единиц, сколько соединений, сколько ждать при остановке.

Чужой рантайм. Perl, njs и все `js_*`, `load_module` для `.so`, `ssl_conf_command`, `ssl_engine`, `quic_bpf`, `quic_gso`. Хуки на запрос можно придумать отдельно. Эти директивы не переносятся.

Не снято в этот проход, хотя это уже не ядро прокси: почта, XSLT, фильтр картинок, DAV, MP4/FLV, HLS/HDS, устаревшие обходы IE и старых браузеров, `empty_gif`, коммерческий контур Plus, включая `ngx_mgmt_module` с лицензией. Это поведение или отдельный продукт, а не раскладка памяти.

`ssl_dhparam` и кривые оставлены. На rustls части OpenSSL-настроек нет, это вопрос стека TLS, не этого среза. `ssl_conf_command` снят.

## Что умеет nginx после среза

Четыре корня конфига: основной процесс, `http`, `stream`, `mail`. Плюс служебный `mgmt` у Plus.

HTTP. Слушает адреса и имена серверов, выбирает `location`, отдаёт файлы (`root`, `alias`, `try_files`, `index`), ограничивает тело, заголовки, скорость и число соединений, держит keepalive, режет запросы по методу, отвечает ошибками и редиректами, ставит заголовки.

Прокси. Один и тот же набор для HTTP, FastCGI, SCGI, uwsgi, gRPC и memcached: куда отдать, какие заголовки снять и добавить, таймауты, повтор на другом апстриме, TLS до апстрима, кэш ответа, отдача с диска, зеркало, нарезка range. В списке это четыре длинные пачки почти одинаковых директив, а не четыре разных сервера.

Апстримы. Веса, `max_fails`, `hash`, `ip_hash`, `least_conn`, `random`, пул keepalive. В Plus ещё `least_time`, `sticky`, очередь, NTLM, активные проверки и сохранение состояния.

Край. TLS, клиентские сертификаты, сессии, OCSP, 0-RTT, ECH, HTTP/2, HTTP/3. Доступ по сети, basic, подзапрос авторизации, referer, реальный IP, подписанная ссылка, лимиты соединений и частоты. В Plus — JWT, OIDC и отдельное условие доступа.

Переписывание URL. `rewrite`, `if`, `set`, `return`, `map`, `geo`, `split_clients`.

Тело ответа. Сжатие, SSI, подстановка строк, добавка до и после тела, перекодировка, каталог, MP4 и FLV. Картинки и XSLT оставлены как фильтры контента. В Plus — HLS, HDS, ключ-значение, своя база, туннель.

Наблюдение. Журнал доступа и `stub_status` — открытый код. Исходники ACME и OpenTelemetry тоже открыты, готовый пакет дополнительно есть в подписке Plus. Развёрнутый API статуса — Plus. `ngx_http_status_module` и `ngx_http_upstream_conf_module` в документации помечены как старый Plus: их заменил API.

Поток TCP и UDP. Прокси, SNI до расшифровки, PROXY protocol, доступ, лимит соединений, карта и geo.

Почта. IMAP, POP3, SMTP, STARTTLS, проверка логина HTTP-запросом.

`ngx_mgmt_module` — лицензия и отчёт об использовании, не обработка запросов.

Переменные `$uri`, `$request_uri` и остальные собраны отдельно. Это язык подстановки внутри директив, второй указатель документации.
"""
    (ROOT / "README.md").write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
