# Ответ клиенту

**План:** [этап 6](../../plan.md), [этап 13](../../plan.md)
**Тесты:** `src/reply/`, `cargo test`

## Назначение

Дописывает исходящий ответ: правка тела, gzip, один диапазон, свои заголовки, ограничение скорости. Тело файла длиннее `client_max_body_size` не читается в память целиком. Каталог разбит на `mod`/`ranges`/`headers`/`body`/`files`/`ssi`/`gzip`/`rate`/`util`/`tests`; прежний API сохранён реэкспортами.

## Контракты

- P2-02a `sub_filter`: Vec<SubFilter> multiple (limit255), vars in BOTH pattern+replacement, raw pattern lowercased config/expanded request, empty expanded skipped; one left-right scan original body, first configured matching pair wins, replacements not rescanned; once default each pair at most once, duplicates separate, off all, case-insens; local list replaces inherited, scalars once/last_modified/types inherited separately; `sub_filter_types *` any nonempty MIME, repeated types accumulate, local list replaces inherited.
- P2-02a `sub_filter_last_modified on|off` default off: eager header filter when engaged (pairs nonempty CL!=0 matching type) regardless body matches; off removes ETag+Last-Modified; on preserves LM, strong ETag→W/ weak, weak unchanged, unquoted ETag deleted; conditional INM/IMS304 before filter keeps original strong ETag/LM. Parser duplicates once/last_modified reject.
- `add_before_body` и `add_after_body` — один локальный URI с `/`. Файл читается из того же `root`/`alias`, что и статика. `http://`, переменная и `..` наружу — ошибка, файл не читается. Нет файла — основной ответ без вставки. Байты файла не исполняются.
- `charset utf-8` дописывает `charset=utf-8` текстовому `Content-Type`, у которого параметра ещё нет. `charset off` ничего не делает. Другое имя, `source_charset` и `charset_map` — «ещё не принимается». Таблицы перекодировки нет.
- `ssi` по умолчанию выключен. `ssi on` для `text/html` вставляет байты только из `<!--# include file="…" -->` и `<!--# include virtual="/…" -->`. Оба пути остаются внутри `root`/`alias`. `..` и закодированные точки наружу не выходят. `<!--# exec` и любая другая команда SSI вырезаются, страница отдаётся, процесс не падает. Оболочки и Perl нет. Прочие `ssi_*` — «ещё не принимается».
- `gzip` по умолчанию выключен. Короче `gzip_min_length` ответ не сжимается.
- Диапазон вне файла — 416. Один подходящий — 206 и только эти байты. Несколько диапазонов сверх `max_ranges` дают весь файл, без `multipart/byteranges`.
- `add_header` без always на успехе/редиректе; CR/LF после подстановки не ставят заголовок. P2-02a `add_header_inherit on|off|merge` default on, scalar inherited/overridden; merge OWN-level headers first then parent effective (nginx source); off drops parent even child none; explicit on child none inherits; local replace no longer accepted; duplicate/invalid/context errors; add_trailer_inherit not added.
- `limit_rate` делает паузу между кусками. Медленный клиент обрывается по `send_timeout`.

HTTP-CORE-01: new `HttpCore` in `Reply` inherits http→server→location with defaults/validation/duplicate-errors. `server_tokens on|off|build` default on on every response incl errors/HEAD/304/proxy/H1-H3 (off nginr; build compile-time commit else (build)); `etag` static nginx `<mtime hex>-<size hex>`+Last-Modified, INM strong/weak/list/* →304 without body/CT/CL/encoding, etag off ignores INM even * (IMS still works), static incl gzip_static not proxy/app not_modified; `if_modified_since off|exact|before` default exact; absolute_redirect/port_in_redirect/server_name_in_redirect finalizer; etag/IMS order with HEAD/Range/gzip weak/H1-H2.

P2-02a headers/sub_filter slice (P2-02 remains open): add_header_inherit on|off|merge enum nginx1.29.3+, default on, scalar inherited/overridden http/server/location; merge OWN level headers first then parent effective headers (nginx source), not parent first; off drops parent even child none; explicit on with child none inherits; local replace no longer accepted; duplicate/invalid/context errors; add_trailer_inherit not added. sub_filter Vec<SubFilter> multiple; local list replaces inherited, scalars once/last_modified/types inherited separately; vars allowed BOTH pattern and replacement since nginx1.9.4; raw pattern lowercased config/expanded request; empty expanded skipped; one left-right scan original body first matching pair wins; replacements not rescanned; once default each pair at most once, duplicates separate; off all occurrences; case-insens; limit255 pairs; sub_filter_types * any nonempty MIME, repeated types accumulate, local list replaces inherited. sub_filter_last_modified on|off default off: eager header filter when engaged (pairs nonempty CL!=0 matching type) regardless body matches; off removes ETag+Last-Modified; on preserves LM/strong→weak/unquoted delete/weak unchanged; conditional INM/IMS304 before filter keeps original strong ETag/LM. Parser duplicates once/last_modified reject. +11 tests 912→923 parser/inheritance/modes/order, unit multi pairs/order/once/no rescan/case, validators all modes weak/unquoted/types*, live vars request/map, live validators+conditional, H1/H2 duplicate header order merge. Limits add_header/inherit inside if in location parser reject; buffered body only known CL under limit; streaming/unknown/large not transformed; CL recomputed vs nginx no CL architectural; validators still altered even HEAD/oversized/body no match per nginx; sub_filter vars upstream_cache_status/upstream_http_* expand existing bake_reply before upstream response (request/map work; expansion error skips pair fail-open); HeaderMap wire groups duplicate names at first occurrence inter-name order may differ but value order preserved. P2-02 remains open SSI/charset/addition/XSLT etc. Last built image iter49.

## Зависимости

`flate2` только с `rust_backend`. Типы ответа — из `config`.

## Журнал

Модуль сам журнал не ведёт. Тела ответов в журнал не пишутся. В заголовки не подставляется тело запроса.
