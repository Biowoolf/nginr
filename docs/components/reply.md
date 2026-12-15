# Ответ клиенту

**План:** [этап 6](../../plan.md), [этап 13](../../plan.md)
**Тесты:** `src/reply/`, `cargo test`

## Назначение

Дописывает исходящий ответ: правка тела, gzip, один диапазон, свои заголовки, ограничение скорости. Тело файла длиннее `client_max_body_size` не читается в память целиком. Каталог разбит на `mod`/`ranges`/`headers`/`body`/`files`/`ssi`/`gzip`/`rate`/`util`/`tests`; прежний API сохранён реэкспортами.

## Контракты

- `sub_filter` — одна пара «строка → замена». По умолчанию `sub_filter_once on`: меняется первое вхождение. `off` меняет все неперекрывающиеся. Тип по умолчанию `text/html`, и `text/html` подходит всегда. Поиск идёт, только если `Content-Type` совпал и тело короче `client_max_body_size`. Замена может содержать уже известные переменные. Неизвестное `$` не даёт процессу стартовать. Результат остаётся байтами тела: CR и LF не становятся заголовком.
- `sub_filter_last_modified off` принимается. `on` — «ещё не принимается».
- `add_before_body` и `add_after_body` — один локальный URI с `/`. Файл читается из того же `root`/`alias`, что и статика. `http://`, переменная и `..` наружу — ошибка, файл не читается. Нет файла — основной ответ без вставки. Байты файла не исполняются.
- `charset utf-8` дописывает `charset=utf-8` текстовому `Content-Type`, у которого параметра ещё нет. `charset off` ничего не делает. Другое имя, `source_charset` и `charset_map` — «ещё не принимается». Таблицы перекодировки нет.
- `ssi` по умолчанию выключен. `ssi on` для `text/html` вставляет байты только из `<!--# include file="…" -->` и `<!--# include virtual="/…" -->`. Оба пути остаются внутри `root`/`alias`. `..` и закодированные точки наружу не выходят. `<!--# exec` и любая другая команда SSI вырезаются, страница отдаётся, процесс не падает. Оболочки и Perl нет. Прочие `ssi_*` — «ещё не принимается».
- `gzip` по умолчанию выключен. Короче `gzip_min_length` ответ не сжимается.
- Диапазон вне файла — 416. Один подходящий — 206 и только эти байты. Несколько диапазонов сверх `max_ranges` дают весь файл, без `multipart/byteranges`.
- `add_header` без `always` ставится на коды успеха и редиректа. После подстановки CR или LF заголовок не уходит второй строкой.
- `limit_rate` делает паузу между кусками. Медленный клиент обрывается по `send_timeout`.

HTTP-CORE-01: new `HttpCore` in `Reply` inherits http→server→location with defaults/validation/duplicate-errors. `server_tokens on|off|build` default on on every response incl errors/HEAD/304/proxy/H1-H3 (off nginr; build compile-time commit else (build)); `etag` static nginx `<mtime hex>-<size hex>`+Last-Modified, INM strong/weak/list/* →304 without body/CT/CL/encoding, etag off ignores INM even * (IMS still works), static incl gzip_static not proxy/app not_modified; `if_modified_since off|exact|before` default exact; absolute_redirect/port_in_redirect/server_name_in_redirect finalizer; etag/IMS order with HEAD/Range/gzip weak/H1-H2.

## Зависимости

`flate2` только с `rust_backend`. Типы ответа — из `config`.

## Журнал

Модуль сам журнал не ведёт. Тела ответов в журнал не пишутся. В заголовки не подставляется тело запроса.
