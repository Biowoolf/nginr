# Запрос

**План:** [этап 2](../../plan.md), [этап 3](../../plan.md)
**Тесты:** `src/http.rs`, `cargo test`

## Назначение

Обслуживает одно соединение HTTP/1, HTTP/2 или HTTP/3: выбирает сервер и location, отдаёт файл или передаёт запрос в прокси, gRPC или протокол приложения. По HTTP/3 отдаётся только файл: прокси, gRPC и приложения на этом соединении не вызываются.

Проверка ACME `/.well-known/acme-challenge/<токен>` отвечает до маршрута и до редиректа сервера, когда выпуск настроен. Чужой токен — 404. Без выпуска путь идёт обычным location. В журнале доступа путь свёрнут до каталога проверки, сам токен не пишется.

## Контракты

- Вход: сокет, адрес соседа, конфиг, сайты, сигнал остановки.
- Файл не выходит из `root` или `alias`. `..` и `%2e%2e` остаются внутри каталога. Симлинк раскрывается, цель вне корня не читается. Корень канонизируется один раз.
- Файл не длиннее 64 КиБ читается в один буфер и уходит вместе с заголовками. Длиннее остаётся потоком. FLV и MP4 по-прежнему потоком.
- На принятом TCP включён `TCP_NODELAY`.
- Заголовок длиннее лимита обрывается до чтения тела. `Content-Length` больше лимита — 413 до соединения с апстримом.
- У location один путь: файлы, `proxy_pass`, `grpc_pass` или один pass приложения.
- Методы файлового location — GET и HEAD. Остальное — 405. `CONNECT` на `proxy_pass` открывает туннель к этому апстриму. Без `proxy_pass` метод остаётся 405.
- PROXY-05: `proxy_intercept_errors` (effective error_page match status≥300 only), `proxy_ignore_client_abort` background drain/cache complete, RetryBudget timeout/tries incl stale keepalive, `proxy_limit_rate` (token bucket only effective proxy_buffering on), `proxy_force_ranges` (synthesize 206 ranges from upstream200 known CL, native206 unchanged; unknown-length/encoded pass as-is). Details/limits — [proxy.md](proxy.md).
- PROXY-04: request buffering on читает тело полностью до upstream connect/cache lookup, replay memory/temp; off streaming CL/chunked (chunked HTTP/1.1), no replay после consumed body; response buffering on/off, temp/backpressure и `proxy_buffering off` отключает cache store (hit preserved); direct streaming early bytes. Детали и лимиты — [proxy.md](proxy.md).
- ROUTE-01/02: `if` с сравнениями/truthy/файловыми stat-проверками и захватами `$1…$9`; тело только `set`/`rewrite`/`return`/`break`. `last` перезапускает поиск location, `break` остаётся в текущем; server-level `last`/`break` обновляют URI до location; лимит 10 внутренних переходов, 11-й → 500 + tracing error `rewrite` cycle. `last` без location → 404; внутренняя замена обязана начинаться с `/`; method/body/args сохраняются; query/redirect semantics и `rewrite_log` — [user.md](../user.md). `$document_root`/`$request_filename` — динамические builtins.

## Зависимости

`config`, `reply`, `proxy`, `grpc`, `apps`, `acme`, `access`, `vars`.

## Журнал

Строка доступа: сосед, метод, путь, статус, число байт. Тело и `Authorization` не пишутся.
