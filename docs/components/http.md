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

HTTP-CORE-01: finalizer after polish rewrites Location starting `/` from rewrite/return/upstream relative/generated with absolute_redirect/port_in_redirect/server_name_in_redirect rules (scheme/Host, port omitted80/443, IPv6 bracket, first server_name, local socket port fallback; H1/H2/H3; only Location actual headers; dir/index redirects internal no Location). merge_slashes collapses decoded URI slash runs before location/$uri/static (raw request_uri/query untouched; location matching/reply_for/note_span/log snapshot; traversal reject). underscores_in_headers/ignore_invalid_headers control header map feeding $http_*/proxy/FastCGI; $http_ lookup '-'='_'; hyper-rejected chars still protocol400. chunked_transfer_encoding off H1.1 buffers unknown-length→CL (unbounded memory limitation), removes TE/Trailer. recursive_error_pages on/off 10 hop bound; disable_symlinks threaded static open/index probe/try_files/error_page/gzip_static; server_tokens/etag/IMS behavior central in Reply.

- BODY-01: new shared `src/client_body.rs` memory→temp ring (client_body_buffer_size/client_body_temp_path defaults and config validation); used by proxy request buffering (not response) and all apps. Chunked limit drained even on ignored paths: static/return/error/404/ACME/access deny/method denied unknown-length drain → limit413/timeout408/io400/storage500; declared too-large CL413 before read; declared CL within limit ignored not drained (deny-all403 no-wait); body-off proxy/FastCGI chunked drains checks413 no upstream; max0 disables; Expect100 too-large CL413 no100, actual read/drain sends100, ignored CL within limit no100. proxy_request_buffering off streams. Quality: client_max_body_size0 sets shared max_body u64MAX but response cap safe1MiB (`Config.max_response_body_bytes`); nonzero both N; H1/H2/H3 response filters/FileRead/SSI/auth sub_file use response cap, request paths max_body.

LIMITS-01: per-zone connection/request limiting uses generic key templates (text/vars/map/geo/set/header), evaluated after realip/location rewrite/set; streaming keys remain peer IP; limit_req burst/delay semantics (delay0 all excess, nodelay none, delayN first N not delayed; conflict error; no 1s cap), multi-zone waits=max, mutex not held during await/cancellation; dry_run counts/updates/logs without reject/delay; status default503, log levels info/notice/warn/error default error, delayed one level lower, one event; key_kind/trace `limit.dry_run`; MAX_ZONE_KEYS=100k no eviction. +12 access/parser/runtime tests.

EDGE-REALIP-01: HTTP listen ... proxy_protocol plain HTTP and H2c accepted; ssl/quic/http3+proxy_protocol reject, Unix listen unavailable. Missing/malformed/truncated/oversize/timeout PROXY closes connection without HTTP response/no fallback; leftover bytes via Prefixed H1/H2c. H2 task-local reinstall per request; LogSnapshot carries ProxyInfo so access_log sees $proxy_protocol_*; H2 handle Box::pin avoids debug stack overflow. `$proxy_protocol_addr`/`port`/`server_addr`/`server_port` builtins always available trusted/untrusted all templates; UNKNOWN/LOCAL/UNIX/UNSPEC empty/no addr replace. `real_ip_header proxy_protocol` trusted socket peer only updates remote_addr/binary_remote_addr/remote_port (auth subrequest/proxy ctx too); untrusted keeps peer/ignores realip headers; real_ip_recursive no effect for proxy_protocol.

GRPC-01: `grpc_pass` locations may have files/error_page with `grpc_intercept_errors` (default off; effective error_page root/alias/server; status>=300 replaces grpc response incl headers/body/trailers dropped; 401 keeps WWW-Authenticate; off/unmatched unchanged). grpc_hide/pass header defaults/merge, ignore_headers stored no runtime X-Accel limitation; grpc_set_header resolved after access with vars/templates. grpc_bind/socket_keepalive via shared transport/keepalive; TLS config shared with proxy.

Autoindex complete (P2-05a remainder 2026-12-16): autoindex_exact_size on|off default on — HTML only; nginx rounding: <=9999 bytes raw, beyond K/M/G round up when remainder>=half; dirs `-`; size field aligned 19 exact/7 rounded. autoindex_localtime on|off default off — HTML only; mtime + request gmtoff (nginx tp->gmtoff) via UtcOffset::current_local_offset with UTC fallback on error. autoindex_format html|json|jsonp|xml; JSON/XML exact numeric sizes/UTC unaffected by HTML-only options. JSONP: IndexFormat::Jsonp; query callback case-insens first occurrence, value not percent-decoded; allowed ASCII letters/digits/_/. length<=128; missing/empty callback => ordinary JSON application/json no wrapper; valid => application/javascript body `/* callback */\r\nNAME(JSON);`; invalid/too long =>400 before opening dir. JSON/XML/JSONP use same JSON. Parser http/server/location defaults/inherit/override, duplicates in one block rejected, value/arity errors preserved; format error lists html,json,jsonp,xml. +8 tests 894→902: boundaries0/1/1023/1024/1536/1MiB dirs HTML exact on/off, fixed offsets +03/-05/-03:30/+14 day/year boundary, JSON/XML UTC/exact with HTML-only options, JSONP valid/invalid/128/129/case/duplicate/missing-empty/empty dir/HEAD/content-length real files, parser defaults/inheritance/override/duplicates/errors. **P2-05 remains `[ ]` for other edge modules** (WebDAV/image_filter/MMDB/GeoIP/empty_gif/browser/referer etc); autoindex options/format now all done. Last built image iter49; own serial902 passes.

## Зависимости

`config`, `reply`, `proxy`, `grpc`, `apps`, `acme`, `access`, `vars`.

## Журнал

Строка доступа: сосед, метод, путь, статус, число байт. Тело и `Authorization` не пишутся.
