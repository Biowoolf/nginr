# Приложения

**План:** [этап 12](../../plan.md)
**Тесты:** `src/apps/`, `cargo test`

## Назначение

`fastcgi_pass`, `scgi_pass`, `uwsgi_pass` и `memcached_pass` ведут location на апстрим. `CONNECT` в location с `proxy_pass` открывает байтовый туннель к этому же апстриму. Каталог разбит на `mod`/`policy`/`observe`/`transport`/`fastcgi`/`scgi`/`uwsgi`/`memcached`/`response`/`tunnel`/`tests`; прежний API сохранён.

Кэш, store, bind, буферизация и временные файлы этих протоколов не делаются.

## Контракты

- Адрес — IP с портом или имя уже объявленного `upstream`. Переменная в адресе не принимается. `unix:` ещё не принимается.
- У location один путь: файлы, `proxy_pass`, `grpc_pass` или один из четырёх pass. Две такие директивы вместе — ошибка запуска, в тексте названы обе.
- `Content-Length` больше `client_max_body_size` отвергается до соединения.
- Таймауты соединения, чтения и отправки по умолчанию 60s. Заданное значение — от 1 до 600 секунд.
- Апстрим принял соединение и сразу оборвал его — 502. Таймаут соединения или чтения — 504.
- Сокет к апстриму с `TCP_NODELAY`.
- `*_next_upstream` по умолчанию `error timeout`. Ещё принимаются `non_idempotent` и `off`. Другой токен — «ещё не принимается». Следующий сервер берётся, пока нет ответа и тело ещё не ушло. После начала ответа повтора нет. После отправки тела повтор только если назван `non_idempotent`. Клиент видит тело одного ответа.
- FastCGI шлёт `FCGI_BEGIN_REQUEST`, `FCGI_PARAMS` и `FCGI_STDIN`, читает `FCGI_STDOUT`, `FCGI_STDERR` и `FCGI_END_REQUEST`. В параметрах есть `REQUEST_METHOD`, `SCRIPT_NAME`, `SCRIPT_FILENAME`, `PATH_INFO`, `REQUEST_URI`, `DOCUMENT_ROOT`, `QUERY_STRING`, `CONTENT_LENGTH`; `fastcgi_param` подставляет уже известные переменные и переопределяет defaults. Неизвестная `$` — ошибка запуска, не пустая строка. STDOUT делится на строку статуса, заголовки и тело. Нет статуса — 200. Чужой тип записи — 502.
- `fastcgi_index`/`fastcgi_split_path_info` и builtins `$fastcgi_script_name`/`$fastcgi_path_info` реализованы: regex ровно 2 группы, no match оставляет script=URI и path пустым, index дописывается после match при script, оканчивающемся `/`. `root` разрешён вместе с `fastcgi_pass`; `alias`/`index`/`try_files`/`error_page` с app ещё отвергаются. Подробности — [user.md](../user.md).
- FCGI-01: `fastcgi_keep_conn on|off` default off, http/server/location inheritance/override; пул `src/apps/pool.rs`/`Group.fcgi_pool` только при on и `fastcgi_pass` upstream с `keepalive N>0`; ключ kind Fastcgi+peer, FIFO/LRU max N, `upstream keepalive_timeout` default60s/0 inf, lazy expiry. Возврат только после полного валидного FCGI_END_REQUEST COMPLETE + CGI head; ошибки/partial/EOF/лишние байты не пулятся, STDERR drained, stdout буферизуется; EOF до END →502; FCGI_KEEP_CONN в BEGIN_REQUEST; stale idle один retry до первого байта даже POST. Ограничения: keepalive_timeout исполняет только FastCGI; нет keepalive_time/requests/unix/TLS FastCGI/other app pools; CGI CL mismatch не проверяется; нет фоновых таймеров.
- FCGI-02: `fastcgi_intercept_errors` default off, `fastcgi_next_upstream_timeout` default0 disabled, `_tries` default0 unlimited; http/server/location inherit/override duplicates error, fastcgi only. Intercept только если effective error_page имеет запись для статуса; иначе original upstream response. Match: drop upstream body/headers, существующий file error_page с original status; 401 only WWW-Authenticate; connect502 intercepted; missing/bad error file → text_response fallback без рекурсии/утечки. App-location принимает error_page (root-relative Files base); `=code`/redirect и generic internal redirect отвергаются; без root/files pass through. Timeout с первой попытки, `>=` до retry, active attempt не прерывается; `_tries` total incl first; both apply stale keepalive retry; next_upstream flags required.
- FCGI-03: `fastcgi_pass_request_headers` default on: `HTTP_<UPPER,-→_>`, duplicate join `", "` (Cookie `"; "`), strip RFC hop-by-hop/Connection-named, Content-Length/Type separate CGI params not HTTP_, safe names only (skip CR/LF/NUL/opaque); Authorization/Cookie forwarded when on, no values in logs/traces. Explicit `fastcgi_param HTTP_X`/CONTENT_TYPE/LENGTH override derived no duplicate. `fastcgi_pass_request_body` default on; off drops Incoming without reading, empty FCGI STDIN, synthesized CONTENT_LENGTH=0; explicit `fastcgi_param CONTENT_LENGTH $content_length` still sends original; chunked/POST no hang, pooled reuse continues. Limits body-off: chunked not read → client_max_body_size not checked except declared CL; Expect100 final immediate; H2 HTTP_HOST not synthesized from authority without Host.
- SCGI — один netstring заголовков, запятая после посчитанных байт, затем тело. В заголовках есть `CONTENT_LENGTH`, `SCGI` со значением `1`, `REQUEST_METHOD` и `REQUEST_URI`. Ответ — строка статуса HTTP, заголовки и тело с `Content-Length`.
- uwsgi — пакет с модификатором 0 и переменными little-endian, затем тело. Ответ — строка статуса HTTP и заголовки. Другие модификаторы не читаются.
- `fastcgi_hide_header`, `scgi_hide_header` и `uwsgi_hide_header` снимают этот заголовок ответа.
- memcached — только GET, остальные методы 405. Ключ — путь без query или раскрытый `memcached_key`. Наверх уходит `get <ключ>`. Строка `VALUE` даёт тело и 200. `END` без `VALUE` — 404. Плохая строка — 502. Запись в хранилище не делается.
- `CONNECT` на location с `proxy_pass` соединяется с настроенным апстримом. Хост из строки запроса адрес не выбирает. После 200 байты идут в обе стороны, пока сторона не закроется или не сработает таймаут отправки или чтения. Весь туннель в один буфер не складывается. `CONNECT` без `proxy_pass` остаётся 405.
- Имена буферов и сокета `fastcgi_buffer_size`, `fastcgi_buffers`, `fastcgi_busy_buffers_size`, `fastcgi_send_lowat`, `fastcgi_temp_file_write_size`, `fastcgi_socket_rcvbuf`, `fastcgi_socket_sndbuf` и те же у `scgi_` и `uwsgi_` остаются неизвестными. Прочие директивы этих префиксов (кэш, store, bind, буферизация, Plus `allow_upstream` / `bind_dynamic` / `request_dynamic` / `cache_purge` и соседние) — «ещё не принимается», имя есть в ошибке.

- PHP-FPM P1: stock FCGI vars `$query_string` (alias args), `$request_scheme` (alias scheme), `$server_protocol` HTTP/1.0/1.1 H2 HTTP/2.0 H3 HTTP/3.0, `$nginx_version`=CARGO_PKG_VERSION 0.1.0 (own version difference), `$realpath_root` canonicalize document_root if exists else textual fallback. `fastcgi_param NAME VALUE if_not_empty`: optional third literal; missing/empty omitted, else sent; other third/extra args config error. Explicit params order/duplicates, defaults skip overridden names case-insens. Relative include first main config dir/nginx prefix then including-file dir fallback; Debian snippet works. Direct hostname `fastcgi_pass php-fpm:9000` startup OS resolve all A/AAAA dedup IPv4 first TCP peers; unresolved ConfigError; bare name no port remains upstream name. `fastcgi_pass unix:/abs/path` FastCGI only (others reject); Stream Tcp/Unix same timeouts/errors/cancel; Windows parser accepts but runtime connect502; TCP keepalive unchanged, Unix keepalive reuse not confirmed. Real PHP smoke `nginr-bench:php-fpm-p1` SMOKE OK 71 PASS; stock params/Debian/Unix/direct verified. Remaining P2: fastcgi_buffering/invalid_header etc.

- BODY-01: all apps use shared `src/client_body.rs` (memory→temp ring, client_body_buffer_size/client_body_temp_path); `client_max_body_size` enforced for chunked even when body ignored/not passed, drains unknown-length with limit413/timeout408/io400/storage500; body-off FastCGI chunked drains checks413 без upstream; declared CL within limit body-off no wait; declared too-large CL413 before read; max0 disables limit; Expect100 only when actually read/drain. `proxy_request_buffering off`/streaming unchanged.

## Зависимости

`http` (ответ и разбор длины), `proxy` (адрес `proxy_pass` для CONNECT), `vars` (подстановка в параметрах и ключе).

## Журнал

Тело и `Authorization` не пишутся.
