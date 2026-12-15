# Руководство

Сервер `nginr` читает конфиг в синтаксисе nginx и отвечает на HTTP. Это отдельная программа на Rust, не сборка nginx. Каталог всех директив nginx лежит в [корневом README](../README.md). Здесь только то, что процесс уже умеет принять и выполнить.

Техническая схема и список функций: [architecture.md](architecture.md).

## Запуск

Из каталога проекта:

```
cargo run -- config.example.conf
```

Позиционный аргумент — путь к конфигу: `nginr [--] config`; `--` завершает опции (путь может начинаться с `-`). `-h`/`--help` печатает справку, `-V`/`--version` — `nginr <версия>` и, если compile/runtime `NGINR_BUILD_COMMIT` — валидная строка 7–64 hex, `(commit <hash>)`. `-t`/`--test config` только загружает конфигурацию: без runtime, tracing, metrics и сокетов, bind не проверяется (настроенные файлы журналов могут открыться). `--print-default-config` печатает минимальный комментированный конфиг в stdout, файлы не создаёт. Коды возврата: 0 — успех, 1 — ошибка конфигурации/запуска, 2 — ошибка аргументов (включая отсутствие аргументов); текст ошибки идёт в stderr. Runtime и фоновые подсистемы стартуют только при обычном запуске. Man-страницы: [nginr(8)](man/nginr.8), [nginr(5)](man/nginr.5).

Пример слушает только `127.0.0.1:8080` и отдаёт каталог `public`. Рабочий каталог процесса должен быть корнем проекта, иначе `root public` не найдёт файлы.

Остановка: Ctrl+C. На Unix ещё SIGTERM. Дольше `worker_shutdown_timeout` открытое соединение не живёт.

Журнал идёт в stdout. Уровень задаёт `RUST_LOG`, иначе `info`. Строки доступа пишутся отдельно. В журнал не попадают тело запроса, пароль, `Authorization`, ключи и токены ACME.

## Конфиг

Текст nginx: блоки `events`, `http`, `server`, `location`, `upstream`, кавычки, комментарии и `include`. Путь в `include` считается от каталога того файла, который его подключил. Цикл `include` не даёт стартовать.

Незнакомая директива останавливает запуск, в ошибке есть её имя. Директива, которую разбор знает, но этап ещё не делает, тоже останавливает запуск: текст «ещё не принимается». Молча пропустить `proxy_pass`, `ssl` или `gzip` нельзя.

Если директива лимита не написана, берётся значение nginx, когда оно внутри потолка. Если написана и выходит за потолок, запуск не начинается.

| Что | Потолок | Если директивы нет |
|---|---|---|
| `worker_connections` | 1…1 048 576 | значение nginx внутри потолка |
| большой буфер заголовка | 1 КиБ…1 МиБ | значение nginx внутри потолка |
| `client_max_body_size` | 1 байт…1 ГиБ | значение nginx внутри потолка |
| таймаут чтения, тела, отправки, остановки | 1 с…10 мин | значение nginx внутри потолка |
| `keepalive_timeout 0` | выключает keepalive | 75 с |

Адрес `listen` обязателен. Два `listen` на один и тот же адрес, из которых один с `ssl`, а другой без, не стартуют.

## MIME-типы и compatibility hints

`types { MIME ext [ext ...]; ... }` и `default_type MIME;` работают в `http`, `server` и `location`. `include mime.types;` допускается на уровне `http` и внутри `types`; включаемый файл может содержать блок `types { ... }` или голые строки. Проверки строгие: расширение без ведущей точки, недопустимые символы или MIME, запись без расширения и неверный контекст дают ошибку конфига. `default_type` может быть в кавычках с параметрами (например, `"text/plain; charset=windows-1251"`).

Встроенная таблица MIME (`html`, `htm`, `css`, `js`, `txt`, `json`, `svg`, `png`, `jpg`, `jpeg`, `gif`, `xml`, `xsl`, `webp`) остаётся базой. Таблица наследуется `http` → `server` → `location`; собственные `types` **добавляются** к унаследованным: новые расширения добавляются, совпавшие переопределяются, несколько блоков накапливаются, последняя запись побеждает, пустой `types {}` ничего не меняет. Это сознательное отличие от nginx, где локальный `types` заменяет унаследованную таблицу. `default_type` наследуется; без него для неизвестного расширения или файла без расширения используется встроенный fallback `application/octet-stream`, а не `text/plain`, как у nginx. Расширение сравнивается без учёта регистра (`.HTML`), берётся последнее расширение. Тип применяется к статике, диапазонам, `gzip_static` (тип исходника) и `xslt_types`; он не меняет `Content-Type` прокси, результат `image_filter`/XSLT, ответы `stub_status`/autoindex. Stock-сценарий `include mime.types;` со `.html`/`.css`/`.js`/`.json`/`.woff2` и пользовательским расширением проверен для 200/HEAD/206/gzip_static.

Узкий compatibility-профиль P0-04 принимает ровно 12 no-op performance hints: `sendfile`, `sendfile_max_chunk`, `tcp_nopush`, `tcp_nodelay`, `gzip_buffers`, `proxy_buffer_size`, `proxy_buffers`, `proxy_busy_buffers_size`, `types_hash_max_size`, `types_hash_bucket_size` (в `http`/`server`/`location`) и `server_names_hash_max_size`, `server_names_hash_bucket_size` (только `http`). Значения и контекст проверяются строго (`on|off`, размеры с `k`/`m`/`g`, число и размер буферов, u32); ошибка или неверный контекст останавливают запуск. Каждое имя один раз пишет WARN в target `compat`: «директива X принята как compatibility hint и не меняет поведение (no-op)». Это только совместимость для stock-конфигов: `sendfile` и буферы по-прежнему не реализованы, реально используются vectored write и потоковые пути. Остальные имена fail-closed: `proxy_buffering`, `aio`, `directio`, `http2_push`, `output_buffers`, `gunzip_buffers`, `proxy_request_buffering`, `proxy_temp_file_write_size`, `proxy_max_temp_file_size`, `client_body_buffer_size`, `ssl_session_cache` и stream/events/mail-варианты по-прежнему не принимаются; `access_log`/`error_log`/`log_format` теперь реализованы в P0-03 (см. ниже).

## Переменные для шаблонов и журналов

В шаблонах доступны request-time переменные: `$remote_port`, `$server_addr`, `$server_port`, `$content_type`, `$https` (`on` для TLS, иначе пустая строка), `$is_args` (`?` при наличии query, иначе пусто), `$request_id` (16 hex-символов), `$request` (метод, URI и протокол), `$time_local`, `$remote_user`, `$cookie_<name>` (имя без учёта регистра, первое совпадение) и `$sent_http_<name>` (подчёркивания заменяются на дефисы, несколько значений соединяются через `, `).

Response/log-phase переменные: `$status`, `$request_time` (секунды с тремя знаками после точки), `$request_length` (оценка: строка запроса + заголовки + объявленный Content-Length + CRLF; без chunked и кадров HTTP/2/HTTP/3), `$body_bytes_sent`, `$bytes_sent` (фактическое тело + оценка сериализованных заголовков ответа). Они становятся доступны после `polish`/`apply_connection`, а финальные значения фиксируются в `AccessBody::finish` для HTTP/1.1, HTTP/2 и HTTP/3 при `complete`/`abort`/`error`. Динамические response-переменные пусты до формирования ответа. Переменные применяются и к HTTP/3.

`$upstream_*` не реализованы: в `log_format` это ошибка, placeholder не подставляется. Переменные из `set` в `log_format` не принимаются, кроме пересчитываемых `map`/`geo`/`split_clients`.

## Журналы access и error

`log_format name [escape=default|json|none] string...` задаётся только в `http`. Есть встроенный `combined`; forward references на форматы разрешены; неизвестная `$переменная` и повтор имени формата дают ошибку конфига. Экранирование: `default`, `json` или `none`.

`access_log path [format]|off` работает в `http`, `server` и `location`. Свои директивы контекста заменяют унаследованные (не дополняют их), поддерживается несколько sink-ов. Файлы создаются и открываются в append при старте конфига; родительские каталоги не создаются. Без `access_log` файловый журнал не создаётся. Строка пишется в `AccessBody::finish` после тела для H1/H2/H3 при `complete`/`abort`/`error`. Внутренний `tracing` target `access` остаётся всегда и не отключается `access_log off`. `combined` по умолчанию не содержит `Authorization` и `Cookie`. Опции `buffer`, `gzip`, `flush`, `if`, `syslog` и переоткрытие по USR1 не поддерживаются и дают ошибку.

`error_log path|stderr|off [level]` работает в `main`, `http`, `server` и `location`; уровни от `debug` до `emerg`, наследование как обычно. Runtime tracing-layer дублирует события не ниже уровня в nginx-подобном формате (`дата [уровень] pid#0: ...`), кроме target `access`. Для запроса выбирается task-local `error_log` server/location; spawned-задачи могут этот контекст не видеть. `error_log off` выключает только nginx-совместимый поток, stdout-tracing остаётся.

## expires и gunzip

`expires off|epoch|max|time|modified time|@time` работает в `http`, `server`, `location` с наследованием. Единицы — `y`/`M`/`w`/`d`/`h`/`m`/`s`, допустимы составные значения и знак `+/-`. `modified` считается от `Last-Modified`; без него — от текущего времени (fallback как в nginx 1.28). Политика применяется к статусам 200, 201, 204, 206, 301, 302, 303, 304, 307, 308. Она заменяет все upstream-заголовки `Expires` и `Cache-Control`, а следующие за ней `add_header` добавляют свои значения поверх. `epoch`/`max`/`no-cache` дают nginx-совместимые значения. Неверные значения, `@modified`, дубли директивы и `$`-переменные — ошибка. Ограничение: `@time` считается по локальной TZ, DST не моделируется.

`gunzip on|off` по умолчанию `off`; работает в `http`, `server`, `location` с наследованием. Разжимает только при `gunzip on`, ровно одном `Content-Encoding: gzip` (без учёта регистра) и клиенте, который **не** проходит `gzip_ok` (`Accept-Encoding`, `gzip_http_version`, `gzip_proxied`, `gzip_disable`). Gzip-ok клиент получает исходное сжатое тело без изменений. Используется `MultiGzDecoder`; конкатенированные, streaming- и chunked-ответы буферизуются. При успехе снимаются `Content-Encoding`, `Accept-Ranges`, `Transfer-Encoding` и пересчитывается `Content-Length`; ETag ослабляется до `W/`; `Content-Type`, `Last-Modified` и `Content-MD5` сохраняются; `gzip_vary` добавляет `Vary`. HEAD/204/304 снимают CE/CL/Accept-Ranges и ослабляют ETag. Malformed, truncated, trailing garbage, пустое тело, ошибка чтения тела или превышение лимита дают fail-closed 500 без stale-заголовков. Лимит распаковки — `client_max_body_size`, входной лимит — `max_body + 0,1% + 64 КиБ`. Ограничения: не потоковый (память до `client_max_body_size`), частичный gzip Range 206 → 500, `Content-Range` не пересчитывается, HEAD не вычисляет распакованную длину. Порядок `polish`: `expires` → `add_header` → `gunzip` → `edit_body` → `maybe_gzip`.

## Серверный TLS-профиль (P0-05)

P0-05 реализован для поддержанных директив. `ssl_*` наследуются `http` → `server` с переопределением; дубли и конфликт эффективной политики на одном `listen` отвергаются, предупреждения объединяются.

- `ssl_verify_client on|off|optional`: `optional` использует `allow_unauthenticated` (без сертификата можно; предъявленный невалидный/чужой/истёкший/отозванный — отказ); `optional_no_ca` reject. Verifier общий для TCP TLS и QUIC/HTTP/3.
- `ssl_trusted_certificate` объединяет корни с `ssl_client_certificate`; `ssl_crl` — PEM-список или один DER ≤1 МиБ, `with_crls` + `enforce_revocation_expiration` (unknown reject).
- `ssl_ciphers` — только двоеточийный список шести точных OpenSSL-имён TLS 1.2 (`ECDHE-ECDSA`/`ECDHE-RSA` × `AES128-GCM`/`AES256-GCM`/`CHACHA20-POLY1305`); порядок задаёт порядок ring suites. TLS 1.3 — три фиксированных набора; три Mozilla DHE-имени — SHIM+WARN, только если остаётся поддерживаемый suite. `ssl_prefer_server_ciphers on|off` default off → `ignore_client_order`; rustls применяет флаг и к TLS 1.3.
- `ssl_ecdh_curve auto|X25519|prime256v1|P-256|secp384r1` (алиасы; при `auto` — текущий порядок rustls).
- `ssl_session_cache off|none|builtin[:N]|shared:name:size` — настоящий TTL `StoresServerSessions`, shared с байтовым бюджетом и fingerprint политики (certs/roots/CRL/verify/ALPN), ACME изолирован; `ssl_session_timeout 1s..30d`; `ssl_session_tickets on|off` — настоящий ring Ticketer/disable.

REJECT: `optional_no_ca`, `ssl_dhparam`, `ssl_verify_depth`, `ssl_session_ticket_key`, `ssl_stapling`/`verify`, `ssl_ocsp`/`ssl_ocsp_cache`/`ssl_ocsp_responder`, `ssl_conf_command`, `ssl_password_file`, отсутствие roots для on/optional, `client_ca`/trusted/crl без verify, invalid CRL, unknown. Ограничения: TLS 1.3 suites не конфигурируются; нет DHE/CBC/RC4/3DES/RSA-kx/OpenSSL-выражений; нет OCSP/сетевого обновления CRL (restart-only); нет ticket key/межпроцессного shared session/OpenSSL stateless lifetime; нет `$ssl_client_*`/495/496; `prefer` действует и на TLS 1.3; отсутствующие директивы = defaults rustls, не nginx.

## HTTPS к upstream (P0-06)

`proxy_pass https://...` работает для direct и `upstream`-группы. Логический `tls_host`/`$proxy_host` сохраняется до преобразования в `SocketAddr`: у direct порт по умолчанию 443, у группы TLS-имя и Host по умолчанию — имя группы. Директивы действуют в `http`, `server`, `location` с наследованием:

- `proxy_ssl_server_name on|off` — default off; управляет SNI.
- `proxy_ssl_name` — литеральное DNS-имя или IP (default логический host/группа; переменные и wildcard не принимаются). Невалидное для rustls имя — ошибка конфига с подсказкой задать `proxy_ssl_name`.
- `proxy_ssl_verify on|off` — **default on**, безопасное отличие от nginx `off`; `off` пишет warning в `Config.warnings`/main target `compat`.
- `proxy_ssl_trusted_certificate` — PEM-корни ≤1 МиБ; без директивы используются системные webpki-roots.
- `proxy_ssl_protocols TLSv1.2|TLSv1.3` — default оба; TLS ниже 1.2 отклоняется.
- `proxy_ssl_certificate` + `proxy_ssl_certificate_key` — строгая пара для mTLS.
- `proxy_ssl_session_reuse on|off` — default on; управляет только TLS resumption, HTTP keepalive независим.

Явно отклоняются `proxy_ssl_verify_depth`, `proxy_ssl_ciphers`, `proxy_ssl_crl`, `proxy_ssl_password_file`, `proxy_ssl_conf_command`, `proxy_ssl_certificate_cache`, `proxy_ssl_key_log`.

ALPN только `http/1.1`; ошибка TLS/проверки → 502 (существующие retry-правила), timeout → 504, plaintext fallback нет. Ключ пула — addr+secure+profile_id+server_name+verify+mtls; одинаковый TLS-профиль в разных location не разделяет пул/resumption, обычный HTTP не затронут. Host/`$proxy_host` — логический `proxy.host_label`, а не выбранный `SocketAddr`. Покрыто +17 тестами с реальными локальными TLS-серверами: trusted CA 200, без trust 502 без HTTP-запроса, verify off 200+warning, SNI on/off/mismatch, mTLS без cert 502/с парой 200/битый ключ, TLS1.2/1.3, h2-only ALPN 502, handshake timeout 504, keepalive same profile accepts1 vs different name accepts2, resumption Full/Resumed, plain Host. Ограничения: нет DNS-resolver (только IP/localhost/upstream), только HTTP/1.1 upstream, нет CRL/OCSP.

**P0-05 реализован для поддержанных директив** (см. раздел выше); P0-05-0 (общий QUIC/TLS verifier) закрыт ранее. Матрица и ADR — [docs/nginx-tls-compat-plan.md](nginx-tls-compat-plan.md). P1 cache-lock реализован; DNS-01/02/03 supported scope реализованы (см. DNS resolver ниже); upstream hostname TTL dynamic re-resolution и proxy_pass с переменными остаются ограничениями.

## secure_link

`secure_link` и `secure_link_md5` работают в `http`, `server`, `location` с наследованием и override. Они взаимоисключаемы с legacy `secure_link_secret` в одном контексте; дочерний override допустим. Дубли, пустые значения, неизвестные `$var` и литеральные константы в выражении дают ошибку конфига.

Runtime: `secure_link` разворачивает выражение (например, `$arg_md5,$arg_expires`), делит его по первой запятой, проверяет base64url MD5 (padding `=` допускается) и необязательный decimal expiry. `$secure_link` равен `""` для invalid/missing/malformed, `"0"` для expired, `"1"` для valid. `$secure_link_expires` хранит исходный expiry даже при плохом хэше, если expiry распарсился; без запятой ссылка валидна без срока. `secure_link_md5` разворачивает request-переменные и `$secure_link_expires`, MD5 сравнивается constant-time. Новые builtins доступны в `if`/`return`/`set`/`add_header`/`access_log`; server-level policy работает через injected script, `parse_cond` принимает пустой операнд. Сам `secure_link` запрос не запрещает: например, `if ($secure_link = "") { return 403; }` и `if ($secure_link = "0") { return 410; }` проверены вместе с 200. Секрет не пишется в журнал и трассы. Legacy `secure_link_secret` сохранён.

## fastcgi_index и fastcgi_split_path_info

`fastcgi_index name` и `fastcgi_split_path_info regex` работают в `http`, `server`, `location` с наследованием и override; дубли и невалидные значения — ошибка. `fastcgi_index` — непустой литерал без `/`, `\`, `$` и control-символов. Regex компилируется существующим механизмом vars и должен иметь ровно 2 capture groups. Если match нет, `$fastcgi_script_name` остаётся исходным URI, `$fastcgi_path_info` пуст, автоматического 404 нет; match идёт по `req.uri`, затем index дописывается, если script заканчивается `/` (порядок nginx).

Новые builtins `$fastcgi_script_name` и `$fastcgi_path_info` доступны в FastCGI default/custom params, location rewrite/set/return/add_header/access_log; в server-level rewrite они не доступны. Default-параметры FastCGI: `REQUEST_METHOD`, `SCRIPT_NAME`, `SCRIPT_FILENAME=root+script`, `PATH_INFO`, `REQUEST_URI`, `DOCUMENT_ROOT`, `QUERY_STRING`, `CONTENT_LENGTH`; `fastcgi_param` переопределяет defaults. `root` разрешён вместе с `fastcgi_pass`; `alias`/`index`/`try_files`/`error_page` с app по-прежнему отвергаются; `$document_root` остаётся недоступным. Реальные FastCGI mock-тесты покрывают `/` → `/index.php`, `/app.php/extra?x=1` → script/path/extra query, no match и custom params.

## FastCGI keepalive (FCGI-01)

`fastcgi_keep_conn on|off` (default off) работает в `http`/`server`/`location` с наследованием/override; дубли — ошибка; только для FastCGI. Пул включается только при `fastcgi_keep_conn on` и `fastcgi_pass` в `upstream` с `keepalive N>0`; direct, off или upstream без keepalive закрывают соединение после ответа. `src/apps/pool.rs` (`Group.fcgi_pool`) держит ключ kind Fastcgi + peer addr, разные upstream-группы изолированы, FIFO/LRU максимум N. В `upstream` добавлен `keepalive_timeout` (default 60s, `0` — бесконечно), expired idle удаляются лениво, `Drop` группы закрывает idle.

Соединение возвращается в пул только после валидного полного `FCGI_END_REQUEST` (version1, id1, body8, protocolStatus COMPLETE) и валидного CGI-заголовка; ошибки/timeout/partial/bad-head/leftover/EOF не пулятся, STDERR вычитывается, stdout полностью буферизуется до этого. EOF до `END` теперь protocol error 502. В `BEGIN_REQUEST` выставляется `FCGI_KEEP_CONN` при on. Stale idle: EOF/лишние байты отбрасываются, при ошибке до первого байта ответа один прозрачный retry к тому же peer даже для POST; span `release_connection` различает pooled/closed. Ограничения: `keepalive_timeout` принимается во всех upstream-блоках, но исполняет его только FastCGI (HTTP-пул — UPSTREAM-01); нет `keepalive_time`/`keepalive_requests`/unix/TLS FastCGI/пулов других приложений; stdout по-прежнему буферизуется до `MAX_REPLY`; несовпадение CGI `Content-Length` не проверяется; фоновых таймеров нет. +13 тестов.

## FastCGI: intercept_errors и лимиты повторов (FCGI-02)

`fastcgi_intercept_errors on|off` (default off), `fastcgi_next_upstream_timeout` (time, default 0 — disabled), `fastcgi_next_upstream_tries` (default 0 — без ограничения, считая первую попытку) — `http`/`server`/`location`, наследование/override, дубли — ошибка, только FastCGI. Intercept срабатывает только при наличии записи эффективного `error_page` для статуса; иначе исходный ответ upstream сохраняется. При совпадении тело/заголовки upstream отбрасываются, существующий файловый `error_page` отдаётся с исходным статусом; из 401 форвардится только `WWW-Authenticate`; connect-ошибка 502 тоже перехватывается; отсутствующий/битый error-файл даёт существующий `text_response` fallback без рекурсии/утечки. App-location принимает `error_page` (root-relative Files base); формы `=code`/redirect и generic internal redirect в другой location отвергаются; без root/files запись пропускается. Timeout считается от первой попытки (`>=` перед повтором), активная попытка не прерывается; `_tries` ограничивает общее число попыток; оба лимита действуют и на stale keepalive retry; флаги `fastcgi_next_upstream` обязательны.

## FastCGI request headers/body (FCGI-03)

`fastcgi_pass_request_headers on|off` (default on) и `fastcgi_pass_request_body on|off` (default on) — http/server/location. Headers: `HTTP_<UPPER, - → _>`, duplicate join через `", "` (`Cookie` — `"; "`); RFC hop-by-hop и названные в `Connection` снимаются; `Content-Length`/`Content-Type` идут отдельными CGI-параметрами, не `HTTP_*`; только безопасные имена, CR/LF/NUL/opaque пропускаются. `Authorization`/`Cookie` при on форвардятся, но их значения не попадают в логи/трейсы. Явный `fastcgi_param HTTP_X`/`CONTENT_TYPE`/`CONTENT_LENGTH` перекрывает производное значение без дубля. Body off отбрасывает `Incoming` без чтения, отправляет пустой `FCGI_STDIN`, синтезирует `CONTENT_LENGTH=0`; явный `fastcgi_param CONTENT_LENGTH $content_length` может отправить исходный. Chunked/POST не висит, pooled reuse продолжается. Ограничения body-off: chunked не читается, поэтому `client_max_body_size` не проверяется (кроме объявленного CL), `Expect: 100-continue` финал сразу, H2 не синтезирует `HTTP_HOST` из authority без `Host`.

## Переписывание заголовков upstream (PROXY-01)

`proxy_redirect default|off|redirect replacement` работает в `http`, `server`, `location`: несколько правил проверяются по первому совпадению; собственные правила контекста заменяют унаследованные, `off` наследуется. `default` выводится из `proxy_pass` (для upstream-группы — логическое имя); `redirect replacement` — текст или regex `~`/`~*`, но `$1..$9` в replacement не поддерживаются (ошибка конфига). В pattern/replacement допустимы `$host`, `$scheme`, `$server_port`, `$request_uri`. Переписываются `Location` и `Refresh` при любом статусе, до кэша; relative/unmatched остаются как есть.

`proxy_cookie_domain`/`proxy_cookie_path` — `off|literal|regex`: domain сравнивается без учёта регистра, path — по префиксу или regex целиком. Они переписывают `Domain=`/`Path=` внутри `Set-Cookie`, сохраняя quotes, атрибуты и порядок; действует первое совпадение, свои правила заменяют inherited, `off` наследуется. `proxy_cookie_flags` — cookie name/regex + `secure|httponly|nosecure|nohttponly|samesite=strict|lax|none|nosamesite`; неизвестный флаг — ошибка конфига.

Переписывание идёт до кэша (кэш хранит уже переписанный ответ). Ограничения: regex replacement captures не поддерживаются (ошибка), `map`/`geo`/`split_clients`-переменные в этом контексте пусты, `$request_length` = 0; литералы валидируются строго; значения `Set-Cookie` не пишутся в журнал. Покрыто +12 тестами (parser, local upstream, H2c).

## limit_except и internal

`limit_except` — только `location`. Методы: `GET`, `HEAD`, `POST`, `PUT`, `DELETE`, `MKCOL`, `COPY`, `MOVE`, `OPTIONS`, `PROPFIND`, `PROPPATCH`, `LOCK`, `UNLOCK`, `PATCH` (без учёта регистра). `GET` включает `HEAD`, а один `HEAD` не освобождает HEAD от ограничения. `all`, `TRACE` и пустой список отвергаются; пустой блок допустим, повтор директивы — ошибка. Внутри допустимы только `allow`/`deny`/`auth_basic`/`auth_basic_user_file`: свои `allow`/`deny` полностью заменяют внешние (если их нет — наследуются внешние); `auth_basic` и `auth_basic_user_file` сливаются независимо; `satisfy`/`auth_request`/лимиты наследуются; прочие директивы отвергаются. Перечисленные методы используют внешнюю политику, остальные — вложенную. `limit_except` применяется в исходной location, после последнего `rewrite` и в `auth_request`-подзапросе.

`internal;` — только `location`, без аргументов; дубль — ошибка; не наследуется. Внешний запрос, выбравший internal-location, получает 404 до доступа независимо от метода/query/percent/headers. Маркер `Req.internal_request` ставится только совпавшим rewrite URI с `last`/`break` (включая server/if) и сохраняется на весь запрос; внутренние цепочки internal→internal, `auth_request` в internal и mirror напрямую работают. Заголовками это не подделать. `error_page`/`try_files` URI не являются location-редиректами — прежний предел сохранён. Покрыто +12 тестами H1/H2/H3.

## auth_basic: форматы паролей

`auth_basic_user_file` понимает `{SHA}`, `{SSHA}` (LDAP `SHA1(password+salt)+salt`, salt 1…64), `$apr1$` (Apache MD5 crypt, 1000 раундов, собственный base64) и bcrypt `$2a$`/`$2b$`/`$2y$` — полный pure-Rust Blowfish без crates bcrypt и unsafe. Для bcrypt `cost` 4…16, пароль ≤72 байт (73 отвергается); для SHA/APR1/SSHA пароль ≤1024 байт, хэш ≤512, строка файла ≤4096. Сравнение constant-time (`subtle`, md5 уже в дереве), ошибки/Debug не показывают секреты. `{PLAIN}`/plain отвергаются. Тесты: +14 unit access (26) и +2 интеграционных `auth_basic`.

## Что уже отвечает

Статические файлы. `root` и `alias` не выпускают запрос через `..` и через `%2e%2e`. `location` выбирается как у nginx: точное совпадение, самый длинный префикс, затем регулярное выражение. Обратная ссылка PCRE в шаблоне отвергается при запуске. В замене `rewrite` допустимы `$1`…`$9`.

`autoindex on` для каталога отдаёт список имён. Файл по тому же каталогу остаётся файлом. `random_index on` в location отдаёт один обычный файл каталога; пустой каталог — 403. `stub_status` в location отдаёт текст со счётчиками соединений. `valid_referers` без совпадения отвечает 403 и файл не читает. `secure_link_secret` проверяет MD5 в первом сегменте URI; неверный хеш — 403, файл не читается. `userid on` ставит куку `uid` с HttpOnly. Повтор с этой кукой её не меняет. Значение куки и секрет ссылки в журнал не пишутся.

`dav_methods` по умолчанию выключен. В списке работают PUT, DELETE, MKCOL, COPY, MOVE и PROPFIND. GET и HEAD по-прежнему отдают файл. Другой метод — 405. PUT пишет тело только при Content-Length не выше `client_max_body_size`, во временный файл рядом и затем переименовывает его. Длиннее лимита или без длины — 413, файл не появляется. `create_full_put_path on` создаёт недостающих родителей внутри каталога location. DELETE каталога короче `min_delete_depth` отвечает 403 и каталог остаётся. MKCOL с телом — 415. COPY и MOVE не выходят из каталога: `..`, `%2e%2e` и чужой хост в Destination отвергаются, файл не пишется и не удаляется. MOVE удаляет источник после того, как назначение уже на месте. PROPFIND Depth infinity — 403 без обхода диска. `flv` с `start=` отдаёт 13 байт префикса и хвост файла с этого байта. `mp4` с `start=` ищет `moov` только в первом 1 МиБ и с этого места отдаёт хвост файла; если атома там нет — 500. Тело запроса и `Authorization` в журнал не пишутся.

`image_filter` по умолчанию выключен и только в location. `off` отдаёт файл как есть. `test` отвечает 204, если тело — JPEG, PNG или GIF и заголовок читается, иначе 415. Пиксели при этом не декодируются. `size` отдаёт JSON `{"width":N,"height":M}` из заголовка. Если ширина на высоту больше 25_000_000, ответ 415 и битмап не выделяется. `rotate` принимает 90, 180 или 270. `resize` и `crop` принимают ширину и высоту от 1 до 4096 и после проверки заголовка отдают JPEG. Качество задаёт `image_filter_jpeg_quality`, по умолчанию 75.

`xslt_stylesheet` — один файл внутри каталога конфига. Преобразование идёт, только если Content-Type входит в `xslt_types` (по умолчанию `text/xml`) и тело не длиннее `client_max_body_size`. Длиннее — 413, хвост на диск не пишется. Внешняя сущность, `document()` и `xsl:include` или `xsl:import` вне каталога стиля отвечают 500, процесс остаётся, цель не читается. Тело в журнал не пишется.

Обратный прокси `proxy_pass` на `http://` адрес или имя `upstream`. К этому апстриму уходит HTTP/1.1. В одной группе один способ выбора: `hash`, `ip_hash`, `least_conn`, `random`, `least_time`. Липкая кука может перекрыть его, пока выбранный сервер жив. Обрыв после приёма соединения — 502. Таймаут — 504. Повтор на другом сервере по умолчанию для GET, HEAD и OPTIONS.

`grpc_pass` ходит к апстриму по HTTP/2. `grpcs://` проверяет сертификат. Выключить проверку нельзя.

`fastcgi_pass`, `scgi_pass`, `uwsgi_pass` и `memcached_pass` ведут location на свой апстрим. У location один путь: файлы, прокси, gRPC или один из этих четырёх. `CONNECT` в location с `proxy_pass` открывает канал байтов к этому апстриму. Хост из строки запроса адрес не выбирает.

TLS на `listen ssl`: сертификат из файла, протоколы TLSv1.2 и TLSv1.3. HTTP/2 на двери включается отдельно, по умолчанию выключен. HTTP/3 слушает UDP, только если вместе написаны `listen … quic`, `ssl` и `http3 on`. Без явного `http3 on` UDP не открывается. Нужен сертификат и TLSv1.3. По этому соединению отдаются файлы. Ответы TCP на том же адресе добавляют `Alt-Svc: h3=":<порт>"`. ACME HTTP-01 выпускает сертификат сам. Путь проверки живёт, только пока заказ открыт. Каталог не на петле требует открытого порта 80.

Сжатие gzip, один диапазон байтов, свои заголовки, ограничение скорости ответа, keepalive. Одна пара `sub_filter` меняет тело короче лимита. `add_before_body` и `add_after_body` дописывают файл из того же каталога, что и страница. `charset utf-8` ставит параметр типа. `ssi on` вставляет только `include` внутри этого каталога. Команда `exec` вырезается и не запускается. Доступ: `allow`/`deny`, Basic `{SHA}`, один подзапрос `auth_request`, лимит соединений и частоты по адресу клиента. Чужой сосед не подменяет адрес через `X-Forwarded-For`.

Basic также проверяет `{SSHA}`, `$apr1$` и bcrypt (`$2a$`/`$2b$`/`$2y$`); см. [auth_basic](#auth_basic-форматы-паролей).

Переменные `$имя` подставляются в момент запроса и не читаются снова как конфиг. Есть `set`, `map`, `geo`, `split_clients`, `rewrite` и расширенный `if` (см. «Маршрутизация»). В `root`, `alias`, путях сертификатов и `proxy_pass` переменные не подставляются.

Кэш прокси пишет файлы с именем-хэшем и не растёт выше `max_size`; как устроены горячая память и диск — в разделе [«Кэш прокси: память и диск»](#кэш-прокси-память-и-диск). Зеркало не задерживает ответ клиенту. `slice` режет только GET.

Блок `stream` стоит рядом с `http`, не внутри него. `server` с `listen` и `proxy_pass` пересылает байты TCP в обе стороны. Имени HTTP-ответа на этом пути нет. `listen … udp` отдаёт одну датаграмму одному апстриму. `ssl_preread on` выбирает сервер по имени из ClientHello и отправляет те же байты дальше, без расшифровки. `listen … proxy_protocol` доверяет заголовок PROXY v1 только адресу из `set_real_ip_from`. `allow`, `deny` и `limit_conn` закрывают клиента до прокси. Имена `upstream` в `stream` не совпадают с именами в `http`. Сокет `unix:` в `listen` и `proxy_pass` проверяется скриптом `scripts/test-linux.ps1` в Docker, не прогоном на Windows-хосте.

Блок `mail` стоит рядом с `http` и `stream`. Сервер принимает IMAP, POP3 или SMTP, один раз проверяет логин запросом HTTP и склеивает байты с почтовым сервером. `starttls on` и `only` поднимают TLS на уже открытом соединении. Пароль в журнал не пишется.

## Кэш прокси: память и диск

`proxy_cache_path ... keys_zone=one:N` задаёт ленивый бюджет памяти горячего RAM-слоя: до N байт payload тел, без заголовков и служебных структур. Память под бюджет заранее не выделяется. В горячий слой попадает только запись, тело которой не больше `min(N, 1 МиБ)`; остальные ответы идут через диск. Это отличие от nginx: там `keys_zone` — размер общей памяти для ключей и метаданных, а в nginr это ещё и бюджет данных в RAM.

Горячий слой вытесняет записи по LRU, когда бюджет исчерпан. Вытеснение из RAM не удаляет файл на диске. Попадание на диск прогревает горячую копию, если тело влезает в лимит. Срок свежести (`proxy_cache_valid`), `proxy_cache_use_stale` и `inactive` работают как раньше: истечение срока свежести не удаляет запись, а помечает её stale для штатной логики; `inactive` может убрать давно не используемую запись из RAM, и следующее чтение пойдёт с диска. После перезапуска горячий слой прогревается с диска.

Ответ больше лимита горячей записи (`min(N, 1 МиБ)`), а также chunked-ответы и ответы без `Content-Length` пишутся в кэш потоково, по мере приёма от апстрима, пока запись помещается в `max_size`. Если места не хватает, кэширование прекращается, а ответ клиенту продолжает идти. В частности, тела больше 1 МиБ в RAM не попадают. `max_size` по-прежнему ограничивает суммарный объём файлов на диске; вытеснение с диска удаляет файл.

## auth_request_set (AUTH-01)

`auth_request_set $name value` работает в `http`/`server`/`location`. Свой список полностью заменяет унаследованный, иначе список наследуется; порядок сохраняется. Проверяются имя `$name`, неизвестные переменные, столкновения с builtin/reserved и повтор map — ошибка. Повтор `auth_request_set` и пересечение с `set` разрешены; побеждает более позднее выполнение.

Значения вычисляются после auth-подзапроса и до маппинга статуса — для 2xx, 401, 403 и остальных. Представление подзапроса включает уже назначенные переменные и request/response-поля; последовательные set видят предыдущие; доступны `$upstream_http_*`, `$upstream_status`, обычные request-переменные, `$status`/`$sent_http_*` подзапроса. На итоговом 401 копируется `WWW-Authenticate` из ответа подзапроса; на 403 заголовки не форвардятся, но значения доступны через set. `$upstream_http_*`/`$upstream_status` не глобальные builtins. Значения работают в `add_header` (включая `always` на 401/403) и `access_log`/`log_format` через `LogSnapshot.auth_vars`. `rewrite`/`return` выполняются до доступа, поэтому `auth_request_set` там пуст (как в nginx); ранний return не запускает auth-подзапрос и лимиты. `Debug` для `AuthSet` скрывает значение; trace/error log значения по умолчанию не пишут. Ограничения: интеграция `proxy_set_header` после auth ещё не сделана (proxy headers строятся без auth state); `$upstream_http_*` читает возвращённые proxy-заголовки, поэтому скрытые `proxy_hide_header` не видны; прочие `$upstream_*` не расширены.

## Маршрутизация: if, rewrite и внутренние переходы (ROUTE-01/02)

`if` поддерживает `=`, `!=`, `~`, `~*`, `!~`, `!~*`, truthy и файловые `-f`/`-d`/`-e`/`-x` с отрицанием `!-f` и т.п. Слева только `$var`, справа — шаблон с переменными; скобки допустимы слитно или отдельно. Неизвестный оператор, `-z`, `!` или неверная арность — ошибка конфига. Truthy: пусто или `"0"` — false. Regex-захваты `$1…$9` доступны в теле `if`, `set`/`return` принимают захваты, `set` отвергает имена builtin. Тело `if` — только `set`, `rewrite`, `return`, `break`; вложенный `if`/`add_header`/`root`/`proxy_pass` и прочее отвергаются явно. Новые `$document_root` и `$request_filename` вычисляются динамически после rewrite/hop, следуют `root`/`alias`, exact/prefix и app-root metadata; `..`, `:` и NUL дают пусто. Файловые тесты делают только `stat`; `-x` на Windows проверяет расширение.

`rewrite` query: без `?` старые args сохраняются, `?new` → `new&old`, завершающий `?` удаляет старые args; redirect сохраняет/добавляет их. Замена `http://`, `https://` или `$scheme` автоматически даёт 302 без флага; `redirect` — 302, `permanent` — 301; `Location` absolute/scheme-relative, relative не абсолютизируется (`absolute_redirect` остаётся ограничением). `last` заново ищет location; `break` останавливает rewrite текущего location без перехода; server-level `last`/`break` останавливает server script после обновления URI до location, server `last` расходует лимит. 10 внутренних переходов разрешены, 11-й → 500 и tracing error в target `rewrite` (cycle); `last` без location → 404; метод/тело/args сохраняются (включая POST proxy echo); внутренняя замена обязана начинаться с `/`, иначе 400. `rewrite_log` пишет debug в target `rewrite` на match/no-match/target; target/path санитизированы (query stripped, args/http/cookie/set/auth redacted, control заменены, длина ограничена); `off` на location перекрывает `on` сервера; `error_log debug` не раскрывает секреты E2E; формат компактный, не byte-identical nginx. PCRE-обратные ссылки и неподдержанный Rust regex — ошибка; интерполяции переменных в regex-паттернах нет. COMPAT: rejected `fastcgi-document-root-variable` удалён, `fastcgi-php` использует `$document_root`/`$request_filename`; compat-тестов 9.

## Кэш прокси: bypass/no_cache, методы и HEAD

`proxy_cache_bypass` и `proxy_no_cache` принимают шаблоны с переменными: несколько аргументов накапливаются на уровне, первый собственный список заменяет унаследованный, неизвестная переменная — ошибка (`$proxy_host` разрешён). Условия вычисляются один раз request-time после rewrite и до proxy; истина — непустое значение, отличное от `"0"`; работают и в mirror. `bypass` пропускает чтение кэша со статусом `BYPASS`, но ответ сохраняется, если не сработал `no_cache`; `no_cache` только запрещает запись, уже существующий HIT может отдать. Доступны request-time переменные, response-переменные пусты.

`proxy_cache_min_uses` (u64, default 1) — per zone+key счётчик по SHA256-хэшу в cache mutex, ограниченный LRU, capacity `clamp(declared/128,64,65536)`. Инкремент — на lookups, дошедших до cache (miss/hit/stale,no_cache тоже); запись сохраняется при `uses>=N` или наличии stale; после store счётчик очищается; bypass пропускает счётчик/save сразу. `proxy_cache_methods` теперь реально учитывается: GET/HEAD всегда, POST только opt-in из списка; уровень заменяет родительский. `proxy_cache_convert_head` default on: HEAD к upstream становится GET, хранится как GET, клиент получает пустое тело, body вычитывается и сохраняется; fresh HEAD-hit пуст; off оставляет HEAD и не кэширует его (отличие от nginx; ключ может включать `$request_method`).

`$upstream_cache_status` — новый builtin: `MISS`/`HIT`/`BYPASS`/`EXPIRED`/`STALE`, пусто без zone/метода/ключа; доступен в access_log/log_format и deferred `add_header` после proxy. Ограничение `$upstream_*` теперь частичное: остальные `$upstream_*` не реализованы.

## proxy_cache_lock

`proxy_cache_lock on|off` (default off), `proxy_cache_lock_timeout` (default 5s), `proxy_cache_lock_age` (default 5s) — http/server/location, наследование/override, дубли — ошибка. Время: `0`, `ms`/`s`/`m`/`h`/`d`/`w`/`M`/`y`, потолок 365d (`2y` — ошибка); директивы разрешены без `proxy_cache`. Lock берётся только на холодном miss и только запросом, которому можно заполнять кэш (`min_uses` достигнут); bypass сразу пропускает чтение/lock/save; no_cache не пропускает чтение/lock, но не сохраняет и отпускает lock на заголовках; существующий stale/expired — без lock (CACHE-03).

Ожидающий получает `HIT`, если запись появилась раньше `lock_timeout`; иначе идёт в upstream без сохранения (`MISS`), пока lock ещё жив. Timeout отсчитывается от начала ожидания; `0` — как в nginx: свободный holder сохраняет, занятый — пропускает save. По `lock_age` можно перехватить заполнение у живого владельца. Lock — RAII до заголовков upstream; при потоковом теле владение переносится в body-store до завершения записи, освобождается на ошибке/отмене/обрыве клиента/некэшируемом ответе; StoreTicket будит ожидающих при появлении записи. При медленном клиенте и потоковом теле lock держится дольше, чем у nginx с буферизацией.

## proxy_cache_revalidate, background_update и use_stale

`proxy_cache_revalidate on|off`, `proxy_cache_background_update on|off` (оба default off) и `proxy_cache_use_stale` с термами `error`, `timeout`, `invalid_header`, `updating`, `http_500`, `http_502`, `http_503`, `http_504`, `http_403`, `http_404`, `http_429`, `off` работают в `http`/`server`/`location`. Свои `use_stale`-термы заменяют inherited, несколько на одном уровне накапливаются; `off` доминирует и очищает список даже с другими термами; неизвестный терм — ошибка.

Revalidate отправляет к upstream валидаторы `ETag` → `If-None-Match` и `Last-Modified` → `If-Modified-Since`; клиентские conditional/range заголовки, пока используется кэш, к upstream не идут. `304` сливает заголовки, обновляет TTL, сохраняет тело и исходный `200`, статус `REVALIDATED`; `200` заменяет запись со статусом `EXPIRED`; без валидаторов запрос безусловный; HEAD при `convert_head on` после revalidate `304` получает пустой `200`.

Background работает только при `use_stale updating`, иначе синхронно; статус `UPDATING`. Отделённая tokio-задача владеет клонами `Proxy`/`Ctx`/RAII-слота, обрыв клиента её не отменяет. Только GET/HEAD (`convert_head on`); POST со stale — синхронное ограничение. Single-flight refresh по SHA256-ключу: лимит 32 на зону и общий `AtomicUsize` 32, при заполнении очереди нет. Задача вычитывает тело/StoreBody и коммитит; ошибка/некэшируемость оставляет stale и слот для повтора; `no_cache` запрещает save включая `304`; background не берёт cache lock. `use_stale error/timeout/invalid_header` (malformed response) и `http_*` отдают stale-тело `200` со статусом `STALE`; несработавший терм идёт обычным путём; `off` отключает. `$upstream_cache_status` теперь также `STALE`, `UPDATING`, `REVALIDATED` (в extension-заголовках и access_log). Ограничения: POST background не поддерживается; `304`-revalidation материализует кэшированное тело в памяти; refresh cap 32 на процесс; `Warning: 110` не выдаётся.

## STREAM-01: локальный return

`return value;` работает только внутри `stream { server { ... } }`, один аргумент; дубль `return` или `return` + `proxy_pass` в любом порядке — ошибка конфига; upstream не требуется. Вне stream server `return` отвергается. Кавычки/пробелы/пустая строка/Unicode/escapes допустимы. Локальный шаблон (`src/stream/reply.rs`) понимает только `$remote_addr`, `$remote_port`, `$server_addr`, `$server_port`, `$server_name`, `$ssl_preread_server_name` (и `${...}`); `server_name` — первый/primary; неизвестные HTTP-переменные, `$1` и битый `$` — ошибка конфига; раскрытие байтовое UTF-8 на соединение (UDP — на датаграмму).

TCP pipeline: PROXY → `ssl_preread` (если on) → выбор сервера по SNI → allow/deny/`limit_conn` → локальный ответ; `stream.connect`/upstream-сокет не создаётся. После записи — shutdown FIN; пустой ответ отправляет 0 байт и закрывает соединение; входящие данные вычитываются до 200 мс, чтобы избежать RST; write timeout 5 с, как у nginx return. При `ssl_preread on` ждёт ClientHello, выбирает SNI и возвращает plaintext без TLS-терминации. Для `listen … udp` каждый datagram получает ответ `send_to(peer)`, переменные считаются на peer, access/limit работают; пустой ответ не отправляет datagram. Модель — `Virt.pass Option<Pass>`, `Virt.reply Option<ReturnText>`. +9 тестов. Ограничения: только эти шесть переменных; прочие stream-переменные отвергаются; `$remote_addr`/`$remote_port` — transport peer, не realip; для unix `$server_addr`/`$server_port` пусты, synthetic peer `127.0.0.1:0`; UDP — без состояния сессии.

## DNS resolver: resolver, proxy_pass hostname и upstream hostname (DNS-01/02/03)

`resolver address... [valid=time] [ipv6=on|off] [ipv4=on|off]` работает в `http`/`server`/`location`; адреса и опции можно смешивать: IPv4 `a[:p]`, IPv6 `[::1][:p]` или bare `::1`, порт по умолчанию 53; nameserver-hostname отвергается. Defaults: ipv6=true, ipv4=true, valid=None; `valid=0` отключает кэш; оба семейства off — ошибка. `resolver_timeout` default 30s, отдельно наследуется/переопределяется, >0…365d, дубли — ошибка. `status_zone` явно отвергается. `resolver` полностью заменяет inherited, timeout наследуется отдельно; дети с одинаковым effective resolver делят Arc-кэш. Только http/server/location — не upstream/stream/mail; без resolver поведение прежнее.

DNS-02/03: `proxy_pass http://host[:port][/uri]` без `$` принимает hostname. Без resolver имя разрешается при старте через ОС (все A/AAAA, dedup, IPv4 первыми) в статический `HostTarget`; ошибка — `ConfigError`; localhost/IP идут старым `Addr` путём. С resolver ОС при load не участвует: каждый запрос асинхронно резолвит через `src/dns/` с TTL/negative cache/single-flight. DNS `Timeout` → 504; NXDOMAIN/NODATA/SERVFAIL/format/transport → 502; resolver timeout ограничен. RR-курсор на запрос сдвигает стартовый адрес; connect timeout/reset ротирует оставшиеся адреса по существующей политике `*_next_upstream` (GET/HEAD/OPTIONS по умолчанию). `upstream server hostname[:port]` всегда разрешается ОС при старте во все A/AAAA отдельными `Peer` с weight/fail_timeout/backup/route; localhost/IP без изменений. TLS logical `tls_host` остаётся hostname, пул учитывает addr. Hostname не пулится HTTP keepalive. DNS-future завёрнута в box, поэтому `drive_inner` вырос до 15.1 КБ и default stack зелёный. +14 тестов (6 parser, 7 proxy fake DNS TTL1 change/RR/dead addr fallback/slow DNS doesn't block IP/NXDOMAIN/upstream all OS addrs/+1 core ipv4=false).

Ядро: `src/dns/{mod,wire,tests}.rs`, `ResolverConfig`/`Resolver::resolve(name)->Vec<IpAddr>`, errors `Timeout`/`NxDomain`/`NoData`/`ServFail`/`Rcode`/`Format`/`InvalidName`/`NoNameservers`/`CnameLimit`/`Io`; absolute timeout на A/AAAA, UDP→TCP failover, CNAME; connected UDP, ID/QR, TC→TCP 2-byte framing; round-robin nameservers; `ipv6=false` skip AAAA, A/AAAA concurrent, dedup/sort IPv4 first; ASCII lowercase/trailing dot/labels, без IDNA; CNAME max8; TTL min results+CNAME, TTL0 no cache unless valid; negative min(SOA TTL,MINIMUM) default60 cap3600; valid overrides, valid0/capacity0 disable cache; bounded LRU/lazy expiry, tokio Mutex не держится across await; singleflight watch max64 else inline; compression pointer32/loop limits. **Ограничения:** upstream hostname не делает TTL dynamic re-resolution даже с resolver (всегда ОС при старте); `proxy_pass` с `$` не поддержан; CONNECT tunnel только startup addrs; hostname для gRPC/FastCGI/других приложений не поддержан; `status_zone` reject; нет EDNS0/DNSSEC/SRV/search/persistent cache; это не полная nginx parity.

## Эксплуатационные метрики

Периодический снимок счётчиков включается переменной окружения `NGINR_METRICS_INTERVAL_MS` — целым числом миллисекунд от 1000 до 600000. По умолчанию он выключен; пустое значение или `0` тоже выключают. Некорректное значение пишет одну ошибку в target `metrics` и оставляет процесс работать без периодического снимка. При включении первый снимок делается сразу, затем раз в интервал, а при штатной остановке — финальный.

Независимо от периодического снимка можно включить HTTP-эндпоинт метрик: `NGINR_METRICS_LISTEN` задаёт адрес `SocketAddr` (по умолчанию переменной нет — эндпоинт выключен), `NGINR_METRICS_TOKEN` — необязательный bearer-токен из 1…4096 видимых ASCII-символов без пробелов. Без токена эндпоинт разрешён только на loopback (`127.0.0.0/8` или `::1`); не-loopback без токена, невалидный адрес или токен, а также ошибка bind пишут ERROR и отключают эндпоинт, но основной сервер продолжает работать. Токен не попадает в журнал.

`GET /healthz` — публичный ответ 200 `ok`; `GET /metrics` при корректном `Authorization: Bearer` — 200 `application/json`, `Cache-Control: no-store` и полный текущий снимок. `GET /metrics/prometheus` с той же проверкой Bearer отдаёт Prometheus text exposition 0.0.4: `Content-Type: text/plain; version=0.0.4; charset=utf-8`, `Cache-Control: no-store`, строки `HELP`/`TYPE`, имена с префиксом `nginr_`, счётчики HTTP/cache/gRPC/proxy/trace и 15 гистограмм с `_bucket`/`_sum`/`_count` и приближёнными p50/p95/p99; метки — `cache_zone` и индексы `pool`/`proxy`, значения экранируются по правилам Prometheus. JSON `/metrics` не изменился. Без заголовка или с неверным Bearer — 401 и `WWW-Authenticate: Bearer`. `HEAD` отдаёт те же заголовки без тела для обоих эндпоинтов; другие пути — 404; методы кроме `GET`/`HEAD` — 405 с `Allow: GET, HEAD`. Лимит заголовков — 8 КиБ (431), таймаут чтения/записи — 5 с (408), одновременно обрабатывается не больше 64 соединений. Соединение одноразовое (`Connection: close`), поддерживается только plain HTTP/1.1 без TLS и keep-alive. Для не-loopback bearer и метрики идут открытым HTTP: используйте доверенный контур или TLS-прокси.

Снимок — один и тот же JSON для периодического события `tracing` с target `metrics` (сообщение `metrics`, поле `metrics`) и для `GET /metrics`. В нём шесть разделов: `http` (`active`, `accepts`, `handled`, `requests`, `responses` по классам 1xx…5xx и other), `caches` (имя зоны и счётчики горячего и дискового слоёв: попадания, вставки, вытеснения, замены, истечения, `hot_bytes`, `hot_entries`, `hot_budget`, `hot_max_entry`), `grpc_pools` (счётчики пулов и фаз, число адресов без самих адресов), `proxy_upstreams` (счётчики запросов, попыток, повторов, ошибок и таймаутов connect и send, ответов, суммы микросекунд connect и заголовков), `histograms` и `trace` (счётчики трассировки: `enabled`, `enqueued_traces`, `exported_traces`, `dropped_traces`, `failed_exports`, `dropped_spans`, `exported_spans`). Только счётчики и имя зоны кэша: адресов, URL, ключей, заголовков, тел и пользовательских данных нет.

Длительности в счётчиках upstream хранятся суммами микросекунд; среднее значение — `имя_micros_total / имя_count`, например `connect_micros_total / connect_count` и `headers_micros_total / headers_count`. Дополнительно всегда включены гистограммы в целых миллисекундах (дробная часть отбрасывается): `http_request_duration_ms` и `_1xx`/`_2xx`/`_3xx`/`_4xx`/`_5xx`/`_other`, `proxy_connect_duration_ms`, `proxy_headers_duration_ms`, `proxy_body_duration_ms`, `grpc_connect_duration_ms`, `grpc_headers_duration_ms`, `grpc_body_duration_ms`, `cache_lookup_duration_ms`, `cache_store_duration_ms` — всего 15 глобальных гистограмм без меток.

Корзины фиксированные, в мс: 1, 2, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000, 60000 и `+Inf`. Элемент `histograms` имеет вид `{count, sum_ms, buckets: [{le, count}], p50_ms, p95_ms, p99_ms}`. Корзины кумулятивные (`count` — число наблюдений `<= le`), последняя кодируется `le: null`; перцентили приближённые — возвращается верхняя граница корзины, для `+Inf` — наблюдённый максимум, при `count: 0` — `null`. Снимок неатомарный (значения читаются с Relaxed), гистограммы всегда включены и не требуют переменной окружения. Фазы тела proxy/gRPC могут включать обратное давление потребителя/кэша; `cache.lookup` не наблюдает bypass до обращения к `CacheZone`, а ошибки кодирования до `cache.store` в неё не входят.

Готовые примеры Prometheus и алертов лежат в [configs/monitoring/README.md](../configs/monitoring/README.md): scrape-задание `prometheus.yml` на `/metrics/prometheus` с Bearer, `alerts.yml` с 6 алертами (дропы трасс, ошибки экспорта, доля 5xx, p95, goodput, недоступность цели) и примеры PromQL/Grafana. `promtool` в этой среде не установлен; YAML и Python-smoke проверены.

## Журнал доступа и OpenTelemetry

События журнала доступа пишутся в target `access` после завершения тела для HTTP/1.1, HTTP/2 и HTTP/3. Поля: `request_id`, `peer`, `method`, `path`, `status`, `bytes_sent`, `duration_ms`, `outcome` (`complete`, `aborted` или `error`), `trace_id`, `span_id`. `trace_id` и `span_id` пустые, если трассировка выключена или запрос не записывается. `duration_ms` считается до конца тела (для H3 — до успешного FIN), `bytes_sent` — сумма отданных data-байт без заголовков и трейлеров; при обрыве или ошибке фиксируется уже отданный объём. `request_id` монотонный в пределах процесса, начиная с 1. Query, заголовки, cookie, `Authorization` и тела в событие не входят; токен ACME в пути схлопывается до статического префикса.

`otel_trace on` по умолчанию выключен. Включённый оставляет один span с финальным статусом и полной длительностью — до конца тела, обрыва или ошибки — для H1, H2 и H3. `otel_exporter` отправляет его одним JSON POST отдельной задачей, не задерживая клиента. HTTP/3-трейлеры не отправляются.

## Трассировка критичных операций

Встроенная трассировка TRACE-001 выключена по умолчанию; переменные окружения читаются один раз при старте. Включает её `NGINR_TRACE_SAMPLE_PERCENT` от 1 до 100 — доля случайно выбранных (head) трейсов. Значение `0` полностью выключает трассировку, включая tail. При `NGINR_TRACE_TAIL=errors` (по умолчанию) дополнительно сохраняются трейсы с исходом не `complete` (`error`, `aborted`, `timeout`), с длительностью не меньше `NGINR_TRACE_SLOW_MS` (по умолчанию 1000 мс) и HTTP-ответом 5xx у корня. `NGINR_TRACE_TAIL=off` — только head-sampling: не попавший в него корневой спан сохраняет валидные `trace_id`/`span_id` в access log и `traceparent`, но не записывает дочерние спаны, а ошибки/5xx/медленные unsampled-трейсы не экспортируются. `off` доступен для latency-sensitive, но теряет error-tail; на чистом gRPC 1% выигрыш над `errors` статистически не доказан, поэтому default остаётся `errors`.

| Переменная | По умолчанию | Смысл |
|---|---|---|
| `NGINR_TRACE_SAMPLE_PERCENT` | `0` | 0…100; `0` — полностью выключено |
| `NGINR_TRACE_SLOW_MS` | `1000` | порог медленного трейса, мс |
| `NGINR_TRACE_MAX_SPANS_PER_TRACE` | `64` | максимум спанов трейса, включая корневой, 2…4096 |
| `NGINR_TRACE_QUEUE_CAPACITY` | `1024` | ёмкость очереди батчей, 16…65536 |
| `NGINR_TRACE_BATCH_SPANS` | `64` | максимум спанов в одном батче, 1…256; вне диапазона — clamp |
| `NGINR_TRACE_BATCH_INTERVAL_MS` | `100` | интервал сброса неполного батча, мс, 10…60000; вне диапазона — clamp |
| `NGINR_TRACE_TIMEOUT_MS` | `2000` | таймаут одной попытки POST/RPC, 1…600000 мс |
| `NGINR_TRACE_ENDPOINT` | нет | URL коллектора: OTLP/HTTP `http://` или `https://` (без пути `/v1/traces`) или для `grpc` host/port (`http://127.0.0.1:4317`/`https://…`; путь игнорируется) |
| `NGINR_TRACE_SERVICE_NAME` | `nginr` | значение `service.name` |
| `NGINR_TRACE_PROTOCOL` | `json` | `json` (`application/json`), `protobuf` (`application/x-protobuf`) или `grpc` (OTLP/gRPC поверх HTTP/2, `application/grpc`); строго нижний регистр |
| `NGINR_TRACE_TAIL` | `errors` | `errors` — прежний tail ошибок/медленных/5xx; `off` — только head-sampling |
| `NGINR_TRACE_CA_CERTIFICATE` | нет | PEM-путь CA для OTLP HTTPS (HTTP JSON/protobuf и gRPC h2), заменяет webpki-roots; invalid/missing/empty/garbage/>1MiB/directory → tracing off; insecure option нет |
| `NGINR_TRACE_EXPORT_RETRIES` | `0` | число повторов после первой попытки, clamp 0…10; empty/non-numeric → error/tracing off |
| `NGINR_TRACE_EXPORT_BACKOFF_MS` | `100` | начальная задержка перед retry, clamp 1…60000; exponential, каждый delay cap 60s |

TLS-коллектор: `NGINR_TRACE_CA_CERTIFICATE` задаёт PEM-файл частного CA (HTTP JSON/protobuf и gRPC h2) и заменяет webpki-roots; невалидный/отсутствующий/пустой/мусорный/каталог/слишком большой (>1MiB) путь — ошибка конфига с tracing off. Небезопасного `insecure` нет. `NGINR_TRACE_EXPORT_RETRIES` (default 0, clamp 0…10) и `NGINR_TRACE_EXPORT_BACKOFF_MS` (default 100, clamp 1…60000) включают ограниченные повторы: delay растёт экспоненциально, каждый ≤60с; `NGINR_TRACE_TIMEOUT_MS` применяется к каждой попытке, не к батчу. Повторяются transport/DNS/TCP/TLS/handshake/drop/timeout, HTTP 5xx/429 и gRPC numeric 14 UNAVAILABLE/4 DEADLINE_EXCEEDED; не повторяются прочие HTTP 4xx, прочие/отсутствующие/нечисловые gRPC statuses и request/too-large. Worker только async и не блокирует очередь; shutdown прежний bounded abort. Новые stats `export_retries`, `export_retry_exhausted`; Prometheus `nginr_trace_export_retries_total`, `nginr_trace_export_retry_exhausted_total`; `failed_exports` — один раз на батч.

Экспорт асинхронный: один worker, ограниченная очередь, батчи по `NGINR_TRACE_BATCH_SPANS` (по умолчанию 64) или раз в `NGINR_TRACE_BATCH_INTERVAL_MS` (по умолчанию 100 мс). Формат задаёт `NGINR_TRACE_PROTOCOL`: `json` (по умолчанию, OTLP/HTTP `application/json`), `protobuf` (OTLP/HTTP `application/x-protobuf`) или `grpc` (OTLP/gRPC поверх HTTP/2). Для `grpc` используется protobuf-сообщение с gRPC-фреймингом 5 байт, для TLS — ALPN `h2`; успех — только HTTP 200 и `grpc-status: 0`, одно соединение на POST, путь сервиса фиксирован (путь endpoint игнорируется). Очередь, батчи, таймаут и shutdown общие для всех трёх форматов. Без endpoint сеть не используется: последние 64 батча остаются во внутреннем буфере для диагностики. При остановке сервер до 2 секунд ждёт сброса очереди. Некорректное значение переменной (включая пустую/нечисловую batch-ручку, протокол не `json`/`protobuf`/`grpc` или tail не `errors`/`off`) пишет ERROR в target `trace` и оставляет трассировку выключенной; числовые лимиты вне диапазона ограничиваются границей (включая batch-ручки). `trace::stats()`/JSON содержит новые `queued_traces`, `queued_spans`, `queue_high_water`, `queued_spans_high_water`, `batches`, `batches_size`, `batches_interval`, `batches_shutdown`, `batch_spans_total`, `max_batch_spans`, `batch_spans_last`; `queued_*` считает только mpsc, не pending worker, уменьшается на `recv` и сбрасывается на выходе (high-water сохраняется). В Prometheus — `nginr_trace_queue_depth`, `nginr_trace_queue_spans`, `nginr_trace_queue_high_water`, `nginr_trace_queue_spans_high_water`, `nginr_trace_max_batch_spans`, `nginr_trace_batch_spans_last`, `nginr_trace_batches_total`, `nginr_trace_batch_spans_total`, `nginr_trace_batch_flushes_total{reason="size|interval|shutdown"}`; старые метрики сохранены. Батчи — непустые попытки сброса (включая failed/internal); трейс больше лимита не дробится, поэтому `max_batch_spans` может превысить лимит.

Корневой спан `http.request` создаётся для HTTP/1.1, HTTP/2 и HTTP/3; его `trace_id` и `span_id` попадают в access log. Спаны также покрывают доступ и лимиты (включая active count/key_kind/rate одной зоны), фильтры тела (`sub_filter`, SSI, вставка файла, gzip, image, XSLT), proxy/cache, gRPC, FastCGI/SCGI/uwsgi/memcached (включая `app.response_headers`/`app.response_body`), TLS/ACME, stream и mail. Входящий `traceparent` версии 00 разбирается строго; входящие `tracestate`/`baggage` валидируются и нормализуются (только при валидном `traceparent` и включённой трассировке; невалидный заголовок игнорируется целиком; лимиты `tracestate` 512 байт/32 участника, `baggage` 4096 байт/180 участников). При записи трейса исходящие proxy и gRPC получают `traceparent` и, если они были, `tracestate`/`baggage`; отсутствующие state не генерируются и пользовательские не перезаписываются. Vendor-merge и декодирование baggage не выполняются; state не пишется в логи и OTLP-атрибуты. Список фактических спанов и ограничения — в [tracing-task.md](tracing-task.md).

Пример для PowerShell:

```powershell
$env:NGINR_TRACE_SAMPLE_PERCENT = "10"
$env:NGINR_TRACE_ENDPOINT = "http://127.0.0.1:4318/v1/traces"
$env:NGINR_TRACE_SERVICE_NAME = "nginr"
# $env:NGINR_TRACE_PROTOCOL = "protobuf"   # json (по умолчанию) | protobuf | grpc
# $env:NGINR_TRACE_TAIL = "off"            # по умолчанию errors
cargo run --release -- config.example.conf
```

## Ограничения и что ещё не принимается

`geoip_country` и `geoip_city` читают локальный файл MMDB. `$geoip_country_code` и `$geoip_city` берутся по адресу клиента после `real_ip`. Адреса нет в базе — пустая строка. `otel_trace` и `otel_exporter` описаны в разделе [«Журнал доступа и OpenTelemetry»](#журнал-доступа-и-opentelemetry).

Открытый набор этапов 1–18 и оптимизации выполнены; функций Plus нет. Это не полное покрытие открытого nginx: фактический разрыв, приоритеты и следующий спринт — в [docs/nginx-gap-plan.md](nginx-gap-plan.md). Узкий список из 12 compatibility hints (включая `gzip_buffers`) принимается как no-op с WARN — см. раздел [«MIME-типы и compatibility hints»](#mime-типы-и-compatibility-hints); остальные буферные директивы вроде `fastcgi_buffer_size`, `http3_stream_buffer_size`, `imap_client_buffer`, `mp4_buffer_size` и `mp4_max_buffer_size` остаются неизвестными и не дают стартовать. `referer_hash_bucket_size`, `referer_hash_max_size` и `image_filter_buffer` тоже неизвестны. `dav_access`, `mp4_limit_rate`, `mp4_limit_rate_after`, `image_filter_interlace`, `image_filter_sharpen`, `image_filter_transparency`, `image_filter_webp_quality`, `xml_entities`, `geoip_org`, `geoip_proxy` и `geoip_proxy_recursive` ещё не принимаются. Копии `geoip_country`, `geoip_city` и `geoip_org` в `stream` тоже. `otel_trace` с переменной и `otel_trace_context` кроме `ignore` ещё не принимаются. `xml_external_entities on` и `xslt_last_modified on` не дают стартовать.

## Сравнение скорости с nginx

Сравнение идёт в Docker на release-сборке (`scripts/compare.ps1`, отчёты в `docs/locust-report-final.md` и `docs/locust-report.md`); ход оптимизаций и условия замеров — в [optimization-log.md](optimization-log.md). Финальная release-сборка — `nginr-bench:iter32`; числа сняты на release-образах итераций 3–32. Полный прогон iter13 подтвердил валидность всех13 сценариев; тихий rerun iter14 уточнил proxy/apps/acme как паритет.

- gRPC: пул HTTP/2-соединений; на `nginr-bench:iter3` — 90 981 запрос, 0 ошибок (у nginx 27 285), на iter5 — 91 393 запроса, 0 ошибок.
- Прокси с одинаковым `keepalive 32` у обоих серверов (`proxy_pooled`): около 99–100% goodput nginx, ошибок нет; в официальном прогоне iter5 — 99,4% (101 186 против 101 795 запросов).
- Длинный файл 32 МиБ, один клиент: plain HTTP/1.1 — около 94,1% nginx, TLS HTTP/1.1 — около 88,5%, HTTPS HTTP/2 — около 101,5%. `sendfile` не реализован; файлы читаются порциями по 64 КиБ, HTTP/2 режет их на DATA-кадры без копирования.
- Холодный `proxy` без keepalive в Docker-стенде зависает через несколько секунд: это ограничение окружения (Docker NAT и старый Python-апстрим), а не ошибка кода и не показатель скорости nginr. Для сравнения используйте `proxy_pooled`.

Plus не начат. Трассировка критичных операций (TRACE-001) реализована — см. [tracing-task.md](tracing-task.md).
