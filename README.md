# NGINX, разбор директив

В репозитории два слоя: сервер `nginr` на Rust с поведением открытого nginx и справочник директив nginx, снятый с документации.

## Сервер nginr

`nginr` читает конфиг в синтаксисе nginx и обслуживает HTTP/1.1, HTTP/2 и HTTP/3, TLS, статику, обратный прокси, gRPC, кэш, поток TCP/UDP и почту. Открытый набор директив этапов 1–18 реализован, оптимизации итераций 1–8 выполнены; трассировка критичных операций TRACE-001 реализована, Plus не начат. Это не полное покрытие открытого nginx: открытые пробелы и приоритеты — в [docs/nginx-gap-plan.md](docs/nginx-gap-plan.md).

- Конфиг nginx: блоки `events`, `http`, `server`, `location`, `upstream`, `stream`, `mail`, `include`; неизвестная директива останавливает запуск.
- HTTP, TLS и ACME (HTTP-01): статика, gzip и диапазоны, доступ и лимиты, переменные и rewrite, правка тела, WebDAV, FLV/MP4, image filter, XSLT, GeoIP, OpenTelemetry.
- Прокси: HTTP/1.1, gRPC по HTTP/2 с пулом соединений, FastCGI, SCGI, uwsgi, memcached; кэш с горячим RAM-слоем и диском; stream TCP/UDP и почта.
- Наблюдаемость: access log по завершении тела для H1/H2/H3, OTel-спаны с длительностью до конца тела, встроенная трассировка TRACE-001 (иерархические спаны, W3C `traceparent`/`tracestate`/`baggage`, OTLP/HTTP JSON или protobuf либо OTLP/gRPC), opt-in метрики — периодический JSON в журнал (`NGINR_METRICS_INTERVAL_MS`) или HTTP `/metrics` и Prometheus `/metrics/prometheus` (`NGINR_METRICS_LISTEN`), 15 гистограмм длительностей и счётчики трассировки.

Последний прогон на Windows: **603 библиотечных теста, 16 тестов бинарника, 2 интеграционных теста auth_basic, 12 CLI-тестов и 9 compat-тестов** (1 doc-тест ignored), Python-тестов стенда — **79**, release-tools — **16** OK, fmt и clippy чистые. Финальный release-образ — `nginr-bench:iter29`. Ключевые результаты: полный прогон iter13 — все13 сценариев валидны, nginr без ошибок; gRPC/HTTP/reply/pooled proxy быстрее nginx, стабильно быстрее nginx только stream (~4%) и mail (~2%) на Python-клиенте; длинная статика после vectored write — plain около94%, TLS H1 около96%, HTTP/2 около106% исторического nginx. Условия и ограничения — в [журнале оптимизаций](docs/optimization-log.md), пробелы nginx — в [gap-плане](docs/nginx-gap-plan.md), проверки зависимостей и кода — в [отчёте о безопасности](docs/security-report.md).

Ссылки: [руководство](docs/user.md), [архитектура](docs/architecture.md), [текущее состояние и правила](docs/context.md), [план](plan.md), [операционная доска backlog](docs/completion-board.md), [пробелы открытого nginx](docs/nginx-gap-plan.md), [TLS ADR](docs/nginx-tls-compat-plan.md), [сборка пакетов](packaging/README.md), [участие в разработке](CONTRIBUTING.md), [безопасность](SECURITY.md).

### Командная строка и man-страницы

`nginr [--] config` запускает сервер; `--` завершает опции, поэтому путь конфига может начинаться с `-`. `-h`/`--help` печатает справку, `-V`/`--version` — `nginr <версия>` и, если compile/runtime `NGINR_BUILD_COMMIT` — валидная строка из 7–64 hex, `(commit <hash>)`; иначе commit опускается. `-t`/`--test config` только загружает конфигурацию: без runtime, tracing, metrics и сокетов, bind не проверяется (настроенные файлы журналов могут открыться/создаться). Коды возврата: 0 — успех, 1 — ошибка конфигурации/запуска, 2 — ошибка аргументов (включая отсутствие аргументов); ошибки печатаются в stderr. `--print-default-config` выводит в stdout минимальный комментированный конфиг, файлы не создаёт. Man-страницы: [nginr(8)](docs/man/nginr.8), [nginr(5)](docs/man/nginr.5).

### Трассировка

Встроенная трассировка TRACE-001 выключена по умолчанию. Включает её `NGINR_TRACE_SAMPLE_PERCENT` от 1 до 100; `0` полностью выключает сбор, включая tail. Остальные ручки: `NGINR_TRACE_SLOW_MS` (1000), `NGINR_TRACE_MAX_SPANS_PER_TRACE` (64, включая root), `NGINR_TRACE_QUEUE_CAPACITY` (1024), `NGINR_TRACE_TIMEOUT_MS` (2000), `NGINR_TRACE_BATCH_SPANS` (64, clamp 1…256), `NGINR_TRACE_BATCH_INTERVAL_MS` (100 мс, clamp 10…60000), `NGINR_TRACE_SERVICE_NAME` (`nginr`), `NGINR_TRACE_PROTOCOL` (`json` по умолчанию, `protobuf` или `grpc`), `NGINR_TRACE_TAIL` (`errors` по умолчанию или `off`). `NGINR_TRACE_ENDPOINT` — адрес коллектора: для OTLP/HTTP `http://` или `https://` (без пути `/v1/traces`), для `grpc` — host/port (`http://127.0.0.1:4317` или `https://…`, путь игнорируется). Без endpoint сеть не используется, последние 64 батча остаются во внутреннем буфере. Переменные читаются один раз при старте; некорректное значение любой переменной (включая пустую/нечисловую batch-ручку) пишет ERROR в target `trace` и оставляет трассировку выключенной; числовые значения вне диапазона ограничиваются границей. В `trace::stats()`/JSON добавлены `queued_traces`, `queued_spans`, `queue_high_water`, `queued_spans_high_water`, `batches`, `batches_size`, `batches_interval`, `batches_shutdown`, `batch_spans_total`, `max_batch_spans`, `batch_spans_last`; в Prometheus — `nginr_trace_queue_depth`, `nginr_trace_queue_spans`, `nginr_trace_queue_high_water`, `nginr_trace_queue_spans_high_water`, `nginr_trace_max_batch_spans`, `nginr_trace_batch_spans_last`, `nginr_trace_batches_total`, `nginr_trace_batch_spans_total`, `nginr_trace_batch_flushes_total{reason="size|interval|shutdown"}`; старые поля сохранены.

`json` отправляет OTLP/HTTP JSON (`application/json`), `protobuf` — OTLP/HTTP protobuf (`application/x-protobuf`), `grpc` — OTLP/gRPC поверх HTTP/2 (protobuf, gRPC-фрейминг 5 байт, для TLS ALPN `h2`, успех только HTTP 200 и `grpc-status: 0`, по одному соединению на POST). Очередь, батчи, таймаут и shutdown общие. `NGINR_TRACE_TAIL=errors` сохраняет tail-трейсы с ошибкой/обрывом/таймаутом, длительностью ≥ `NGINR_TRACE_SLOW_MS` или 5xx корня; `off` — только head-sampling (unsampled root сохраняет валидные `trace_id`/`span_id` в access log и `traceparent`, но дочерние спаны не пишутся и tail не экспортируется). `off` доступен для latency-sensitive, но теряет error-tail; на чистом gRPC 1% выигрыш над `errors` статистически не доказан, поэтому default остаётся `errors`. Входящие W3C `tracestate`/`baggage` валидируются, нормализуются и передаются при recording в proxy/gRPC вместе с `traceparent`; невалидные заголовки игнорируются целиком, лимиты: `tracestate` 512 байт/32 участника, `baggage` 4096 байт/180 участников. Vendor-merge и декодирование baggage не выполняются. Подробности, список спанов и ограничения — в [docs/tracing-task.md](docs/tracing-task.md).

Пример для PowerShell:

```powershell
$env:NGINR_TRACE_SAMPLE_PERCENT = "10"
$env:NGINR_TRACE_ENDPOINT = "http://127.0.0.1:4318/v1/traces"
$env:NGINR_TRACE_SERVICE_NAME = "nginr"
# $env:NGINR_TRACE_PROTOCOL = "protobuf"   # json (по умолчанию) | protobuf | grpc
# $env:NGINR_TRACE_TAIL = "off"            # по умолчанию errors
cargo run --release -- config.example.conf
```

### Метрики

Периодический снимок в журнал (`target: metrics`) включается `NGINR_METRICS_INTERVAL_MS` (1000…600000 мс; по умолчанию выключен). Независимо от него можно поднять HTTP-эндпоинт метрик: `NGINR_METRICS_LISTEN` (адрес `SocketAddr`, по умолчанию отсутствует — выключен) и опциональный bearer `NGINR_METRICS_TOKEN` (1…4096 видимых ASCII без пробелов). Без токена эндпоинт разрешён только на loopback; не-loopback без токена, невалидный адрес/токен или ошибка bind пишут ERROR и отключают эндпоинт, основной сервер продолжает работать.

`GET /healthz` — публичный 200 `ok`; `GET /metrics` — 200 `application/json`, `Cache-Control: no-store` и полный снимок при корректном `Authorization: Bearer`. `GET /metrics/prometheus` с той же авторизацией отдаёт Prometheus text exposition 0.0.4 (`Content-Type: text/plain; version=0.0.4; charset=utf-8`, `Cache-Control: no-store`): `HELP`/`TYPE`, префикс `nginr_`, все счётчики HTTP/cache/gRPC/proxy/trace и 15 гистограмм с `_bucket`/`_sum`/`_count` и приближёнными p50/p95/p99; метки — `cache_zone`, индексы `pool`/`proxy`. JSON `/metrics` не изменился. Без или с неверным Bearer — 401 и `WWW-Authenticate: Bearer`; HEAD отдаёт те же заголовки без тела; прочие пути — 404, методы кроме GET/HEAD — 405 с `Allow: GET, HEAD`. Эндпоинт — plain HTTP/1.1 без TLS и keep-alive, одно соединение = один запрос (`Connection: close`), лимит заголовков 8 КиБ (431), таймаут чтения/записи 5 с (408), не более 64 одновременных соединений. Для не-loopback bearer и метрики идут открытым HTTP — используйте доверенный контур или TLS-прокси.

Снимок содержит `http`, `caches`, `grpc_pools`, `proxy_upstreams`, `histograms` и `trace` (счётчики трассировки: `enabled`, `enqueued_traces`, `exported_traces`, `dropped_traces`, `failed_exports`, `dropped_spans`, `exported_spans`). Гистограммы всегда включены: 15 глобальных гистограмм с фиксированными корзинами 1…60000 мс и +Inf — HTTP (общая и по классам), proxy/gRPC connect/headers/body, cache lookup/store; формат, средние и приближённые перцентили — в [руководстве](docs/user.md#эксплуатационные-метрики).

Готовые примеры Prometheus и алертов — [configs/monitoring/README.md](configs/monitoring/README.md): scrape `/metrics/prometheus` с Bearer, `prometheus.yml`, 6 алертов (дропы/ошибки экспорта трасс, доля 5xx, p95, goodput, недоступная цель) и примеры PromQL/Grafana. `promtool` в этой среде не установлен; YAML и Python-smoke проверены.

### MIME-типы и compatibility hints

`types { MIME ext [ext ...]; ... }` и `default_type MIME;` работают в `http`, `server` и `location`; `include mime.types;` допускается на уровне `http` и внутри `types` (файл может содержать блок `types { ... }` или голые строки). Синтаксис строгий: точка перед расширением, допустимые символы и MIME, наличие расширения и правильный контекст проверяются при запуске. Встроенная таблица MIME (`html`, `htm`, `css`, `js`, `txt`, `json`, `svg`, `png`, `jpg`, `jpeg`, `gif`, `xml`, `xsl`, `webp`) остаётся базой. `default_type` наследуется; без него для неизвестного расширения или файла без расширения используется встроенный fallback `application/octet-stream`, а не nginx-овский `text/plain`. Свои `types` **аддитивны** поверх унаследованных: новые расширения добавляются, совпавшие переопределяются, несколько блоков накапливаются, последняя запись побеждает, пустой `types {}` ничего не меняет. Это сознательное отличие от nginx, где локальный `types` заменяет inherited-таблицу. Расширение сравнивается без учёта регистра, берётся последнее расширение. Тип применяется к статике, диапазонам, `gzip_static` (тип исходника) и `xslt_types`; он не меняет `Content-Type` прокси, результат `image_filter`/XSLT, `stub_status`/autoindex. Stock-сценарий `include mime.types;` со `.html`/`.css`/`.js`/`.json`/`.woff2`/пользовательским расширением проверен для 200/HEAD/206/gzip_static.

Узкий compatibility-профиль P0-04 принимает ровно 12 no-op performance hints: `sendfile`, `sendfile_max_chunk`, `tcp_nopush`, `tcp_nodelay`, `gzip_buffers`, `proxy_buffer_size`, `proxy_buffers`, `proxy_busy_buffers_size`, `types_hash_max_size`, `types_hash_bucket_size` (в `http`/`server`/`location`) и `server_names_hash_max_size`, `server_names_hash_bucket_size` (только `http`). Значения и контекст проверяются строго (on|off, размеры k/m/g, число и размер буферов, u32); ошибка — остановка запуска. Каждое имя один раз добавляет WARN в target `compat`: «директива X принята как compatibility hint и не меняет поведение (no-op)». Это только совместимость для stock-конфигов: `sendfile` и буферы не реализованы, работают vectored write и потоковые пути. Остальные имена fail-closed: `proxy_buffering`, `aio`, `directio`, `http2_push`, `output_buffers`, `gunzip_buffers`, `proxy_request_buffering`, `proxy_temp_file_write_size`, `proxy_max_temp_file_size`, `client_body_buffer_size`, `ssl_session_cache` и stream/events/mail-варианты по-прежнему не принимаются; `access_log`/`error_log`/`log_format` теперь реализованы в P0-03 (см. ниже).

### Переменные и журналы nginx

**P0-02, переменные.** В шаблонах и журналах доступны request-time переменные `$remote_port`, `$server_addr`, `$server_port`, `$content_type`, `$https` (`on` для TLS, иначе пусто), `$is_args`, `$request_id` (16 hex), `$request`, `$time_local`, `$remote_user`, `$cookie_<name>` (имя без учёта регистра, первое совпадение), `$sent_http_<name>` (`_` → `-`, несколько заголовков через `, `). Response/log-phase переменные `$status`, `$request_time` (3 знака после точки), `$request_length` (приближение: строка запроса + заголовки + объявленный Content-Length + CRLF, без chunked/H2/H3 frames), `$body_bytes_sent`, `$bytes_sent` (фактическое тело + оценка сериализованных заголовков ответа) становятся доступны после `polish`/`apply_connection`, а финальные значения берутся в `AccessBody::finish` для H1/H2/H3 при complete/abort/error. Динамические response-переменные пусты до формирования ответа. `$upstream_*` не реализованы: в `log_format` это ошибка, placeholder не принимается. Переменные из `set` в `log_format` не принимаются (кроме `map`/`geo`/`split_clients`, которые пересчитываются).

**P0-03, журналы.** `log_format name [escape=default|json|none] string...` (только http; встроенный `combined`; forward references разрешены; неизвестный `$var` и дубли имён — ошибка конфига). `access_log path [format]|off` работает в http/server/location: свои директивы заменяют унаследованные, поддерживается несколько sink-ов; файлы создаются и дописываются при старте, родительские каталоги не создаются, дефолтный лог не создаётся. Строка пишется в `AccessBody::finish` после тела H1/H2/H3 (complete/abort); внутренний `tracing` target `access` остаётся всегда, даже при `access_log off`. `error_log path|stderr|off [level]` работает в main/http/server/location, уровни `debug…emerg`, наследование; runtime tracing-layer дублирует события не ниже уровня в nginx-подобном формате, кроме target `access`, и видит task-local server/location (spawned-задачи могут контекст не видеть). По умолчанию `combined` не содержит `Authorization`/`Cookie`. Не поддерживаются и отвергаются `buffer`, `gzip`, `flush`, `if`, `syslog` и USR1-reopen.

### expires и gunzip

`expires off|epoch|max|time|modified time|@time` работает в http/server/location с наследованием; единицы `y/M/w/d/h/m/s`, составные значения и `+/-`. `modified` считается от `Last-Modified`, а без него — от текущего времени (fallback как в nginx 1.28). Политика применяется к статусам 200, 201, 204, 206, 301, 302, 303, 304, 307, 308; заменяет все upstream `Expires`/`Cache-Control`, после чего `add_header` добавляет свои. `epoch`/`max`/`no-cache` дают nginx-совместимые значения. Неверные значения, `@modified`, дубли — ошибка; `$`-переменные в `expires` не поддерживаются. Ограничение: `@time` считается по локальной TZ, DST не моделируется.

`gunzip on|off` (по умолчанию `off`; http/server/location, наследование) разжимает только при `gunzip on`, ровно одном `Content-Encoding: gzip` (без учёта регистра) и клиенте, который **не** проходит gzip-ok по `Accept-Encoding`/`gzip_http_version`/`gzip_proxied`/`gzip_disable`; gzip-ok клиент получает исходное сжатое тело. `MultiGzDecoder`; конкатенированные, streaming- и chunked-тела буферизуются. При успехе удаляются `Content-Encoding`, `Accept-Ranges`, `Transfer-Encoding`, `Content-Length` пересчитывается, ETag ослабляется до `W/`, `Content-Type`/`Last-Modified`/`Content-MD5` сохраняются, `gzip_vary` добавляет `Vary`. HEAD/204/304 снимают CE/CL/Accept-Ranges и ослабляют ETag. Malformed/truncated/trailing garbage/empty/body error/лимит → fail-closed 500 без stale-заголовков. Лимит распаковки — `client_max_body_size`, входной — `max_body + 0,1% + 64 КиБ`. Ограничения: не потоковый (память до `client_max_body_size`), частичный gzip Range 206 → 500, `Content-Range` не пересчитывается, HEAD не вычисляет распакованную длину. Порядок `polish`: `expires` → `add_header` → `gunzip` → `edit_body` → `maybe_gzip`.

### Серверный TLS-профиль (P0-05)

P0-05 реализован для поддержанных директив; `ssl_*` наследуются http → server с переопределением, дубли и конфликт эффективной политики на одном `listen` отвергаются, предупреждения объединяются. `ssl_verify_client on|off|optional`: `optional` = `allow_unauthenticated` (без сертификата можно; предъявленный невалидный/чужой/истёкший/отозванный — отказ); `optional_no_ca` reject. Один общий TCP/QUIC `WebPkiClientVerifier`. `ssl_trusted_certificate` объединяет корни с `ssl_client_certificate`; `ssl_crl` — PEM-список или один DER ≤1 МиБ, `with_crls` + `enforce_revocation_expiration` (unknown reject). `ssl_ciphers` — только двоеточийный список шести точных OpenSSL-имён TLS 1.2 (ECDHE-ECDSA/RSA × AES128-GCM/AES256-GCM/CHACHA20-POLY1305), порядок задаёт порядок ring suites; TLS 1.3 — фиксированные три; три Mozilla DHE-имени — SHIM+WARN, только если остаётся поддерживаемый suite. `ssl_prefer_server_ciphers on|off` default off → `ignore_client_order` (rustls применяет и к TLS 1.3). `ssl_ecdh_curve auto|X25519|prime256v1|P-256|secp384r1` (алиасы; default порядок rustls); `ssl_session_cache off|none|builtin[:N]|shared:name:size` — настоящий TTL `StoresServerSessions`, shared с байтовым бюджетом и fingerprint политики (certs/roots/CRL/verify/ALPN), ACME изолирован; `ssl_session_timeout 1s..30d`; `ssl_session_tickets on|off` — настоящий ring Ticketer/disable.

REJECT: `optional_no_ca`, `ssl_dhparam`, `ssl_verify_depth`, `ssl_session_ticket_key`, `ssl_stapling`/`verify`/`ssl_ocsp`/`ssl_ocsp_cache`/`ssl_ocsp_responder`, `ssl_conf_command`, `ssl_password_file`, отсутствие roots для on/optional, `client_ca`/trusted/crl без verify, invalid CRL, unknown. Ограничения: TLS 1.3 suites не конфигурируются; нет DHE/CBC/RC4/3DES/RSA-kx/OpenSSL-выражений; нет OCSP/сетевого обновления CRL (restart-only); нет ticket key/межпроцессного shared session/OpenSSL stateless lifetime; нет `$ssl_client_*`/495/496; prefer действует и на TLS 1.3; отсутствующие директивы = defaults rustls, не nginx. ADR — [docs/nginx-tls-compat-plan.md](docs/nginx-tls-compat-plan.md).

### HTTPS к upstream (P0-06) и TLS ADR

`proxy_pass https://...` работает для direct и `upstream`-группы. Логический `tls_host`/`$proxy_host` сохраняется до преобразования в `SocketAddr`: у direct порт по умолчанию 443, у группы TLS-имя и Host по умолчанию — имя группы. Директивы действуют в http/server/location с наследованием: `proxy_ssl_server_name on|off` (default off); `proxy_ssl_name` — литеральное DNS-имя или IP (default логический host/группа; без переменных и wildcard; невалидное для rustls имя — ошибка конфига с подсказкой задать `proxy_ssl_name`); `proxy_ssl_verify on|off` — **default on**, безопасное отличие от nginx `off`, при `off` — warning в `Config.warnings`/main target `compat`; `proxy_ssl_trusted_certificate` — PEM-корни (файл ≤1 МиБ); если директива не задана — системные webpki-roots; `proxy_ssl_protocols TLSv1.2|TLSv1.3` — default оба, ниже 1.2 отклоняется; `proxy_ssl_certificate` и `proxy_ssl_certificate_key` — строгая пара для mTLS; `proxy_ssl_session_reuse on|off` — default on, управляет только TLS resumption (HTTP keepalive независим). Явно отклоняются `proxy_ssl_verify_depth`, `proxy_ssl_ciphers`, `proxy_ssl_crl`, `proxy_ssl_password_file`, `proxy_ssl_conf_command`, `proxy_ssl_certificate_cache`, `proxy_ssl_key_log`.

ALPN только `http/1.1`; ошибка TLS/проверки → 502 (существующие retry-правила), timeout → 504, plaintext fallback нет. Ключ пула — addr+secure+profile_id+server_name+verify+mtls; одинаковый TLS-профиль в разных location не разделяет пул/resumption, обычный HTTP не затронут. Host/`$proxy_host` — логический `proxy.host_label`, а не выбранный `SocketAddr`. +17 тестов с реальными локальными TLS-серверами (trusted CA/verify off/SNI/mTLS/TLS1.2/1.3/h2-only/таймаут/пул/resumption/plain Host). Ограничения: нет DNS-resolver (IP/localhost/upstream), только HTTP/1.1 upstream, нет CRL/OCSP. P0-05 реализован для поддержанных директив (см. выше); ADR и матрица — [docs/nginx-tls-compat-plan.md](docs/nginx-tls-compat-plan.md). P1 `proxy_redirect`/cache-lock/resolver — backlog.

### secure_link

`secure_link` и `secure_link_md5` работают в http/server/location с наследованием и override; взаимоисключаемы с legacy `secure_link_secret` в одном контексте (дочерний override допустим). Дубли, пустые значения, неизвестные `$var` и литеральные константы в выражении — ошибка. Runtime: `secure_link` разворачивает выражение (например `$arg_md5,$arg_expires`), делит по первой запятой, проверяет base64url MD5 (padding `=` допустим) и необязательный decimal expiry; `$secure_link` = `""` invalid/missing/malformed, `"0"` expired, `"1"` valid; `$secure_link_expires` хранит исходный expiry даже при плохом хэше, если expiry распарсился; без запятой — валидно без срока. `secure_link_md5` разворачивает request-переменные и `$secure_link_expires`, MD5 сравнивается constant-time. Новые builtins доступны в `if`/`return`/`set`/`add_header`/`access_log`; server-level policy через injected script, `parse_cond` принимает пустой операнд. Сам `secure_link` не запрещает запрос: `if ($secure_link = "") { return 403; }` и `if ($secure_link = "0") { return 410; }` проверены вместе с 200. Секрет не пишется в журнал/трассы. Legacy `secure_link_secret` сохранён.

### fastcgi_index и fastcgi_split_path_info

`fastcgi_index name` и `fastcgi_split_path_info regex` работают в http/server/location с наследованием и override; дубли и невалидные значения — ошибка. `fastcgi_index` — непустой литерал без `/`, `\`, `$` и control-символов; regex компилируется существующим механизмом vars и обязан иметь ровно 2 capture groups. Нет match — script остаётся исходным URI, path пуст, автоматического 404 нет; match идёт по `req.uri`, затем index дописывается, если script заканчивается `/` (порядок nginx). Новые builtins `$fastcgi_script_name`, `$fastcgi_path_info` доступны в FastCGI default/custom params, location rewrite/set/return/add_header/access_log (server-level rewrite — ограничение). Default-параметры FastCGI: `REQUEST_METHOD`, `SCRIPT_NAME`, `SCRIPT_FILENAME=root+script`, `PATH_INFO`, `REQUEST_URI`, `DOCUMENT_ROOT`, `QUERY_STRING`, `CONTENT_LENGTH`; `fastcgi_param` переопределяет defaults; `root` разрешён вместе с `fastcgi_pass`, а `alias`/`index`/`try_files`/`error_page` с app по-прежнему отвергаются; `$document_root` остаётся недоступным. Реальные FastCGI mock-тесты: `/` → `/index.php`, `/app.php/extra?x=1` → script/path/extra query, no match, custom params.

### FastCGI keepalive (FCGI-01)

`fastcgi_keep_conn on|off` (default off) — http/server/location с наследованием/override; дубли — ошибка; только семейство FastCGI. Пул только если `fastcgi_keep_conn on` и `fastcgi_pass` идёт в `upstream` с `keepalive N>0`; direct, off или upstream без keepalive закрывают соединение. Новый `src/apps/pool.rs` и `Group.fcgi_pool`: ключ kind Fastcgi + peer addr, разные upstream-группы изолированы; FIFO/LRU максимум N; в `upstream` добавлен `keepalive_timeout` (default 60s, `0` — бесконечно), ленивое удаление по expiry, `Drop` группы закрывает idle. Соединение возвращается в пул только после валидного полного `FCGI_END_REQUEST` (version1, id1, body8, protocolStatus COMPLETE) и валидного CGI-заголовка; ошибки/timeout/partial/bad-head/leftover/EOF не пулятся, STDERR вычитывается, stdout полностью буферизуется до этого. EOF до `END` теперь protocol error 502, а не тихий частичный успех. В `BEGIN_REQUEST` выставляется `FCGI_KEEP_CONN` при on. Stale idle: EOF/лишние байты отбрасываются; при ошибке до первого байта ответа — один прозрачный retry к тому же peer даже для POST (stale keepalive); span `release_connection` различает pooled/closed. Ограничения: `keepalive_timeout` принимается во всех upstream-блоках, но исполняет его только FastCGI (HTTP-пул — UPSTREAM-01); нет `keepalive_time`/`keepalive_requests`/unix/TLS FastCGI/пулов других приложений; stdout по-прежнему буферизуется до `MAX_REPLY`; несовпадение CGI `Content-Length` не проверяется; фоновых таймеров нет. +13 тестов.

### Переписывание заголовков upstream (PROXY-01)

`proxy_redirect default|off|redirect replacement` работает в http/server/location: несколько правил проверяются по первому совпадению; собственные правила контекста заменяют унаследованные, `off` наследуется. `default` выводится из `proxy_pass` (для upstream-группы — логическое имя), `redirect replacement` принимает текст или regex `~`/`~*`; `$1..$9` в replacement не поддерживаются (ошибка конфига). В pattern/replacement допустимы `$host`, `$scheme`, `$server_port`, `$request_uri`. Переписываются `Location` и `Refresh` при любом статусе, до кэша; relative/unmatched остаются как есть.

`proxy_cookie_domain`/`proxy_cookie_path` — `off|literal|regex`: domain сравнивается без учёта регистра, path — префикс или regex целиком; они переписывают `Domain=`/`Path=` в `Set-Cookie`, сохраняя quotes/атрибуты/порядок, первое совпадение, свои правила заменяют inherited, `off` наследуется. `proxy_cookie_flags` — cookie name/regex + `secure|httponly|nosecure|nohttponly|samesite=strict|lax|none|nosamesite`; неизвестный флаг — ошибка конфига. Переписывание идёт до кэша (кэш хранит уже переписанное). Ограничения: regex replacement captures не поддерживаются (ошибка), map/geo/split_clients vars в этом контексте пусты, `$request_length`=0; литералы валидируются строго; значения Set-Cookie не логируются. +12 тестов (parser, local upstream, H2c).

### limit_except и internal

`limit_except` — только `location`. Методы: `GET`, `HEAD`, `POST`, `PUT`, `DELETE`, `MKCOL`, `COPY`, `MOVE`, `OPTIONS`, `PROPFIND`, `PROPPATCH`, `LOCK`, `UNLOCK`, `PATCH` (без учёта регистра); `GET` включает `HEAD`, а один `HEAD` не освобождает HEAD от ограничения. `all`, `TRACE` и пустой список отвергаются; пустой блок допустим, повтор директивы — ошибка. Внутри допустимы только `allow`/`deny`/`auth_basic`/`auth_basic_user_file`: свои `allow`/`deny` полностью заменяют внешние (отсутствие — наследуют внешние), `auth_basic` и `auth_basic_user_file` сливаются независимо; `satisfy`/`auth_request`/лимиты наследуются; прочие директивы отвергаются. Перечисленные методы получают внешнюю политику, остальные — вложенную. `limit_except` применяется в исходной location, после последнего `rewrite` и в `auth_request`-подзапросе.

`internal;` — только `location`, без аргументов; дубль — ошибка; не наследуется. Внешний запрос, выбравший internal-location, получает 404 до доступа независимо от метода/query/percent/headers. Маркер `Req.internal_request` ставится только совпавшим rewrite URI с `last`/`break` (включая server/if) и сохраняется на весь запрос; внутренние цепочки internal→internal, `auth_request` в internal и mirror напрямую работают. Заголовками это не подделать. `error_page`/`try_files` URI не являются location-редиректами — прежний предел сохранён. Покрыто +12 тестами H1/H2/H3.

### auth_basic: {SHA}, {SSHA}, $apr1$, bcrypt

`auth_basic_user_file` понимает `{SHA}`, `{SSHA}` (LDAP `SHA1(password+salt)+salt`, salt 1…64), `$apr1$` (Apache MD5 crypt, 1000 раундов, собственный base64) и bcrypt `$2a$`/`$2b$`/`$2y$` — полный pure-Rust Blowfish без crates bcrypt и unsafe. Для bcrypt `cost` 4…16, пароль ≤72 байт (73 отвергается); для SHA/APR1/SSHA пароль ≤1024 байт, хэш ≤512, строка файла ≤4096. Сравнение constant-time (`subtle`, md5 уже был в дереве), ошибки/Debug не показывают секреты. `{PLAIN}`/plain отвергаются. Тесты: +14 unit access (26) и +2 интеграционных `auth_basic`.

### auth_request_set (AUTH-01)

`auth_request_set $name value` — http/server/location. Свой список полностью заменяет унаследованный, иначе список наследуется; порядок сохраняется. Проверяются имя `$name`, неизвестные переменные, столкновения с builtin/reserved и повтор map — ошибка. Повтор `auth_request_set` и пересечение с `set` разрешены: побеждает более позднее выполнение.

Значения вычисляются после auth-подзапроса и **до** маппинга статуса — для 2xx, 401, 403 и остальных. Представление подзапроса включает уже назначенные переменные и request/response-поля; последовательные set видят предыдущие; доступны `$upstream_http_*`, `$upstream_status`, обычные request-переменные, `$status` и `$sent_http_*` подзапроса. На итоговом 401 копируется `WWW-Authenticate` из ответа подзапроса; на 403 заголовки не форвардятся, но значения доступны через set. `$upstream_http_*`/`$upstream_status` не являются глобальными builtins. Значения работают в `add_header` (включая `always` на 401/403) и `access_log`/`log_format` через `LogSnapshot.auth_vars`. `rewrite`/`return` выполняются до доступа, поэтому `auth_request_set` там пуст (как в nginx), а ранний return не запускает auth-подзапрос и лимиты. `Debug` для `AuthSet` скрывает значение; в trace/error log значения по умолчанию не пишутся. Ограничения: `proxy_set_header` после auth ещё не подключён (proxy headers строятся без auth state); `$upstream_http_*` читает уже возвращённые proxy-заголовки, поэтому скрытые `proxy_hide_header` не видны; прочие `$upstream_*` не расширены.

### Кэш прокси: bypass/no_cache, методы и HEAD

`proxy_cache_bypass` и `proxy_no_cache` принимают шаблоны с переменными (multi-arg накапливаются на уровне; первый собственный список заменяет inherited; неизвестная переменная — ошибка, `$proxy_host` разрешён). Условия вычисляются один раз request-time после rewrite и до proxy; истина — непустое значение, отличное от `"0"`; работают и для mirror. `bypass` пропускает чтение кэша со статусом `BYPASS`, но ответ сохраняется, если не сработал `no_cache`; `no_cache` только запрещает запись, уже имеющийся HIT может отдать. Доступны request-time переменные, response-переменные пусты.

`proxy_cache_min_uses` (u64, default 1) — per zone+key счётчик по SHA256-хэшу в cache mutex, ограниченный LRU, capacity `clamp(declared/128,64,65536)`. Инкремент — на lookups, дошедших до cache (miss/hit/stale,no_cache тоже); запись сохраняется при `uses>=N` или наличии stale; после store счётчик очищается; bypass пропускает счётчик/save сразу. `proxy_cache_methods` теперь реально учитывается: GET/HEAD всегда, POST только opt-in из списка; уровень заменяет родительский. `proxy_cache_convert_head` default on: HEAD к upstream становится GET, хранится как GET, клиент получает пустое тело, body вычитывается и сохраняется; fresh HEAD-hit пуст; off оставляет HEAD и не кэширует его (отличие от nginx; ключ может включать `$request_method`).

`$upstream_cache_status` — новый builtin: `MISS`/`HIT`/`BYPASS`/`EXPIRED`/`STALE`, пусто без zone/метода/ключа; доступен в access_log/log_format и в deferred `add_header` после proxy. Ограничение `$upstream_*` теперь частичное: остальные `$upstream_*` не реализованы.

### proxy_cache_lock

`proxy_cache_lock on|off` (default off), `proxy_cache_lock_timeout` (default 5s), `proxy_cache_lock_age` (default 5s) работают в http/server/location с наследованием/override; дубли — ошибка. Время: `0`, `ms`/`s`/`m`/`h`/`d`/`w`/`M`/`y`, потолок 365d (`2y` — ошибка). Директивы разрешены без `proxy_cache`. Lock берётся только на холодном miss и только запросом, которому можно заполнять кэш (`min_uses` достигнут); bypass сразу пропускает чтение/lock/save; no_cache не пропускает чтение/lock, но не сохраняет и отпускает lock на заголовках; существующий stale/expired — без lock (для CACHE-03).

Ожидающий ждёт появления записи (`HIT`) или `lock_timeout`, отсчитываемый от начала ожидания; при истёкшем timeout и живом holder идёт в upstream без сохранения (`MISS`). `0` ведёт себя как nginx: свободный lock сдаётся, занятый — без сохранения. После `lock_age` живого владельца можно перехватить заполнение. Lock — RAII до заголовков upstream; если запись продолжает тело, владение переносится в body-store до завершения записи/stream, освобождается при ошибке/отмене/обрыве клиента/некэшируемом ответе. StoreTicket будит ожидающих, когда запись появилась. Осторожно: при потоковом теле медленный клиент держит lock дольше, чем nginx с буферизацией.

### proxy_cache_revalidate, background_update и use_stale

`proxy_cache_revalidate on|off`, `proxy_cache_background_update on|off` (оба default off) и `proxy_cache_use_stale` с термами `error`, `timeout`, `invalid_header`, `updating`, `http_500`, `http_502`, `http_503`, `http_504`, `http_403`, `http_404`, `http_429`, `off` — http/server/location. Свои `use_stale`-термы заменяют inherited, несколько на одном уровне накапливаются; `off` доминирует и очищает список (даже с другими термами); неизвестный терм — ошибка.

Revalidate: stale-запрос к upstream несёт валидаторы `ETag` → `If-None-Match` и `Last-Modified` → `If-Modified-Since`; пока используется кэш, клиентские conditional/range заголовки к upstream не идут. `304` сливает заголовки, обновляет TTL, сохраняет тело и исходный `200`, статус `REVALIDATED`; `200` заменяет запись, статус `EXPIRED`; без валидаторов запрос безусловный; HEAD при `convert_head on` после revalidate `304` получает пустой `200`.

Background: только если `use_stale` содержит `updating`, иначе синхронно; статус `UPDATING`. Отделённая tokio-задача владеет клонами `Proxy`/`Ctx`/RAII-слота, обрыв клиента её не отменяет. Только GET/HEAD (`convert_head on`), POST с stale — синхронное ограничение. Single-flight refresh по SHA256-ключу: лимит 32 на зону и общий `AtomicUsize` 32, при заполнении очереди нет. Задача вычитывает тело/StoreBody и коммитит; ошибка/некэшируемость оставляет stale и слот для повтора; `no_cache` запрещает save включая `304`; background не берёт cache lock (stale lock-free). `use_stale error/timeout/invalid_header` (malformed response) и `http_*` дают stale-тело `200` со статусом `STALE`; несработавший терм идёт обычным путём; `off` отключает. `$upstream_cache_status` теперь также `STALE`, `UPDATING`, `REVALIDATED` (доступны в существующих extension-заголовках и access_log). Ограничения: POST background не поддерживается; `304`-revalidation материализует кэшированное тело в памяти (пик размера); refresh cap 32 на процесс; `Warning: 110` не выдаётся.

### DNS resolver: resolver, proxy_pass hostname и upstream hostname (DNS-01/02/03)

`resolver address... [valid=time] [ipv6=on|off] [ipv4=on|off]` — http/server/location; адреса и опции можно смешивать в одном списке: IPv4 `a[:p]`, IPv6 `[::1][:p]` или bare `::1`, порт по умолчанию 53; hostname в nameserver отвергается. Defaults: ipv6=true, ipv4=true, valid=None; `valid=0` отключает кэш; оба семейства off — ошибка. `resolver_timeout` default 30s, отдельно наследуется/переопределяется, допустим >0…365d, дубли — ошибка. `status_zone` явно отвергается. `resolver` целиком заменяет inherited, timeout наследуется отдельно; дети с одинаковым effective resolver делят Arc-кэш. Директива только http/server/location — не upstream/stream/mail; без resolver поведение прежнее.

DNS-02/03: `proxy_pass http://host[:port][/uri]` без `$` принимает hostname. Без resolver имя разрешается при старте через ОС (все A/AAAA, dedup, IPv4 первыми) в статический `HostTarget`; ошибка — `ConfigError`; localhost/IP идут старым `Addr` путём. С resolver ОС при load не участвует: каждый запрос асинхронно резолвит через `src/dns/` с TTL/negative cache/single-flight. DNS `Timeout` → 504; NXDOMAIN/NODATA/SERVFAIL/format/transport → 502; resolver timeout ограничен. RR-курсор на запрос сдвигает стартовый адрес; connect timeout/reset ротирует оставшиеся адреса по существующей политике `*_next_upstream` (GET/HEAD/OPTIONS по умолчанию). `upstream server hostname[:port]` всегда разрешается ОС при старте во все A/AAAA отдельными `Peer` с сохранением weight/fail_timeout/backup/route; localhost/IP без изменений. TLS logical `tls_host` остаётся hostname, пул учитывает addr. Hostname не пулится HTTP keepalive. Ошибка стека DNS-future устранена boxing: `drive_inner` вырос 7.8→15.1 КБ, полный default stack зелёный. +14 тестов (6 parser, 7 proxy fake DNS TTL1 change/RR/dead addr fallback/slow DNS does not block IP/NXDOMAIN/upstream all OS addrs, +1 core ipv4=false).

Ядро `src/dns/{mod,wire,tests}.rs`: `ResolverConfig`/`Resolver::resolve(name)->Vec<IpAddr>`, errors `Timeout`/`NxDomain`/`NoData`/`ServFail`/`Rcode`/`Format`/`InvalidName`/`NoNameservers`/`CnameLimit`/`Io`; absolute timeout на A/AAAA, UDP→TCP failover и CNAME; connected UDP/ID-QR/TC-TCP framing; round-robin nameservers; `ipv6=false` skip AAAA, concurrent A/AAAA, dedup/sort; ASCII name rules, CNAME max8; TTL min results+CNAME, TTL0 no cache unless valid; negative min(SOA TTL,MINIMUM) default60 cap3600; valid overrides, valid0/capacity0 disable cache; bounded LRU/lazy expiry, tokio Mutex не через await; singleflight watch max64 else inline; compression pointer32/loop limits. **Ограничения:** upstream hostname не делает TTL dynamic re-resolution даже при resolver (всегда ОС при старте); `proxy_pass` с `$` не поддержан; CONNECT tunnel использует только startup addrs; hostname для gRPC/FastCGI/др. приложений не поддержан; `status_zone` reject; нет EDNS0/DNSSEC/SRV/search/persistent cache; это не полная nginx parity.

### COMPAT-01 и OCI D2 (частично)

`tests/compat` — COMPAT-01: 9 интеграционных тестов, inventory 183 строки/102 уникальных имени директив, 6 принятых шаблонов (static-mime, tls-https, reverse-proxy, fastcgi-php, stream-tcp, mail-submission), 12 отвергаемых cases с ожидаемой подстрокой ошибки, test-only rcgen PKI и `scripts/compat/run.ps1/.sh`. Принятые проходят load и `nginr --test` с кодом 0 и непустым stdout; отвергаемые — load Err и `--test` с exit 1, пустым stdout и ожидаемым stderr; дерево не меняется, порты/bind не открываются. Это только контракт приёма конфигурации, не runtime-parity и не все директивы; [README COMPAT-01](tests/compat/README.md).

OCI D2 — частично: [Dockerfile.release](Dockerfile.release) (multi-stage `rust:1.100.1-bookworm` → `debian:bookworm-slim` glibc2.36, CA, `/usr/sbin/nginr`, `/etc/nginr/nginr.conf` с `access_log off`/`error_log stderr info`, `/var/lib/nginr/www+cache`, UID10001, EXPOSE8080/8443 tcp/udp, SIGTERM, без default HEALTHCHECK, ARG VERSION/NGINR_BUILD_COMMIT), `packaging/oci/*`, `scripts/build-oci.ps1/.sh`. Реальный amd64 образ `nginr:release-d2` проверен: nonroot, `--test`/`--version` commit, нет cargo/python/curl, read-only rootfs+tmpfs+volume HTTP200/volume probe, SIGTERM exit0 ~0.4с, health/metrics с token/auth; compose config/up, buildx --check, локальный SPDX SBOM attest+SLSA provenance max. **D2 не принят:** pending arm64 real build/run, registry push/digest pin, cosign sign/verify, CI, TLS/H3, vulnerability scan, license; [README OCI](packaging/oci/README.md).

### Проверка релиза и подпись (D1/D2 partial)

Реальный systemd как PID 1 проверен в privileged Docker на Debian 12 и Fedora 45: после установки пакет `disabled`/`inactive` (автозапуска нет); ручной `enable`/`start` → active, процесс UID/GID 997 `nginr`, `CapAmb` = только `CAP_NET_BIND_SERVICE` (`0x400`) с bounding, `NoNewPrivs`, `ProtectSystem=strict`, `ReadWritePaths`; `ExecStartPre`/`--test` успешен, HTTP 200. `reload` даёт exit 3 (not applicable, `CanReload=no`), `restart` меняет PID, `stop`/`disable`/journal работают. После `sysctl` `ip_unprivileged_port_start=1024` systemd-запуск слушает порт 80 благодаря capability; прямой `runuser -u nginr` получает `PermissionDenied`. Repro: два чистых Linux-контейнера в одинаковом окружении дали идентичный ELF SHA-256 `7607e473…` (размер 29114008); учтены nm/rpm bug bytes; две сборки deb/rpm с `SOURCE_DATE_EPOCH` — идентичные SHA `c4e8c8…`/`08fcb…`; SBOM/checksum детерминированы, SHA бинарника внутри пакета совпадает. Caveat: сборки не hermetic/network-independent.

`scripts/sign-release.sh`/`.ps1` проверяют реальный GPG/RPM/cosign-blob e2e на временных ключах (Debian gpg verify good/bad, rpm signatures OK, cosign bundle verify); `cosign-image` — только dry-run. `packaging/ci/release.gitlab-ci.yml` — шаблон, не подключён к активному CI; реальных релизных ключей/подписей нет. **D1/D2 не приняты:** LICENSE/copyright legal, реальные ключи/публикация/arm64/digest/CI/distro matrix/repos и прочие pending из [packaging README](packaging/README.md).

## Каталог директив

Снято: 2026-12-12
Источник: [nginx.org/en/docs/dirindex.html](https://nginx.org/en/docs/dirindex.html) и страницы модулей, на которые указывает указатель.

Указатель на сайте смешивает открытый nginx и NGINX Plus. Издание стоит у каждой директивы.

## Файлы

| Файл | Что внутри |
|---|---|
| `modules.md` | основная функциональность и модули, без директив |
| `plan.md` | очередь внедрения на Rust: открытый набор, оптимизации, следующие задачи и Plus |
| `inventory.md` | все директивы: синтаксис, умолчание, контекст, издание, срез |
| `kept.md` | то, что осталось после первого среза |
| `dropped.md` | снятая память, процесс и чужие рантаймы |
| `directives.tsv` | то же, что указатель, таблицей |
| `variables.md` | переменные `$...`, это не опции |
| `raw/` | сохранённый HTML указателей и страниц модулей |
| `rebuild.py` | как это собрано, чтобы список можно было снять заново |
| `config.example.toml` | пример конфига сервера, слушает только localhost |
| `src/` | сервер `nginr`: конфиг, HTTP/1.1–3, TLS, прокси, кэш, поток, почта и наблюдаемость |

Записей директив: 1011. Остаётся: 812. Снято как память и буферы: 101. Снято как процесс и цикл событий: 24. Снято как чужой рантайм: 74.

Издание, как написано на странице модуля:

- NGINX Plus: 127
- директива только в NGINX Plus: 39
- исторический Plus, модуль заменён: 4
- открытый код: 784
- открытый код, в описании есть возможности Plus: 24
- открытый код, пакет есть и в Plus: 22
- открытый код, раньше только Plus: 7
- открытый код, раньше только Plus, часть ещё в Plus: 4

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
