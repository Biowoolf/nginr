# TRACE-001: трассировка критичных операций

**Статус:** реализовано (2026-12-15). Финальные хвосты: OTLP/gRPC, `NGINR_TRACE_TAIL`, W3C `tracestate`/`baggage`, фазы `app.response_headers`/`app.response_body`, атрибуты `limit.active`/`limit.rate`/`limit.key_kind` и Prometheus-эндпоинт.
**Связь:** дополняет [code-health-plan.md](code-health-plan.md) (K1), [optimization-plan.md](optimization-plan.md) (O1/O7) и [optimization-log.md](optimization-log.md). Трассировка дополняет access log, метрики и существующий `otel_trace`, а не заменяет их.

## 1. Назначение

Встроенная трассировка связывает один запрос или фоновую операцию в дерево спанов: `request_id` из access log становится атрибутом корневого спана, а в access log добавляются `trace_id` и `span_id`. По трейсу видно, был ли ответ из горячей памяти или с диска, сколько заняли попытки, connect, ожидание заголовков и чтение тела, какой был исход у gRPC-пула, какие фильтры тела и проверки доступа сработали и где произошла ошибка.

Реализация находится в [src/trace/](../src/trace/) (`mod`/`config`/`propagation`/`model`/`otlp`/`transport`/`export`/`util`/`tests`). Она не заменяет экспериментальный `otel_trace` (он остаётся отдельным плоским span-событием) и не меняет формат `stub_status`.

С P0-03 nginx-style `access_log` пишется отдельно в `AccessBody::finish` для H1/H2/H3 и не отключает внутренний tracing target `access`; `error_log`-слой дублирует tracing-события не ниже уровня, кроме target `access`, и использует task-local server/location. Поэтому `access_log off` не выключает трассировку, а `error_log` не заменяет OTLP-экспорт. Переменные P0-02 и логи применяются и к HTTP/3.

## 2. Включение и переменные окружения

Трассировка выключена по умолчанию. Переменные окружения читаются один раз при старте, в `trace::init()`.

| Переменная | По умолчанию | Смысл |
|---|---|---|
| `NGINR_TRACE_SAMPLE_PERCENT` | `0` | Доля head-сэмплированных трейсов, 0…100. `0` полностью выключает трассировку, включая tail; `>0` включает сбор. |
| `NGINR_TRACE_SLOW_MS` | `1000` | Порог «медленного» трейса, мс: `duration_ms >= порога` сохраняет трейс. `0` делает медленным любой трейс. |
| `NGINR_TRACE_MAX_SPANS_PER_TRACE` | `64` | Максимум спанов в трейсе, включая корневой, 2…4096. |
| `NGINR_TRACE_QUEUE_CAPACITY` | `1024` | Ёмкость ограниченной очереди батчей, 16…65536. |
| `NGINR_TRACE_BATCH_SPANS` | `64` | Максимум спанов в одном батче (POST/RPC), 1…256. Вне диапазона — clamp. |
| `NGINR_TRACE_BATCH_INTERVAL_MS` | `100` | Интервал сброса неполного батча, мс, 10…60000. Вне диапазона — clamp. |
| `NGINR_TRACE_TIMEOUT_MS` | `2000` | Таймаут одной попытки POST/RPC к коллектору, 1…600000 мс. |
| `NGINR_TRACE_ENDPOINT` | нет | URL коллектора. Для OTLP/HTTP — `http://` или `https://` (без пути `/v1/traces`); для `grpc` — `http://127.0.0.1:4317` или `https://…` (host/port, путь игнорируется). Без переменной сеть не используется: последние 64 батча остаются во внутреннем буфере. |
| `NGINR_TRACE_SERVICE_NAME` | `nginr` | Значение `service.name` в resource-атрибутах. |
| `NGINR_TRACE_PROTOCOL` | `json` | `json` (OTLP/HTTP JSON, `application/json`), `protobuf` (OTLP/HTTP protobuf, `application/x-protobuf`) или `grpc` (OTLP/gRPC поверх HTTP/2, `application/grpc`). Строго нижний регистр. |
| `NGINR_TRACE_TAIL` | `errors` | `errors` — tail-сохранение ошибок/медленных/5xx даже без head-sampling; `off` — head-only. Строго нижний регистр. |
| `NGINR_TRACE_CA_CERTIFICATE` | нет | PEM-путь частного CA для OTLP HTTPS HTTP JSON/protobuf и gRPC h2; заменяет webpki-roots; invalid/missing/empty/garbage/>1MiB/directory → config error/tracing off; insecure option отсутствует. |
| `NGINR_TRACE_EXPORT_RETRIES` | `0` | Число повторов после первой попытки, 0…10 (clamp). Empty/non-numeric → error/tracing off. |
| `NGINR_TRACE_EXPORT_BACKOFF_MS` | `100` | Начальная задержка retry, 1…60000 (clamp), exponential, каждый delay cap 60s. Empty/non-numeric → error/tracing off. |
| `NGINR_TRACE_TRACESTATE_VENDOR` | нет | Необязательный один `key=value` для merge tracestate; unset/empty — прежнее поведение; invalid → config error/tracing off без логирования raw. |

Некорректное значение (не число, пустая строка, `SAMPLE_PERCENT > 100`, невалидный endpoint, пустое имя службы, неизвестные `PROTOCOL` или `TAIL`, пустая/нечисловая batch-ручка, пустые/нечисловые retry/backoff, невалидный TRACESTATE_VENDOR) пишет ERROR в target `trace` и оставляет трассировку выключенной. Числовые значения `MAX_SPANS_PER_TRACE`, `QUEUE_CAPACITY`, `BATCH_SPANS`, `BATCH_INTERVAL_MS`, `TIMEOUT_MS`, `EXPORT_RETRIES`, `EXPORT_BACKOFF_MS` вне диапазона не считаются ошибкой — они ограничиваются границами (`clamp`); CA filename invalid/missing/empty/garbage/>1MiB/directory — ошибка с tracing off.

## 3. Сэмплирование и `NGINR_TRACE_TAIL`

При `NGINR_TRACE_SAMPLE_PERCENT=0` не работает ни head-, ни tail-сэмплирование: корневой спан не создаётся, `start_root` возвращает no-op.

При `SAMPLE_PERCENT > 0` корневой спан и его `trace_id`/`span_id` создаются всегда. С `NGINR_TRACE_TAIL=errors` (по умолчанию) трейс экспортируется, если выполнено хотя бы одно условие:

- head-сэмплирование: случайный бросок `NGINR_TRACE_SAMPLE_PERCENT` или `sampled=1` во входящем `traceparent`;
- `outcome` не `complete` (`error`, `aborted`, `timeout` и аналогичные);
- `duration_ms >= NGINR_TRACE_SLOW_MS`;
- HTTP-статус корня ≥ 500 (`http.response.status_code` / `http.status_code`).

При `NGINR_TRACE_TAIL=off` экспортируются только head-sampled трейсы (процентом или `sampled=1` родителя). Не попавший в head-sampling корневой спан сохраняет валидные `trace_id`/`span_id` в access log и исходящем `traceparent`, но `is_recording=false`: дочерние спаны становятся no-op, а ошибки/5xx/медленные unsampled-трейсы не экспортируются. `off` рекомендуется для latency-sensitive трафика с 1% sampling, но осознанно теряет error-tail.

## 4. W3C Trace Context

Входящий `traceparent` разбирается строго как версия 00: ровно 55 символов `00-<32hex>-<16hex>-<2hex>` в нижнем регистре, ненулевые `trace_id` и `span_id`, не больше одного заголовка.

Входящие `tracestate` и `baggage` читаются только при включённой трассировке и валидном `traceparent`, затем валидируются и нормализуются. Лимиты: `tracestate` — 512 байт и 32 участника/ключа; `baggage` — 4096 байт и 180 участников. Невалидный заголовок игнорируется целиком.

TRACE-PROP-01: baggage разбирается по W3C (comma/OWS, `key=value[;properties]`); значения percent-decoded UTF-8 lossy, невалидный `%` отвергает элемент, `=` в значении допустим, `+` — литерал, дубли сохраняют порядок. API `trace::baggage_iter`, `trace::baggage_value`, `trace::decode_baggage_value` (+ методы) отдают значения только коду; значения не попадают в attributes/logs, исходный нормализованный заголовок с properties пробрасывается unchanged. `NGINR_TRACE_TRACESTATE_VENDOR` — необязательный один `key=value`; unset/empty — прежнее поведение, invalid → config error/tracing off без raw logging. Merge удаляет тот же key, ставит own первым, сохраняет порядок прочих, вытесняет справа до 32 участников/512 байт, оставляя own; merged хранится в root context и наследуется outgoing proxy/gRPC; без incoming создаётся own. +10 тестов (trace56).

При recording исходящие proxy и gRPC получают `traceparent` и, если они были во входящем контексте, `tracestate` и `baggage`. Отсутствующие state не генерируются; пользовательские заголовки при отсутствии state не перезаписываются. При выключенной трассировке заголовки не изменяются. `tracestate`/`baggage` не пишутся в логи и атрибуты OTLP-спанов. Vendor-merge не выполняется, baggage не декодируется; действуют строгие лимиты выше.

### TRACE-EDGE-01a: allowlist атрибутов и secret-audit (2026-12-15)

Новый `src/trace/attributes.rs`: `ALLOWED_ATTRIBUTE_KEYS` = 122 имени (120 production literals + request_id + historical http.status_code); публичные `trace::is_allowed_attribute`/`ALLOWED_ATTRIBUTE_KEYS`. Чувствительные имена отвергаются case/punctuation-insensitive: authorization/cookie/set-cookie/token/secret/password/passwd/pwd/api_key/apikey/credentials/query/args/userinfo/jwt/session и др. Строковые значения отвергаются при control CR/LF/U+2028/U+2029, raw `?`/`#`, URL userinfo или credential markers (`Authorization:`, `Cookie:`, `Bearer `, `password=`, `token=`, `api_key=`); unsafe attribute отбрасывается целиком без logging/truncation. `Span::set_str`/`i64`/`bool`, root request_id используют централизованные attribute constructors; outcome/duration — canonical only encoder; OTLP JSON/protobuf defense-in-depth фильтрует даже direct `SpanData`. 5 tests: source literal allowlist coverage, 32 sensitive variants, unsafe values/direct injection, secret canary (Authorization/Cookie/query/body/baggage/tracestate/password/userinfo/header never exported JSON/protobuf), collector error body canaries absent debug logs. **Limits:** defense-in-depth, не произвольный secret classifier; секреты, встроенные в разрешённые url.path/hostname/zone values, не распознаются; новый literal требует обновления static allowlist. trace tests61.

## 5. Экспорт

- Один фоновый worker и ограниченная очередь `mpsc`; постановка в очередь неблокирующая (`try_send`) с `try_reserve`; переполнение очереди не задерживает запросы.
- Батчи по `NGINR_TRACE_BATCH_SPANS` (default 64) или раз в `NGINR_TRACE_BATCH_INTERVAL_MS` (default 100 мс), реально заданы в worker. Трейс с большим числом спанов не дробится и уходит одним POST/RPC, поэтому `max_batch_spans` может превысить лимит.
- `NGINR_TRACE_ENDPOINT` — коллектор. `NGINR_TRACE_PROTOCOL` выбирает транспорт и формат:
  - `json` (по умолчанию) — OTLP/HTTP JSON, `Content-Type: application/json`, POST на `/v1/traces` (или указанный путь);
  - `protobuf` — OTLP/HTTP protobuf, `Content-Type: application/x-protobuf`;
  - `grpc` — OTLP/gRPC поверх HTTP/2: protobuf `ExportTraceServiceRequest` в gRPC-фрейме `[compressed=0][u32 BE length][message]` (5 байт заголовка), для TLS ALPN `h2`, успех только HTTP 200 и `grpc-status: 0` (trailers или initial headers), одно соединение на POST; путь сервиса фиксирован (`/opentelemetry.proto.collector.trace.v1.TraceService/Export`), `endpoint.path` игнорируется. Это настоящий OTLP/gRPC, а не OTLP/HTTP.
- Очередь, батчирование, таймаут и shutdown общие для всех трёх форматов. Протокол protobuf кодирует сообщение вручную, без новых зависимостей; поддержаны используемые типы `AnyValue` (String, Int, Bool); `Content-Encoding: gzip` не используется, `trace_state` в OTLP не кодируется, `tracestate`/`baggage` остаются только в W3C-заголовках.
- Без endpoint worker не делает сетевых запросов и хранит последние 64 батча во внутреннем буфере (диагностический/тестовый hook, старые вытесняются).
- Потери и ошибки считаются в `trace::stats()`: `enqueued_traces`, `exported_traces`, `dropped_traces`, `failed_exports`, `dropped_spans`, `exported_spans` (плюс `enabled`), а также `queued_traces`, `queued_spans`, `queue_high_water`, `queued_spans_high_water`, `batches`, `batches_size`, `batches_interval`, `batches_shutdown`, `batch_spans_total`, `max_batch_spans`, `batch_spans_last`. `queued_*` считает только mpsc (не pending worker), уменьшается на `recv` и сбрасывается на выходе; high-water сохраняется. `batches*` считает непустые попытки сброса, включая failed/internal; разбивка по причинам — size/interval/shutdown. Они же выводятся в снимке метрик как top-level `trace` (лог и `/metrics`) и в Prometheus (`nginr_trace_queue_depth`, `nginr_trace_queue_spans`, `nginr_trace_queue_high_water`, `nginr_trace_queue_spans_high_water`, `nginr_trace_max_batch_spans`, `nginr_trace_batch_spans_last`, `nginr_trace_batches_total`, `nginr_trace_batch_spans_total`, `nginr_trace_batch_flushes_total{reason="size|interval|shutdown"}`); старые поля/метрики сохранены. Добавлены `export_retries`, `export_retry_exhausted`; в Prometheus — `nginr_trace_export_retries_total`, `nginr_trace_export_retry_exhausted_total`; `failed_exports` увеличивается один раз на батч.
- При штатной остановке `main` вызывает `trace::shutdown(Duration::from_secs(2))`: сервер до 2 секунд ждёт сброса очереди, затем worker отменяется.
- `NGINR_TRACE_CA_CERTIFICATE` — PEM-путь частного CA для OTLP HTTPS HTTP JSON/protobuf и gRPC h2; он заменяет системные webpki-roots. Invalid/missing/empty/garbage/>1MiB/directory — ошибка конфига с tracing off; insecure-режима нет.
- `NGINR_TRACE_EXPORT_RETRIES` (default 0, clamp 0…10) и `NGINR_TRACE_EXPORT_BACKOFF_MS` (default 100, clamp 1…60000) задают ограниченные повторы: задержка экспоненциальная, каждый delay cap 60s; `TIMEOUT_MS` — на каждую попытку, не на весь батч; худший случай attempts≤11*timeout+backoff. Worker только async, очередь не блокируется, shutdown — прежний bounded abort.
- Повторяются transport/DNS/TCP/TLS/handshake/drop/timeout, HTTP 5xx/429 и gRPC numeric 14 UNAVAILABLE/4 DEADLINE_EXCEEDED. Не повторяются прочие HTTP 4xx, прочие/отсутствующие/нечисловые gRPC statuses и request/too-large. 18 trace-тестов (конец: 46), включая локальный rcgen CA TLS collectors для HTTP JSON/protobuf/gRPC h2, no-CA fail, good/wrong CA, ALPN h2, invalid CA, retry sequences/no retry/exhaustion/timeout/default0/nonblocking/cancel backoff; metrics-тесты 23.

## 6. Фактические спаны

| Область | Спаны и основные свойства |
|---|---|
| HTTP | Корневой `http.request` для HTTP/1.1, HTTP/2 и HTTP/3; access log получает `trace_id` и `span_id`. Дочерние: `http.limits`, `http.site_select`, `vars.rewrite`, `acme.challenge`, `static.open`, `static.stream` (фактические `bytes_sent` и `outcome`). |
| Фильтры тела | `http.body_filter` (флаги `want_sub`/`want_ssi`/`want_add`/`want_charset`/`scan_sub`/`scan_ssi`/`head`/`buffered`, `body_len_in`/`body_len_out`; `complete`/`error`/`aborted`). Дочерние: `body.sub_filter` (`bytes_in`/`bytes_out`, `occurrences`, `replacements`, `once`), `body.ssi` (`bytes_in`/`bytes_out`, `directives`, `includes`, `misses`), `body.insert_file` (`side` prefix/suffix, `bytes`, `found`). `http.gzip` — ленивый до EOF/ошибки/Drop: `gzip.enabled`, `gzip.level`, `gzip.original_len`, `gzip.choice`, `gzip.reason`, `gzip.vary`, `gzip.body_wrapped`, `gzip.bytes_in`, `gzip.bytes_out`; ошибки `error.kind` `body_read`/`gzip_write`/`gzip_state`/`gzip_finish`, ранний Drop — `aborted`. `http.image_filter`: `operation` (`off`/`test`/`size`/`rotate`/`resize`/`crop`), `in_bytes`, `out_bytes`, ошибки `not_image`/`too_big`. `http.xslt_transform`: `in_bytes`, `stylesheet_bytes`, `params_count`, `out_bytes`, ошибки `outside`/`bad`. |
| Доступ | `access.check`: `decision` (`allow`/`deny`/`challenge`), `reason` (`ip_rules`/`basic`/`auth_request`/`limit_conn`/`limit_req`/`satisfy`/`none`), `http.response.status_code` для deny/challenge, `wait_ms`, `access.satisfy` (`all`/`any`). Дочерние: `access.limit_conn` (`acquired`, `wait_ms`, `limit.zones`; для одной зоны также `limit.max`, `limit.declared`, `limit.active` — снимок после acquire, `limit.key_kind` `binary`/`text`, `limit.dry_run`), `access.limit_req` (`allowed`/`delayed`/`excess`, `wait_ms`, `limit.zones`; для одной зоны также `limit.burst`, `limit.nodelay`, `limit.declared`, `limit.rate`, `limit.key_kind`), `access.auth_request` (Client; статус, `outcome`, `error.kind` `timeout`/`connect`/`status`; вложенный `access.check` и upstream-спаны авторизации — под ним). `401`/`403` — `outcome=complete`, не ошибка; превышение лимита — `error.kind=limit`, таймаут auth backend — `timeout`. Внутренний redirect recheck — отдельный `access.check`. Для multi-zone по-прежнему только `limit.zones`; `limit.active` — число активных слотов ключа без раскрытия IP/ключа. |
| Кэш прокси | `cache.lookup` с исходом `hit_hot`, `hit_disk`, `miss`, `stale` или `bypass`; `cache.store` с исходом `complete`, `error` или `aborted` и признаком потоковой записи. |
| Обычный proxy | `upstream.proxy.attempt` на попытку и дочерние `upstream.connect`, `upstream.send_headers`, `upstream.response_headers`, `upstream.response_body`, `upstream.release_connection`. Для HTTPS-upstream (P0-06) под `upstream.connect` создаётся `upstream.tls_handshake` с `verify`/`sni`/`mtls`, после успеха — `version`/`alpn`, ошибка — `tls`. |
| gRPC | `upstream.grpc.attempt` и дочерние `grpc.connect`, `grpc.send_headers`, `grpc.response_headers`, `grpc.response_body`, `grpc.reset`; атрибуты `reused_connection`, `pool_generation`, `grpc.status`. Для TLS-апстрима под `grpc.connect` создаётся `tls.handshake` (Client): `network=tcp`, `tls=true`, `server_name` bool, `mtls=false`, после успеха `version` и `alpn`; ошибки `tls`/`timeout`/`connect_reset`. |
| Приложения | `app.fastcgi.attempt` / `app.scgi.attempt` / `app.uwsgi.attempt` / `app.memcached.attempt` (Client, под HTTP root, на каждую попытку): `app.kind`, `attempt` (с 1), `upstream.addrs_count`, `upstream.peer.index`, `request.bytes` (весь исходящий app-запрос: prelude+body+epilogue), `response.bytes` (payload), `response.status_code`, `app.connect_timeout_ms`/`app.send_timeout_ms`/`app.read_timeout_ms`; исходы `complete`/`error`/`timeout`/`aborted`, `error.kind` `timeout`/`connect`/`io`/`protocol`/`no_upstream`. Дочерние: `app.connect`, `app.send_request`, `app.response` (остаётся родителем фаз ответа) с Client-детьми `app.response_headers` (`response.status_code`, `bytes_read`) и `app.response_body` (`response.bytes`, `outcome`/ошибка), `app.release_connection` (`closed` всегда). Повторы — соседние спаны. Без адресов — один `app.forward` с `app.kind`, `request.bytes`, `error.kind=no_upstream`. |
| TLS | `tls.handshake` для входящих TCP/TLS и QUIC, для STARTTLS в почте, для HTTPS-клиента ACME и для исходящего TLS gRPC (последний — только при TLS, под `grpc.connect`). Исходящий HTTPS к обычному upstream (P0-06) использует `upstream.tls_handshake` под `upstream.connect`. |
| ACME | Корневой `acme.renew`; дочерние `acme.order`, `acme.http` (фаза в `acme.phase`), `tls.handshake`. HTTP-01 challenge дополнительно отмечается `acme.challenge`. |
| Stream | Корневой `stream.session`; дочерние `stream.preread`, `stream.connect`. UDP: агрегатный корневой `stream.udp.worker`, не отдельный спан на датаграмму. |
| Почта | Корневой `mail.session`; дочерние `mail.greeting`, `mail.auth_backend`, `mail.backend_connect`, `mail.tunnel`, `tls.handshake` для STARTTLS. |

`http.image_filter` и `http.xslt_transform` создаются только при вызове под активным trace root: async-хелперы `filter_image_blocking`/`transform_xml_blocking` захватывают `trace::current()` до `spawn_blocking`, старые синхронные функции оставлены под `cfg(test)`. `http.gzip` создаётся на каждом `polish` при включённой трассировке, включая `gzip off` и skip-исходы. `http.body_filter` для небуферизованного streaming без `Content-Length` не заполняет `body_len_in`/`body_len_out`; для buffered — заполняет фактические.

Границы `app.response_headers`/`app.response_body` честны относительно протокола: для SCGI/uwsgi заголовки читаются из сети, для memcached — первая строка, для FastCGI — поток `FCGI_STDOUT` до CGI-заголовков. Если заголовки и тело пришли одним chunk, `app.response_headers` отражает время разбора, а `app.response_body` — оставшуюся обработку; это не точные socket-level тайминги. При ошибке/таймауте до получения заголовков `app.response_body` не создаётся.

HTTP/3 проходит тот же путь `http.request` и access log с `trace_id`/`span_id`, что H1/H2; существующие e2e QUIC-тесты проходят.

## 7. Секреты и приватность

В атрибуты спанов не попадают тела запросов и ответов, query, заголовки `Authorization`/`Cookie`/`Set-Cookie`, пароли, имена пользователей и токены ACME, приватные ключи и значения секретных переменных. Имя пользователя, пароль и токен не становятся атрибутами никогда. Для фильтров тела не пишутся search/replacement, имена и пути файлов, значения XSLT-параметров и данные изображения. Для доступа не пишутся IP, логин, пароль, `Authorization`, `Cookie`, URI и realm. Для приложений не пишутся адреса, параметры, ключи, тела и заголовки. Для исходящего TLS gRPC не пишутся SNI, адрес, сертификат и ключ. `tracestate`/`baggage` не пишутся в атрибуты и логи. Допустимы метод, нормализованный путь, статус, размеры, длительности, тип ошибки, имя cache zone, номер попытки и безопасные имена апстримов.

Ядро не читает тела и заголовки и добавляет автоматически только `request_id` (корневой спан), `outcome` и `duration_ms`. Остальные атрибуты передаёт инструментатор, он отвечает за их безопасность и отсутствие секретов.

## 8. Известные ограничения

- Нет vendor-merge для `tracestate`, baggage не декодируется; действуют строгие лимиты `tracestate` 512 байт/32 участника и `baggage` 4096 байт/180 участников. `trace_state` в OTLP не кодируется; state не попадает в атрибуты и логи.
- Входящий `tls.handshake` — отдельный корневой спан; HTTP-запросы на этом TLS-соединении не являются его дочерними спанами и не разделяют с ним один trace.
- `app.response_headers`/`app.response_body` — приближённые границы чтения по протоколу, а не точные socket-level фазы; `response.bytes` — payload (после заголовков протокола/HTTP/CGI), а не полный проводной объём ответа; `request.bytes` — полный исходящий app-запрос.
- Для multi-zone `access.limit_conn`/`access.limit_req` пишут только `limit.zones`; `limit.active`, `limit.rate` и `limit.key_kind` выводятся только для одной зоны. `limit.active` — число слотов без раскрытия ключа/IP.
- `stream.udp.worker` — агрегатный корневой спан: он завершается только при остановке worker-а, а не по каждой датаграмме; разбивки по UDP-клиентам нет.
- Нет отдельного спана `background.task` и точных спанов для фоновых задач.
- Экспорт OTLP/HTTP JSON/protobuf и OTLP/gRPC; `Content-Encoding: gzip` не используется, protobuf `AnyValue` поддерживает только используемые String/Int/Bool. Для HTTPS-коллектора есть custom CA (`NGINR_TRACE_CA_CERTIFICATE`), insecure-режима нет. Bounded retry/backoff добавляет `NGINR_TRACE_EXPORT_RETRIES`/`BACKOFF_MS` по правилам TRACE-EXPORT-01; таймаут — на попытку.
- Ядро не проверяет и не редактирует переданные атрибуты: за безопасность значений отвечает вызывающий код.
- Замеры накладных расходов и итоги приёмки — в [optimization-log.md](optimization-log.md) (итерации 19, 23 и 14-tuning): при 1% sampling throughput в пределах ~3%, но p95 gRPC на части режимов выше цели; при 100% очередь переполняется и часть спанов теряется (запросы без ошибок); collector-down, медленный коллектор, graceful flush и 30-минутный soak проверены. На чистом gRPC 1% с реальным коллектором (iter14, 100 пользователей×30с) 0 ошибок, 0 drops/failed; rps/p95 — disabled 1500,33/59,0 мс, errors 1524,74/54,5 мс, off 1535,20/55,5 мс; парные дельты в шуме ±3–5%, off vs errors +0,69% rps и p95 +1,0 мс — статистически доказанного выигрыша нет. RSS после 30 с — disabled 17–18 МиБ, off 22,6 МиБ, errors 25,0 МиБ. Default `errors` и `NGINR_TRACE_QUEUE_CAPACITY=1024` не менялись; `off` — опция для latency-sensitive, но теряет error-tail; рекомендуются очередь ~256/protobuf/sampling 1% и более длинный pin-ный A/B с heap-профилем. Цель p95 для default `errors` статистически всё ещё не подтверждена; soak RSS/дропы требуют тюнинга.
- TRACE-001 не закрывает общий разрыв с открытым nginx; актуальный backlog и статус (P0-01–P0-04, `expires`/`gunzip`, P0-05 и P0-06 реализованы для поддержанных директив) — в [nginx-gap-plan.md](nginx-gap-plan.md). Исходные числа аудита — срез до P0-01–P0-04.

### TRACE-PERF-01 phase 1: harness и отчёт (2026-12-16; задача остаётся open)

Новый [trace-perf-report.md](trace-perf-report.md) (520 строк): prior clean numbers iter25, методология, команды, планируемые 5×30s A/B, heap/soak, acceptance; smoke на iter41 — 5 runs, mechanics valid=false только `host_not_quiet` (Windows Load≈100%), числа не являются доказательством; collector spans==exported, 0 drops/errors; disabled receipt0; cgroup/cpuset записаны. `scripts/bench_trace.py` (~2185 строк stdlib) — OTLP/HTTP JSON+protobuf collector с `/stats`/`/-/reset`, сценарии http/grpc/proxy_pooled, modes disabled/errorsN/offN, json/protobuf, trace-env queue/batch, fresh container warmup/measure/drain, metrics before/after + collector receipt, docker stats VmRSS/VmHWM, cgroup cpu.stat, cpuset effective + host CPU quiet check, steps, summary.json/runs.json/csv/logs; invalid flags host_not_quiet/errors>0.1%/enabled mismatch/receipt mismatch/rejected/inefficient cpuset/cgroup missing; redacts token. `scripts/test_trace_perf.py` — 18 stdlib tests без нагрузки. **Limits:** collector only OTLP/HTTP not gRPC/TLS; Windows Docker cpuset inside VM not physical pin; grpc_pass hostname rejected so harness uses IPv4; full A/B not run/defaults unchanged; **TRACE-PERF-01 remains open** (phase1 only harness/report). Python79+release28+trace18 OK.

## 9. Проверка

Последний прогон: **1030 библиотечных тестов, 16 тестов бинарника, 2 интеграционных теста auth_basic, 12 CLI-тестов и 9 compat-тестов (1069 всего)** (1 doc-тест ignored), Python-тестов стенда **79**, release-tools **28** OK, `scripts/test_trace_perf.py` — **18** OK; `cargo fmt --all -- --check` и `cargo clippy --all-targets --locked -- -D warnings` зелёные. Финальные тесты добавили OTLP/gRPC, `TAIL=off`, `tracestate`/`baggage`, фазы `app.response_headers`/`app.response_body` (apps::tests — 23), `limit.active`/`limit.rate`/`limit.key_kind`, Prometheus-экспозицию и P0-01/P0-04 (`http::tests` — 57); тесты ядра трассировки проверяют конфигурацию и clamp, сэмплирование и tail, `traceparent`/state, вложенные и поздние спаны, OTLP JSON и protobuf (мини-декодер), OTLP/gRPC-фрейминг, bounded worker и счётчики потерь. Интеграционные тесты проверяют деревья спанов, фильтры/доступ/приложения/исходящий TLS gRPC и отсутствие секретов в атрибутах.
