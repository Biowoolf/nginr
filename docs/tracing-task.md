# TRACE-001: трассировка критичных операций

**Статус:** реализовано (2026-12-15). Пункт 2 (итерация 18) добавил точные спаны фильтров тела, доступа, приложений, исходящего TLS gRPC и OTLP/HTTP protobuf.
**Связь:** дополняет [code-health-plan.md](code-health-plan.md) (K1), [optimization-plan.md](optimization-plan.md) (O1/O7) и [optimization-log.md](optimization-log.md). Трассировка дополняет access log, метрики и существующий `otel_trace`, а не заменяет их.

## 1. Назначение

Встроенная трассировка связывает один запрос или фоновую операцию в дерево спанов: `request_id` из access log становится атрибутом корневого спана, а в access log добавляются `trace_id` и `span_id`. По трейсу видно, был ли ответ из горячей памяти или с диска, сколько заняли попытки, connect, ожидание заголовков и чтение тела, какой был исход у gRPC-пула, какие фильтры тела и проверки доступа сработали и где произошла ошибка.

Реализация находится в [src/trace.rs](../src/trace.rs). Она не заменяет экспериментальный `otel_trace` (он остаётся отдельным плоским span-событием) и не меняет формат `stub_status`.

## 2. Включение и переменные окружения

Трассировка выключена по умолчанию. Переменные окружения читаются один раз при старте, в `trace::init()`.

| Переменная | По умолчанию | Смысл |
|---|---|---|
| `NGINR_TRACE_SAMPLE_PERCENT` | `0` | Доля head-сэмплированных трейсов, 0…100. `0` полностью выключает трассировку, включая tail-сохранение ошибок и медленных запросов; `>0` включает сбор. |
| `NGINR_TRACE_SLOW_MS` | `1000` | Порог «медленного» трейса, мс: `duration_ms >= порога` сохраняет трейс. `0` делает медленным любой трейс. |
| `NGINR_TRACE_MAX_SPANS_PER_TRACE` | `64` | Максимум спанов в трейсе, включая корневой, 2…4096. |
| `NGINR_TRACE_QUEUE_CAPACITY` | `1024` | Ёмкость ограниченной очереди батчей, 16…65536. |
| `NGINR_TRACE_TIMEOUT_MS` | `2000` | Таймаут одного POST к коллектору, 1…600000 мс. |
| `NGINR_TRACE_ENDPOINT` | нет | URL коллектора OTLP/HTTP (`http://` или `https://`); если путь не указан, используется `/v1/traces`. Без переменной сеть не используется: последние 64 батча остаются во внутреннем буфере. |
| `NGINR_TRACE_SERVICE_NAME` | `nginr` | Значение `service.name` в resource-атрибутах. |
| `NGINR_TRACE_PROTOCOL` | `json` | Формат тела OTLP/HTTP: `json` (`Content-Type: application/json`) или `protobuf` (`Content-Type: application/x-protobuf`). Строго нижний регистр. |

Некорректное значение (не число, пустая строка, `SAMPLE_PERCENT > 100`, невалидный endpoint, пустое имя службы или `NGINR_TRACE_PROTOCOL` не `json`/`protobuf`) пишет ERROR в target `trace` и оставляет трассировку выключенной. Числовые значения `MAX_SPANS_PER_TRACE`, `QUEUE_CAPACITY` и `TIMEOUT_MS` вне диапазона не считаются ошибкой — они ограничиваются границами (`clamp`).

## 3. Сэмплирование

После завершения корневого спана трейс экспортируется, если выполнено хотя бы одно условие:

- head-сэмплирование: случайный бросок `NGINR_TRACE_SAMPLE_PERCENT` или `sampled=1` во входящем `traceparent`;
- `outcome` не `complete` (`error`, `aborted`, `timeout` и аналогичные);
- `duration_ms >= NGINR_TRACE_SLOW_MS`;
- HTTP-статус корня ≥ 500 (`http.response.status_code` / `http.status_code`).

Ошибки, обрывы и медленные трейсы сохраняются, даже если head-сэмплирование их не выбрало. При `NGINR_TRACE_SAMPLE_PERCENT=0` не работает ни head-, ни tail-сэмплирование: корневой спан не создаётся, `start_root` возвращает no-op.

Входящий W3C `traceparent` разбирается строго как версия 00: ровно 55 символов `00-<32hex>-<16hex>-<2hex>` в нижнем регистре, ненулевые `trace_id` и `span_id`, не больше одного заголовка. `tracestate` и `baggage` пока не поддерживаются. При recording исходящие proxy и gRPC получают `traceparent` с контекстом текущего спана; при выключенной трассировке заголовок не добавляется.

## 4. Экспорт

- Один фоновый worker и ограниченная очередь `mpsc`; постановка в очередь неблокирующая (`try_send`). Переполнение очереди не задерживает запросы.
- Батчи до 64 спанов или раз в 100 мс. Трейс с поднятым лимитом спанов больше 64 не дробится и уходит одним POST.
- `NGINR_TRACE_ENDPOINT` — коллектор OTLP/HTTP. `NGINR_TRACE_PROTOCOL` выбирает формат тела: `json` (по умолчанию, `application/json`) или `protobuf` (бинарный OTLP/HTTP, `application/x-protobuf`). Это OTLP/HTTP, **не OTLP/gRPC**; батчинг, очередь, таймаут и shutdown для обоих форматов одинаковы.
- Протокол protobuf кодирует `ExportTraceServiceRequest` вручную, без новых зависимостей. Поддержаны используемые типы `AnyValue` (String, Int, Bool); `trace_state` не кодируется, `Content-Encoding: gzip` не используется. JSON-вывод по умолчанию не изменился.
- Без endpoint worker не делает сетевых запросов и хранит последние 64 батча во внутреннем буфере (диагностический/тестовый hook, старые вытесняются).
- Потери и ошибки считаются в `trace::stats()`: `enqueued_traces`, `exported_traces`, `dropped_traces`, `failed_exports`, `dropped_spans`, `exported_spans` (плюс `enabled`). Они же выводятся в снимке метрик как top-level `trace`. Повтора POST при ошибке коллектора нет.
- При штатной остановке `main` вызывает `trace::shutdown(Duration::from_secs(2))`: сервер до 2 секунд ждёт сброса очереди, затем worker отменяется.
- Экспорт использует только системное хранилище корневых сертификатов; настройки custom CA или отключения проверки TLS для коллектора нет.

## 5. Фактические спаны

| Область | Спаны и основные свойства |
|---|---|
| HTTP | Корневой `http.request` для HTTP/1.1, HTTP/2 и HTTP/3; access log получает `trace_id` и `span_id`. Дочерние: `http.limits`, `http.site_select`, `vars.rewrite`, `acme.challenge`, `static.open`, `static.stream` (фактические `bytes_sent` и `outcome`). |
| Фильтры тела | `http.body_filter` (флаги `want_sub`/`want_ssi`/`want_add`/`want_charset`/`scan_sub`/`scan_ssi`/`head`/`buffered`, `body_len_in`/`body_len_out`; `complete`/`error`/`aborted`). Дочерние: `body.sub_filter` (`bytes_in`/`bytes_out`, `occurrences`, `replacements`, `once`), `body.ssi` (`bytes_in`/`bytes_out`, `directives`, `includes`, `misses`), `body.insert_file` (`side` prefix/suffix, `bytes`, `found`). `http.gzip` — ленивый до EOF/ошибки/Drop: `gzip.enabled`, `gzip.level`, `gzip.original_len`, `gzip.choice`, `gzip.reason`, `gzip.vary`, `gzip.body_wrapped`, `gzip.bytes_in`, `gzip.bytes_out`; ошибки `error.kind` `body_read`/`gzip_write`/`gzip_state`/`gzip_finish`, ранний Drop — `aborted`. `http.image_filter`: `operation` (`off`/`test`/`size`/`rotate`/`resize`/`crop`), `in_bytes`, `out_bytes`, ошибки `not_image`/`too_big`. `http.xslt_transform`: `in_bytes`, `stylesheet_bytes`, `params_count`, `out_bytes`, ошибки `outside`/`bad`. |
| Доступ | `access.check`: `decision` (`allow`/`deny`/`challenge`), `reason` (`ip_rules`/`basic`/`auth_request`/`limit_conn`/`limit_req`/`satisfy`/`none`), `http.response.status_code` для deny/challenge, `wait_ms`, `access.satisfy` (`all`/`any`). Дочерние: `access.limit_conn` (`acquired`, `wait_ms`, `limit.zones`/`limit.max`/`limit.declared`/`limit.dry_run`), `access.limit_req` (`allowed`/`delayed`/`excess`, `wait_ms`, `limit.zones`/`limit.burst`/`limit.nodelay`/`limit.declared`), `access.auth_request` (Client; статус, `outcome`, `error.kind` `timeout`/`connect`/`status`; вложенный `access.check` и upstream-спаны авторизации — под ним). `401`/`403` — `outcome=complete`, не ошибка; превышение лимита — `error.kind=limit`, таймаут auth backend — `timeout`. Внутренний redirect recheck — отдельный `access.check`. |
| Кэш прокси | `cache.lookup` с исходом `hit_hot`, `hit_disk`, `miss`, `stale` или `bypass`; `cache.store` с исходом `complete`, `error` или `aborted` и признаком потоковой записи. |
| Обычный proxy | `upstream.proxy.attempt` на попытку и дочерние `upstream.connect`, `upstream.send_headers`, `upstream.response_headers`, `upstream.response_body`, `upstream.release_connection`. |
| gRPC | `upstream.grpc.attempt` и дочерние `grpc.connect`, `grpc.send_headers`, `grpc.response_headers`, `grpc.response_body`, `grpc.reset`; атрибуты `reused_connection`, `pool_generation`, `grpc.status`. Для TLS-апстрима под `grpc.connect` создаётся `tls.handshake` (Client): `network=tcp`, `tls=true`, `server_name` bool, `mtls=false`, после успеха `version` и `alpn`; ошибки `tls`/`timeout`/`connect_reset`. |
| Приложения | `app.fastcgi.attempt` / `app.scgi.attempt` / `app.uwsgi.attempt` / `app.memcached.attempt` (Client, под HTTP root, на каждую попытку): `app.kind`, `attempt` (с 1), `upstream.addrs_count`, `upstream.peer.index`, `request.bytes` (весь исходящий app-запрос: prelude+body+epilogue), `response.bytes` (payload), `response.status_code`, `app.connect_timeout_ms`/`app.send_timeout_ms`/`app.read_timeout_ms`; исходы `complete`/`error`/`timeout`/`aborted`, `error.kind` `timeout`/`connect`/`io`/`protocol`/`no_upstream`. Дочерние: `app.connect`, `app.send_request`, `app.response`, `app.release_connection` (`closed` всегда). Повторы — соседние спаны. Без адресов — один `app.forward` с `app.kind`, `request.bytes`, `error.kind=no_upstream`. |
| TLS | `tls.handshake` для входящих TCP/TLS и QUIC, для STARTTLS в почте, для HTTPS-клиента ACME и для исходящего TLS gRPC (последний — только при TLS, под `grpc.connect`). |
| ACME | Корневой `acme.renew`; дочерние `acme.order`, `acme.http` (фаза в `acme.phase`), `tls.handshake`. HTTP-01 challenge дополнительно отмечается `acme.challenge`. |
| Stream | Корневой `stream.session`; дочерние `stream.preread`, `stream.connect`. UDP: агрегатный корневой `stream.udp.worker`, не отдельный спан на датаграмму. |
| Почта | Корневой `mail.session`; дочерние `mail.greeting`, `mail.auth_backend`, `mail.backend_connect`, `mail.tunnel`, `tls.handshake` для STARTTLS. |

`http.image_filter` и `http.xslt_transform` создаются только при вызове под активным trace root: async-хелперы `filter_image_blocking`/`transform_xml_blocking` захватывают `trace::current()` до `spawn_blocking`, старые синхронные функции оставлены под `cfg(test)`. `http.gzip` создаётся на каждом `polish` при включённой трассировке, включая `gzip off` и skip-исходы. `http.body_filter` для небуферизованного streaming без `Content-Length` не заполняет `body_len_in`/`body_len_out`; для buffered — заполняет фактические.

HTTP/3 проходит тот же путь `http.request` и access log с `trace_id`/`span_id`, что H1/H2; существующие e2e QUIC-тесты проходят.

## 6. Секреты и приватность

В атрибуты спанов не попадают тела запросов и ответов, query, заголовки `Authorization`/`Cookie`/`Set-Cookie`, пароли, имена пользователей и токены ACME, приватные ключи и значения секретных переменных. Имя пользователя, пароль и токен не становятся атрибутами никогда. Для фильтров тела не пишутся search/replacement, имена и пути файлов, значения XSLT-параметров и данные изображения. Для доступа не пишутся IP, логин, пароль, `Authorization`, `Cookie`, URI и realm. Для приложений не пишутся адреса, параметры, ключи, тела и заголовки. Для исходящего TLS gRPC не пишутся SNI, адрес, сертификат и ключ. Допустимы метод, нормализованный путь, статус, размеры, длительности, тип ошибки, имя cache zone, номер попытки и безопасные имена апстримов.

Ядро не читает тела и заголовки и добавляет автоматически только `request_id` (корневой спан), `outcome` и `duration_ms`. Остальные атрибуты передаёт инструментатор, он отвечает за их безопасность и отсутствие секретов.

## 7. Известные ограничения

- Нет `tracestate` и `baggage`; поддерживается только `traceparent` версии 00.
- Экспорт — OTLP/HTTP JSON или protobuf; OTLP/gRPC не реализован. `Content-Encoding: gzip` не используется; protobuf `AnyValue` поддерживает только используемые String/Int/Bool, `trace_state` не кодируется.
- Входящий `tls.handshake` — отдельный корневой спан; HTTP-запросы на этом TLS-соединении не являются его дочерними спанами и не разделяют с ним один trace. Исходящий TLS gRPC теперь покрыт дочерним `tls.handshake` под `grpc.connect` (только для TLS, не для plaintext).
- `stream.udp.worker` — агрегатный корневой спан: он завершается только при остановке worker-а, а не по каждой датаграмме; разбивки по UDP-клиентам нет.
- `app.response` не разделён на отдельные `read_header`/`read_body`: чтение идёт целиком. `response.bytes` — payload (после заголовков протокола/HTTP/CGI), а не полный проводной объём ответа; `request.bytes` — полный исходящий app-запрос.
- В `access.check` не логируются active count, `key_kind` зоны и `rate`: эти поля `access.rs` приватные. Пишутся статические числа зон/лимитов и признаки.
- Нет отдельного спана `background.task` и точных спанов для фоновых задач.
- Настроек custom CA или insecure для HTTPS-коллектора нет; при ошибке коллектора POST повторно не отправляется.
- Ядро не проверяет и не редактирует переданные атрибуты: за безопасность значений отвечает вызывающий код.
- Замеры накладных расходов — см. [optimization-log.md](optimization-log.md) (итерация 19): при 1% sampling throughput снизился на 2,0–2,9% (в пределах 3%), но p95 вырос на 3–4 мс (6–8%); цель по p95 не подтверждена, при 100% очередь переполняется и часть спанов теряется (запросы при этом без ошибок). Недоступный/медленный коллектор, graceful shutdown и 30-минутный soak ещё не завершены.

## 8. Проверка

Последний прогон на Windows: **371 библиотечный тест и 3 CLI-теста**; `cargo fmt --all -- --check` и `cargo clippy --all-targets --locked -- -D warnings` зелёные. С итерации 17 добавлен 31 тест: `trace.rs` +2, `grpc.rs` +2, `reply.rs` +7, `extra.rs` +2, `access`/HTTP +8, `apps.rs` +10; `http::tests` — 49, `apps::tests` — 21, `reply::tests` — 17. Затем пункт 4 добавил 18 тестов метрик/гистограмм, пункт 6 — 4 теста vectored write и ленивых таймеров (`http::tests` — 53) и 4 hot-tier теста proxy (`proxy::tests` — 81). Тесты ядра трассировки проверяют конфигурацию и clamp, сэмплирование и tail, `traceparent`, вложенные и поздние спаны, OTLP JSON и protobuf (мини-декодер), bounded worker и счётчики потерь. Интеграционные тесты проверяют деревья спанов, новые фильтры/доступ/приложения/исходящий TLS gRPC и отсутствие секретов в атрибутах.
