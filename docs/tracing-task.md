# TRACE-001: трассировка критичных операций

**Статус:** реализовано (2026-12-15).
**Связь:** дополняет [code-health-plan.md](code-health-plan.md) (K1), [optimization-plan.md](optimization-plan.md) (O1/O7) и [optimization-log.md](optimization-log.md). Трассировка дополняет access log, метрики и существующий `otel_trace`, а не заменяет их.

## 1. Назначение

Встроенная трассировка связывает один запрос или фоновую операцию в дерево спанов: `request_id` из access log становится атрибутом корневого спана, а в access log добавляются `trace_id` и `span_id`. По трейсу видно, был ли ответ из горячей памяти или с диска, сколько заняли попытки, connect, ожидание заголовков и чтение тела, какой был исход у gRPC-пула и где произошла ошибка.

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
| `NGINR_TRACE_ENDPOINT` | нет | URL коллектора OTLP/HTTP JSON (`http://` или `https://`); если путь не указан, используется `/v1/traces`. Без переменной сеть не используется: последние 64 батча остаются во внутреннем буфере. |
| `NGINR_TRACE_SERVICE_NAME` | `nginr` | Значение `service.name` в resource-атрибутах. |

Некорректное значение (не число, пустая строка, `SAMPLE_PERCENT > 100`, невалидный endpoint или пустое имя службы) пишет ERROR в target `trace` и оставляет трассировку выключенной. Числовые значения `MAX_SPANS_PER_TRACE`, `QUEUE_CAPACITY` и `TIMEOUT_MS` вне диапазона не считаются ошибкой — они ограничиваются границами (`clamp`).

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
- `NGINR_TRACE_ENDPOINT` — коллектор **OTLP/HTTP JSON**: POST с `Content-Type: application/json` на `/v1/traces` (или указанный путь). Это не OTLP/protobuf и не OTLP/gRPC.
- Без endpoint worker не делает сетевых запросов и хранит последние 64 батча во внутреннем буфере (диагностический/тестовый hook, старые вытесняются).
- Потери и ошибки считаются в `trace::stats()`: `enqueued_traces`, `exported_traces`, `dropped_traces`, `failed_exports`, `dropped_spans`, `exported_spans`. Повтора POST при ошибке коллектора нет.
- При штатной остановке `main` вызывает `trace::shutdown(Duration::from_secs(2))`: сервер до 2 секунд ждёт сброса очереди, затем worker отменяется.
- Экспорт использует только системное хранилище корневых сертификатов; настройки custom CA или отключения проверки TLS для коллектора нет.

## 5. Фактические спаны

| Область | Спаны и основные свойства |
|---|---|
| HTTP | Корневой `http.request` для HTTP/1.1, HTTP/2 и HTTP/3; access log получает `trace_id` и `span_id`. Дочерние: `http.limits`, `http.site_select`, `vars.rewrite`, `acme.challenge`, `static.open`, `static.stream` (фактические `bytes_sent` и `outcome`). |
| Кэш прокси | `cache.lookup` с исходом `hit_hot`, `hit_disk`, `miss`, `stale` или `bypass`; `cache.store` с исходом `complete`, `error` или `aborted` и признаком потоковой записи. |
| Обычный proxy | `upstream.proxy.attempt` на попытку и дочерние `upstream.connect`, `upstream.send_headers`, `upstream.response_headers`, `upstream.response_body`, `upstream.release_connection`. |
| gRPC | `upstream.grpc.attempt` и дочерние `grpc.connect`, `grpc.send_headers`, `grpc.response_headers`, `grpc.response_body`, `grpc.reset`; атрибуты `reused_connection`, `pool_generation`, `grpc.status`. |
| TLS | `tls.handshake` для входящих TCP/TLS и QUIC, для STARTTLS в почте и для HTTPS-клиента ACME. Исходящий TLS gRPC отдельным span не инструментирован. |
| ACME | Корневой `acme.renew`; дочерние `acme.order`, `acme.http` (фаза в `acme.phase`), `tls.handshake`. HTTP-01 challenge дополнительно отмечается `acme.challenge`. |
| Stream | Корневой `stream.session`; дочерние `stream.preread`, `stream.connect`. UDP: агрегатный корневой `stream.udp.worker`, не отдельный спан на датаграмму. |
| Почта | Корневой `mail.session`; дочерние `mail.greeting`, `mail.auth_backend`, `mail.backend_connect`, `mail.tunnel`, `tls.handshake` для STARTTLS. |

HTTP/3 проходит тот же путь `http.request` и access log с `trace_id`/`span_id`, что H1/H2; существующие e2e QUIC-тесты проходят.

## 6. Секреты и приватность

В атрибуты спанов не попадают тела запросов и ответов, query, заголовки `Authorization`/`Cookie`/`Set-Cookie`, пароли, имена пользователей и токены ACME, приватные ключи и значения секретных переменных. Имя пользователя, пароль и токен не становятся атрибутами никогда. Допустимы метод, нормализованный путь, статус, размеры, длительности, тип ошибки, имя cache zone, номер попытки и безопасные имена апстримов.

Ядро не читает тела и заголовки и добавляет автоматически только `request_id` (корневой спан), `outcome` и `duration_ms`. Остальные атрибуты передаёт инструментатор, он отвечает за их безопасность и отсутствие секретов.

## 7. Известные ограничения первой версии

- Нет `tracestate` и `baggage`; поддерживается только `traceparent` версии 00.
- Нет точных спанов HTTP-фильтров тела (`reply.rs`: gzip, `sub_filter`, SSI, вставка файла), `image_filter` и XSLT. Нет отдельных спанов `access.check`, `app.*` (FastCGI/SCGI/uwsgi/memcached) и `background.task`.
- Нет спана исходящего TLS-рукопожатия gRPC. Входящий `tls.handshake` — отдельный корневой спан; HTTP-запросы на этом TLS-соединении не являются его дочерними спанами и не разделяют с ним один trace.
- `stream.udp.worker` — агрегатный корневой спан: он завершается только при остановке worker-а, а не по каждой датаграмме.
- Экспорт — OTLP/HTTP JSON, не protobuf и не OTLP/gRPC. Настроек custom CA или insecure для HTTPS-коллектора нет; при ошибке коллектора POST повторно не отправляется.
- Ядро не проверяет и не редактирует переданные атрибуты: за безопасность значений отвечает вызывающий код.
- Замеры накладных расходов выключенной и включённой трассировки — см. [optimization-log.md](optimization-log.md).

## 8. Проверка

Последний прогон на Windows: **314 библиотечных тестов и 3 CLI-теста**; `cargo clippy --all-targets --locked -- -D warnings` чистый. Тесты ядра трассировки в `src/trace.rs` проверяют конфигурацию и clamp, сэмплирование и tail, `traceparent`, вложенные и поздние спаны, OTLP JSON, bounded worker и счётчики потерь; интеграционные тесты в `http.rs`, `proxy.rs`, `grpc.rs`, `tls.rs`, `acme.rs`, `stream.rs`, `mail.rs` проверяют соответствующие деревья спанов, а тест почты — что логин и пароль не попадают в атрибуты.
