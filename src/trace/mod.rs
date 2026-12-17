//! Встроенная трассировка TRACE-001: W3C Trace Context и экспорт OTLP/HTTP
//! (JSON или бинарный protobuf) либо OTLP/gRPC поверх HTTP/2.
//!
//! Трассировка выключена по умолчанию и не стоит ничего в горячем пути, пока
//! [`init`] не вызван с `NGINR_TRACE_SAMPLE_PERCENT > 0`: `start_root` в этом
//! случае возвращает no-op [`Span`] без генерации ID, `Instant::now()` и
//! аллокаций. При включённой трассировке root-спан создаёт [`Recorder`],
//! который копит завершённые дочерние спаны в памяти; на завершении root
//! решается, экспортировать ли трейс:
//!
//! * head-sampled (случайный бросок `NGINR_TRACE_SAMPLE_PERCENT` или
//!   `sampled=1` входящего `traceparent`);
//! * `outcome` не `complete` (`error`, `aborted`, `timeout`, ...);
//! * `duration_ms >= NGINR_TRACE_SLOW_MS` (по умолчанию 1000).
//!
//! Ошибки и медленные трейсы сохраняются даже если head-сэмплирование их не
//! выбрало. Экспорт асинхронный: ограниченная очередь, один worker, батчи до
//! `NGINR_TRACE_BATCH_SPANS` спанов (по умолчанию 64) или раз в
//! `NGINR_TRACE_BATCH_INTERVAL_MS` (по умолчанию 100 мс); переполнение очереди
//! не блокирует запросы.
//!
//! Переменные окружения (читаются один раз в [`init`]):
//!
//! | переменная | по умолчанию | смысл |
//! |---|---|---|
//! | `NGINR_TRACE_SAMPLE_PERCENT` | `0` | 0..=100; `0` полностью выключает трассировку, `>0` включает сбор |
//! | `NGINR_TRACE_SLOW_MS` | `1000` | порог «медленного» трейса, мс |
//! | `NGINR_TRACE_MAX_SPANS_PER_TRACE` | `64` | лимит спанов трейса включая root, 2..=4096 |
//! | `NGINR_TRACE_QUEUE_CAPACITY` | `1024` | ёмкость очереди батчей, 16..=65536 |
//! | `NGINR_TRACE_BATCH_SPANS` | `64` | максимум спанов в одном батче (POST/RPC), 1..=256 |
//! | `NGINR_TRACE_BATCH_INTERVAL_MS` | `100` | интервал сброса неполного батча, мс, 10..=60000 |
//! | `NGINR_TRACE_TIMEOUT_MS` | `2000` | таймаут одной попытки POST/RPC (не всего батча с повторами), 1..=600000 |
//! | `NGINR_TRACE_ENDPOINT` | нет | полный URL OTLP/HTTP, например `http://127.0.0.1:4318/v1/traces` (без пути — `/v1/traces`); для `grpc` — `http://127.0.0.1:4317` или `https://...` (путь игнорируется) |
//! | `NGINR_TRACE_SERVICE_NAME` | `nginr` | `service.name` в resource-атрибутах |
//! | `NGINR_TRACE_PROTOCOL` | `json` | `json` (OTLP/HTTP JSON), `protobuf` (OTLP/HTTP protobuf) или `grpc` (OTLP/gRPC поверх HTTP/2) |
//! | `NGINR_TRACE_TAIL` | `errors` | `errors` — tail-сохранение ошибок/медленных/5xx даже без head-sampling; `off` — head-only: не выбранные head-сэмплированием root-спаны не создают Recorder и не пишут дочерние спаны (контекст/ID остаются для access log) |
//! | `NGINR_TRACE_CA_CERTIFICATE` | нет | путь к PEM-файлу с корневыми CA для OTLP HTTPS (HTTP JSON/protobuf и gRPC); заданный файл **заменяет** встроенные webpki-roots, системные/публичные корни к нему не добавляются |
//! | `NGINR_TRACE_EXPORT_RETRIES` | `0` | число повторных попыток экспорта батча после первой неудачи, 0..=10; `0` сохраняет поведение без повторов (одна попытка) |
//! | `NGINR_TRACE_EXPORT_BACKOFF_MS` | `100` | базовая задержка перед первым повтором, 1..=60000 мс; далее задержка удваивается, но каждая отдельная задержка не больше 60000 мс |
//!
//! Некорректное значение любой переменной пишет ERROR в target `trace` и
//! оставляет трассировку выключенной. Сюда же относятся отсутствующий,
//! нечитаемый, пустой, слишком большой (>1 МиБ) или некорректный PEM в
//! `NGINR_TRACE_CA_CERTIFICATE`: файл читается и проверяется при разборе
//! конфигурации, а не при первом экспорте. Числовые значения вне диапазона
//! ограничиваются границами (`clamp`), как и у остальных числовых переменных.
//! Опции отключения проверки TLS-сертификата (insecure/skip-verify) нет.
//!
//! Повторы выполняются только для временных сбоев: транспорт/соединение/TLS,
//! таймаут попытки, HTTP 5xx или 429, а для gRPC — числовые статусы
//! `UNAVAILABLE` (14) и `DEADLINE_EXCEEDED` (4). HTTP 4xx (кроме 429), прочие
//! gRPC-статусы (например `INVALID_ARGUMENT` 3), ответ без `grpc-status` и
//! ошибки кодирования запроса не повторяются. `NGINR_TRACE_TIMEOUT_MS`
//! ограничивает **каждую** попытку отдельно; худший случай для батча —
//! `(1 + NGINR_TRACE_EXPORT_RETRIES) * NGINR_TRACE_TIMEOUT_MS` плюс сумма
//! экспоненциальных задержек. Worker один, экспорт асинхронный: повторы и
//! backoff выполняются в нём и не блокируют обработку запросов; при
//! переполнении очереди новые батчи отбрасываются как раньше. Внешний
//! `shutdown(timeout)` по-прежнему ограничен своим `timeout`: по его истечении
//! worker с ожидающими сетевыми запросами/backoff отменяется (abort).
//! Без `NGINR_TRACE_ENDPOINT` worker не
//! делает сетевых запросов и складывает последние 64 батча во внутренний
//! буфер (hooks для тестов; в проде задайте endpoint).
//!
//! `trace::stats()` отдаёт атомарный снимок без блокировок: текущую глубину
//! очереди (`queued_traces`, `queued_spans`, без pending-буфера worker-а),
//! high-water (`queue_high_water`, `queued_spans_high_water`), число сбросов
//! батча (`batches` и разбивку `batches_size`/`batches_interval`/
//! `batches_shutdown`), сумму/максимум/последний размер батча
//! (`batch_spans_total`, `max_batch_spans`, `batch_spans_last`), а также
//! счётчики повторов: `export_retries` — фактически начатые повторные
//! попытки, `export_retry_exhausted` — батчи, провалившиеся после
//! использования всего бюджета повторов (при `retries=0` не растёт).
//! `failed_exports` растёт один раз на батч после последней попытки. Глубина
//! уменьшается сразу при извлечении пачки worker-ом, независимо от исхода
//! экспорта; при завершении/отмене worker-а остаточная глубина сбрасывается
//! (high-water сохраняется). Эти же поля входят в JSON метрик; Prometheus отдаёт
//! `nginr_trace_queue_depth`, `nginr_trace_queue_high_water`,
//! `nginr_trace_batches_total` и остальные `nginr_trace_*` серии.
//!
//! Политика атрибутов централизована в [`attributes`]: через `Span::set_*` и
//! `record_error` принимаются только ключи из [`ALLOWED_ATTRIBUTE_KEYS`]
//! ([`is_allowed_attribute`]). Неизвестные и чувствительные имена
//! (`authorization`, `cookie`, `set-cookie`, `token`, `secret`, `password`,
//! `api_key`, `query`, `args`, `userinfo`, ...) отбрасываются до попадания в
//! `SpanData`; строковые значения с управляющими символами, сырым
//! query/fragment, URL userinfo или очевидными credential-паттернами тоже не
//! экспортируются. Значения не логируются, не обрезаются и не заменяются
//! заглушкой — неподходящий атрибут отбрасывается целиком. `outcome` и
//! `duration_ms` — канонические поля OTLP, их добавляет только кодировщик;
//! root дополнительно получает `request_id`. Новый ключ инструментатора
//! обязан попасть в allowlist: это проверяет тест по литералам `src/**`.
//!
//! Типичное использование HTTP-агентом:
//!
//! ```ignore
//! let mut root = trace::start_root_with_parent("http.request", request_id, incoming);
//! let response = trace::in_context(root.context(), handle_inner(request)).await;
//! root.set_i64("http.response.status_code", 200);
//! root.finish_with(outcome);
//! ```
//!
//! Дочерние спаны внутри `in_context` создаются синхронно:
//! `let mut s = trace::start_child("upstream.connect", SpanKind::Client);`.
//! Если родитель не является текущим task-local (например, в `poll_frame` или
//! `Drop`), используйте `trace::start_child_with(&parent_ctx, name, kind)` или
//! `parent_span.start_child(name, kind)`.

mod attributes;
mod config;
mod export;
mod model;
mod otlp;
mod propagation;
#[cfg(test)]
mod tests;
mod transport;
mod util;

pub use attributes::{is_allowed_attribute, ALLOWED_ATTRIBUTE_KEYS};
pub(crate) use config::TraceCa;
pub use config::{TraceConfig, TraceEndpoint, TraceProtocol, TraceTail};
pub use export::{buffered_batches, init, shutdown, stats, TraceStats};
pub use model::{
    current, enabled, head_sampled, in_context, should_export, start_child, start_child_with,
    start_root, start_root_with_parent, start_root_with_remote, Attribute, AttributeValue, Span,
    SpanData, SpanKind, TraceBatch, TraceContext,
};
pub use otlp::{otlp_json, otlp_protobuf};
pub use propagation::{
    baggage_iter, baggage_value, decode_baggage_value, merge_tracestate, parse_traceparent,
    validate_baggage, validate_tracestate, validate_tracestate_vendor, BaggageEntry, RemoteState,
};
pub(crate) use transport::post_grpc_export;

#[cfg(test)]
pub(crate) use export::{
    build_test_root, build_test_root_full, build_test_root_full_with_vendor,
    build_test_root_remote, build_test_root_tail, Capture,
};
