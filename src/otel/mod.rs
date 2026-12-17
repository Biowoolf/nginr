//! Нативный in-process subset `ngx_otel_module`: только HTTP, один
//! SERVER-span на запрос, W3C trace context и OTLP/gRPC.
//!
//! Модуль не использует `trace::init()`/env-настройки TRACE-001 и не создаёт
//! второй TRACE-worker: у него собственный OTel worker только при наличии
//! `otel_exporter` в конфиге. Переменные окружения TRACE-001 не меняются.

pub mod config;
pub mod context;
pub mod export;
pub(crate) mod grpc;
pub mod otlp;
pub mod sampling;
pub mod span;

#[cfg(test)]
mod tests;

pub use config::{OtelExporter, OtelGlobal, OtelLevel, OtelSpanAttr, TraceContextMode};
pub use export::{init, shutdown, stats, OtelStats};
pub use span::SpanRecord;
