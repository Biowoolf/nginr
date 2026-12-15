//! Жизненный цикл экспортёра: счётчики, очередь, worker, init/shutdown и тестовые хуки.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, Once, OnceLock};
use std::time::Duration;

#[cfg(test)]
use std::sync::Arc;

use tokio::sync::mpsc;
use tokio::task::JoinHandle;

#[cfg(test)]
use super::config::TraceTail;
use super::config::{TraceConfig, TraceEndpoint, TraceProtocol};
use super::model::{enabled, TraceBatch};
#[cfg(test)]
use super::model::{root_span, Emit, Span, TraceContext};
use super::otlp::{otlp_json, otlp_protobuf};
#[cfg(test)]
use super::propagation::RemoteState;
use super::transport::{post_grpc, post_otlp};
use super::util::lock;

/// Максимум спанов в одном POST (один трейс может быть больше, если лимит
/// `NGINR_TRACE_MAX_SPANS_PER_TRACE` поднят выше; трейс не дробим).
const MAX_BATCH_SPANS: usize = 64;
const BATCH_INTERVAL: Duration = Duration::from_millis(100);
/// Ёмкость внутреннего буфера, когда endpoint не задан.
const BUFFERED_BATCHES: usize = 64;

#[derive(Debug, Default)]
pub(crate) struct Counters {
    pub(crate) enqueued_traces: AtomicU64,
    pub(crate) exported_traces: AtomicU64,
    pub(crate) dropped_traces: AtomicU64,
    pub(crate) failed_exports: AtomicU64,
    pub(crate) dropped_spans: AtomicU64,
    pub(crate) exported_spans: AtomicU64,
}

pub(super) static COUNTERS: Counters = Counters {
    enqueued_traces: AtomicU64::new(0),
    exported_traces: AtomicU64::new(0),
    dropped_traces: AtomicU64::new(0),
    failed_exports: AtomicU64::new(0),
    dropped_spans: AtomicU64::new(0),
    exported_spans: AtomicU64::new(0),
};

/// Счётчики ядра трассировки (монотонные, с момента старта процесса).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TraceStats {
    /// Включена ли трассировка на момент чтения.
    pub enabled: bool,
    /// Пачек принято в очередь worker-а.
    pub enqueued_traces: u64,
    /// Пачек успешно отправлено (2xx) или положено во внутренний буфер без endpoint.
    pub exported_traces: u64,
    /// Пачек отброшено из-за переполнения/закрытия очереди.
    pub dropped_traces: u64,
    /// Неудачных POST (сеть, таймаут, не-2xx).
    pub failed_exports: u64,
    /// Спанов отброшено из-за лимита спанов на трейс.
    pub dropped_spans: u64,
    /// Спанов в успешно экспортированных пачках.
    pub exported_spans: u64,
}

/// Снимок глобальных счётчиков трассировки.
pub fn stats() -> TraceStats {
    TraceStats {
        enabled: enabled(),
        enqueued_traces: COUNTERS.enqueued_traces.load(Ordering::Relaxed),
        exported_traces: COUNTERS.exported_traces.load(Ordering::Relaxed),
        dropped_traces: COUNTERS.dropped_traces.load(Ordering::Relaxed),
        failed_exports: COUNTERS.failed_exports.load(Ordering::Relaxed),
        dropped_spans: COUNTERS.dropped_spans.load(Ordering::Relaxed),
        exported_spans: COUNTERS.exported_spans.load(Ordering::Relaxed),
    }
}

/// Снимок внутреннего буфера последних батчей (до 64, старые вытесняются).
/// Буфер наполняется worker-ом только когда `NGINR_TRACE_ENDPOINT` не задан;
/// это тестовый/диагностический hook, в проде следует задать endpoint.
pub fn buffered_batches() -> Vec<TraceBatch> {
    BUFFER
        .get()
        .map(|cell| lock(cell).iter().cloned().collect())
        .unwrap_or_default()
}

pub(super) static ENABLED: AtomicBool = AtomicBool::new(false);
pub(super) static CONFIG: OnceLock<TraceConfig> = OnceLock::new();
static INIT: Once = Once::new();
static SENDER: OnceLock<Mutex<Option<mpsc::Sender<TraceBatch>>>> = OnceLock::new();
static WORKER: OnceLock<Mutex<Option<JoinHandle<()>>>> = OnceLock::new();
static BUFFER: OnceLock<Mutex<VecDeque<TraceBatch>>> = OnceLock::new();

/// Инициализировать трассировку: один раз прочитать окружение, при
/// `NGINR_TRACE_SAMPLE_PERCENT > 0` запустить worker в текущем Tokio runtime.
/// Идемпотентна; вызывать из `main` после инициализации subscriber-а логов.
/// При некорректном окружении пишет ERROR (target `trace`) и остаётся выключенной.
/// Вне Tokio runtime включённая конфигурация тоже логирует ERROR и выключается.
pub fn init() {
    INIT.call_once(init_once);
}

fn init_once() {
    match TraceConfig::from_env() {
        Ok(config) => {
            let want_enabled = config.enabled();
            if CONFIG.set(config).is_err() {
                return;
            }
            let Some(config) = CONFIG.get() else {
                return;
            };
            if !want_enabled {
                tracing::debug!(target: "trace", "трассировка отключена: NGINR_TRACE_SAMPLE_PERCENT=0");
                return;
            }
            let Ok(handle) = tokio::runtime::Handle::try_current() else {
                tracing::error!(target: "trace", "трассировка отключена: init() вызван вне Tokio runtime");
                return;
            };
            let (sender, receiver) = mpsc::channel(config.queue_capacity);
            *lock(SENDER.get_or_init(|| Mutex::new(None))) = Some(sender);
            let worker = WorkerConfig {
                endpoint: config.endpoint.clone(),
                timeout: config.timeout,
                service_name: config.service_name.clone(),
                protocol: config.protocol,
                counters: &COUNTERS,
            };
            let join = handle.spawn(run_worker(receiver, worker));
            *lock(WORKER.get_or_init(|| Mutex::new(None))) = Some(join);
            ENABLED.store(true, Ordering::Release);
            tracing::info!(
                target: "trace",
                sample_percent = config.sample_percent,
                slow_ms = config.slow_ms,
                max_spans_per_trace = config.max_spans_per_trace,
                queue_capacity = config.queue_capacity,
                protocol = config.protocol.as_str(),
                tail = config.tail.as_str(),
                export = config.endpoint.is_some(),
                "трассировка включена"
            );
        }
        Err(err) => {
            tracing::error!(
                target: "trace",
                error = %err,
                "трассировка отключена: некорректная конфигурация"
            );
            let _ = CONFIG.set(TraceConfig::default());
        }
    }
}

/// Остановить приём новых корней, закрыть очередь и дождаться финального
/// сброса накопленных пачек, но не дольше `timeout`. Возвращает `true`, если
/// worker завершился штатно (успел сбросить очередь и HTTP-запросы).
/// Идемпотентна и безопасна вне runtime (тогда worker просто отменяется).
pub async fn shutdown(timeout: Duration) -> bool {
    ENABLED.store(false, Ordering::Release);
    if let Some(cell) = SENDER.get() {
        let sender = lock(cell).take();
        drop(sender);
    }
    let Some(cell) = WORKER.get() else {
        return true;
    };
    let Some(mut worker) = lock(cell).take() else {
        return true;
    };
    if tokio::runtime::Handle::try_current().is_err() {
        worker.abort();
        return false;
    }
    match tokio::time::timeout(timeout, &mut worker).await {
        Ok(Ok(())) => true,
        Ok(Err(err)) => {
            tracing::debug!(target: "trace", error = %err, "worker трассировки завершился с ошибкой");
            false
        }
        Err(_) => {
            worker.abort();
            let _ = tokio::time::timeout(Duration::from_millis(100), &mut worker).await;
            tracing::debug!(target: "trace", "экспортёр трассировки не завершился за отведённое время");
            false
        }
    }
}

pub(crate) fn offer(
    sender: &mpsc::Sender<TraceBatch>,
    counters: &Counters,
    batch: TraceBatch,
) -> bool {
    match sender.try_send(batch) {
        Ok(()) => {
            counters.enqueued_traces.fetch_add(1, Ordering::Relaxed);
            true
        }
        Err(_) => {
            counters.dropped_traces.fetch_add(1, Ordering::Relaxed);
            false
        }
    }
}

/// Неблокирующая постановка готового трейса в глобальную очередь. При
/// переполнении/закрытии очереди пачка отбрасывается и растёт `dropped_traces`.
pub(super) fn enqueue_batch(batch: TraceBatch) {
    let Some(cell) = SENDER.get() else {
        COUNTERS.dropped_traces.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let guard = lock(cell);
    match guard.as_ref() {
        Some(sender) => {
            offer(sender, &COUNTERS, batch);
        }
        None => {
            COUNTERS.dropped_traces.fetch_add(1, Ordering::Relaxed);
        }
    }
}

pub(crate) struct WorkerConfig {
    pub(crate) endpoint: Option<TraceEndpoint>,
    pub(crate) timeout: Duration,
    pub(crate) service_name: String,
    pub(crate) protocol: TraceProtocol,
    pub(crate) counters: &'static Counters,
}

/// Единственный worker экспортёра: копит пачки до 64 спанов или 100 мс,
/// отправляет OTLP (JSON или protobuf), при закрытии очереди досбрасывает
/// остаток и выходит.
pub(crate) async fn run_worker(mut rx: mpsc::Receiver<TraceBatch>, cfg: WorkerConfig) {
    let mut pending: Vec<TraceBatch> = Vec::new();
    let mut pending_spans = 0usize;
    let mut closed = false;
    let mut interval = tokio::time::interval(BATCH_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval.tick().await;
    loop {
        if pending_spans >= MAX_BATCH_SPANS {
            flush_pending(&mut pending, &cfg).await;
            pending_spans = 0;
        }
        if closed {
            break;
        }
        tokio::select! {
            msg = rx.recv() => match msg {
                Some(batch) => {
                    if !pending.is_empty() && pending_spans + batch.spans.len() > MAX_BATCH_SPANS {
                        flush_pending(&mut pending, &cfg).await;
                        pending_spans = 0;
                    }
                    pending_spans += batch.spans.len();
                    pending.push(batch);
                }
                None => closed = true,
            },
            _ = interval.tick() => {
                if !pending.is_empty() {
                    flush_pending(&mut pending, &cfg).await;
                    pending_spans = 0;
                }
            }
        }
        // Забираем уже готовые пачки без ожидания, ограничивая размер POST.
        while !closed && pending_spans < MAX_BATCH_SPANS {
            match rx.try_recv() {
                Ok(batch) => {
                    if !pending.is_empty() && pending_spans + batch.spans.len() > MAX_BATCH_SPANS {
                        flush_pending(&mut pending, &cfg).await;
                        pending_spans = 0;
                    }
                    pending_spans += batch.spans.len();
                    pending.push(batch);
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    closed = true;
                    break;
                }
            }
        }
    }
    flush_pending(&mut pending, &cfg).await;
}

async fn flush_pending(pending: &mut Vec<TraceBatch>, cfg: &WorkerConfig) {
    if pending.is_empty() {
        return;
    }
    let batches = std::mem::take(pending);
    let traces = batches.len() as u64;
    let spans: u64 = batches.iter().map(|batch| batch.spans.len() as u64).sum();
    let Some(endpoint) = cfg.endpoint.as_ref() else {
        {
            let mut buffer = lock(BUFFER.get_or_init(|| Mutex::new(VecDeque::new())));
            for batch in batches {
                if buffer.len() >= BUFFERED_BATCHES {
                    buffer.pop_front();
                }
                buffer.push_back(batch);
            }
        }
        cfg.counters
            .exported_traces
            .fetch_add(traces, Ordering::Relaxed);
        cfg.counters
            .exported_spans
            .fetch_add(spans, Ordering::Relaxed);
        return;
    };
    // Общий внешний таймаут вокруг всего RPC/HTTP-запроса.
    let result = match cfg.protocol {
        TraceProtocol::Json => {
            let body = otlp_json(&batches, &cfg.service_name);
            let content_type = TraceProtocol::Json.content_type();
            tokio::time::timeout(cfg.timeout, post_otlp(endpoint, content_type, body)).await
        }
        TraceProtocol::Protobuf => {
            let body = otlp_protobuf(&batches, &cfg.service_name);
            let content_type = TraceProtocol::Protobuf.content_type();
            tokio::time::timeout(cfg.timeout, post_otlp(endpoint, content_type, body)).await
        }
        TraceProtocol::Grpc => {
            let message = otlp_protobuf(&batches, &cfg.service_name);
            tokio::time::timeout(cfg.timeout, post_grpc(endpoint, message)).await
        }
    };
    match result {
        Ok(Ok(())) => {
            cfg.counters
                .exported_traces
                .fetch_add(traces, Ordering::Relaxed);
            cfg.counters
                .exported_spans
                .fetch_add(spans, Ordering::Relaxed);
        }
        Ok(Err(reason)) => {
            cfg.counters.failed_exports.fetch_add(1, Ordering::Relaxed);
            tracing::debug!(target: "trace", reason = %reason, "OTLP: экспорт не удался");
        }
        Err(_) => {
            cfg.counters.failed_exports.fetch_add(1, Ordering::Relaxed);
            tracing::debug!(target: "trace", "OTLP: экспорт превысил таймаут");
        }
    }
}
#[cfg(test)]
pub(crate) type Capture = Arc<Mutex<Vec<TraceBatch>>>;

/// Тестовый root в обход глобального `enabled()`/окружения: пишет пачки в
/// локальный capture-буфер. `local_head_sampled` — локальное head-решение
/// (как бросок процента); `sampled=1` родителя всё равно включает экспорт.
#[cfg(test)]
pub(crate) fn build_test_root(
    name: &'static str,
    request_id: u64,
    parent: Option<TraceContext>,
    local_head_sampled: bool,
    slow_ms: u64,
    max_spans: usize,
) -> (Span, Capture) {
    build_test_root_full(
        name,
        request_id,
        parent,
        RemoteState::default(),
        local_head_sampled,
        slow_ms,
        max_spans,
        TraceTail::Errors,
    )
}

/// Тестовый root с входящим W3C-состоянием (tracestate/baggage), tail=errors.
#[cfg(test)]
pub(crate) fn build_test_root_remote(
    name: &'static str,
    request_id: u64,
    parent: Option<TraceContext>,
    remote: RemoteState,
    local_head_sampled: bool,
    slow_ms: u64,
    max_spans: usize,
) -> (Span, Capture) {
    build_test_root_full(
        name,
        request_id,
        parent,
        remote,
        local_head_sampled,
        slow_ms,
        max_spans,
        TraceTail::Errors,
    )
}

/// Тестовый root с выбранным режимом tail-сэмплирования.
#[cfg(test)]
pub(crate) fn build_test_root_tail(
    name: &'static str,
    request_id: u64,
    parent: Option<TraceContext>,
    local_head_sampled: bool,
    slow_ms: u64,
    max_spans: usize,
    tail: TraceTail,
) -> (Span, Capture) {
    build_test_root_full(
        name,
        request_id,
        parent,
        RemoteState::default(),
        local_head_sampled,
        slow_ms,
        max_spans,
        tail,
    )
}

/// Полный тестовый конструктор root-спана (в обход глобального enabled/env).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_test_root_full(
    name: &'static str,
    request_id: u64,
    parent: Option<TraceContext>,
    remote: RemoteState,
    local_head_sampled: bool,
    slow_ms: u64,
    max_spans: usize,
    tail: TraceTail,
) -> (Span, Capture) {
    let sink: Capture = Arc::new(Mutex::new(Vec::new()));
    let span = root_span(
        name,
        request_id,
        parent,
        remote,
        local_head_sampled,
        slow_ms,
        max_spans,
        tail,
        Emit::Capture(Arc::clone(&sink)),
    );
    (span, sink)
}
