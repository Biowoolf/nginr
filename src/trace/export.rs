//! Жизненный цикл экспортёра: счётчики, очередь, worker, init/shutdown и тестовые хуки.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, Once, OnceLock};
use std::time::Duration;

#[cfg(test)]
use std::sync::Arc;

use tokio::sync::mpsc;
use tokio::task::JoinHandle;

#[cfg(test)]
use super::config::TraceTail;
use super::config::{
    TraceCa, TraceConfig, TraceEndpoint, TraceProtocol, MAX_EXPORT_BACKOFF_MS, MAX_EXPORT_RETRIES,
};
use super::model::{enabled, TraceBatch};
#[cfg(test)]
use super::model::{root_span, Emit, Span, TraceContext};
use super::otlp::{otlp_json, otlp_protobuf};
#[cfg(test)]
use super::propagation::RemoteState;
use super::transport::{post_grpc, post_otlp, ExportFailure};
use super::util::lock;

/// Ёмкость внутреннего буфера, когда endpoint не задан.
const BUFFERED_BATCHES: usize = 64;

#[derive(Debug, Default)]
pub(crate) struct Counters {
    pub(crate) enqueued_traces: AtomicU64,
    pub(crate) exported_traces: AtomicU64,
    pub(crate) dropped_traces: AtomicU64,
    pub(crate) failed_exports: AtomicU64,
    pub(crate) export_retries: AtomicU64,
    pub(crate) export_retry_exhausted: AtomicU64,
    pub(crate) dropped_spans: AtomicU64,
    pub(crate) exported_spans: AtomicU64,
    /// Пачек, принятых в `mpsc` и ещё не забранных worker-ом.
    pub(crate) queued_traces: AtomicUsize,
    /// Спанов в этих ещё не забранных пачках.
    pub(crate) queued_spans: AtomicUsize,
    pub(crate) queue_high_water: AtomicUsize,
    pub(crate) queued_spans_high_water: AtomicUsize,
    /// Завершённых сбросов pending-батча (одна отправка или запись в буфер).
    pub(crate) batches: AtomicU64,
    pub(crate) batches_size: AtomicU64,
    pub(crate) batches_interval: AtomicU64,
    pub(crate) batches_shutdown: AtomicU64,
    pub(crate) batch_spans_total: AtomicU64,
    pub(crate) max_batch_spans: AtomicU64,
    pub(crate) batch_spans_last: AtomicU64,
}

pub(super) static COUNTERS: Counters = Counters {
    enqueued_traces: AtomicU64::new(0),
    exported_traces: AtomicU64::new(0),
    dropped_traces: AtomicU64::new(0),
    failed_exports: AtomicU64::new(0),
    export_retries: AtomicU64::new(0),
    export_retry_exhausted: AtomicU64::new(0),
    dropped_spans: AtomicU64::new(0),
    exported_spans: AtomicU64::new(0),
    queued_traces: AtomicUsize::new(0),
    queued_spans: AtomicUsize::new(0),
    queue_high_water: AtomicUsize::new(0),
    queued_spans_high_water: AtomicUsize::new(0),
    batches: AtomicU64::new(0),
    batches_size: AtomicU64::new(0),
    batches_interval: AtomicU64::new(0),
    batches_shutdown: AtomicU64::new(0),
    batch_spans_total: AtomicU64::new(0),
    max_batch_spans: AtomicU64::new(0),
    batch_spans_last: AtomicU64::new(0),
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
    /// Пачек, экспорт которых окончательно не удался после всех разрешённых
    /// попыток (сеть, таймаут, не-2xx). Растёт один раз на батч.
    pub failed_exports: u64,
    /// Всего дополнительных (повторных) попыток экспорта, начатых после
    /// неудачной первой/предыдущей попытки.
    pub export_retries: u64,
    /// Неудачных батчей, исчерпавших весь бюджет повторов: сделаны все
    /// `1 + NGINR_TRACE_EXPORT_RETRIES` попытки. При retries=0 не растёт.
    pub export_retry_exhausted: u64,
    /// Спанов отброшено из-за лимита спанов на трейс.
    pub dropped_spans: u64,
    /// Спанов в успешно экспортированных пачках.
    pub exported_spans: u64,
    /// Текущее число пачек в ограниченной очереди `mpsc` (ещё не забраны
    /// worker-ом; pending-буфер самого worker-а сюда не входит). При
    /// завершении/отмене worker-а остаток сбрасывается в 0.
    pub queued_traces: u64,
    /// Текущее число спанов внутри этих ещё не забранных пачек.
    pub queued_spans: u64,
    /// Максимальная наблюдённая глубина очереди пачек с момента старта.
    pub queue_high_water: u64,
    /// Максимальное наблюдённое число спанов в очереди с момента старта.
    pub queued_spans_high_water: u64,
    /// Завершённых сбросов pending-батча (успешных и неудачных), то есть
    /// попыток экспорта или записей во внутренний буфер.
    pub batches: u64,
    /// Сбросов по достижении `batch_spans` (или из-за переполнения при
    /// добавлении следующей пачки).
    pub batches_size: u64,
    /// Сбросов по интервалу `batch_interval`.
    pub batches_interval: u64,
    /// Финальных сбросов при закрытии очереди (shutdown/дренаж).
    pub batches_shutdown: u64,
    /// Сумма спанов во всех сброшенных батчах, включая неудачные экспорты;
    /// среднее = `batch_spans_total / batches` (0 при `batches == 0`).
    pub batch_spans_total: u64,
    /// Максимум спанов в одном сброшенном батче.
    pub max_batch_spans: u64,
    /// Спанов в последнем сброшенном батче (0 до первого сброса).
    pub batch_spans_last: u64,
}

/// Снимок глобальных счётчиков трассировки.
pub fn stats() -> TraceStats {
    TraceStats {
        enabled: enabled(),
        enqueued_traces: COUNTERS.enqueued_traces.load(Ordering::Relaxed),
        exported_traces: COUNTERS.exported_traces.load(Ordering::Relaxed),
        dropped_traces: COUNTERS.dropped_traces.load(Ordering::Relaxed),
        failed_exports: COUNTERS.failed_exports.load(Ordering::Relaxed),
        export_retries: COUNTERS.export_retries.load(Ordering::Relaxed),
        export_retry_exhausted: COUNTERS.export_retry_exhausted.load(Ordering::Relaxed),
        dropped_spans: COUNTERS.dropped_spans.load(Ordering::Relaxed),
        exported_spans: COUNTERS.exported_spans.load(Ordering::Relaxed),
        queued_traces: COUNTERS.queued_traces.load(Ordering::Relaxed) as u64,
        queued_spans: COUNTERS.queued_spans.load(Ordering::Relaxed) as u64,
        queue_high_water: COUNTERS.queue_high_water.load(Ordering::Relaxed) as u64,
        queued_spans_high_water: COUNTERS.queued_spans_high_water.load(Ordering::Relaxed) as u64,
        batches: COUNTERS.batches.load(Ordering::Relaxed),
        batches_size: COUNTERS.batches_size.load(Ordering::Relaxed),
        batches_interval: COUNTERS.batches_interval.load(Ordering::Relaxed),
        batches_shutdown: COUNTERS.batches_shutdown.load(Ordering::Relaxed),
        batch_spans_total: COUNTERS.batch_spans_total.load(Ordering::Relaxed),
        max_batch_spans: COUNTERS.max_batch_spans.load(Ordering::Relaxed),
        batch_spans_last: COUNTERS.batch_spans_last.load(Ordering::Relaxed),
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
                batch_spans: config.batch_spans,
                batch_interval: config.batch_interval,
                export_retries: config.export_retries,
                export_backoff: config.export_backoff,
                custom_ca: config.custom_ca.clone(),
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
                batch_spans = config.batch_spans,
                batch_interval_ms = config.batch_interval.as_millis(),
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
    let spans = batch.spans.len();
    match sender.try_reserve() {
        Ok(permit) => {
            // Резерв слота уже гарантирует успех: учитываем глубину до
            // `permit.send`, чтобы worker не мог декрементировать её раньше
            // инкремента (гонка между отправкой и приёмом).
            let queued = counters
                .queued_traces
                .fetch_add(1, Ordering::Relaxed)
                .saturating_add(1);
            counters
                .queue_high_water
                .fetch_max(queued, Ordering::Relaxed);
            let queued_spans = counters
                .queued_spans
                .fetch_add(spans, Ordering::Relaxed)
                .saturating_add(spans);
            counters
                .queued_spans_high_water
                .fetch_max(queued_spans, Ordering::Relaxed);
            counters.enqueued_traces.fetch_add(1, Ordering::Relaxed);
            permit.send(batch);
            true
        }
        Err(_) => {
            counters.dropped_traces.fetch_add(1, Ordering::Relaxed);
            false
        }
    }
}

/// Учесть извлечение пачки из очереди: уменьшить текущую глубину.
/// Вызывается worker-ом сразу после `recv`/`try_recv`; экспорт пачки, включая
/// неудачный, на глубину очереди уже не влияет. Насыщающее вычитание защищает
/// счётчик от обёртывания, если пачка пришла в канал в обход [`offer`].
fn account_dequeue(counters: &Counters, batch: &TraceBatch) {
    let spans = batch.spans.len();
    let _ = counters
        .queued_traces
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
            Some(value.saturating_sub(1))
        });
    let _ = counters
        .queued_spans
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
            Some(value.saturating_sub(spans))
        });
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
    /// Максимум спанов в одном батче (и одном POST/RPC).
    pub(crate) batch_spans: usize,
    /// Максимальная задержка сброса неполного батча.
    pub(crate) batch_interval: Duration,
    /// Число повторов после первой неудачной попытки (0..=10).
    pub(crate) export_retries: u32,
    /// Базовая задержка перед первым повтором; далее удваивается.
    pub(crate) export_backoff: Duration,
    /// Пользовательские корни TLS (заменяют webpki-roots), если заданы.
    pub(crate) custom_ca: Option<TraceCa>,
    pub(crate) counters: &'static Counters,
}

/// Причина сброса pending-батча; используется только для счётчиков.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FlushReason {
    Size,
    Interval,
    Shutdown,
}

/// При выходе worker-а (штатный дренаж, отмена или паника) receiver и все
/// оставшиеся в канале пачки уничтожаются. Сбрасываем текущую глубину, чтобы
/// она не замерла на ненулевом значении; high-water сохраняется как история.
struct QueueDepthReset<'a> {
    counters: &'a Counters,
}

impl Drop for QueueDepthReset<'_> {
    fn drop(&mut self) {
        self.counters.queued_traces.store(0, Ordering::Relaxed);
        self.counters.queued_spans.store(0, Ordering::Relaxed);
    }
}

/// Единственный worker экспортёра: копит пачки до `batch_spans` спанов или
/// `batch_interval`, отправляет OTLP (JSON, protobuf или gRPC), при закрытии
/// очереди досбрасывает остаток и выходит.
pub(crate) async fn run_worker(mut rx: mpsc::Receiver<TraceBatch>, cfg: WorkerConfig) {
    let _queue_depth_reset = QueueDepthReset {
        counters: cfg.counters,
    };
    let mut pending: Vec<TraceBatch> = Vec::new();
    let mut pending_spans = 0usize;
    let mut closed = false;
    // Конфигурация уже провалидирована; защита от нуля нужна только для
    // ручных WorkerConfig в тестах, чтобы не повесить worker.
    let max_batch_spans = cfg.batch_spans.max(1);
    let batch_interval = cfg.batch_interval.max(Duration::from_millis(1));
    let mut interval = tokio::time::interval(batch_interval);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval.tick().await;
    loop {
        if pending_spans >= max_batch_spans {
            flush_pending(&mut pending, &cfg, FlushReason::Size).await;
            pending_spans = 0;
        }
        if closed {
            break;
        }
        tokio::select! {
            msg = rx.recv() => match msg {
                Some(batch) => {
                    account_dequeue(cfg.counters, &batch);
                    if !pending.is_empty() && pending_spans + batch.spans.len() > max_batch_spans {
                        flush_pending(&mut pending, &cfg, FlushReason::Size).await;
                        pending_spans = 0;
                    }
                    pending_spans += batch.spans.len();
                    pending.push(batch);
                }
                None => closed = true,
            },
            _ = interval.tick() => {
                if !pending.is_empty() {
                    flush_pending(&mut pending, &cfg, FlushReason::Interval).await;
                    pending_spans = 0;
                }
            }
        }
        // Забираем уже готовые пачки без ожидания, ограничивая размер POST.
        while !closed && pending_spans < max_batch_spans {
            match rx.try_recv() {
                Ok(batch) => {
                    account_dequeue(cfg.counters, &batch);
                    if !pending.is_empty() && pending_spans + batch.spans.len() > max_batch_spans {
                        flush_pending(&mut pending, &cfg, FlushReason::Size).await;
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
    flush_pending(&mut pending, &cfg, FlushReason::Shutdown).await;
}

async fn flush_pending(pending: &mut Vec<TraceBatch>, cfg: &WorkerConfig, reason: FlushReason) {
    if pending.is_empty() {
        return;
    }
    let batches = std::mem::take(pending);
    let traces = batches.len() as u64;
    let spans: u64 = batches.iter().map(|batch| batch.spans.len() as u64).sum();
    cfg.counters.batches.fetch_add(1, Ordering::Relaxed);
    match reason {
        FlushReason::Size => cfg.counters.batches_size.fetch_add(1, Ordering::Relaxed),
        FlushReason::Interval => cfg
            .counters
            .batches_interval
            .fetch_add(1, Ordering::Relaxed),
        FlushReason::Shutdown => cfg
            .counters
            .batches_shutdown
            .fetch_add(1, Ordering::Relaxed),
    };
    cfg.counters
        .batch_spans_total
        .fetch_add(spans, Ordering::Relaxed);
    cfg.counters
        .max_batch_spans
        .fetch_max(spans, Ordering::Relaxed);
    cfg.counters
        .batch_spans_last
        .store(spans, Ordering::Relaxed);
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
    // Один раз кодируем тело батча; повторные попытки отправляют те же байты.
    let content_type = cfg.protocol.content_type();
    let payload = match cfg.protocol {
        TraceProtocol::Json => otlp_json(&batches, &cfg.service_name),
        TraceProtocol::Protobuf | TraceProtocol::Grpc => otlp_protobuf(&batches, &cfg.service_name),
    };
    let max_attempts = 1 + cfg.export_retries.min(MAX_EXPORT_RETRIES);
    // Число уже сделанных повторов: 0 — первая попытка.
    let mut attempt = 0u32;
    loop {
        // NGINR_TRACE_TIMEOUT_MS ограничивает каждую отдельную попытку, а не
        // весь батч: иначе после таймаута первой попытки на повтор не осталось
        // бы времени. Общая граница обеспечивается числом повторов, задержками
        // и внешним shutdown(timeout).
        let outcome = match cfg.protocol {
            TraceProtocol::Grpc => {
                match tokio::time::timeout(
                    cfg.timeout,
                    post_grpc(endpoint, payload.clone(), cfg.custom_ca.as_ref()),
                )
                .await
                {
                    Ok(result) => result.map_err(|failure| (failure, false)),
                    Err(_) => Err((ExportFailure::transient("timeout"), true)),
                }
            }
            TraceProtocol::Json | TraceProtocol::Protobuf => {
                match tokio::time::timeout(
                    cfg.timeout,
                    post_otlp(
                        endpoint,
                        content_type,
                        payload.clone(),
                        cfg.custom_ca.as_ref(),
                    ),
                )
                .await
                {
                    Ok(result) => result.map_err(|failure| (failure, false)),
                    Err(_) => Err((ExportFailure::transient("timeout"), true)),
                }
            }
        };
        match outcome {
            Ok(()) => {
                cfg.counters
                    .exported_traces
                    .fetch_add(traces, Ordering::Relaxed);
                cfg.counters
                    .exported_spans
                    .fetch_add(spans, Ordering::Relaxed);
                return;
            }
            Err((failure, timed_out)) => {
                let can_retry = failure.is_transient() && attempt + 1 < max_attempts;
                if can_retry {
                    let delay = retry_delay(cfg.export_backoff, attempt);
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    attempt += 1;
                    // Счётчик растёт только при фактически начатом повторе:
                    // отмена worker-а во время backoff не завышает статистику.
                    cfg.counters.export_retries.fetch_add(1, Ordering::Relaxed);
                    tracing::debug!(
                        target: "trace",
                        attempt = attempt + 1,
                        max_attempts,
                        "OTLP: повторная попытка экспорта"
                    );
                    continue;
                }
                // Одна неудача батча после всех попыток = один failed_exports.
                cfg.counters.failed_exports.fetch_add(1, Ordering::Relaxed);
                if cfg.export_retries.min(MAX_EXPORT_RETRIES) > 0 && attempt + 1 >= max_attempts {
                    cfg.counters
                        .export_retry_exhausted
                        .fetch_add(1, Ordering::Relaxed);
                }
                if timed_out {
                    tracing::debug!(
                        target: "trace",
                        attempts = attempt + 1,
                        "OTLP: экспорт превысил таймаут"
                    );
                } else {
                    tracing::debug!(
                        target: "trace",
                        reason = %failure.reason(),
                        attempts = attempt + 1,
                        "OTLP: экспорт не удался"
                    );
                }
                return;
            }
        }
    }
}

/// Экспоненциальная задержка перед следующей попыткой: `base * 2^retry_index`,
/// каждая отдельная задержка ограничена `MAX_EXPORT_BACKOFF_MS` (60 с), как
/// и значение из окружения. `retry_index = 0` — задержка перед первым повтором.
pub(super) fn retry_delay(base: Duration, retry_index: u32) -> Duration {
    let base_ms = u64::try_from(base.as_millis())
        .unwrap_or(MAX_EXPORT_BACKOFF_MS)
        .min(MAX_EXPORT_BACKOFF_MS);
    let factor = 1u64 << retry_index.min(31);
    let delay_ms = base_ms.saturating_mul(factor).min(MAX_EXPORT_BACKOFF_MS);
    Duration::from_millis(delay_ms)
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
    build_test_root_full_with_vendor(
        name,
        request_id,
        parent,
        remote,
        local_head_sampled,
        slow_ms,
        max_spans,
        tail,
        None,
    )
}

/// Тестовый конструктор root-спана с явной vendor-записью tracestate.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_test_root_full_with_vendor(
    name: &'static str,
    request_id: u64,
    parent: Option<TraceContext>,
    remote: RemoteState,
    local_head_sampled: bool,
    slow_ms: u64,
    max_spans: usize,
    tail: TraceTail,
    tracestate_vendor: Option<&str>,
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
        tracestate_vendor,
        Emit::Capture(Arc::clone(&sink)),
    );
    (span, sink)
}
