//! Единственный OTel worker: batching, bounded queue и OTLP/gRPC.
//!
//! На запросе выполняется только `try_send` owned snapshot'а; сериализация,
//! сеть и таймауты — в этом worker'е. Повторов нет, ошибка RPC только
//! учитывается. Счётчики не содержат payload/метаданные.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use super::config::OtelGlobal;
use super::span::SpanRecord;
use super::{grpc, otlp};

const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Default)]
struct Counters {
    batches_sent: AtomicU64,
    spans_sent: AtomicU64,
    export_errors: AtomicU64,
    dropped_spans: AtomicU64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OtelStats {
    pub batches_sent: u64,
    pub spans_sent: u64,
    pub export_errors: u64,
    pub dropped_spans: u64,
    /// Атрибуты, опущенные при проверке имени/значения/лимитов span'а.
    pub dropped_attributes: u64,
    /// Span'ы, опущенные из-за невалидного итогового имени/ошибки раскрытия.
    pub dropped_span_records: u64,
}

struct Runtime {
    sender: mpsc::Sender<Message>,
    worker: JoinHandle<()>,
}

/// Общие cumulative-счётчики процесса. Они переживают shutdown worker'а и
/// сбрасываются только новым успешным `init` (новый OTel-экспортёр).
fn counters() -> &'static Counters {
    static COUNTERS: OnceLock<Counters> = OnceLock::new();
    COUNTERS.get_or_init(Counters::default)
}

fn reset_counters() {
    let counters = counters();
    counters.batches_sent.store(0, Ordering::Relaxed);
    counters.spans_sent.store(0, Ordering::Relaxed);
    counters.export_errors.store(0, Ordering::Relaxed);
    counters.dropped_spans.store(0, Ordering::Relaxed);
    crate::otel::span::DROPPED_ATTRIBUTES.store(0, Ordering::Relaxed);
    crate::otel::span::DROPPED_SPANS.store(0, Ordering::Relaxed);
}

fn runtime() -> &'static Mutex<Option<Runtime>> {
    static RUNTIME: OnceLock<Mutex<Option<Runtime>>> = OnceLock::new();
    RUNTIME.get_or_init(|| Mutex::new(None))
}

enum Message {
    Span(SpanRecord),
    Shutdown(oneshot::Sender<()>),
}

/// Запустить worker для http-уровневого exporter'а. Без exporter'а ничего не
/// делает; вызывать внутри Tokio runtime после загрузки конфига до bind.
pub fn init(global: &OtelGlobal) {
    let Some(exporter) = global.exporter.clone() else {
        return;
    };
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    // В канале — до batch_count полных батчей; ещё один (неполный) батч
    // накапливает worker. Итого ≤ batch_size * (batch_count + 1).
    let capacity = exporter
        .batch_size
        .saturating_mul(exporter.batch_count)
        .max(1);
    let (sender, receiver) = mpsc::channel(capacity);
    reset_counters();
    let worker_stats = counters();
    let global = global.clone();
    let worker = handle.spawn(async move {
        worker_loop(receiver, exporter, global, worker_stats).await;
    });
    let mut slot = runtime()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(old) = slot.take() {
        old.worker.abort();
    }
    *slot = Some(Runtime { sender, worker });
}

/// Неблокирующая постановка owned snapshot'а. Переполнение — дроп нового
/// span'а и счётчик; запрос не ждёт worker.
pub fn enqueue(span: SpanRecord) {
    let slot = runtime()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let Some(runtime) = slot.as_ref() else {
        return;
    };
    match runtime.sender.try_send(Message::Span(span)) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) | Err(mpsc::error::TrySendError::Closed(_)) => {
            counters().dropped_spans.fetch_add(1, Ordering::Relaxed);
        }
    }
}

pub fn stats() -> OtelStats {
    let counters = counters();
    OtelStats {
        batches_sent: counters.batches_sent.load(Ordering::Relaxed),
        spans_sent: counters.spans_sent.load(Ordering::Relaxed),
        export_errors: counters.export_errors.load(Ordering::Relaxed),
        dropped_spans: counters.dropped_spans.load(Ordering::Relaxed),
        dropped_attributes: crate::otel::span::DROPPED_ATTRIBUTES.load(Ordering::Relaxed),
        dropped_span_records: crate::otel::span::DROPPED_SPANS.load(Ordering::Relaxed),
    }
}

/// Bounded shutdown: просим worker слить накопленное и ждём не дольше
/// `timeout`, затем отменяем задачу.
pub async fn shutdown(timeout: Duration) {
    let Some(runtime) = runtime()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
    else {
        return;
    };
    let (ack_tx, ack_rx) = oneshot::channel();
    let sent = runtime.sender.send(Message::Shutdown(ack_tx)).await.is_ok();
    // Короткое замыкание сохраняет прежнее поведение: если сообщение не
    // отправлено, ack не ожидается; при таймауте/неотправке worker отменяется.
    let finished = sent && tokio::time::timeout(timeout, ack_rx).await.is_ok();
    if !finished {
        runtime.worker.abort();
    }
}

async fn flush(
    batch: &mut Vec<SpanRecord>,
    global: &OtelGlobal,
    exporter: &super::config::OtelExporter,
    stats: &Counters,
) {
    if batch.is_empty() {
        return;
    }
    let message = otlp::encode_request(global, batch);
    let spans = batch.len() as u64;
    batch.clear();
    let result = tokio::time::timeout(
        ATTEMPT_TIMEOUT,
        grpc::export(
            &exporter.endpoint,
            exporter.ca.as_ref(),
            &exporter.headers,
            message,
        ),
    )
    .await;
    match result {
        Ok(Ok(())) => {
            stats.batches_sent.fetch_add(1, Ordering::Relaxed);
            stats.spans_sent.fetch_add(spans, Ordering::Relaxed);
        }
        Ok(Err(())) | Err(_) => {
            stats.export_errors.fetch_add(1, Ordering::Relaxed);
        }
    }
}

async fn worker_loop(
    mut receiver: mpsc::Receiver<Message>,
    exporter: super::config::OtelExporter,
    global: OtelGlobal,
    stats: &'static Counters,
) {
    let batch_size = exporter.batch_size.max(1);
    let interval = exporter.interval;
    let mut pending: Vec<SpanRecord> = Vec::with_capacity(batch_size);
    let mut deadline: Option<tokio::time::Instant> = None;
    loop {
        let message = if pending.is_empty() {
            receiver.recv().await
        } else {
            let until = deadline.unwrap_or_else(|| tokio::time::Instant::now() + interval);
            match tokio::time::timeout_at(until, receiver.recv()).await {
                Ok(message) => message,
                Err(_) => {
                    flush(&mut pending, &global, &exporter, stats).await;
                    deadline = None;
                    continue;
                }
            }
        };
        match message {
            Some(Message::Span(span)) => {
                if pending.is_empty() {
                    deadline = Some(tokio::time::Instant::now() + interval);
                }
                pending.push(span);
                if pending.len() >= batch_size {
                    flush(&mut pending, &global, &exporter, stats).await;
                    deadline = None;
                }
            }
            Some(Message::Shutdown(ack)) => {
                let mut acked = false;
                while let Ok(message) = receiver.try_recv() {
                    match message {
                        Message::Span(span) => pending.push(span),
                        Message::Shutdown(other) => {
                            let _ = other.send(());
                            acked = true;
                        }
                    }
                }
                while !pending.is_empty() {
                    let end = batch_size.min(pending.len());
                    let mut batch: Vec<SpanRecord> = pending.drain(..end).collect();
                    flush(&mut batch, &global, &exporter, stats).await;
                }
                if !acked {
                    let _ = ack.send(());
                }
                return;
            }
            None => {
                while !pending.is_empty() {
                    let end = batch_size.min(pending.len());
                    let mut batch: Vec<SpanRecord> = pending.drain(..end).collect();
                    flush(&mut batch, &global, &exporter, stats).await;
                }
                return;
            }
        }
    }
}
