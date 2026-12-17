//! Гистограммы и снимок счётчиков (модель данных JSON-снимка).

use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

use serde::Serialize;

use crate::config::Config;
use crate::extra::Live;
use crate::grpc::PoolSnapshot;
use crate::hist::{Histogram, HistogramSnapshot};
use crate::proxy::{CacheStats, ProxyProgressSnapshot};

/// Идентификаторы гистограмм. Порядок совпадает с `HISTOGRAM_NAMES` и `HISTOGRAMS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub(crate) enum HistogramKind {
    HttpRequest = 0,
    HttpRequest1xx,
    HttpRequest2xx,
    HttpRequest3xx,
    HttpRequest4xx,
    HttpRequest5xx,
    HttpRequestOther,
    ProxyConnect,
    ProxyHeaders,
    ProxyBody,
    GrpcConnect,
    GrpcHeaders,
    GrpcBody,
    CacheLookup,
    CacheStore,
}

impl HistogramKind {
    pub(super) const COUNT: usize = 15;
}

/// Имена гистограмм в JSON; индекс = discriminant `HistogramKind`.
pub(crate) const HISTOGRAM_NAMES: [&str; HistogramKind::COUNT] = [
    "http_request_duration_ms",
    "http_request_duration_ms_1xx",
    "http_request_duration_ms_2xx",
    "http_request_duration_ms_3xx",
    "http_request_duration_ms_4xx",
    "http_request_duration_ms_5xx",
    "http_request_duration_ms_other",
    "proxy_connect_duration_ms",
    "proxy_headers_duration_ms",
    "proxy_body_duration_ms",
    "grpc_connect_duration_ms",
    "grpc_headers_duration_ms",
    "grpc_body_duration_ms",
    "cache_lookup_duration_ms",
    "cache_store_duration_ms",
];

/// Глобальный реестр: только атомарные гистограммы, без блокировок на hot path.
static HISTOGRAMS: [Histogram; HistogramKind::COUNT] =
    [const { Histogram::new() }; HistogramKind::COUNT];

fn histogram(kind: HistogramKind) -> &'static Histogram {
    &HISTOGRAMS[kind as usize]
}

/// Учитывает наблюдение гистограммы в миллисекундах. Без аллокаций.
pub(crate) fn observe_ms(kind: HistogramKind, ms: u64) {
    histogram(kind).observe_ms(ms);
}

/// Учитывает наблюдение в микросекундах; в гистограмму пишутся целые мс.
pub(crate) fn observe_micros(kind: HistogramKind, micros: u64) {
    observe_ms(kind, micros / 1_000);
}

/// Учитывает длительность от уже снятого `Instant`.
pub(crate) fn observe_duration(kind: HistogramKind, started: Instant) {
    let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    observe_ms(kind, ms);
}

/// HTTP-ответ: общая длительность запроса и гистограмма класса статуса.
/// `duration_ms` уже посчитан вызывающим (без второго `Instant::now`).
pub(crate) fn observe_http_response(status: u16, duration_ms: u64) {
    let class = match status {
        100..=199 => HistogramKind::HttpRequest1xx,
        200..=299 => HistogramKind::HttpRequest2xx,
        300..=399 => HistogramKind::HttpRequest3xx,
        400..=499 => HistogramKind::HttpRequest4xx,
        500..=599 => HistogramKind::HttpRequest5xx,
        _ => HistogramKind::HttpRequestOther,
    };
    observe_ms(HistogramKind::HttpRequest, duration_ms);
    observe_ms(class, duration_ms);
}

/// Таймер фазы для структур с `Drop`: пишет длительность ровно один раз.
pub(crate) struct PhaseTimer {
    kind: HistogramKind,
    started: Instant,
    done: bool,
}

impl PhaseTimer {
    pub(crate) fn start(kind: HistogramKind) -> Self {
        Self {
            kind,
            started: Instant::now(),
            done: false,
        }
    }

    /// Останавливает таймер и записывает наблюдение; повторный вызов — no-op.
    pub(crate) fn finish(&mut self) {
        if self.done {
            return;
        }
        self.done = true;
        observe_duration(self.kind, self.started);
    }
}

impl Drop for PhaseTimer {
    fn drop(&mut self) {
        self.finish();
    }
}

/// Снимок одной гистограммы (тесты/диагностика).
#[cfg(test)]
pub(crate) fn histogram_snapshot(kind: HistogramKind) -> HistogramSnapshot {
    histogram(kind).snapshot()
}

fn histograms_snapshot() -> BTreeMap<&'static str, HistogramSnapshot> {
    HISTOGRAM_NAMES
        .iter()
        .enumerate()
        .map(|(index, name)| (*name, HISTOGRAMS[index].snapshot()))
        .collect()
}

#[derive(Debug, Serialize)]
pub(super) struct ResponseMetrics {
    #[serde(rename = "1xx")]
    pub(super) c1xx: u64,
    #[serde(rename = "2xx")]
    pub(super) c2xx: u64,
    #[serde(rename = "3xx")]
    pub(super) c3xx: u64,
    #[serde(rename = "4xx")]
    pub(super) c4xx: u64,
    #[serde(rename = "5xx")]
    pub(super) c5xx: u64,
    pub(super) other: u64,
}

#[derive(Debug, Serialize)]
pub(super) struct HttpMetrics {
    pub(super) active: u64,
    pub(super) accepts: u64,
    pub(super) handled: u64,
    pub(super) requests: u64,
    pub(super) responses: ResponseMetrics,
}

#[derive(Debug, Serialize)]
pub(super) struct CacheMetrics {
    pub(super) name: String,
    pub(super) stats: CacheStats,
}

#[derive(Debug, Serialize)]
pub(super) struct GrpcPoolMetrics {
    #[serde(flatten)]
    pub(super) snapshot: PoolSnapshot,
    /// Число настроенных адресов апстрима; сами адреса не выводятся.
    pub(super) addrs: usize,
}

/// Счётчики трассировки из `crate::trace::stats()`.
#[derive(Debug, Clone, Copy, Serialize)]
pub(super) struct TraceMetrics {
    pub(super) enabled: bool,
    pub(super) enqueued_traces: u64,
    pub(super) exported_traces: u64,
    pub(super) dropped_traces: u64,
    pub(super) failed_exports: u64,
    pub(super) export_retries: u64,
    pub(super) export_retry_exhausted: u64,
    pub(super) dropped_spans: u64,
    pub(super) exported_spans: u64,
    pub(super) queued_traces: u64,
    pub(super) queued_spans: u64,
    pub(super) queue_high_water: u64,
    pub(super) queued_spans_high_water: u64,
    pub(super) batches: u64,
    pub(super) batches_size: u64,
    pub(super) batches_interval: u64,
    pub(super) batches_shutdown: u64,
    pub(super) batch_spans_total: u64,
    pub(super) max_batch_spans: u64,
    pub(super) batch_spans_last: u64,
}

impl From<crate::trace::TraceStats> for TraceMetrics {
    fn from(stats: crate::trace::TraceStats) -> Self {
        Self {
            enabled: stats.enabled,
            enqueued_traces: stats.enqueued_traces,
            exported_traces: stats.exported_traces,
            dropped_traces: stats.dropped_traces,
            failed_exports: stats.failed_exports,
            export_retries: stats.export_retries,
            export_retry_exhausted: stats.export_retry_exhausted,
            dropped_spans: stats.dropped_spans,
            exported_spans: stats.exported_spans,
            queued_traces: stats.queued_traces,
            queued_spans: stats.queued_spans,
            queue_high_water: stats.queue_high_water,
            queued_spans_high_water: stats.queued_spans_high_water,
            batches: stats.batches,
            batches_size: stats.batches_size,
            batches_interval: stats.batches_interval,
            batches_shutdown: stats.batches_shutdown,
            batch_spans_total: stats.batch_spans_total,
            max_batch_spans: stats.max_batch_spans,
            batch_spans_last: stats.batch_spans_last,
        }
    }
}

/// Счётчики nginx-профиля OTel из `crate::otel::stats()`.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub(super) struct OtelMetrics {
    pub(super) batches_sent: u64,
    pub(super) spans_sent: u64,
    pub(super) export_errors: u64,
    /// Span'ы, дропнутые очередью экспортёра (переполнение/закрытие).
    pub(super) dropped_spans: u64,
    /// Атрибуты, опущенные валидацией/лимитами span'а.
    pub(super) dropped_attributes: u64,
    /// Span'ы, опущенные из-за невалидного итогового имени/раскрытия.
    pub(super) dropped_span_records: u64,
}

impl From<crate::otel::OtelStats> for OtelMetrics {
    fn from(stats: crate::otel::OtelStats) -> Self {
        Self {
            batches_sent: stats.batches_sent,
            spans_sent: stats.spans_sent,
            export_errors: stats.export_errors,
            dropped_spans: stats.dropped_spans,
            dropped_attributes: stats.dropped_attributes,
            dropped_span_records: stats.dropped_span_records,
        }
    }
}

#[derive(Debug, Serialize)]
pub(super) struct Snapshot {
    pub(super) http: HttpMetrics,
    pub(super) caches: Vec<CacheMetrics>,
    pub(super) grpc_pools: Vec<GrpcPoolMetrics>,
    pub(super) proxy_upstreams: Vec<ProxyProgressSnapshot>,
    pub(super) histograms: BTreeMap<&'static str, HistogramSnapshot>,
    pub(super) trace: TraceMetrics,
    pub(super) otel: OtelMetrics,
}

fn http_metrics(live: &Live) -> HttpMetrics {
    HttpMetrics {
        active: live.active.load(Ordering::Relaxed) as u64,
        accepts: live.accepts.load(Ordering::Relaxed),
        handled: live.handled.load(Ordering::Relaxed),
        requests: live.requests.load(Ordering::Relaxed),
        responses: ResponseMetrics {
            c1xx: live.responses_1xx.load(Ordering::Relaxed),
            c2xx: live.responses_2xx.load(Ordering::Relaxed),
            c3xx: live.responses_3xx.load(Ordering::Relaxed),
            c4xx: live.responses_4xx.load(Ordering::Relaxed),
            c5xx: live.responses_5xx.load(Ordering::Relaxed),
            other: live.responses_other.load(Ordering::Relaxed),
        },
    }
}

/// Снимок без побочных эффектов: обходит sites/locations из `config` (включая
/// `others`) и собирает уникальные по Arc зоны кэша, пулы gRPC и счётчики Proxy.
/// Дополнительно читает глобальные гистограммы и счётчики трассировки.
/// Порядок — первый встреченный.
pub(super) fn snapshot(live: &Live, config: &Config) -> Snapshot {
    let mut caches: Vec<CacheMetrics> = Vec::new();
    let mut seen_caches: HashSet<usize> = HashSet::new();
    let mut grpc_pools: Vec<GrpcPoolMetrics> = Vec::new();
    let mut seen_pools: HashSet<usize> = HashSet::new();
    let mut proxy_upstreams: Vec<ProxyProgressSnapshot> = Vec::new();
    let mut seen_proxies: HashSet<usize> = HashSet::new();
    let sites = config.sites.iter().chain(
        config
            .others
            .iter()
            .flat_map(|endpoint| endpoint.sites.iter()),
    );
    for site in sites {
        for location in &site.locations {
            if let Some(zone) = location
                .proxy
                .as_ref()
                .and_then(|proxy| proxy.cache.as_ref())
            {
                // Один CacheZone разделён между locations и клонами Config:
                // считаем его один раз по идентичности Arc, а не по имени.
                if seen_caches.insert(Arc::as_ptr(zone) as usize) {
                    caches.push(CacheMetrics {
                        name: zone.name().to_string(),
                        stats: zone.stats(),
                    });
                }
            }
            if let Some(grpc) = &location.grpc {
                // Клон Grpc делит пул; одинаковые адреса в разных пулах — разные пулы.
                if seen_pools.insert(grpc.pool_identity()) {
                    grpc_pools.push(GrpcPoolMetrics {
                        snapshot: grpc.pool_snapshot(),
                        addrs: grpc.addrs_count(),
                    });
                }
            }
            if let Some(proxy) = &location.proxy {
                // Клоны Proxy (включая mirror) делят Arc<ProxyStats>: один
                // location — одна запись. Адреса и имена апстримов не выводятся.
                if seen_proxies.insert(proxy.stats_identity()) {
                    proxy_upstreams.push(proxy.progress_stats());
                }
            }
        }
    }
    Snapshot {
        http: http_metrics(live),
        caches,
        grpc_pools,
        proxy_upstreams,
        histograms: histograms_snapshot(),
        trace: TraceMetrics::from(crate::trace::stats()),
        otel: OtelMetrics::from(crate::otel::stats()),
    }
}

/// Одна JSON-строка снимка счётчиков. Функция без побочных эффектов, пригодная
/// для тестов; читает только атомарные счётчики и статические имена.
pub(crate) fn snapshot_json(live: &Live, config: &Config) -> String {
    serde_json::to_string(&snapshot(live, config))
        .expect("сериализация снимка метрик не может завершиться ошибкой")
}
