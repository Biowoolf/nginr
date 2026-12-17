//! Текстовая экспозиция Prometheus 0.0.4 по снимку счётчиков.

use std::fmt::Write as _;

use super::snapshot::{
    snapshot, CacheMetrics, HistogramKind, OtelMetrics, Snapshot, HISTOGRAM_NAMES,
};
use crate::config::Config;
use crate::extra::Live;
use crate::proxy::CacheStats;

/// Content-Type текстовой экспозиции Prometheus 0.0.4.
pub(crate) const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// HELP-описания гистограмм; индекс совпадает с `HISTOGRAM_NAMES`.
const HISTOGRAM_HELP: [&str; HistogramKind::COUNT] = [
    "HTTP request duration in milliseconds until response body completion or abort.",
    "HTTP request duration in milliseconds for responses with status class 1xx.",
    "HTTP request duration in milliseconds for responses with status class 2xx.",
    "HTTP request duration in milliseconds for responses with status class 3xx.",
    "HTTP request duration in milliseconds for responses with status class 4xx.",
    "HTTP request duration in milliseconds for responses with status class 5xx.",
    "HTTP request duration in milliseconds for responses with other status class.",
    "Proxy new upstream TCP connect duration in milliseconds.",
    "Proxy duration in milliseconds from dispatch start to response headers.",
    "Proxy response body phase duration in milliseconds from headers to body end, error or abort.",
    "gRPC new upstream connection (connect and handshake) duration in milliseconds.",
    "gRPC duration in milliseconds from send_request to response headers.",
    "gRPC response body phase duration in milliseconds from headers to body end, error or abort.",
    "Cache lookup duration in milliseconds (all outcomes, bypass excluded).",
    "Cache store duration in milliseconds (buffered write or streaming store task).",
];

/// Текстовая экспозиция Prometheus 0.0.4 по текущему снимку счётчиков.
///
/// Значения те же, что в `snapshot_json`; текст заканчивается переводом строки.
/// Перцентильные gauge-серии приближённые (верхняя граница корзины), при
/// отсутствии наблюдений имеют значение NaN.
pub(crate) fn prometheus_text(live: &Live, config: &Config) -> String {
    let snapshot = snapshot(live, config);
    let mut out = String::with_capacity(32 * 1024);
    write_prometheus(&mut out, &snapshot);
    out
}

/// Экранирование значения label по текстовому формату Prometheus:
/// обратный слэш, двойная кавычка и перевод строки.
pub(super) fn escape_label_value(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

fn write_family_header(out: &mut String, name: &str, help: &str, kind: &str) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {kind}");
}

/// Строка сэмпла: `name{label="escaped",...} value\n`.
fn write_metric(
    out: &mut String,
    name: &str,
    labels: &[(&str, &str)],
    value: impl std::fmt::Display,
) {
    let _ = out.write_str(name);
    if !labels.is_empty() {
        let _ = out.write_char('{');
        for (index, (label, label_value)) in labels.iter().enumerate() {
            if index > 0 {
                let _ = out.write_char(',');
            }
            let _ = out.write_str(label);
            let _ = out.write_str("=\"");
            let _ = out.write_str(&escape_label_value(label_value));
            let _ = out.write_char('"');
        }
        let _ = out.write_char('}');
    }
    let _ = writeln!(out, " {value}");
}

fn write_cache_family(
    out: &mut String,
    name: &str,
    help: &str,
    kind: &str,
    caches: &[CacheMetrics],
    value: impl Fn(&CacheStats) -> u64,
) {
    write_family_header(out, name, help, kind);
    for cache in caches {
        write_metric(
            out,
            name,
            &[("cache_zone", cache.name.as_str())],
            value(&cache.stats),
        );
    }
}

fn write_indexed_family<T>(
    out: &mut String,
    name: &str,
    help: &str,
    kind: &str,
    label: &str,
    items: &[T],
    value: impl Fn(&T) -> u64,
) {
    write_family_header(out, name, help, kind);
    for (index, item) in items.iter().enumerate() {
        let index = index.to_string();
        write_metric(out, name, &[(label, index.as_str())], value(item));
    }
}

fn write_prometheus(out: &mut String, snapshot: &Snapshot) {
    // --- HTTP ---
    let http = &snapshot.http;
    write_family_header(
        out,
        "nginr_http_requests_total",
        "HTTP requests accepted for handling.",
        "counter",
    );
    write_metric(out, "nginr_http_requests_total", &[], http.requests);
    write_family_header(
        out,
        "nginr_http_accepts_total",
        "Client connections accepted by the server.",
        "counter",
    );
    write_metric(out, "nginr_http_accepts_total", &[], http.accepts);
    write_family_header(
        out,
        "nginr_http_handled_total",
        "Accepted connections taken into handling.",
        "counter",
    );
    write_metric(out, "nginr_http_handled_total", &[], http.handled);
    write_family_header(
        out,
        "nginr_http_active",
        "HTTP connections currently active.",
        "gauge",
    );
    write_metric(out, "nginr_http_active", &[], http.active);
    write_family_header(
        out,
        "nginr_http_responses_total",
        "Final HTTP responses by status class.",
        "counter",
    );
    for (class, value) in [
        ("1xx", http.responses.c1xx),
        ("2xx", http.responses.c2xx),
        ("3xx", http.responses.c3xx),
        ("4xx", http.responses.c4xx),
        ("5xx", http.responses.c5xx),
        ("other", http.responses.other),
    ] {
        write_metric(
            out,
            "nginr_http_responses_total",
            &[("class", class)],
            value,
        );
    }

    // --- Кэш: одна серия на уникальную CacheZone, label cache_zone. ---
    let caches = &snapshot.caches;
    write_cache_family(
        out,
        "nginr_cache_hot_hits_total",
        "Hot cache tier hits.",
        "counter",
        caches,
        |stats| stats.hot_hits,
    );
    write_cache_family(
        out,
        "nginr_cache_disk_hits_total",
        "Disk cache hits.",
        "counter",
        caches,
        |stats| stats.disk_hits,
    );
    write_cache_family(
        out,
        "nginr_cache_hot_inserted_total",
        "Entries inserted into the hot cache tier.",
        "counter",
        caches,
        |stats| stats.hot_inserted,
    );
    write_cache_family(
        out,
        "nginr_cache_hot_evicted_total",
        "Hot cache tier entries evicted.",
        "counter",
        caches,
        |stats| stats.hot_evicted,
    );
    write_cache_family(
        out,
        "nginr_cache_hot_replaced_total",
        "Hot cache tier entries replaced.",
        "counter",
        caches,
        |stats| stats.hot_replaced,
    );
    write_cache_family(
        out,
        "nginr_cache_hot_expired_total",
        "Hot cache tier entries expired.",
        "counter",
        caches,
        |stats| stats.hot_expired,
    );
    write_cache_family(
        out,
        "nginr_cache_hot_bytes",
        "Bytes currently stored in the hot cache tier.",
        "gauge",
        caches,
        |stats| stats.hot_bytes,
    );
    write_cache_family(
        out,
        "nginr_cache_hot_entries",
        "Entries currently stored in the hot cache tier.",
        "gauge",
        caches,
        |stats| stats.hot_entries,
    );
    write_cache_family(
        out,
        "nginr_cache_hot_budget",
        "Configured hot cache tier budget in bytes.",
        "gauge",
        caches,
        |stats| stats.hot_budget,
    );
    write_cache_family(
        out,
        "nginr_cache_hot_max_entry",
        "Maximum cached body size in bytes for the hot tier.",
        "gauge",
        caches,
        |stats| stats.hot_max_entry,
    );

    // --- gRPC-пулы: label pool = индекс в снимке, без адресов. ---
    let pools = &snapshot.grpc_pools;
    write_indexed_family(
        out,
        "nginr_grpc_pool_opens_total",
        "Successful new gRPC pool connections.",
        "counter",
        "pool",
        pools,
        |pool| pool.snapshot.opens,
    );
    write_indexed_family(
        out,
        "nginr_grpc_pool_reuses_total",
        "gRPC pool connections reused from idle.",
        "counter",
        "pool",
        pools,
        |pool| pool.snapshot.reuses,
    );
    write_indexed_family(
        out,
        "nginr_grpc_pool_evictions_total",
        "gRPC pool entries evicted.",
        "counter",
        "pool",
        pools,
        |pool| pool.snapshot.evictions,
    );
    write_indexed_family(
        out,
        "nginr_grpc_pool_evicted_stale_total",
        "gRPC pool stale evictions for an unknown generation.",
        "counter",
        "pool",
        pools,
        |pool| pool.snapshot.evicted_stale,
    );
    write_indexed_family(
        out,
        "nginr_grpc_pool_idle_expired_total",
        "gRPC pool idle connections evicted by TTL.",
        "counter",
        "pool",
        pools,
        |pool| pool.snapshot.idle_expired,
    );
    write_indexed_family(
        out,
        "nginr_grpc_pool_idle_closed_total",
        "gRPC pool idle connections evicted because they were closed or not ready.",
        "counter",
        "pool",
        pools,
        |pool| pool.snapshot.idle_closed,
    );
    write_indexed_family(
        out,
        "nginr_grpc_pool_attempts_total",
        "gRPC upstream attempts, including retries by address.",
        "counter",
        "pool",
        pools,
        |pool| pool.snapshot.attempts_total,
    );
    write_indexed_family(
        out,
        "nginr_grpc_pool_retries_total",
        "gRPC retries to the next address.",
        "counter",
        "pool",
        pools,
        |pool| pool.snapshot.retries_total,
    );
    write_indexed_family(
        out,
        "nginr_grpc_pool_connect_failures_total",
        "gRPC new connection failures.",
        "counter",
        "pool",
        pools,
        |pool| pool.snapshot.connect_failures,
    );
    write_indexed_family(
        out,
        "nginr_grpc_pool_connect_timeouts_total",
        "gRPC new connection timeouts.",
        "counter",
        "pool",
        pools,
        |pool| pool.snapshot.connect_timeouts,
    );
    write_indexed_family(
        out,
        "nginr_grpc_pool_send_failures_total",
        "gRPC send_request failures before response headers.",
        "counter",
        "pool",
        pools,
        |pool| pool.snapshot.send_failures,
    );
    write_indexed_family(
        out,
        "nginr_grpc_pool_send_timeouts_total",
        "gRPC send_request timeouts before response headers.",
        "counter",
        "pool",
        pools,
        |pool| pool.snapshot.send_timeouts,
    );
    write_indexed_family(
        out,
        "nginr_grpc_pool_responses_total",
        "gRPC responses whose headers were received.",
        "counter",
        "pool",
        pools,
        |pool| pool.snapshot.responses_total,
    );
    write_indexed_family(
        out,
        "nginr_grpc_pool_connect_micros_total",
        "Total gRPC new connection time in microseconds.",
        "counter",
        "pool",
        pools,
        |pool| pool.snapshot.connect_micros_total,
    );
    write_indexed_family(
        out,
        "nginr_grpc_pool_connect_count_total",
        "Number of measured gRPC new connection attempts.",
        "counter",
        "pool",
        pools,
        |pool| pool.snapshot.connect_count,
    );
    write_indexed_family(
        out,
        "nginr_grpc_pool_headers_micros_total",
        "Total gRPC time from send_request to response headers in microseconds.",
        "counter",
        "pool",
        pools,
        |pool| pool.snapshot.headers_micros_total,
    );
    write_indexed_family(
        out,
        "nginr_grpc_pool_headers_count_total",
        "Number of gRPC responses with measured response headers.",
        "counter",
        "pool",
        pools,
        |pool| pool.snapshot.headers_count,
    );
    write_indexed_family(
        out,
        "nginr_grpc_pool_addrs",
        "Configured upstream addresses for the gRPC pool.",
        "gauge",
        "pool",
        pools,
        |pool| pool.addrs as u64,
    );

    // --- Proxy-локации: label proxy = индекс в снимке, без адресов. ---
    let proxies = &snapshot.proxy_upstreams;
    write_indexed_family(
        out,
        "nginr_proxy_requests_total",
        "Proxy drive calls for ordinary client requests (cache hits included).",
        "counter",
        "proxy",
        proxies,
        |proxy| proxy.requests_total,
    );
    write_indexed_family(
        out,
        "nginr_proxy_attempts_total",
        "Proxy send_once calls, including retries and mirror hops.",
        "counter",
        "proxy",
        proxies,
        |proxy| proxy.attempts_total,
    );
    write_indexed_family(
        out,
        "nginr_proxy_retries_total",
        "Proxy attempts retried after a failure.",
        "counter",
        "proxy",
        proxies,
        |proxy| proxy.retries_total,
    );
    write_indexed_family(
        out,
        "nginr_proxy_connect_failures_total",
        "Proxy new upstream connection failures.",
        "counter",
        "proxy",
        proxies,
        |proxy| proxy.connect_failures,
    );
    write_indexed_family(
        out,
        "nginr_proxy_connect_timeouts_total",
        "Proxy new upstream connection timeouts.",
        "counter",
        "proxy",
        proxies,
        |proxy| proxy.connect_timeouts,
    );
    write_indexed_family(
        out,
        "nginr_proxy_send_failures_total",
        "Proxy failures sending the request or receiving response headers.",
        "counter",
        "proxy",
        proxies,
        |proxy| proxy.send_failures,
    );
    write_indexed_family(
        out,
        "nginr_proxy_send_timeouts_total",
        "Proxy timeouts before response headers.",
        "counter",
        "proxy",
        proxies,
        |proxy| proxy.send_timeouts,
    );
    write_indexed_family(
        out,
        "nginr_proxy_responses_total",
        "Proxy upstream response headers received.",
        "counter",
        "proxy",
        proxies,
        |proxy| proxy.responses_total,
    );
    write_indexed_family(
        out,
        "nginr_proxy_connect_micros_total",
        "Total proxy new upstream connection time in microseconds.",
        "counter",
        "proxy",
        proxies,
        |proxy| proxy.connect_micros_total,
    );
    write_indexed_family(
        out,
        "nginr_proxy_connect_count_total",
        "Number of measured proxy new upstream connection attempts.",
        "counter",
        "proxy",
        proxies,
        |proxy| proxy.connect_count,
    );
    write_indexed_family(
        out,
        "nginr_proxy_headers_micros_total",
        "Total proxy time from dispatch start to response headers in microseconds.",
        "counter",
        "proxy",
        proxies,
        |proxy| proxy.headers_micros_total,
    );
    write_indexed_family(
        out,
        "nginr_proxy_headers_count_total",
        "Number of proxy responses with measured response headers.",
        "counter",
        "proxy",
        proxies,
        |proxy| proxy.headers_count,
    );

    // --- Трассировка ---
    let trace = &snapshot.trace;
    write_family_header(
        out,
        "nginr_trace_enabled",
        "Whether tracing is enabled (0 or 1).",
        "gauge",
    );
    write_metric(out, "nginr_trace_enabled", &[], u64::from(trace.enabled));
    for (name, help, value) in [
        (
            "nginr_trace_queue_depth",
            "Trace batches currently waiting in the exporter queue, excluding the worker pending buffer.",
            trace.queued_traces,
        ),
        (
            "nginr_trace_queue_spans",
            "Spans currently waiting in queued trace batches, excluding the worker pending buffer.",
            trace.queued_spans,
        ),
        (
            "nginr_trace_queue_high_water",
            "Maximum number of trace batches observed in the exporter queue.",
            trace.queue_high_water,
        ),
        (
            "nginr_trace_queue_spans_high_water",
            "Maximum number of spans observed in the exporter queue.",
            trace.queued_spans_high_water,
        ),
        (
            "nginr_trace_max_batch_spans",
            "Maximum spans observed in one flushed trace batch.",
            trace.max_batch_spans,
        ),
        (
            "nginr_trace_batch_spans_last",
            "Spans in the most recently flushed trace batch (0 before the first flush).",
            trace.batch_spans_last,
        ),
    ] {
        write_family_header(out, name, help, "gauge");
        write_metric(out, name, &[], value);
    }
    for (name, help, value) in [
        (
            "nginr_trace_enqueued_traces",
            "Trace batches accepted into the exporter queue.",
            trace.enqueued_traces,
        ),
        (
            "nginr_trace_exported_traces",
            "Trace batches successfully exported or buffered.",
            trace.exported_traces,
        ),
        (
            "nginr_trace_dropped_traces",
            "Trace batches dropped because the queue overflowed or closed.",
            trace.dropped_traces,
        ),
        (
            "nginr_trace_failed_exports",
            "Trace batches whose export ultimately failed after all allowed attempts.",
            trace.failed_exports,
        ),
        (
            "nginr_trace_export_retries_total",
            "Retry trace export attempts started after an unsuccessful attempt.",
            trace.export_retries,
        ),
        (
            "nginr_trace_export_retry_exhausted_total",
            "Failed trace batches that used the entire configured retry budget.",
            trace.export_retry_exhausted,
        ),
        (
            "nginr_trace_dropped_spans",
            "Spans dropped because of the per-trace span limit.",
            trace.dropped_spans,
        ),
        (
            "nginr_trace_exported_spans",
            "Spans included in successfully exported trace batches.",
            trace.exported_spans,
        ),
        (
            "nginr_trace_batches_total",
            "Completed trace batch flushes, including failed export attempts and internal buffering.",
            trace.batches,
        ),
        (
            "nginr_trace_batch_spans_total",
            "Spans in all flushed trace batches, including failed export attempts.",
            trace.batch_spans_total,
        ),
    ] {
        write_family_header(out, name, help, "counter");
        write_metric(out, name, &[], value);
    }
    write_family_header(
        out,
        "nginr_trace_batch_flushes_total",
        "Trace batch flushes by trigger: batch size, interval timer or shutdown drain.",
        "counter",
    );
    for (reason, value) in [
        ("size", trace.batches_size),
        ("interval", trace.batches_interval),
        ("shutdown", trace.batches_shutdown),
    ] {
        write_metric(
            out,
            "nginr_trace_batch_flushes_total",
            &[("reason", reason)],
            value,
        );
    }

    write_otel_prometheus(out, &snapshot.otel);

    // --- Гистограммы: все 15 семейств, имена с префиксом nginr_. ---
    for (index, name) in HISTOGRAM_NAMES.iter().enumerate() {
        let full = format!("nginr_{name}");
        let Some(histogram) = snapshot.histograms.get(name) else {
            continue;
        };
        write_family_header(out, &full, HISTOGRAM_HELP[index], "histogram");
        let bucket_name = format!("{full}_bucket");
        for bucket in &histogram.buckets {
            let le = match bucket.le {
                Some(bound) => bound.to_string(),
                None => "+Inf".to_string(),
            };
            write_metric(out, &bucket_name, &[("le", le.as_str())], bucket.count);
        }
        write_metric(out, &format!("{full}_sum"), &[], histogram.sum_ms);
        write_metric(out, &format!("{full}_count"), &[], histogram.count);
        for (suffix, percentile) in [
            ("p50", histogram.p50_ms),
            ("p95", histogram.p95_ms),
            ("p99", histogram.p99_ms),
        ] {
            let gauge = format!("{full}_{suffix}");
            let help =
                format!("Approximate {suffix} upper bound in milliseconds (NaN when count is 0).");
            write_family_header(out, &gauge, &help, "gauge");
            match percentile {
                Some(bound) => write_metric(out, &gauge, &[], bound),
                None => write_metric(out, &gauge, &[], "NaN"),
            }
        }
    }
}

/// OTel-счётчики nginx-профиля. Семейства всегда присутствуют (нулевые, пока
/// OTel не инициализирован), чтобы алерты и дашборды не зависели от наличия
/// трафика или exporter'а.
pub(super) fn write_otel_prometheus(out: &mut String, otel: &OtelMetrics) {
    for (name, help, value) in [
        (
            "nginr_otel_batches_sent_total",
            "OTel trace batches successfully exported via OTLP/gRPC.",
            otel.batches_sent,
        ),
        (
            "nginr_otel_spans_sent_total",
            "OTel spans included in successfully exported gRPC batches.",
            otel.spans_sent,
        ),
        (
            "nginr_otel_export_errors_total",
            "OTel gRPC export attempts that failed or timed out.",
            otel.export_errors,
        ),
        (
            "nginr_otel_dropped_spans_total",
            "OTel spans dropped because the exporter queue overflowed or was closed.",
            otel.dropped_spans,
        ),
        (
            "nginr_otel_dropped_attributes_total",
            "OTel span attributes omitted because they failed validation or limits.",
            otel.dropped_attributes,
        ),
        (
            "nginr_otel_dropped_span_records_total",
            "OTel spans omitted because the final span name was invalid or could not be expanded.",
            otel.dropped_span_records,
        ),
    ] {
        write_family_header(out, name, help, "counter");
        write_metric(out, name, &[], value);
    }
}
