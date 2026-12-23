//! Модульные тесты метрик (перенесены из старого `metrics.rs` без изменения логики).

use super::config::MAX_TOKEN_LEN;
use super::prometheus::escape_label_value;
use super::snapshot::{OtelMetrics, TraceMetrics};
use super::*;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
fn config_from(text: &str) -> Config {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    crate::config::load(&path).unwrap()
}

fn number(value: &serde_json::Value) -> u64 {
    value
        .as_u64()
        .unwrap_or_else(|| panic!("ожидалось число: {value}"))
}

#[test]
fn interval_parser_is_off_for_absent_empty_and_zero() {
    assert_eq!(parse_interval_ms(None), Ok(None));
    assert_eq!(parse_interval_ms(Some("")), Ok(None));
    assert_eq!(parse_interval_ms(Some("   ")), Ok(None));
    assert_eq!(parse_interval_ms(Some("0")), Ok(None));
    assert_eq!(parse_interval_ms(Some(" 0 ")), Ok(None));
}

#[test]
fn interval_parser_accepts_valid_milliseconds_and_bounds() {
    assert_eq!(
        parse_interval_ms(Some("1000")),
        Ok(Some(Duration::from_millis(1_000)))
    );
    assert_eq!(
        parse_interval_ms(Some(" 5000 ")),
        Ok(Some(Duration::from_millis(5_000)))
    );
    assert_eq!(
        parse_interval_ms(Some("600000")),
        Ok(Some(Duration::from_millis(600_000)))
    );
}

#[test]
fn interval_parser_rejects_non_numbers_and_out_of_range() {
    for raw in [
        "abc",
        "-1",
        "1.5",
        "1000ms",
        "999",
        "600001",
        "999999999999999999999999999999",
    ] {
        let err = parse_interval_ms(Some(raw)).unwrap_err();
        assert!(
            err.contains(METRICS_INTERVAL_ENV),
            "{raw}: ошибка должна называть переменную: {err}"
        );
    }
}

fn metrics_config() -> Config {
    let dir = tempfile::tempdir().unwrap();
    let one = dir.path().join("one");
    let two = dir.path().join("two");
    let text = format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_cache_path {one} keys_zone=one:1m;\nproxy_cache_path {two} keys_zone=two:2m;\nupstream gu {{ server 127.0.0.1:15051; server 127.0.0.1:15052; }}\nserver {{\nlisten 127.0.0.1:0;\nlocation /a/ {{ proxy_cache one; proxy_pass http://127.0.0.1:1; }}\nlocation /b/ {{ proxy_cache one; proxy_pass http://127.0.0.1:2; }}\nlocation /c/ {{ proxy_cache two; proxy_pass http://127.0.0.1:3; }}\nlocation /g1/ {{ grpc_pass grpc://gu; }}\nlocation /g2/ {{ grpc_pass grpc://127.0.0.1:15053; }}\n}}\n}}\n",
            one = one.display(),
            two = two.display()
        );
    config_from(&text)
}

#[test]
fn snapshot_json_has_http_caches_and_grpc_pools_without_duplicates() {
    let mut config = metrics_config();
    // Клоны Site, как в Door/others, делят Arc зон и пулов: дублей быть не должно.
    let shadow = config.sites[0].clone();
    config.sites.push(shadow.clone());
    config.others.push(crate::config::Endpoint {
        listen: "127.0.0.1:1".parse().unwrap(),
        sites: vec![shadow],
        tls: None,
        http2: crate::config::Http2::default(),
        http3: crate::config::Http3::default(),
        proxy_protocol: false,
        backlog: None,
        ipv6only: None,
        reuseport: false,
        rcvbuf: None,
        sndbuf: None,
        so_keepalive: None,
    });

    let live = Live::new();
    live.active.store(7, Ordering::Relaxed);
    live.accepted();
    live.accepted();
    assert_eq!(
        live.request(),
        1,
        "request() выдаёт монотонный идентификатор"
    );
    live.request();
    live.request();
    for status in [101u16, 200, 204, 301, 404, 503, 999] {
        live.response(status);
    }

    let text = snapshot_json(&live, &config);
    assert!(!text.contains('\n'), "снимок должен быть одной строкой");
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();

    // http: все поля — числа, распределение ответов по классам.
    let http = &value["http"];
    assert_eq!(number(&http["active"]), 7);
    assert_eq!(number(&http["accepts"]), 2);
    assert_eq!(number(&http["handled"]), 2);
    assert_eq!(number(&http["requests"]), 3);
    assert_eq!(number(&http["responses"]["1xx"]), 1);
    assert_eq!(number(&http["responses"]["2xx"]), 2);
    assert_eq!(number(&http["responses"]["3xx"]), 1);
    assert_eq!(number(&http["responses"]["4xx"]), 1);
    assert_eq!(number(&http["responses"]["5xx"]), 1);
    assert_eq!(number(&http["responses"]["other"]), 1);

    // caches: две уникальные зоны, хотя locations и клоны Site повторяются.
    let caches = value["caches"].as_array().unwrap();
    assert_eq!(caches.len(), 2, "{caches:?}");
    assert_eq!(caches[0]["name"], "one");
    assert_eq!(caches[1]["name"], "two");
    let cache_fields = [
        "hot_hits",
        "disk_hits",
        "hot_inserted",
        "hot_evicted",
        "hot_replaced",
        "hot_expired",
        "hot_bytes",
        "hot_entries",
        "hot_budget",
        "hot_max_entry",
    ];
    for cache in caches {
        let stats = cache["stats"].as_object().unwrap();
        for field in cache_fields {
            assert!(stats.get(field).is_some(), "нет stats.{field}: {cache}");
            assert!(stats[field].is_u64(), "stats.{field} не число: {cache}");
        }
        assert_eq!(stats.len(), cache_fields.len(), "{cache}");
    }
    // Бюджет берётся из конфига, а не подставляется константой.
    assert_eq!(number(&caches[0]["stats"]["hot_budget"]), 1024 * 1024);
    assert_eq!(number(&caches[1]["stats"]["hot_budget"]), 2 * 1024 * 1024);
    assert_eq!(number(&caches[1]["stats"]["hot_max_entry"]), 1024 * 1024);

    // grpc_pools: два уникальных пула (named upstream из двух адресов и прямой).
    let pools = value["grpc_pools"].as_array().unwrap();
    assert_eq!(pools.len(), 2, "{pools:?}");
    assert_eq!(number(&pools[0]["addrs"]), 2);
    assert_eq!(number(&pools[1]["addrs"]), 1);
    let pool_fields = [
        "opens",
        "reuses",
        "evictions",
        "evicted_stale",
        "idle_expired",
        "idle_closed",
    ];
    for pool in pools {
        for field in pool_fields {
            assert!(
                pool[field].is_u64(),
                "grpc_pools[].{field} не число: {pool}"
            );
        }
    }

    // proxy_upstreams: три уникальные Proxy-локации (/a, /b, /c), хотя
    // кэш у /a и /b общий. Клоны Site и клон-зеркало дублей не дают.
    let proxies = value["proxy_upstreams"].as_array().unwrap();
    assert_eq!(proxies.len(), 3, "{proxies:?}");
    let proxy_fields = [
        "requests_total",
        "attempts_total",
        "retries_total",
        "connect_failures",
        "connect_timeouts",
        "send_failures",
        "send_timeouts",
        "responses_total",
        "connect_micros_total",
        "connect_count",
        "headers_micros_total",
        "headers_count",
    ];
    for proxy in proxies {
        let object = proxy.as_object().unwrap();
        assert_eq!(object.len(), proxy_fields.len(), "{proxy}");
        for field in proxy_fields {
            assert!(object.get(field).is_some(), "нет {field}: {proxy}");
            assert!(proxy[field].is_u64(), "{field} не число: {proxy}");
            assert_eq!(proxy[field].as_u64(), Some(0), "{field}: {proxy}");
        }
    }

    // Сверка с живыми accessor-ами: сериализуются те же значения.
    let zone = config.sites[0].locations[0]
        .proxy
        .as_ref()
        .unwrap()
        .cache
        .clone()
        .unwrap();
    let stats = zone.stats();
    assert_eq!(number(&caches[0]["stats"]["hot_budget"]), stats.hot_budget);
    assert_eq!(
        number(&caches[0]["stats"]["hot_max_entry"]),
        stats.hot_max_entry
    );
    let grpc = config.sites[0].locations[3].grpc.as_ref().unwrap();
    let pool = grpc.pool_snapshot();
    assert_eq!(number(&pools[0]["opens"]), pool.opens);
    assert_eq!(number(&pools[0]["reuses"]), pool.reuses);
    assert_eq!(number(&pools[0]["evictions"]), pool.evictions);

    // В снимок не попадают адреса апстримов, цели proxy_pass и пути кэша.
    assert!(!text.contains("127.0.0.1"), "{text}");
    assert!(!text.contains("15051"), "{text}");
}

/// Минимальный приёмник событий target `metrics` для проверки фоновой задачи.
#[derive(Clone, Default)]
struct Capture {
    events: Arc<std::sync::Mutex<Vec<BTreeMap<String, String>>>>,
}

struct Fields(BTreeMap<String, String>);

impl tracing::field::Visit for Fields {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0
            .insert(field.name().to_string(), format!("{value:?}"));
    }
}

impl tracing::Subscriber for Capture {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        if event.metadata().target() != "metrics" {
            return;
        }
        let mut fields = Fields(BTreeMap::new());
        event.record(&mut fields);
        self.events.lock().unwrap().push(fields.0);
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

#[tokio::test]
async fn periodic_task_emits_json_and_stops_with_final_snapshot() {
    let capture = Capture::default();
    let _guard = tracing::subscriber::set_default(capture.clone());
    let live = Live::new();
    live.accepted();
    let config = metrics_config();
    let stop = CancellationToken::new();
    let task = tokio::spawn(run_periodic(
        Duration::from_millis(10),
        Arc::clone(&live),
        config,
        stop.clone(),
    ));
    tokio::time::sleep(Duration::from_millis(40)).await;
    let before_stop = capture.events.lock().unwrap().len();
    assert!(
        before_stop >= 2,
        "ожидались периодические снимки: {before_stop}"
    );
    stop.cancel();
    tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .expect("задача должна завершиться по отмене")
        .unwrap();
    let events = capture.events.lock().unwrap().clone();
    assert!(
        events.len() > before_stop,
        "после отмены ожидался финальный снимок"
    );
    for event in &events {
        assert_eq!(
            event.get("message").map(String::as_str),
            Some("metrics"),
            "{event:?}"
        );
        let json = event.get("metrics").expect("нет поля metrics");
        let value: serde_json::Value = serde_json::from_str(json).unwrap();
        assert!(value["http"]["accepts"].is_u64());
        assert!(value["caches"].is_array());
        assert!(value["grpc_pools"].is_array());
        assert!(value["proxy_upstreams"].is_array());
    }
}

#[test]
fn histogram_names_match_kind_discriminants() {
    let expected = [
        (HistogramKind::HttpRequest, "http_request_duration_ms"),
        (
            HistogramKind::HttpRequest1xx,
            "http_request_duration_ms_1xx",
        ),
        (
            HistogramKind::HttpRequest2xx,
            "http_request_duration_ms_2xx",
        ),
        (
            HistogramKind::HttpRequest3xx,
            "http_request_duration_ms_3xx",
        ),
        (
            HistogramKind::HttpRequest4xx,
            "http_request_duration_ms_4xx",
        ),
        (
            HistogramKind::HttpRequest5xx,
            "http_request_duration_ms_5xx",
        ),
        (
            HistogramKind::HttpRequestOther,
            "http_request_duration_ms_other",
        ),
        (HistogramKind::ProxyConnect, "proxy_connect_duration_ms"),
        (HistogramKind::ProxyHeaders, "proxy_headers_duration_ms"),
        (HistogramKind::ProxyBody, "proxy_body_duration_ms"),
        (HistogramKind::GrpcConnect, "grpc_connect_duration_ms"),
        (HistogramKind::GrpcHeaders, "grpc_headers_duration_ms"),
        (HistogramKind::GrpcBody, "grpc_body_duration_ms"),
        (HistogramKind::CacheLookup, "cache_lookup_duration_ms"),
        (HistogramKind::CacheStore, "cache_store_duration_ms"),
    ];
    assert_eq!(expected.len(), HistogramKind::COUNT);
    assert_eq!(HISTOGRAM_NAMES.len(), expected.len());
    for (index, (kind, name)) in expected.iter().enumerate() {
        assert_eq!(*kind as usize, index);
        assert_eq!(HISTOGRAM_NAMES[index], *name);
    }
    let unique: std::collections::BTreeSet<_> = HISTOGRAM_NAMES.iter().collect();
    assert_eq!(unique.len(), HISTOGRAM_NAMES.len());
}

#[test]
fn snapshot_json_includes_histogram_shapes_and_trace_fields() {
    let config = metrics_config();
    let live = Live::new();
    let value: serde_json::Value = serde_json::from_str(&snapshot_json(&live, &config)).unwrap();
    let histograms = value["histograms"]
        .as_object()
        .expect("histograms — объект");
    assert_eq!(histograms.len(), HISTOGRAM_NAMES.len());
    for name in HISTOGRAM_NAMES {
        let histogram = histograms
            .get(name)
            .unwrap_or_else(|| panic!("нет гистограммы {name}"));
        assert!(histogram["count"].is_u64(), "{name}: {histogram}");
        assert!(histogram["sum_ms"].is_u64(), "{name}: {histogram}");
        let buckets = histogram["buckets"].as_array().unwrap();
        assert_eq!(buckets.len(), crate::hist::BUCKET_COUNT, "{name}");
        for (index, bucket) in buckets.iter().enumerate() {
            if index < crate::hist::FINITE_BUCKETS {
                assert_eq!(
                    bucket["le"].as_u64(),
                    Some(crate::hist::BUCKET_BOUNDS_MS[index]),
                    "{name}: {bucket}"
                );
            } else {
                assert!(bucket["le"].is_null(), "{name}: +Inf le=null: {bucket}");
            }
            assert!(bucket["count"].is_u64(), "{name}: {bucket}");
        }
        for field in ["p50_ms", "p95_ms", "p99_ms"] {
            assert!(
                histogram[field].is_u64() || histogram[field].is_null(),
                "{name}.{field}: {histogram}"
            );
        }
    }
    let trace = value["trace"].as_object().expect("trace — объект");
    assert_eq!(trace.len(), 20);
    assert!(trace["enabled"].is_boolean(), "{trace:?}");
    for field in [
        "enqueued_traces",
        "exported_traces",
        "dropped_traces",
        "failed_exports",
        "export_retries",
        "export_retry_exhausted",
        "dropped_spans",
        "exported_spans",
        "queued_traces",
        "queued_spans",
        "queue_high_water",
        "queued_spans_high_water",
        "batches",
        "batches_size",
        "batches_interval",
        "batches_shutdown",
        "batch_spans_total",
        "max_batch_spans",
        "batch_spans_last",
    ] {
        assert!(trace[field].is_u64(), "trace.{field}: {trace:?}");
    }
    let otel = value["otel"].as_object().expect("otel — объект");
    assert_eq!(otel.len(), 6);
    for field in [
        "batches_sent",
        "spans_sent",
        "export_errors",
        "dropped_spans",
        "dropped_attributes",
        "dropped_span_records",
    ] {
        assert!(otel[field].is_u64(), "otel.{field}: {otel:?}");
    }
}

#[test]
fn trace_metrics_maps_every_trace_stats_field() {
    let source = crate::trace::TraceStats {
        enabled: true,
        enqueued_traces: 11,
        exported_traces: 12,
        dropped_traces: 13,
        failed_exports: 14,
        dropped_spans: 15,
        exported_spans: 16,
        queued_traces: 17,
        queued_spans: 18,
        queue_high_water: 19,
        queued_spans_high_water: 20,
        batches: 21,
        batches_size: 22,
        batches_interval: 23,
        batches_shutdown: 24,
        batch_spans_total: 25,
        max_batch_spans: 26,
        batch_spans_last: 27,
        export_retries: 28,
        export_retry_exhausted: 29,
    };
    let value = serde_json::to_value(TraceMetrics::from(source)).unwrap();
    assert_eq!(value["enabled"], true);
    assert_eq!(value["enqueued_traces"], 11);
    assert_eq!(value["exported_traces"], 12);
    assert_eq!(value["dropped_traces"], 13);
    assert_eq!(value["failed_exports"], 14);
    assert_eq!(value["dropped_spans"], 15);
    assert_eq!(value["exported_spans"], 16);
    assert_eq!(value["queued_traces"], 17);
    assert_eq!(value["queued_spans"], 18);
    assert_eq!(value["queue_high_water"], 19);
    assert_eq!(value["queued_spans_high_water"], 20);
    assert_eq!(value["batches"], 21);
    assert_eq!(value["batches_size"], 22);
    assert_eq!(value["batches_interval"], 23);
    assert_eq!(value["batches_shutdown"], 24);
    assert_eq!(value["batch_spans_total"], 25);
    assert_eq!(value["max_batch_spans"], 26);
    assert_eq!(value["batch_spans_last"], 27);
    assert_eq!(value["export_retries"], 28);
    assert_eq!(value["export_retry_exhausted"], 29);
    assert_eq!(value.as_object().unwrap().len(), 20);
}

#[test]
fn histogram_observations_reach_snapshot_json() {
    let config = metrics_config();
    let live = Live::new();
    let before: serde_json::Value = serde_json::from_str(&snapshot_json(&live, &config)).unwrap();
    let name = HISTOGRAM_NAMES[HistogramKind::HttpRequest4xx as usize];
    let total_name = HISTOGRAM_NAMES[HistogramKind::HttpRequest as usize];
    let count_of = |value: &serde_json::Value, name: &str| {
        value["histograms"][name]["count"].as_u64().unwrap()
    };
    let before_count = count_of(&before, name);
    let before_total = count_of(&before, total_name);
    let before_sum = before["histograms"][name]["sum_ms"].as_u64().unwrap();
    let buckets = before["histograms"][name]["buckets"].as_array().unwrap();
    let index = buckets
        .iter()
        .position(|bucket| bucket["le"].as_u64() == Some(10))
        .unwrap();
    let before_bucket = buckets[index]["count"].as_u64().unwrap();
    for _ in 0..3 {
        observe_http_response(404, 7);
    }
    let after: serde_json::Value = serde_json::from_str(&snapshot_json(&live, &config)).unwrap();
    assert!(count_of(&after, name) >= before_count + 3, "{after}");
    assert!(count_of(&after, total_name) >= before_total + 3, "{after}");
    assert!(
        after["histograms"][name]["sum_ms"].as_u64().unwrap() >= before_sum + 21,
        "{after}"
    );
    assert!(
        after["histograms"][name]["buckets"][index]["count"]
            .as_u64()
            .unwrap()
            >= before_bucket + 3,
        "{after}"
    );
}

#[test]
fn observe_micros_and_duration_use_the_same_registry() {
    let kind = HistogramKind::GrpcBody;
    let before = histogram_snapshot(kind);
    observe_micros(kind, 2500);
    let started = Instant::now();
    observe_duration(kind, started);
    let after = histogram_snapshot(kind);
    assert!(after.count >= before.count + 2, "{after:?}");
    assert!(after.sum_ms >= before.sum_ms + 2, "{after:?}");
}

#[test]
fn endpoint_parser_is_off_when_listen_absent_or_empty() {
    assert!(parse_endpoint(None, None).unwrap().is_none());
    assert!(parse_endpoint(None, Some("test-metrics-token-not-secret"))
        .unwrap()
        .is_none());
    assert!(parse_endpoint(Some(""), None).unwrap().is_none());
    assert!(
        parse_endpoint(Some("  "), Some("test-metrics-token-not-secret"))
            .unwrap()
            .is_none()
    );
}

#[test]
fn endpoint_parser_allows_loopback_without_token_and_any_with_token() {
    for listen in [
        "127.0.0.1:9100",
        "127.0.0.2:9100",
        "[::1]:9100",
        " 127.0.0.1:0 ",
    ] {
        let config = parse_endpoint(Some(listen), None)
            .unwrap()
            .expect("loopback без токена разрешён");
        assert!(!config.has_token(), "{listen}");
    }
    let config = parse_endpoint(
        Some("0.0.0.0:9100"),
        Some("  test-metrics-token-not-secret  "),
    )
    .unwrap()
    .expect("с токеном любой адрес");
    assert!(config.has_token());
    assert_eq!(
        config.listen_addr(),
        "0.0.0.0:9100".parse::<SocketAddr>().unwrap()
    );
    let config = parse_endpoint(Some("[::]:9100"), Some("test-metrics-token-not-secret"))
        .unwrap()
        .expect("IPv6 all с токеном");
    assert!(config.has_token());
}

#[test]
fn endpoint_parser_rejects_public_bind_without_token() {
    for listen in ["0.0.0.0:9100", "192.0.2.10:9100", "[::]:9100"] {
        let err = parse_endpoint(Some(listen), None).unwrap_err();
        assert!(err.contains(METRICS_TOKEN_ENV), "{err}");
        assert!(err.contains(METRICS_LISTEN_ENV), "{err}");
        let err = parse_endpoint(Some(listen), Some("   ")).unwrap_err();
        assert!(err.contains(METRICS_TOKEN_ENV), "{err}");
    }
}

#[test]
fn endpoint_parser_rejects_bad_listen_and_bad_token_without_leaking_token() {
    let err = parse_endpoint(Some("not-an-address"), Some("secret-token-value")).unwrap_err();
    assert!(err.contains(METRICS_LISTEN_ENV), "{err}");
    assert!(!err.contains("secret-token-value"), "{err}");
    for token in ["short-token", "123456789012345"] {
        let err = parse_endpoint(Some("127.0.0.1:9100"), Some(token)).unwrap_err();
        assert!(err.contains(METRICS_TOKEN_ENV), "{err}");
        assert!(
            !err.contains(token),
            "ошибка не должна раскрывать токен: {err}"
        );
    }
    for token in [
        "has space in the token",
        "секрет-длинный-токен",
        "tab\there-and-more-text",
    ] {
        let err = parse_endpoint(Some("127.0.0.1:9100"), Some(token)).unwrap_err();
        assert!(err.contains(METRICS_TOKEN_ENV), "{err}");
        assert!(
            !err.contains(token),
            "ошибка не должна раскрывать токен: {err}"
        );
    }
    let long = "a".repeat(MAX_TOKEN_LEN + 1);
    let err = parse_endpoint(Some("127.0.0.1:9100"), Some(&long)).unwrap_err();
    assert!(err.contains(METRICS_TOKEN_ENV), "{err}");
    assert!(!err.contains(&long), "ошибка не должна раскрывать токен");
}

#[test]
fn endpoint_debug_redacts_token() {
    let config = parse_endpoint(
        Some("127.0.0.1:9100"),
        Some("test-metrics-token-not-secret"),
    )
    .unwrap()
    .unwrap();
    let debug = format!("{config:?}");
    assert!(!debug.contains("test-metrics-token-not-secret"), "{debug}");
    assert!(debug.contains("auth: true"), "{debug}");
    assert!(debug.contains("127.0.0.1:9100"), "{debug}");
}

async fn http_exchange(addr: SocketAddr, request: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request).await.unwrap();
    let mut buffer = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut buffer))
        .await
        .expect("ответ эндпоинта не пришёл")
        .unwrap();
    String::from_utf8(buffer).unwrap()
}

fn split_response(response: &str) -> (&str, &str) {
    response
        .split_once("\r\n\r\n")
        .expect("нет пустой строки после заголовков")
}

fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

async fn start_endpoint(
    live: Arc<Live>,
    config: Config,
    token: Option<&str>,
) -> (SocketAddr, CancellationToken, tokio::task::JoinHandle<()>) {
    let endpoint = parse_endpoint(Some("127.0.0.1:0"), token)
        .expect("настройки эндпоинта")
        .expect("эндпоинт включён");
    let listener = bind_endpoint(&endpoint).await.expect("bind эндпоинта");
    let addr = listener.local_addr().unwrap();
    let stop = CancellationToken::new();
    let task = tokio::spawn(run_endpoint(listener, endpoint, live, config, stop.clone()));
    (addr, stop, task)
}

async fn stop_endpoint(stop: CancellationToken, task: tokio::task::JoinHandle<()>) {
    stop.cancel();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("эндпоинт не остановился")
        .unwrap();
}

#[tokio::test]
async fn metrics_endpoint_requires_bearer_token_and_serves_json() {
    let live = Live::new();
    live.accepted();
    live.accepted();
    live.response(200);
    let config = metrics_config();
    let (addr, stop, task) = start_endpoint(
        Arc::clone(&live),
        config,
        Some("test-metrics-token-not-secret"),
    )
    .await;

    // /healthz публичный и без токена.
    let health = http_exchange(
        addr,
        b"GET /healthz HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    let (head, body) = split_response(&health);
    assert!(head.starts_with("HTTP/1.1 200 OK"), "{health}");
    assert_eq!(
        header_value(head, "content-type"),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(header_value(head, "cache-control"), Some("no-store"));
    assert!(body.contains("ok"), "{health}");

    // /metrics без токена — 401, тело метрик не отдаётся.
    let unauthorized = http_exchange(
        addr,
        b"GET /metrics HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    let (head, body) = split_response(&unauthorized);
    assert!(
        head.starts_with("HTTP/1.1 401 Unauthorized"),
        "{unauthorized}"
    );
    assert_eq!(header_value(head, "www-authenticate"), Some("Bearer"));
    assert!(!body.contains("\"http\""), "{unauthorized}");

    // Неверный токен той же длины — тоже 401.
    let wrong = http_exchange(
            addr,
            b"GET /metrics HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer test-metrics-token-not-secreT\r\nConnection: close\r\n\r\n",
        )
        .await;
    assert!(wrong.starts_with("HTTP/1.1 401"), "{wrong}");
    assert!(!wrong.contains("test-metrics-token-not-secret"), "{wrong}");

    // Два заголовка Authorization (даже с одним верным) — неоднозначно, 401.
    let duplicate = http_exchange(
            addr,
            b"GET /metrics HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer test-metrics-token-not-secret\r\nAuthorization: Bearer test-metrics-token-not-secret\r\nConnection: close\r\n\r\n",
        )
        .await;
    assert!(duplicate.starts_with("HTTP/1.1 401"), "{duplicate}");

    // Верный токен: имя заголовка и схема сравниваются без учёта регистра.
    let ok = http_exchange(
            addr,
            b"GET /metrics HTTP/1.1\r\nHost: t\r\nauthorization: bearer test-metrics-token-not-secret\r\nConnection: close\r\n\r\n",
        )
        .await;
    let (head, body) = split_response(&ok);
    assert!(head.starts_with("HTTP/1.1 200 OK"), "{ok}");
    assert_eq!(header_value(head, "content-type"), Some("application/json"));
    assert_eq!(header_value(head, "cache-control"), Some("no-store"));
    assert_eq!(header_value(head, "connection"), Some("close"));
    assert!(
        !head.contains("test-metrics-token-not-secret"),
        "токен не эхоится: {head}"
    );
    let value: serde_json::Value = serde_json::from_str(body).expect("JSON метрик");
    assert_eq!(value["http"]["accepts"], 2, "{body}");
    assert_eq!(value["http"]["handled"], 2, "{body}");
    assert_eq!(value["http"]["responses"]["2xx"], 1, "{body}");
    for name in HISTOGRAM_NAMES {
        assert!(
            value["histograms"][name].is_object(),
            "нет гистограммы {name}: {body}"
        );
    }
    for field in [
        "enabled",
        "enqueued_traces",
        "exported_traces",
        "dropped_traces",
        "failed_exports",
        "export_retries",
        "export_retry_exhausted",
        "dropped_spans",
        "exported_spans",
        "queued_traces",
        "queued_spans",
        "queue_high_water",
        "queued_spans_high_water",
        "batches",
        "batches_size",
        "batches_interval",
        "batches_shutdown",
        "batch_spans_total",
        "max_batch_spans",
        "batch_spans_last",
    ] {
        assert!(
            value["trace"].get(field).is_some(),
            "нет trace.{field}: {body}"
        );
    }
    for field in [
        "batches_sent",
        "spans_sent",
        "export_errors",
        "dropped_spans",
        "dropped_attributes",
        "dropped_span_records",
    ] {
        assert!(
            value["otel"].get(field).is_some(),
            "нет otel.{field}: {body}"
        );
    }
    assert!(!body.contains("127.0.0.1"), "{body}");

    stop_endpoint(stop, task).await;
}

#[tokio::test]
async fn metrics_endpoint_routing_methods_and_heads() {
    let live = Live::new();
    let config = metrics_config();
    let (addr, stop, task) = start_endpoint(
        Arc::clone(&live),
        config,
        Some("test-metrics-token-not-secret"),
    )
    .await;

    for request in [
            &b"GET /nope HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"[..],
            &b"GET /nope/ HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer test-metrics-token-not-secret\r\nConnection: close\r\n\r\n"[..],
        ] {
            let response = http_exchange(addr, request).await;
            assert!(response.starts_with("HTTP/1.1 404 Not Found"), "{response}");
        }

    let method = http_exchange(
            addr,
            b"POST /metrics HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer test-metrics-token-not-secret\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc",
        )
        .await;
    let (head, _) = split_response(&method);
    assert!(
        head.starts_with("HTTP/1.1 405 Method Not Allowed"),
        "{method}"
    );
    assert_eq!(header_value(head, "allow"), Some("GET, HEAD"));
    assert_eq!(header_value(head, "connection"), Some("close"));

    let put = http_exchange(
        addr,
        b"PUT /healthz HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(put.starts_with("HTTP/1.1 405"), "{put}");

    let get = http_exchange(
            addr,
            b"GET /metrics?x=1 HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer test-metrics-token-not-secret\r\nConnection: close\r\n\r\n",
        )
        .await;
    let (get_head, get_body) = split_response(&get);
    assert!(get_head.starts_with("HTTP/1.1 200 OK"), "{get}");
    let length = header_value(get_head, "content-length").unwrap();
    assert_eq!(length.parse::<usize>().unwrap(), get_body.len());

    let head_response = http_exchange(
            addr,
            b"HEAD /metrics HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer test-metrics-token-not-secret\r\nConnection: close\r\n\r\n",
        )
        .await;
    let (head, body) = split_response(&head_response);
    assert!(head.starts_with("HTTP/1.1 200 OK"), "{head_response}");
    assert_eq!(header_value(head, "content-type"), Some("application/json"));
    assert_eq!(header_value(head, "content-length"), Some(length));
    assert!(
        body.is_empty(),
        "HEAD не должен присылать тело: {head_response}"
    );

    let health_head = http_exchange(
        addr,
        b"HEAD /healthz HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    let (head, body) = split_response(&health_head);
    assert!(head.starts_with("HTTP/1.1 200 OK"), "{health_head}");
    assert_eq!(header_value(head, "content-length"), Some("3"));
    assert!(body.is_empty(), "{health_head}");

    // Без токена loopback-эндпоинт отдаёт /metrics как обычно.
    let (open_addr, open_stop, open_task) =
        start_endpoint(Arc::clone(&live), metrics_config(), None).await;
    let open = http_exchange(
        open_addr,
        b"GET /metrics HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(open.starts_with("HTTP/1.1 200 OK"), "{open}");
    assert!(split_response(&open).1.contains("\"histograms\""), "{open}");

    // Кривой запрос — 400 и закрытие соединения.
    let bad = http_exchange(addr, b"GARBAGE\r\n\r\n").await;
    assert!(bad.starts_with("HTTP/1.1 400 Bad Request"), "{bad}");

    stop_endpoint(stop, task).await;
    stop_endpoint(open_stop, open_task).await;
}

#[tokio::test]
async fn http_histogram_records_real_request_duration() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().display().to_string().replace('\\', "/");
    let config = config_from(&format!(
            "events {{ worker_connections 8; }}\nhttp {{ server {{ listen 127.0.0.1:0; root {root}; location / {{ return 200 ok; }} }} }}\n"
        ));
    let metrics_config = config.clone();
    let live = Live::new();
    let before: serde_json::Value =
        serde_json::from_str(&snapshot_json(&live, &metrics_config)).unwrap();
    let total_name = HISTOGRAM_NAMES[HistogramKind::HttpRequest as usize];
    let class_name = HISTOGRAM_NAMES[HistogramKind::HttpRequest2xx as usize];
    let before_total = before["histograms"][total_name]["count"].as_u64().unwrap();
    let before_class = before["histograms"][class_name]["count"].as_u64().unwrap();

    let server = crate::server::Server::bind(config).await.unwrap();
    let addr = server.local_addr();
    let stop = CancellationToken::new();
    let serve_stop = stop.clone();
    let task = tokio::spawn(async move {
        server.serve(serve_stop).await.unwrap();
    });
    let response = http_exchange(
        addr,
        b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        response.starts_with("HTTP/1.1 200 OK") && response.ends_with("ok"),
        "{response}"
    );
    stop.cancel();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("сервер не остановился")
        .unwrap();

    let after: serde_json::Value =
        serde_json::from_str(&snapshot_json(&live, &metrics_config)).unwrap();
    assert!(
        after["histograms"][total_name]["count"].as_u64().unwrap() > before_total,
        "{after}"
    );
    assert!(
        after["histograms"][class_name]["count"].as_u64().unwrap() > before_class,
        "{after}"
    );
}

fn prometheus_value<'a>(text: &'a str, metric: &str, labels: &str) -> Option<&'a str> {
    let prefix = format!("{metric}{labels} ");
    text.lines()
        .find(|line| line.starts_with(&prefix))
        .map(|line| line[prefix.len()..].trim())
}

fn prometheus_u64(text: &str, metric: &str, labels: &str) -> u64 {
    let value = prometheus_value(text, metric, labels)
        .unwrap_or_else(|| panic!("нет сэмпла {metric}{labels}"));
    value
        .parse::<u64>()
        .unwrap_or_else(|_| panic!("{metric}{labels}: ожидалось число, получено {value:?}"))
}

#[test]
fn prometheus_text_has_help_types_all_histograms_and_valid_names() {
    let config = metrics_config();
    let live = Live::new();
    let text = prometheus_text(&live, &config);
    assert!(
        text.ends_with('\n'),
        "текст должен заканчиваться переводом строки"
    );
    assert!(!text.contains('\r'));
    for line in text.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let name = line.split(['{', ' ']).next().unwrap();
        assert!(
            !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'),
            "недопустимое имя метрики: {line}"
        );
        assert!(name.starts_with("nginr_"), "{line}");
    }
    for (name, kind) in [
        ("nginr_http_requests_total", "counter"),
        ("nginr_http_accepts_total", "counter"),
        ("nginr_http_handled_total", "counter"),
        ("nginr_http_active", "gauge"),
        ("nginr_http_responses_total", "counter"),
        ("nginr_cache_hot_hits_total", "counter"),
        ("nginr_cache_hot_bytes", "gauge"),
        ("nginr_grpc_pool_opens_total", "counter"),
        ("nginr_grpc_pool_addrs", "gauge"),
        ("nginr_proxy_requests_total", "counter"),
        ("nginr_trace_enabled", "gauge"),
        ("nginr_trace_dropped_traces", "counter"),
        ("nginr_trace_failed_exports", "counter"),
        ("nginr_trace_export_retries_total", "counter"),
        ("nginr_trace_export_retry_exhausted_total", "counter"),
        ("nginr_trace_queue_depth", "gauge"),
        ("nginr_trace_queue_spans", "gauge"),
        ("nginr_trace_queue_high_water", "gauge"),
        ("nginr_trace_queue_spans_high_water", "gauge"),
        ("nginr_trace_max_batch_spans", "gauge"),
        ("nginr_trace_batch_spans_last", "gauge"),
        ("nginr_trace_batches_total", "counter"),
        ("nginr_trace_batch_spans_total", "counter"),
        ("nginr_trace_batch_flushes_total", "counter"),
    ] {
        assert!(text.contains(&format!("# HELP {name} ")), "нет HELP {name}");
        assert!(
            text.contains(&format!("# TYPE {name} {kind}\n")),
            "нет TYPE {name} {kind}"
        );
    }
    for name in HISTOGRAM_NAMES {
        let full = format!("nginr_{name}");
        assert!(text.contains(&format!("# HELP {full} ")), "нет HELP {full}");
        assert!(
            text.contains(&format!("# TYPE {full} histogram\n")),
            "нет TYPE {full}"
        );
        for bound in crate::hist::BUCKET_BOUNDS_MS {
            let prefix = format!("{full}_bucket{{le=\"{bound}\"}} ");
            assert!(
                text.lines().any(|line| line.starts_with(&prefix)),
                "нет {prefix}"
            );
        }
        assert!(
            text.contains(&format!("{full}_bucket{{le=\"+Inf\"}} ")),
            "нет +Inf у {full}"
        );
        assert!(
            text.lines()
                .any(|line| line.starts_with(&format!("{full}_sum "))),
            "нет sum у {full}"
        );
        assert!(
            text.lines()
                .any(|line| line.starts_with(&format!("{full}_count "))),
            "нет count у {full}"
        );
        for suffix in ["p50", "p95", "p99"] {
            let gauge = format!("{full}_{suffix}");
            assert!(
                text.contains(&format!("# TYPE {gauge} gauge\n")),
                "нет TYPE {gauge} gauge"
            );
            assert!(
                text.lines()
                    .any(|line| line.starts_with(&format!("{gauge} "))),
                "нет {gauge}"
            );
        }
    }
    // Адреса апстримов, цели proxy_pass и пути кэша не попадают в экспозицию.
    assert!(!text.contains("127.0.0.1"), "{text}");
    assert!(!text.contains("15051"), "{text}");
}

#[test]
fn prometheus_values_match_json_snapshot() {
    let config = metrics_config();
    let live = Live::new();
    live.active.store(7, Ordering::Relaxed);
    live.accepted();
    live.accepted();
    live.request();
    live.request();
    live.request();
    for status in [101u16, 200, 204, 301, 404, 503, 999] {
        live.response(status);
    }
    let json: serde_json::Value = serde_json::from_str(&snapshot_json(&live, &config)).unwrap();
    let text = prometheus_text(&live, &config);

    // JSON /metrics не изменился: прежние ключи плюс histograms и trace.
    let mut keys: Vec<&str> = json
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "caches",
            "grpc_pools",
            "histograms",
            "http",
            "otel",
            "proxy_upstreams",
            "trace"
        ]
    );

    let http = &json["http"];
    for (metric, field) in [
        ("nginr_http_requests_total", "requests"),
        ("nginr_http_accepts_total", "accepts"),
        ("nginr_http_handled_total", "handled"),
        ("nginr_http_active", "active"),
    ] {
        assert_eq!(
            prometheus_u64(&text, metric, ""),
            http[field].as_u64().unwrap(),
            "{metric}"
        );
    }
    for class in ["1xx", "2xx", "3xx", "4xx", "5xx", "other"] {
        let labels = format!("{{class=\"{class}\"}}");
        assert_eq!(
            prometheus_u64(&text, "nginr_http_responses_total", &labels),
            http["responses"][class].as_u64().unwrap(),
            "{class}"
        );
    }

    let caches = json["caches"].as_array().unwrap();
    assert_eq!(caches.len(), 2);
    for cache in caches {
        let name = cache["name"].as_str().unwrap();
        let labels = format!("{{cache_zone=\"{name}\"}}");
        let stats = &cache["stats"];
        for (metric, field) in [
            ("nginr_cache_hot_hits_total", "hot_hits"),
            ("nginr_cache_disk_hits_total", "disk_hits"),
            ("nginr_cache_hot_inserted_total", "hot_inserted"),
            ("nginr_cache_hot_evicted_total", "hot_evicted"),
            ("nginr_cache_hot_replaced_total", "hot_replaced"),
            ("nginr_cache_hot_expired_total", "hot_expired"),
            ("nginr_cache_hot_bytes", "hot_bytes"),
            ("nginr_cache_hot_entries", "hot_entries"),
            ("nginr_cache_hot_budget", "hot_budget"),
            ("nginr_cache_hot_max_entry", "hot_max_entry"),
        ] {
            assert_eq!(
                prometheus_u64(&text, metric, &labels),
                stats[field].as_u64().unwrap(),
                "{metric}{labels}"
            );
        }
    }

    let pools = json["grpc_pools"].as_array().unwrap();
    assert_eq!(pools.len(), 2);
    for (index, pool) in pools.iter().enumerate() {
        let labels = format!("{{pool=\"{index}\"}}");
        for (metric, field) in [
            ("nginr_grpc_pool_opens_total", "opens"),
            ("nginr_grpc_pool_reuses_total", "reuses"),
            ("nginr_grpc_pool_evictions_total", "evictions"),
            ("nginr_grpc_pool_evicted_stale_total", "evicted_stale"),
            ("nginr_grpc_pool_idle_expired_total", "idle_expired"),
            ("nginr_grpc_pool_idle_closed_total", "idle_closed"),
            ("nginr_grpc_pool_attempts_total", "attempts_total"),
            ("nginr_grpc_pool_retries_total", "retries_total"),
            ("nginr_grpc_pool_connect_failures_total", "connect_failures"),
            ("nginr_grpc_pool_connect_timeouts_total", "connect_timeouts"),
            ("nginr_grpc_pool_send_failures_total", "send_failures"),
            ("nginr_grpc_pool_send_timeouts_total", "send_timeouts"),
            ("nginr_grpc_pool_responses_total", "responses_total"),
            (
                "nginr_grpc_pool_connect_micros_total",
                "connect_micros_total",
            ),
            ("nginr_grpc_pool_connect_count_total", "connect_count"),
            (
                "nginr_grpc_pool_headers_micros_total",
                "headers_micros_total",
            ),
            ("nginr_grpc_pool_headers_count_total", "headers_count"),
        ] {
            assert_eq!(
                prometheus_u64(&text, metric, &labels),
                pool[field].as_u64().unwrap(),
                "{metric}{labels}"
            );
        }
        assert_eq!(
            prometheus_u64(&text, "nginr_grpc_pool_addrs", &labels),
            pool["addrs"].as_u64().unwrap(),
            "nginr_grpc_pool_addrs{labels}"
        );
    }

    let proxies = json["proxy_upstreams"].as_array().unwrap();
    assert_eq!(proxies.len(), 3);
    for (index, proxy) in proxies.iter().enumerate() {
        let labels = format!("{{proxy=\"{index}\"}}");
        for (metric, field) in [
            ("nginr_proxy_requests_total", "requests_total"),
            ("nginr_proxy_attempts_total", "attempts_total"),
            ("nginr_proxy_retries_total", "retries_total"),
            ("nginr_proxy_connect_failures_total", "connect_failures"),
            ("nginr_proxy_connect_timeouts_total", "connect_timeouts"),
            ("nginr_proxy_send_failures_total", "send_failures"),
            ("nginr_proxy_send_timeouts_total", "send_timeouts"),
            ("nginr_proxy_responses_total", "responses_total"),
            ("nginr_proxy_connect_micros_total", "connect_micros_total"),
            ("nginr_proxy_connect_count_total", "connect_count"),
            ("nginr_proxy_headers_micros_total", "headers_micros_total"),
            ("nginr_proxy_headers_count_total", "headers_count"),
        ] {
            assert_eq!(
                prometheus_u64(&text, metric, &labels),
                proxy[field].as_u64().unwrap(),
                "{metric}{labels}"
            );
        }
    }

    // Гистограммы читают те же глобальные атомики; между снимками другие
    // тесты могли добавить наблюдения, поэтому проверяем монотонность >=.
    for name in HISTOGRAM_NAMES {
        let full = format!("nginr_{name}");
        let histogram = &json["histograms"][name];
        let json_count = histogram["count"].as_u64().unwrap();
        let json_sum = histogram["sum_ms"].as_u64().unwrap();
        let head = format!("{full}_bucket");
        let prom_count = prometheus_u64(&text, &format!("{full}_count"), "");
        assert!(prom_count >= json_count, "{full}_count");
        assert!(
            prometheus_u64(&text, &format!("{full}_sum"), "") >= json_sum,
            "{full}_sum"
        );
        for bucket in histogram["buckets"].as_array().unwrap() {
            let le = bucket["le"]
                .as_u64()
                .map(|bound| bound.to_string())
                .unwrap_or_else(|| "+Inf".to_string());
            let labels = format!("{{le=\"{le}\"}}");
            assert!(
                prometheus_u64(&text, &head, &labels) >= bucket["count"].as_u64().unwrap(),
                "{full} le={le}"
            );
        }
        for suffix in ["p50", "p95", "p99"] {
            let gauge = format!("{full}_{suffix}");
            let value = prometheus_value(&text, &gauge, "").unwrap();
            if prom_count == 0 {
                assert_eq!(value, "NaN", "{gauge}");
            } else {
                assert!(value.parse::<u64>().is_ok(), "{gauge}: {value:?}");
            }
        }
    }

    let trace = &json["trace"];
    assert!(prometheus_u64(&text, "nginr_trace_enabled", "") <= 1);
    for field in [
        "enqueued_traces",
        "exported_traces",
        "dropped_traces",
        "failed_exports",
        "dropped_spans",
        "exported_spans",
    ] {
        let metric = format!("nginr_trace_{field}");
        assert!(
            prometheus_u64(&text, &metric, "") >= trace[field].as_u64().unwrap(),
            "{metric}"
        );
    }
    for (metric, field) in [
        ("nginr_trace_export_retries_total", "export_retries"),
        (
            "nginr_trace_export_retry_exhausted_total",
            "export_retry_exhausted",
        ),
    ] {
        assert_eq!(
            prometheus_u64(&text, metric, ""),
            trace[field].as_u64().unwrap(),
            "{metric}"
        );
    }
    for (metric, field) in [
        ("nginr_trace_queue_depth", "queued_traces"),
        ("nginr_trace_queue_spans", "queued_spans"),
        ("nginr_trace_queue_high_water", "queue_high_water"),
        (
            "nginr_trace_queue_spans_high_water",
            "queued_spans_high_water",
        ),
        ("nginr_trace_max_batch_spans", "max_batch_spans"),
        ("nginr_trace_batch_spans_last", "batch_spans_last"),
        ("nginr_trace_batches_total", "batches"),
        ("nginr_trace_batch_spans_total", "batch_spans_total"),
    ] {
        assert_eq!(
            prometheus_u64(&text, metric, ""),
            trace[field].as_u64().unwrap(),
            "{metric}"
        );
    }
    for (reason, field) in [
        ("size", "batches_size"),
        ("interval", "batches_interval"),
        ("shutdown", "batches_shutdown"),
    ] {
        let labels = format!("{{reason=\"{reason}\"}}");
        assert_eq!(
            prometheus_u64(&text, "nginr_trace_batch_flushes_total", &labels),
            trace[field].as_u64().unwrap(),
            "nginr_trace_batch_flushes_total{labels}"
        );
    }
    let otel = &json["otel"];
    for (metric, field) in [
        ("nginr_otel_batches_sent_total", "batches_sent"),
        ("nginr_otel_spans_sent_total", "spans_sent"),
        ("nginr_otel_export_errors_total", "export_errors"),
        ("nginr_otel_dropped_spans_total", "dropped_spans"),
        ("nginr_otel_dropped_attributes_total", "dropped_attributes"),
        (
            "nginr_otel_dropped_span_records_total",
            "dropped_span_records",
        ),
    ] {
        assert_eq!(
            prometheus_u64(&text, metric, ""),
            otel[field].as_u64().unwrap(),
            "{metric}"
        );
    }
}

#[test]
fn prometheus_escapes_cache_zone_label_value() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let mut config = config_from(&format!(
            "events {{ worker_connections 8; }}\nhttp {{\nproxy_cache_path {} keys_zone=safe:1m;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{ proxy_cache safe; proxy_pass http://127.0.0.1:1; }}\n}}\n}}\n",
            root.display()
        ));
    let weird = "quo\"te\\back\nline";
    let zone = crate::proxy::CacheZone::open(
        weird.to_string(),
        1024,
        dir.path().join("weird"),
        None,
        None,
        Vec::new(),
    );
    config.sites[0].locations[0].proxy.as_mut().unwrap().cache = Some(zone);
    let live = Live::new();
    let text = prometheus_text(&live, &config);
    let expected = "nginr_cache_hot_hits_total{cache_zone=\"quo\\\"te\\\\back\\nline\"} 0";
    assert!(
        text.lines().any(|line| line == expected),
        "нет экранированной серии {expected}:\n{text}"
    );
    assert!(
        !text.contains("cache_zone=\"quo\"te"),
        "кавычки в label не экранированы:\n{text}"
    );
    assert_eq!(escape_label_value("a\\b\"c\nd"), "a\\\\b\\\"c\\nd");
}

#[tokio::test]
async fn metrics_endpoint_serves_prometheus_with_auth_and_content_type() {
    let live = Live::new();
    live.accepted();
    live.request();
    live.response(503);
    let config = metrics_config();
    let (addr, stop, task) = start_endpoint(
        Arc::clone(&live),
        config,
        Some("test-metrics-token-not-secret"),
    )
    .await;

    let unauthorized = http_exchange(
        addr,
        b"GET /metrics/prometheus HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    let (head, body) = split_response(&unauthorized);
    assert!(
        head.starts_with("HTTP/1.1 401 Unauthorized"),
        "{unauthorized}"
    );
    assert_eq!(header_value(head, "www-authenticate"), Some("Bearer"));
    assert!(
        !body.contains("nginr_http_requests_total"),
        "{unauthorized}"
    );

    let wrong = http_exchange(
            addr,
            b"GET /metrics/prometheus HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer test-metrics-token-not-secreT\r\nConnection: close\r\n\r\n",
        )
        .await;
    assert!(wrong.starts_with("HTTP/1.1 401"), "{wrong}");

    let ok = http_exchange(
            addr,
            b"GET /metrics/prometheus HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer test-metrics-token-not-secret\r\nConnection: close\r\n\r\n",
        )
        .await;
    let (head, body) = split_response(&ok);
    assert!(head.starts_with("HTTP/1.1 200 OK"), "{ok}");
    assert_eq!(
        header_value(head, "content-type"),
        Some("text/plain; version=0.0.4; charset=utf-8")
    );
    assert_eq!(
        header_value(head, "content-type"),
        Some(PROMETHEUS_CONTENT_TYPE)
    );
    assert_eq!(header_value(head, "cache-control"), Some("no-store"));
    assert_eq!(header_value(head, "connection"), Some("close"));
    assert!(body.ends_with('\n'), "текст должен заканчиваться \\n");
    assert!(
        body.starts_with("# HELP nginr_http_requests_total "),
        "{}",
        &body[..body.len().min(160)]
    );
    assert_eq!(
        prometheus_u64(body, "nginr_http_requests_total", ""),
        1,
        "{body}"
    );
    assert_eq!(
        prometheus_u64(body, "nginr_http_accepts_total", ""),
        1,
        "{body}"
    );
    assert_eq!(
        prometheus_u64(body, "nginr_http_responses_total", "{class=\"5xx\"}"),
        1,
        "{body}"
    );
    for name in HISTOGRAM_NAMES {
        assert!(
            body.contains(&format!("# TYPE nginr_{name} histogram\n")),
            "нет TYPE nginr_{name}"
        );
    }
    assert!(
        !body.contains("test-metrics-token-not-secret"),
        "токен не должен попадать в ответ"
    );
    let get_length = header_value(head, "content-length")
        .unwrap()
        .parse::<usize>()
        .unwrap();
    assert_eq!(get_length, body.len());

    // HEAD /metrics/prometheus: те же заголовки, пустое тело.
    let head_response = http_exchange(
            addr,
            b"HEAD /metrics/prometheus HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer test-metrics-token-not-secret\r\nConnection: close\r\n\r\n",
        )
        .await;
    let (head_only, head_body) = split_response(&head_response);
    assert!(head_only.starts_with("HTTP/1.1 200 OK"), "{head_response}");
    assert_eq!(
        header_value(head_only, "content-type"),
        Some(PROMETHEUS_CONTENT_TYPE)
    );
    assert_eq!(header_value(head_only, "cache-control"), Some("no-store"));
    assert!(
        header_value(head_only, "content-length")
            .and_then(|value| value.parse::<usize>().ok())
            .is_some_and(|length| length > 0),
        "{head_response}"
    );
    assert!(head_body.is_empty(), "HEAD не должен присылать тело");

    // JSON /metrics с тем же токеном не изменился.
    let json_response = http_exchange(
            addr,
            b"GET /metrics HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer test-metrics-token-not-secret\r\nConnection: close\r\n\r\n",
        )
        .await;
    let (head_json, body_json) = split_response(&json_response);
    assert_eq!(
        header_value(head_json, "content-type"),
        Some("application/json")
    );
    let value: serde_json::Value = serde_json::from_str(body_json).unwrap();
    assert_eq!(value["http"]["accepts"], 1, "{body_json}");
    assert!(value["histograms"].is_object(), "{body_json}");
    assert!(value["trace"].is_object(), "{body_json}");

    stop_endpoint(stop, task).await;
}

#[test]
fn monitoring_examples_reference_exposed_metrics_and_endpoint() {
    let config = metrics_config();
    let live = Live::new();
    let text = prometheus_text(&live, &config);
    let alerts = include_str!("../../configs/monitoring/alerts.yml");
    let prometheus = include_str!("../../configs/monitoring/prometheus.yml");
    let readme = include_str!("../../configs/monitoring/README.md");

    // Все идентификаторы nginr_* из правил алертов должны существовать в экспозиции.
    let mut names = std::collections::BTreeSet::new();
    let mut current = String::new();
    for ch in alerts.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            current.push(ch);
        } else {
            if current.starts_with("nginr_") {
                names.insert(std::mem::take(&mut current));
            } else {
                current.clear();
            }
        }
    }
    if current.starts_with("nginr_") {
        names.insert(current);
    }
    for required in [
        "nginr_trace_dropped_traces",
        "nginr_trace_failed_exports",
        "nginr_http_responses_total",
        "nginr_http_request_duration_ms_bucket",
    ] {
        assert!(
            names.contains(required),
            "нет {required} в alerts.yml: {names:?}"
        );
    }
    for name in &names {
        let family = name.strip_suffix("_bucket").unwrap_or(name);
        assert!(
            text.contains(&format!("# HELP {family} ")),
            "алерт ссылается на неизвестную метрику {name}"
        );
    }
    for alert in [
        "NginrTraceDroppedTraces",
        "NginrTraceFailedExports",
        "NginrHttp5xxRatioHigh",
        "NginrHttpP95High",
        "NginrHttpGoodputLow",
    ] {
        assert!(
            alerts.contains(&format!("alert: {alert}")),
            "нет алерта {alert}"
        );
    }
    assert!(alerts.contains("severity: warning"));
    assert!(alerts.contains("increase(nginr_trace_dropped_traces[5m]) > 0"));
    assert!(alerts.contains("increase(nginr_trace_failed_exports[5m]) > 0"));
    assert!(alerts.contains("histogram_quantile("));
    assert!(prometheus.contains("metrics_path: /metrics/prometheus"));
    assert!(prometheus.contains("bearer_token"));
    assert!(prometheus.contains("rule_files:"));
    assert!(readme.contains("NGINR_METRICS_LISTEN"));
    assert!(readme.contains("NGINR_METRICS_TOKEN"));
    assert!(readme.contains("/metrics/prometheus"));
}

#[test]
fn otel_metrics_map_every_otel_stats_field() {
    let source = crate::otel::OtelStats {
        batches_sent: 1,
        spans_sent: 2,
        export_errors: 3,
        dropped_spans: 4,
        dropped_attributes: 5,
        dropped_span_records: 6,
    };
    let value = serde_json::to_value(OtelMetrics::from(source)).unwrap();
    assert_eq!(value["batches_sent"], 1);
    assert_eq!(value["spans_sent"], 2);
    assert_eq!(value["export_errors"], 3);
    assert_eq!(value["dropped_spans"], 4);
    assert_eq!(value["dropped_attributes"], 5);
    assert_eq!(value["dropped_span_records"], 6);
    assert_eq!(value.as_object().unwrap().len(), 6);
}

#[test]
fn otel_prometheus_counters_have_help_type_and_values() {
    let metrics = OtelMetrics {
        batches_sent: 11,
        spans_sent: 12,
        export_errors: 13,
        dropped_spans: 14,
        dropped_attributes: 15,
        dropped_span_records: 16,
    };
    let mut text = String::new();
    super::prometheus::write_otel_prometheus(&mut text, &metrics);
    for (name, value) in [
        ("nginr_otel_batches_sent_total", 11),
        ("nginr_otel_spans_sent_total", 12),
        ("nginr_otel_export_errors_total", 13),
        ("nginr_otel_dropped_spans_total", 14),
        ("nginr_otel_dropped_attributes_total", 15),
        ("nginr_otel_dropped_span_records_total", 16),
    ] {
        assert!(text.contains(&format!("# HELP {name} ")), "нет HELP {name}");
        assert!(
            text.contains(&format!("# TYPE {name} counter\n")),
            "нет TYPE {name}"
        );
        assert!(
            text.lines().any(|line| line == format!("{name} {value}")),
            "нет значения {name}: {text}"
        );
    }
}

#[test]
fn otel_defaults_are_zero_and_safe_without_exporter() {
    let metrics = OtelMetrics::default();
    let json = serde_json::to_value(metrics).unwrap();
    for field in [
        "batches_sent",
        "spans_sent",
        "export_errors",
        "dropped_spans",
        "dropped_attributes",
        "dropped_span_records",
    ] {
        assert_eq!(json[field], 0, "{field}");
    }
    let mut text = String::new();
    super::prometheus::write_otel_prometheus(&mut text, &metrics);
    for name in [
        "nginr_otel_batches_sent_total",
        "nginr_otel_spans_sent_total",
        "nginr_otel_export_errors_total",
        "nginr_otel_dropped_spans_total",
        "nginr_otel_dropped_attributes_total",
        "nginr_otel_dropped_span_records_total",
    ] {
        assert!(
            text.lines().any(|line| line == format!("{name} 0")),
            "{name}"
        );
        assert!(text.contains(&format!("# TYPE {name} counter\n")), "{name}");
    }
}
