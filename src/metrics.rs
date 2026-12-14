//! Периодический снимок внутренних счётчиков в журнал через tracing.
//!
//! Включается переменной окружения `NGINR_METRICS_INTERVAL_MS`: целое число
//! миллисекунд от 1000 до 600000. Не задана, пустая или 0 — выключено.
//! Снимок — одна JSON-строка в событии с target `metrics`; адресов, ключей
//! кэша, заголовков и пользовательских данных в нём нет.

use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use tokio_util::sync::CancellationToken;

use crate::config::Config;
use crate::extra::Live;
use crate::grpc::PoolSnapshot;
use crate::proxy::{CacheStats, ProxyProgressSnapshot};

/// Переменная окружения с интервалом снимка в миллисекундах.
pub(crate) const METRICS_INTERVAL_ENV: &str = "NGINR_METRICS_INTERVAL_MS";
/// Минимальный допустимый интервал снимка.
pub(crate) const MIN_METRICS_INTERVAL_MS: u64 = 1_000;
/// Максимальный допустимый интервал снимка.
pub(crate) const MAX_METRICS_INTERVAL_MS: u64 = 600_000;

/// Значение `NGINR_METRICS_INTERVAL_MS` -> интервал.
///
/// `Ok(None)` означает «выключено»: переменная не задана, пустая или равна нулю.
/// Некорректное значение возвращается как ошибка; что с ней делать (записать в
/// журнал и выключить метрики), решает вызывающий.
pub(crate) fn parse_interval_ms(raw: Option<&str>) -> Result<Option<Duration>, String> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let text = raw.trim();
    if text.is_empty() {
        return Ok(None);
    }
    let ms = text.parse::<u64>().map_err(|_| {
        format!(
            "{METRICS_INTERVAL_ENV}={raw:?}: ожидается целое число миллисекунд в диапазоне {MIN_METRICS_INTERVAL_MS}..={MAX_METRICS_INTERVAL_MS} (0 — выключить)"
        )
    })?;
    if ms == 0 {
        return Ok(None);
    }
    if !(MIN_METRICS_INTERVAL_MS..=MAX_METRICS_INTERVAL_MS).contains(&ms) {
        return Err(format!(
            "{METRICS_INTERVAL_ENV}={ms}: интервал вне диапазона {MIN_METRICS_INTERVAL_MS}..={MAX_METRICS_INTERVAL_MS} мс (0 — выключить)"
        ));
    }
    Ok(Some(Duration::from_millis(ms)))
}

/// Читает интервал из окружения. `Ok(None)` — метрики выключены.
pub(crate) fn interval_from_env() -> Result<Option<Duration>, String> {
    match std::env::var(METRICS_INTERVAL_ENV) {
        Ok(raw) => parse_interval_ms(Some(&raw)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!(
            "{METRICS_INTERVAL_ENV}: значение не является UTF-8"
        )),
    }
}

#[derive(Debug, Serialize)]
struct ResponseMetrics {
    #[serde(rename = "1xx")]
    c1xx: u64,
    #[serde(rename = "2xx")]
    c2xx: u64,
    #[serde(rename = "3xx")]
    c3xx: u64,
    #[serde(rename = "4xx")]
    c4xx: u64,
    #[serde(rename = "5xx")]
    c5xx: u64,
    other: u64,
}

#[derive(Debug, Serialize)]
struct HttpMetrics {
    active: u64,
    accepts: u64,
    handled: u64,
    requests: u64,
    responses: ResponseMetrics,
}

#[derive(Debug, Serialize)]
struct CacheMetrics {
    name: String,
    stats: CacheStats,
}

#[derive(Debug, Serialize)]
struct GrpcPoolMetrics {
    #[serde(flatten)]
    snapshot: PoolSnapshot,
    /// Число настроенных адресов апстрима; сами адреса не выводятся.
    addrs: usize,
}

#[derive(Debug, Serialize)]
struct Snapshot {
    http: HttpMetrics,
    caches: Vec<CacheMetrics>,
    grpc_pools: Vec<GrpcPoolMetrics>,
    proxy_upstreams: Vec<ProxyProgressSnapshot>,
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

/// Чистый снимок: обходит sites/locations из `config` (включая `others`) и
/// собирает уникальные по Arc зоны кэша, пулы gRPC и счётчики Proxy.
/// Порядок — первый встреченный.
fn snapshot(live: &Live, config: &Config) -> Snapshot {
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
    }
}

/// Одна JSON-строка снимка счётчиков. Чистая функция, пригодная для тестов.
pub(crate) fn snapshot_json(live: &Live, config: &Config) -> String {
    serde_json::to_string(&snapshot(live, config))
        .expect("сериализация снимка метрик не может завершиться ошибкой")
}

fn emit(live: &Live, config: &Config) {
    if !tracing::enabled!(target: "metrics", tracing::Level::INFO) {
        return;
    }
    let json = snapshot_json(live, config);
    tracing::info!(target: "metrics", metrics = %json, "metrics");
}

/// Фоновая задача: первый снимок сразу, затем каждый интервал; при отмене —
/// один финальный снимок и выход. Пропущенные тики не догоняются.
pub(crate) async fn run_periodic(
    interval: Duration,
    live: Arc<Live>,
    config: Config,
    shutdown: CancellationToken,
) {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            _ = ticker.tick() => emit(&live, &config),
        }
    }
    emit(&live, &config);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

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
}
