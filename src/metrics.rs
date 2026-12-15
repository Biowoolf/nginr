//! Периодический снимок внутренних счётчиков в журнал через tracing.
//!
//! Включается переменной окружения `NGINR_METRICS_INTERVAL_MS`: целое число
//! миллисекунд от 1000 до 600000. Не задана, пустая или 0 — выключено.
//! Снимок — одна JSON-строка в событии с target `metrics`; адресов, ключей
//! кэша, заголовков и пользовательских данных в нём нет.
//!
//! Дополнительно можно поднять отдельный HTTP-эндпоинт: `NGINR_METRICS_LISTEN`
//! (адрес вида `127.0.0.1:9100`) и необязательный bearer-токен
//! `NGINR_METRICS_TOKEN`. Без токена эндпоинт разрешён только на loopback.
//! Он отдаёт тот же JSON по `GET /metrics` и `GET /healthz`.

use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::config::Config;
use crate::extra::Live;
use crate::grpc::PoolSnapshot;
use crate::hist::{Histogram, HistogramSnapshot};
use crate::proxy::{CacheStats, ProxyProgressSnapshot};

/// Переменная окружения с интервалом снимка в миллисекундах.
pub(crate) const METRICS_INTERVAL_ENV: &str = "NGINR_METRICS_INTERVAL_MS";
/// Минимальный допустимый интервал снимка.
pub(crate) const MIN_METRICS_INTERVAL_MS: u64 = 1_000;
/// Максимальный допустимый интервал снимка.
pub(crate) const MAX_METRICS_INTERVAL_MS: u64 = 600_000;

/// Переменная окружения с адресом необязательного HTTP-эндпоинта метрик.
pub(crate) const METRICS_LISTEN_ENV: &str = "NGINR_METRICS_LISTEN";
/// Переменная окружения с необязательным bearer-токеном эндпоинта.
pub(crate) const METRICS_TOKEN_ENV: &str = "NGINR_METRICS_TOKEN";

/// Максимальная длина bearer-токена (заголовки запроса ограничены отдельно).
const MAX_TOKEN_LEN: usize = 4096;
/// Максимальный размер заголовков запроса к HTTP-эндпоинту.
const MAX_REQUEST_HEAD_BYTES: usize = 8 * 1024;
/// Таймаут чтения заголовков запроса к HTTP-эндпоинту.
const REQUEST_HEAD_TIMEOUT: Duration = Duration::from_secs(5);
/// Таймаут записи ответа HTTP-эндпоинта (защита от медленного читателя).
const RESPONSE_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// Предел одновременных соединений HTTP-эндпоинта.
const MAX_ENDPOINT_CONNECTIONS: usize = 64;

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
    const COUNT: usize = 15;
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

/// Счётчики трассировки из `crate::trace::stats()`.
#[derive(Debug, Clone, Copy, Serialize)]
struct TraceMetrics {
    enabled: bool,
    enqueued_traces: u64,
    exported_traces: u64,
    dropped_traces: u64,
    failed_exports: u64,
    dropped_spans: u64,
    exported_spans: u64,
}

impl From<crate::trace::TraceStats> for TraceMetrics {
    fn from(stats: crate::trace::TraceStats) -> Self {
        Self {
            enabled: stats.enabled,
            enqueued_traces: stats.enqueued_traces,
            exported_traces: stats.exported_traces,
            dropped_traces: stats.dropped_traces,
            failed_exports: stats.failed_exports,
            dropped_spans: stats.dropped_spans,
            exported_spans: stats.exported_spans,
        }
    }
}

#[derive(Debug, Serialize)]
struct Snapshot {
    http: HttpMetrics,
    caches: Vec<CacheMetrics>,
    grpc_pools: Vec<GrpcPoolMetrics>,
    proxy_upstreams: Vec<ProxyProgressSnapshot>,
    histograms: BTreeMap<&'static str, HistogramSnapshot>,
    trace: TraceMetrics,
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
        histograms: histograms_snapshot(),
        trace: TraceMetrics::from(crate::trace::stats()),
    }
}

/// Одна JSON-строка снимка счётчиков. Функция без побочных эффектов, пригодная
/// для тестов; читает только атомарные счётчики и статические имена.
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

/// Проверенная конфигурация HTTP-эндпоинта метрик.
#[derive(Clone)]
pub(crate) struct EndpointConfig {
    listen: SocketAddr,
    token: Option<Arc<str>>,
}

impl std::fmt::Debug for EndpointConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EndpointConfig")
            .field("listen", &self.listen)
            .field("auth", &self.token.is_some())
            .finish()
    }
}

impl EndpointConfig {
    pub(crate) fn listen_addr(&self) -> SocketAddr {
        self.listen
    }

    pub(crate) fn has_token(&self) -> bool {
        self.token.is_some()
    }
}

/// Разбирает `NGINR_METRICS_LISTEN` / `NGINR_METRICS_TOKEN`.
///
/// `Ok(None)` — эндпоинт выключен (адрес не задан или пуст). Без токена
/// разрешён только loopback; не-loopback без токена — ошибка (эндпоинт не
/// стартует). Значение токена никогда не попадает в текст ошибки.
pub(crate) fn parse_endpoint(
    listen: Option<&str>,
    token: Option<&str>,
) -> Result<Option<EndpointConfig>, String> {
    let Some(listen) = listen else {
        return Ok(None);
    };
    let listen = listen.trim();
    if listen.is_empty() {
        return Ok(None);
    }
    let addr: SocketAddr = listen.parse().map_err(|_| {
        format!("{METRICS_LISTEN_ENV}={listen:?}: ожидается адрес вида 127.0.0.1:9100")
    })?;
    let token = token.map(str::trim).filter(|value| !value.is_empty());
    if let Some(token) = token {
        if token.len() > MAX_TOKEN_LEN {
            return Err(format!(
                "{METRICS_TOKEN_ENV}: токен длиннее {MAX_TOKEN_LEN} байт"
            ));
        }
        if !token.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(format!(
                "{METRICS_TOKEN_ENV}: токен должен состоять из видимых ASCII-символов без пробелов"
            ));
        }
    }
    if !addr.ip().is_loopback() && token.is_none() {
        return Err(format!(
            "{METRICS_LISTEN_ENV}={addr}: без {METRICS_TOKEN_ENV} HTTP-эндпоинт метрик разрешён только на loopback-адресах"
        ));
    }
    Ok(Some(EndpointConfig {
        listen: addr,
        token: token.map(Arc::from),
    }))
}

/// Читает настройки HTTP-эндпоинта из окружения. `Ok(None)` — выключен.
pub(crate) fn endpoint_from_env() -> Result<Option<EndpointConfig>, String> {
    let listen = match std::env::var(METRICS_LISTEN_ENV) {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(format!("{METRICS_LISTEN_ENV}: значение не является UTF-8"))
        }
    };
    if listen.trim().is_empty() {
        return Ok(None);
    }
    let token = match std::env::var(METRICS_TOKEN_ENV) {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(format!("{METRICS_TOKEN_ENV}: значение не является UTF-8"))
        }
    };
    parse_endpoint(Some(&listen), token.as_deref())
}

/// Занимает TCP-порт HTTP-эндпоинта. Ошибка возвращается строкой для журнала.
pub(crate) async fn bind_endpoint(endpoint: &EndpointConfig) -> Result<TcpListener, String> {
    TcpListener::bind(endpoint.listen).await.map_err(|err| {
        format!(
            "{METRICS_LISTEN_ENV}={}: не удалось слушать HTTP-эндпоинт метрик: {err}",
            endpoint.listen
        )
    })
}

/// Состояние, общее для обработчиков соединений эндпоинта.
#[derive(Clone)]
struct EndpointState {
    token: Option<Arc<str>>,
    live: Arc<Live>,
    config: Arc<Config>,
}

/// Фоновая задача HTTP-эндпоинта. Останавливается по `shutdown`, переставая
/// принимать соединения; обработчики тоже видят отмену и завершаются.
pub(crate) async fn run_endpoint(
    listener: TcpListener,
    endpoint: EndpointConfig,
    live: Arc<Live>,
    config: Config,
    shutdown: CancellationToken,
) {
    let state = EndpointState {
        token: endpoint.token,
        live,
        config: Arc::new(config),
    };
    let permits = Arc::new(Semaphore::new(MAX_ENDPOINT_CONNECTIONS));
    let mut connections = JoinSet::new();
    loop {
        while connections.try_join_next().is_some() {}
        let permit = tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            permit = Arc::clone(&permits).acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => break,
            },
        };
        let accepted = tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            result = listener.accept() => result,
        };
        match accepted {
            Ok((stream, _peer)) => {
                let state = state.clone();
                let stop = shutdown.clone();
                connections.spawn(async move {
                    let _permit = permit;
                    serve_endpoint_connection(stream, state, stop).await;
                });
            }
            Err(err) => {
                if shutdown.is_cancelled() {
                    break;
                }
                tracing::warn!(target: "metrics", %err, "HTTP-эндпоинт метрик: ошибка accept");
                tokio::select! {
                    biased;
                    () = shutdown.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                }
            }
        }
    }
    let _ = tokio::time::timeout(Duration::from_millis(200), async {
        while connections.join_next().await.is_some() {}
    })
    .await;
    connections.abort_all();
}

enum HeadRead {
    Eof,
    TooLarge,
    Invalid,
    Head(String),
}

async fn read_request_head(stream: &mut TcpStream) -> HeadRead {
    let mut buffer = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(end) = head_end(&buffer) {
            return match String::from_utf8(buffer[..end].to_vec()) {
                Ok(head) => HeadRead::Head(head),
                Err(_) => HeadRead::Invalid,
            };
        }
        if buffer.len() >= MAX_REQUEST_HEAD_BYTES {
            return HeadRead::TooLarge;
        }
        let room = MAX_REQUEST_HEAD_BYTES - buffer.len();
        let limit = room.min(chunk.len());
        match stream.read(&mut chunk[..limit]).await {
            Ok(0) => {
                return if buffer.is_empty() {
                    HeadRead::Eof
                } else {
                    HeadRead::Invalid
                };
            }
            Ok(read) => buffer.extend_from_slice(&chunk[..read]),
            Err(_) => return HeadRead::Eof,
        }
    }
}

fn head_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .or_else(|| buffer.windows(2).position(|window| window == b"\n\n"))
}

struct ParsedRequest {
    method: String,
    path: String,
    authorization: Vec<String>,
}

fn parse_request_head(head: &str) -> Result<ParsedRequest, ()> {
    let mut lines = head
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line));
    let request_line = lines.next().ok_or(())?;
    let mut parts = request_line.split(' ');
    let method = parts.next().ok_or(())?;
    let target = parts.next().ok_or(())?;
    let version = parts.next().ok_or(())?;
    if method.is_empty() || target.is_empty() || parts.next().is_some() {
        return Err(());
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(());
    }
    if !method.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(());
    }
    let mut authorization = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':').ok_or(())?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(());
        }
        if name.eq_ignore_ascii_case("authorization") {
            authorization.push(value.trim().to_string());
        }
    }
    let path = target_path(target).ok_or(())?;
    Ok(ParsedRequest {
        method: method.to_string(),
        path,
        authorization,
    })
}

fn target_path(target: &str) -> Option<String> {
    if !target.bytes().all(|byte| byte.is_ascii_graphic()) {
        return None;
    }
    let mut rest = target;
    if let Some(after_scheme) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    {
        rest = match after_scheme.find('/') {
            Some(index) => &after_scheme[index..],
            None => "/",
        };
    }
    if !rest.starts_with('/') {
        return None;
    }
    let path = rest.split('?').next().unwrap_or(rest);
    if path.is_empty() {
        return Some("/".to_string());
    }
    Some(path.to_string())
}

fn token_allows(parsed: &ParsedRequest, token: Option<&str>) -> bool {
    let Some(token) = token else {
        return true;
    };
    if parsed.authorization.len() != 1 {
        return false;
    }
    let value = parsed.authorization[0].as_bytes();
    if value.len() != "Bearer ".len() + token.len() {
        return false;
    }
    if !value[.."Bearer ".len()].eq_ignore_ascii_case(b"Bearer ") {
        return false;
    }
    constant_time_eq(&value["Bearer ".len()..], token.as_bytes())
}

/// Сравнение без раннего выхода по содержимому: только проверка длины и XOR.
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn http_response(
    status: u16,
    reason: &'static str,
    content_type: &'static str,
    body: &[u8],
    head_only: bool,
    extra: &[(&'static str, &'static str)],
) -> Vec<u8> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n",
        body.len()
    );
    for (name, value) in extra {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    if !head_only {
        out.extend_from_slice(body);
    }
    out
}

async fn write_response(stream: &mut TcpStream, response: &[u8], shutdown: &CancellationToken) {
    tokio::select! {
        biased;
        () = shutdown.cancelled() => {}
        _ = tokio::time::timeout(RESPONSE_WRITE_TIMEOUT, async {
            if stream.write_all(response).await.is_ok() {
                let _ = stream.shutdown().await;
            }
        }) => {
        }
    }
}

async fn serve_endpoint_connection(
    mut stream: TcpStream,
    state: EndpointState,
    shutdown: CancellationToken,
) {
    let _ = stream.set_nodelay(true);
    let head = tokio::select! {
        biased;
        () = shutdown.cancelled() => return,
        result = tokio::time::timeout(REQUEST_HEAD_TIMEOUT, read_request_head(&mut stream)) => {
            match result {
                Err(_) => {
                    let response = http_response(
                        408,
                        "Request Timeout",
                        "text/plain; charset=utf-8",
                        b"request timeout\n",
                        false,
                        &[],
                    );
                    write_response(&mut stream, &response, &shutdown).await;
                    return;
                }
                Ok(head) => head,
            }
        }
    };
    let parsed = match head {
        HeadRead::Head(head) => parse_request_head(&head).ok(),
        HeadRead::Eof => return,
        HeadRead::TooLarge => {
            let response = http_response(
                431,
                "Request Header Fields Too Large",
                "text/plain; charset=utf-8",
                b"request headers too large\n",
                false,
                &[],
            );
            write_response(&mut stream, &response, &shutdown).await;
            return;
        }
        HeadRead::Invalid => None,
    };
    let Some(parsed) = parsed else {
        let response = http_response(
            400,
            "Bad Request",
            "text/plain; charset=utf-8",
            b"bad request\n",
            false,
            &[],
        );
        write_response(&mut stream, &response, &shutdown).await;
        return;
    };
    let head_only = parsed.method == "HEAD";
    let response = if parsed.method != "GET" && parsed.method != "HEAD" {
        http_response(
            405,
            "Method Not Allowed",
            "text/plain; charset=utf-8",
            b"method not allowed\n",
            false,
            &[("Allow", "GET, HEAD")],
        )
    } else {
        match parsed.path.as_str() {
            "/healthz" => http_response(
                200,
                "OK",
                "text/plain; charset=utf-8",
                b"ok\n",
                head_only,
                &[],
            ),
            "/metrics" => {
                if !token_allows(&parsed, state.token.as_deref()) {
                    http_response(
                        401,
                        "Unauthorized",
                        "text/plain; charset=utf-8",
                        b"unauthorized\n",
                        head_only,
                        &[("WWW-Authenticate", "Bearer")],
                    )
                } else {
                    let body = snapshot_json(&state.live, &state.config);
                    http_response(
                        200,
                        "OK",
                        "application/json",
                        body.as_bytes(),
                        head_only,
                        &[],
                    )
                }
            }
            _ => http_response(
                404,
                "Not Found",
                "text/plain; charset=utf-8",
                b"not found\n",
                head_only,
                &[],
            ),
        }
    };
    write_response(&mut stream, &response, &shutdown).await;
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
        let value: serde_json::Value =
            serde_json::from_str(&snapshot_json(&live, &config)).unwrap();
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
        assert_eq!(trace.len(), 7);
        assert!(trace["enabled"].is_boolean(), "{trace:?}");
        for field in [
            "enqueued_traces",
            "exported_traces",
            "dropped_traces",
            "failed_exports",
            "dropped_spans",
            "exported_spans",
        ] {
            assert!(trace[field].is_u64(), "trace.{field}: {trace:?}");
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
        };
        let value = serde_json::to_value(TraceMetrics::from(source)).unwrap();
        assert_eq!(value["enabled"], true);
        assert_eq!(value["enqueued_traces"], 11);
        assert_eq!(value["exported_traces"], 12);
        assert_eq!(value["dropped_traces"], 13);
        assert_eq!(value["failed_exports"], 14);
        assert_eq!(value["dropped_spans"], 15);
        assert_eq!(value["exported_spans"], 16);
        assert_eq!(value.as_object().unwrap().len(), 7);
    }

    #[test]
    fn histogram_observations_reach_snapshot_json() {
        let config = metrics_config();
        let live = Live::new();
        let before: serde_json::Value =
            serde_json::from_str(&snapshot_json(&live, &config)).unwrap();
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
        let after: serde_json::Value =
            serde_json::from_str(&snapshot_json(&live, &config)).unwrap();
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
        assert!(parse_endpoint(None, Some("secret")).unwrap().is_none());
        assert!(parse_endpoint(Some(""), None).unwrap().is_none());
        assert!(parse_endpoint(Some("  "), Some("secret"))
            .unwrap()
            .is_none());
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
        let config = parse_endpoint(Some("0.0.0.0:9100"), Some("  tok  "))
            .unwrap()
            .expect("с токеном любой адрес");
        assert!(config.has_token());
        assert_eq!(
            config.listen_addr(),
            "0.0.0.0:9100".parse::<SocketAddr>().unwrap()
        );
        let config = parse_endpoint(Some("[::]:9100"), Some("tok"))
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
        for token in ["has space", "секрет", "tab\there"] {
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
        let config = parse_endpoint(Some("127.0.0.1:9100"), Some("top-secret-token"))
            .unwrap()
            .unwrap();
        let debug = format!("{config:?}");
        assert!(!debug.contains("top-secret-token"), "{debug}");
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
        let (addr, stop, task) =
            start_endpoint(Arc::clone(&live), config, Some("s3cret-token")).await;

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
            b"GET /metrics HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer s3cret-tokeN\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(wrong.starts_with("HTTP/1.1 401"), "{wrong}");
        assert!(!wrong.contains("s3cret-token"), "{wrong}");

        // Два заголовка Authorization (даже с одним верным) — неоднозначно, 401.
        let duplicate = http_exchange(
            addr,
            b"GET /metrics HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer s3cret-token\r\nAuthorization: Bearer s3cret-token\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(duplicate.starts_with("HTTP/1.1 401"), "{duplicate}");

        // Верный токен: имя заголовка и схема сравниваются без учёта регистра.
        let ok = http_exchange(
            addr,
            b"GET /metrics HTTP/1.1\r\nHost: t\r\nauthorization: bearer s3cret-token\r\nConnection: close\r\n\r\n",
        )
        .await;
        let (head, body) = split_response(&ok);
        assert!(head.starts_with("HTTP/1.1 200 OK"), "{ok}");
        assert_eq!(header_value(head, "content-type"), Some("application/json"));
        assert_eq!(header_value(head, "cache-control"), Some("no-store"));
        assert_eq!(header_value(head, "connection"), Some("close"));
        assert!(!head.contains("s3cret-token"), "токен не эхоится: {head}");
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
            "dropped_spans",
            "exported_spans",
        ] {
            assert!(
                value["trace"].get(field).is_some(),
                "нет trace.{field}: {body}"
            );
        }
        assert!(!body.contains("127.0.0.1"), "{body}");

        stop_endpoint(stop, task).await;
    }

    #[tokio::test]
    async fn metrics_endpoint_routing_methods_and_heads() {
        let live = Live::new();
        let config = metrics_config();
        let (addr, stop, task) = start_endpoint(Arc::clone(&live), config, Some("tok")).await;

        for request in [
            &b"GET /nope HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"[..],
            &b"GET /nope/ HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer tok\r\nConnection: close\r\n\r\n"[..],
        ] {
            let response = http_exchange(addr, request).await;
            assert!(response.starts_with("HTTP/1.1 404 Not Found"), "{response}");
        }

        let method = http_exchange(
            addr,
            b"POST /metrics HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer tok\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc",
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
            b"GET /metrics?x=1 HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer tok\r\nConnection: close\r\n\r\n",
        )
        .await;
        let (get_head, get_body) = split_response(&get);
        assert!(get_head.starts_with("HTTP/1.1 200 OK"), "{get}");
        let length = header_value(get_head, "content-length").unwrap();
        assert_eq!(length.parse::<usize>().unwrap(), get_body.len());

        let head_response = http_exchange(
            addr,
            b"HEAD /metrics HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer tok\r\nConnection: close\r\n\r\n",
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
}
