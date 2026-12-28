mod buffer;
mod cache;
mod cache_fs;
mod cache_manager;
mod protocol;
mod rewrite;
#[cfg(test)]
mod tests;
mod transport;
mod upstream;

pub(crate) use buffer::default_temp_path;
pub use buffer::ProxyBuffers;
pub(crate) use cache::{
    accel_buffering_override, acquire_cache_refresh, cache_methods, cache_upstream_headers,
    default_cache_key, header_cache_ttl, hit_response, revalidation_header_allowed, stamp_vary,
    valid_ttl, wait_cache_lock, CacheFillLock, CacheLockWait, CacheStats, CacheStatus, CachedHit,
};
pub use cache::{CacheTime, CacheZone};
pub(crate) use protocol::PassUpstreamTrailers;
pub use rewrite::{
    CookieFlagsRule, CookieName, ProxyRedirect, RewriteRule, COOKIE_HTTPONLY_OFF,
    COOKIE_HTTPONLY_ON, COOKIE_SAMESITE_LAX, COOKIE_SAMESITE_NONE, COOKIE_SAMESITE_OFF,
    COOKIE_SAMESITE_STRICT, COOKIE_SECURE_OFF, COOKIE_SECURE_ON,
};
pub(crate) use transport::{connect_upstream, set_transparent};
pub use transport::{ProxyBind, ProxyBindSpec};
pub use upstream::{
    ignore_header_bit, Group, HeaderVal, HostTarget, Peer, ProxyBody, ProxyMethod, SetHeader,
    Target, DEFAULT_HIDE_HEADERS, IGNORE_CACHE_CONTROL, IGNORE_EXPIRES, IGNORE_SET_COOKIE,
    IGNORE_VARY, IGNORE_X_ACCEL_BUFFERING, IGNORE_X_ACCEL_EXPIRES,
};
pub(crate) use upstream::{Balance, DynamicPeer, HashKey, RandomTwo, RouteKey, Sticky};

use buffer::*;
use cache::*;
#[cfg(test)]
use cache_manager::*;
use protocol::*;
use rewrite::*;
use transport::*;
use upstream::*;

use std::collections::{HashMap, VecDeque};
use std::error::Error as StdError;
use std::future::Future;
use std::io::{self, ErrorKind, SeekFrom};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Method, Request, Response, StatusCode, Uri, Version};
use hyper_util::rt::TokioIo;
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf,
};
use tokio::net::TcpStream;
use tokio::time::{sleep, Sleep};

use crate::config::{ClientBody, LocationKind};
use crate::http::{text_response, RespBody};
use crate::trace::{self, Span, SpanKind, TraceContext};
use crate::vars::Template;

/// Обратный прокси одного location. Тело запроса и ответ идут потоком либо
/// буферизуются согласно `proxy_buffering`/`proxy_request_buffering`.
#[derive(Debug, Clone)]
pub struct Proxy {
    pub target: Target,
    /// nginx `resolver` effective for this location. Present only when the
    /// configuration defines one; hostname targets are then resolved through
    /// this async DNS core instead of being resolved once at startup.
    pub(crate) resolver: Option<Arc<crate::dns::Resolver>>,
    /// TLS-профиль обычного HTTP/1.1 upstream; `None` для `http://`.
    /// Собирается один раз при загрузке конфига и неизменяем.
    pub(crate) tls: Option<Arc<crate::tls::TlsClientProfile>>,
    pub uri: Option<String>,
    pub headers: Vec<SetHeader>,
    pub headers_custom: bool,
    /// `proxy_hide_header` + дефолтный nginx-список минус `proxy_pass_header`.
    pub hide: Vec<String>,
    /// `proxy_method`; `None` — метод исходного клиентского запроса.
    pub method: Option<ProxyMethod>,
    /// `proxy_set_body`; `None` — тело исходного запроса.
    pub set_body: Option<ProxyBody>,
    /// `proxy_pass_request_headers` (по умолчанию on).
    pub pass_request_headers: bool,
    /// `proxy_pass_request_body` (по умолчанию on).
    pub pass_request_body: bool,
    /// `proxy_pass_trailers` (по умолчанию off): трейлеры апстрима уходят клиенту.
    pub pass_trailers: bool,
    /// Битовая маска `proxy_ignore_headers` (`IGNORE_*`).
    pub ignore_headers: u32,
    /// `proxy_redirect`: пусто — не переписывать (явный `off`).
    pub redirects: Vec<RewriteRule>,
    /// `proxy_cookie_domain`; пусто — выключено.
    pub cookie_domains: Vec<RewriteRule>,
    /// `proxy_cookie_path`; пусто — выключено.
    pub cookie_paths: Vec<RewriteRule>,
    /// `proxy_cookie_flags`; пусто — выключено.
    pub cookie_flags: Vec<CookieFlagsRule>,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub send_timeout: Duration,
    pub http_11: bool,
    pub next_error: bool,
    pub next_timeout: bool,
    /// `proxy_next_upstream invalid_header` (default off in nginx).
    pub next_invalid_header: bool,
    pub next_non_idempotent: bool,
    pub next_status: Vec<u16>,
    /// `proxy_intercept_errors on` (default off).
    pub intercept_errors: bool,
    /// `proxy_ignore_client_abort on` (default off).
    pub ignore_client_abort: bool,
    /// `proxy_next_upstream_timeout`; zero disables the retry window.
    pub next_upstream_timeout: Duration,
    /// `proxy_next_upstream_tries`; zero means unlimited, including first try.
    pub next_upstream_tries: u32,
    /// `proxy_limit_rate` in bytes/second; zero disables the limit.
    pub limit_rate: u64,
    /// `proxy_force_ranges on` (default off).
    pub force_ranges: bool,
    /// `proxy_bind`: local IP address and optional port (0 = ephemeral) for
    /// every new upstream TCP connection. `None` lets the OS choose the
    /// source address, exactly like an absent directive or explicit `off`.
    /// A [`ProxyBindSpec::Variable`] template is expanded with request
    /// variables on each new connection attempt, then parsed as a literal.
    pub bind: Option<ProxyBindSpec>,
    /// `proxy_bind ... transparent`: before bind, ask the kernel to allow a
    /// non-local source address. Default off.
    pub bind_transparent: bool,
    /// `proxy_socket_keepalive on` (default off): set SO_KEEPALIVE on new
    /// upstream TCP sockets (plain HTTP and HTTPS).
    pub socket_keepalive: bool,
    pub host_label: String,
    pub cache: Option<Arc<CacheZone>>,
    pub cache_key: Template,
    pub cache_valid: Vec<CacheTime>,
    pub cache_valid_explicit: bool,
    pub cache_methods: Vec<Method>,
    /// `proxy_cache_bypass`: запрос не читает ответ из кэша, но ответ при
    /// этом всё равно может быть сохранён (если не сработал `proxy_no_cache`).
    pub cache_bypass: Vec<Template>,
    /// `proxy_no_cache`: ответ с таким запросом не сохраняется в кэш.
    pub cache_no_cache: Vec<Template>,
    /// `proxy_cache_min_uses` (по умолчанию 1).
    pub cache_min_uses: u64,
    /// `proxy_cache_convert_head` (по умолчанию on): HEAD для похода в
    /// upstream и сохранения ответа трактуется как GET.
    pub cache_convert_head: bool,
    /// `proxy_cache_lock` (по умолчанию off): на холодном промахе только
    /// один запрос заполняет новый элемент, остальные ждут его появления.
    pub cache_lock: bool,
    /// `proxy_cache_lock_timeout` (по умолчанию 5s): сколько ждать чужой
    /// lock, прежде чем пойти в upstream без сохранения ответа.
    pub cache_lock_timeout: Duration,
    /// `proxy_cache_lock_age` (по умолчанию 5s): через сколько после
    /// захвата lock другой запрос может стать новым заполняющим.
    pub cache_lock_age: Duration,
    /// `proxy_cache_max_range_offset` (не задана — без ограничения): range-
    /// запрос с началом не меньше порога (а также суффиксный range и любой
    /// range при пороге 0) уходит в upstream, и его ответ не сохраняется.
    pub cache_max_range_offset: Option<u64>,
    pub stale_error: bool,
    pub stale_timeout: bool,
    pub stale_invalid_header: bool,
    pub stale_updating: bool,
    pub stale_http_500: bool,
    pub stale_http_502: bool,
    pub stale_http_503: bool,
    pub stale_http_504: bool,
    pub stale_http_403: bool,
    pub stale_http_404: bool,
    pub stale_http_429: bool,
    /// `proxy_cache_revalidate` (по умолчанию off): просроченная запись
    /// запрашивается условно по её Last-Modified/ETag.
    pub cache_revalidate: bool,
    /// `proxy_cache_background_update` (по умолчанию off): при разрешённом
    /// `use_stale updating` старый ответ отдаётся сразу, а обновление идёт
    /// отвязанной фоновой задачей.
    pub cache_background_update: bool,
    pub mirror: Option<MirrorTo>,
    /// Директивы буферизации (`proxy_buffering`, `proxy_request_buffering`,
    /// размеры буферов, temp-файлы).
    pub buffers: ProxyBuffers,
    /// Общие на все клоны счётчики фаз обращений к апстриму.
    pub(crate) stats: Arc<ProxyStats>,
}

impl Proxy {
    /// Идентичность счётчиков: клоны Proxy (включая mirror) делят один Arc.
    pub(crate) fn stats_identity(&self) -> usize {
        Arc::as_ptr(&self.stats) as usize
    }

    /// Плоский снимок счётчиков фаз без адресов, имён и заголовков.
    pub(crate) fn progress_stats(&self) -> ProxyProgressSnapshot {
        self.stats.snapshot()
    }
}

/// Куда отправить копию запроса. Свой `mirror` этой цели не выполняется.
pub struct MirrorDest {
    pub kind: LocationKind,
    pub proxy: Proxy,
    pub slice: u64,
    pub cache_key: Option<String>,
    pub cache_bypass: bool,
    pub cache_no_cache: bool,
    pub raw: String,
    pub path: String,
}

#[derive(Debug, Clone)]
pub struct MirrorTo {
    pub uri: String,
    pub pass_body: bool,
}

/// Атомарные счётчики фаз обращений к апстриму одного прокси-локации.
/// Включены всегда: Relaxed-инкремент без блокировок и выделений памяти
/// дешевле, чем проверка глобального флага. Длительности — суммарные
/// микросекунды; сложение saturating, чтобы переполнение не обнулило счётчик.
#[derive(Debug, Default)]
pub(crate) struct ProxyStats {
    requests_total: AtomicU64,
    attempts_total: AtomicU64,
    retries_total: AtomicU64,
    connect_failures: AtomicU64,
    connect_timeouts: AtomicU64,
    send_failures: AtomicU64,
    send_timeouts: AtomicU64,
    responses_total: AtomicU64,
    connect_micros_total: AtomicU64,
    connect_count: AtomicU64,
    headers_micros_total: AtomicU64,
    headers_count: AtomicU64,
}

/// Плоский снимок счётчиков Proxy для периодического JSON. Без адресов.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub(crate) struct ProxyProgressSnapshot {
    /// Вызовы drive обычных клиентских запросов (mirror-хопы не считаются).
    /// Cache hit тоже входит: запрос дошёл до proxy, но не до апстрима.
    pub requests_total: u64,
    /// Вызовы send_once, включая повторы по next_upstream и mirror-хопы.
    pub attempts_total: u64,
    /// Фактически начатый повторный attempt после неудачи (next_upstream).
    pub retries_total: u64,
    /// Ошибка нового TCP connect или HTTP/1 handshake после него.
    pub connect_failures: u64,
    /// Таймаут нового TCP connect (proxy_connect_timeout).
    pub connect_timeouts: u64,
    /// Ошибка отправки запроса/получения заголовков (Attempt::SendReset).
    pub send_failures: u64,
    /// Таймаут до получения заголовков ответа (Attempt::SendTimeout).
    pub send_timeouts: u64,
    /// Получены заголовки ответа апстрима (Attempt::Response).
    pub responses_total: u64,
    /// Суммарное время new TCP connect: успех и неуспех; без reuse и handshake.
    pub connect_micros_total: u64,
    /// Число измеренных new TCP connect (успех и неуспех).
    pub connect_count: u64,
    /// Суммарное время от начала dispatch до заголовков ответа (успешные).
    pub headers_micros_total: u64,
    /// Число полученных заголовков ответа (равно responses_total).
    pub headers_count: u64,
}

impl ProxyStats {
    /// Saturating-инкремент: try_update, а не заворачивающийся fetch_add.
    fn add(counter: &AtomicU64, value: u64) {
        let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
            Some(current.saturating_add(value))
        });
    }

    fn micros(started: Instant) -> u64 {
        u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
    }

    fn add_duration(total: &AtomicU64, count: &AtomicU64, started: Instant) -> u64 {
        let micros = Self::micros(started);
        Self::add(total, micros);
        Self::add(count, 1);
        micros
    }

    fn snapshot(&self) -> ProxyProgressSnapshot {
        ProxyProgressSnapshot {
            requests_total: self.requests_total.load(Ordering::Relaxed),
            attempts_total: self.attempts_total.load(Ordering::Relaxed),
            retries_total: self.retries_total.load(Ordering::Relaxed),
            connect_failures: self.connect_failures.load(Ordering::Relaxed),
            connect_timeouts: self.connect_timeouts.load(Ordering::Relaxed),
            send_failures: self.send_failures.load(Ordering::Relaxed),
            send_timeouts: self.send_timeouts.load(Ordering::Relaxed),
            responses_total: self.responses_total.load(Ordering::Relaxed),
            connect_micros_total: self.connect_micros_total.load(Ordering::Relaxed),
            connect_count: self.connect_count.load(Ordering::Relaxed),
            headers_micros_total: self.headers_micros_total.load(Ordering::Relaxed),
            headers_count: self.headers_count.load(Ordering::Relaxed),
        }
    }
}

#[derive(Clone)]
pub struct Ctx {
    pub peer: SocketAddr,
    pub max_body: u64,
    pub max_header: usize,
    /// Действующие `client_body_buffer_size` / `client_body_temp_path`
    /// (наследуются http → server → location).
    pub client_body: ClientBody,
    pub cache_key: Option<String>,
    /// Заголовки клиентского запроса. Нужны, чтобы HIT кэша совпал с `Vary`.
    pub request_headers: HeaderMap,
    pub mirror_hop: bool,
    pub slice: u64,
    /// Условие `proxy_cache_bypass` уже вычислено по request-time
    /// переменным этого запроса.
    pub cache_bypass: bool,
    /// Условие `proxy_no_cache` уже вычислено по request-time переменным.
    pub cache_no_cache: bool,
    /// Схема исходного клиентского запроса (`$scheme`, `$https`).
    pub https: bool,
    /// `$server_name` выбранного виртуального сервера.
    pub server_name: String,
    /// Локальный адрес соединения (`$server_addr`).
    pub server_addr: String,
    /// Локальный порт соединения (`$server_port`); 0 — неизвестен.
    pub server_port: u16,
    /// `$request_id` исходного запроса (hex).
    pub request_id: String,
    /// Внутренний фоновый запрос обновления кэша: не читает/не запускает
    /// обновление заново, а обновляет уже выбранную просроченную запись.
    pub cache_refresh: bool,
}

enum Choice {
    Single(SocketAddr),
    Peer { group: Arc<Group>, addr: SocketAddr },
}

impl Choice {
    fn addr(&self) -> SocketAddr {
        match self {
            Self::Single(addr) => *addr,
            Self::Peer { addr, .. } => *addr,
        }
    }

    fn group(&self) -> Option<Arc<Group>> {
        match self {
            Self::Single(_) => None,
            Self::Peer { group, .. } => Some(Arc::clone(group)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailKind {
    Limit,
    Timeout,
    Reset,
}

#[derive(Debug)]
struct BodyFail(FailKind);

impl std::fmt::Display for BodyFail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.0 {
            FailKind::Limit => "тело больше лимита",
            FailKind::Timeout => "таймаут",
            FailKind::Reset => "обрыв",
        })
    }
}

impl StdError for BodyFail {}

enum Attempt {
    Limit,
    ConnectTimeout,
    ConnectReset,
    SendTimeout,
    SendReset,
    /// Апстрим вернул пустой/невалидный ответ вместо заголовков.
    SendInvalidHeader,
    Response(Box<Delivered>),
}

struct Delivered {
    response: Response<Incoming>,
    sender: Pooled,
    group: Option<Arc<Group>>,
    addr: SocketAddr,
    guard: Option<ConnGuard>,
    closer: Option<Shut>,
    trace: Option<AttemptTrace>,
}

pub async fn forward(
    mut request: Request<Incoming>,
    kind: &LocationKind,
    proxy: &Proxy,
    mirror: Option<MirrorDest>,
    ctx: Ctx,
    decoded: &str,
) -> Response<RespBody> {
    if let Ok(Some(len)) = content_length(request.headers()) {
        if len > ctx.max_body {
            return text_response(StatusCode::PAYLOAD_TOO_LARGE);
        }
    }
    let upgrading = request.headers().contains_key(header::UPGRADE)
        && proxy
            .headers
            .iter()
            .any(|item| item.name.eq_ignore_ascii_case("upgrade"));
    let client_up = if upgrading {
        Some(hyper::upgrade::on(&mut request))
    } else {
        None
    };
    let method = request.method().clone();
    let version = request.version();
    let query = request.uri().query().map(str::to_string);
    let raw = request
        .uri()
        .path_and_query()
        .map(|value| value.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let client_path = request.uri().path().to_string();
    let (parts, incoming) = request.into_parts();
    let empty = request_is_empty(&parts.headers);
    let carry = if empty { None } else { Some(incoming) };
    Box::pin(drive(
        Drive {
            method,
            version,
            headers: parts.headers,
            query,
            raw,
            client_path,
            carry,
            replay: None,
            empty,
            client_up,
        },
        kind,
        proxy,
        mirror,
        ctx,
        decoded,
    ))
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn forward_buffered(
    method: Method,
    version: Version,
    path_and_query: &str,
    headers: HeaderMap,
    body: Bytes,
    kind: &LocationKind,
    proxy: &Proxy,
    mirror: Option<MirrorDest>,
    ctx: Ctx,
    decoded: &str,
) -> Response<RespBody> {
    if body.len() as u64 > ctx.max_body {
        return text_response(StatusCode::PAYLOAD_TOO_LARGE);
    }
    if let Ok(Some(len)) = content_length(&headers) {
        if len > ctx.max_body {
            return text_response(StatusCode::PAYLOAD_TOO_LARGE);
        }
    }
    let client_path = path_and_query.split('?').next().unwrap_or("/").to_string();
    let query = path_and_query
        .split_once('?')
        .map(|(_, query)| query.to_string());
    let empty = body.is_empty();
    Box::pin(drive(
        Drive {
            method,
            version,
            headers,
            query,
            raw: path_and_query.to_string(),
            client_path,
            carry: None,
            replay: if empty {
                None
            } else {
                Some(Replay::Memory(body))
            },
            empty,
            client_up: None,
        },
        kind,
        proxy,
        mirror,
        ctx,
        decoded,
    ))
    .await
}

pub async fn forward_empty(
    method: Method,
    path_and_query: &str,
    headers: HeaderMap,
    kind: &LocationKind,
    proxy: &Proxy,
    ctx: Ctx,
    decoded: &str,
) -> Response<RespBody> {
    let client_path = path_and_query.split('?').next().unwrap_or("/").to_string();
    let query = path_and_query
        .split_once('?')
        .map(|(_, query)| query.to_string());
    Box::pin(drive(
        Drive {
            method,
            version: Version::HTTP_11,
            headers,
            query,
            raw: path_and_query.to_string(),
            client_path,
            carry: None,
            replay: None,
            empty: true,
            client_up: None,
        },
        kind,
        proxy,
        None,
        ctx,
        decoded,
    ))
    .await
}

/// HTTP-layer entry point for `proxy_force_ranges on` (PROXY-05).
pub(crate) fn force_ranges_response(
    response: Response<RespBody>,
    request_headers: &HeaderMap,
    max_ranges: u32,
) -> Response<RespBody> {
    protocol::apply_force_ranges(response, request_headers, max_ranges)
}

/// HTTP-layer entry point for `proxy_ignore_client_abort on` (PROXY-05).
pub(crate) fn ignore_client_abort_response(response: Response<RespBody>) -> Response<RespBody> {
    protocol::ignore_client_abort_response(response)
}

struct Drive {
    method: Method,
    version: Version,
    headers: HeaderMap,
    query: Option<String>,
    raw: String,
    client_path: String,
    carry: Option<Incoming>,
    replay: Option<Replay>,
    empty: bool,
    client_up: Option<hyper::upgrade::OnUpgrade>,
}

async fn drive(
    input: Drive,
    kind: &LocationKind,
    proxy: &Proxy,
    mirror: Option<MirrorDest>,
    ctx: Ctx,
    decoded: &str,
) -> Response<RespBody> {
    let mut cache_status = None;
    let response = Box::pin(drive_inner(
        input,
        kind,
        proxy,
        mirror,
        ctx,
        decoded,
        &mut cache_status,
    ))
    .await;
    if let Some(status) = cache_status {
        let mut response = response;
        response.extensions_mut().insert(status);
        response
    } else {
        response
    }
}

async fn drive_inner(
    mut input: Drive,
    kind: &LocationKind,
    proxy: &Proxy,
    mirror: Option<MirrorDest>,
    ctx: Ctx,
    decoded: &str,
    cache_status: &mut Option<CacheStatus>,
) -> Response<RespBody> {
    if !ctx.mirror_hop {
        ProxyStats::add(&proxy.stats.requests_total, 1);
    }
    let path = upstream_path(
        kind,
        proxy.uri.as_deref(),
        decoded,
        &input.raw,
        input.query.as_deref(),
    );
    let resolved_bind;
    let proxy = match proxy.resolve_bind_rewrite(&input, decoded, &ctx) {
        Ok(Some(resolved)) => {
            resolved_bind = resolved;
            resolved_bind.as_ref()
        }
        Ok(None) => proxy,
        Err(()) => return text_response(StatusCode::BAD_GATEWAY),
    };
    let rewrite_vars = rules_need_vars(proxy).then(|| RewriteVars::new(&input, decoded, &ctx));
    if !ctx.mirror_hop {
        if let (Some(spec), Some(dest)) = (proxy.mirror.clone(), mirror) {
            let copy = if spec.pass_body && !input.empty {
                if let Some(incoming) = input.carry.take() {
                    match read_capped(incoming, ctx.max_body, proxy.send_timeout).await {
                        Ok(bytes) => {
                            let copy = bytes.clone();
                            input.empty = bytes.is_empty();
                            input.replay = Some(Replay::Memory(bytes));
                            copy
                        }
                        Err(FailKind::Limit) => {
                            return text_response(StatusCode::PAYLOAD_TOO_LARGE);
                        }
                        Err(FailKind::Timeout) => {
                            return text_response(StatusCode::GATEWAY_TIMEOUT);
                        }
                        Err(FailKind::Reset) => return text_response(StatusCode::BAD_GATEWAY),
                    }
                } else if let Some(Replay::Memory(bytes)) = &input.replay {
                    bytes.clone()
                } else {
                    Bytes::new()
                }
            } else {
                Bytes::new()
            };
            spawn_mirror(&spec, &dest, &input, copy, &ctx);
        }
    }
    // `proxy_set_body` заменяет тело, но nginx всё равно дочитывает исходное
    // клиентское тело (при `request_buffering off` он не включает
    // no_buffering, когда задан body_values). Ошибки чтения — те же 413/504/500.
    let set_body = match &proxy.set_body {
        Some(ProxyBody::Literal(body)) => Some(body.clone()),
        Some(ProxyBody::Template(_)) | None => None,
    };
    if let Some(body) = set_body {
        if input.replay.is_none() && !input.empty {
            if let Some(incoming) = input.carry.take() {
                if let Err(fail) = buffer_request(
                    incoming,
                    ctx.max_body,
                    &proxy.buffers,
                    &ctx.client_body,
                    proxy.send_timeout,
                )
                .await
                {
                    return text_response(match fail {
                        BufferFail::Limit => StatusCode::PAYLOAD_TOO_LARGE,
                        BufferFail::Timeout => StatusCode::GATEWAY_TIMEOUT,
                        BufferFail::Io => StatusCode::INTERNAL_SERVER_ERROR,
                    });
                }
            }
        }
        input.carry = None;
        input.empty = body.is_empty();
        input.replay = Some(Replay::Memory(body));
    } else if !proxy.pass_request_body {
        // `proxy_pass_request_body off`: оригинальное тело не уходит на
        // апстрим, но должно быть дочитано до конца с проверкой
        // `client_max_body_size` (включая chunked). Без чтения hyper мог бы
        // закрыть соединение, не дав 413 на тело сверх лимита.
        // Объявленный Content-Length уже проверен по client_max_body_size
        // (и body-off, как в nginx, не ждёт неотправленное клиентом тело).
        // Без Content-Length размер известен только из потока (chunked
        // HTTP/1.x или DATA HTTP/2) — его и дочитываем.
        if input.replay.is_none()
            && !input.empty
            && !input.headers.contains_key(header::CONTENT_LENGTH)
        {
            if let Some(incoming) = input.carry.take() {
                if let Err(error) =
                    crate::client_body::drain(incoming, ctx.max_body, proxy.send_timeout).await
                {
                    return text_response(match error {
                        crate::client_body::BodyError::Limit => StatusCode::PAYLOAD_TOO_LARGE,
                        crate::client_body::BodyError::Timeout => StatusCode::GATEWAY_TIMEOUT,
                        crate::client_body::BodyError::Io => StatusCode::BAD_GATEWAY,
                        crate::client_body::BodyError::Storage => StatusCode::INTERNAL_SERVER_ERROR,
                    });
                }
            }
        }
        input.carry = None;
        input.replay = None;
        input.empty = true;
    } else {
        // `proxy_request_buffering on` (по умолчанию): тело клиента читается
        // целиком до обращения к апстриму (и до чтения кэша), чтобы его можно
        // было повторить по `proxy_next_upstream`. Для `off` тело остаётся
        // потоковым, кроме chunked-запроса с исходящим HTTP/1.0: в nginx такой
        // запрос всё равно буферизуется, иначе длину не передать.
        let force_buffer = !proxy.buffers.request_buffering
            && !proxy.http_11
            && input.headers.contains_key(header::TRANSFER_ENCODING);
        if (proxy.buffers.request_buffering || force_buffer)
            && input.replay.is_none()
            && !input.empty
        {
            if let Some(incoming) = input.carry.take() {
                match buffer_request(
                    incoming,
                    ctx.max_body,
                    &proxy.buffers,
                    &ctx.client_body,
                    proxy.send_timeout,
                )
                .await
                {
                    Ok((replay, len)) => {
                        input.empty = len == 0;
                        input.replay = Some(replay);
                    }
                    Err(BufferFail::Limit) => return text_response(StatusCode::PAYLOAD_TOO_LARGE),
                    Err(BufferFail::Timeout) => return text_response(StatusCode::GATEWAY_TIMEOUT),
                    Err(BufferFail::Io) => return text_response(StatusCode::INTERNAL_SERVER_ERROR),
                }
            }
        }
    }
    let slice_on = ctx.slice > 0 && input.method == Method::GET;
    // `$upstream_cache_status` непуст только тогда, когда кэш реально
    // выбран для этого запроса (зона задана, метод разрешён). Как и в nginx,
    // проверка метода идёт до вычисления bypass-условия.
    let cache_applicable = !slice_on
        && proxy.cache.is_some()
        && ctx.cache_key.is_some()
        && proxy.cache_methods.contains(&input.method);
    if cache_applicable {
        *cache_status = Some(if ctx.cache_bypass && !ctx.cache_refresh {
            CacheStatus::Bypass
        } else {
            CacheStatus::Miss
        });
    }
    // Bypass и срез не читают кэш. Как и в nginx, bypass-запрос, который
    // сохраняет ответ, не проходит порог min_uses (создаваемая запись сразу
    // становится пригодной); обычный запрос должен набрать min_uses.
    let mut cache_save_ok = slice_on || ctx.cache_bypass || ctx.cache_refresh;
    let mut stale = None;
    // Владелец `proxy_cache_lock` (если этот запрос им стал). До получения
    // заголовков guard лежит здесь; после — внутри тела ответа/StoreBody.
    let mut cache_lock: Option<CacheLockGuard> = None;
    if cache_applicable && ctx.cache_refresh {
        // Фоновое обновление не проходит min_uses-счётчик и не берёт lock:
        // оно уже владеет слотом ключа (CacheRefreshGuard). Если запись
        // успела стать свежей — просто возвращаем её, а если исчезла —
        // заполняем заново как холодный промах.
        if let (Some(zone), Some(key)) = (proxy.cache.as_ref(), ctx.cache_key.as_deref()) {
            if let Some(found) = zone
                .lookup_matching(
                    key,
                    input.method != Method::HEAD,
                    &ctx.request_headers,
                    proxy.ignore_headers & IGNORE_VARY != 0,
                )
                .await
            {
                if found.fresh {
                    *cache_status = Some(CacheStatus::Hit);
                    return response_from_cache(found, &input.method);
                }
                *cache_status = Some(CacheStatus::Expired);
                stale = Some(found);
            }
        }
    } else if cache_applicable {
        let (found, uses) = lookup_cache_counted(proxy, &ctx, &input.method, false).await;
        if let Some(found) = found {
            if found.fresh {
                *cache_status = Some(CacheStatus::Hit);
                return response_from_cache(found, &input.method);
            }
            // Просроченная запись уже существует: её обновление не обязано
            // снова набирать min_uses.
            cache_save_ok = true;
            *cache_status = Some(CacheStatus::Expired);
            stale = Some(found);
        } else {
            cache_save_ok |= uses >= proxy.cache_min_uses;
            // proxy_cache_lock применяется только к холодному промаху и
            // только к запросам, которые вообще способны заполнить кэш
            // (min_uses уже набран): в nginx запросы ниже min_uses получают
            // SCARCE и не ждут lock. Bypass в nginx выходит раньше lock и
            // тоже не участвует в ожидании/владении.
            if proxy.cache_lock && !ctx.cache_bypass && cache_save_ok {
                let zone = proxy.cache.as_ref().expect("cache_applicable => zone");
                let key = ctx.cache_key.as_deref().expect("cache_applicable => key");
                match wait_for_cache_lock(
                    zone,
                    key,
                    input.method != Method::HEAD,
                    proxy.cache_lock_age,
                    proxy.cache_lock_timeout,
                )
                .await
                {
                    LockWait::Hit(found) => {
                        *cache_status = Some(CacheStatus::Hit);
                        return response_from_cache(found, &input.method);
                    }
                    LockWait::Expired(found, guard) => {
                        cache_save_ok = true;
                        *cache_status = Some(CacheStatus::Expired);
                        stale = Some(found);
                        cache_lock = Some(guard);
                    }
                    LockWait::Holder(guard) => cache_lock = Some(guard),
                    // Время ожидания истекло, а чужой lock ещё жив: идём
                    // в upstream сами, но ответ не кэшируем.
                    LockWait::Timeout => cache_save_ok = false,
                }
            }
        }
    }
    // proxy_cache_convert_head on: HEAD уходит в upstream как GET и его
    // ответ сохраняется как GET-ответ; клиенту тело всё равно не отдаётся.
    let convert_head = proxy.cache.is_some()
        && input.method == Method::HEAD
        && proxy.cache_convert_head
        && proxy.cache_methods.contains(&Method::HEAD);
    // Как nginx: при `proxy_buffering off` ответ не сохраняется в кэш (но
    // чтение уже существующей записи кэша выше остаётся в силе).
    if !proxy.buffers.buffering {
        cache_save_ok = false;
    }
    // `proxy_cache_max_range_offset` (nginx `check_range`): range-запрос,
    // чьё начало не меньше порога (суффиксный range и любой range при пороге
    // 0), уходит в upstream, и ответ не сохраняется. Чтение существующей
    // записи не затрагивается; bypass, как и в nginx (ранний возврат до
    // `check_range`), проверку пропускает. Фоновое обновление заголовки
    // Range не несёт (они снимаются при клонировании).
    if cache_applicable
        && !ctx.cache_bypass
        && !cache_max_range_offset_ok(
            proxy.cache_max_range_offset,
            input.headers.get(header::RANGE),
        )
    {
        cache_save_ok = false;
    }
    let upstream_method = if convert_head {
        Method::GET
    } else {
        match &proxy.method {
            Some(ProxyMethod::Literal(method)) => method.clone(),
            // Шаблон без раскрытия (внутренний auth-подзапрос) — исходный метод.
            Some(ProxyMethod::Template(_)) | None => input.method.clone(),
        }
    };
    // Метод для решений кэша (сохранение/проверка cache_methods): как в nginx
    // `proxy_method` на него не влияет; учитывается только convert_head
    // (HEAD->GET), хранящий полный GET-ответ под GET-ключом.
    let cache_method = if convert_head {
        Method::GET
    } else {
        input.method.clone()
    };
    // `proxy_cache_use_stale updating` + background update: отдаём старую
    // запись сразу, не дожидаясь апстрима, и запускаем ровно одну фоновую
    // задачу на ключ. Как в nginx, одного `background_update on` мало: без
    // `use_stale updating` просроченная запись идёт обычным путём в upstream.
    if !ctx.cache_refresh && stale.is_some() && proxy.stale_updating {
        let refreshing = proxy.cache.as_ref().is_some_and(|zone| {
            ctx.cache_key
                .as_deref()
                .is_some_and(|key| zone.is_refreshing(key))
        });
        if refreshing {
            *cache_status = Some(CacheStatus::Updating);
            return response_from_cache(stale.take().expect("checked above"), &input.method);
        }
        let refreshable = input.method == Method::GET
            || (input.method == Method::HEAD
                && proxy.cache_convert_head
                && proxy.cache_methods.contains(&Method::HEAD));
        if proxy.cache_background_update && refreshable {
            spawn_cache_refresh(proxy, kind, &input, &ctx, decoded);
            *cache_status = Some(CacheStatus::Updating);
            return response_from_cache(stale.take().expect("checked above"), &input.method);
        }
    }
    // Как default proxy_set_header в nginx при включённом кэше: клиентские
    // условные заголовки/Range не уходят в апстрим. Revalidate подставляет
    // вместо них валидаторы старой записи (только при просроченной записи).
    let cache_headers = (cache_applicable && !slice_on).then(|| {
        let cached = if proxy.cache_revalidate {
            stale.as_ref().map(|found| &found.headers)
        } else {
            None
        };
        cache_upstream_headers(&input.headers, cached)
    });
    let revalidate_used = cache_headers.as_ref().is_some_and(|headers| {
        headers.contains_key(header::IF_NONE_MATCH)
            || headers.contains_key(header::IF_MODIFIED_SINCE)
    });
    let ranged;
    let upstream_headers = if slice_on {
        let mut headers = input.headers.clone();
        let end = ctx.slice.saturating_sub(1);
        if let Ok(value) = HeaderValue::from_str(&format!("bytes=0-{end}")) {
            headers.insert(header::RANGE, value);
        }
        ranged = headers;
        &ranged
    } else if let Some(headers) = &cache_headers {
        headers
    } else {
        &input.headers
    };
    let allows = allows_retry(proxy, &input.method);
    // Повтор возможен, если тело пустое либо полностью сохранено (память или
    // temp-файл). Потоковое тело с `proxy_request_buffering off` повторять
    // нечем: оно уже ушло в апстрим.
    let replayable = input.empty || input.replay.is_some();
    // A hostname target resolves once per request (the DNS core coalesces
    // concurrent lookups and caches according to the record TTL). A resolver
    // failure never reaches a plaintext retry: timeout -> 504, other DNS
    // errors -> 502. The lookup is bounded by `resolver_timeout`.
    let mut host_addrs: Vec<SocketAddr> = Vec::new();
    let mut host_start = 0usize;
    let mut host_next = 0usize;
    let mut tried_addrs: Vec<SocketAddr> = Vec::new();
    if let Target::Host(host) = &proxy.target {
        match host_target_addrs(host, proxy.resolver.as_deref()).await {
            Ok(addrs) if !addrs.is_empty() => {
                host_start = host.next_start(addrs.len());
                host_addrs = addrs;
            }
            Ok(_) => return text_response(StatusCode::BAD_GATEWAY),
            Err(error) => return text_response(resolve_error_status(&error)),
        }
    }
    if let Target::Group(group) = &proxy.target {
        if group.has_dynamic() {
            if let Err(error) = group.refresh_dynamic().await {
                return text_response(resolve_error_status(&error));
            }
        }
    }
    let mut tried = Vec::new();
    let mut single_used = false;
    let mut last_status: Option<Delivered> = None;
    let mut last_timeout = false;
    let mut last_invalid_header = false;
    let mut attempted = false;
    let mut attempt_seq = 0u64;
    let mut retry_budget = RetryBudget::new(proxy);
    loop {
        // `proxy_next_upstream_timeout`/`_tries` only gate starting another
        // attempt; an attempt already in progress is never interrupted.
        if attempted && !retry_budget.retry_allowed() {
            break;
        }
        let held = match &proxy.target {
            Target::Addr(addr) => {
                if single_used {
                    None
                } else {
                    single_used = true;
                    Some(Held {
                        choice: Choice::Single(*addr),
                        guard: None,
                    })
                }
            }
            Target::Group(group) => {
                let (cookie, route) = match group.sticky.as_ref() {
                    Some(Sticky::Cookie { name, .. }) => (cookie_value(&input.headers, name), None),
                    Some(Sticky::Route(key)) => (
                        None,
                        Some(route_material(
                            key,
                            ctx.peer.ip(),
                            &input.client_path,
                            input.query.as_deref(),
                            &input.headers,
                        )),
                    ),
                    None => (None, None),
                };
                let key = Pick {
                    client: ctx.peer.ip(),
                    path: &input.client_path,
                    query: input.query.as_deref(),
                    cookie: cookie.as_deref(),
                    route: route.as_deref(),
                };
                group.pick(&tried, &key).map(|guard| {
                    tried.push((guard.index, guard.addr));
                    Held {
                        choice: Choice::Peer {
                            group: Arc::clone(group),
                            addr: guard.addr,
                        },
                        guard: Some(guard),
                    }
                })
            }
            Target::Host(_) => {
                // Walk the (rotated) address list until one has not been
                // tried in this request. `continue` after a connect failure
                // therefore rotates to the next resolved address.
                let mut picked = None;
                let total = host_addrs.len();
                while host_next < total {
                    let addr = host_addrs[(host_start + host_next) % total];
                    host_next += 1;
                    if !tried_addrs.contains(&addr) {
                        tried_addrs.push(addr);
                        picked = Some(addr);
                        break;
                    }
                }
                picked.map(|addr| Held {
                    choice: Choice::Single(addr),
                    guard: None,
                })
            }
        };
        let Some(Held { choice, mut guard }) = held else {
            break;
        };
        if attempted {
            ProxyStats::add(&proxy.stats.retries_total, 1);
        }
        attempted = true;
        retry_budget.record();
        attempt_seq = attempt_seq.saturating_add(1);
        match send_once(
            Once {
                method: &upstream_method,
                headers: upstream_headers,
                path: &path,
                choice: &choice,
                attempt: attempt_seq,
            },
            &mut input.carry,
            input.replay.clone(),
            proxy,
            &ctx,
            &mut retry_budget,
        )
        .await
        {
            Attempt::Limit => return text_response(StatusCode::PAYLOAD_TOO_LARGE),
            Attempt::ConnectTimeout => {
                mark(&mut guard, false);
                last_status = None;
                last_timeout = true;
                last_invalid_header = false;
                if allows && proxy.next_timeout && retry_budget.retry_allowed() {
                    continue;
                }
                break;
            }
            Attempt::ConnectReset => {
                mark(&mut guard, false);
                last_status = None;
                last_timeout = false;
                last_invalid_header = false;
                if allows && proxy.next_error && retry_budget.retry_allowed() {
                    continue;
                }
                break;
            }
            Attempt::SendTimeout => {
                mark(&mut guard, false);
                last_status = None;
                last_timeout = true;
                last_invalid_header = false;
                if allows && proxy.next_timeout && replayable && retry_budget.retry_allowed() {
                    continue;
                }
                break;
            }
            Attempt::SendReset => {
                mark(&mut guard, false);
                last_status = None;
                last_timeout = false;
                last_invalid_header = false;
                if allows && proxy.next_error && replayable && retry_budget.retry_allowed() {
                    continue;
                }
                break;
            }
            Attempt::SendInvalidHeader => {
                mark(&mut guard, false);
                last_status = None;
                last_timeout = false;
                last_invalid_header = true;
                if allows && proxy.next_invalid_header && replayable && retry_budget.retry_allowed()
                {
                    continue;
                }
                break;
            }
            Attempt::Response(delivered) => {
                let mut delivered = *delivered;
                if let Some(guard) = guard.as_mut() {
                    guard.saw_headers();
                }
                let status = delivered.response.status().as_u16();
                if allows
                    && replayable
                    && proxy.next_status.contains(&status)
                    && retry_budget.retry_allowed()
                {
                    mark(&mut guard, false);
                    delivered.guard = guard;
                    last_status = Some(delivered);
                    last_timeout = false;
                    last_invalid_header = false;
                    continue;
                }
                mark(&mut guard, true);
                delivered.guard = guard;
                if slice_on {
                    return finish_slice(
                        delivered,
                        proxy,
                        &ctx,
                        path,
                        input.headers.clone(),
                        attempt_seq,
                        rewrite_vars.as_ref(),
                        &upstream_method,
                    )
                    .await;
                }
                let delivered = match special_response(
                    delivered,
                    &mut stale,
                    proxy,
                    &ctx,
                    &input.method,
                    revalidate_used,
                    cache_status,
                )
                .await
                {
                    Ok(response) => return response,
                    Err(delivered) => delivered,
                };
                let response = finish_response(
                    delivered,
                    proxy,
                    input.client_up.take(),
                    &cache_method,
                    cache_save_ok,
                    &ctx,
                    rewrite_vars.as_ref(),
                    cache_lock.take(),
                )
                .await;
                return if convert_head {
                    head_converted_response(response)
                } else {
                    response
                };
            }
        }
    }
    if let Some(delivered) = last_status {
        let delivered = match special_response(
            delivered,
            &mut stale,
            proxy,
            &ctx,
            &input.method,
            revalidate_used,
            cache_status,
        )
        .await
        {
            Ok(response) => return response,
            Err(delivered) => delivered,
        };
        let response = finish_response(
            delivered,
            proxy,
            input.client_up.take(),
            &cache_method,
            cache_save_ok,
            &ctx,
            rewrite_vars.as_ref(),
            cache_lock.take(),
        )
        .await;
        return if convert_head {
            head_converted_response(response)
        } else {
            response
        };
    }
    if let Some(found) = stale {
        let serve = if last_timeout {
            proxy.stale_timeout
        } else if last_invalid_header {
            proxy.stale_invalid_header
        } else {
            proxy.stale_error
        };
        if serve {
            *cache_status = Some(CacheStatus::Stale);
            return response_from_cache(found, &input.method);
        }
    }
    text_response(if last_timeout {
        StatusCode::GATEWAY_TIMEOUT
    } else {
        StatusCode::BAD_GATEWAY
    })
}

/// Обработать ответ апстрима, который по правилам stale/revalidate не идёт
/// обычным путём: 304 на наш условный запрос или статус из
/// `proxy_cache_use_stale http_*`. Возвращает исходный ответ, если это
/// обычный случай (его дальше обрабатывает finish_response).
#[allow(clippy::too_many_arguments)]
#[allow(clippy::result_large_err)]
async fn special_response(
    delivered: Delivered,
    stale: &mut Option<Found>,
    proxy: &Proxy,
    ctx: &Ctx,
    method: &Method,
    revalidate_used: bool,
    cache_status: &mut Option<CacheStatus>,
) -> Result<Response<RespBody>, Delivered> {
    let status = delivered.response.status().as_u16();
    if status == StatusCode::NOT_MODIFIED.as_u16() && revalidate_used && stale.is_some() {
        let found = stale.take().expect("checked above");
        let not_modified = delivered.response.headers().clone();
        drop(delivered);
        *cache_status = Some(CacheStatus::Revalidated);
        return Ok(revalidated_response(proxy, ctx, method, found, &not_modified).await);
    }
    if stale_status_allowed(proxy, status) && stale.is_some() {
        let found = stale.take().expect("checked above");
        drop(delivered);
        *cache_status = Some(CacheStatus::Stale);
        return Ok(response_from_cache(found, method));
    }
    Err(delivered)
}

/// HEAD, преобразованный в GET для кэша: upstream вернул полное тело.
/// Дочитываем его в фоне (это завершает запись в кэш и возвращает соединение
/// в пул), но клиенту отдаём пустое тело — ответ на HEAD без тела.
fn head_converted_response(response: Response<RespBody>) -> Response<RespBody> {
    let (parts, mut body) = response.into_parts();
    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
        runtime.spawn(async move {
            while let Some(frame) = body.frame().await {
                if frame.is_err() {
                    break;
                }
            }
        });
    }
    Response::from_parts(parts, empty_body())
}

struct Held {
    choice: Choice,
    guard: Option<ConnGuard>,
}

fn mark(guard: &mut Option<ConnGuard>, ok: bool) {
    if let Some(guard) = guard.as_mut() {
        if ok {
            guard.health_ok();
        } else {
            guard.health_fail();
        }
    }
}

struct Once<'a> {
    method: &'a Method,
    headers: &'a HeaderMap,
    path: &'a str,
    choice: &'a Choice,
    attempt: u64,
}

struct AttemptTrace {
    span: Option<Span>,
    body: Option<Span>,
    /// Момент получения заголовков ответа: начало фазы тела для гистограммы.
    body_started: Option<Instant>,
    body_bytes: u64,
    reused: Option<bool>,
}

impl AttemptTrace {
    fn start(attempt: u64, addr: SocketAddr) -> Self {
        let mut span = trace::start_child("upstream.proxy.attempt", SpanKind::Client);
        span.set_i64("attempt", i64::try_from(attempt).unwrap_or(i64::MAX));
        if span.is_recording() {
            span.set_str("upstream.peer", proxy_host(addr));
        }
        Self {
            span: Some(span),
            body: None,
            body_started: None,
            body_bytes: 0,
            reused: None,
        }
    }

    fn child(&self, name: &'static str, kind: SpanKind) -> Span {
        match &self.span {
            Some(span) => span.start_child(name, kind),
            None => trace::start_child(name, kind),
        }
    }

    fn note_reused(&mut self, reused: bool) {
        self.reused = Some(reused);
    }

    /// W3C-контекст попытки для исходящих заголовков (`traceparent`,
    /// `tracestate`, `baggage`). `None` для выключенной трассировки или
    /// не-записываемого спана — тогда исходящие заголовки не трогаем.
    fn propagation_context(&self) -> Option<TraceContext> {
        let span = self.span.as_ref()?;
        if !span.is_recording() {
            return None;
        }
        let context = span.context();
        context.is_valid().then_some(context)
    }

    fn begin_body(&mut self) {
        self.body = Some(self.child("upstream.response_body", SpanKind::Client));
        self.body_started = Some(Instant::now());
    }

    fn add_body_bytes(&mut self, bytes: u64) {
        self.body_bytes = self.body_bytes.saturating_add(bytes);
    }

    fn finish_inner(
        &mut self,
        outcome: &'static str,
        error_kind: Option<&'static str>,
        release: Option<&'static str>,
    ) {
        if let Some(started) = self.body_started.take() {
            crate::metrics::observe_duration(crate::metrics::HistogramKind::ProxyBody, started);
        }
        if let (Some(release), Some(parent)) = (release, self.span.as_ref()) {
            let mut span = parent.start_child("upstream.release_connection", SpanKind::Client);
            if release == "error" {
                span.record_error(error_kind.unwrap_or("upstream_reset"));
            } else {
                span.set_outcome(release);
            }
            span.finish();
        }
        if let Some(mut body) = self.body.take() {
            if let Some(kind) = error_kind {
                body.record_error(kind);
            } else {
                body.set_outcome(outcome);
            }
            body.set_i64(
                "body_len",
                i64::try_from(self.body_bytes).unwrap_or(i64::MAX),
            );
            body.finish_with(outcome);
        }
        if let Some(mut span) = self.span.take() {
            span.set_bool("reused_connection", self.reused.unwrap_or(false));
            if let Some(kind) = error_kind {
                span.record_error(kind);
            } else {
                span.set_outcome(outcome);
            }
            span.finish_with(outcome);
        }
    }

    fn complete(self, release: &'static str) {
        let mut this = self;
        this.finish_inner("complete", None, Some(release));
    }

    fn error(self, kind: &'static str, release: Option<&'static str>) {
        let mut this = self;
        this.finish_inner("error", Some(kind), release);
    }

    fn aborted(self, release: Option<&'static str>) {
        let mut this = self;
        this.finish_inner("aborted", None, release);
    }
}

impl Drop for AttemptTrace {
    fn drop(&mut self) {
        if self.span.is_some() || self.body.is_some() {
            self.finish_inner("aborted", None, Some("closed"));
        }
    }
}

fn attach_attempt_result(result: Attempt, trace: AttemptTrace) -> Attempt {
    match result {
        Attempt::Response(mut delivered) => {
            delivered.trace = Some(trace);
            Attempt::Response(delivered)
        }
        other => {
            let kind = match &other {
                Attempt::Limit => "limit",
                Attempt::ConnectTimeout => "timeout",
                Attempt::ConnectReset => "connect_reset",
                Attempt::SendTimeout => "send_timeout",
                Attempt::SendReset => "send_reset",
                Attempt::SendInvalidHeader => "send_invalid_header",
                Attempt::Response(_) => "internal",
            };
            trace.error(kind, Some("error"));
            other
        }
    }
}

struct Outgoing<'a> {
    method: &'a Method,
    headers: &'a HeaderMap,
    proxy: &'a Proxy,
    ctx: &'a Ctx,
    path: &'a str,
    addr: SocketAddr,
    group: Option<Arc<Group>>,
}

fn allows_retry(proxy: &Proxy, method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) || proxy.next_non_idempotent
}

/// Addresses for a `proxy_pass` hostname. With an nginx `resolver` the async
/// DNS core is authoritative for both the lookup and the TTL cache; without
/// one the startup OS resolution captured in the target is used.
async fn host_target_addrs(
    host: &HostTarget,
    resolver: Option<&crate::dns::Resolver>,
) -> Result<Vec<SocketAddr>, crate::dns::ResolveError> {
    if let Some(resolver) = resolver {
        // Box the DNS core's future: its combined A/AAAA lookup state is
        // ~10 KiB. Keeping it inline in `drive_inner` would nearly double
        // that future and the stack needed by every proxy request, even IP
        // literal targets that never resolve a name.
        let addrs = Box::pin(resolver.resolve(&host.host)).await?;
        Ok(addrs
            .into_iter()
            .map(|ip| SocketAddr::new(ip, host.port))
            .collect())
    } else {
        Ok(host.static_addrs.clone())
    }
}

/// Documented mapping of DNS failures: an exhausted resolver budget -> 504;
/// NXDOMAIN/NODATA/SERVFAIL/malformed/transport failures -> 502. No other
/// upstream attempt is made (in particular there is no plaintext fallback).
pub(crate) fn resolve_error_status(error: &crate::dns::ResolveError) -> StatusCode {
    if matches!(error, crate::dns::ResolveError::Timeout) {
        StatusCode::GATEWAY_TIMEOUT
    } else {
        StatusCode::BAD_GATEWAY
    }
}

/// Запустить отвязанное фоновое обновление просроченной записи GET/HEAD.
///
/// Задача владеет только клонами `Proxy`/`Ctx`/`LocationKind` и слотом
/// `CacheRefreshGuard`; от клиентского future/соединения она не зависит,
/// поэтому обрыв клиента её не отменяет. Один ключ одновременно обновляет
/// только одна задача, общее число задач ограничено `CACHE_REFRESH_MAX`.
/// Если слот не достался (ключ уже обновляется или лимит исчерпан), задача
/// не создаётся; вызывающий всё равно отдаёт stale.
///
/// Ограничение: для POST (если он включён в `proxy_cache_methods`) фон не
/// запускается — тело исходного запроса уже потоково ушло в upstream и не
/// сохранено для повтора; такой запрос идёт обычным (не фоновым) путём.
fn spawn_cache_refresh(
    proxy: &Proxy,
    kind: &LocationKind,
    input: &Drive,
    ctx: &Ctx,
    decoded: &str,
) {
    let Some(zone) = proxy.cache.as_ref() else {
        return;
    };
    let Some(key) = ctx.cache_key.as_deref() else {
        return;
    };
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let Some(guard) = cache::acquire_cache_refresh(zone, key) else {
        return;
    };
    let proxy = proxy.clone();
    let kind = kind.clone();
    let mut headers = input.headers.clone();
    // Фоновый запрос — внутренний безусловный GET; revalidate сам добавит
    // валидаторы кэшированной записи. Диапазон/условия исходного клиента
    // не должны влиять на обновление целой записи.
    for name in [
        header::IF_MODIFIED_SINCE,
        header::IF_NONE_MATCH,
        header::IF_MATCH,
        header::IF_UNMODIFIED_SINCE,
        header::IF_RANGE,
        header::RANGE,
    ] {
        headers.remove(name);
    }
    let raw = input.raw.clone();
    let decoded = decoded.to_string();
    let mut ctx = ctx.clone();
    ctx.cache_refresh = true;
    ctx.cache_bypass = false;
    ctx.mirror_hop = true;
    ctx.slice = 0;
    let trace_context = trace::current();
    runtime.spawn(async move {
        let _guard = guard;
        let response = with_optional_context(
            trace_context,
            forward_empty(Method::GET, &raw, headers, &kind, &proxy, ctx, &decoded),
        )
        .await;
        // Дочитываем тело: StoreBody завершает запись в кэш только после
        // полного чтения. Ошибки фонового обновления не должны ничего
        // ломать — старая запись остаётся, задача просто завершается.
        let mut body = response.into_body();
        while let Some(frame) = body.frame().await {
            if frame.is_err() {
                break;
            }
        }
    });
}

/// Верхняя граница одновременных фоновых зеркальных запросов.
const MIRROR_MAX: usize = 32;

static MIRROR_ACTIVE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

struct MirrorGuard;

impl Drop for MirrorGuard {
    fn drop(&mut self) {
        MIRROR_ACTIVE.fetch_sub(1, Ordering::AcqRel);
    }
}

fn acquire_mirror_slot() -> Option<MirrorGuard> {
    let mut current = MIRROR_ACTIVE.load(Ordering::Relaxed);
    loop {
        if current >= MIRROR_MAX {
            return None;
        }
        match MIRROR_ACTIVE.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Relaxed,
        ) {
            Ok(_) => return Some(MirrorGuard),
            Err(actual) => current = actual,
        }
    }
}

fn spawn_mirror(spec: &MirrorTo, dest: &MirrorDest, input: &Drive, body: Bytes, ctx: &Ctx) {
    let Some(guard) = acquire_mirror_slot() else {
        return;
    };
    let mut headers = input.headers.clone();
    let replay = if spec.pass_body {
        body
    } else {
        headers.remove(header::TRANSFER_ENCODING);
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        Bytes::new()
    };
    let empty = replay.is_empty();
    let method = input.method.clone();
    let version = input.version;
    let query = input.query.clone();
    let raw = dest.raw.clone();
    let client_path = dest.path.clone();
    let kind = dest.kind.clone();
    let proxy = dest.proxy.clone();
    let decoded = dest.path.clone();
    let ctx = Ctx {
        peer: ctx.peer,
        max_body: ctx.max_body,
        max_header: ctx.max_header,
        client_body: ctx.client_body.clone(),
        cache_key: dest.cache_key.clone(),
        request_headers: ctx.request_headers.clone(),
        cache_bypass: dest.cache_bypass,
        cache_no_cache: dest.cache_no_cache,
        mirror_hop: true,
        slice: dest.slice,
        https: ctx.https,
        server_name: ctx.server_name.clone(),
        server_addr: ctx.server_addr.clone(),
        server_port: ctx.server_port,
        request_id: ctx.request_id.clone(),
        cache_refresh: ctx.cache_refresh,
    };
    let deadline = proxy
        .connect_timeout
        .saturating_add(proxy.send_timeout)
        .saturating_add(proxy.read_timeout);
    let trace_context = trace::current();
    tokio::spawn(async move {
        let _guard = guard;
        let drive_input = Drive {
            method,
            version,
            headers,
            query,
            raw,
            client_path,
            carry: None,
            replay: Some(Replay::Memory(replay)),
            empty,
            client_up: None,
        };
        let attempt = async move {
            let response = with_optional_context(
                trace_context,
                Box::pin(drive(drive_input, &kind, &proxy, None, ctx, &decoded)),
            )
            .await;
            let mut body = response.into_body();
            while let Some(frame) = body.frame().await {
                if frame.is_err() {
                    break;
                }
            }
        };
        let _ = tokio::time::timeout(deadline, attempt).await;
    });
}
