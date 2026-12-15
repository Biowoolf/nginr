//! gRPC: один запрос HTTP/2 к апстриму. Кадры разбирает hyper, не мы.

use std::collections::HashMap;
use std::future::Future;
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::client::ClientConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::version::{TLS12, TLS13};
use rustls::RootCertStore;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout, Sleep};
use tokio_rustls::TlsConnector;

use crate::http::{text_response, RespBody};
use crate::proxy::{HeaderVal, SetHeader};
use crate::trace::{self, Span, SpanKind, TraceContext};

const REASON_NONE: u8 = 0;
const REASON_TIMEOUT: u8 = 1;
const REASON_LIMIT: u8 = 2;
const REASON_RESET: u8 = 3;
/// Сколько простаивающее соединение можно выдать повторно. Уборка ленивая:
/// просроченная запись удаляется при следующем обращении к тому же адресу.
/// Отсчёт идёт от последней выдачи: момент завершения потока пул не видит.
const POOL_IDLE_TTL: Duration = Duration::from_secs(60);

/// Прокси gRPC одного location. Тело запроса и ответ идут потоком.
#[derive(Clone)]
pub struct Grpc {
    addrs: Vec<SocketAddr>,
    tls: Option<TlsUp>,
    headers: Vec<SetHeader>,
    hide: Vec<String>,
    connect_timeout: Duration,
    read_timeout: Duration,
    send_timeout: Duration,
    next_error: bool,
    next_timeout: bool,
    next_non_idempotent: bool,
    pool: Arc<GrpcPool>,
}

struct PooledConn {
    sender: hyper::client::conn::http2::SendRequest<ReqBody>,
    /// Момент последней выдачи. TTL считается от него: долгий поток после
    /// завершения может выглядеть просроченным, и следующее обращение откроет
    /// новое соединение. На корректность это не влияет, только на лишний connect.
    last_used: Instant,
    generation: u64,
}

/// Выданный запросу канал вместе с поколением соединения. `evict` по этому
/// поколению снимает только своё соединение, даже если пул уже открыл следующее.
struct Lease {
    sender: hyper::client::conn::http2::SendRequest<ReqBody>,
    generation: u64,
    reused: bool,
}

#[derive(Clone, Copy)]
struct SenderError {
    fail: Fail,
    kind: &'static str,
}

struct AddrPool {
    /// Сериализует холодный connect к одному адресу, не блокируя другие адреса.
    gate: tokio::sync::Mutex<()>,
    idle: Mutex<Vec<PooledConn>>,
    /// Номер следующего соединения этого адреса. Каждое новое подключение +1.
    next_generation: AtomicU64,
}

/// Снимок внутренних счётчиков пула: только диагностика и тесты.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub(crate) struct PoolSnapshot {
    /// Успешно установленные новые соединения.
    pub opens: u64,
    /// Выдачи уже готового idle-соединения.
    pub reuses: u64,
    /// Снятые из пула записи: evict по ошибке, TTL и уже закрытые соединения.
    pub evictions: u64,
    /// evict по поколению, которого в пуле уже нет (поздний или повторный).
    pub evicted_stale: u64,
    /// Подмножество evictions: снято из-за POOL_IDLE_TTL.
    pub idle_expired: u64,
    /// Подмножество evictions: sender закрыт/не готов (например, после GOAWAY).
    pub idle_closed: u64,
    /// Вызовы try_one, включая повторы по адресам.
    pub attempts_total: u64,
    /// Выбран следующий адрес после неудачи.
    pub retries_total: u64,
    /// connect() нового соединения вернул Fail::Error.
    pub connect_failures: u64,
    /// connect() нового соединения вернул Fail::Timeout.
    pub connect_timeouts: u64,
    /// Ошибка send_request до заголовков ответа (кроме клиентского Limit).
    pub send_failures: u64,
    /// Таймаут send_request до заголовков ответа.
    pub send_timeouts: u64,
    /// send_request вернул ответ: заголовки апстрима получены.
    pub responses_total: u64,
    /// Суммарное время connect() нового соединения (успех и неуспех), µs.
    pub connect_micros_total: u64,
    /// Число вызовов connect() нового соединения (успех и неуспех).
    pub connect_count: u64,
    /// Суммарное время send_request до заголовков (успешные ответы), µs.
    pub headers_micros_total: u64,
    /// Число полученных ответов с заголовками (равно responses_total).
    pub headers_count: u64,
}

/// Пул HTTP/2-соединений одного gRPC-локации. Ключ — адрес пира.
/// TLS-профиль фиксирован для всего `Grpc`, поэтому смешать доверие нельзя.
struct GrpcPool {
    slots: Mutex<HashMap<SocketAddr, Arc<AddrPool>>>,
    opens: AtomicU64,
    reuses: AtomicU64,
    evictions: AtomicU64,
    evicted_stale: AtomicU64,
    idle_expired: AtomicU64,
    idle_closed: AtomicU64,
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

impl GrpcPool {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            slots: Mutex::new(HashMap::new()),
            opens: AtomicU64::new(0),
            reuses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
            evicted_stale: AtomicU64::new(0),
            idle_expired: AtomicU64::new(0),
            idle_closed: AtomicU64::new(0),
            attempts_total: AtomicU64::new(0),
            retries_total: AtomicU64::new(0),
            connect_failures: AtomicU64::new(0),
            connect_timeouts: AtomicU64::new(0),
            send_failures: AtomicU64::new(0),
            send_timeouts: AtomicU64::new(0),
            responses_total: AtomicU64::new(0),
            connect_micros_total: AtomicU64::new(0),
            connect_count: AtomicU64::new(0),
            headers_micros_total: AtomicU64::new(0),
            headers_count: AtomicU64::new(0),
        })
    }

    fn snapshot(&self) -> PoolSnapshot {
        PoolSnapshot {
            opens: self.opens.load(Ordering::Relaxed),
            reuses: self.reuses.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            evicted_stale: self.evicted_stale.load(Ordering::Relaxed),
            idle_expired: self.idle_expired.load(Ordering::Relaxed),
            idle_closed: self.idle_closed.load(Ordering::Relaxed),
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

    /// Saturating-инкремент атомарного счётчика (Relaxed: только диагностика).
    fn add(counter: &AtomicU64, value: u64) {
        let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
            Some(current.saturating_add(value))
        });
    }

    /// Успешные заголовки ответа: responses_total, headers_count и время до них.
    fn record_headers(&self, started: Instant) {
        let micros = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        Self::add(&self.responses_total, 1);
        Self::add(&self.headers_micros_total, micros);
        Self::add(&self.headers_count, 1);
        crate::metrics::observe_micros(crate::metrics::HistogramKind::GrpcHeaders, micros);
    }

    /// Неуспех send_request до заголовков. Клиентский лимит тела (Fail::Limit)
    /// и невалидный URI (Fail::Bad) не являются сбоем апстрима и не считаются.
    fn record_send_failure(&self, fail: Fail) {
        match fail {
            Fail::Timeout => Self::add(&self.send_timeouts, 1),
            Fail::Error => Self::add(&self.send_failures, 1),
            Fail::Limit | Fail::Bad => {}
        }
    }

    fn slot(&self, addr: SocketAddr) -> Arc<AddrPool> {
        let mut slots = self.slots.lock().unwrap_or_else(|err| err.into_inner());
        Arc::clone(slots.entry(addr).or_insert_with(|| {
            Arc::new(AddrPool {
                gate: tokio::sync::Mutex::new(()),
                idle: Mutex::new(Vec::new()),
                next_generation: AtomicU64::new(0),
            })
        }))
    }

    async fn sender(
        &self,
        grpc: &Grpc,
        addr: SocketAddr,
        parent: Option<&TraceContext>,
    ) -> Result<Lease, SenderError> {
        let slot = self.slot(addr);
        // Холодный connect сериализован gate'ом, но ожидание чужой попытки тоже
        // часть connect-фазы запроса: без таймаута очередь из N запросов к
        // молчащему апстриму ждала бы N * connect_timeout вместо одного.
        let _gate = match timeout(grpc.connect_timeout, slot.gate.lock()).await {
            Ok(gate) => gate,
            Err(_) => {
                return Err(SenderError {
                    fail: Fail::Timeout,
                    kind: "connect_timeout",
                })
            }
        };
        let now = Instant::now();
        let mut expired = 0u64;
        let mut closed = 0u64;
        {
            let mut idle = slot.idle.lock().unwrap_or_else(|err| err.into_inner());
            idle.retain(|conn| {
                if now.saturating_duration_since(conn.last_used) > POOL_IDLE_TTL {
                    expired += 1;
                    return false;
                }
                if conn.sender.is_closed() || !conn.sender.is_ready() {
                    closed += 1;
                    return false;
                }
                true
            });
            if expired > 0 || closed > 0 {
                self.evictions
                    .fetch_add(expired + closed, Ordering::Relaxed);
                self.idle_expired.fetch_add(expired, Ordering::Relaxed);
                self.idle_closed.fetch_add(closed, Ordering::Relaxed);
                tracing::debug!(
                    %addr,
                    expired,
                    closed,
                    stats = ?self.snapshot(),
                    "grpc pool: dropped unusable idle connections"
                );
            }
            if let Some(conn) = idle.last_mut() {
                conn.last_used = now;
                let generation = conn.generation;
                let sender = conn.sender.clone();
                self.reuses.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(
                    %addr,
                    generation,
                    stats = ?self.snapshot(),
                    "grpc pool: reused connection"
                );
                return Ok(Lease {
                    sender,
                    generation,
                    reused: true,
                });
            }
        }
        let mut connect_span = phase_span(parent, "grpc.connect");
        if let Some(span) = connect_span.as_mut() {
            span.set_bool("reused_connection", false);
        }
        let connect_ctx = connect_span.as_ref().map(Span::context);
        let connect_started = Instant::now();
        let connected = connect(grpc, addr, connect_ctx.as_ref()).await;
        let connect_micros =
            u64::try_from(connect_started.elapsed().as_micros()).unwrap_or(u64::MAX);
        Self::add(&self.connect_micros_total, connect_micros);
        Self::add(&self.connect_count, 1);
        crate::metrics::observe_micros(crate::metrics::HistogramKind::GrpcConnect, connect_micros);
        let sender = match connected {
            Ok(sender) => {
                finish_span(connect_span.take(), TraceOutcome::Complete);
                sender
            }
            Err(Fail::Timeout) => {
                finish_span(
                    connect_span.take(),
                    TraceOutcome::Timeout("connect_timeout"),
                );
                Self::add(&self.connect_timeouts, 1);
                return Err(SenderError {
                    fail: Fail::Timeout,
                    kind: "connect_timeout",
                });
            }
            Err(Fail::Error) => {
                finish_span(connect_span.take(), TraceOutcome::Error("connect_reset"));
                Self::add(&self.connect_failures, 1);
                return Err(SenderError {
                    fail: Fail::Error,
                    kind: "connect_reset",
                });
            }
            Err(other) => {
                finish_span(connect_span.take(), TraceOutcome::Aborted);
                return Err(SenderError {
                    fail: other,
                    kind: "connect_reset",
                });
            }
        };
        let generation = slot.next_generation.fetch_add(1, Ordering::Relaxed) + 1;
        {
            let mut idle = slot.idle.lock().unwrap_or_else(|err| err.into_inner());
            idle.clear();
            idle.push(PooledConn {
                sender: sender.clone(),
                last_used: Instant::now(),
                generation,
            });
        }
        self.opens.fetch_add(1, Ordering::Relaxed);
        tracing::debug!(
            %addr,
            generation,
            stats = ?self.snapshot(),
            "grpc pool: opened connection"
        );
        Ok(Lease {
            sender,
            generation,
            reused: false,
        })
    }

    /// После ошибки/таймаута убираем из пула только соединение того поколения,
    /// на котором она случилась. Если пул уже успел открыть следующее поколение,
    /// поздний evict его не трогает. Уже выданные клоны старых поколений
    /// продолжают жить до завершения своих потоков.
    fn evict(&self, addr: SocketAddr, generation: u64) {
        let slot = self
            .slots
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .get(&addr)
            .cloned();
        let Some(slot) = slot else {
            self.evicted_stale.fetch_add(1, Ordering::Relaxed);
            tracing::debug!(
                %addr,
                generation,
                stats = ?self.snapshot(),
                "grpc pool: stale eviction for unknown slot"
            );
            return;
        };
        let removed = {
            let mut idle = slot.idle.lock().unwrap_or_else(|err| err.into_inner());
            idle.iter()
                .position(|conn| conn.generation == generation)
                .map(|index| idle.remove(index))
        };
        if removed.is_some() {
            self.evictions.fetch_add(1, Ordering::Relaxed);
            tracing::debug!(
                %addr,
                generation,
                stats = ?self.snapshot(),
                "grpc pool: evicted connection"
            );
        } else {
            self.evicted_stale.fetch_add(1, Ordering::Relaxed);
            tracing::debug!(
                %addr,
                generation,
                stats = ?self.snapshot(),
                "grpc pool: stale eviction ignored"
            );
        }
    }
}

struct TlsUp {
    config: Arc<ClientConfig>,
    server_name: bool,
    name: Option<String>,
}

impl Clone for TlsUp {
    fn clone(&self) -> Self {
        Self {
            config: Arc::clone(&self.config),
            server_name: self.server_name,
            name: self.name.clone(),
        }
    }
}

impl std::fmt::Debug for Grpc {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Grpc")
            .field("addrs", &self.addrs)
            .field("tls", &self.tls.is_some())
            .field("connect_timeout", &self.connect_timeout)
            .field("read_timeout", &self.read_timeout)
            .field("send_timeout", &self.send_timeout)
            .finish()
    }
}

impl Grpc {
    /// Снимок счётчиков пула соединений этого location.
    pub(crate) fn pool_snapshot(&self) -> PoolSnapshot {
        self.pool.snapshot()
    }

    /// Идентичность пула: клоны `Grpc` делят один `Arc<GrpcPool>`.
    pub(crate) fn pool_identity(&self) -> usize {
        Arc::as_ptr(&self.pool) as usize
    }

    /// Число настроенных адресов апстрима (сами адреса в снимок не попадают).
    pub(crate) fn addrs_count(&self) -> usize {
        self.addrs.len()
    }
}

pub(crate) struct Spec {
    pub addrs: Vec<SocketAddr>,
    pub tls: bool,
    pub trusted: Option<PathBuf>,
    pub tls12: bool,
    pub tls13: bool,
    pub server_name: bool,
    pub name: Option<String>,
    pub headers: Vec<SetHeader>,
    pub hide: Vec<String>,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub send_timeout: Duration,
    pub next_error: bool,
    pub next_timeout: bool,
    pub next_non_idempotent: bool,
}

pub(crate) struct Ctx {
    pub peer: SocketAddr,
    pub max_body: u64,
    pub http2: bool,
}

pub(crate) fn open(spec: Spec) -> Result<Grpc, String> {
    let tls = if spec.tls {
        let path = spec
            .trusted
            .as_ref()
            .ok_or_else(|| "grpcs без grpc_ssl_trusted_certificate".to_string())?;
        let roots = load_roots(path)?;
        let config = client_config(roots, spec.tls12, spec.tls13)?;
        Some(TlsUp {
            config: Arc::new(config),
            server_name: spec.server_name,
            name: spec.name,
        })
    } else {
        None
    };
    Ok(Grpc {
        addrs: spec.addrs,
        tls,
        headers: spec.headers,
        hide: spec.hide,
        connect_timeout: spec.connect_timeout,
        read_timeout: spec.read_timeout,
        send_timeout: spec.send_timeout,
        next_error: spec.next_error,
        next_timeout: spec.next_timeout,
        next_non_idempotent: spec.next_non_idempotent,
        pool: GrpcPool::new(),
    })
}

pub(crate) async fn forward(
    request: Request<Incoming>,
    grpc: &Grpc,
    ctx: Ctx,
) -> Response<RespBody> {
    match content_length(request.headers()) {
        Err(()) => return text_response(StatusCode::BAD_REQUEST),
        Ok(Some(len)) if len > ctx.max_body => {
            return text_response(StatusCode::PAYLOAD_TOO_LARGE);
        }
        Ok(_) => {}
    }
    if grpc.addrs.is_empty() {
        return text_response(StatusCode::BAD_GATEWAY);
    }
    let method = request.method().clone();
    let target = request_target(request.uri());
    let (parts, incoming) = request.into_parts();
    let mut carried = Some(incoming);
    let mut replay = None;
    let mut last = Fail::Error;
    let ask = Ask {
        method: &method,
        headers: &parts.headers,
        target: &target,
    };
    for (index, addr) in grpc.addrs.iter().copied().enumerate() {
        let missed = match try_one(
            grpc,
            addr,
            index,
            grpc.addrs.len(),
            &ctx,
            &ask,
            &mut carried,
            &mut replay,
        )
        .await
        {
            Ok(response) => return response,
            Err(missed) => missed,
        };
        last = missed.fail;
        let more = index + 1 < grpc.addrs.len();
        if !more || !may_retry(&missed, &replay, grpc) {
            return text_response(status_of(missed.fail));
        }
        GrpcPool::add(&grpc.pool.retries_total, 1);
    }
    text_response(status_of(last))
}

#[derive(Clone, Copy)]
enum Fail {
    Timeout,
    Error,
    Limit,
    Bad,
}

struct Miss {
    fail: Fail,
    sent: bool,
}

fn status_of(fail: Fail) -> StatusCode {
    match fail {
        Fail::Timeout => StatusCode::GATEWAY_TIMEOUT,
        Fail::Error => StatusCode::BAD_GATEWAY,
        Fail::Limit => StatusCode::PAYLOAD_TOO_LARGE,
        Fail::Bad => StatusCode::BAD_REQUEST,
    }
}

fn may_retry(miss: &Miss, replay: &Option<Bytes>, grpc: &Grpc) -> bool {
    let allowed = match miss.fail {
        Fail::Timeout => grpc.next_timeout,
        Fail::Error => grpc.next_error,
        Fail::Limit | Fail::Bad => false,
    };
    if !allowed {
        return false;
    }
    if !miss.sent {
        return true;
    }
    grpc.next_non_idempotent && replay.is_some()
}

#[derive(Clone, Copy)]
enum TraceOutcome {
    Complete,
    Error(&'static str),
    Timeout(&'static str),
    Aborted,
}

fn finish_span(span: Option<Span>, outcome: TraceOutcome) {
    let Some(mut span) = span else {
        return;
    };
    match outcome {
        TraceOutcome::Complete => span.finish(),
        TraceOutcome::Error(kind) => {
            span.record_error(kind);
            span.finish();
        }
        TraceOutcome::Timeout(kind) => {
            span.record_error(kind);
            span.finish_with("timeout");
        }
        TraceOutcome::Aborted => span.finish_with("aborted"),
    }
}

fn outcome_for_fail(fail: Fail, kind: &'static str) -> TraceOutcome {
    match fail {
        Fail::Timeout => TraceOutcome::Timeout(kind),
        Fail::Error => TraceOutcome::Error(kind),
        Fail::Limit | Fail::Bad => TraceOutcome::Aborted,
    }
}

fn phase_span(parent: Option<&TraceContext>, name: &'static str) -> Option<Span> {
    phase_span_with_kind(parent, name, SpanKind::Internal)
}

fn phase_span_with_kind(
    parent: Option<&TraceContext>,
    name: &'static str,
    kind: SpanKind,
) -> Option<Span> {
    let parent = parent?;
    if !parent.is_recording() {
        return None;
    }
    let span = trace::start_child_with(parent, name, kind);
    span.is_recording().then_some(span)
}

fn tls_handshake_error_kind(err: &io::Error) -> &'static str {
    if let Some(source) = err.get_ref() {
        if source.downcast_ref::<rustls::Error>().is_some() {
            return "tls";
        }
        let mut source = source.source();
        while let Some(error) = source {
            if error.downcast_ref::<rustls::Error>().is_some() {
                return "tls";
            }
            source = error.source();
        }
    }
    match err.kind() {
        ErrorKind::TimedOut => "timeout",
        ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted
        | ErrorKind::BrokenPipe
        | ErrorKind::UnexpectedEof
        | ErrorKind::NotConnected => "connect_reset",
        _ => "tls",
    }
}

fn record_reset(parent: Option<&TraceContext>, kind: &'static str, phase: &'static str) {
    let Some(mut span) = phase_span(parent, "grpc.reset") else {
        return;
    };
    span.set_str("phase", phase);
    span.record_error(kind);
    span.finish();
}

fn classify_h2_error(err: &hyper::Error) -> &'static str {
    let mut source = std::error::Error::source(err);
    while let Some(error) = source {
        if let Some(h2) = error.downcast_ref::<h2::Error>() {
            return if h2.is_reset() {
                "reset"
            } else {
                "stream_error"
            };
        }
        source = error.source();
    }
    "stream_error"
}

fn grpc_status(headers: &HeaderMap) -> Option<i64> {
    let text = headers.get("grpc-status")?.to_str().ok()?;
    text.trim().parse::<i32>().ok().map(i64::from)
}

struct Ask<'a> {
    method: &'a Method,
    headers: &'a HeaderMap,
    target: &'a str,
}

#[allow(clippy::too_many_arguments)]
async fn try_one(
    grpc: &Grpc,
    addr: SocketAddr,
    index: usize,
    addrs_count: usize,
    ctx: &Ctx,
    ask: &Ask<'_>,
    carried: &mut Option<Incoming>,
    replay: &mut Option<Bytes>,
) -> Result<Response<RespBody>, Miss> {
    GrpcPool::add(&grpc.pool.attempts_total, 1);
    let attempt_span = trace::start_child("upstream.grpc.attempt", SpanKind::Client);
    let mut attempt = if attempt_span.is_recording() {
        Some(attempt_span)
    } else {
        None
    };
    let attempt_ctx = attempt.as_ref().map(Span::context);
    if let Some(span) = attempt.as_mut() {
        span.set_i64("attempt", index as i64 + 1);
        span.set_i64("upstream.addrs_count", addrs_count as i64);
        span.set_i64("upstream.peer.index", index as i64);
    }
    let uri = match upstream_uri(grpc.tls.is_some(), addr, ask.target) {
        Ok(uri) => uri,
        Err(()) => {
            finish_span(attempt.take(), TraceOutcome::Aborted);
            return Err(Miss {
                fail: Fail::Bad,
                sent: false,
            });
        }
    };
    let lease = match grpc.pool.sender(grpc, addr, attempt_ctx.as_ref()).await {
        Ok(lease) => lease,
        Err(error) => {
            finish_span(attempt.take(), outcome_for_fail(error.fail, error.kind));
            return Err(Miss {
                fail: error.fail,
                sent: false,
            });
        }
    };
    let generation = lease.generation;
    let reused = lease.reused;
    let mut sender = lease.sender;
    if let Some(span) = attempt.as_mut() {
        span.set_bool("reused_connection", reused);
        span.set_i64("pool_generation", generation as i64);
    }
    let mut send_headers_span = phase_span(attempt_ctx.as_ref(), "grpc.send_headers");
    let share = Share::new();
    let home = Arc::new(Mutex::new(None));
    let body = assemble_body(carried, replay, &share, &home, grpc, ctx.max_body);
    let mut headers = outgoing(ask.headers, grpc, ctx, addr);
    if let Some(trace_ctx) = attempt_ctx.as_ref() {
        if trace_ctx.is_recording() {
            // W3C-заголовки: traceparent текущей попытки + унаследованные
            // tracestate/baggage (если были во входящем контексте). При
            // выключенной трассировке/не-recording не вмешиваемся в headers.
            for (name, value) in [
                ("traceparent", Some(trace_ctx.traceparent())),
                ("tracestate", trace_ctx.tracestate.clone()),
                ("baggage", trace_ctx.baggage.clone()),
            ] {
                if let Some(value) = value {
                    if let Ok(value) = HeaderValue::from_str(&value) {
                        headers.insert(HeaderName::from_static(name), value);
                    }
                }
            }
        }
    }
    let mut request = Request::new(body);
    *request.method_mut() = ask.method.clone();
    *request.uri_mut() = uri;
    *request.headers_mut() = headers;
    let headers_started = Instant::now();
    let send_future = sender.send_request(request);
    finish_span(send_headers_span.take(), TraceOutcome::Complete);
    let mut response_headers_span = phase_span(attempt_ctx.as_ref(), "grpc.response_headers");
    let result = timeout(grpc.read_timeout, send_future).await;
    let fail = match result {
        Ok(Ok(response)) => {
            let header_status = grpc_status(response.headers());
            if let Some(status) = header_status {
                if let Some(span) = response_headers_span.as_mut() {
                    span.set_i64("grpc.status", status);
                }
            }
            finish_span(response_headers_span.take(), TraceOutcome::Complete);
            grpc.pool.record_headers(headers_started);
            return Ok(to_client(
                response,
                grpc,
                ctx.http2,
                attempt.take(),
                attempt_ctx.clone(),
                header_status,
            ));
        }
        Ok(Err(err)) => {
            grpc.pool.evict(addr, generation);
            let fail = fail_from(&share, false);
            grpc.pool.record_send_failure(fail);
            match fail {
                Fail::Limit | Fail::Bad => {
                    finish_span(response_headers_span.take(), TraceOutcome::Aborted);
                    finish_span(attempt.take(), TraceOutcome::Aborted);
                }
                Fail::Timeout => {
                    finish_span(
                        response_headers_span.take(),
                        TraceOutcome::Timeout("send_timeout"),
                    );
                    finish_span(attempt.take(), TraceOutcome::Timeout("send_timeout"));
                }
                Fail::Error => {
                    let kind = if share.reason.load(Ordering::Acquire) == REASON_RESET {
                        "reset"
                    } else {
                        classify_h2_error(&err)
                    };
                    finish_span(response_headers_span.take(), TraceOutcome::Error(kind));
                    record_reset(attempt_ctx.as_ref(), kind, "headers");
                    finish_span(attempt.take(), TraceOutcome::Error(kind));
                }
            }
            fail
        }
        Err(_) => {
            grpc.pool.evict(addr, generation);
            let fail = fail_from(&share, true);
            grpc.pool.record_send_failure(fail);
            match fail {
                Fail::Limit | Fail::Bad => {
                    finish_span(response_headers_span.take(), TraceOutcome::Aborted);
                    finish_span(attempt.take(), TraceOutcome::Aborted);
                }
                _ => {
                    finish_span(
                        response_headers_span.take(),
                        TraceOutcome::Timeout("send_timeout"),
                    );
                    finish_span(attempt.take(), TraceOutcome::Timeout("send_timeout"));
                }
            }
            fail
        }
    };
    tokio::task::yield_now().await;
    let sent = share.sent.load(Ordering::Acquire);
    settle(carried, replay, &share, &home);
    Err(Miss { fail, sent })
}

fn fail_from(share: &Share, elapsed: bool) -> Fail {
    match share.reason.load(Ordering::Acquire) {
        REASON_LIMIT => Fail::Limit,
        REASON_TIMEOUT => Fail::Timeout,
        REASON_RESET => Fail::Error,
        _ if elapsed => Fail::Timeout,
        _ => Fail::Error,
    }
}

fn settle(
    carried: &mut Option<Incoming>,
    replay: &mut Option<Bytes>,
    share: &Share,
    home: &Mutex<Option<Incoming>>,
) {
    if !share.sent.load(Ordering::Acquire) {
        let mut guard = home.lock().unwrap_or_else(|err| err.into_inner());
        if let Some(saved) = guard.take() {
            *carried = Some(saved);
        }
    }
    let mut guard = share.replay.lock().unwrap_or_else(|err| err.into_inner());
    if let Some(bytes) = guard.take() {
        *replay = Some(bytes);
    }
}

async fn connect(
    grpc: &Grpc,
    addr: SocketAddr,
    parent: Option<&TraceContext>,
) -> Result<hyper::client::conn::http2::SendRequest<ReqBody>, Fail> {
    let tcp = match timeout(grpc.connect_timeout, TcpStream::connect(addr)).await {
        Err(_) => return Err(Fail::Timeout),
        Ok(Err(_)) => return Err(Fail::Error),
        Ok(Ok(stream)) => stream,
    };
    let _ = tcp.set_nodelay(true);
    let io = tls_wrap(grpc, addr, tcp, parent).await?;
    let (probe_tx, probe_rx) = tokio::sync::oneshot::channel();
    let watched = Watched {
        inner: io,
        probe: Mutex::new(Some(probe_tx)),
    };
    let mut builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
    builder.timer(TokioTimer::new());
    let handshake = builder.handshake(TokioIo::new(watched));
    let (sender, connection) = match timeout(grpc.connect_timeout, handshake).await {
        Err(_) => return Err(Fail::Timeout),
        Ok(Err(_)) => return Err(Fail::Error),
        Ok(Ok(pair)) => pair,
    };
    tokio::spawn(async move {
        let _ = connection.await;
    });
    // Клиентский preface уже ушёл. Ждём байт сервера или обрыв, и только потом
    // отдаём тело: сброс до ответа HTTP/2 не считается отправленным запросом.
    match timeout(grpc.connect_timeout, probe_rx).await {
        Err(_) => Err(Fail::Timeout),
        Ok(Ok(true)) => Ok(sender),
        Ok(_) => Err(Fail::Error),
    }
}

async fn tls_wrap(
    grpc: &Grpc,
    addr: SocketAddr,
    tcp: TcpStream,
    parent: Option<&TraceContext>,
) -> Result<Io, Fail> {
    let Some(tls) = &grpc.tls else {
        return Ok(Io::Plain(tcp));
    };
    let mut handshake = phase_span_with_kind(parent, "tls.handshake", SpanKind::Client);
    if let Some(span) = handshake.as_mut() {
        span.set_str("network", "tcp");
        span.set_bool("tls", true);
        span.set_bool("server_name", tls.server_name);
        span.set_bool("mtls", false);
    }
    let name = match tls_name(tls, addr) {
        Ok(name) => name,
        Err(fail) => {
            finish_span(handshake.take(), TraceOutcome::Error("tls"));
            return Err(fail);
        }
    };
    let connector = TlsConnector::from(Arc::clone(&tls.config));
    match timeout(grpc.connect_timeout, connector.connect(name, tcp)).await {
        Err(_) => {
            finish_span(handshake.take(), TraceOutcome::Timeout("timeout"));
            Err(Fail::Timeout)
        }
        Ok(Err(err)) => {
            let kind = tls_handshake_error_kind(&err);
            let outcome = if kind == "timeout" {
                TraceOutcome::Timeout("timeout")
            } else {
                TraceOutcome::Error(kind)
            };
            finish_span(handshake.take(), outcome);
            Err(Fail::Error)
        }
        Ok(Ok(stream)) => {
            if let Some(span) = handshake.as_mut() {
                let connection = stream.get_ref().1;
                span.set_str(
                    "version",
                    crate::tls::version_name(connection.protocol_version()),
                );
                span.set_str("alpn", crate::tls::alpn_name(connection.alpn_protocol()));
            }
            finish_span(handshake.take(), TraceOutcome::Complete);
            Ok(Io::Tls(Box::new(stream)))
        }
    }
}

fn tls_name(tls: &TlsUp, addr: SocketAddr) -> Result<ServerName<'static>, Fail> {
    let text = if let Some(name) = &tls.name {
        if tls.server_name || !name.is_empty() {
            name.clone()
        } else {
            addr.ip().to_string()
        }
    } else {
        addr.ip().to_string()
    };
    ServerName::try_from(text).map_err(|_| Fail::Error)
}

fn request_target(uri: &Uri) -> String {
    uri.path_and_query()
        .map(|value| value.as_str().to_string())
        .filter(|value| value.starts_with('/'))
        .unwrap_or_else(|| "/".to_string())
}

fn upstream_uri(tls: bool, addr: SocketAddr, target: &str) -> Result<Uri, ()> {
    if !target.starts_with('/') {
        return Err(());
    }
    let scheme = if tls { "https" } else { "http" };
    format!("{scheme}://{addr}{target}").parse().map_err(|_| ())
}

fn outgoing(client: &HeaderMap, grpc: &Grpc, ctx: &Ctx, addr: SocketAddr) -> HeaderMap {
    let host = addr.to_string();
    let skip = hop_names(client);
    let mut headers = HeaderMap::new();
    for (name, value) in client.iter() {
        // Host клиента указывает на nginr. В HTTP/2 :authority берётся из адреса
        // апстрима, и чужой Host строгий сервер отвергает. Адрес апстрима ставится ниже.
        if skip.contains(name) || name == header::CONTENT_LENGTH || name == header::HOST {
            continue;
        }
        headers.append(name.clone(), value.clone());
    }
    for set in &grpc.headers {
        apply_set(&mut headers, set, &host, client, ctx);
    }
    if !headers.contains_key(header::CONTENT_TYPE) {
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/grpc"),
        );
    }
    if !headers.contains_key(header::HOST) {
        if let Ok(value) = HeaderValue::from_str(&host) {
            headers.insert(header::HOST, value);
        }
    }
    headers.insert(header::TE, HeaderValue::from_static("trailers"));
    headers
}

fn apply_set(headers: &mut HeaderMap, set: &SetHeader, host: &str, client: &HeaderMap, ctx: &Ctx) {
    let Ok(name) = HeaderName::from_bytes(set.name.as_bytes()) else {
        return;
    };
    let text = match &set.value {
        HeaderVal::Literal(value) => value.clone(),
        HeaderVal::ProxyHost => host.to_string(),
        HeaderVal::Host => client
            .get(header::HOST)
            .and_then(|value| value.to_str().ok())
            .unwrap_or(host)
            .to_string(),
        HeaderVal::RemoteAddr => ctx.peer.ip().to_string(),
        HeaderVal::Http(header_name) => {
            let Ok(source) = HeaderName::from_bytes(header_name.as_bytes()) else {
                headers.remove(name);
                return;
            };
            match client.get(&source).and_then(|value| value.to_str().ok()) {
                Some(value) => value.to_string(),
                None => {
                    headers.remove(name);
                    return;
                }
            }
        }
        HeaderVal::ForwardedFor => {
            let ip = ctx.peer.ip().to_string();
            match client
                .get("x-forwarded-for")
                .and_then(|value| value.to_str().ok())
            {
                Some(existing) if !existing.is_empty() => format!("{existing}, {ip}"),
                _ => ip,
            }
        }
    };
    if text.is_empty()
        || text
            .bytes()
            .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
    {
        headers.remove(name);
        return;
    }
    if let Ok(value) = HeaderValue::from_str(&text) {
        headers.insert(name, value);
    }
}

fn to_client(
    response: Response<Incoming>,
    grpc: &Grpc,
    http2: bool,
    attempt: Option<Span>,
    attempt_ctx: Option<TraceContext>,
    initial_status: Option<i64>,
) -> Response<RespBody> {
    let (parts, incoming) = response.into_parts();
    let mut headers = strip(&parts.headers, &grpc.hide);
    if http2 {
        headers.remove(header::CONTENT_LENGTH);
    }
    let trace = match (attempt, attempt_ctx) {
        (Some(mut attempt), Some(ctx)) if attempt.is_recording() && ctx.is_recording() => {
            let mut body = trace::start_child_with(&ctx, "grpc.response_body", SpanKind::Internal);
            if body.is_recording() {
                if let Some(status) = initial_status {
                    attempt.set_i64("grpc.status", status);
                    body.set_i64("grpc.status", status);
                }
                Some(GrpcBodyTrace {
                    attempt: Some(attempt),
                    attempt_ctx: ctx,
                    body: Some(body),
                })
            } else {
                if let Some(status) = initial_status {
                    attempt.set_i64("grpc.status", status);
                }
                attempt.finish();
                None
            }
        }
        (attempt, _) => {
            if let Some(mut attempt) = attempt {
                if let Some(status) = initial_status {
                    attempt.set_i64("grpc.status", status);
                }
                attempt.finish();
            }
            None
        }
    };
    let body = UpBody {
        inner: incoming,
        timeout: grpc.read_timeout,
        sleep: None,
        trailers: http2,
        hide: grpc.hide.clone(),
        trace,
        body_timer: crate::metrics::PhaseTimer::start(crate::metrics::HistogramKind::GrpcBody),
    }
    .boxed();
    let mut out = Response::new(body);
    *out.status_mut() = parts.status;
    *out.headers_mut() = headers;
    out
}

fn strip(headers: &HeaderMap, hide: &[String]) -> HeaderMap {
    let skip = hop_names(headers);
    let mut out = HeaderMap::new();
    for (name, value) in headers.iter() {
        if skip.contains(name) {
            continue;
        }
        if hide
            .iter()
            .any(|item| item.eq_ignore_ascii_case(name.as_str()))
        {
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    out
}

fn hop_names(headers: &HeaderMap) -> Vec<HeaderName> {
    let mut names = vec![
        header::CONNECTION,
        header::UPGRADE,
        header::TE,
        header::TRAILER,
        header::TRANSFER_ENCODING,
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-authenticate"),
        HeaderName::from_static("proxy-authorization"),
        HeaderName::from_static("proxy-connection"),
    ];
    if let Some(value) = headers.get(header::CONNECTION) {
        if let Ok(text) = value.to_str() {
            for token in text.split(',') {
                if let Ok(name) = HeaderName::from_bytes(token.trim().as_bytes()) {
                    names.push(name);
                }
            }
        }
    }
    names
}

fn content_length(headers: &HeaderMap) -> Result<Option<u64>, ()> {
    let mut values = headers.get_all(header::CONTENT_LENGTH).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(());
    }
    let text = first.to_str().map_err(|_| ())?;
    if text.is_empty() {
        return Err(());
    }
    text.parse().map(Some).map_err(|_| ())
}

struct Share {
    sent: AtomicBool,
    reason: AtomicU8,
    replay: Mutex<Option<Bytes>>,
}

impl Share {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            sent: AtomicBool::new(false),
            reason: AtomicU8::new(REASON_NONE),
            replay: Mutex::new(None),
        })
    }
}

fn assemble_body(
    carried: &mut Option<Incoming>,
    replay: &mut Option<Bytes>,
    share: &Arc<Share>,
    home: &Arc<Mutex<Option<Incoming>>>,
    grpc: &Grpc,
    max_body: u64,
) -> ReqBody {
    let replay = replay.take();
    let stream = if replay.is_some() {
        None
    } else {
        carried.take()
    };
    ReqBody {
        stream,
        replay,
        left: max_body,
        timeout: grpc.send_timeout,
        sleep: None,
        share: Arc::clone(share),
        home: Arc::clone(home),
        copy: Vec::new(),
        copy_on: grpc.next_non_idempotent,
    }
}

struct ReqBody {
    stream: Option<Incoming>,
    replay: Option<Bytes>,
    left: u64,
    timeout: Duration,
    sleep: Option<Pin<Box<Sleep>>>,
    share: Arc<Share>,
    home: Arc<Mutex<Option<Incoming>>>,
    copy: Vec<u8>,
    copy_on: bool,
}

impl Drop for ReqBody {
    fn drop(&mut self) {
        if self.share.sent.load(Ordering::Acquire) {
            return;
        }
        if let Some(incoming) = self.stream.take() {
            let mut guard = self.home.lock().unwrap_or_else(|err| err.into_inner());
            *guard = Some(incoming);
        }
        if let Some(bytes) = self.replay.take() {
            let mut guard = self
                .share
                .replay
                .lock()
                .unwrap_or_else(|err| err.into_inner());
            *guard = Some(bytes);
        }
    }
}

impl ReqBody {
    fn fail(&self, reason: u8, kind: ErrorKind, text: &str) -> io::Error {
        self.share.reason.store(reason, Ordering::Release);
        io::Error::new(kind, text)
    }

    fn emit(&mut self, data: Bytes) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        self.sleep = None;
        if data.is_empty() {
            return Poll::Ready(Some(Ok(Frame::data(data))));
        }
        if data.len() as u64 > self.left {
            return Poll::Ready(Some(Err(self.fail(
                REASON_LIMIT,
                ErrorKind::InvalidData,
                "тело больше лимита",
            ))));
        }
        self.left -= data.len() as u64;
        if self.copy_on {
            self.copy.extend_from_slice(&data);
        }
        self.share.sent.store(true, Ordering::Release);
        Poll::Ready(Some(Ok(Frame::data(data))))
    }

    fn finish(&mut self) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        if self.copy_on && !self.copy.is_empty() {
            let bytes = Bytes::from(std::mem::take(&mut self.copy));
            let mut guard = self
                .share
                .replay
                .lock()
                .unwrap_or_else(|err| err.into_inner());
            *guard = Some(bytes);
        }
        Poll::Ready(None)
    }

    fn timed_out(&self) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        Poll::Ready(Some(Err(self.fail(
            REASON_TIMEOUT,
            ErrorKind::TimedOut,
            "таймаут",
        ))))
    }
}

impl Body for ReqBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if let Some(data) = this.replay.take() {
            return this.emit(data);
        }
        if this.stream.is_none() {
            return this.finish();
        }
        if this.sleep.is_none() {
            this.sleep = Some(Box::pin(sleep(this.timeout)));
        }
        if let Some(wait) = this.sleep.as_mut() {
            if wait.as_mut().poll(cx).is_ready() {
                return this.timed_out();
            }
        }
        let Some(stream) = this.stream.as_mut() else {
            return this.finish();
        };
        match Pin::new(stream).poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => this.finish(),
            Poll::Ready(Some(Err(_))) => Poll::Ready(Some(Err(this.fail(
                REASON_RESET,
                ErrorKind::ConnectionReset,
                "обрыв",
            )))),
            Poll::Ready(Some(Ok(frame))) => {
                if let Ok(data) = frame.into_data() {
                    this.emit(data)
                } else {
                    this.finish()
                }
            }
        }
    }
}

struct UpBody {
    inner: Incoming,
    timeout: Duration,
    sleep: Option<Pin<Box<Sleep>>>,
    trailers: bool,
    hide: Vec<String>,
    trace: Option<GrpcBodyTrace>,
    /// Гистограмма `grpc_body_duration_ms`; стартует на заголовках ответа.
    body_timer: crate::metrics::PhaseTimer,
}

struct GrpcBodyTrace {
    attempt: Option<Span>,
    attempt_ctx: TraceContext,
    body: Option<Span>,
}

impl GrpcBodyTrace {
    fn set_status(&mut self, status: i64) {
        if let Some(span) = self.attempt.as_mut() {
            span.set_i64("grpc.status", status);
        }
        if let Some(span) = self.body.as_mut() {
            span.set_i64("grpc.status", status);
        }
    }

    fn finish(&mut self, outcome: TraceOutcome) {
        if let TraceOutcome::Error(kind) = outcome {
            record_reset(Some(&self.attempt_ctx), kind, "body");
        }
        finish_span(self.body.take(), outcome);
        finish_span(self.attempt.take(), outcome);
    }

    fn complete(&mut self, status: Option<i64>) {
        if let Some(status) = status {
            self.set_status(status);
        }
        self.finish(TraceOutcome::Complete);
    }
}

impl Drop for GrpcBodyTrace {
    fn drop(&mut self) {
        if self.body.is_some() || self.attempt.is_some() {
            finish_span(self.body.take(), TraceOutcome::Aborted);
            finish_span(self.attempt.take(), TraceOutcome::Aborted);
        }
    }
}

impl Body for UpBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        loop {
            if this.sleep.is_none() {
                this.sleep = Some(Box::pin(sleep(this.timeout)));
            }
            if let Some(wait) = this.sleep.as_mut() {
                if wait.as_mut().poll(cx).is_ready() {
                    if let Some(trace) = this.trace.as_mut() {
                        trace.finish(TraceOutcome::Timeout("read_timeout"));
                    }
                    this.body_timer.finish();
                    return Poll::Ready(Some(Err(io::Error::new(ErrorKind::TimedOut, "таймаут"))));
                }
            }
            match Pin::new(&mut this.inner).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    if let Some(trace) = this.trace.as_mut() {
                        trace.complete(None);
                    }
                    this.body_timer.finish();
                    return Poll::Ready(None);
                }
                Poll::Ready(Some(Err(err))) => {
                    let kind = classify_h2_error(&err);
                    if let Some(trace) = this.trace.as_mut() {
                        trace.finish(TraceOutcome::Error(kind));
                    }
                    this.body_timer.finish();
                    return Poll::Ready(Some(Err(io::Error::new(
                        ErrorKind::ConnectionReset,
                        "обрыв",
                    ))));
                }
                Poll::Ready(Some(Ok(frame))) => {
                    this.sleep = None;
                    if frame.is_data() {
                        let data = match frame.into_data() {
                            Ok(data) => data,
                            Err(_) => continue,
                        };
                        return Poll::Ready(Some(Ok(Frame::data(data))));
                    }
                    if frame.is_trailers() {
                        let trailers = match frame.into_trailers() {
                            Ok(trailers) => trailers,
                            Err(_) => {
                                if let Some(trace) = this.trace.as_mut() {
                                    trace.complete(None);
                                }
                                this.body_timer.finish();
                                return Poll::Ready(None);
                            }
                        };
                        let status = grpc_status(&trailers);
                        if let Some(status) = status {
                            if let Some(trace) = this.trace.as_mut() {
                                trace.set_status(status);
                            }
                        }
                        if !this.trailers {
                            if let Some(trace) = this.trace.as_mut() {
                                trace.complete(None);
                            }
                            this.body_timer.finish();
                            return Poll::Ready(None);
                        }
                        let clean = strip(&trailers, &this.hide);
                        if clean.is_empty() {
                            if let Some(trace) = this.trace.as_mut() {
                                trace.complete(None);
                            }
                            this.body_timer.finish();
                            return Poll::Ready(None);
                        }
                        if let Some(trace) = this.trace.as_mut() {
                            trace.complete(None);
                        }
                        this.body_timer.finish();
                        return Poll::Ready(Some(Ok(Frame::trailers(clean))));
                    }
                }
            }
        }
    }
}

enum Io {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

/// Первое чтение: true, если апстрим прислал байты, false при EOF или ошибке.
struct Watched {
    inner: Io,
    probe: Mutex<Option<tokio::sync::oneshot::Sender<bool>>>,
}

impl Watched {
    fn report(&self, alive: bool) {
        let mut guard = self.probe.lock().unwrap_or_else(|err| err.into_inner());
        if let Some(tx) = guard.take() {
            let _ = tx.send(alive);
        }
    }
}

impl AsyncRead for Watched {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                this.report(!buf.filled().is_empty());
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => {
                this.report(false);
                Poll::Ready(Err(err))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for Watched {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl AsyncRead for Io {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Io {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

fn load_roots(path: &Path) -> Result<RootCertStore, String> {
    let meta = std::fs::metadata(path)
        .map_err(|_| format!("grpc_ssl_trusted_certificate: нет файла {}", path.display()))?;
    if meta.len() > 1024 * 1024 {
        return Err("grpc_ssl_trusted_certificate: файл больше 1 МиБ".into());
    }
    let bytes = std::fs::read(path)
        .map_err(|_| format!("grpc_ssl_trusted_certificate: нет файла {}", path.display()))?;
    let certs = CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| {
            format!(
                "grpc_ssl_trusted_certificate не разобран: {}",
                path.display()
            )
        })?;
    if certs.is_empty() {
        return Err(format!(
            "grpc_ssl_trusted_certificate пуст: {}",
            path.display()
        ));
    }
    let mut roots = RootCertStore::empty();
    for cert in certs {
        roots
            .add(cert)
            .map_err(|_| format!("grpc_ssl_trusted_certificate не принят: {}", path.display()))?;
    }
    Ok(roots)
}

fn client_config(roots: RootCertStore, tls12: bool, tls13: bool) -> Result<ClientConfig, String> {
    let versions: &[&rustls::SupportedProtocolVersion] = match (tls12, tls13) {
        (true, true) => &[&TLS12, &TLS13],
        (true, false) => &[&TLS12],
        (false, true) => &[&TLS13],
        (false, false) => return Err("grpc_ssl_protocols пуст".into()),
    };
    let mut config = ClientConfig::builder_with_provider(crate::tls::ring_provider())
        .with_protocol_versions(versions)
        .map_err(|_| "grpc_ssl_protocols не поддерживаются".to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(config)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Arc, Mutex};

    use super::*;
    use rustls::pki_types::{pem::PemObject, PrivateKeyDer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_util::sync::CancellationToken;

    struct Door {
        addr: SocketAddr,
        hits: Arc<Mutex<Vec<String>>>,
        accepts: Arc<AtomicU32>,
        closed: Arc<AtomicU32>,
        shutdown: CancellationToken,
        task: tokio::task::JoinHandle<()>,
    }

    impl Door {
        async fn stop(self) {
            self.shutdown.cancel();
            let _ = self.task.await;
        }
    }

    #[derive(Clone)]
    enum Job {
        Reply(Bytes),
        ReadReset,
        HeadersThenReset(Bytes),
        /// Ответить и закрыть всю TCP-соединение без GOAWAY (как idle-обрыв).
        ReplyThenClose(Bytes),
        /// Ответить, отправить GOAWAY NO_ERROR и дать соединению закрыться штатно.
        ReplyThenGoAway(Bytes),
        /// Первый запрос за всё время теста сбросить, остальные обслужить.
        FirstResetThenReply {
            payload: Bytes,
            reset: Arc<AtomicBool>,
        },
        /// Первый запрос за всё время теста оставить без ответа, остальные обслужить.
        FirstStallThenReply {
            payload: Bytes,
            stalled: Arc<AtomicBool>,
        },
        /// `/slow` отдаёт тело в два приёма, `/reset` рвёт свой поток на том же соединении.
        SlowAndReset,
        /// `/slow` висит без ответа, `/reset` рвёт свой поток, остальные пути отвечают.
        HoldSlowResetFresh,
    }

    async fn h2_peer(job: Job) -> Door {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(Mutex::new(Vec::new()));
        let accepts = Arc::new(AtomicU32::new(0));
        let closed = Arc::new(AtomicU32::new(0));
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let seen = Arc::clone(&hits);
        let opened = Arc::clone(&accepts);
        let done = Arc::clone(&closed);
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = stop.cancelled() => break,
                    result = listener.accept() => result,
                };
                let Ok((socket, _)) = accepted else { break };
                opened.fetch_add(1, Ordering::SeqCst);
                let job = job.clone();
                let hits = Arc::clone(&seen);
                let closed = Arc::clone(&done);
                tokio::spawn(async move {
                    let mut connection = match h2::server::handshake(socket).await {
                        Ok(conn) => conn,
                        Err(_) => {
                            closed.fetch_add(1, Ordering::SeqCst);
                            return;
                        }
                    };
                    let finish = Arc::new(tokio::sync::Notify::new());
                    let mut finish_armed = false;
                    let mut reply_done = false;
                    let mut close_after_flush = false;
                    loop {
                        tokio::select! {
                            () = finish.notified(), if finish_armed => {
                                finish_armed = false;
                                reply_done = true;
                                if matches!(job, Job::ReplyThenGoAway(_)) {
                                    connection.graceful_shutdown();
                                } else {
                                    // Даём h2 выгрузить уже поставленные в очередь кадры
                                    // ответа в сокет, после чего рвём TCP.
                                    close_after_flush = true;
                                }
                            }
                            () = async {
                                if close_after_flush {
                                    sleep(Duration::from_millis(100)).await;
                                } else {
                                    std::future::pending::<()>().await;
                                }
                            }, if close_after_flush => {
                                break;
                            }
                            next = connection.accept() => {
                                let Some(Ok((request, respond))) = next else {
                                    break;
                                };
                                let job = job.clone();
                                let hits = Arc::clone(&hits);
                                let closing = matches!(
                                    job,
                                    Job::ReplyThenClose(_) | Job::ReplyThenGoAway(_)
                                );
                                if reply_done {
                                    // Закрываемся: новые потоки уже не обслуживаем.
                                    let mut respond = respond;
                                    respond.send_reset(h2::Reason::REFUSED_STREAM);
                                    continue;
                                }
                                if closing {
                                    finish_armed = true;
                                    let finish = Arc::clone(&finish);
                                    tokio::spawn(async move {
                                        serve_one(request, respond, job, hits).await;
                                        finish.notify_one();
                                    });
                                } else {
                                    tokio::spawn(async move {
                                        serve_one(request, respond, job, hits).await;
                                    });
                                }
                            }
                        }
                    }
                    closed.fetch_add(1, Ordering::SeqCst);
                });
            }
        });
        Door {
            addr,
            hits,
            accepts,
            closed,
            shutdown,
            task,
        }
    }

    async fn serve_one(
        request: Request<h2::RecvStream>,
        mut respond: h2::server::SendResponse<Bytes>,
        job: Job,
        hits: Arc<Mutex<Vec<String>>>,
    ) {
        let (parts, mut body) = request.into_parts();
        hits.lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(describe(&parts));
        while let Some(chunk) = body.data().await {
            let Ok(chunk) = chunk else { break };
            let _ = body.flow_control().release_capacity(chunk.len());
        }
        match job {
            Job::Reply(payload) => {
                send_reply(respond, payload);
            }
            Job::ReplyThenClose(payload) | Job::ReplyThenGoAway(payload) => {
                send_reply(respond, payload);
            }
            Job::FirstResetThenReply { payload, reset } => {
                if reset.swap(true, Ordering::SeqCst) {
                    send_reply(respond, payload);
                } else {
                    respond.send_reset(h2::Reason::INTERNAL_ERROR);
                }
            }
            Job::FirstStallThenReply { payload, stalled } => {
                if stalled.swap(true, Ordering::SeqCst) {
                    send_reply(respond, payload);
                } else {
                    // Держим поток открытым без ответа, чтобы nginr словил read_timeout.
                    tokio::spawn(async move {
                        let _hold = respond;
                        sleep(Duration::from_secs(30)).await;
                    });
                }
            }
            Job::ReadReset => {
                respond.send_reset(h2::Reason::INTERNAL_ERROR);
            }
            Job::HeadersThenReset(payload) => {
                let response = Response::builder().status(200).body(()).unwrap();
                let Ok(mut send) = respond.send_response(response, false) else {
                    return;
                };
                let _ = send.send_data(payload, false);
                // Сначала кадры ответа уходят в сокет, потом сброс потока.
                tokio::task::yield_now().await;
                send.send_reset(h2::Reason::CANCEL);
            }
            Job::SlowAndReset => {
                if parts.uri.path() == "/slow" {
                    let response = Response::builder()
                        .status(200)
                        .header("content-type", "application/grpc")
                        .body(())
                        .unwrap();
                    let Ok(mut send) = respond.send_response(response, false) else {
                        return;
                    };
                    if send
                        .send_data(Bytes::from_static(b"part-one"), false)
                        .is_err()
                    {
                        return;
                    }
                    sleep(Duration::from_millis(300)).await;
                    let _ = send.send_data(Bytes::from_static(b"part-two"), false);
                    let mut trailers = HeaderMap::new();
                    trailers.insert(
                        HeaderName::from_static("grpc-status"),
                        HeaderValue::from_static("0"),
                    );
                    let _ = send.send_trailers(trailers);
                } else {
                    respond.send_reset(h2::Reason::INTERNAL_ERROR);
                }
            }
            Job::HoldSlowResetFresh => match parts.uri.path() {
                "/slow" => {
                    // Ответа не будет: запрос упрётся в read_timeout уже после того,
                    // как поколение этого соединения вытеснено соседним /reset.
                    tokio::spawn(async move {
                        let _hold = respond;
                        sleep(Duration::from_secs(30)).await;
                    });
                }
                "/reset" => {
                    respond.send_reset(h2::Reason::INTERNAL_ERROR);
                }
                _ => send_reply(respond, Bytes::from_static(b"fresh-body")),
            },
        }
    }

    fn send_reply(mut respond: h2::server::SendResponse<Bytes>, payload: Bytes) {
        let response = Response::builder()
            .status(200)
            .header("content-type", "application/grpc")
            .header("x-show", "visible")
            .header("x-hide", "nope")
            .body(())
            .unwrap();
        let Ok(mut send) = respond.send_response(response, false) else {
            return;
        };
        if send.send_data(payload, false).is_err() {
            return;
        }
        let mut trailers = HeaderMap::new();
        trailers.insert(
            HeaderName::from_static("grpc-status"),
            HeaderValue::from_static("0"),
        );
        let _ = send.send_trailers(trailers);
    }

    fn describe(parts: &hyper::http::request::Parts) -> String {
        let mut lines = vec![format!("{} {}", parts.method, parts.uri.path())];
        for (name, value) in parts.headers.iter() {
            if name.as_str().eq_ignore_ascii_case("authorization") {
                lines.push("authorization: yes".to_string());
                continue;
            }
            let text = value.to_str().unwrap_or("");
            lines.push(format!("{name}: {text}"));
        }
        lines.join("\n")
    }

    async fn accept_drop() -> Door {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(Mutex::new(Vec::new()));
        let accepts = Arc::new(AtomicU32::new(0));
        let closed = Arc::new(AtomicU32::new(0));
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let opened = Arc::clone(&accepts);
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = stop.cancelled() => break,
                    result = listener.accept() => result,
                };
                let Ok((mut socket, _)) = accepted else { break };
                opened.fetch_add(1, Ordering::SeqCst);
                let _ = socket.shutdown().await;
                drop(socket);
            }
        });
        Door {
            addr,
            hits,
            accepts,
            closed,
            shutdown,
            task,
        }
    }

    async fn stall() -> Door {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(Mutex::new(Vec::new()));
        let accepts = Arc::new(AtomicU32::new(0));
        let closed = Arc::new(AtomicU32::new(0));
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let opened = Arc::clone(&accepts);
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = stop.cancelled() => break,
                    result = listener.accept() => result,
                };
                let Ok((socket, _)) = accepted else { break };
                opened.fetch_add(1, Ordering::SeqCst);
                let stop = stop.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        () = stop.cancelled() => {}
                        () = sleep(Duration::from_secs(30)) => {}
                    }
                    drop(socket);
                });
            }
        });
        Door {
            addr,
            hits,
            accepts,
            closed,
            shutdown,
            task,
        }
    }

    async fn hold_headers() -> Door {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(Mutex::new(Vec::new()));
        let accepts = Arc::new(AtomicU32::new(0));
        let closed = Arc::new(AtomicU32::new(0));
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let opened = Arc::clone(&accepts);
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = stop.cancelled() => break,
                    result = listener.accept() => result,
                };
                let Ok((socket, _)) = accepted else { break };
                opened.fetch_add(1, Ordering::SeqCst);
                let stop = stop.clone();
                tokio::spawn(async move {
                    let mut connection = match h2::server::handshake(socket).await {
                        Ok(conn) => conn,
                        Err(_) => return,
                    };
                    if let Some(Ok((request, _respond))) = connection.accept().await {
                        drop(request);
                        tokio::select! {
                            () = stop.cancelled() => {}
                            () = sleep(Duration::from_secs(30)) => {}
                        }
                    }
                });
            }
        });
        Door {
            addr,
            hits,
            accepts,
            closed,
            shutdown,
            task,
        }
    }

    struct Running {
        addr: SocketAddr,
        shutdown: CancellationToken,
        task: tokio::task::JoinHandle<()>,
    }

    impl Running {
        async fn boot(text: &str) -> Self {
            Self::boot_watched(text).await.0
        }

        /// То же, что `boot`, но возвращает клон `Grpc`, чтобы тест мог смотреть
        /// внутренние счётчики/поколения пула этого сервера.
        async fn boot_watched(text: &str) -> (Self, Grpc, crate::config::Config) {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("nginx.conf");
            std::fs::write(&path, text).unwrap();
            let config = crate::config::load(&path).unwrap();
            let grpc = config.sites[0].locations[0].grpc.clone().unwrap();
            let metrics_config = config.clone();
            let server = crate::server::Server::bind(config).await.unwrap();
            let addr = server.local_addr();
            let shutdown = CancellationToken::new();
            let token = shutdown.clone();
            let task = tokio::spawn(async move {
                server.serve(token).await.unwrap();
            });
            (
                Self {
                    addr,
                    shutdown,
                    task,
                },
                grpc,
                metrics_config,
            )
        }

        async fn stop(self) {
            self.shutdown.cancel();
            self.task.await.unwrap();
        }
    }

    fn conf(listen: &str, extra: &str, location: &str) -> String {
        format!(
            "events {{ worker_connections 64; }}\nhttp {{\ngrpc_connect_timeout 2s;\ngrpc_read_timeout 2s;\ngrpc_send_timeout 2s;\n{extra}\nserver {{\nlisten {listen};\nlocation / {{\n{location}\n}}\n}}\n}}\n"
        )
    }

    async fn ask(addr: SocketAddr, request: &str) -> String {
        let mut socket = TcpStream::connect(addr).await.unwrap();
        socket.write_all(request.as_bytes()).await.unwrap();
        let buf = timeout(
            Duration::from_secs(8),
            crate::http::read_response(&mut socket),
        )
        .await
        .unwrap_or_else(|_| Ok(Vec::new()))
        .unwrap_or_default();
        String::from_utf8_lossy(&buf).into_owned()
    }

    /// Читает из уже открытого HTTP/1.1-сокета, пока в ответе не появится `needle`.
    async fn read_until_contains(socket: &mut TcpStream, needle: &str, limit: Duration) -> String {
        let deadline = Instant::now() + limit;
        let mut buf = Vec::new();
        loop {
            if String::from_utf8_lossy(&buf).contains(needle) {
                return String::from_utf8_lossy(&buf).into_owned();
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return String::from_utf8_lossy(&buf).into_owned();
            }
            let mut chunk = [0u8; 4096];
            match timeout(left, socket.read(&mut chunk)).await {
                Ok(Ok(0)) | Err(_) => return String::from_utf8_lossy(&buf).into_owned(),
                Ok(Ok(read)) => buf.extend_from_slice(&chunk[..read]),
                Ok(Err(_)) => return String::from_utf8_lossy(&buf).into_owned(),
            }
        }
    }

    fn post(path: &str, body: &str) -> String {
        format!(
            "POST {path} HTTP/1.1\r\nHost: t\r\nConnection: close, X-Drop\r\nX-Drop: secret\r\nKeep-Alive: timeout=5\r\nX-Keep: yes\r\nAuthorization: secret\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    fn seen(door: &Door) -> String {
        door.hits
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .join("\n---\n")
    }

    /// Дождаться, пока hyper-клиент обработает GOAWAY/FIN тестового пира.
    /// Без этого второй запрос мог попасть в гонку с доставкой кадра GOAWAY:
    /// пул ещё считал соединение готовым, а сервер уже отвергал новый поток.
    async fn wait_mock_closed(mock: &Door) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while mock.closed.load(Ordering::SeqCst) == 0 {
            assert!(Instant::now() < deadline, "апстрим не закрыл соединение");
            sleep(Duration::from_millis(10)).await;
        }
        // closed выставляется серверным connection task после отправки FIN;
        // даём клиентскому connection task обработать его и закрыть sender.
        sleep(Duration::from_millis(50)).await;
    }

    #[tokio::test]
    async fn grpc_pass_sends_one_http2_request_and_returns_the_body() {
        let mock = h2_peer(Job::Reply(Bytes::from_static(b"pong-body"))).await;
        let running = Running::boot(&conf(
            "127.0.0.1:0 http2",
            "",
            &format!(
                "grpc_set_header X-Real $remote_addr;\ngrpc_hide_header X-Hide;\ngrpc_pass grpc://{};",
                mock.addr
            ),
        ))
        .await;
        let http1 = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
        let lower = http1.to_ascii_lowercase();
        assert!(lower.contains("200"), "{http1}");
        assert_eq!(http1.matches("pong-body").count(), 1, "{http1}");
        assert!(lower.contains("x-show"), "{http1}");
        assert!(!lower.contains("x-hide"), "{http1}");
        assert!(!lower.contains("nope"), "{http1}");
        let head = seen(&mock);
        assert_eq!(head.matches("POST").count(), 1, "{head}");
        assert!(head.contains("POST /demo.Svc/Call"), "{head}");
        assert!(head.contains("content-type: application/grpc"), "{head}");
        assert!(head.contains(&format!("host: {}", mock.addr)), "{head}");
        assert!(head.contains("x-keep: yes"), "{head}");
        assert!(head.contains("x-real: 127.0.0.1"), "{head}");
        assert!(head.contains("authorization: yes"), "{head}");
        assert!(!head.contains("x-drop"), "{head}");
        assert!(!head.contains("keep-alive"), "{head}");
        assert!(!head.contains("secret"), "{head}");
        let (body, status) = h2_call(running.addr).await;
        assert_eq!(body, b"pong-body");
        assert_eq!(status.as_deref(), Some("0"));
        assert_eq!(seen(&mock).matches("POST").count(), 2, "{}", seen(&mock));
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn grpc_reuses_one_upstream_connection_for_sequential_calls() {
        let mock = h2_peer(Job::Reply(Bytes::from_static(b"pooled-body"))).await;
        let running = Running::boot(&conf(
            "127.0.0.1:0",
            "",
            &format!("grpc_pass grpc://{};", mock.addr),
        ))
        .await;

        for call in 1..=2 {
            let response = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
            assert!(
                response.contains("200") && response.contains("pooled-body"),
                "вызов {call}: {response}"
            );
        }
        let requests: Vec<String> = (0..8).map(|_| post("/demo.Svc/Call", "ping")).collect();
        let parallel = futures_util::future::join_all(
            requests.iter().map(|request| ask(running.addr, request)),
        )
        .await;
        for (index, response) in parallel.iter().enumerate() {
            assert!(
                response.contains("200") && response.contains("pooled-body"),
                "параллельный вызов {index}: {response}"
            );
        }
        assert_eq!(
            mock.accepts.load(Ordering::SeqCst),
            1,
            "последовательные и параллельные вызовы должны использовать одно соединение с апстримом"
        );
        assert_eq!(seen(&mock).matches("POST").count(), 10);

        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn cold_parallel_grpc_calls_share_one_tcp_connection() {
        let mock = h2_peer(Job::Reply(Bytes::from_static(b"cold-body"))).await;
        let running = Running::boot(&conf(
            "127.0.0.1:0",
            "",
            &format!("grpc_pass grpc://{};", mock.addr),
        ))
        .await;
        // Ни одного прогрева: все вызовы стартуют, когда в пуле ещё нет соединения.
        let requests: Vec<String> = (0..16).map(|_| post("/demo.Svc/Cold", "ping")).collect();
        let responses = futures_util::future::join_all(
            requests.iter().map(|request| ask(running.addr, request)),
        )
        .await;
        for (index, response) in responses.iter().enumerate() {
            assert!(
                response.contains("200") && response.contains("cold-body"),
                "холодный вызов {index}: {response}"
            );
        }
        assert_eq!(
            mock.accepts.load(Ordering::SeqCst),
            1,
            "холодный параллельный старт должен открыть ровно одно TCP-соединение"
        );
        assert_eq!(seen(&mock).matches("POST").count(), 16);
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn cold_parallel_calls_to_stalled_upstream_respect_connect_timeout() {
        let quiet = stall().await;
        let running = Running::boot(&conf(
            "127.0.0.1:0",
            "grpc_connect_timeout 1s; grpc_read_timeout 8s; grpc_send_timeout 8s;",
            &format!("grpc_pass grpc://{};", quiet.addr),
        ))
        .await;
        // 12 одновременных холодных вызовов к апстриму, который принимает TCP,
        // но не отвечает. Каждый должен уложиться примерно в connect_timeout,
        // а не ждать, пока предыдущий в очереди gate исчерпает свой таймаут.
        let requests: Vec<String> = (0..12).map(|_| post("/demo.Svc/Call", "ping")).collect();
        let responses = futures_util::future::join_all(
            requests.iter().map(|request| ask(running.addr, request)),
        )
        .await;
        for (index, response) in responses.iter().enumerate() {
            assert!(
                response.contains("504"),
                "холодный вызов {index}: {response}"
            );
        }
        running.stop().await;
        quiet.stop().await;
    }

    #[tokio::test]
    async fn grpc_recovers_after_upstream_sends_goaway_on_idle_connection() {
        let mock = h2_peer(Job::ReplyThenGoAway(Bytes::from_static(b"before-goaway"))).await;
        let running = Running::boot(&conf(
            "127.0.0.1:0",
            "",
            &format!("grpc_pass grpc://{};", mock.addr),
        ))
        .await;
        let first = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
        assert!(
            first.contains("200") && first.contains("before-goaway"),
            "вызов 1: {first}"
        );
        wait_mock_closed(&mock).await;
        let second = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
        assert!(
            second.contains("200") && second.contains("before-goaway"),
            "вызов 2: {second}"
        );
        assert_eq!(
            mock.accepts.load(Ordering::SeqCst),
            2,
            "после GOAWAY следующий вызов должен открыть новое TCP-соединение"
        );
        assert_eq!(seen(&mock).matches("POST").count(), 2, "{}", seen(&mock));
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn grpc_recovers_after_upstream_closes_idle_tcp_connection() {
        let mock = h2_peer(Job::ReplyThenClose(Bytes::from_static(b"before-close"))).await;
        let running = Running::boot(&conf(
            "127.0.0.1:0",
            "",
            &format!("grpc_pass grpc://{};", mock.addr),
        ))
        .await;
        let first = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
        assert!(
            first.contains("200") && first.contains("before-close"),
            "{first}"
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        while mock.closed.load(Ordering::SeqCst) == 0 {
            assert!(Instant::now() < deadline, "апстрим не закрыл соединение");
            sleep(Duration::from_millis(10)).await;
        }
        // Дать hyper обработать FIN, чтобы пул увидел закрытый sender.
        sleep(Duration::from_millis(50)).await;
        let second = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
        assert!(
            second.contains("200") && second.contains("before-close"),
            "{second}"
        );
        assert_eq!(
            mock.accepts.load(Ordering::SeqCst),
            2,
            "после обрыва idle-соединения нужен новый TCP-коннект"
        );
        assert_eq!(seen(&mock).matches("POST").count(), 2, "{}", seen(&mock));
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn grpc_recovers_after_first_stream_error_and_after_timeout() {
        let reset = h2_peer(Job::FirstResetThenReply {
            payload: Bytes::from_static(b"after-reset"),
            reset: Arc::new(AtomicBool::new(false)),
        })
        .await;
        let running = Running::boot(&conf(
            "127.0.0.1:0",
            "",
            &format!("grpc_pass grpc://{};", reset.addr),
        ))
        .await;
        let failed = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
        assert!(failed.contains("502") || failed.contains("504"), "{failed}");
        assert!(!failed.contains("after-reset"), "{failed}");
        let next = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
        assert!(
            next.contains("200") && next.contains("after-reset"),
            "после сброса потока: {next}"
        );
        assert_eq!(
            reset.accepts.load(Ordering::SeqCst),
            2,
            "после evict ошибка одного потока не должна ломать пул навсегда"
        );
        running.stop().await;
        reset.stop().await;

        let stalled = h2_peer(Job::FirstStallThenReply {
            payload: Bytes::from_static(b"after-stall"),
            stalled: Arc::new(AtomicBool::new(false)),
        })
        .await;
        let running = Running::boot(&conf(
            "127.0.0.1:0",
            "",
            &format!("grpc_pass grpc://{};", stalled.addr),
        ))
        .await;
        let timed_out = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
        assert!(timed_out.contains("504"), "{timed_out}");
        assert!(!timed_out.contains("after-stall"), "{timed_out}");
        let next = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
        assert!(
            next.contains("200") && next.contains("after-stall"),
            "после таймаута потока: {next}"
        );
        assert_eq!(
            stalled.accepts.load(Ordering::SeqCst),
            2,
            "после таймаута и evict следующий вызов должен открыть новое соединение"
        );
        running.stop().await;
        stalled.stop().await;
    }

    #[tokio::test]
    async fn stream_reset_does_not_break_a_concurrent_response() {
        let mock = h2_peer(Job::SlowAndReset).await;
        let running = Running::boot(&conf(
            "127.0.0.1:0",
            "",
            &format!("grpc_pass grpc://{};", mock.addr),
        ))
        .await;
        let mut slow = TcpStream::connect(running.addr).await.unwrap();
        slow.write_all(post("/slow", "ping").as_bytes())
            .await
            .unwrap();
        let prefix = read_until_contains(&mut slow, "part-one", Duration::from_secs(5)).await;
        assert!(prefix.contains("part-one"), "нет первой части: {prefix}");

        // Соседний поток на том же HTTP/2-соединении получает RST_STREAM.
        let reset = ask(running.addr, &post("/reset", "ping")).await;
        assert!(reset.contains("502") || reset.contains("504"), "{reset}");
        assert!(!reset.contains("part-two"), "{reset}");

        let rest = read_until_contains(&mut slow, "part-two", Duration::from_secs(5)).await;
        assert!(
            rest.contains("part-two"),
            "сброс соседнего потока оборвал уже начатый ответ: {rest}"
        );
        assert_eq!(
            mock.accepts.load(Ordering::SeqCst),
            1,
            "оба потока должны были идти по одному соединению"
        );
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn pool_counters_record_opens_and_reuses() {
        let mock = h2_peer(Job::Reply(Bytes::from_static(b"counted-body"))).await;
        let (running, grpc, config) = Running::boot_watched(&conf(
            "127.0.0.1:0",
            "",
            &format!("grpc_pass grpc://{};", mock.addr),
        ))
        .await;
        let before: serde_json::Value = serde_json::from_str(&crate::metrics::snapshot_json(
            &crate::extra::Live::new(),
            &config,
        ))
        .unwrap();
        let first = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
        assert!(
            first.contains("200") && first.contains("counted-body"),
            "{first}"
        );
        let after_first = grpc.pool.snapshot();
        assert_eq!(after_first.opens, 1, "{after_first:?}");
        assert_eq!(after_first.reuses, 0, "{after_first:?}");
        assert_eq!(after_first.evictions, 0, "{after_first:?}");
        assert_eq!(after_first.attempts_total, 1, "{after_first:?}");
        assert_eq!(after_first.retries_total, 0, "{after_first:?}");
        assert_eq!(after_first.responses_total, 1, "{after_first:?}");
        assert_eq!(after_first.connect_count, 1, "{after_first:?}");
        assert_eq!(after_first.connect_failures, 0, "{after_first:?}");
        assert_eq!(after_first.connect_timeouts, 0, "{after_first:?}");
        assert_eq!(after_first.send_failures, 0, "{after_first:?}");
        assert_eq!(after_first.send_timeouts, 0, "{after_first:?}");
        assert_eq!(after_first.headers_count, 1, "{after_first:?}");
        assert!(after_first.connect_micros_total > 0, "{after_first:?}");
        assert!(after_first.headers_micros_total > 0, "{after_first:?}");

        let second = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
        assert!(
            second.contains("200") && second.contains("counted-body"),
            "{second}"
        );
        let stats = grpc.pool.snapshot();
        assert_eq!(stats.opens, 1, "{stats:?}");
        assert_eq!(stats.reuses, 1, "{stats:?}");
        assert_eq!(stats.evictions, 0, "{stats:?}");
        assert_eq!(stats.evicted_stale, 0, "{stats:?}");
        assert_eq!(stats.idle_expired, 0, "{stats:?}");
        assert_eq!(stats.idle_closed, 0, "{stats:?}");
        assert_eq!(stats.attempts_total, 2, "{stats:?}");
        assert_eq!(stats.retries_total, 0, "{stats:?}");
        assert_eq!(stats.responses_total, 2, "{stats:?}");
        assert_eq!(
            stats.connect_count, 1,
            "reuse не добавляет connect: {stats:?}"
        );
        assert_eq!(stats.headers_count, 2, "{stats:?}");
        assert_eq!(stats.connect_failures, 0, "{stats:?}");
        assert_eq!(stats.connect_timeouts, 0, "{stats:?}");
        assert_eq!(stats.send_failures, 0, "{stats:?}");
        assert_eq!(stats.send_timeouts, 0, "{stats:?}");
        assert_eq!(mock.accepts.load(Ordering::SeqCst), 1);

        // Метрики берут те же реальные счётчики пула, а не нули-заглушки.
        let live = crate::extra::Live::new();
        let json: serde_json::Value =
            serde_json::from_str(&crate::metrics::snapshot_json(&live, &config)).unwrap();
        let pools = json["grpc_pools"].as_array().unwrap();
        assert_eq!(pools.len(), 1, "{json}");
        assert_eq!(pools[0]["opens"].as_u64(), Some(1), "{json}");
        assert_eq!(pools[0]["reuses"].as_u64(), Some(1), "{json}");
        assert_eq!(pools[0]["evictions"].as_u64(), Some(0), "{json}");
        assert_eq!(pools[0]["addrs"].as_u64(), Some(1), "{json}");
        assert_eq!(pools[0]["opens"], grpc.pool_snapshot().opens);
        assert_eq!(pools[0]["reuses"], grpc.pool_snapshot().reuses);
        for (field, expected) in [
            ("attempts_total", stats.attempts_total),
            ("retries_total", stats.retries_total),
            ("responses_total", stats.responses_total),
            ("connect_count", stats.connect_count),
            ("connect_failures", stats.connect_failures),
            ("connect_timeouts", stats.connect_timeouts),
            ("send_failures", stats.send_failures),
            ("send_timeouts", stats.send_timeouts),
            ("headers_count", stats.headers_count),
            ("connect_micros_total", stats.connect_micros_total),
            ("headers_micros_total", stats.headers_micros_total),
        ] {
            assert_eq!(pools[0][field].as_u64(), Some(expected), "{field}: {json}");
        }

        // Гистограммы фаз gRPC наполняются теми же реальными запросами.
        for (name, minimum) in [
            ("grpc_connect_duration_ms", 1),
            ("grpc_headers_duration_ms", 2),
            ("grpc_body_duration_ms", 2),
        ] {
            let before_count = before["histograms"][name]["count"].as_u64().unwrap();
            let after_count = json["histograms"][name]["count"].as_u64().unwrap();
            assert!(
                after_count >= before_count + minimum,
                "{name}: before={before}, after={json}"
            );
        }

        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn pool_counters_record_eviction_after_goaway() {
        let mock = h2_peer(Job::ReplyThenGoAway(Bytes::from_static(b"goaway-counted"))).await;
        let (running, grpc, _config) = Running::boot_watched(&conf(
            "127.0.0.1:0",
            "",
            &format!("grpc_pass grpc://{};", mock.addr),
        ))
        .await;
        let first = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
        assert!(
            first.contains("200") && first.contains("goaway-counted"),
            "{first}"
        );
        let after_first = grpc.pool.snapshot();
        assert_eq!(after_first.opens, 1, "{after_first:?}");
        assert_eq!(after_first.evictions, 0, "{after_first:?}");

        wait_mock_closed(&mock).await;
        let second = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
        assert!(
            second.contains("200") && second.contains("goaway-counted"),
            "{second}"
        );
        let stats = grpc.pool.snapshot();
        assert_eq!(stats.opens, 2, "{stats:?}");
        assert_eq!(stats.evictions, 1, "{stats:?}");
        assert_eq!(stats.idle_closed, 1, "{stats:?}");
        assert_eq!(stats.evicted_stale, 0, "{stats:?}");
        assert_eq!(stats.reuses, 0, "{stats:?}");
        assert_eq!(mock.accepts.load(Ordering::SeqCst), 2);
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn pool_counters_record_eviction_after_stream_error() {
        let mock = h2_peer(Job::FirstResetThenReply {
            payload: Bytes::from_static(b"after-reset-counted"),
            reset: Arc::new(AtomicBool::new(false)),
        })
        .await;
        let (running, grpc, _config) = Running::boot_watched(&conf(
            "127.0.0.1:0",
            "",
            &format!("grpc_pass grpc://{};", mock.addr),
        ))
        .await;
        let failed = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
        assert!(failed.contains("502") || failed.contains("504"), "{failed}");
        let after_error = grpc.pool.snapshot();
        assert_eq!(after_error.opens, 1, "{after_error:?}");
        assert_eq!(after_error.evictions, 1, "{after_error:?}");
        assert_eq!(after_error.evicted_stale, 0, "{after_error:?}");

        let next = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
        assert!(
            next.contains("200") && next.contains("after-reset-counted"),
            "{next}"
        );
        let stats = grpc.pool.snapshot();
        assert_eq!(stats.opens, 2, "{stats:?}");
        assert_eq!(stats.evictions, 1, "{stats:?}");
        assert_eq!(stats.evicted_stale, 0, "{stats:?}");
        assert_eq!(mock.accepts.load(Ordering::SeqCst), 2);
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn late_evict_of_old_generation_keeps_the_new_connection() {
        let mock = h2_peer(Job::HoldSlowResetFresh).await;
        let (running, grpc, _config) = Running::boot_watched(&conf(
            "127.0.0.1:0",
            "grpc_read_timeout 3s;",
            &format!("grpc_pass grpc://{};", mock.addr),
        ))
        .await;
        // /slow висит на соединении поколения 1 и упрётся в read_timeout позже.
        let slow_addr = running.addr;
        let slow_request = post("/slow", "ping");
        let slow = tokio::spawn(async move { ask(slow_addr, &slow_request).await });
        let deadline = Instant::now() + Duration::from_secs(5);
        while !seen(&mock).contains("POST /slow") {
            assert!(Instant::now() < deadline, "апстрим не получил /slow");
            sleep(Duration::from_millis(10)).await;
        }

        // /reset — ошибка потока на поколении 1; evict снимает только его.
        let reset = ask(running.addr, &post("/reset", "ping")).await;
        assert!(reset.contains("502") || reset.contains("504"), "{reset}");
        let after_reset = grpc.pool.snapshot();
        assert_eq!(after_reset.opens, 1, "{after_reset:?}");
        assert_eq!(after_reset.reuses, 1, "{after_reset:?}");
        assert_eq!(after_reset.evictions, 1, "{after_reset:?}");
        assert_eq!(after_reset.evicted_stale, 0, "{after_reset:?}");

        // Следующий запрос открывает поколение 2 и остаётся в пуле.
        let fresh = ask(running.addr, &post("/fast", "ping")).await;
        assert!(
            fresh.contains("200") && fresh.contains("fresh-body"),
            "{fresh}"
        );
        assert_eq!(mock.accepts.load(Ordering::SeqCst), 2);
        let after_fresh = grpc.pool.snapshot();
        assert_eq!(after_fresh.opens, 2, "{after_fresh:?}");
        assert_eq!(after_fresh.reuses, 1, "{after_fresh:?}");

        // /slow наконец падает по read_timeout и делает поздний evict поколения 1.
        let slow_response = slow.await.unwrap();
        assert!(slow_response.contains("504"), "{slow_response}");
        let stats = grpc.pool.snapshot();
        assert_eq!(
            stats.evictions, 1,
            "поздний evict не должен ничего вытеснять: {stats:?}"
        );
        assert_eq!(
            stats.evicted_stale, 1,
            "поздний evict должен считаться stale: {stats:?}"
        );
        assert_eq!(stats.opens, 2, "{stats:?}");

        // Поколение 2 не тронуто: следующий запрос переиспользует его без нового TCP.
        let again = ask(running.addr, &post("/fast", "ping")).await;
        assert!(
            again.contains("200") && again.contains("fresh-body"),
            "{again}"
        );
        assert_eq!(
            mock.accepts.load(Ordering::SeqCst),
            2,
            "поздний evict удалил новое поколение"
        );
        let final_stats = grpc.pool.snapshot();
        assert_eq!(final_stats.opens, 2, "{final_stats:?}");
        assert_eq!(final_stats.reuses, 2, "{final_stats:?}");
        assert_eq!(final_stats.evictions, 1, "{final_stats:?}");
        assert_eq!(final_stats.evicted_stale, 1, "{final_stats:?}");
        running.stop().await;
        mock.stop().await;
    }

    async fn h2_call(addr: SocketAddr) -> (Vec<u8>, Option<String>) {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut client, connection) = timeout(Duration::from_secs(8), h2::client::handshake(tcp))
            .await
            .unwrap()
            .unwrap();
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let request = Request::builder()
            .method("POST")
            .uri("/demo.Svc/Call")
            .header("host", "t")
            .body(())
            .unwrap();
        let (response, mut send) = client.send_request(request, false).unwrap();
        send.send_data(Bytes::from_static(b"ping"), true).unwrap();
        let response = timeout(Duration::from_secs(8), response)
            .await
            .unwrap()
            .unwrap();
        let mut body = response.into_body();
        let mut data = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            data.extend_from_slice(&chunk);
            let _ = body.flow_control().release_capacity(chunk.len());
        }
        let trailers = body.trailers().await.unwrap();
        let status = trailers.and_then(|map| {
            map.get("grpc-status")
                .and_then(|value| value.to_str().ok())
                .map(str::to_string)
        });
        (data, status)
    }

    #[tokio::test]
    async fn accept_then_drop_is_bad_gateway_and_stall_is_timeout() {
        let dropped = accept_drop().await;
        let running = Running::boot(&conf(
            "127.0.0.1:0",
            "",
            &format!("grpc_pass grpc://{};", dropped.addr),
        ))
        .await;
        let reset = ask(
            running.addr,
            "POST /demo.Svc/Call HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(reset.contains("502"), "{reset}");
        running.stop().await;
        dropped.stop().await;

        let quiet = stall().await;
        let running = Running::boot(&conf(
            "127.0.0.1:0",
            "",
            &format!("grpc_pass grpc://{};", quiet.addr),
        ))
        .await;
        let connect = ask(
            running.addr,
            "POST /demo.Svc/Call HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(connect.contains("504"), "{connect}");
        running.stop().await;
        quiet.stop().await;

        let held = hold_headers().await;
        let running = Running::boot(&conf(
            "127.0.0.1:0",
            "",
            &format!("grpc_pass grpc://{};", held.addr),
        ))
        .await;
        let read = ask(
            running.addr,
            "POST /demo.Svc/Call HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(read.contains("504"), "{read}");
        running.stop().await;
        held.stop().await;
    }

    #[tokio::test]
    async fn first_reset_falls_through_and_a_started_response_does_not() {
        let dropped = accept_drop().await;
        let live = h2_peer(Job::Reply(Bytes::from_static(b"from-second"))).await;
        let running = Running::boot(&conf(
            "127.0.0.1:0",
            &format!(
                "upstream u {{ server {}; server {}; }}",
                dropped.addr, live.addr
            ),
            "grpc_pass grpc://u;",
        ))
        .await;
        let response = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
        assert_eq!(response.matches("from-second").count(), 1, "{response}");
        assert_eq!(seen(&live).matches("POST").count(), 1, "{}", seen(&live));
        running.stop().await;
        dropped.stop().await;
        live.stop().await;

        let first = h2_peer(Job::ReadReset).await;
        let second = h2_peer(Job::Reply(Bytes::from_static(b"should-not"))).await;
        let running = Running::boot(&conf(
            "127.0.0.1:0",
            &format!(
                "upstream u {{ server {}; server {}; }}",
                first.addr, second.addr
            ),
            "grpc_pass grpc://u;",
        ))
        .await;
        let once = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
        assert!(once.contains("502") || once.contains("504"), "{once}");
        assert!(!once.contains("should-not"), "{once}");
        assert_eq!(second.accepts.load(Ordering::SeqCst), 0);
        assert!(!seen(&first).is_empty(), "первое тело не ушло");
        running.stop().await;
        first.stop().await;
        second.stop().await;

        let again = h2_peer(Job::ReadReset).await;
        let later = h2_peer(Job::Reply(Bytes::from_static(b"retried-body"))).await;
        let running = Running::boot(&conf(
            "127.0.0.1:0",
            &format!(
                "upstream u {{ server {}; server {}; }}",
                again.addr, later.addr
            ),
            "grpc_next_upstream error timeout non_idempotent;\ngrpc_pass grpc://u;",
        ))
        .await;
        let retried = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
        assert_eq!(retried.matches("retried-body").count(), 1, "{retried}");
        running.stop().await;
        again.stop().await;
        later.stop().await;

        let started = h2_peer(Job::HeadersThenReset(Bytes::from_static(b"alpha"))).await;
        let other = h2_peer(Job::Reply(Bytes::from_static(b"beta-only"))).await;
        let running = Running::boot(&conf(
            "127.0.0.1:0",
            &format!(
                "upstream u {{ server {}; server {}; }}\ngrpc_next_upstream error timeout non_idempotent;",
                started.addr, other.addr
            ),
            "grpc_pass grpc://u;",
        ))
        .await;
        let partial = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
        assert!(!partial.contains("beta-only"), "{partial}");
        assert_eq!(other.accepts.load(Ordering::SeqCst), 0);
        running.stop().await;
        started.stop().await;
        other.stop().await;
    }

    #[tokio::test]
    async fn oversized_content_length_does_not_connect() {
        let mock = h2_peer(Job::Reply(Bytes::from_static(b"nope"))).await;
        let running = Running::boot(&conf(
            "127.0.0.1:0",
            "client_max_body_size 4;",
            &format!("grpc_pass grpc://{};", mock.addr),
        ))
        .await;
        let response = ask(
            running.addr,
            "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 100\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.contains("413"), "{response}");
        assert_eq!(mock.accepts.load(Ordering::SeqCst), 0);
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn grpcs_trusts_the_configured_ca_and_rejects_another() {
        let dir = tempfile::tempdir().unwrap();
        let (ca_pem, cert_pem, key_pem) = issued("localhost");
        let ca_path = dir.path().join("ca.pem");
        std::fs::write(&ca_path, &ca_pem).unwrap();
        let (good, good_accepts) = tls_peer(cert_pem, key_pem, b"tls-body").await;
        let running = Running::boot(&conf(
            "127.0.0.1:0",
            "grpc_connect_timeout 15s; grpc_read_timeout 15s; grpc_send_timeout 15s;",
            &format!(
                "grpc_pass grpcs://{};\ngrpc_ssl_trusted_certificate \"{}\";\ngrpc_ssl_server_name on;\ngrpc_ssl_name localhost;\ngrpc_ssl_protocols TLSv1.2 TLSv1.3;\ngrpc_ssl_verify on;",
                good,
                slash(&ca_path)
            ),
        ))
        .await;
        let ok = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
        assert!(ok.contains("tls-body"), "{ok}");
        assert_eq!(ok.matches("tls-body").count(), 1, "{ok}");
        let again = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
        assert!(again.contains("tls-body"), "{again}");
        assert_eq!(
            good_accepts.load(Ordering::SeqCst),
            1,
            "последовательные grpcs-вызовы должны переиспользовать TLS-соединение"
        );
        running.stop().await;

        let (_other_ca, bad_cert, bad_key) = issued("localhost");
        let (bad, _) = tls_peer(bad_cert, bad_key, b"other-body").await;
        let running = Running::boot(&conf(
            "127.0.0.1:0",
            "",
            &format!(
                "grpc_pass grpcs://{};\ngrpc_ssl_trusted_certificate \"{}\";\ngrpc_ssl_server_name on;\ngrpc_ssl_name localhost;\ngrpc_ssl_protocols TLSv1.2;",
                bad,
                slash(&ca_path)
            ),
        ))
        .await;
        let rejected = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
        assert!(
            rejected.contains("502") || rejected.contains("504"),
            "{rejected}"
        );
        assert!(!rejected.contains("other-body"), "{rejected}");
        running.stop().await;
    }

    fn slash(path: &Path) -> String {
        path.display().to_string().replace('\\', "/")
    }

    fn issued(name: &str) -> (String, String, String) {
        let mut ca_params = rcgen::CertificateParams::new(vec!["ca.example".to_string()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::KeyEncipherment,
        ];
        let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
        let cert = params.signed_by(&key, &issuer).unwrap();
        (ca_cert.pem(), cert.pem(), key.serialize_pem())
    }

    async fn tls_peer(
        cert_pem: String,
        key_pem: String,
        payload: &'static [u8],
    ) -> (SocketAddr, Arc<AtomicU32>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicU32::new(0));
        let opened = Arc::clone(&accepts);
        let config = server_config(&cert_pem, &key_pem);
        let acceptor = tokio_rustls::TlsAcceptor::from(config);
        let payload = Bytes::from_static(payload);
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                opened.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                let payload = payload.clone();
                tokio::spawn(async move {
                    let Ok(stream) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut connection = match h2::server::handshake(stream).await {
                        Ok(conn) => conn,
                        Err(_) => return,
                    };
                    while let Some(next) = connection.accept().await {
                        let Ok((request, mut respond)) = next else {
                            continue;
                        };
                        let (_parts, mut body) = request.into_parts();
                        while let Some(chunk) = body.data().await {
                            let Ok(chunk) = chunk else { break };
                            let _ = body.flow_control().release_capacity(chunk.len());
                        }
                        let response = Response::builder().status(200).body(()).unwrap();
                        let Ok(mut send) = respond.send_response(response, false) else {
                            return;
                        };
                        let _ = send.send_data(payload.clone(), true);
                    }
                });
            }
        });
        (addr, accepts)
    }

    fn server_config(cert_pem: &str, key_pem: &str) -> Arc<rustls::ServerConfig> {
        let certs = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
        let mut config = rustls::ServerConfig::builder_with_provider(crate::tls::ring_provider())
            .with_protocol_versions(&[&TLS12, &TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        config.alpn_protocols = vec![b"h2".to_vec()];
        Arc::new(config)
    }

    fn load_text(text: &str) -> Result<crate::config::Config, crate::config::ConfigError> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nginx.conf");
        std::fs::write(&path, text).unwrap();
        crate::config::load(&path)
    }

    fn skeleton(location: &str) -> String {
        format!(
            "events {{ worker_connections 8; }} http {{ server {{ listen 127.0.0.1:9; location / {{ {location} }} }} }}\n"
        )
    }

    #[test]
    fn parses_defaults_and_rejects_the_rest() {
        let config = load_text(&skeleton("grpc_pass grpc://127.0.0.1:9;")).unwrap();
        let grpc = config.sites[0].locations[0].grpc.clone().unwrap();
        assert!(config.sites[0].locations[0].proxy.is_none());
        assert!(config.sites[0].locations[0].files.is_none());
        assert_eq!(grpc.connect_timeout, Duration::from_secs(60));
        assert_eq!(grpc.read_timeout, Duration::from_secs(60));
        assert_eq!(grpc.send_timeout, Duration::from_secs(60));
        assert!(grpc.next_error && grpc.next_timeout);
        assert!(!grpc.next_non_idempotent);
        assert!(grpc.tls.is_none());
        let proxy = load_text(&skeleton("proxy_pass http://127.0.0.1:9;")).unwrap();
        assert!(proxy.sites[0].locations[0].proxy.is_some());
        assert!(proxy.sites[0].locations[0].grpc.is_none());
        let named = load_text(
            "events { worker_connections 8; } http { upstream u { server 127.0.0.1:1; server 127.0.0.1:2; } server { listen 127.0.0.1:9; location / { grpc_pass grpc://u; } } }\n",
        )
        .unwrap();
        assert_eq!(
            named.sites[0].locations[0]
                .grpc
                .as_ref()
                .unwrap()
                .addrs
                .len(),
            2
        );
        let rejected = [
            ("grpc_pass grpc://$host;", "ещё не принимается"),
            (
                "grpc_pass grpc://127.0.0.1:1; proxy_pass http://127.0.0.1:1;",
                "вместе",
            ),
            ("grpc_pass grpc://127.0.0.1:1; root t;", "вместе"),
            (
                "grpc_connect_timeout 0s; grpc_pass grpc://127.0.0.1:1;",
                "от 1 до 600",
            ),
            (
                "grpc_read_timeout 601s; grpc_pass grpc://127.0.0.1:1;",
                "от 1 до 600",
            ),
            (
                "grpc_next_upstream http_500; grpc_pass grpc://127.0.0.1:1;",
                "ещё не принимается",
            ),
            (
                "grpc_ssl_verify off; grpc_pass grpc://127.0.0.1:1;",
                "grpc_ssl_verify off",
            ),
            (
                "grpc_ssl_protocols TLSv1; grpc_pass grpcs://127.0.0.1:1;",
                "TLS ниже 1.2 не принимается",
            ),
            (
                "grpc_ssl_protocols TLSv1.1; grpc_pass grpcs://127.0.0.1:1;",
                "TLS ниже 1.2 не принимается",
            ),
            (
                "grpc_bind 127.0.0.1; grpc_pass grpc://127.0.0.1:1;",
                "ещё не принимается",
            ),
            (
                "grpc_intercept_errors on; grpc_pass grpc://127.0.0.1:1;",
                "ещё не принимается",
            ),
            (
                "grpc_ignore_headers X; grpc_pass grpc://127.0.0.1:1;",
                "ещё не принимается",
            ),
            (
                "grpc_pass_header X; grpc_pass grpc://127.0.0.1:1;",
                "ещё не принимается",
            ),
            (
                "grpc_ssl_certificate a; grpc_pass grpc://127.0.0.1:1;",
                "ещё не принимается",
            ),
            (
                "grpc_ssl_certificate_key a; grpc_pass grpc://127.0.0.1:1;",
                "ещё не принимается",
            ),
            (
                "grpc_ssl_ciphers DEFAULT; grpc_pass grpc://127.0.0.1:1;",
                "ещё не принимается",
            ),
            (
                "grpc_ssl_crl a; grpc_pass grpc://127.0.0.1:1;",
                "ещё не принимается",
            ),
            (
                "grpc_ssl_password_file a; grpc_pass grpc://127.0.0.1:1;",
                "ещё не принимается",
            ),
            (
                "grpc_ssl_session_reuse off; grpc_pass grpc://127.0.0.1:1;",
                "ещё не принимается",
            ),
            (
                "grpc_ssl_verify_depth 2; grpc_pass grpc://127.0.0.1:1;",
                "ещё не принимается",
            ),
            (
                "grpc_socket_keepalive on; grpc_pass grpc://127.0.0.1:1;",
                "ещё не принимается",
            ),
            (
                "grpc_allow_upstream 127.0.0.1; grpc_pass grpc://127.0.0.1:1;",
                "ещё не принимается",
            ),
            (
                "grpc_bind_dynamic on; grpc_pass grpc://127.0.0.1:1;",
                "ещё не принимается",
            ),
            (
                "grpc_request_dynamic on; grpc_pass grpc://127.0.0.1:1;",
                "ещё не принимается",
            ),
            (
                "grpc_ssl_key_log a; grpc_pass grpc://127.0.0.1:1;",
                "ещё не принимается",
            ),
            (
                "grpc_pass grpcs://127.0.0.1:1;",
                "grpc_ssl_trusted_certificate",
            ),
        ];
        for (location, needle) in rejected {
            let err = load_text(&skeleton(location)).unwrap_err().to_string();
            assert!(err.contains(needle), "{location} -> {err}");
        }
        let unknown = [
            "grpc_buffer_size 4k;",
            "grpc_socket_rcvbuf 4k;",
            "grpc_socket_sndbuf 4k;",
            "grpc_ssl_conf_command a b;",
        ];
        for location in unknown {
            let err = load_text(&skeleton(location)).unwrap_err().to_string();
            assert!(err.contains("неизвестная директива"), "{location} -> {err}");
        }
    }

    #[test]
    fn strips_hop_by_hop_and_hidden_names() {
        let mut headers = HeaderMap::new();
        headers.insert("keep-alive", "timeout=5".parse().unwrap());
        headers.insert("connection", "close, x-hop".parse().unwrap());
        headers.insert("x-hop", "hidden".parse().unwrap());
        headers.insert("x-show", "visible".parse().unwrap());
        headers.insert("x-hide", "nope".parse().unwrap());
        headers.insert("grpc-status", "0".parse().unwrap());
        let out = strip(&headers, &["x-hide".to_string()]);
        let text = format!("{out:?}").to_ascii_lowercase();
        assert!(!text.contains("keep-alive"), "{text}");
        assert!(!text.contains("x-hop"), "{text}");
        assert!(text.contains("x-show"), "{text}");
        assert!(!text.contains("x-hide"), "{text}");
        assert!(text.contains("grpc-status"), "{text}");
    }

    #[tokio::test]
    async fn phase_counters_record_connect_failure_and_retry() {
        let dropped = accept_drop().await;
        let live = h2_peer(Job::Reply(Bytes::from_static(b"after-connect-retry"))).await;
        let (running, grpc, _config) = Running::boot_watched(&conf(
            "127.0.0.1:0",
            &format!(
                "grpc_next_upstream error timeout non_idempotent;\nupstream u {{ server {}; server {}; }}",
                dropped.addr, live.addr
            ),
            "grpc_pass grpc://u;",
        ))
        .await;
        let response = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
        assert_eq!(
            response.matches("after-connect-retry").count(),
            1,
            "{response}"
        );
        let stats = grpc.pool_snapshot();
        assert_eq!(stats.attempts_total, 2, "{stats:?}");
        assert_eq!(stats.retries_total, 1, "{stats:?}");
        assert_eq!(stats.connect_failures, 1, "{stats:?}");
        assert_eq!(stats.connect_timeouts, 0, "{stats:?}");
        assert_eq!(stats.connect_count, 2, "{stats:?}");
        assert_eq!(stats.responses_total, 1, "{stats:?}");
        assert_eq!(stats.headers_count, 1, "{stats:?}");
        assert_eq!(stats.send_failures, 0, "{stats:?}");
        assert_eq!(stats.send_timeouts, 0, "{stats:?}");
        assert_eq!(stats.opens, 1, "{stats:?}");
        running.stop().await;
        dropped.stop().await;
        live.stop().await;
    }

    #[tokio::test]
    async fn phase_counters_record_connect_timeout_from_new_connection() {
        let quiet = stall().await;
        let (running, grpc, _config) = Running::boot_watched(&conf(
            "127.0.0.1:0",
            "grpc_connect_timeout 1s;",
            &format!("grpc_pass grpc://{};", quiet.addr),
        ))
        .await;
        let response = ask(
            running.addr,
            "POST /demo.Svc/Call HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.contains("504"), "{response}");
        let stats = grpc.pool_snapshot();
        assert_eq!(stats.attempts_total, 1, "{stats:?}");
        assert_eq!(stats.retries_total, 0, "{stats:?}");
        assert_eq!(stats.connect_timeouts, 1, "{stats:?}");
        assert_eq!(stats.connect_failures, 0, "{stats:?}");
        assert_eq!(stats.connect_count, 1, "{stats:?}");
        assert_eq!(stats.responses_total, 0, "{stats:?}");
        assert_eq!(stats.headers_count, 0, "{stats:?}");
        assert_eq!(stats.headers_micros_total, 0, "{stats:?}");
        assert_eq!(stats.send_timeouts, 0, "{stats:?}");
        assert_eq!(stats.send_failures, 0, "{stats:?}");
        assert_eq!(stats.opens, 0, "{stats:?}");
        running.stop().await;
        quiet.stop().await;
    }

    #[tokio::test]
    async fn phase_counters_record_send_timeout_before_headers() {
        let held = hold_headers().await;
        let (running, grpc, config) = Running::boot_watched(&conf(
            "127.0.0.1:0",
            "grpc_read_timeout 1s;",
            &format!("grpc_pass grpc://{};", held.addr),
        ))
        .await;
        let response = ask(
            running.addr,
            "POST /demo.Svc/Call HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.contains("504"), "{response}");
        let stats = grpc.pool_snapshot();
        assert_eq!(stats.attempts_total, 1, "{stats:?}");
        assert_eq!(stats.retries_total, 0, "{stats:?}");
        assert_eq!(stats.connect_count, 1, "{stats:?}");
        assert_eq!(stats.connect_failures, 0, "{stats:?}");
        assert_eq!(stats.connect_timeouts, 0, "{stats:?}");
        assert_eq!(stats.send_timeouts, 1, "{stats:?}");
        assert_eq!(stats.send_failures, 0, "{stats:?}");
        assert_eq!(stats.responses_total, 0, "{stats:?}");
        assert_eq!(stats.headers_count, 0, "{stats:?}");
        assert_eq!(stats.headers_micros_total, 0, "{stats:?}");
        // Те же поля приходят в JSON метрик через grpc_pools.
        let live = crate::extra::Live::new();
        let json: serde_json::Value =
            serde_json::from_str(&crate::metrics::snapshot_json(&live, &config)).unwrap();
        let pools = json["grpc_pools"].as_array().unwrap();
        assert_eq!(pools.len(), 1, "{json}");
        for (field, expected) in [
            ("attempts_total", stats.attempts_total),
            ("retries_total", stats.retries_total),
            ("send_timeouts", stats.send_timeouts),
            ("send_failures", stats.send_failures),
            ("responses_total", stats.responses_total),
            ("connect_count", stats.connect_count),
            ("headers_count", stats.headers_count),
        ] {
            assert_eq!(pools[0][field].as_u64(), Some(expected), "{field}: {json}");
        }
        running.stop().await;
        held.stop().await;
    }

    #[tokio::test]
    async fn phase_counters_record_stream_error_as_send_failure() {
        let mock = h2_peer(Job::ReadReset).await;
        let (running, grpc, _config) = Running::boot_watched(&conf(
            "127.0.0.1:0",
            "",
            &format!("grpc_pass grpc://{};", mock.addr),
        ))
        .await;
        let response = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
        assert!(
            response.contains("502") || response.contains("504"),
            "{response}"
        );
        let stats = grpc.pool_snapshot();
        assert_eq!(stats.attempts_total, 1, "{stats:?}");
        assert_eq!(stats.retries_total, 0, "{stats:?}");
        assert_eq!(stats.connect_count, 1, "{stats:?}");
        assert_eq!(stats.connect_failures, 0, "{stats:?}");
        assert_eq!(stats.send_failures, 1, "{stats:?}");
        assert_eq!(stats.send_timeouts, 0, "{stats:?}");
        assert_eq!(stats.responses_total, 0, "{stats:?}");
        assert_eq!(stats.headers_count, 0, "{stats:?}");
        assert_eq!(stats.headers_micros_total, 0, "{stats:?}");
        running.stop().await;
        mock.stop().await;
    }

    fn grpc_from_conf(text: &str) -> Grpc {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nginx.conf");
        std::fs::write(&path, text).unwrap();
        let config = crate::config::load(&path).unwrap();
        config.sites[0].locations[0].grpc.clone().unwrap()
    }

    async fn ask_forward(
        grpc: Grpc,
        max_body: u64,
        request: &str,
    ) -> (String, Vec<crate::trace::SpanData>) {
        let (root, captured) =
            crate::trace::build_test_root("http.request", 1, None, true, 1_000, 64);
        ask_forward_with_root(grpc, max_body, request, root, captured).await
    }

    async fn ask_forward_with_root(
        grpc: Grpc,
        max_body: u64,
        request: &str,
        root: crate::trace::Span,
        captured: crate::trace::Capture,
    ) -> (String, Vec<crate::trace::SpanData>) {
        let root_ctx = root.context();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, peer) = listener.accept().await.unwrap();
            let io = hyper_util::rt::TokioIo::new(socket);
            let service = hyper::service::service_fn(move |request: Request<Incoming>| {
                let grpc = grpc.clone();
                let ctx = root_ctx.clone();
                async move {
                    let response = crate::trace::in_context(ctx, async move {
                        crate::grpc::forward(
                            request,
                            &grpc,
                            Ctx {
                                peer,
                                max_body,
                                http2: false,
                            },
                        )
                        .await
                    })
                    .await;
                    Ok::<_, std::convert::Infallible>(response)
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(io, service)
                .await;
        });
        let mut socket = TcpStream::connect(addr).await.unwrap();
        socket.write_all(request.as_bytes()).await.unwrap();
        let buf = timeout(
            Duration::from_secs(20),
            crate::http::read_response(&mut socket),
        )
        .await
        .unwrap_or_else(|_| Ok(Vec::new()))
        .unwrap_or_default();
        let response = String::from_utf8_lossy(&buf).into_owned();
        drop(socket);
        let _ = timeout(Duration::from_secs(5), server).await;
        root.finish();
        let mut spans = Vec::new();
        for batch in captured.lock().unwrap().iter() {
            spans.extend(batch.spans.iter().cloned());
        }
        spans.sort_by_key(|span| (span.start_unix_nanos, span.span_id));
        (response, spans)
    }

    fn named<'a>(
        spans: &'a [crate::trace::SpanData],
        name: &str,
    ) -> Vec<&'a crate::trace::SpanData> {
        spans.iter().filter(|span| span.name == name).collect()
    }

    fn attr_i64(span: &crate::trace::SpanData, key: &str) -> Option<i64> {
        span.attributes
            .iter()
            .find(|attribute| attribute.key == key)
            .and_then(|attribute| match attribute.value {
                crate::trace::AttributeValue::Int(value) => Some(value),
                _ => None,
            })
    }

    fn attr_bool(span: &crate::trace::SpanData, key: &str) -> Option<bool> {
        span.attributes
            .iter()
            .find(|attribute| attribute.key == key)
            .and_then(|attribute| match attribute.value {
                crate::trace::AttributeValue::Bool(value) => Some(value),
                _ => None,
            })
    }

    fn attr_str<'a>(span: &'a crate::trace::SpanData, key: &str) -> Option<&'a str> {
        span.attributes
            .iter()
            .find(|attribute| attribute.key == key)
            .and_then(|attribute| match &attribute.value {
                crate::trace::AttributeValue::Str(value) => Some(value.as_str()),
                _ => None,
            })
    }

    #[tokio::test]
    async fn trace_grpc_attempt_and_phase_children() {
        let mock = h2_peer(Job::Reply(Bytes::from_static(b"pong-body"))).await;
        let grpc = grpc_from_conf(&conf(
            "127.0.0.1:0",
            "",
            &format!("grpc_pass grpc://{};", mock.addr),
        ));
        let (response, spans) = ask_forward(grpc, 1_048_576, &post("/demo.Svc/Call", "ping")).await;
        assert!(
            response.contains("200") && response.contains("pong-body"),
            "{response}"
        );
        let root = named(&spans, "http.request");
        assert_eq!(root.len(), 1, "{spans:?}");
        let root_id = root[0].span_id;
        let attempts = named(&spans, "upstream.grpc.attempt");
        assert_eq!(attempts.len(), 1, "{spans:?}");
        let attempt = attempts[0];
        assert_eq!(attempt.kind, crate::trace::SpanKind::Client);
        assert_eq!(attempt.parent_span_id, Some(root_id));
        assert_eq!(attr_i64(attempt, "attempt"), Some(1));
        assert_eq!(attr_i64(attempt, "upstream.addrs_count"), Some(1));
        assert_eq!(attr_i64(attempt, "upstream.peer.index"), Some(0));
        assert_eq!(attr_bool(attempt, "reused_connection"), Some(false));
        assert_eq!(attr_i64(attempt, "pool_generation"), Some(1));
        assert_eq!(attempt.outcome, "complete");
        assert_eq!(attr_i64(attempt, "grpc.status"), Some(0));
        assert_eq!(attr_str(attempt, "error.kind"), None);
        assert_eq!(attr_bool(attempt, "error"), None);

        let connect = named(&spans, "grpc.connect");
        let send_headers = named(&spans, "grpc.send_headers");
        let response_headers = named(&spans, "grpc.response_headers");
        let response_body = named(&spans, "grpc.response_body");
        assert_eq!(connect.len(), 1, "{spans:?}");
        assert_eq!(send_headers.len(), 1, "{spans:?}");
        assert_eq!(response_headers.len(), 1, "{spans:?}");
        assert_eq!(response_body.len(), 1, "{spans:?}");
        assert!(named(&spans, "tls.handshake").is_empty(), "{spans:?}");
        for child in [
            connect[0],
            send_headers[0],
            response_headers[0],
            response_body[0],
        ] {
            assert_eq!(child.parent_span_id, Some(attempt.span_id));
        }
        assert_eq!(connect[0].outcome, "complete");
        assert_eq!(attr_bool(connect[0], "reused_connection"), Some(false));
        assert_eq!(send_headers[0].outcome, "complete");
        assert_eq!(response_headers[0].outcome, "complete");
        assert_eq!(response_body[0].outcome, "complete");
        assert_eq!(attr_i64(response_body[0], "grpc.status"), Some(0));
        assert!(attempt.start_unix_nanos <= connect[0].start_unix_nanos);
        assert!(connect[0].end_unix_nanos <= send_headers[0].start_unix_nanos);
        assert!(send_headers[0].end_unix_nanos <= response_headers[0].start_unix_nanos);
        assert!(response_headers[0].end_unix_nanos <= response_body[0].start_unix_nanos);
        assert!(response_body[0].end_unix_nanos <= attempt.end_unix_nanos);
        let mock_addr = mock.addr.to_string();
        for attribute in &attempt.attributes {
            if let crate::trace::AttributeValue::Str(value) = &attribute.value {
                assert!(!value.contains(&mock_addr), "{attribute:?}");
                assert!(!value.contains("pong-body"), "{attribute:?}");
                assert!(!value.contains("authorization"), "{attribute:?}");
            }
        }
        let trace_hex: String = attempt
            .trace_id
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let span_hex: String = attempt
            .span_id
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let expected_traceparent = format!(
            "traceparent: 00-{trace_hex}-{span_hex}-{:02x}",
            attempt.trace_flags
        );
        assert!(
            seen(&mock).contains(&expected_traceparent),
            "{}",
            seen(&mock)
        );
        mock.stop().await;
    }

    #[tokio::test]
    async fn trace_grpc_injects_tracestate_and_baggage_only_when_recording() {
        let mock = h2_peer(Job::Reply(Bytes::from_static(b"pong-body"))).await;
        let grpc = grpc_from_conf(&conf(
            "127.0.0.1:0",
            "",
            &format!("grpc_pass grpc://{};", mock.addr),
        ));
        // Recording root с входящим состоянием: заголовки уходят апстриму.
        let state = crate::trace::RemoteState::new(
            Some("rojo=1, congo=2"),
            Some("userId=alice%20smith;prop=1"),
        );
        let (root, captured) =
            crate::trace::build_test_root_remote("http.request", 1, None, state, true, 1_000, 64);
        let context = root.context();
        assert_eq!(context.tracestate.as_deref(), Some("rojo=1,congo=2"));
        let (response, spans) = ask_forward_with_root(
            grpc,
            1_048_576,
            &post("/demo.Svc/Call", "ping"),
            root,
            captured,
        )
        .await;
        assert!(
            response.contains("200") && response.contains("pong-body"),
            "{response}"
        );
        let attempt = named(&spans, "upstream.grpc.attempt")[0];
        let trace_hex: String = attempt
            .trace_id
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let span_hex: String = attempt
            .span_id
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let seen_text = seen(&mock);
        assert!(
            seen_text.contains(&format!(
                "traceparent: 00-{trace_hex}-{span_hex}-{:02x}",
                attempt.trace_flags
            )),
            "{seen_text}"
        );
        assert!(
            seen_text.contains("tracestate: rojo=1,congo=2"),
            "{seen_text}"
        );
        assert!(
            seen_text.contains("baggage: userId=alice%20smith;prop=1"),
            "{seen_text}"
        );
        assert_eq!(seen_text.matches("tracestate:").count(), 1, "{seen_text}");
        assert_eq!(seen_text.matches("baggage:").count(), 1, "{seen_text}");
        mock.stop().await;

        // Нерегистрирующий root (tail=off, head не sampled) с тем же состоянием:
        // исходящие заголовки не получают ни traceparent, ни state.
        let mock = h2_peer(Job::Reply(Bytes::from_static(b"pong-body"))).await;
        let grpc = grpc_from_conf(&conf(
            "127.0.0.1:0",
            "",
            &format!("grpc_pass grpc://{};", mock.addr),
        ));
        let state = crate::trace::RemoteState::new(Some("rojo=1"), Some("userId=alice%20smith"));
        let (root, captured) = crate::trace::build_test_root_full(
            "http.request",
            1,
            None,
            state,
            false,
            0,
            64,
            crate::trace::TraceTail::Off,
        );
        assert!(!root.is_recording());
        let (response, spans) = ask_forward_with_root(
            grpc,
            1_048_576,
            &post("/demo.Svc/Call", "ping"),
            root,
            captured,
        )
        .await;
        assert!(
            response.contains("200") && response.contains("pong-body"),
            "{response}"
        );
        let seen_text = seen(&mock).to_ascii_lowercase();
        assert!(!seen_text.contains("traceparent:"), "{seen_text}");
        assert!(!seen_text.contains("tracestate:"), "{seen_text}");
        assert!(!seen_text.contains("baggage:"), "{seen_text}");
        assert!(
            named(&spans, "upstream.grpc.attempt").is_empty(),
            "{spans:?}"
        );
        mock.stop().await;
    }

    #[tokio::test]
    async fn trace_grpc_reused_connection_has_no_connect_child() {
        let mock = h2_peer(Job::Reply(Bytes::from_static(b"pooled-body"))).await;
        let grpc = grpc_from_conf(&conf(
            "127.0.0.1:0",
            "",
            &format!("grpc_pass grpc://{};", mock.addr),
        ));
        let (first_response, first_spans) =
            ask_forward(grpc.clone(), 1_048_576, &post("/demo.Svc/Call", "ping")).await;
        assert!(first_response.contains("200"), "{first_response}");
        let (second_response, second_spans) =
            ask_forward(grpc, 1_048_576, &post("/demo.Svc/Call", "ping")).await;
        assert!(second_response.contains("200"), "{second_response}");

        let first = named(&first_spans, "upstream.grpc.attempt");
        assert_eq!(first.len(), 1);
        assert_eq!(attr_bool(first[0], "reused_connection"), Some(false));
        assert_eq!(attr_i64(first[0], "pool_generation"), Some(1));
        assert_eq!(named(&first_spans, "grpc.connect").len(), 1);
        let second = named(&second_spans, "upstream.grpc.attempt");
        assert_eq!(second.len(), 1);
        assert_eq!(attr_bool(second[0], "reused_connection"), Some(true));
        assert_eq!(attr_i64(second[0], "pool_generation"), Some(1));
        assert!(named(&second_spans, "grpc.connect").is_empty());
        assert_eq!(named(&second_spans, "grpc.send_headers").len(), 1);
        assert_eq!(named(&second_spans, "grpc.response_headers").len(), 1);
        assert_eq!(named(&second_spans, "grpc.response_body").len(), 1);
        assert_eq!(second[0].outcome, "complete");
        mock.stop().await;
    }

    #[tokio::test]
    async fn trace_grpc_connect_timeout_and_reset() {
        let quiet = stall().await;
        let mut grpc = grpc_from_conf(&conf(
            "127.0.0.1:0",
            "",
            &format!("grpc_pass grpc://{};", quiet.addr),
        ));
        grpc.connect_timeout = Duration::from_millis(150);
        let (response, spans) = ask_forward(
            grpc,
            1_048_576,
            "POST /demo.Svc/Call HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.contains("504"), "{response}");
        let attempts = named(&spans, "upstream.grpc.attempt");
        assert_eq!(attempts.len(), 1, "{spans:?}");
        assert_eq!(attempts[0].outcome, "timeout");
        assert_eq!(attr_str(attempts[0], "error.kind"), Some("connect_timeout"));
        assert_eq!(attr_bool(attempts[0], "error"), Some(true));
        let connect = named(&spans, "grpc.connect");
        assert_eq!(connect.len(), 1, "{spans:?}");
        assert_eq!(connect[0].outcome, "timeout");
        assert_eq!(attr_str(connect[0], "error.kind"), Some("connect_timeout"));
        assert!(named(&spans, "grpc.send_headers").is_empty());
        assert!(named(&spans, "grpc.response_headers").is_empty());
        assert!(named(&spans, "grpc.response_body").is_empty());
        assert!(named(&spans, "grpc.reset").is_empty());
        quiet.stop().await;

        let dropped = accept_drop().await;
        let grpc = grpc_from_conf(&conf(
            "127.0.0.1:0",
            "",
            &format!("grpc_pass grpc://{};", dropped.addr),
        ));
        let (response, spans) = ask_forward(
            grpc,
            1_048_576,
            "POST /demo.Svc/Call HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.contains("502"), "{response}");
        let attempts = named(&spans, "upstream.grpc.attempt");
        assert_eq!(attempts.len(), 1, "{spans:?}");
        assert_eq!(attempts[0].outcome, "error");
        assert_eq!(attr_str(attempts[0], "error.kind"), Some("connect_reset"));
        let connect = named(&spans, "grpc.connect");
        assert_eq!(connect.len(), 1, "{spans:?}");
        assert_eq!(connect[0].outcome, "error");
        assert_eq!(attr_str(connect[0], "error.kind"), Some("connect_reset"));
        assert!(named(&spans, "grpc.reset").is_empty());
        dropped.stop().await;
    }

    #[tokio::test]
    async fn trace_grpc_headers_timeout_and_reset() {
        let held = hold_headers().await;
        let mut grpc = grpc_from_conf(&conf(
            "127.0.0.1:0",
            "",
            &format!("grpc_pass grpc://{};", held.addr),
        ));
        grpc.read_timeout = Duration::from_millis(150);
        let (response, spans) = ask_forward(
            grpc,
            1_048_576,
            "POST /demo.Svc/Call HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.contains("504"), "{response}");
        let attempts = named(&spans, "upstream.grpc.attempt");
        assert_eq!(attempts.len(), 1, "{spans:?}");
        assert_eq!(attempts[0].outcome, "timeout");
        assert_eq!(attr_str(attempts[0], "error.kind"), Some("send_timeout"));
        let response_headers = named(&spans, "grpc.response_headers");
        assert_eq!(response_headers.len(), 1, "{spans:?}");
        assert_eq!(response_headers[0].outcome, "timeout");
        assert_eq!(
            attr_str(response_headers[0], "error.kind"),
            Some("send_timeout")
        );
        assert_eq!(named(&spans, "grpc.send_headers").len(), 1);
        assert_eq!(named(&spans, "grpc.send_headers")[0].outcome, "complete");
        assert!(named(&spans, "grpc.response_body").is_empty());
        assert!(named(&spans, "grpc.reset").is_empty());
        held.stop().await;

        let mock = h2_peer(Job::ReadReset).await;
        let grpc = grpc_from_conf(&conf(
            "127.0.0.1:0",
            "",
            &format!("grpc_pass grpc://{};", mock.addr),
        ));
        let (response, spans) = ask_forward(grpc, 1_048_576, &post("/demo.Svc/Call", "ping")).await;
        assert!(
            response.contains("502") || response.contains("504"),
            "{response}"
        );
        let attempts = named(&spans, "upstream.grpc.attempt");
        assert_eq!(attempts.len(), 1, "{spans:?}");
        assert_eq!(attempts[0].outcome, "error");
        assert_eq!(attr_str(attempts[0], "error.kind"), Some("reset"));
        let response_headers = named(&spans, "grpc.response_headers");
        assert_eq!(response_headers.len(), 1, "{spans:?}");
        assert_eq!(response_headers[0].outcome, "error");
        assert_eq!(attr_str(response_headers[0], "error.kind"), Some("reset"));
        let resets = named(&spans, "grpc.reset");
        assert_eq!(resets.len(), 1, "{spans:?}");
        assert_eq!(resets[0].parent_span_id, Some(attempts[0].span_id));
        assert_eq!(resets[0].outcome, "error");
        assert_eq!(attr_str(resets[0], "error.kind"), Some("reset"));
        assert_eq!(attr_str(resets[0], "phase"), Some("headers"));
        assert!(named(&spans, "grpc.response_body").is_empty());
        mock.stop().await;
    }

    #[tokio::test]
    async fn trace_grpc_body_completion_reset_and_timeout() {
        let mock = h2_peer(Job::SlowAndReset).await;
        let grpc = grpc_from_conf(&conf(
            "127.0.0.1:0",
            "",
            &format!("grpc_pass grpc://{};", mock.addr),
        ));
        let (response, spans) = ask_forward(grpc, 1_048_576, &post("/slow", "ping")).await;
        assert!(
            response.contains("part-one") && response.contains("part-two"),
            "{response}"
        );
        let attempts = named(&spans, "upstream.grpc.attempt");
        assert_eq!(attempts.len(), 1, "{spans:?}");
        assert_eq!(attempts[0].outcome, "complete");
        assert_eq!(attr_i64(attempts[0], "grpc.status"), Some(0));
        let bodies = named(&spans, "grpc.response_body");
        assert_eq!(bodies.len(), 1);
        assert_eq!(bodies[0].outcome, "complete");
        assert_eq!(attr_i64(bodies[0], "grpc.status"), Some(0));
        assert!(bodies[0].end_unix_nanos <= attempts[0].end_unix_nanos);
        assert!(attempts[0].duration_ms >= 250, "{:?}", attempts[0]);
        assert!(attempts[0].duration_ms >= bodies[0].duration_ms);
        mock.stop().await;

        let mock = h2_peer(Job::HeadersThenReset(Bytes::from_static(b"alpha"))).await;
        let grpc = grpc_from_conf(&conf(
            "127.0.0.1:0",
            "",
            &format!("grpc_pass grpc://{};", mock.addr),
        ));
        let (_response, spans) =
            ask_forward(grpc, 1_048_576, &post("/demo.Svc/Call", "ping")).await;
        let attempts = named(&spans, "upstream.grpc.attempt");
        assert_eq!(attempts.len(), 1, "{spans:?}");
        assert_eq!(attempts[0].outcome, "error");
        assert_eq!(attr_str(attempts[0], "error.kind"), Some("reset"));
        let bodies = named(&spans, "grpc.response_body");
        assert_eq!(bodies.len(), 1, "{spans:?}");
        assert_eq!(bodies[0].outcome, "error");
        assert_eq!(attr_str(bodies[0], "error.kind"), Some("reset"));
        let resets = named(&spans, "grpc.reset");
        assert_eq!(resets.len(), 1, "{spans:?}");
        assert_eq!(resets[0].parent_span_id, Some(attempts[0].span_id));
        assert_eq!(attr_str(resets[0], "phase"), Some("body"));
        assert_eq!(attr_str(resets[0], "error.kind"), Some("reset"));
        assert_eq!(attr_i64(attempts[0], "grpc.status"), None);
        mock.stop().await;

        let mock = h2_peer(Job::SlowAndReset).await;
        let mut grpc = grpc_from_conf(&conf(
            "127.0.0.1:0",
            "",
            &format!("grpc_pass grpc://{};", mock.addr),
        ));
        grpc.read_timeout = Duration::from_millis(100);
        let (_response, spans) = ask_forward(grpc, 1_048_576, &post("/slow", "ping")).await;
        let attempts = named(&spans, "upstream.grpc.attempt");
        assert_eq!(attempts.len(), 1, "{spans:?}");
        assert_eq!(attempts[0].outcome, "timeout");
        assert_eq!(attr_str(attempts[0], "error.kind"), Some("read_timeout"));
        let bodies = named(&spans, "grpc.response_body");
        assert_eq!(bodies.len(), 1, "{spans:?}");
        assert_eq!(bodies[0].outcome, "timeout");
        assert_eq!(attr_str(bodies[0], "error.kind"), Some("read_timeout"));
        assert!(named(&spans, "grpc.reset").is_empty());
        mock.stop().await;
    }

    #[tokio::test]
    async fn trace_grpc_retry_attempts_are_siblings_under_root() {
        let dropped = accept_drop().await;
        let live = h2_peer(Job::Reply(Bytes::from_static(b"after-connect-retry"))).await;
        let grpc = grpc_from_conf(&conf(
            "127.0.0.1:0",
            &format!(
                "grpc_next_upstream error timeout non_idempotent;\nupstream u {{ server {}; server {}; }}",
                dropped.addr, live.addr
            ),
            "grpc_pass grpc://u;",
        ));
        let (response, spans) = ask_forward(grpc, 1_048_576, &post("/demo.Svc/Call", "ping")).await;
        assert_eq!(
            response.matches("after-connect-retry").count(),
            1,
            "{response}"
        );
        let root = named(&spans, "http.request");
        assert_eq!(root.len(), 1);
        let root_id = root[0].span_id;
        let attempts = named(&spans, "upstream.grpc.attempt");
        assert_eq!(attempts.len(), 2, "{spans:?}");
        for attempt in &attempts {
            assert_eq!(attempt.parent_span_id, Some(root_id));
            assert_eq!(attr_i64(attempt, "upstream.addrs_count"), Some(2));
        }
        assert_eq!(attr_i64(attempts[0], "attempt"), Some(1));
        assert_eq!(attr_i64(attempts[0], "upstream.peer.index"), Some(0));
        assert_eq!(attempts[0].outcome, "error");
        assert_eq!(attr_str(attempts[0], "error.kind"), Some("connect_reset"));
        assert_eq!(attr_i64(attempts[1], "attempt"), Some(2));
        assert_eq!(attr_i64(attempts[1], "upstream.peer.index"), Some(1));
        assert_eq!(attempts[1].outcome, "complete");
        assert_eq!(attr_i64(attempts[1], "pool_generation"), Some(1));
        let connects = named(&spans, "grpc.connect");
        assert_eq!(connects.len(), 2, "{spans:?}");
        assert_eq!(connects[0].parent_span_id, Some(attempts[0].span_id));
        assert_eq!(connects[0].outcome, "error");
        assert_eq!(attr_str(connects[0], "error.kind"), Some("connect_reset"));
        assert_eq!(connects[1].parent_span_id, Some(attempts[1].span_id));
        assert_eq!(connects[1].outcome, "complete");
        dropped.stop().await;
        live.stop().await;
    }

    #[tokio::test]
    async fn trace_grpc_limit_is_aborted_without_error_kind() {
        let mock = h2_peer(Job::Reply(Bytes::from_static(b"nope"))).await;
        let grpc = grpc_from_conf(&conf(
            "127.0.0.1:0",
            "client_max_body_size 4;",
            &format!("grpc_pass grpc://{};", mock.addr),
        ));
        let (response, spans) = ask_forward(
            grpc,
            4,
            "POST /demo.Svc/Call HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n8\r\n12345678\r\n0\r\n\r\n",
        )
        .await;
        assert!(response.contains("413"), "{response}");
        let attempts = named(&spans, "upstream.grpc.attempt");
        assert_eq!(attempts.len(), 1, "{spans:?}");
        assert_eq!(attempts[0].outcome, "aborted");
        assert_eq!(attr_str(attempts[0], "error.kind"), None);
        assert_eq!(attr_bool(attempts[0], "error"), None);
        let response_headers = named(&spans, "grpc.response_headers");
        assert_eq!(response_headers.len(), 1, "{spans:?}");
        assert_eq!(response_headers[0].outcome, "aborted");
        assert_eq!(attr_str(response_headers[0], "error.kind"), None);
        assert!(named(&spans, "grpc.response_body").is_empty());
        assert!(named(&spans, "grpc.reset").is_empty());
        mock.stop().await;
    }

    #[tokio::test]
    async fn trace_grpc_tls_handshake_success_and_trust_error() {
        let dir = tempfile::tempdir().unwrap();
        let (ca_pem, cert_pem, key_pem) = issued("localhost");
        let ca_path = dir.path().join("ca.pem");
        std::fs::write(&ca_path, &ca_pem).unwrap();
        let (good, good_accepts) = tls_peer(cert_pem, key_pem, b"tls-body").await;
        let grpc = grpc_from_conf(&conf(
            "127.0.0.1:0",
            "grpc_connect_timeout 15s; grpc_read_timeout 15s; grpc_send_timeout 15s;",
            &format!(
                "grpc_pass grpcs://{};\ngrpc_ssl_trusted_certificate \"{}\";\ngrpc_ssl_server_name on;\ngrpc_ssl_name localhost;\ngrpc_ssl_protocols TLSv1.2 TLSv1.3;\ngrpc_ssl_verify on;",
                good,
                slash(&ca_path)
            ),
        ));
        let (response, spans) = ask_forward(grpc, 1_048_576, &post("/demo.Svc/Call", "ping")).await;
        assert!(
            response.contains("200") && response.contains("tls-body"),
            "{response}"
        );
        assert_eq!(good_accepts.load(Ordering::SeqCst), 1);
        let attempts = named(&spans, "upstream.grpc.attempt");
        assert_eq!(attempts.len(), 1, "{spans:?}");
        let attempt = attempts[0];
        assert_eq!(attempt.outcome, "complete");
        assert_eq!(attr_bool(attempt, "reused_connection"), Some(false));
        assert_eq!(attr_i64(attempt, "pool_generation"), Some(1));
        let connects = named(&spans, "grpc.connect");
        assert_eq!(connects.len(), 1, "{spans:?}");
        let connect = connects[0];
        assert_eq!(connect.parent_span_id, Some(attempt.span_id));
        assert_eq!(connect.outcome, "complete");
        let handshakes = named(&spans, "tls.handshake");
        assert_eq!(handshakes.len(), 1, "{spans:?}");
        let handshake = handshakes[0];
        assert_eq!(handshake.kind, crate::trace::SpanKind::Client);
        assert_eq!(handshake.parent_span_id, Some(connect.span_id));
        assert_eq!(handshake.outcome, "complete");
        assert_eq!(attr_str(handshake, "network"), Some("tcp"));
        assert_eq!(attr_bool(handshake, "tls"), Some(true));
        assert_eq!(attr_bool(handshake, "server_name"), Some(true));
        assert_eq!(attr_bool(handshake, "mtls"), Some(false));
        let version = attr_str(handshake, "version").unwrap_or("");
        assert!(matches!(version, "TLSv1.2" | "TLSv1.3"), "{spans:?}");
        assert_eq!(attr_str(handshake, "alpn"), Some("h2"));
        assert_eq!(attr_str(handshake, "error.kind"), None);
        assert!(handshake.start_unix_nanos >= connect.start_unix_nanos);
        assert!(handshake.end_unix_nanos <= connect.end_unix_nanos);
        let good_text = good.to_string();
        for attribute in &handshake.attributes {
            if let crate::trace::AttributeValue::Str(value) = &attribute.value {
                assert!(!value.contains("localhost"), "{attribute:?}");
                assert!(!value.contains(&good_text), "{attribute:?}");
                assert!(!value.contains("CERTIFICATE"), "{attribute:?}");
            }
        }

        let (_other_ca, bad_cert, bad_key) = issued("localhost");
        let (bad, _) = tls_peer(bad_cert, bad_key, b"other-body").await;
        let grpc = grpc_from_conf(&conf(
            "127.0.0.1:0",
            "",
            &format!(
                "grpc_pass grpcs://{};\ngrpc_ssl_trusted_certificate \"{}\";\ngrpc_ssl_server_name on;\ngrpc_ssl_name localhost;\ngrpc_ssl_protocols TLSv1.2;\ngrpc_ssl_verify on;",
                bad,
                slash(&ca_path)
            ),
        ));
        let (response, spans) = ask_forward(grpc, 1_048_576, &post("/demo.Svc/Call", "ping")).await;
        assert!(
            response.contains("502") || response.contains("504"),
            "{response}"
        );
        assert!(!response.contains("other-body"), "{response}");
        let attempts = named(&spans, "upstream.grpc.attempt");
        assert_eq!(attempts.len(), 1, "{spans:?}");
        assert_eq!(attempts[0].outcome, "error");
        assert_eq!(attr_str(attempts[0], "error.kind"), Some("connect_reset"));
        let connect = named(&spans, "grpc.connect");
        assert_eq!(connect.len(), 1, "{spans:?}");
        assert_eq!(connect[0].outcome, "error");
        assert_eq!(attr_str(connect[0], "error.kind"), Some("connect_reset"));
        let handshakes = named(&spans, "tls.handshake");
        assert_eq!(handshakes.len(), 1, "{spans:?}");
        let handshake = handshakes[0];
        assert_eq!(handshake.parent_span_id, Some(connect[0].span_id));
        assert_eq!(handshake.outcome, "error");
        assert_eq!(attr_str(handshake, "error.kind"), Some("tls"));
        assert_eq!(attr_bool(handshake, "error"), Some(true));
        assert_eq!(attr_str(handshake, "network"), Some("tcp"));
        assert_eq!(attr_bool(handshake, "tls"), Some(true));
        assert_eq!(attr_bool(handshake, "server_name"), Some(true));
        assert_eq!(attr_bool(handshake, "mtls"), Some(false));
        assert_eq!(attr_str(handshake, "version"), None);
        assert_eq!(attr_str(handshake, "alpn"), None);
    }

    #[tokio::test]
    async fn trace_grpc_tls_handshake_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let (ca_pem, _cert_pem, _key_pem) = issued("localhost");
        let ca_path = dir.path().join("ca.pem");
        std::fs::write(&ca_path, &ca_pem).unwrap();
        let quiet = stall().await;
        let mut grpc = grpc_from_conf(&conf(
            "127.0.0.1:0",
            "",
            &format!(
                "grpc_pass grpcs://{};\ngrpc_ssl_trusted_certificate \"{}\";\ngrpc_ssl_server_name on;\ngrpc_ssl_name localhost;\ngrpc_ssl_protocols TLSv1.2 TLSv1.3;\ngrpc_ssl_verify on;",
                quiet.addr,
                slash(&ca_path)
            ),
        ));
        grpc.connect_timeout = Duration::from_millis(150);
        let (response, spans) = ask_forward(
            grpc,
            1_048_576,
            "POST /demo.Svc/Call HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.contains("504"), "{response}");
        let attempts = named(&spans, "upstream.grpc.attempt");
        assert_eq!(attempts.len(), 1, "{spans:?}");
        assert_eq!(attempts[0].outcome, "timeout");
        assert_eq!(attr_str(attempts[0], "error.kind"), Some("connect_timeout"));
        let connect = named(&spans, "grpc.connect");
        assert_eq!(connect.len(), 1, "{spans:?}");
        assert_eq!(connect[0].outcome, "timeout");
        assert_eq!(attr_str(connect[0], "error.kind"), Some("connect_timeout"));
        let handshakes = named(&spans, "tls.handshake");
        assert_eq!(handshakes.len(), 1, "{spans:?}");
        let handshake = handshakes[0];
        assert_eq!(handshake.parent_span_id, Some(connect[0].span_id));
        assert_eq!(handshake.outcome, "timeout");
        assert_eq!(attr_str(handshake, "error.kind"), Some("timeout"));
        assert_eq!(attr_bool(handshake, "error"), Some(true));
        assert_eq!(attr_str(handshake, "version"), None);
        assert_eq!(attr_str(handshake, "alpn"), None);
        quiet.stop().await;
    }
}
