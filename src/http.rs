use std::collections::HashMap;
use std::future::Future;
use std::io::{self, ErrorKind, IoSlice};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::stream::Stream;
use futures_util::TryStreamExt;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Body, Frame, Incoming};
use hyper::server::conn::http1;
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper::{header, HeaderMap, Method, Request, Response, StatusCode, Uri, Version};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::task::JoinSet;
use tokio::time::{sleep_until, Sleep};
use tokio_util::io::ReaderStream;
use tokio_util::sync::CancellationToken;

use crate::access::{self, Satisfy, SlotGuard};
use crate::config::{
    AccessLogSink, AddHeader, Config, DisableSymlinks, FileBase, Files, GzipStatic, Http2,
    HttpCore, IfModifiedSince, Location, LocationKind, Reply, ServerTokens, Site, TryItem,
};
use crate::extra;
use crate::otel;
use crate::reply::{self, OutMeta, Ranges};
use crate::trace;
use crate::vars::{self, Effect, HttpVars, Op};

pub(crate) type RespBody = BoxBody<Bytes, io::Error>;

/// Как дошло соединение: TLS и один заголовок Alt-Svc, если на этом адресе открыт QUIC.
pub(crate) struct Transport {
    pub https: bool,
    pub alt_svc: Option<header::HeaderValue>,
    pub live: Arc<extra::Live>,
    /// Локальный адрес принятого соединения (для `$server_addr`/`$server_port`).
    pub local: SocketAddr,
}

tokio::task_local! {
    static H2_CHUNK: usize;
    static H3_TUNNEL: Mutex<Option<crate::apps::H3Connect>>;
}

const H2_PENDING_RESET_STREAMS: usize = 20;
const H2_LOCAL_ERROR_RESET_STREAMS: usize = 10;
const SMALL_FILE: u64 = 64 * 1024;
/// Порция потоковой отдачи готового файла вне HTTP/2: 64 КиБ, как и порог
/// `SMALL_FILE`. В HTTP/2 размер по-прежнему задаёт `http2_chunk_size` (H2_CHUNK).
const STREAM_FILE_CHUNK: usize = 64 * 1024;

static ROOTS: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<PathBuf, PathBuf>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

pub(crate) fn disable_nagle(socket: &tokio::net::TcpStream) {
    let _ = socket.set_nodelay(true);
}

pub async fn serve_connection<IO>(
    socket: IO,
    peer: SocketAddr,
    config: &Config,
    sites: &[Site],
    shutdown: CancellationToken,
    transport: Transport,
    tls_parent: Option<trace::TraceContext>,
) where
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let header_limit = config.max_header_bytes as usize;
    let max_body = config.max_body_bytes;
    let max_response_body = config.max_response_body_bytes;
    let read_timeout = config.read_timeout;
    let sites = sites.to_vec();
    let pace = Arc::new(Pace {
        epoch: AtomicU64::new(0),
        idle_ms: AtomicU64::new(75_000),
    });
    let requests = Arc::new(AtomicU32::new(0));
    let io = LimitedIo::new(
        socket,
        config.read_timeout,
        config.write_timeout,
        header_limit,
        Arc::clone(&pace),
        true,
    );
    let io = TokioIo::new(io);
    let board = config.challenges.clone();
    let acme_on = !config.acme.is_empty();
    let http_vars = Arc::clone(&config.http_vars);
    let https = transport.https;
    let alt_svc = transport.alt_svc;
    let live = transport.live;
    let local = transport.local;
    // H2-сервис hyper исполняет в собственной задаче, поэтому task-local
    // соединения не наследуется автоматически: фиксируем его здесь и
    // выставляем заново вокруг обработки каждого запроса.
    let connection_proxy = crate::server::proxy_protocol::current();
    let service = service_fn(move |request| {
        let sites = sites.clone();
        let board = board.clone();
        let pace = Arc::clone(&pace);
        let requests = Arc::clone(&requests);
        let http_vars = Arc::clone(&http_vars);
        let alt_svc = alt_svc.clone();
        let live = Arc::clone(&live);
        let connection_proxy = connection_proxy;
        let tls_parent = tls_parent.clone();
        async move {
            let n = requests.fetch_add(1, Ordering::Relaxed) + 1;
            let request_id = live.request();
            // Box: в debug-сборке состояние await-цепочки H1-запроса
            // (handle → route → auth_request) слишком велико для стека
            // рабочего потока; упаковка не меняет семантику (как в serve_h2).
            let work = Box::pin(handle(
                request,
                Call {
                    request_id,
                    peer,
                    sites: &sites,
                    challenges: &board,
                    acme_on,
                    max_body,
                    max_response_body,
                    read_timeout,
                    max_header: header_limit,
                    request_number: n,
                    pace: &pace,
                    https,
                    local,
                    http_vars: &http_vars,
                    max_field: 0,
                    h2_idle_ms: 0,
                    alt_svc,
                    live: &live,
                    tls_parent,
                },
            ));
            let response = match connection_proxy {
                Some(info) => crate::server::proxy_protocol::scope(info, work).await,
                None => work.await,
            };
            Ok::<_, std::convert::Infallible>(response)
        }
    });
    let mut builder = http1::Builder::new();
    builder.max_buf_size(header_limit.max(8 * 1024));
    let conn = builder.serve_connection(io, service).with_upgrades();
    tokio::pin!(conn);
    tokio::select! {
        () = shutdown.cancelled() => {}
        result = &mut conn => {
            if let Err(err) = result {
                tracing::debug!(%peer, %err, "соединение закрыто");
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn serve_h2<IO>(
    socket: IO,
    peer: SocketAddr,
    config: &Config,
    sites: &[Site],
    shutdown: CancellationToken,
    transport: Transport,
    http2: &Http2,
    tls_parent: Option<trace::TraceContext>,
) where
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let max_body = config.max_body_bytes;
    let max_response_body = config.max_response_body_bytes;
    let header_limit = config.max_header_bytes as usize;
    let read_timeout = config.read_timeout;
    let max_field = http2.max_field_size;
    let chunk = http2.chunk_size;
    let max_requests = http2.max_requests;
    let h2_idle_ms = u64::try_from(http2.idle_timeout.as_millis()).unwrap_or(180_000);
    let sites = sites.to_vec();
    let pace = Arc::new(Pace {
        epoch: AtomicU64::new(0),
        idle_ms: AtomicU64::new(h2_idle_ms),
    });
    let requests = Arc::new(AtomicU32::new(0));
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let io = LimitedIo::new(
        socket,
        http2.recv_timeout,
        config.write_timeout,
        config.max_header_bytes as usize,
        Arc::clone(&pace),
        false,
    );
    let io = TokioIo::new(io);
    let board = config.challenges.clone();
    let acme_on = !config.acme.is_empty();
    let http_vars = Arc::clone(&config.http_vars);
    let https = transport.https;
    let alt_svc = transport.alt_svc;
    let live = transport.live;
    let local = transport.local;
    let connection_proxy = crate::server::proxy_protocol::current();
    let service = service_fn(move |request| {
        let sites = sites.clone();
        let board = board.clone();
        let pace = Arc::clone(&pace);
        let requests = Arc::clone(&requests);
        let http_vars = Arc::clone(&http_vars);
        let stop_tx = stop_tx.clone();
        let alt_svc = alt_svc.clone();
        let live = Arc::clone(&live);
        let connection_proxy = connection_proxy;
        let tls_parent = tls_parent.clone();
        async move {
            let n = requests.fetch_add(1, Ordering::Relaxed) + 1;
            let request_id = live.request();
            // Box: в debug-сборке состояние await-цепочки H2-запроса
            // (handle → route → auth_request) слишком велико для стека
            // рабочего потока; упаковка не меняет семантику.
            let work = Box::pin(H2_CHUNK.scope(chunk, async move {
                handle(
                    request,
                    Call {
                        request_id,
                        peer,
                        sites: &sites,
                        challenges: &board,
                        acme_on,
                        max_body,
                        max_response_body,
                        read_timeout,
                        max_header: header_limit,
                        request_number: n,
                        pace: &pace,
                        https,
                        local,
                        http_vars: &http_vars,
                        max_field,
                        h2_idle_ms,
                        alt_svc,
                        live: &live,
                        tls_parent,
                    },
                )
                .await
            }));
            let response = match connection_proxy {
                Some(info) => crate::server::proxy_protocol::scope(info, work).await,
                None => work.await,
            };
            if n >= max_requests {
                let _ = stop_tx.send(true);
            }
            Ok::<_, std::convert::Infallible>(response)
        }
    });
    let mut builder = http2::Builder::new(TokioExecutor::new());
    builder
        .max_concurrent_streams(http2.max_concurrent_streams)
        .max_header_list_size(http2.max_header_size)
        .max_pending_accept_reset_streams(H2_PENDING_RESET_STREAMS)
        .max_local_error_reset_streams(Some(H2_LOCAL_ERROR_RESET_STREAMS))
        .timer(TokioTimer::new())
        .keep_alive_interval(http2.idle_timeout)
        .keep_alive_timeout(http2.recv_timeout);
    let conn = builder.serve_connection(io, service);
    tokio::pin!(conn);
    tokio::select! {
        () = shutdown.cancelled() => {
            conn.as_mut().graceful_shutdown();
            let _ = (&mut conn).await;
        }
        result = &mut conn => {
            if let Err(err) = result {
                tracing::debug!(%peer, %err, "соединение закрыто");
            }
        }
        changed = stop_rx.changed() => {
            if changed.is_ok() {
                conn.as_mut().graceful_shutdown();
                let _ = (&mut conn).await;
            }
        }
    }
}

/// Обрыв чтения тела HTTP/3 до маршрутизации. Апстрим при этом не открывается.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum H3BodyFail {
    Limit,
    Timeout,
    Closed,
}

/// Собрать тело из уже полученных чанков. `Ok(None)` — конец потока.
#[allow(dead_code)] // вызывается только из тестов
fn absorb_h3_body(
    chunks: &[Result<Option<&[u8]>, ()>],
    declared: Option<u64>,
    max: u64,
) -> Result<Vec<u8>, H3BodyFail> {
    if matches!(declared, Some(declared) if declared > max) {
        return Err(H3BodyFail::Limit);
    }
    let mut body = Vec::new();
    for chunk in chunks {
        match chunk {
            Err(()) => return Err(H3BodyFail::Closed),
            Ok(None) => {
                if matches!(declared, Some(declared) if declared != body.len() as u64) {
                    return Err(H3BodyFail::Closed);
                }
                return Ok(body);
            }
            Ok(Some(chunk)) => {
                if chunk.is_empty() {
                    continue;
                }
                let next = (body.len() as u64).saturating_add(chunk.len() as u64);
                if next > max {
                    return Err(H3BodyFail::Limit);
                }
                body.extend_from_slice(chunk);
            }
        }
    }
    Err(H3BodyFail::Closed)
}

/// Дочитать тело HTTP/3. Лимит и таймаут срабатывают на очередном чанке, не после полного чтения.
async fn read_h3_request_body<F, Fut>(
    mut recv: F,
    declared: Option<u64>,
    max: u64,
    read_timeout: Duration,
) -> Result<Bytes, H3BodyFail>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<Option<Bytes>, ()>>,
{
    if matches!(declared, Some(declared) if declared > max) {
        return Err(H3BodyFail::Limit);
    }
    let mut body = Vec::new();
    loop {
        let chunk = match tokio::time::timeout(read_timeout, recv()).await {
            Err(_) => return Err(H3BodyFail::Timeout),
            Ok(Err(())) => return Err(H3BodyFail::Closed),
            Ok(Ok(None)) => break,
            Ok(Ok(Some(chunk))) => chunk,
        };
        if chunk.is_empty() {
            continue;
        }
        let next = (body.len() as u64).saturating_add(chunk.len() as u64);
        if next > max {
            return Err(H3BodyFail::Limit);
        }
        body.extend_from_slice(&chunk);
    }
    if matches!(declared, Some(declared) if declared != body.len() as u64) {
        return Err(H3BodyFail::Closed);
    }
    Ok(Bytes::from(body))
}

/// Одно соединение QUIC: файлы того же сайта и того же корня, затем `reply::polish`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_h3(
    connection: quinn::Connection,
    peer: SocketAddr,
    config: &Config,
    sites: &[Site],
    shutdown: CancellationToken,
    live: Arc<extra::Live>,
    local: SocketAddr,
    tls_parent: Option<trace::TraceContext>,
) {
    let mut h3 = match h3::server::Connection::new(h3_quinn::Connection::new(connection)).await {
        Ok(conn) => conn,
        Err(err) => {
            tracing::debug!(%peer, ?err, "http3");
            return;
        }
    };
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            () = shutdown.cancelled() => break,
            next = h3.accept() => {
                match next {
                    Ok(Some(resolver)) => {
                        let config = config.clone();
                        let sites = sites.to_vec();
                        let live = Arc::clone(&live);
                        let tls_parent = tls_parent.clone();
                        tasks.spawn(async move {
                            let Ok((request, stream)) = resolver.resolve_request().await else {
                                return;
                            };
                            let connect = request.method() == Method::CONNECT;
                            let declared = match content_length(request.headers()) {
                                Err(()) => {
                                    let _ = write_h3(
                                        stream,
                                        h3_error_response(StatusCode::BAD_REQUEST),
                                    )
                                    .await;
                                    return;
                                }
                                Ok(declared) => declared,
                            };
                            // Поток живёт в слоте, чтобы recv был 'static: read_h3_request_body
                            // принимает FnMut() -> Fut без привязки Fut к заимствованию потока.
                            let slot = Arc::new(tokio::sync::Mutex::new(Some(stream)));
                            let reading = Arc::clone(&slot);
                            // CONNECT держит поток открытым: тело туннеля приходит после 200.
                            // Остальные запросы дочитывают тело до прокси; *_request_buffering off на HTTP/3 не стримит.
                            let body = if connect {
                                Bytes::new()
                            } else {
                                let read = read_h3_request_body(
                                    move || {
                                        let reading = Arc::clone(&reading);
                                        async move {
                                            let mut guard = reading.lock().await;
                                            let Some(stream) = guard.as_mut() else {
                                                return Err(());
                                            };
                                            match stream.recv_data().await {
                                                Ok(None) => Ok(None),
                                                Ok(Some(mut data)) => {
                                                    let len = bytes::Buf::remaining(&data);
                                                    Ok(Some(bytes::Buf::copy_to_bytes(
                                                        &mut data, len,
                                                    )))
                                                }
                                                Err(_) => Err(()),
                                            }
                                        }
                                    },
                                    declared,
                                    config.max_body_bytes,
                                    config.read_timeout,
                                );
                                match read.await {
                                    Ok(body) => body,
                                    Err(fail) => {
                                        let status = match fail {
                                            H3BodyFail::Limit => StatusCode::PAYLOAD_TOO_LARGE,
                                            H3BodyFail::Timeout => StatusCode::REQUEST_TIMEOUT,
                                            H3BodyFail::Closed => StatusCode::BAD_REQUEST,
                                        };
                                        let Some(stream) = slot.lock().await.take() else {
                                            return;
                                        };
                                        if write_h3(stream, h3_error_response(status)).await.is_err()
                                        {
                                            return;
                                        }
                                        return;
                                    }
                                }
                            };
                            let Some(stream) = slot.lock().await.take() else {
                                return;
                            };
                            H3_TUNNEL
                                .scope(Mutex::new(None), async move {
                                    let response = answer_h3(
                                        request,
                                        body,
                                        peer,
                                        &config,
                                        &sites,
                                        &live,
                                        local,
                                        tls_parent,
                                    )
                                    .await;
                                    let tunnel = H3_TUNNEL.with(|slot| {
                                        slot.lock().unwrap_or_else(|err| err.into_inner()).take()
                                    });
                                    if let Some(tunnel) = tunnel {
                                        let _ = write_h3_connect(stream, response, tunnel).await;
                                    } else {
                                        let _ = write_h3(stream, response).await;
                                    }
                                })
                                .await;
                        });
                    }
                    Ok(None) => break,
                    Err(err) => {
                        tracing::debug!(%peer, ?err, "http3");
                        break;
                    }
                }
            }
            Some(joined) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(err) = joined {
                    if !err.is_cancelled() {
                        tracing::debug!(%peer, ?err, "http3");
                    }
                }
            }
        }
    }
    tasks.abort_all();
}

#[allow(clippy::too_many_arguments)]
async fn answer_h3(
    request: Request<()>,
    body: Bytes,
    peer: SocketAddr,
    config: &Config,
    sites: &[Site],
    live: &extra::Live,
    local: SocketAddr,
    tls_parent: Option<trace::TraceContext>,
) -> Response<AccessBody> {
    let request_id = live.request();
    let root = start_http_root(
        &request,
        request_id,
        peer,
        true,
        protocol_version(Version::HTTP_3),
        tls_parent,
    );
    let context = root.context();
    let error_log = reply_for(request.headers(), sites, request.uri().path()).error_log;
    let (response, mut fields) = trace::in_context(
        context,
        crate::config::with_request_error_log(
            error_log,
            Box::pin(answer_h3_inner(
                request, body, request_id, peer, local, config, sites, live,
            )),
        ),
    )
    .await;
    fields.trace_root = Some(root);
    access_body(response, fields, AccessMode::H3)
}

#[allow(clippy::too_many_arguments)]
async fn answer_h3_inner(
    mut request: Request<()>,
    body: Bytes,
    request_id: u64,
    peer: SocketAddr,
    local: SocketAddr,
    config: &Config,
    sites: &[Site],
    live: &extra::Live,
) -> (Response<RespBody>, AccessFields) {
    let acme_on = !config.acme.is_empty();
    let started = Instant::now();
    let method = request.method().clone();
    let version = Version::HTTP_3;
    let path = request.uri().path().to_string();
    let target = request
        .uri()
        .path_and_query()
        .map(|value| value.as_str().to_string())
        .unwrap_or_else(|| path.clone());
    let header_core = select_site(sites, host_name(request.headers()).as_deref())
        .map(|site| site.reply.core.clone())
        .unwrap_or_default();
    let invalid_headers = sanitize_headers(request.headers_mut(), &header_core);
    let headers = request.headers().clone();
    let ask = Ask {
        method: method.clone(),
        uri: request.uri().clone(),
        headers: headers.clone(),
    };
    let mut limits = trace::start_child("http.limits", trace::SpanKind::Internal);
    if limits.is_recording() {
        limits.set_i64(
            "limit.max_body",
            i64::try_from(config.max_body_bytes).unwrap_or(i64::MAX),
        );
    }
    let limited = check_limits(&headers, config.max_body_bytes).err();
    if let Some(status) = limited {
        if limits.is_recording() {
            limits.set_i64("http.response.status_code", i64::from(status.as_u16()));
        }
        limits.record_error("limit");
    }
    limits.finish();
    let routed = if invalid_headers {
        Routed {
            response: text_response(StatusCode::BAD_REQUEST),
            reply: reply_for(&headers, sites, &path),
            proxied: false,
            auth_vars: HashMap::new(),
            otel: None,
        }
    } else {
        match limited {
            Some(status) => Routed {
                response: text_response(status),
                reply: reply_for(&headers, sites, &path),
                proxied: false,
                auth_vars: HashMap::new(),
                otel: None,
            },
            None => match acme_challenge_lookup(&config.challenges, &method, &path) {
                Some(body) => Routed {
                    response: challenge_response(&method, body),
                    reply: reply_for(&headers, sites, &path),
                    proxied: false,
                    auth_vars: HashMap::new(),
                    otel: None,
                },
                None if acme_on && path.starts_with("/.well-known/acme-challenge/") => Routed {
                    response: text_response(StatusCode::NOT_FOUND),
                    reply: reply_for(&headers, sites, &path),
                    proxied: false,
                    auth_vars: HashMap::new(),
                    otel: None,
                },
                None => {
                    let mut carried = None;
                    // Box: в debug-сборке future маршрута с auth_request не
                    // помещается в стек опроса вместе с answer_h3_inner.
                    Box::pin(route(
                        &ask,
                        &mut carried,
                        Scope {
                            peer,
                            local,
                            request_id,
                            version,
                            sites,
                            max_body: config.max_body_bytes,
                            max_response_body: config.max_response_body_bytes,
                            max_header: config.max_header_bytes as usize,
                            read_timeout: config.read_timeout,
                            https: true,
                            http_vars: &config.http_vars,
                            files_only: true,
                            h3_body: body,
                            live,
                        },
                    ))
                    .await
                }
            },
        }
    };
    let reply = routed.reply;
    let cache_status = routed
        .response
        .extensions()
        .get::<crate::proxy::CacheStatus>()
        .copied();
    let mut response = reply::polish(
        routed.response,
        &OutMeta {
            method: &method,
            version,
            headers: &headers,
            proxied: routed.proxied,
        },
        &reply,
        config.max_response_body_bytes,
    )
    .await;
    finalize_core_response(&mut response, &reply, &headers, true, local, sites);
    response = prepare_h1_trailers(response, &reply, &method, Version::HTTP_3).await;
    let status = response.status().as_u16();
    let static_stream = take_static_stream(&mut response);
    live.response(status);
    let access_logs = reply.access_logs.clone();
    let otel_log_used = access_logs.iter().any(|sink| {
        sink.format.template.mentions_prefix("otel_")
            || sink
                .condition
                .as_ref()
                .is_some_and(|condition| condition.mentions_prefix("otel_"))
    });
    let log = (!access_logs.is_empty()).then(|| {
        build_log_snapshot(LogContext {
            request_id,
            peer,
            local,
            https: true,
            method: &method,
            version,
            target: &target,
            path: &path,
            headers: &headers,
            sent_headers: response.headers(),
            sites,
            http_vars: &config.http_vars,
            cache_status,
            auth_vars: &routed.auth_vars,
            otel: routed.otel.as_ref(),
            otel_log_used,
        })
    });
    let span = note_span(
        Noted {
            sites,
            http_vars: &config.http_vars,
            headers: &headers,
            peer,
            local,
            request_id,
            version,
            https: true,
            method: &method,
            path: &path,
            status,
            sent_headers: response.headers(),
            started,
        },
        routed.otel.as_ref(),
    );
    // H3 тянет тело через write_h3 до EOF и только после успешного FIN
    // выставляет complete; ошибка тела, send_* или отмена задачи дают error/aborted.
    let fields = AccessFields {
        request_id,
        peer,
        method,
        path: AccessPath::new(path),
        status,
        started,
        span,
        trace_root: None,
        static_stream,
        access_logs,
        log,
    };
    (response, fields)
}

fn access_path(path: &str) -> &str {
    if path.starts_with(ACME_PATH_PREFIX) {
        ACME_PATH_PREFIX
    } else {
        path
    }
}

const ACME_PATH_PREFIX: &str = "/.well-known/acme-challenge/";

/// Итог передачи тела ответа для access-лога.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AccessOutcome {
    /// Транспорт получил конец тела: `Ready(None)`, trailers, `is_end_stream()`
    /// после кадра (H1/H2) или успешный FIN после EOF (H3).
    Complete,
    /// Тело выбросили до конца: клиент оборвал соединение/поток или запрос отменили.
    Aborted,
    /// Тело вернуло ошибку.
    Error,
}

impl AccessOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Aborted => "aborted",
            Self::Error => "error",
        }
    }
}

/// Чистая бухгалтерия тела: сколько data-байт отдано транспорту и чем всё кончилось.
#[derive(Debug, Default, PartialEq, Eq)]
struct AccessStats {
    bytes_sent: u64,
    outcome: Option<AccessOutcome>,
}

impl AccessStats {
    /// Учитывает только `Frame::data_ref`: trailers и пустые кадры байт не добавляют.
    fn add_frame(&mut self, frame: &Frame<Bytes>) {
        if let Some(data) = frame.data_ref() {
            self.bytes_sent = self.bytes_sent.saturating_add(data.len() as u64);
        }
    }

    /// Переводит статистику в итог ровно один раз; `false` — итог уже был.
    fn finish(&mut self, outcome: AccessOutcome) -> bool {
        if self.outcome.is_some() {
            return false;
        }
        self.outcome = Some(outcome);
        true
    }
}

/// Путь для access-лога без лишней копии: обычный путь уже принадлежит `handle`,
/// а ACME-токен схлопывается в статический префикс.
enum AccessPath {
    Owned(String),
    Acme,
}

impl AccessPath {
    fn new(path: String) -> Self {
        if path.starts_with(ACME_PATH_PREFIX) {
            Self::Acme
        } else {
            Self::Owned(path)
        }
    }

    fn as_str(&self) -> &str {
        match self {
            Self::Owned(path) => path,
            Self::Acme => ACME_PATH_PREFIX,
        }
    }
}

/// Входящий W3C-родитель. Заголовок не читается и не разбирается при
/// выключенной трассировке; несколько `traceparent` по W3C невалидны.
fn incoming_parent(headers: &HeaderMap) -> Option<trace::TraceContext> {
    if !trace::enabled() {
        return None;
    }
    parse_incoming_parent(headers)
}

fn parse_incoming_parent(headers: &HeaderMap) -> Option<trace::TraceContext> {
    let mut values = headers.get_all("traceparent").iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    let (trace_id, parent_span_id, flags) = trace::parse_traceparent(value)?;
    trace::TraceContext::from_remote(trace_id, parent_span_id, flags)
}

/// Собрать несколько одноимённых заголовков (списочное поле) через запятую,
/// не копируя больше `limit` байт. Не-ASCII/невалидный заголовок => `None`.
fn combined_text_header(headers: &HeaderMap, name: &str, limit: usize) -> Option<String> {
    let mut out = String::new();
    for value in headers.get_all(name) {
        if value.len() > limit {
            return None;
        }
        let text = value.to_str().ok()?;
        let extra = text.len() + usize::from(!out.is_empty());
        if out.len() + extra > limit {
            return None;
        }
        if !out.is_empty() {
            out.push(',');
        }
        out.push_str(text);
    }
    (!out.is_empty()).then_some(out)
}

/// Входящие W3C `tracestate`/`baggage`. Читаются только вместе с валидным
/// `traceparent` при включённой трассировке; заголовки ограничиваются по
/// длине до валидации/копирования. Невалидный заголовок игнорируется целиком.
fn incoming_state(headers: &HeaderMap) -> trace::RemoteState {
    const MAX_TRACESTATE_HEADER: usize = 512;
    const MAX_BAGGAGE_HEADER: usize = 4096;
    let tracestate = combined_text_header(headers, "tracestate", MAX_TRACESTATE_HEADER);
    let baggage = combined_text_header(headers, "baggage", MAX_BAGGAGE_HEADER);
    trace::RemoteState::new(tracestate.as_deref(), baggage.as_deref())
}

fn protocol_version(version: Version) -> &'static str {
    match version {
        Version::HTTP_09 => "0.9",
        Version::HTTP_10 => "1.0",
        Version::HTTP_11 => "1.1",
        Version::HTTP_2 => "2",
        Version::HTTP_3 => "3",
        _ => "unknown",
    }
}

/// Host из заголовка попадает в атрибут только в безопасном для имени хоста
/// виде; произвольные значения и порт туда не проходят.
fn safe_server_name(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b':'))
}

fn choose_http_parent(
    incoming: Option<trace::TraceContext>,
    tls_parent: Option<trace::TraceContext>,
) -> Option<trace::TraceContext> {
    if let Some(parent) = incoming {
        return Some(parent);
    }
    tls_parent.filter(|parent| parent.trace_id != [0; 16])
}

fn http_root_parent(
    headers: &HeaderMap,
    tls_parent: Option<trace::TraceContext>,
) -> (Option<trace::TraceContext>, trace::RemoteState) {
    if let Some(parent) = incoming_parent(headers) {
        // tracestate/baggage разбираем только при валидном traceparent и только
        // при включённой трассировке (incoming_parent уже проверил enabled()).
        return (Some(parent), incoming_state(headers));
    }
    (
        choose_http_parent(None, tls_parent),
        trace::RemoteState::default(),
    )
}

/// Root HTTP-запроса: создаётся до любого route/static/ACME-кода и живёт в
/// `AccessFields` до фактического завершения тела. При выключенной трассировке
/// возвращается no-op Span.
fn start_http_root<B>(
    request: &Request<B>,
    request_id: u64,
    peer: SocketAddr,
    https: bool,
    protocol: &'static str,
    tls_parent: Option<trace::TraceContext>,
) -> trace::Span {
    let (parent, remote) = http_root_parent(request.headers(), tls_parent);
    let mut root = trace::start_root_with_remote("http.request", request_id, parent, remote);
    if !root.is_recording() {
        return root;
    }
    root.set_str("http.request.method", request.method().as_str().to_string());
    root.set_str("url.path", access_path(request.uri().path()).to_string());
    root.set_str("url.scheme", if https { "https" } else { "http" });
    root.set_str("network.protocol.version", protocol);
    root.set_str("client.address", peer.ip().to_string());
    if let Some(host) = host_name(request.headers()) {
        if safe_server_name(&host) {
            root.set_str("server.address", host);
        }
    }
    root
}

/// `Span` не `Clone`, а `http::Extensions` требует `Clone + Send + Sync`.
/// Слот делит владение одного `static.stream` между `file_response` и
/// `AccessBody`; `take` забирает его ровно один раз.
#[derive(Clone)]
struct StaticStreamSlot(Arc<Mutex<Option<trace::Span>>>);

impl StaticStreamSlot {
    fn new(span: trace::Span) -> Self {
        Self(Arc::new(Mutex::new(Some(span))))
    }

    fn take(&self) -> Option<trace::Span> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }
}

fn take_static_stream(response: &mut Response<RespBody>) -> Option<trace::Span> {
    response
        .extensions_mut()
        .remove::<StaticStreamSlot>()
        .and_then(|slot| slot.take())
}

struct AccessFields {
    request_id: u64,
    peer: SocketAddr,
    method: Method,
    path: AccessPath,
    status: u16,
    started: Instant,
    /// Owned OTel snapshot, подготовленный на заголовках, если sampling=true.
    /// Фактическая длина тела/время завершения заполняются в `AccessBody::finish`.
    span: Option<otel::SpanRecord>,
    /// Корневой спан HTTP-запроса; завершается вместе с телом.
    trace_root: Option<trace::Span>,
    /// `static.stream`, если ответ отдаёт статический файл. Фактические байты
    /// и исход становятся известны только в `AccessBody::finish`.
    static_stream: Option<trace::Span>,
    /// nginx-style `access_log` приёмники выбранного location/server/http.
    access_logs: Vec<Arc<AccessLogSink>>,
    /// Снимок запроса для отрисовки формата; `Some` только если есть sink.
    log: Option<vars::LogSnapshot>,
}

/// Кто определяет конец тела. hyper (H1/H2) после последнего data-кадра может
/// выбросить тело, не дождавшись `Ready(None)`, а `write_h3` сам тянет кадры до
/// EOF и шлёт FIN, поэтому для H3 complete фиксируется только явно после FIN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AccessMode {
    Hyper,
    H3,
}

/// Обёртка тела, которая пишет access-лог после фактической передачи тела
/// транспорту: hyper для H1/H2 или `write_h3` для HTTP/3.
///
/// Это единственная дополнительная обёртка `BoxBody` на ответ: в `poll_frame`
/// только длина data-кадра и проверка конца потока, без аллокаций на кадр.
struct AccessBody {
    inner: RespBody,
    fields: Option<AccessFields>,
    stats: AccessStats,
    /// Ожидаемый объём тела: Content-Length или точный size_hint. По нему hyper
    /// заканчивает ответ, не обязательно дожидаясь Ready(None): h1 выбрасывает
    /// тело, как только записаны все обещанные байты.
    expected_len: Option<u64>,
    /// hyper может не опрашивать тело, которого нет (HEAD, 204/304, Content-Length: 0,
    /// `is_end_stream` уже на заголовках), и просто выбросить его после заголовков.
    /// Такой Drop — нормальное завершение, а не обрыв.
    drop_is_complete: bool,
    mode: AccessMode,
}

/// Общая для H1/H2/H3 сборка `AccessBody`: одни и те же счётчики, исходы и поля.
fn access_body(
    response: Response<RespBody>,
    fields: AccessFields,
    mode: AccessMode,
) -> Response<AccessBody> {
    let declared_len = content_length(response.headers()).ok().flatten();
    let expected_len = declared_len.or_else(|| response.body().size_hint().exact());
    let drop_is_complete = fields.method == Method::HEAD
        || (fields.method == Method::CONNECT && response.status().is_success())
        || response.status().is_informational()
        || matches!(
            response.status(),
            StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
        )
        || declared_len == Some(0)
        || response.body().is_end_stream();
    let (parts, body) = response.into_parts();
    let body = AccessBody {
        inner: body,
        fields: Some(fields),
        stats: AccessStats::default(),
        expected_len,
        drop_is_complete,
        mode,
    };
    Response::from_parts(parts, body)
}

/// H1/H2: `RespBody` — это `BoxBody`, поэтому AccessBody прячется в него.
fn access_logged(response: Response<RespBody>, fields: AccessFields) -> Response<RespBody> {
    let (parts, body) = access_body(response, fields, AccessMode::Hyper).into_parts();
    Response::from_parts(parts, body.boxed())
}

impl AccessBody {
    /// Все обещанные байты уже отданы hyper (h1 после этого тело не опрашивает).
    fn handed_all(&self) -> bool {
        self.expected_len == Some(self.stats.bytes_sent)
    }

    fn finish(&mut self, outcome: AccessOutcome) {
        if !self.stats.finish(outcome) {
            return;
        }
        let Some(mut fields) = self.fields.take() else {
            return;
        };
        let elapsed = fields.started.elapsed();
        let duration_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        crate::metrics::observe_http_response(fields.status, duration_ms);
        let (trace_id, span_id) = fields
            .trace_root
            .as_ref()
            .map(|root| root.context())
            .filter(|context| context.is_valid())
            .map(|context| (context.trace_id_hex(), context.span_id_hex()))
            .unwrap_or_default();
        tracing::info!(
            target: "access",
            request_id = fields.request_id,
            peer = %fields.peer,
            method = %fields.method,
            path = fields.path.as_str(),
            status = fields.status,
            bytes_sent = self.stats.bytes_sent,
            duration_ms,
            outcome = outcome.as_str(),
            trace_id = %trace_id,
            span_id = %span_id,
            "доступ"
        );
        if let Some(mut span) = fields.span.take() {
            span.set_int(
                "http.response_content_length",
                i64::try_from(self.stats.bytes_sent).unwrap_or(i64::MAX),
            );
            span.end_unix_nanos = otel::span::now_unix_nanos();
            otel::span::finish(span);
        }
        if let Some(mut stream) = fields.static_stream.take() {
            if stream.is_recording() {
                stream.set_i64(
                    "bytes_sent",
                    i64::try_from(self.stats.bytes_sent).unwrap_or(i64::MAX),
                );
            }
            stream.finish_with(outcome.as_str());
        }
        if let Some(mut root) = fields.trace_root.take() {
            if root.is_recording() {
                root.set_i64("http.response.status_code", i64::from(fields.status));
                root.set_i64(
                    "bytes_sent",
                    i64::try_from(self.stats.bytes_sent).unwrap_or(i64::MAX),
                );
            }
            root.finish_with(outcome.as_str());
        }
        // nginx-style access_log пишется по тому же итогу тела (complete /
        // aborted / error), что и внутреннее tracing-событие `access`.
        if let Some(log) = fields.log.take() {
            if !fields.access_logs.is_empty() {
                let header_bytes =
                    response_header_bytes(&log.parts.protocol, fields.status, &log.sent_headers);
                let access = vars::AccessValues {
                    status: fields.status,
                    request_time: elapsed,
                    body_bytes_sent: self.stats.bytes_sent,
                    bytes_sent: self.stats.bytes_sent.saturating_add(header_bytes),
                    sent_headers: log.sent_headers.clone(),
                };
                for sink in &fields.access_logs {
                    sink.write(&log, &access);
                }
            }
        }
    }
}

impl Body for AccessBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.stats.outcome.is_some() {
            return Pin::new(&mut this.inner).poll_frame(cx);
        }
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                // H3 фиксирует complete явно после успешного stream.finish().
                if this.mode == AccessMode::Hyper {
                    this.finish(AccessOutcome::Complete);
                }
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(error))) => {
                this.finish(AccessOutcome::Error);
                Poll::Ready(Some(Err(error)))
            }
            Poll::Ready(Some(Ok(frame))) => {
                this.stats.add_frame(&frame);
                // trailers завершают тело. После последнего data-кадра hyper
                // может не звать poll_frame до None, а по is_end_stream сразу
                // выбросить тело: фиксируем complete здесь.
                if this.mode == AccessMode::Hyper
                    && (frame.is_trailers() || this.inner.is_end_stream() || this.handed_all())
                {
                    this.finish(AccessOutcome::Complete);
                }
                Poll::Ready(Some(Ok(frame)))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for AccessBody {
    fn drop(&mut self) {
        if self.stats.outcome.is_some() {
            return;
        }
        let outcome = if self.mode == AccessMode::Hyper
            && (self.drop_is_complete || self.inner.is_end_stream() || self.handed_all())
        {
            AccessOutcome::Complete
        } else {
            AccessOutcome::Aborted
        };
        self.finish(outcome);
    }
}

struct Noted<'a> {
    sites: &'a [Site],
    http_vars: &'a HttpVars,
    headers: &'a HeaderMap,
    peer: SocketAddr,
    local: SocketAddr,
    request_id: u64,
    version: Version,
    https: bool,
    method: &'a Method,
    path: &'a str,
    status: u16,
    sent_headers: &'a HeaderMap,
    started: Instant,
}

fn location_name(kind: &LocationKind) -> String {
    match kind {
        LocationKind::Exact(path) | LocationKind::Prefix { path, .. } => path.clone(),
        LocationKind::Regex { compiled, .. } => compiled.as_str().to_string(),
    }
}

fn http_flavor(version: Version) -> &'static str {
    match version {
        Version::HTTP_09 => "0.9",
        Version::HTTP_10 => "1.0",
        Version::HTTP_11 => "1.1",
        Version::HTTP_2 => "2.0",
        Version::HTTP_3 => "3.0",
        _ => "unknown",
    }
}

/// Готовит owned OTel snapshot в лог-фазе по итоговому location. Только при
/// зафиксированном sampling=true; иначе ничего не выделяется.
fn note_span(
    note: Noted<'_>,
    state: Option<&otel::context::RequestState>,
) -> Option<otel::SpanRecord> {
    let Noted {
        sites,
        http_vars,
        headers,
        peer,
        local,
        request_id,
        version,
        https,
        method,
        path,
        status,
        sent_headers,
        started,
    } = note;
    let state = state?;
    if !state.sampled() {
        return None;
    }
    let logged = access_path(path);
    let host = host_name(headers);
    let site = select_site(sites, host.as_deref())?;
    let route_path = state.final_uri.as_deref().unwrap_or(path);
    let decoded = percent_decode(route_path).unwrap_or_default();
    let decoded = if site.reply.core.merge_slashes {
        collapse_slashes(&decoded)
    } else {
        decoded
    };
    let location = select_location(&site.locations, &decoded)?;
    let uri = route_path
        .parse::<Uri>()
        .unwrap_or_else(|_| Uri::from_static("/"));
    let ask = Ask {
        method: method.clone(),
        uri,
        headers: headers.clone(),
    };
    let mut req = request_state(
        &ask,
        peer,
        site,
        https,
        http_vars,
        host.as_deref(),
        &decoded,
        version,
        local,
        request_id,
    );
    let client = access::client_ip(peer.ip(), &location.access.real_ip, headers);
    req.set_remote(client.to_string());
    req.set_remote_port(access::client_port(peer, &location.access.real_ip).to_string());
    req.otel_restore(state.clone());
    req.set_extra(&location.extra);
    req.otel_ensure_context();
    let state = req.otel_state().clone();
    req.set_access(vars::AccessValues {
        status,
        request_time: started.elapsed(),
        body_bytes_sent: 0,
        bytes_sent: 0,
        sent_headers: sent_headers.clone(),
    });
    let location_name = location_name(&location.kind);
    let host_value = if req.server_name.is_empty() {
        host.clone().unwrap_or_default()
    } else {
        req.server_name.clone()
    };
    let peer_addr = peer.ip().to_string();
    let request_content_length = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok());
    let now = otel::span::now_unix_nanos();
    let elapsed_nanos = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    let meta = otel::span::SpanMeta {
        location_name: &location_name,
        method: method.as_str(),
        target_path: logged,
        scheme: if https { "https" } else { "http" },
        flavor: http_flavor(version),
        user_agent,
        request_content_length,
        status,
        host_name: &host_value,
        host_port: local.port(),
        peer_addr: &peer_addr,
        peer_port: peer.port(),
        start_unix_nanos: now.saturating_sub(elapsed_nanos),
        end_unix_nanos: now,
    };
    otel::span::build(&http_vars.otel, &state, &mut req, &meta)
}

async fn write_h3<S>(
    mut stream: h3::server::RequestStream<S, Bytes>,
    response: Response<AccessBody>,
) -> Result<(), ()>
where
    S: h3::quic::SendStream<Bytes>,
{
    let (out, mut body) = h3_parts(response);
    stream.send_response(out).await.map_err(|_| ())?;
    while let Some(next) = body.frame().await {
        let frame = next.map_err(|_| ())?;
        if frame.is_data() {
            let Ok(data) = frame.into_data() else {
                continue;
            };
            stream.send_data(data).await.map_err(|_| ())?;
        } else if frame.is_trailers() {
            let Ok(trailers) = frame.into_trailers() else {
                continue;
            };
            stream.send_trailers(trailers).await.map_err(|_| ())?;
        }
    }
    stream.finish().await.map_err(|_| ())?;
    // Только успешный FIN превращает H3-ответ в complete; ошибки send_*/finish
    // и отмена задачи приводят к Drop, который пишет aborted с отданными байтами.
    body.finish(AccessOutcome::Complete);
    Ok(())
}

async fn write_h3_connect<S>(
    stream: h3::server::RequestStream<S, Bytes>,
    response: Response<AccessBody>,
    tunnel: crate::apps::H3Connect,
) -> Result<(), ()>
where
    S: h3::quic::BidiStream<Bytes>,
{
    let (mut out, mut body) = h3_parts(response);
    // Успешный CONNECT не обещает пустое тело: байты туннеля идут после 200.
    if out.status().is_success() {
        out.headers_mut().remove(header::CONTENT_LENGTH);
        out.headers_mut().remove(header::TRANSFER_ENCODING);
    }
    let (mut send, mut recv) = stream.split();
    send.send_response(out).await.map_err(|_| ())?;
    let (mut upstream_read, mut upstream_write) = tunnel.upstream.into_split();
    let client_to_upstream = async {
        loop {
            let next = tokio::time::timeout(tunnel.send_timeout, recv.recv_data())
                .await
                .map_err(|_| ())?
                .map_err(|_| ())?;
            let Some(mut data) = next else {
                break;
            };
            while bytes::Buf::has_remaining(&data) {
                let len = bytes::Buf::remaining(&data);
                let chunk = bytes::Buf::copy_to_bytes(&mut data, len);
                tokio::time::timeout(tunnel.send_timeout, upstream_write.write_all(&chunk))
                    .await
                    .map_err(|_| ())?
                    .map_err(|_| ())?;
            }
        }
        let _ = tokio::time::timeout(tunnel.send_timeout, upstream_write.shutdown()).await;
        Ok::<(), ()>(())
    };
    let upstream_to_client = async {
        let mut buf = [0u8; 8192];
        loop {
            let n = tokio::time::timeout(tunnel.read_timeout, upstream_read.read(&mut buf))
                .await
                .map_err(|_| ())?
                .map_err(|_| ())?;
            if n == 0 {
                break;
            }
            tokio::time::timeout(
                tunnel.read_timeout,
                send.send_data(Bytes::copy_from_slice(&buf[..n])),
            )
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        }
        send.finish().await.map_err(|_| ())?;
        Ok::<(), ()>(())
    };
    let piped = tokio::try_join!(client_to_upstream, upstream_to_client);
    if piped.is_err() {
        body.finish(AccessOutcome::Error);
        return Err(());
    }
    body.finish(AccessOutcome::Complete);
    Ok(())
}

fn h3_error_response(status: StatusCode) -> Response<AccessBody> {
    let response = text_response(status);
    let expected_len = content_length(response.headers()).ok().flatten();
    let (parts, body) = response.into_parts();
    let body = AccessBody {
        inner: body,
        fields: None,
        stats: AccessStats::default(),
        expected_len,
        drop_is_complete: false,
        mode: AccessMode::H3,
    };
    Response::from_parts(parts, body)
}

fn h3_parts<B>(response: Response<B>) -> (Response<()>, B) {
    let (mut parts, body) = response.into_parts();
    parts.headers.retain(|name, _| {
        !matches!(
            name.as_str(),
            "connection"
                | "keep-alive"
                | "proxy-connection"
                | "transfer-encoding"
                | "upgrade"
                | "te"
        )
    });
    parts.version = Version::HTTP_3;
    (Response::from_parts(parts, ()), body)
}

struct Pace {
    epoch: AtomicU64,
    idle_ms: AtomicU64,
}

struct Call<'a> {
    request_id: u64,
    peer: SocketAddr,
    local: SocketAddr,
    sites: &'a [Site],
    challenges: &'a crate::acme::ChallengeBoard,
    acme_on: bool,
    max_body: u64,
    max_response_body: u64,
    read_timeout: Duration,
    max_header: usize,
    request_number: u32,
    pace: &'a Pace,
    https: bool,
    http_vars: &'a Arc<HttpVars>,
    max_field: usize,
    h2_idle_ms: u64,
    alt_svc: Option<header::HeaderValue>,
    live: &'a extra::Live,
    tls_parent: Option<trace::TraceContext>,
}

async fn handle(request: Request<Incoming>, call: Call<'_>) -> Response<RespBody> {
    let root = start_http_root(
        &request,
        call.request_id,
        call.peer,
        call.https,
        protocol_version(request.version()),
        call.tls_parent.clone(),
    );
    let context = root.context();
    let error_log = reply_for(request.headers(), call.sites, request.uri().path()).error_log;
    let (response, mut fields) = trace::in_context(
        context,
        crate::config::with_request_error_log(
            error_log,
            // Box: handle уже на куче, но опрос handle_inner всё ещё держит
            // крупный кадр маршрута и auth_request на стеке debug-сборки.
            Box::pin(handle_inner(request, call)),
        ),
    )
    .await;
    fields.trace_root = Some(root);
    access_logged(response, fields)
}

async fn handle_inner(
    mut request: Request<Incoming>,
    call: Call<'_>,
) -> (Response<RespBody>, AccessFields) {
    let Call {
        request_id,
        peer,
        local,
        sites,
        challenges,
        acme_on,
        max_body,
        max_response_body,
        read_timeout,
        max_header,
        request_number,
        pace,
        https,
        http_vars,
        max_field,
        h2_idle_ms,
        alt_svc,
        live,
        tls_parent: _,
    } = call;
    let started = Instant::now();
    let method = request.method().clone();
    let version = request.version();
    let path = request.uri().path().to_string();
    let target = request
        .uri()
        .path_and_query()
        .map(|value| value.as_str().to_string())
        .unwrap_or_else(|| path.clone());
    // `underscores_in_headers`/`ignore_invalid_headers` — http/server-уровень,
    // поэтому фильтруем заголовки после выбора виртуального сервера по Host.
    let header_core = select_site(sites, host_name(request.headers()).as_deref())
        .map(|site| site.reply.core.clone())
        .unwrap_or_default();
    let invalid_headers = sanitize_headers(request.headers_mut(), &header_core);
    let headers = request.headers().clone();
    let ask = Ask {
        method: method.clone(),
        uri: request.uri().clone(),
        headers: headers.clone(),
    };
    let mut limits = trace::start_child("http.limits", trace::SpanKind::Internal);
    if limits.is_recording() {
        limits.set_i64(
            "limit.max_body",
            i64::try_from(max_body).unwrap_or(i64::MAX),
        );
        limits.set_i64(
            "limit.max_header",
            i64::try_from(max_header).unwrap_or(i64::MAX),
        );
        limits.set_i64(
            "limit.max_field",
            i64::try_from(max_field).unwrap_or(i64::MAX),
        );
    }
    let field_limited = max_field > 0 && field_over(request.headers(), request.uri(), max_field);
    let status_limited = if field_limited {
        None
    } else {
        check_limits(request.headers(), max_body).err()
    };
    if field_limited || status_limited.is_some() {
        let status = if field_limited {
            StatusCode::BAD_REQUEST
        } else {
            status_limited.unwrap_or(StatusCode::BAD_REQUEST)
        };
        if limits.is_recording() {
            limits.set_i64("http.response.status_code", i64::from(status.as_u16()));
            limits.set_str(
                "limit.reason",
                if field_limited {
                    "field"
                } else {
                    "content_length"
                }
                .to_string(),
            );
        }
        limits.record_error("limit");
    }
    limits.finish();
    let routed = if field_limited {
        drop(request);
        Routed {
            response: text_response(StatusCode::BAD_REQUEST),
            reply: reply_for(&headers, sites, &path),
            proxied: false,
            auth_vars: HashMap::new(),
            otel: None,
        }
    } else if let Some(status) = status_limited {
        Routed {
            response: text_response(status),
            reply: reply_for(&headers, sites, &path),
            proxied: false,
            auth_vars: HashMap::new(),
            otel: None,
        }
    } else if invalid_headers {
        drop(request);
        Routed {
            response: text_response(StatusCode::BAD_REQUEST),
            reply: reply_for(&headers, sites, &path),
            proxied: false,
            auth_vars: HashMap::new(),
            otel: None,
        }
    } else {
        let mut carried = Some(request);
        let mut routed = match acme_challenge_lookup(challenges, &method, &path) {
            Some(body) => Routed {
                response: challenge_response(&method, body),
                reply: reply_for(&headers, sites, &path),
                proxied: false,
                auth_vars: HashMap::new(),
                otel: None,
            },
            None if acme_on && path.starts_with("/.well-known/acme-challenge/") => Routed {
                response: text_response(StatusCode::NOT_FOUND),
                reply: reply_for(&headers, sites, &path),
                proxied: false,
                auth_vars: HashMap::new(),
                otel: None,
            },
            None => {
                // Box: future route с Req, location и auth_request в debug
                // больше стека рабочего потока, даже если handle уже упакован.
                Box::pin(route(
                    &ask,
                    &mut carried,
                    Scope {
                        peer,
                        local,
                        request_id,
                        version,
                        sites,
                        max_body,
                        max_response_body,
                        max_header,
                        read_timeout,
                        https,
                        http_vars,
                        files_only: false,
                        h3_body: Bytes::new(),
                        live,
                    },
                ))
                .await
            }
        };
        // Тело, которое content-обработчик (или ACME) не взял (static/return/
        // error/method_not_allowed) всё равно дочитывается с проверкой лимита:
        // h1 chunked не имеет Content-Length, поэтому проверка заголовков выше
        // его не ловит. Для Expect: 100-continue hyper отправит 100 при первом
        // опросе тела (т.е. только когда мы действительно начинаем его читать);
        // при уже слишком большом Content-Length 413 отдаётся до чтения и без
        // 100 Continue.
        if let Some(pending) = carried.take() {
            // Объявленный Content-Length уже проверен выше; если он в лимите,
            // тело можно не ждать (nginx-поведение для deny/static/return:
            // ответ не зависит от неотправленного тела). Без Content-Length
            // (chunked HTTP/1.x или DATA HTTP/2) размер известен только при
            // чтении — дочитываем.
            if !pending.headers().contains_key(header::CONTENT_LENGTH) {
                match crate::client_body::drain(pending.into_body(), max_body, read_timeout).await {
                    Ok(_) => {}
                    Err(error) => {
                        let status = match error {
                            crate::client_body::BodyError::Limit => StatusCode::PAYLOAD_TOO_LARGE,
                            crate::client_body::BodyError::Timeout => StatusCode::REQUEST_TIMEOUT,
                            crate::client_body::BodyError::Io => StatusCode::BAD_REQUEST,
                            crate::client_body::BodyError::Storage => {
                                StatusCode::INTERNAL_SERVER_ERROR
                            }
                        };
                        routed = Routed {
                            response: text_response(status),
                            reply: routed.reply,
                            proxied: false,
                            auth_vars: routed.auth_vars,
                            otel: routed.otel,
                        };
                    }
                }
            }
        }
        routed
    };
    let reply = routed.reply;
    let cache_status = routed
        .response
        .extensions()
        .get::<crate::proxy::CacheStatus>()
        .copied();
    let mut response = reply::polish(
        routed.response,
        &OutMeta {
            method: &method,
            version,
            headers: &headers,
            proxied: routed.proxied,
        },
        &reply,
        max_response_body,
    )
    .await;
    finalize_core_response(&mut response, &reply, &headers, https, local, sites);
    if let Some(value) = alt_svc {
        response
            .headers_mut()
            .insert(header::HeaderName::from_static("alt-svc"), value);
    }
    response = prepare_h1_trailers(response, &reply, &method, version).await;
    if !reply.core.chunked_transfer_encoding && version == Version::HTTP_11 {
        response = disable_chunked_framing(response, &method).await;
    }
    apply_connection(&mut response, &headers, version, &reply, request_number);
    let idle_ms = if version == Version::HTTP_2 && h2_idle_ms > 0 {
        h2_idle_ms
    } else {
        u64::try_from(reply.keepalive_timeout.as_millis()).unwrap_or(75_000)
    };
    pace.idle_ms.store(idle_ms, Ordering::Relaxed);
    pace.epoch.fetch_add(1, Ordering::Relaxed);
    let status = response.status().as_u16();
    let static_stream = take_static_stream(&mut response);
    live.response(status);
    let access_logs = reply.access_logs.clone();
    let otel_log_used = access_logs.iter().any(|sink| {
        sink.format.template.mentions_prefix("otel_")
            || sink
                .condition
                .as_ref()
                .is_some_and(|condition| condition.mentions_prefix("otel_"))
    });
    let log = (!access_logs.is_empty()).then(|| {
        build_log_snapshot(LogContext {
            request_id,
            peer,
            local,
            https,
            method: &method,
            version,
            target: &target,
            path: &path,
            headers: &headers,
            sent_headers: response.headers(),
            sites,
            http_vars,
            cache_status,
            auth_vars: &routed.auth_vars,
            otel: routed.otel.as_ref(),
            otel_log_used,
        })
    });
    let span = note_span(
        Noted {
            sites,
            http_vars,
            headers: &headers,
            peer,
            local,
            request_id,
            version,
            https,
            method: &method,
            path: &path,
            status,
            sent_headers: response.headers(),
            started,
        },
        routed.otel.as_ref(),
    );
    // Access-лог и OTel-спан пишутся из обёртки тела после его завершения или Drop.
    // Обычный путь переезжает в обёртку без копии, ACME-токен — статический префикс.
    let fields = AccessFields {
        request_id,
        peer,
        method,
        path: AccessPath::new(path),
        status,
        started,
        span,
        trace_root: None,
        static_stream,
        access_logs,
        log,
    };
    (response, fields)
}

struct Routed {
    response: Response<RespBody>,
    reply: Reply,
    proxied: bool,
    /// Значения `auth_request_set` для access_log текущего запроса.
    auth_vars: HashMap<String, String>,
    /// OTel-состояние запроса, пережившее route() для лог-фазы.
    otel: Option<otel::context::RequestState>,
}

fn reply_for(headers: &HeaderMap, sites: &[Site], path: &str) -> Reply {
    let host = host_name(headers);
    let Some(site) = select_site(sites, host.as_deref()) else {
        return Reply::default();
    };
    let Ok(decoded) = percent_decode(path) else {
        return site.reply.clone();
    };
    let decoded = if site.reply.core.merge_slashes {
        collapse_slashes(&decoded)
    } else {
        decoded
    };
    select_location(&site.locations, &decoded)
        .map(|location| location.reply.clone())
        .unwrap_or_else(|| site.reply.clone())
}

/// Строка протокола для `$request`/строки запроса в CLF.
fn request_protocol_line(version: Version) -> &'static str {
    match version {
        Version::HTTP_09 => "HTTP/0.9",
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_11 => "HTTP/1.1",
        Version::HTTP_2 => "HTTP/2.0",
        Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/1.1",
    }
}

/// Оценка `$request_length`: строка запроса (метод, цель, версия) + заголовки,
/// как их видит hyper (имя: значение CRLF), + заявленный Content-Length.
/// Тело chunked и сжатые/бинарные заголовки HTTP/2–3 не измеряются побайтно:
/// для них это приближение, а не длина кадров на проводе.
fn request_length_estimate(
    method: &Method,
    target: &str,
    version: Version,
    headers: &HeaderMap,
) -> u64 {
    let mut len =
        method.as_str().len() + 1 + target.len() + 1 + request_protocol_line(version).len() + 2;
    for (name, value) in headers.iter() {
        len = len
            .saturating_add(name.as_str().len())
            .saturating_add(2)
            .saturating_add(value.len())
            .saturating_add(2);
    }
    // Пустая строка после заголовков HTTP/1.x тоже пришла по сети.
    if request_protocol_line(version).starts_with("HTTP/1") {
        len = len.saturating_add(2);
    }
    if let Some(length) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.trim().parse::<u64>().ok())
    {
        len = len.saturating_add(usize::try_from(length).unwrap_or(usize::MAX));
    }
    u64::try_from(len).unwrap_or(u64::MAX)
}

/// Оценка `$bytes_sent`: тело, фактически отданное транспорту, плюс
/// сериализованные заголовки ответа. Для HTTP/1.x это статус-строка + поля +
/// пустая строка; для HTTP/2–3 заголовки на проводе сжаты (HPACK/QPACK), тут
/// считается их несжатый размер. Точная длина байтов, которые hyper/h3
/// действительно вывели в сокет, наружу не отдаётся.
fn response_header_bytes(protocol: &str, status: u16, headers: &HeaderMap) -> u64 {
    let mut len: u64 = 0;
    if protocol.starts_with("HTTP/1") {
        let reason = StatusCode::from_u16(status)
            .ok()
            .and_then(|code| code.canonical_reason())
            .unwrap_or("");
        len = len.saturating_add(protocol.len() as u64 + 1 + 3 + 1 + reason.len() as u64 + 2);
    }
    for (name, value) in headers.iter() {
        len = len
            .saturating_add(name.as_str().len() as u64)
            .saturating_add(2)
            .saturating_add(value.len() as u64)
            .saturating_add(2);
    }
    len.saturating_add(2)
}

struct LogContext<'a> {
    request_id: u64,
    peer: SocketAddr,
    local: SocketAddr,
    https: bool,
    method: &'a Method,
    version: Version,
    target: &'a str,
    path: &'a str,
    headers: &'a HeaderMap,
    sent_headers: &'a HeaderMap,
    sites: &'a [Site],
    http_vars: &'a Arc<HttpVars>,
    cache_status: Option<crate::proxy::CacheStatus>,
    auth_vars: &'a HashMap<String, String>,
    otel: Option<&'a otel::context::RequestState>,
    otel_log_used: bool,
}

/// Собрать снимок для access_log: request-часть известна с заголовков,
/// `sent_headers` — уже после polish/apply_connection, тело и время добавятся
/// в `AccessBody::finish`.
fn build_log_snapshot(ctx: LogContext<'_>) -> vars::LogSnapshot {
    let LogContext {
        request_id,
        peer,
        local,
        https,
        method,
        version,
        target,
        path,
        headers,
        sent_headers,
        sites,
        http_vars,
        cache_status,
        auth_vars,
        otel: otel_state,
        otel_log_used,
    } = ctx;
    let mut auth_vars = auth_vars.clone();
    let host_option = host_name(headers);
    let host = host_option.clone().unwrap_or_default();
    let site = select_site(sites, host_option.as_deref());
    let mut decoded = percent_decode(path).unwrap_or_else(|_| path.to_string());
    let (server_name, remote_ip, remote_port, secure, fastcgi, extra) = match site {
        Some(site) => {
            if site.reply.core.merge_slashes {
                decoded = collapse_slashes(&decoded);
            }
            let server_name = if site.names.iter().any(|name| name == &host) {
                host.clone()
            } else {
                site.names.first().cloned().unwrap_or_default()
            };
            // Как и при разборе location, real_ip выбирается по уровню
            // выбранного location, а не только server.
            let location = select_location(&site.locations, &decoded);
            let real_ip = location
                .map(|location| &location.access.real_ip)
                .unwrap_or(&site.access.real_ip);
            let secure = location.and_then(|location| location.extra.secure_link.clone());
            let fastcgi = location
                .and_then(|location| location.app.as_ref())
                .and_then(crate::apps::App::fastcgi_policy);
            let extra = location
                .map(|location| location.extra.clone())
                .unwrap_or_else(|| site.extra.clone());
            (
                server_name,
                access::client_ip(peer.ip(), real_ip, headers),
                access::client_port(peer, real_ip),
                secure,
                fastcgi,
                extra,
            )
        }
        None => (
            String::new(),
            peer.ip(),
            peer.port(),
            None,
            None,
            crate::extra::Extra::default(),
        ),
    };
    let log_context = match otel_state.and_then(otel::context::RequestState::context) {
        Some(context) => Some(context.clone()),
        None if otel_log_used => {
            let mode = otel_state
                .map(|state| state.level().context)
                .unwrap_or(extra.trace.context);
            Some(otel::context::create_context(headers, mode))
        }
        None => None,
    };
    if let Some(context) = log_context {
        auth_vars.insert("otel_trace_id".to_string(), context.trace_id_hex());
        auth_vars.insert("otel_span_id".to_string(), context.span_id_hex());
        auth_vars.insert("otel_parent_id".to_string(), context.parent_id_hex());
        auth_vars.insert(
            "otel_parent_sampled".to_string(),
            context.parent_sampled_value().to_string(),
        );
    }
    let args = target
        .split_once('?')
        .map(|(_, query)| query.to_string())
        .unwrap_or_default();
    let content_length = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_string();
    let parts = vars::Parts {
        uri: decoded,
        args,
        request_uri: target.to_string(),
        host,
        remote_addr: remote_ip.to_string(),
        scheme: if https { "https" } else { "http" }.to_string(),
        method: method.as_str().to_string(),
        server_name,
        content_length,
        protocol: request_protocol_line(version).to_string(),
        remote_port: remote_port.to_string(),
        server_addr: local.ip().to_string(),
        server_port: local.port().to_string(),
        https,
        request_id: format!("{request_id:016x}"),
        request_length: request_length_estimate(method, target, version, headers),
    };
    vars::LogSnapshot {
        parts,
        headers: headers.clone(),
        sent_headers: sent_headers.clone(),
        http_vars: Arc::clone(http_vars),
        proxy: crate::server::proxy_protocol::current(),
        secure,
        fastcgi,
        extra,
        upstream_cache_status: cache_status
            .map(|status| status.as_str().to_string())
            .unwrap_or_default(),
        auth_vars,
    }
}

/// `merge_slashes on`: схлопнуть подряд идущие `/` в нормализованном URI.
/// `$request_uri` строится из исходной цели до этого шага и не меняется.
fn collapse_slashes(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut previous = false;
    for ch in path.chars() {
        if ch == '/' {
            if previous {
                continue;
            }
            previous = true;
        } else {
            previous = false;
        }
        out.push(ch);
    }
    out
}

/// Применить `underscores_in_headers`/`ignore_invalid_headers` к заголовкам
/// запроса. Возвращает `true`, если запрос надо отклонить с 400.
///
/// Hyper уже отверг синтаксически невалидные имена (пробел, двоеточие,
/// управляющие символы) на уровне парсера; здесь отсекаются имена, которые
/// hyper принял как token, но nginx считает невалидными (не буквы/цифры/`-`,
/// а `_` — только при `underscores_in_headers on`).
fn sanitize_headers(headers: &mut HeaderMap, core: &HttpCore) -> bool {
    let mut invalid: Vec<header::HeaderName> = Vec::new();
    for name in headers.keys() {
        let text = name.as_str();
        let underscore = text.bytes().any(|byte| byte == b'_');
        let bad_char = text
            .bytes()
            .any(|byte| !(byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'));
        let is_invalid = bad_char || (underscore && !core.underscores_in_headers);
        if is_invalid && !invalid.contains(name) {
            invalid.push(name.clone());
        }
    }
    if invalid.is_empty() {
        return false;
    }
    if !core.ignore_invalid_headers {
        return true;
    }
    for name in invalid {
        headers.remove(name);
    }
    false
}

fn server_header_value(tokens: ServerTokens) -> header::HeaderValue {
    let version = env!("CARGO_PKG_VERSION");
    let text = match tokens {
        ServerTokens::On => format!("nginr/{version}"),
        ServerTokens::Off => "nginr".to_string(),
        ServerTokens::Build => match option_env!("NGINR_BUILD_COMMIT") {
            Some(commit)
                if (7..=64).contains(&commit.len())
                    && commit.bytes().all(|byte| byte.is_ascii_hexdigit()) =>
            {
                format!("nginr/{version} (commit {})", commit.to_ascii_lowercase())
            }
            _ => format!("nginr/{version} (build)"),
        },
    };
    header::HeaderValue::from_str(&text)
        .unwrap_or_else(|_| header::HeaderValue::from_static("nginr"))
}

/// Финальные ядровые заголовки: `Server` по `server_tokens` и абсолютизация
/// относительного `Location` по `absolute_redirect`/`port_in_redirect`/
/// `server_name_in_redirect`. Как в nginx, абсолютизируется любой `Location`,
/// начинающийся с `/` (rewrite/return, статика, ответ upstream).
fn finalize_core_response(
    response: &mut Response<RespBody>,
    reply: &Reply,
    request_headers: &HeaderMap,
    https: bool,
    local: SocketAddr,
    sites: &[Site],
) {
    if !response.headers().contains_key(header::SERVER) {
        response.headers_mut().insert(
            header::SERVER,
            server_header_value(reply.core.server_tokens),
        );
    }
    if !reply.core.absolute_redirect {
        return;
    }
    let locations: Vec<header::HeaderValue> = response
        .headers()
        .get_all(header::LOCATION)
        .iter()
        .cloned()
        .collect();
    if !locations
        .iter()
        .any(|value| value.as_bytes().first() == Some(&b'/'))
    {
        return;
    }
    let host = host_name(request_headers);
    let site = select_site(sites, host.as_deref());
    let mut authority = if reply.core.server_name_in_redirect {
        site.and_then(|site| site.names.first().cloned())
            .filter(|name| !name.is_empty())
            .or_else(|| host.clone())
            .unwrap_or_else(|| local.ip().to_string())
    } else {
        host.clone().unwrap_or_else(|| local.ip().to_string())
    };
    if authority.contains(':') && !authority.starts_with('[') {
        authority = format!("[{authority}]");
    }
    let mut prefix = String::from(if https { "https://" } else { "http://" });
    prefix.push_str(&authority);
    let default_port = if https { 443 } else { 80 };
    if reply.core.port_in_redirect && local.port() != default_port {
        prefix.push(':');
        prefix.push_str(&local.port().to_string());
    }
    let headers = response.headers_mut();
    headers.remove(header::LOCATION);
    for value in locations {
        if value.as_bytes().first() == Some(&b'/') {
            if let Ok(text) = value.to_str() {
                if let Ok(absolute) = header::HeaderValue::from_str(&format!("{prefix}{text}")) {
                    headers.append(header::LOCATION, absolute);
                    continue;
                }
            }
        }
        headers.append(header::LOCATION, value);
    }
}

/// HTTP/1.1 отдаёт трейлеры только без `Content-Length`: иначе hyper
/// закончит ответ по длине и кадр трейлеров не уйдёт.
async fn prepare_h1_trailers(
    mut response: Response<RespBody>,
    reply: &Reply,
    method: &Method,
    version: Version,
) -> Response<RespBody> {
    if version != Version::HTTP_11
        || !reply.core.chunked_transfer_encoding
        || *method == Method::HEAD
        || matches!(
            response.status(),
            StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
        )
    {
        return response;
    }
    let configured = !reply.trailers.is_empty();
    let upstream = response
        .extensions()
        .get::<crate::proxy::PassUpstreamTrailers>()
        .is_some();
    if !configured && !upstream {
        return response;
    }
    response.headers_mut().remove(header::CONTENT_LENGTH);
    if !upstream {
        return response;
    }
    // hyper пишет H1-трейлер только если его имя уже стоит в `Trailer`.
    // Имена апстрима известны после тела, поэтому ответ собирается целиком.
    let (parts, body) = response.into_parts();
    let collected = match body.collect().await {
        Ok(collected) => collected,
        Err(_) => return text_response(StatusCode::BAD_GATEWAY),
    };
    let trailers = collected.trailers().cloned().unwrap_or_default();
    let bytes = collected.to_bytes();
    let rebuilt = Response::from_parts(parts, empty_full(bytes));
    reply::attach_trailer_map(rebuilt, trailers)
}

/// `chunked_transfer_encoding off` для HTTP/1.1: hyper не умеет отдавать
/// ответ HTTP/1.1 без длины тела до EOF, поэтому ответы с неизвестной длиной
/// буферизуются и получают `Content-Length` (валидная альтернатива nginx,
/// который закрывает соединение). HTTP/2/3 не затрагиваются.
async fn disable_chunked_framing(
    response: Response<RespBody>,
    method: &Method,
) -> Response<RespBody> {
    let status = response.status();
    if *method == Method::HEAD
        || status.is_informational()
        || matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED)
    {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    // Без chunked trailers недоступны: убираем hop-by-hop заголовки и
    // буферизуем тело, чтобы hyper выдал Content-Length вместо chunked.
    parts.headers.remove(header::TRANSFER_ENCODING);
    parts.headers.remove(header::TRAILER);
    if parts.headers.contains_key(header::CONTENT_LENGTH) {
        return Response::from_parts(parts, body);
    }
    if body.size_hint().exact().is_some() {
        return Response::from_parts(parts, body);
    }
    let collected = match body.collect().await {
        Ok(collected) => collected,
        Err(_) => return text_response(StatusCode::INTERNAL_SERVER_ERROR),
    };
    let bytes = collected.to_bytes();
    if let Ok(value) = header::HeaderValue::from_str(&bytes.len().to_string()) {
        parts.headers.insert(header::CONTENT_LENGTH, value);
    }
    Response::from_parts(parts, empty_full(bytes))
}

fn apply_connection(
    response: &mut Response<RespBody>,
    headers: &HeaderMap,
    version: hyper::Version,
    reply: &Reply,
    request_number: u32,
) {
    if response.status() == StatusCode::SWITCHING_PROTOCOLS || version == Version::HTTP_2 {
        response.headers_mut().remove(header::CONNECTION);
        return;
    }
    let client_close = header_has_token(headers, header::CONNECTION, "close");
    let http10_close = version == hyper::Version::HTTP_10
        && !header_has_token(headers, header::CONNECTION, "keep-alive");
    let close = client_close
        || http10_close
        || reply.keepalive_timeout.is_zero()
        || request_number >= reply.keepalive_requests;
    if close {
        response.headers_mut().insert(
            header::CONNECTION,
            header::HeaderValue::from_static("close"),
        );
    } else {
        response.headers_mut().remove(header::CONNECTION);
    }
}

fn field_over(headers: &HeaderMap, uri: &Uri, limit: usize) -> bool {
    let path = uri.path();
    let path_len = match uri.query() {
        Some(query) => path.len().saturating_add(1).saturating_add(query.len()),
        None => path.len(),
    };
    if path_len > limit {
        return true;
    }
    if uri
        .authority()
        .is_some_and(|authority| authority.as_str().len() > limit)
    {
        return true;
    }
    headers
        .iter()
        .any(|(name, value)| name.as_str().len() > limit || value.len() > limit)
}

fn header_has_token(headers: &HeaderMap, name: header::HeaderName, token: &str) -> bool {
    headers.get_all(name).iter().any(|value| {
        value.to_str().ok().is_some_and(|text| {
            text.split(',')
                .any(|part| part.trim().eq_ignore_ascii_case(token))
        })
    })
}

/// Один lookup ACME-challenge с дочерним спаном. Токен и содержимое ответа
/// в атрибуты не попадают: только метод и нормализованный путь.
fn acme_challenge_lookup(
    challenges: &crate::acme::ChallengeBoard,
    method: &Method,
    path: &str,
) -> Option<String> {
    let mut span = trace::start_child("acme.challenge", trace::SpanKind::Internal);
    if span.is_recording() {
        span.set_str("http.request.method", method.as_str().to_string());
        span.set_str("url.path", access_path(path).to_string());
    }
    let body = crate::acme::challenge(challenges, method, path);
    if span.is_recording() {
        span.set_bool("acme.found", body.is_some());
    }
    span.finish();
    body
}

fn challenge_response(method: &Method, body: String) -> Response<RespBody> {
    let len = body.len();
    let bytes = if *method == Method::HEAD {
        Bytes::new()
    } else {
        Bytes::from(body)
    };
    let mut response = Response::new(empty_full(bytes));
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/plain"),
    );
    if let Ok(value) = header::HeaderValue::from_str(&len.to_string()) {
        headers.insert(header::CONTENT_LENGTH, value);
    }
    response
}

fn check_limits(headers: &HeaderMap, max_body: u64) -> Result<(), StatusCode> {
    let length = match content_length(headers) {
        Err(()) => return Err(StatusCode::BAD_REQUEST),
        Ok(length) => length,
    };
    if length.is_some() && headers.contains_key(header::TRANSFER_ENCODING) {
        return Err(StatusCode::BAD_REQUEST);
    }
    if let Some(len) = length {
        if len > max_body {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
    }
    Ok(())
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
    text.parse::<u64>().map(Some).map_err(|_| ())
}

struct Ask {
    method: Method,
    uri: Uri,
    headers: HeaderMap,
}

struct Scope<'a> {
    peer: SocketAddr,
    local: SocketAddr,
    request_id: u64,
    version: Version,
    sites: &'a [Site],
    max_body: u64,
    max_response_body: u64,
    max_header: usize,
    read_timeout: Duration,
    https: bool,
    http_vars: &'a HttpVars,
    files_only: bool,
    h3_body: Bytes,
    live: &'a extra::Live,
}

fn effect_kind(effect: &Effect) -> &'static str {
    match effect {
        Effect::Last => "last",
        Effect::Break => "break",
        Effect::Fallthrough => "fallthrough",
        Effect::BadRequest => "bad_request",
        Effect::Redirect { .. } => "redirect",
        Effect::Body { .. } => "body",
    }
}

async fn route(ask: &Ask, carried: &mut Option<Request<Incoming>>, scope: Scope<'_>) -> Routed {
    let Scope {
        peer,
        local,
        request_id,
        version,
        sites,
        max_body,
        max_response_body,
        max_header,
        read_timeout,
        https,
        http_vars,
        files_only,
        h3_body,
        live,
    } = scope;
    if sites.is_empty() {
        return plain(
            text_response(StatusCode::NOT_FOUND),
            Reply::default(),
            false,
        );
    }
    let raw_path = if ask.method == Method::CONNECT && !ask.uri.path().starts_with('/') {
        "/"
    } else {
        ask.uri.path()
    };
    let decoded = match percent_decode(raw_path) {
        Ok(path) if !path.as_bytes().contains(&0) => path,
        _ => {
            return plain(
                text_response(StatusCode::BAD_REQUEST),
                Reply::default(),
                false,
            )
        }
    };
    let host = host_name(&ask.headers);
    let mut site_span = trace::start_child("http.site_select", trace::SpanKind::Internal);
    let selected = select_site(sites, host.as_deref());
    let Some(site) = selected else {
        site_span.record_error("not_found");
        site_span.finish();
        return plain(
            text_response(StatusCode::NOT_FOUND),
            Reply::default(),
            false,
        );
    };
    // merge_slashes — http/server-уровень: нормализуем URI выбранного сервера
    // до location matching, $uri и файлового отображения; $request_uri ниже
    // остаётся исходным (request_state берёт ask.uri.path()).
    let decoded = if site.reply.core.merge_slashes {
        collapse_slashes(&decoded)
    } else {
        decoded
    };
    if site_span.is_recording() {
        site_span.set_bool("site.found", true);
        site_span.set_bool("site.default", site.default);
        if let Some(name) = site.names.first() {
            site_span.set_str("server.address", name.clone());
        }
    }
    site_span.finish();
    let gate = Gate {
        sites,
        max_body,
        max_response_body,
        max_header,
        live,
        https,
        http_vars,
    };
    let mut req = request_state(
        ask,
        peer,
        site,
        https,
        http_vars,
        host.as_deref(),
        &decoded,
        version,
        local,
        request_id,
    );
    req.set_extra(&site.extra);
    req.otel_begin_rewrite();
    // Server rewrite phase in nginx runs with the server-level loc_conf; для
    // `$document_root`/`$request_filename` это root/alias сервера (если он
    // задан). Внутри location ниже корень перепривязывается на каждом hop.
    req.set_document_root(
        site.reply
            .body
            .jail
            .as_ref()
            .map(|jail| (jail.base.clone(), jail.kind.clone())),
    );
    if let Some(target) = &site.redirect {
        // `return` на уровне server выполняется в rewrite-фазе до access:
        // auth-подзапрос и лимиты для него ещё не запускаются.
        let client = access::client_ip(peer.ip(), &site.access.real_ip, &ask.headers);
        req.set_remote(client.to_string());
        req.set_remote_port(access::client_port(peer, &site.access.real_ip).to_string());
        let mut ops = site.script.clone();
        ops.push(Op::Return(target.clone()));
        let effect = vars::run_ops(&ops, &mut req, site.rewrite_log);
        let reply = bake_reply(&site.reply, &mut req, &ask.headers);
        let response = effect_response(effect, &req);
        return finish(response, reply, false, SlotGuard::default(), &req);
    }
    let mut server_rewrite = (!site.script.is_empty())
        .then(|| trace::start_child("vars.rewrite", trace::SpanKind::Internal));
    if let Some(span) = server_rewrite.as_mut() {
        if span.is_recording() {
            span.set_str("rewrite.scope", "server".to_string());
            span.set_i64(
                "rewrite.rules",
                i64::try_from(site.script.len()).unwrap_or(i64::MAX),
            );
        }
    }
    let server_effect = vars::run_ops(&site.script, &mut req, site.rewrite_log);
    if let Some(mut span) = server_rewrite.take() {
        if span.is_recording() {
            span.set_str("rewrite.effect", effect_kind(&server_effect).to_string());
        }
        span.finish();
    }
    if matches!(
        server_effect,
        Effect::Redirect { .. } | Effect::Body { .. } | Effect::BadRequest
    ) {
        // return/if из rewrite-фазы server тоже завершает запрос до access.
        let client = access::client_ip(peer.ip(), &site.access.real_ip, &ask.headers);
        req.set_remote(client.to_string());
        req.set_remote_port(access::client_port(peer, &site.access.real_ip).to_string());
        let reply = bake_reply(&site.reply, &mut req, &ask.headers);
        return finish(
            effect_response(server_effect, &req),
            reply,
            false,
            SlotGuard::default(),
            &req,
        );
    }
    let Some(mut index) = location_index(&site.locations, &req.uri) else {
        return plain(
            text_response(StatusCode::NOT_FOUND),
            bake_reply(&site.reply, &mut req, &ask.headers),
            false,
        );
    };
    // `internal;` — свойство выбранного location, а не унаследованный флаг.
    // Внешний запрос не может попасть сюда ни методом, ни query, ни путём с
    // percent-кодированием: путь уже декодирован, а маркер ставится только
    // внутренним перенаправлением ниже.
    if site.locations[index].access.internal && !req.internal_request {
        let reply = bake_reply(&site.locations[index].reply, &mut req, &ask.headers);
        return plain(text_response(StatusCode::NOT_FOUND), reply, false);
    }
    // nginx: server rewrite → выбор location → rewrite этого location →
    // access (auth_request/auth_request_set) → content. Поэтому rewrite/return
    // выполняются до auth-подзапроса и не видят переменных auth_request_set.
    let initial_client = access::client_ip(
        peer.ip(),
        &site.locations[index].access.real_ip,
        &ask.headers,
    );
    req.set_remote(initial_client.to_string());
    req.set_remote_port(
        access::client_port(peer, &site.locations[index].access.real_ip).to_string(),
    );
    let server_headers = req.extra.len();
    // nginx: r->uri_changes стартует с 11; server rewrite с `last` тоже
    // считается внутренним переходом (uri_changed), поэтому сразу занимает
    // один слот из десяти.
    let mut hops: u8 = if matches!(server_effect, Effect::Last) {
        1
    } else {
        0
    };
    // ROUTE-03: try_files/index делают внутренние redirect'ы уже после
    // access-фазы. Как и nginx, limit_conn/limit_req списываются один раз на
    // главный запрос; слот limit_conn удерживается до конца обработки.
    let mut charged = false;
    let mut held_guard = SlotGuard::default();
    'route: loop {
        loop {
            req.extra.truncate(server_headers);
            let location = &site.locations[index];
            // Свой root/alias location — приоритетно; location без файлов
            // (proxy/grpc/stub_status) наследует root сервера, как в nginx.
            let document_root = location
                .files
                .as_ref()
                .map(|files| (files.base.clone(), location.kind.clone()))
                .or_else(|| {
                    site.reply
                        .body
                        .jail
                        .as_ref()
                        .map(|jail| (jail.base.clone(), jail.kind.clone()))
                });
            req.set_document_root(document_root);
            req.set_secure(location.extra.secure_link.clone());
            req.set_fastcgi(
                location
                    .app
                    .as_ref()
                    .and_then(crate::apps::App::fastcgi_policy),
            );
            req.set_extra(&location.extra);
            req.otel_begin_rewrite();
            let mut rewrite = (!location.script.is_empty())
                .then(|| trace::start_child("vars.rewrite", trace::SpanKind::Internal));
            if let Some(span) = rewrite.as_mut() {
                if span.is_recording() {
                    span.set_str("rewrite.scope", "location".to_string());
                    span.set_i64("rewrite.hop", i64::from(hops));
                    span.set_i64(
                        "rewrite.rules",
                        i64::try_from(location.script.len()).unwrap_or(i64::MAX),
                    );
                }
            }
            let effect = vars::run_ops(&location.script, &mut req, location.rewrite_log);
            if let Some(mut span) = rewrite.take() {
                if span.is_recording() {
                    span.set_str("rewrite.effect", effect_kind(&effect).to_string());
                }
                span.finish();
            }
            match effect {
                Effect::Last => {
                    hops = hops.saturating_add(1);
                    if hops > 10 {
                        tracing::error!(
                            target: "rewrite",
                            "rewrite or internal redirection cycle while processing \"{}\"",
                            vars::sanitize_log_path(&req.uri)
                        );
                        let reply = bake_reply(&location.reply, &mut req, &ask.headers);
                        return finish(
                            text_response(StatusCode::INTERNAL_SERVER_ERROR),
                            reply,
                            false,
                            SlotGuard::default(),
                            &req,
                        );
                    }
                    let Some(next) = location_index(&site.locations, &req.uri) else {
                        let reply = bake_reply(&site.reply, &mut req, &ask.headers);
                        return finish(
                            text_response(StatusCode::NOT_FOUND),
                            reply,
                            false,
                            SlotGuard::default(),
                            &req,
                        );
                    };
                    // rewrite ... last — внутреннее перенаправление nginx. С этого
                    // момента запрос вправе попасть в internal-location, и маркер
                    // сохраняется до конца обработки (как r->internal в nginx).
                    req.internal_request = true;
                    index = next;
                }
                Effect::BadRequest => {
                    let reply = bake_reply(&site.locations[index].reply, &mut req, &ask.headers);
                    return finish(
                        text_response(StatusCode::BAD_REQUEST),
                        reply,
                        false,
                        SlotGuard::default(),
                        &req,
                    );
                }
                Effect::Redirect { .. } | Effect::Body { .. } => {
                    let reply = bake_reply(&site.locations[index].reply, &mut req, &ask.headers);
                    return finish(
                        effect_response(effect, &req),
                        reply,
                        false,
                        SlotGuard::default(),
                        &req,
                    );
                }
                Effect::Break | Effect::Fallthrough => break,
            }
        }
        let effective_access = site.locations[index].access.for_method(ask.method.as_str());
        // Box: access-проверка с auth_request в debug не помещается в стек
        // опроса route вместе с Req и выбранным location.
        let screened = if charged {
            Box::pin(screen_req_uncharged(
                &effective_access,
                peer,
                &ask.headers,
                gate,
                &mut req,
            ))
            .await
        } else {
            Box::pin(screen_req(
                &effective_access,
                peer,
                &ask.headers,
                gate,
                true,
                &mut req,
            ))
            .await
        };
        if let Some((status, realm)) = screened.stop {
            if !charged {
                held_guard = screened.guard;
            }
            let reply = bake_reply(&site.locations[index].reply, &mut req, &ask.headers);
            return finish(
                deny_response(status, realm.as_deref(), &screened.challenge),
                reply,
                false,
                held_guard,
                &req,
            );
        }
        if !charged {
            held_guard = screened.guard;
            charged = true;
        }
        req.set_remote(screened.client.to_string());
        req.set_remote_port(screened.client_port.to_string());
        let client = screened.client;
        let client_port = screened.client_port;
        let guard = std::mem::take(&mut held_guard);
        let location = &site.locations[index];
        // Для proxy add_header со $upstream_cache_status вычисляется после
        // получения ответа upstream (request-time переменные уже раскрыты).
        let (mut reply, deferred_headers) = if location.proxy.is_some() {
            bake_reply_with(&location.reply, &mut req, &ask.headers, true)
        } else {
            (
                bake_reply(&location.reply, &mut req, &ask.headers),
                Vec::new(),
            )
        };
        // ROUTE-03: try_files (precontent) и index (content статического
        // location'а) выполняются до выбора обработчика; найденный index или
        // последний URI try_files — внутренний redirect с новым поиском location,
        // rewrite и access. Тело/метод при этом не трогаем.
        let pre = if let Some(files) = &location.files {
            precontent(
                files,
                &location.kind,
                &reply.core,
                location.proxy.is_none() && location.grpc.is_none() && location.app.is_none(),
                location.extra.random_index,
                matches!(ask.method, Method::GET | Method::HEAD | Method::POST),
                &mut req,
            )
            .await
        } else {
            Ok(PreContent::Proceed {
                uri: req.uri.clone(),
            })
        };
        match pre {
            Err(status) | Ok(PreContent::Error(status)) => {
                let Some(files) = location.files.as_ref() else {
                    let reply = bake_reply(&location.reply, &mut req, &ask.headers);
                    return finish(text_response(status), reply, false, guard, &req);
                };
                let reply = bake_reply(&location.reply, &mut req, &ask.headers);
                let head = ask.method == Method::HEAD;
                let response = error_response(files, status, head, &reply, &ask.headers).await;
                return finish(response, reply, false, guard, &req);
            }
            Ok(PreContent::Redirect { uri, args }) => {
                hops = hops.saturating_add(1);
                if hops > 10 {
                    tracing::error!(
                        target: "rewrite",
                        "rewrite or internal redirection cycle while processing \"{}\"",
                        vars::sanitize_log_path(&uri)
                    );
                    let reply = bake_reply(&location.reply, &mut req, &ask.headers);
                    return finish(
                        text_response(StatusCode::INTERNAL_SERVER_ERROR),
                        reply,
                        false,
                        guard,
                        &req,
                    );
                }
                req.uri = uri;
                req.args = args;
                req.internal_request = true;
                held_guard = guard;
                let Some(next) = location_index(&site.locations, &req.uri) else {
                    let reply = bake_reply(&site.reply, &mut req, &ask.headers);
                    return finish(
                        text_response(StatusCode::NOT_FOUND),
                        reply,
                        false,
                        held_guard,
                        &req,
                    );
                };
                index = next;
                continue 'route;
            }
            Ok(PreContent::Proceed { uri }) => {
                req.uri = uri;
            }
        }
        let target_uri = req.uri.clone();
        if let Some(proxy) = &location.proxy {
            if files_only && version != Version::HTTP_3 {
                return finish(
                    text_response(StatusCode::NOT_IMPLEMENTED),
                    reply,
                    false,
                    guard,
                    &req,
                );
            }
            let Some(request) = carried.take() else {
                if version == Version::HTTP_3 {
                    // CONNECT на H1 уходит в apps::connect и требует Request<Incoming>
                    // вместе с upgrade. На HTTP/3 апгрейд не создаём.
                    if ask.method == Method::CONNECT {
                        match content_length(&ask.headers) {
                            Err(()) => {
                                return finish(
                                    text_response(StatusCode::BAD_REQUEST),
                                    reply,
                                    true,
                                    guard,
                                    &req,
                                )
                            }
                            Ok(Some(len)) if len > max_body => {
                                return finish(
                                    text_response(StatusCode::PAYLOAD_TOO_LARGE),
                                    reply,
                                    true,
                                    guard,
                                    &req,
                                )
                            }
                            Ok(_) => {}
                        }
                        let bind_proxy;
                        let proxy: &crate::proxy::Proxy =
                            match proxy.resolve_bind_with_req(&mut req) {
                                Ok(Some(resolved)) => {
                                    bind_proxy = resolved;
                                    bind_proxy.as_ref()
                                }
                                Ok(None) => proxy,
                                Err(()) => {
                                    return finish(
                                        text_response(StatusCode::BAD_GATEWAY),
                                        reply,
                                        true,
                                        guard,
                                        &req,
                                    )
                                }
                            };
                        return match crate::apps::open_tunnel(proxy).await {
                            Ok(tunnel) => {
                                let _ = H3_TUNNEL.try_with(|slot| {
                                    *slot.lock().unwrap_or_else(|err| err.into_inner()) =
                                        Some(tunnel);
                                });
                                let mut response = Response::new(empty_body());
                                *response.status_mut() = StatusCode::OK;
                                finish(response, reply, true, guard, &req)
                            }
                            Err(response) => finish(response, reply, true, guard, &req),
                        };
                    }
                    let bind_proxy;
                    let proxy: &crate::proxy::Proxy = match proxy.resolve_bind_with_req(&mut req) {
                        Ok(Some(resolved)) => {
                            bind_proxy = resolved;
                            bind_proxy.as_ref()
                        }
                        Ok(None) => proxy,
                        Err(()) => {
                            return finish(
                                text_response(StatusCode::BAD_GATEWAY),
                                reply,
                                false,
                                guard,
                                &req,
                            )
                        }
                    };
                    let resolved_proxy;
                    let proxy: &crate::proxy::Proxy =
                        match resolve_proxy_request(proxy, &mut req, true) {
                            Ok(Some(resolved)) => {
                                resolved_proxy = resolved;
                                &resolved_proxy
                            }
                            Ok(None) => proxy,
                            Err(()) => {
                                return finish(
                                    text_response(StatusCode::INTERNAL_SERVER_ERROR),
                                    reply,
                                    false,
                                    guard,
                                    &req,
                                )
                            }
                        };
                    let authorized = ask.headers.contains_key(header::AUTHORIZATION);
                    let cache_key = if authorized {
                        None
                    } else {
                        proxy_cache_key(proxy, &mut req)
                    };
                    let (cache_bypass, cache_no_cache) = if authorized || proxy.cache.is_none() {
                        (false, false)
                    } else {
                        req.bind("proxy_host", proxy.host_label.clone());
                        (
                            cache_predicate(proxy, &proxy.cache_bypass, &mut req),
                            cache_predicate(proxy, &proxy.cache_no_cache, &mut req),
                        )
                    };
                    let mirror = mirror_dest(proxy, &site.locations, &mut req, authorized);
                    req.bind("proxy_host", proxy.host_label.clone());
                    let ctx = crate::proxy::Ctx {
                        peer: SocketAddr::new(client, client_port),
                        max_body,
                        max_header,
                        client_body: reply.client_body.clone(),
                        cache_key,
                        mirror_hop: false,
                        slice: location.reply.slice,
                        cache_bypass,
                        cache_no_cache,
                        https,
                        server_name: req.server_name.clone(),
                        server_addr: local.ip().to_string(),
                        server_port: local.port(),
                        request_id: format!("{request_id:016x}"),
                        cache_refresh: false,
                    };
                    // Тот же URI, что H1 получает через retarget: декодированный
                    // путь после rewrite и исходные аргументы.
                    let path_and_query = if req.args.is_empty() {
                        target_uri.clone()
                    } else {
                        format!("{target_uri}?{}", req.args)
                    };
                    // Закрытие QUIC вызывает tasks.abort_all() и роняет future
                    // маршрута до заголовков апстрима. С директивой обмен живёт
                    // в своей задаче и дочитывает ответ, если получателя уже нет.
                    let mut response = if proxy.ignore_client_abort {
                        let kind = location.kind.clone();
                        let forward_proxy = proxy.clone();
                        let method = ask.method.clone();
                        let headers = ask.headers.clone();
                        let body = h3_body.clone();
                        let target = target_uri.clone();
                        let trace_context = crate::trace::current();
                        let (tx, rx) = tokio::sync::oneshot::channel();
                        tokio::spawn(async move {
                            let forward = async move {
                                crate::proxy::forward_buffered(
                                    method,
                                    Version::HTTP_3,
                                    &path_and_query,
                                    headers,
                                    body,
                                    &kind,
                                    &forward_proxy,
                                    mirror,
                                    ctx,
                                    &target,
                                )
                                .await
                            };
                            let response = match trace_context {
                                Some(context) => crate::trace::in_context(context, forward).await,
                                None => forward.await,
                            };
                            if let Err(response) = tx.send(response) {
                                let mut body = response.into_body();
                                while let Some(frame) = body.frame().await {
                                    if frame.is_err() {
                                        break;
                                    }
                                }
                            }
                        });
                        match rx.await {
                            Ok(response) => response,
                            Err(_) => {
                                return finish(
                                    text_response(StatusCode::INTERNAL_SERVER_ERROR),
                                    reply,
                                    false,
                                    guard,
                                    &req,
                                )
                            }
                        }
                    } else {
                        crate::proxy::forward_buffered(
                            ask.method.clone(),
                            Version::HTTP_3,
                            &path_and_query,
                            ask.headers.clone(),
                            h3_body.clone(),
                            &location.kind,
                            proxy,
                            mirror,
                            ctx,
                            &target_uri,
                        )
                        .await
                    };
                    if !deferred_headers.is_empty() {
                        let status = response
                            .extensions()
                            .get::<crate::proxy::CacheStatus>()
                            .map(|status| status.as_str())
                            .unwrap_or("");
                        req.bind("upstream_cache_status", status.to_string());
                        finish_deferred_headers(&mut reply, &deferred_headers, &mut req);
                    }
                    if proxy.force_ranges {
                        response = crate::proxy::force_ranges_response(
                            response,
                            &ask.headers,
                            reply.max_ranges,
                        );
                    }
                    if proxy.intercept_errors {
                        let status = response.status();
                        if status.as_u16() >= 300 {
                            if let Some(files) = &location.files {
                                if files.error_page.contains_key(&status.as_u16()) {
                                    let head = ask.method == Method::HEAD;
                                    let mut page =
                                        error_response(files, status, head, &reply, &ask.headers)
                                            .await;
                                    if status == StatusCode::UNAUTHORIZED {
                                        for value in
                                            response.headers().get_all(header::WWW_AUTHENTICATE)
                                        {
                                            page.headers_mut()
                                                .append(header::WWW_AUTHENTICATE, value.clone());
                                        }
                                    }
                                    return finish(page, reply, false, guard, &req);
                                }
                            }
                        }
                    }
                    if proxy.ignore_client_abort {
                        response = crate::proxy::ignore_client_abort_response(response);
                    }
                    return finish(response, reply, true, guard, &req);
                }
                return finish(
                    text_response(StatusCode::NOT_IMPLEMENTED),
                    reply,
                    false,
                    guard,
                    &req,
                );
            };
            if request.method() == Method::CONNECT {
                let bind_proxy;
                let proxy: &crate::proxy::Proxy = match proxy.resolve_bind_with_req(&mut req) {
                    Ok(Some(resolved)) => {
                        bind_proxy = resolved;
                        bind_proxy.as_ref()
                    }
                    Ok(None) => proxy,
                    Err(()) => {
                        return finish(
                            text_response(StatusCode::BAD_GATEWAY),
                            reply,
                            true,
                            guard,
                            &req,
                        )
                    }
                };
                let response = crate::apps::connect(request, proxy, max_body).await;
                return finish(response, reply, true, guard, &req);
            }
            let request = match retarget(request, &target_uri, &req.args) {
                Ok(request) => request,
                Err(response) => return finish(response, reply, true, guard, &req),
            };
            // `proxy_set_header`/`proxy_method`/`proxy_set_body` с переменными
            // раскрываются здесь, ПОСЛЕ access/auth, поэтому видят значения
            // `auth_request_set`; legacy-значения раскрывает proxy::protocol.
            let bind_proxy;
            let proxy: &crate::proxy::Proxy = match proxy.resolve_bind_with_req(&mut req) {
                Ok(Some(resolved)) => {
                    bind_proxy = resolved;
                    bind_proxy.as_ref()
                }
                Ok(None) => proxy,
                Err(()) => {
                    return finish(
                        text_response(StatusCode::BAD_GATEWAY),
                        reply,
                        false,
                        guard,
                        &req,
                    )
                }
            };
            let resolved_proxy;
            let proxy: &crate::proxy::Proxy = match resolve_proxy_request(proxy, &mut req, true) {
                Ok(Some(resolved)) => {
                    resolved_proxy = resolved;
                    &resolved_proxy
                }
                Ok(None) => proxy,
                Err(()) => {
                    return finish(
                        text_response(StatusCode::INTERNAL_SERVER_ERROR),
                        reply,
                        false,
                        guard,
                        &req,
                    )
                }
            };
            let authorized = request.headers().contains_key(header::AUTHORIZATION);
            let cache_key = if authorized {
                None
            } else {
                proxy_cache_key(proxy, &mut req)
            };
            let (cache_bypass, cache_no_cache) = if authorized || proxy.cache.is_none() {
                (false, false)
            } else {
                req.bind("proxy_host", proxy.host_label.clone());
                (
                    cache_predicate(proxy, &proxy.cache_bypass, &mut req),
                    cache_predicate(proxy, &proxy.cache_no_cache, &mut req),
                )
            };
            let mirror = mirror_dest(proxy, &site.locations, &mut req, authorized);
            // mirror_dest перебиндивает proxy_host на цель зеркала; вернём
            // основной, чтобы отложенные add_header видели правильную переменную.
            req.bind("proxy_host", proxy.host_label.clone());
            let ctx = crate::proxy::Ctx {
                peer: SocketAddr::new(client, client_port),
                max_body,
                max_header,
                client_body: reply.client_body.clone(),
                cache_key,
                mirror_hop: false,
                slice: location.reply.slice,
                cache_bypass,
                cache_no_cache,
                https,
                server_name: req.server_name.clone(),
                server_addr: local.ip().to_string(),
                server_port: local.port(),
                request_id: format!("{request_id:016x}"),
                cache_refresh: false,
            };
            // PROXY-05: hyper drops a request future when its client
            // connection goes away. With `proxy_ignore_client_abort on` the
            // whole upstream exchange therefore runs in an owned task; if
            // the client-side route future disappears before headers, the
            // task still consumes the response body to completion (and so
            // finishes cache store / releases the upstream connection).
            // Without the directive the old in-line future/cancellation
            // semantics are preserved exactly.
            let mut response = if proxy.ignore_client_abort {
                let kind = location.kind.clone();
                let forward_proxy = proxy.clone();
                let target = target_uri.clone();
                let trace_context = crate::trace::current();
                let (tx, rx) = tokio::sync::oneshot::channel();
                tokio::spawn(async move {
                    let forward = async move {
                        Box::pin(crate::proxy::forward(
                            request,
                            &kind,
                            &forward_proxy,
                            mirror,
                            ctx,
                            &target,
                        ))
                        .await
                    };
                    let response = match trace_context {
                        Some(context) => crate::trace::in_context(context, forward).await,
                        None => forward.await,
                    };
                    // If the route future is gone (client disconnect or
                    // cancellation), tx.send gives the response back. Drain
                    // it here instead of dropping the upstream body.
                    if let Err(response) = tx.send(response) {
                        let mut body = response.into_body();
                        while let Some(frame) = body.frame().await {
                            if frame.is_err() {
                                break;
                            }
                        }
                    }
                });
                match rx.await {
                    Ok(response) => response,
                    Err(_) => {
                        return finish(
                            text_response(StatusCode::INTERNAL_SERVER_ERROR),
                            reply,
                            false,
                            guard,
                            &req,
                        )
                    }
                }
            } else {
                Box::pin(crate::proxy::forward(
                    request,
                    &location.kind,
                    proxy,
                    mirror,
                    ctx,
                    &target_uri,
                ))
                .await
            };
            if !deferred_headers.is_empty() {
                let status = response
                    .extensions()
                    .get::<crate::proxy::CacheStatus>()
                    .map(|status| status.as_str())
                    .unwrap_or("");
                req.bind("upstream_cache_status", status.to_string());
                finish_deferred_headers(&mut reply, &deferred_headers, &mut req);
            }
            if proxy.force_ranges {
                response =
                    crate::proxy::force_ranges_response(response, &ask.headers, reply.max_ranges);
            }
            // PROXY-05: like fastcgi_intercept_errors, an upstream response
            // is replaced by the configured error_page only when interception
            // is enabled AND the effective error_page map has an entry for
            // the upstream status. This also covers the 502/504 produced by
            // this proxy layer (e.g. a refused upstream connect).
            if proxy.intercept_errors {
                let status = response.status();
                if status.as_u16() >= 300 {
                    if let Some(files) = &location.files {
                        if files.error_page.contains_key(&status.as_u16()) {
                            let head = ask.method == Method::HEAD;
                            let mut page =
                                error_response(files, status, head, &reply, &ask.headers).await;
                            // nginx carries WWW-Authenticate from an intercepted
                            // 401 response to the error page (and nothing else).
                            if status == StatusCode::UNAUTHORIZED {
                                for value in response.headers().get_all(header::WWW_AUTHENTICATE) {
                                    page.headers_mut()
                                        .append(header::WWW_AUTHENTICATE, value.clone());
                                }
                            }
                            return finish(page, reply, false, guard, &req);
                        }
                    }
                }
            }
            if proxy.ignore_client_abort {
                response = crate::proxy::ignore_client_abort_response(response);
            }
            return finish(response, reply, true, guard, &req);
        }
        if let Some(grpc) = &location.grpc {
            if files_only && version != Version::HTTP_3 {
                return finish(
                    text_response(StatusCode::NOT_IMPLEMENTED),
                    reply,
                    false,
                    guard,
                    &req,
                );
            }
            if ask.method == Method::CONNECT {
                return finish(method_not_allowed(), reply, true, guard, &req);
            }
            // `grpc_set_header`/`grpc_ssl_name` с переменными раскрываются
            // после access-фазы, как и proxy_set_header у HTTP-прокси.
            let resolved_grpc;
            let grpc: &crate::grpc::Grpc = match grpc.resolve_request(&mut req) {
                Ok(Some(resolved)) => {
                    resolved_grpc = resolved;
                    &resolved_grpc
                }
                Ok(None) => grpc,
                Err(()) => {
                    return finish(
                        text_response(StatusCode::INTERNAL_SERVER_ERROR),
                        reply,
                        false,
                        guard,
                        &req,
                    )
                }
            };
            let response = if version == Version::HTTP_3 {
                let path_and_query = if req.args.is_empty() {
                    target_uri.clone()
                } else {
                    format!("{target_uri}?{}", req.args)
                };
                crate::grpc::forward_buffered(
                    ask.method.clone(),
                    &path_and_query,
                    ask.headers.clone(),
                    h3_body.clone(),
                    grpc,
                    crate::grpc::Ctx {
                        peer: SocketAddr::new(client, client_port),
                        max_body,
                        http2: true,
                    },
                )
                .await
            } else {
                let Some(request) = carried.take() else {
                    return finish(
                        text_response(StatusCode::NOT_IMPLEMENTED),
                        reply,
                        false,
                        guard,
                        &req,
                    );
                };
                let http2 = request.version() == Version::HTTP_2;
                let request = match retarget(request, &target_uri, &req.args) {
                    Ok(request) => request,
                    Err(response) => return finish(response, reply, true, guard, &req),
                };
                crate::grpc::forward(
                    request,
                    grpc,
                    crate::grpc::Ctx {
                        peer: SocketAddr::new(client, client_port),
                        max_body,
                        http2,
                    },
                )
                .await
            };
            // GRPC-01: как proxy_intercept_errors/fastcgi_intercept_errors —
            // только при enable+совпадении error_page для HTTP-статуса >=300;
            // исходный gRPC-ответ (заголовки/тело/трейлеры) отбрасывается.
            // gRPC-ошибки с HTTP 200 и grpc-status в трейлерах не перехватываются.
            if grpc.intercept_errors {
                let status = response.status();
                if status.as_u16() >= 300 {
                    if let Some(files) = &location.files {
                        if files.error_page.contains_key(&status.as_u16()) {
                            let head = ask.method == Method::HEAD;
                            let mut page =
                                error_response(files, status, head, &reply, &ask.headers).await;
                            // nginx переносит WWW-Authenticate перехваченного 401.
                            if status == StatusCode::UNAUTHORIZED {
                                for value in response.headers().get_all(header::WWW_AUTHENTICATE) {
                                    page.headers_mut()
                                        .append(header::WWW_AUTHENTICATE, value.clone());
                                }
                            }
                            return finish(page, reply, false, guard, &req);
                        }
                    }
                }
            }
            return finish(response, reply, true, guard, &req);
        }
        if let Some(app) = &location.app {
            if files_only && version != Version::HTTP_3 {
                return finish(
                    text_response(StatusCode::NOT_IMPLEMENTED),
                    reply,
                    false,
                    guard,
                    &req,
                );
            }
            if ask.method == Method::CONNECT {
                return finish(method_not_allowed(), reply, false, guard, &req);
            }
            let response = if version == Version::HTTP_3 {
                crate::apps::forward_buffered(
                    ask.method.clone(),
                    ask.headers.clone(),
                    h3_body.clone(),
                    app,
                    &mut req,
                    max_body,
                )
                .await
            } else {
                let Some(request) = carried.take() else {
                    return finish(
                        text_response(StatusCode::NOT_IMPLEMENTED),
                        reply,
                        false,
                        guard,
                        &req,
                    );
                };
                crate::apps::forward(request, app, &mut req, max_body, &reply.client_body).await
            };
            // FCGI-02: nginx only intercepts a FastCGI response when
            // `fastcgi_intercept_errors on` and the effective error_page map has
            // an entry for the upstream status. Without a matching entry the
            // upstream response passes through unchanged
            // (ngx_http_upstream_intercept_errors returns NGX_DECLINED).
            // On a match the upstream body/headers are dropped and the existing
            // error_page machinery serves the configured internal file with the
            // original status.
            if app.intercept_errors() {
                let status = response.status();
                if status.as_u16() >= 300 {
                    if let Some(files) = &location.files {
                        if files.error_page.contains_key(&status.as_u16()) {
                            let head = ask.method == Method::HEAD;
                            let mut page =
                                error_response(files, status, head, &reply, &ask.headers).await;
                            // nginx carries WWW-Authenticate from an intercepted
                            // 401 response to the error page (and nothing else).
                            if status == StatusCode::UNAUTHORIZED {
                                for value in response.headers().get_all(header::WWW_AUTHENTICATE) {
                                    page.headers_mut()
                                        .append(header::WWW_AUTHENTICATE, value.clone());
                                }
                            }
                            return finish(page, reply, false, guard, &req);
                        }
                    }
                }
            }
            return finish(response, reply, true, guard, &req);
        }
        let head = ask.method == Method::HEAD;
        if location.extra.empty_gif {
            let response = if head || ask.method == Method::GET {
                empty_gif_response(head, &reply, &ask.headers)
            } else {
                text_response(StatusCode::METHOD_NOT_ALLOWED)
            };
            return finish(response, reply, false, guard, &req);
        }
        if head || ask.method == Method::GET {
            let xslt_values = extra::xslt_values(&location.extra, Some(&mut req));
            let response = static_answer(
                location,
                &target_uri,
                FileRead {
                    head,
                    query: ask.uri.query(),
                    max_body: max_response_body,
                    xslt: &xslt_values,
                },
                &ask.headers,
                https,
                live,
                &reply,
            )
            .await;
            return finish(response, reply, false, guard, &req);
        }
        if location.extra.dav.allows(ask.method.as_str()) {
            let response = dav_answer(
                location,
                &target_uri,
                ask,
                carried.take(),
                max_body,
                https,
                read_timeout,
            )
            .await;
            return finish(response, reply, false, guard, &req);
        }
        return finish(method_denied(location.extra.dav), reply, false, guard, &req);
    }
}

struct Screened {
    client: std::net::IpAddr,
    client_port: u16,
    guard: SlotGuard,
    stop: Option<(StatusCode, Option<String>)>,
    /// WWW-Authenticate из ответа auth-подзапроса (401), переносимый в
    /// итоговый ответ как в ngx_http_auth_request_module.
    challenge: Vec<header::HeaderValue>,
}

fn finish(
    response: Response<RespBody>,
    reply: Reply,
    proxied: bool,
    guard: SlotGuard,
    req: &vars::Req<'_>,
) -> Routed {
    Routed {
        response: hold_guard(response, guard),
        reply,
        proxied,
        auth_vars: req.auth_values(),
        otel: req.otel_state().is_active().then(|| {
            let mut state = req.otel_state().clone();
            state.final_uri = Some(req.uri.clone());
            state
        }),
    }
}

fn deny_response(
    status: StatusCode,
    realm: Option<&str>,
    challenge: &[header::HeaderValue],
) -> Response<RespBody> {
    let mut response = text_response(status);
    if let Some(realm) = realm {
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, access::www_authenticate(realm));
    }
    // auth_request при 401 переносит WWW-Authenticate из ответа (в том числе
    // upstream-заголовок) в основной ответ; заголовок не попадает в логи.
    for value in challenge {
        response
            .headers_mut()
            .append(header::WWW_AUTHENTICATE, value.clone());
    }
    response
}

fn hold_guard(response: Response<RespBody>, guard: SlotGuard) -> Response<RespBody> {
    if guard.is_empty() {
        return response;
    }
    let (parts, body) = response.into_parts();
    let body = Held {
        inner: Box::pin(body),
        _guard: guard,
    }
    .boxed();
    Response::from_parts(parts, body)
}

struct Held {
    inner: Pin<Box<RespBody>>,
    _guard: SlotGuard,
}

impl Body for Held {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        self.get_mut().inner.as_mut().poll_frame(cx)
    }
}

#[derive(Clone, Copy)]
struct Gate<'a> {
    sites: &'a [Site],
    max_body: u64,
    max_response_body: u64,
    max_header: usize,
    live: &'a extra::Live,
    https: bool,
    http_vars: &'a HttpVars,
}

/// Итоговое решение `access.check` (статический allowlist значений).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AccessDecision {
    Allow,
    Deny,
    Challenge,
}

impl AccessDecision {
    fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Challenge => "challenge",
        }
    }
}

/// Причина итогового решения `access.check` (статический allowlist значений).
/// `satisfy` — только для агрегата `satisfy all|any` из нескольких проверок.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AccessReason {
    IpRules,
    Basic,
    AuthRequest,
    LimitConn,
    LimitReq,
    Satisfy,
    None,
}

impl AccessReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::IpRules => "ip_rules",
            Self::Basic => "basic",
            Self::AuthRequest => "auth_request",
            Self::LimitConn => "limit_conn",
            Self::LimitReq => "limit_req",
            Self::Satisfy => "satisfy",
            Self::None => "none",
        }
    }
}

/// Отказ с причиной для `access.check`; наружу отдаются только статус и realm.
struct Denial {
    status: StatusCode,
    realm: Option<String>,
    challenge: Vec<header::HeaderValue>,
    reason: AccessReason,
    error_kind: Option<&'static str>,
}

struct Satisfied {
    stop: Option<Denial>,
    reason: AccessReason,
    error_kind: Option<&'static str>,
}

struct ScreenOutcome {
    screened: Screened,
    reason: AccessReason,
    error_kind: Option<&'static str>,
    wait_ms: i64,
}

/// Проверка доступа location. Один `access.check` на вызов; лимиты и
/// `auth_request` — его дочерние фазы. При выключенной трассировке
/// `start_child` возвращает no-op, а IP и заголовки в атрибуты не попадают.
async fn screen(
    access: &crate::access::Access,
    peer: SocketAddr,
    headers: &HeaderMap,
    gate: Gate<'_>,
    run_auth: bool,
) -> Screened {
    screen_with(access, peer, headers, gate, run_auth, None, true).await
}

/// Вариант для основного запроса: `auth_request_set` сохраняет значения в
/// его `Req`. Тесты доступа и вложенный auth-подзапрос передают `None`.
async fn screen_req(
    access: &crate::access::Access,
    peer: SocketAddr,
    headers: &HeaderMap,
    gate: Gate<'_>,
    run_auth: bool,
    req: &mut vars::Req<'_>,
) -> Screened {
    screen_with(access, peer, headers, gate, run_auth, Some(req), true).await
}

/// Повторная access-проверка после внутреннего redirect из try_files/index:
/// auth/IP проверки выполняются заново, но limit_conn/limit_req уже списаны.
async fn screen_req_uncharged(
    access: &crate::access::Access,
    peer: SocketAddr,
    headers: &HeaderMap,
    gate: Gate<'_>,
    req: &mut vars::Req<'_>,
) -> Screened {
    screen_with(access, peer, headers, gate, true, Some(req), false).await
}

/// Как `screen`, но `charge_limits = false` не списывает limit_conn/limit_req
/// повторно: nginx учитывает их один раз на главный запрос, в том числе после
/// внутреннего redirect.
async fn screen_with(
    access: &crate::access::Access,
    peer: SocketAddr,
    headers: &HeaderMap,
    gate: Gate<'_>,
    run_auth: bool,
    req: Option<&mut vars::Req<'_>>,
    charge_limits: bool,
) -> Screened {
    let mut span = trace::start_child("access.check", trace::SpanKind::Internal);
    let context = span.context();
    let outcome = trace::in_context(
        context,
        Box::pin(screen_scoped(
            access,
            peer,
            headers,
            gate,
            run_auth,
            req,
            charge_limits,
        )),
    )
    .await;
    if span.is_recording() {
        let decision = match &outcome.screened.stop {
            None => AccessDecision::Allow,
            Some((StatusCode::UNAUTHORIZED, _)) => AccessDecision::Challenge,
            Some(_) => AccessDecision::Deny,
        };
        span.set_str("decision", decision.as_str());
        span.set_str("reason", outcome.reason.as_str());
        span.set_i64("wait_ms", outcome.wait_ms);
        if let Some((status, _)) = &outcome.screened.stop {
            span.set_i64("http.response.status_code", i64::from(status.as_u16()));
        }
        span.set_str(
            "access.satisfy",
            match access.satisfy {
                Satisfy::All => "all",
                Satisfy::Any => "any",
            },
        );
        if let Some(kind) = outcome.error_kind {
            span.record_error(kind);
        }
    }
    span.finish();
    outcome.screened
}

async fn screen_scoped(
    access: &crate::access::Access,
    peer: SocketAddr,
    headers: &HeaderMap,
    gate: Gate<'_>,
    run_auth: bool,
    mut req: Option<&mut vars::Req<'_>>,
    charge_limits: bool,
) -> ScreenOutcome {
    let client = access::client_ip(peer.ip(), &access.real_ip, headers);
    let client_port = access::client_port(peer, &access.real_ip);
    if !charge_limits {
        let verdict = satisfy(access, client, headers, peer, gate, run_auth, req).await;
        let (stop, challenge) = match verdict.stop {
            Some(denial) => (Some((denial.status, denial.realm)), denial.challenge),
            None => (None, Vec::new()),
        };
        return ScreenOutcome {
            screened: Screened {
                client,
                client_port,
                guard: SlotGuard::default(),
                stop,
                challenge,
            },
            reason: verdict.reason,
            error_kind: verdict.error_kind,
            wait_ms: 0,
        };
    }

    let mut limit_conn = (!access.conn.is_empty())
        .then(|| trace::start_child("access.limit_conn", trace::SpanKind::Internal));
    // Ключи зон вычисляются по шаблону для каждого соединения; пустой
    // ключ (например, переменная ещё не установлена) пропускается внутри
    // acquire_conn.
    let mut conn_keys = Vec::with_capacity(access.conn.len());
    for limit in &access.conn {
        let key = match req.as_mut() {
            Some(req) => req.expand(&limit.zone.key).unwrap_or_default(),
            None => client.to_string(),
        };
        conn_keys.push(key);
    }
    let acquired = access::acquire_conn(access, client, &conn_keys);
    if let Some(mut span) = limit_conn.take() {
        if span.is_recording() {
            span.set_bool("acquired", acquired.is_ok());
            span.set_i64("wait_ms", 0);
            span.set_i64(
                "limit.zones",
                i64::try_from(access.conn.len()).unwrap_or(i64::MAX),
            );
            if let [only] = access.conn.as_slice() {
                span.set_i64("limit.max", i64::try_from(only.limit).unwrap_or(i64::MAX));
                span.set_i64(
                    "limit.declared",
                    i64::try_from(only.zone.declared()).unwrap_or(i64::MAX),
                );
                // Снимок после acquire_conn: allow включает слот этого запроса,
                // deny — сколько слотов уже занято. Ключ не пишется.
                span.set_i64(
                    "limit.active",
                    i64::try_from(only.zone.active(&conn_keys[0])).unwrap_or(i64::MAX),
                );
                span.set_str("limit.key_kind", only.zone.key_kind());
            }
            span.set_bool("limit.dry_run", access.conn_dry_run);
            if acquired.is_err() {
                span.set_i64("http.response.status_code", i64::from(access.conn_status));
                span.record_error("limit");
            }
        }
        span.finish();
    }
    let guard = match acquired {
        Ok(guard) => guard,
        Err(()) => {
            return ScreenOutcome {
                screened: Screened {
                    client,
                    client_port,
                    guard: SlotGuard::default(),
                    stop: Some((status_code(access.conn_status), None)),
                    challenge: Vec::new(),
                },
                reason: AccessReason::LimitConn,
                error_kind: Some("limit"),
                wait_ms: 0,
            };
        }
    };

    let mut limit_req = (!access.req.is_empty())
        .then(|| trace::start_child("access.limit_req", trace::SpanKind::Internal));
    let mut req_keys = Vec::with_capacity(access.req.len());
    for limit in &access.req {
        let key = match req.as_mut() {
            Some(req) => req.expand(&limit.zone.key).unwrap_or_default(),
            None => client.to_string(),
        };
        req_keys.push(key);
    }
    let charged = access::charge_req(access, client, &req_keys);
    if let Some(span) = limit_req.as_mut() {
        if span.is_recording() {
            span.set_i64(
                "limit.zones",
                i64::try_from(access.req.len()).unwrap_or(i64::MAX),
            );
            if let [only] = access.req.as_slice() {
                span.set_i64("limit.burst", i64::from(only.burst));
                span.set_bool("limit.nodelay", only.nodelay);
                span.set_i64(
                    "limit.declared",
                    i64::try_from(only.zone.declared()).unwrap_or(i64::MAX),
                );
                span.set_i64("limit.rate", only.zone.rate());
                span.set_str("limit.key_kind", only.zone.key_kind());
            }
            span.set_bool("limit.dry_run", access.req_dry_run);
        }
    }
    let waits = match charged {
        Ok(waits) => waits,
        Err(()) => {
            if let Some(mut span) = limit_req.take() {
                if span.is_recording() {
                    span.set_bool("allowed", false);
                    span.set_bool("delayed", false);
                    span.set_bool("excess", true);
                    span.set_i64("wait_ms", 0);
                    span.set_i64("http.response.status_code", i64::from(access.req_status));
                    span.record_error("limit");
                }
                span.finish();
            }
            return ScreenOutcome {
                screened: Screened {
                    client,
                    client_port,
                    guard,
                    stop: Some((status_code(access.req_status), None)),
                    challenge: Vec::new(),
                },
                reason: AccessReason::LimitReq,
                error_kind: Some("limit"),
                wait_ms: 0,
            };
        }
    };
    // nginx при нескольких зонах ждёт наибольшую паузу, а не их сумму.
    let longest = waits.iter().copied().max();
    let wait_ms = longest
        .map(|pause| i64::try_from(pause.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    let delayed = !waits.is_empty();
    if let Some(span) = limit_req.as_mut() {
        if span.is_recording() {
            span.set_bool("allowed", true);
            span.set_bool("delayed", delayed);
            span.set_bool("excess", false);
            span.set_i64("wait_ms", wait_ms);
        }
    }
    if let Some(pause) = longest {
        tokio::time::sleep(pause).await;
    }
    if let Some(span) = limit_req.take() {
        span.finish();
    }

    let verdict = satisfy(access, client, headers, peer, gate, run_auth, req).await;
    let (stop, challenge) = match verdict.stop {
        Some(denial) => (Some((denial.status, denial.realm)), denial.challenge),
        None => (None, Vec::new()),
    };
    ScreenOutcome {
        screened: Screened {
            client,
            client_port,
            guard,
            stop,
            challenge,
        },
        reason: verdict.reason,
        error_kind: verdict.error_kind,
        wait_ms,
    }
}

fn status_code(value: u16) -> StatusCode {
    StatusCode::from_u16(value).unwrap_or(StatusCode::SERVICE_UNAVAILABLE)
}

enum Check {
    Off,
    Pass,
    Deny(StatusCode, Option<String>, Vec<header::HeaderValue>),
}

async fn satisfy(
    access: &crate::access::Access,
    client: std::net::IpAddr,
    headers: &HeaderMap,
    peer: SocketAddr,
    gate: Gate<'_>,
    run_auth: bool,
    req: Option<&mut vars::Req<'_>>,
) -> Satisfied {
    let mut denial: Option<Denial> = None;
    let mut effective = 0u32;
    let mut last_reason = AccessReason::None;

    let rules = match access::rules_allow(&access.rules, client) {
        None => Check::Off,
        Some(true) => Check::Pass,
        Some(false) => Check::Deny(StatusCode::FORBIDDEN, None, Vec::new()),
    };
    if !matches!(rules, Check::Off) {
        effective = effective.saturating_add(1);
        last_reason = AccessReason::IpRules;
    }
    if let Some(stop) = fold(
        access.satisfy,
        &mut denial,
        rules,
        AccessReason::IpRules,
        None,
    ) {
        return Satisfied {
            stop,
            reason: AccessReason::IpRules,
            error_kind: None,
        };
    }

    let basic = match &access.basic {
        None => Check::Off,
        Some(auth) if access::basic_ok(auth, headers) => Check::Pass,
        Some(auth) => Check::Deny(
            StatusCode::UNAUTHORIZED,
            Some(auth.realm.clone()),
            Vec::new(),
        ),
    };
    if !matches!(basic, Check::Off) {
        effective = effective.saturating_add(1);
        last_reason = AccessReason::Basic;
    }
    if let Some(stop) = fold(
        access.satisfy,
        &mut denial,
        basic,
        AccessReason::Basic,
        None,
    ) {
        return Satisfied {
            stop,
            reason: AccessReason::Basic,
            error_kind: None,
        };
    }

    let mut sub_error = None;
    let sub = if !run_auth {
        Check::Off
    } else if let Some(uri) = &access.auth_request {
        let mut auth = trace::start_child("access.auth_request", trace::SpanKind::Client);
        let result = trace::in_context(
            auth.context(),
            Box::pin(auth_sub(uri, peer, headers, gate, req.as_deref())),
        )
        .await;
        let status = result.status;
        // nginx вычисляет auth_request_set после завершения подзапроса, но до
        // проверки его статуса: поэтому 2xx/401/403 и даже ошибки upstream
        // успевают сохранить значения (включая заголовки deny-ответа).
        let mut set_error = false;
        if let Some(main) = req {
            if !access.auth_request_sets.is_empty() {
                let path = uri.split('?').next().unwrap_or("/");
                let decoded = percent_decode(path).unwrap_or_else(|_| path.to_string());
                if main
                    .apply_auth_sets(
                        &access.auth_request_sets,
                        &decoded,
                        sub_headers(headers),
                        &result.headers,
                        status,
                        result.upstream,
                    )
                    .is_err()
                {
                    set_error = true;
                }
            }
        }
        let challenge: Vec<header::HeaderValue> = if status == 401 {
            result
                .headers
                .get_all(header::WWW_AUTHENTICATE)
                .iter()
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        let (check, error_kind) = if set_error {
            (
                Check::Deny(StatusCode::INTERNAL_SERVER_ERROR, None, Vec::new()),
                Some("set"),
            )
        } else {
            match status {
                200..300 => (Check::Pass, None),
                401 => (Check::Deny(StatusCode::UNAUTHORIZED, None, challenge), None),
                403 => (Check::Deny(StatusCode::FORBIDDEN, None, Vec::new()), None),
                504 => (
                    Check::Deny(StatusCode::INTERNAL_SERVER_ERROR, None, Vec::new()),
                    Some("timeout"),
                ),
                502 => (
                    Check::Deny(StatusCode::INTERNAL_SERVER_ERROR, None, Vec::new()),
                    Some("connect"),
                ),
                _ => (
                    Check::Deny(StatusCode::INTERNAL_SERVER_ERROR, None, Vec::new()),
                    Some("status"),
                ),
            }
        };
        if auth.is_recording() {
            auth.set_i64("http.response.status_code", i64::from(status));
            if let Some(kind) = error_kind {
                auth.record_error(kind);
            }
        }
        if error_kind.is_some() {
            auth.finish_with("error");
        } else {
            auth.finish_with("complete");
        }
        sub_error = error_kind;
        check
    } else {
        Check::Off
    };
    if !matches!(sub, Check::Off) {
        effective = effective.saturating_add(1);
        last_reason = AccessReason::AuthRequest;
    }
    if let Some(stop) = fold(
        access.satisfy,
        &mut denial,
        sub,
        AccessReason::AuthRequest,
        sub_error,
    ) {
        return Satisfied {
            stop,
            reason: AccessReason::AuthRequest,
            error_kind: sub_error,
        };
    }

    let error_kind = denial.as_ref().and_then(|denial| denial.error_kind);
    let reason = match effective {
        0 => AccessReason::None,
        1 => last_reason,
        _ => AccessReason::Satisfy,
    };
    Satisfied {
        stop: denial,
        reason,
        error_kind,
    }
}

fn fold(
    satisfy: Satisfy,
    denial: &mut Option<Denial>,
    check: Check,
    reason: AccessReason,
    error_kind: Option<&'static str>,
) -> Option<Option<Denial>> {
    match check {
        Check::Off => None,
        Check::Pass => match satisfy {
            Satisfy::Any => Some(None),
            Satisfy::All => None,
        },
        Check::Deny(status, realm, challenge) => match satisfy {
            Satisfy::All => Some(Some(Denial {
                status,
                realm,
                challenge,
                reason,
                error_kind,
            })),
            Satisfy::Any => {
                *denial = Some(prefer_unauthorized(
                    denial.take(),
                    Denial {
                        status,
                        realm,
                        challenge,
                        reason,
                        error_kind,
                    },
                ));
                None
            }
        },
    }
}

fn prefer_unauthorized(previous: Option<Denial>, current: Denial) -> Denial {
    let Denial {
        status,
        realm,
        challenge,
        reason,
        error_kind,
    } = current;
    match previous {
        Some(mut old) if old.status == StatusCode::UNAUTHORIZED => {
            if old.realm.is_none() && realm.is_some() {
                old.realm = realm;
                old.reason = reason;
                old.error_kind = error_kind;
            }
            old.challenge.extend(challenge);
            old
        }
        _ => Denial {
            status,
            realm,
            challenge,
            reason,
            error_kind,
        },
    }
}

/// Что нужно `auth_request_set` после завершения auth-подзапроса: статус и
/// заголовки его ответа. `upstream` различает ответ proxy-локации (для
/// `$upstream_http_*`/`$upstream_status`) и локальный ответ.
struct AuthResult {
    status: u16,
    headers: HeaderMap,
    upstream: bool,
}

impl AuthResult {
    fn plain(status: u16) -> Self {
        Self {
            status,
            headers: HeaderMap::new(),
            upstream: false,
        }
    }
}

async fn auth_sub(
    uri: &str,
    peer: SocketAddr,
    headers: &HeaderMap,
    gate: Gate<'_>,
    parent: Option<&vars::Req<'_>>,
) -> AuthResult {
    let path = uri.split('?').next().unwrap_or("/");
    let decoded = match percent_decode(path) {
        Ok(path) if !path.as_bytes().contains(&0) => path,
        _ => return AuthResult::plain(400),
    };
    let host = host_name(headers);
    let Some(site) = select_site(gate.sites, host.as_deref()) else {
        return AuthResult::plain(404);
    };
    if site.redirect.is_some() {
        return AuthResult::plain(404);
    }
    let Some(location) = select_location(&site.locations, &decoded) else {
        return AuthResult::plain(404);
    };
    // auth_request — внутренний подзапрос; он всегда идёт методом GET и, как
    // в nginx, вправе попасть в internal-location. Для GET действует
    // limit_except-политика этого location.
    let effective_access = location.access.for_method(Method::GET.as_str());
    let screened = Box::pin(screen(&effective_access, peer, headers, gate, false)).await;
    if let Some((status, realm)) = &screened.stop {
        let response = deny_response(*status, realm.as_deref(), &screened.challenge);
        return AuthResult {
            status: status.as_u16(),
            headers: response.headers().clone(),
            upstream: false,
        };
    }
    let client_peer = SocketAddr::new(screened.client, screened.client_port);
    let resolved_bind;
    let proxy = if let Some(proxy) = &location.proxy {
        match resolve_auth_bind(
            proxy,
            location,
            uri,
            &decoded,
            headers,
            gate,
            site,
            parent,
            screened.client,
            screened.client_port,
        ) {
            Ok(Some(resolved)) => {
                resolved_bind = resolved;
                Some(resolved_bind.as_ref())
            }
            Ok(None) => Some(proxy),
            Err(()) => {
                return AuthResult {
                    status: 502,
                    headers: HeaderMap::new(),
                    upstream: true,
                };
            }
        }
    } else {
        None
    };
    let headers = sub_headers(headers);
    let upstream = location.proxy.is_some();
    let response = if let Some(proxy) = proxy {
        // Box: drive апстрима auth_request в debug держит крупный кадр
        // вместе с auth_sub и разрешённым Proxy.
        Box::pin(crate::proxy::forward_empty(
            Method::GET,
            uri,
            headers,
            &location.kind,
            proxy,
            crate::proxy::Ctx {
                peer: client_peer,
                max_body: gate.max_body,
                max_header: gate.max_header,
                client_body: location.reply.client_body.clone(),
                cache_key: None,
                mirror_hop: true,
                slice: location.reply.slice,
                cache_bypass: false,
                cache_no_cache: false,
                https: gate.https,
                server_name: String::new(),
                server_addr: String::new(),
                server_port: 0,
                request_id: String::new(),
                cache_refresh: false,
            },
            &decoded,
        ))
        .await
    } else {
        sub_file(
            location,
            &decoded,
            &headers,
            gate.https,
            gate.live,
            gate.max_response_body,
        )
        .await
    };
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    drop(response);
    drop(screened.guard);
    AuthResult {
        status,
        headers,
        upstream,
    }
}

/// Expand a variable `proxy_bind` on the auth location with a request
/// variable set: client address, auth URI/args, headers, `HttpVars`, auth
/// `set`, and parent assigned values when the parent `Req` is present.
#[allow(clippy::too_many_arguments)]
fn resolve_auth_bind(
    proxy: &crate::proxy::Proxy,
    location: &Location,
    uri: &str,
    decoded: &str,
    headers: &HeaderMap,
    gate: Gate<'_>,
    site: &Site,
    parent: Option<&vars::Req<'_>>,
    client: std::net::IpAddr,
    client_port: u16,
) -> Result<Option<Box<crate::proxy::Proxy>>, ()> {
    if !matches!(proxy.bind, Some(crate::proxy::ProxyBindSpec::Variable(_))) {
        return Ok(None);
    }
    let mut req = Box::new(auth_bind_req(
        uri,
        decoded,
        headers,
        gate,
        site,
        parent,
        client,
        client_port,
    ));
    if !location.script.is_empty()
        && matches!(
            vars::run_ops(&location.script, &mut req, location.rewrite_log),
            Effect::BadRequest
        )
    {
        return Err(());
    }
    proxy.resolve_bind_with_req(&mut req)
}

#[allow(clippy::too_many_arguments)]
fn auth_bind_req<'a>(
    uri: &str,
    decoded: &str,
    headers: &HeaderMap,
    gate: Gate<'a>,
    site: &Site,
    parent: Option<&vars::Req<'_>>,
    client: std::net::IpAddr,
    client_port: u16,
) -> vars::Req<'a> {
    let args = uri
        .split_once('?')
        .map(|(_, query)| query.to_string())
        .unwrap_or_default();
    let mut req = if let Some(parent) = parent {
        let mut req = vars::Req::from_parts(
            vars::Parts {
                uri: decoded.to_string(),
                args,
                request_uri: uri.to_string(),
                host: parent.host.clone(),
                remote_addr: parent.remote_addr.clone(),
                scheme: parent.scheme.clone(),
                method: Method::GET.as_str().to_string(),
                server_name: parent.server_name.clone(),
                content_length: String::new(),
                protocol: parent.protocol.clone(),
                remote_port: parent.remote_port.clone(),
                server_addr: parent.server_addr.clone(),
                server_port: parent.server_port.clone(),
                https: parent.https,
                request_id: parent.request_id.clone(),
                request_length: parent.request_length,
            },
            headers.clone(),
            gate.http_vars,
        );
        req.inherit_assigned(parent);
        req
    } else {
        let host = host_name(headers).unwrap_or_default();
        let server_name = if site.names.iter().any(|name| name == &host) {
            host.clone()
        } else {
            site.names.first().cloned().unwrap_or_default()
        };
        vars::Req::from_parts(
            vars::Parts {
                uri: decoded.to_string(),
                args,
                request_uri: uri.to_string(),
                host,
                remote_addr: client.to_string(),
                scheme: if gate.https { "https" } else { "http" }.to_string(),
                method: Method::GET.as_str().to_string(),
                server_name,
                content_length: String::new(),
                protocol: "HTTP/1.1".to_string(),
                remote_port: client_port.to_string(),
                server_addr: String::new(),
                server_port: "0".to_string(),
                https: gate.https,
                request_id: String::new(),
                request_length: 0,
            },
            headers.clone(),
            gate.http_vars,
        )
    };
    req.internal_request = true;
    req
}

fn sub_headers(headers: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    for (name, value) in headers.iter() {
        if name == header::CONTENT_LENGTH
            || name == header::TRANSFER_ENCODING
            || name == header::CONNECTION
            || name == header::EXPECT
        {
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    out
}

async fn sub_file(
    location: &Location,
    decoded: &str,
    headers: &HeaderMap,
    https: bool,
    live: &extra::Live,
    max_body: u64,
) -> Response<RespBody> {
    let xslt_values = extra::xslt_values(&location.extra, None);
    static_answer(
        location,
        decoded,
        FileRead {
            head: false,
            query: None,
            max_body,
            xslt: &xslt_values,
        },
        headers,
        https,
        live,
        &location.reply,
    )
    .await
}

fn plain(response: Response<RespBody>, reply: Reply, proxied: bool) -> Routed {
    Routed {
        response,
        reply,
        proxied,
        auth_vars: HashMap::new(),
        otel: None,
    }
}

fn method_not_allowed() -> Response<RespBody> {
    method_denied(extra::DavMethods::default())
}

fn method_denied(dav: extra::DavMethods) -> Response<RespBody> {
    let mut response = text_response(StatusCode::METHOD_NOT_ALLOWED);
    if let Ok(value) = header::HeaderValue::from_str(&dav.allow_header()) {
        response.headers_mut().insert(header::ALLOW, value);
    }
    response
}

#[allow(clippy::too_many_arguments)]
fn request_state<'a>(
    ask: &Ask,
    peer: SocketAddr,
    site: &Site,
    https: bool,
    http_vars: &'a HttpVars,
    host: Option<&str>,
    decoded: &str,
    version: Version,
    local: SocketAddr,
    request_id: u64,
) -> vars::Req<'a> {
    let client = access::client_ip(peer.ip(), &site.access.real_ip, &ask.headers);
    let host = host.unwrap_or("").to_string();
    let server_name = if site.names.iter().any(|name| name == &host) {
        host.clone()
    } else {
        site.names.first().cloned().unwrap_or_default()
    };
    let args = ask.uri.query().unwrap_or("").to_string();
    let mut request_uri = ask.uri.path().to_string();
    if !args.is_empty() {
        request_uri.push('?');
        request_uri.push_str(&args);
    }
    let content_length = ask
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_string();
    let protocol = request_protocol_line(version).to_string();
    let target = ask
        .uri
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or_else(|| ask.uri.path());
    let request_length = request_length_estimate(&ask.method, target, version, &ask.headers);
    vars::Req::from_parts(
        vars::Parts {
            uri: decoded.to_string(),
            args,
            request_uri,
            host,
            remote_addr: client.to_string(),
            scheme: if https { "https" } else { "http" }.to_string(),
            method: ask.method.as_str().to_string(),
            server_name,
            content_length,
            protocol,
            remote_port: access::client_port(peer, &site.access.real_ip).to_string(),
            server_addr: local.ip().to_string(),
            server_port: local.port().to_string(),
            https,
            request_id: format!("{request_id:016x}"),
            request_length,
        },
        ask.headers.clone(),
        http_vars,
    )
}

fn location_index(locations: &[Location], path: &str) -> Option<usize> {
    let chosen = select_location(locations, path)?;
    locations
        .iter()
        .position(|location| std::ptr::eq(location, chosen))
}

fn effect_response(effect: Effect, req: &vars::Req<'_>) -> Response<RespBody> {
    match effect {
        Effect::Redirect { status } => redirect_to(status, &req.redirect_location),
        Effect::Body { status } => literal_response(status, &req.body_text),
        Effect::BadRequest => text_response(StatusCode::BAD_REQUEST),
        Effect::Fallthrough | Effect::Break | Effect::Last => {
            text_response(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

fn redirect_to(status: u16, location: &str) -> Response<RespBody> {
    let Ok(status) = StatusCode::from_u16(status) else {
        return text_response(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let Ok(value) = header::HeaderValue::from_str(location) else {
        return text_response(StatusCode::BAD_REQUEST);
    };
    let bytes = Bytes::from("перенаправление\n");
    let len = bytes.len();
    let mut response = Response::new(empty_full(bytes));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(header::LOCATION, value);
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    if let Ok(length) = header::HeaderValue::from_str(&len.to_string()) {
        headers.insert(header::CONTENT_LENGTH, length);
    }
    response
}

fn literal_response(status: u16, body: &str) -> Response<RespBody> {
    let Ok(status) = StatusCode::from_u16(status) else {
        return text_response(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let bytes = Bytes::from(body.to_string());
    let len = bytes.len();
    let mut response = Response::new(empty_full(bytes));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    if let Ok(value) = header::HeaderValue::from_str(&len.to_string()) {
        headers.insert(header::CONTENT_LENGTH, value);
    }
    response
}

/// Заголовок `add_header`, значение которого зависит от
/// `$upstream_cache_status`: его нельзя вычислить до похода в proxy.
struct DeferredHeader {
    index: usize,
    name: String,
    value: vars::Template,
    always: bool,
}

const SSI_SNAPSHOT_MAX_HEADERS: usize = 128;
const SSI_SNAPSHOT_MAX_BYTES: usize = 64 * 1024;

/// Snapshot request headers for SSI `$http_*` lookups. This is intentionally a
/// bounded copy of every header value (nginx exposes Authorization/Cookie too);
/// names use nginx's lower-case `-` -> `_` form and duplicates join with ", ".
fn ssi_request_headers_snapshot(headers: &HeaderMap) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut bytes = 0usize;
    for (name, value) in headers.iter() {
        let Ok(text) = value.to_str() else {
            continue;
        };
        let normalized: String = name
            .as_str()
            .bytes()
            .map(|byte| {
                let byte = if byte == b'-' {
                    b'_'
                } else {
                    byte.to_ascii_lowercase()
                };
                char::from(byte)
            })
            .collect();
        if let Some((_, existing)) = out
            .iter_mut()
            .find(|(key, _)| key.as_str() == normalized.as_str())
        {
            let extra = 2usize.saturating_add(text.len());
            if bytes.saturating_add(extra) > SSI_SNAPSHOT_MAX_BYTES {
                continue;
            }
            existing.push_str(", ");
            existing.push_str(text);
            bytes += extra;
            continue;
        }
        if out.len() >= SSI_SNAPSHOT_MAX_HEADERS {
            continue;
        }
        let needed = normalized.len().saturating_add(text.len());
        if bytes.saturating_add(needed) > SSI_SNAPSHOT_MAX_BYTES {
            continue;
        }
        bytes += needed;
        out.push((normalized, text.to_string()));
    }
    out
}

fn bake_reply(reply: &Reply, req: &mut vars::Req<'_>, request_headers: &HeaderMap) -> Reply {
    bake_reply_with(reply, req, request_headers, false).0
}

fn bake_reply_with(
    reply: &Reply,
    req: &mut vars::Req<'_>,
    request_headers: &HeaderMap,
    defer_cache_status: bool,
) -> (Reply, Vec<DeferredHeader>) {
    let mut out = reply.clone();
    let mut headers = Vec::new();
    let mut deferred = Vec::new();
    let owned: Vec<AddHeader> = reply.headers.clone();
    let extra = req.extra.clone();
    for item in &owned {
        bake_or_defer(
            &item.name,
            &item.value,
            item.always,
            req,
            defer_cache_status,
            &mut headers,
            &mut deferred,
        );
    }
    let mut trailers = Vec::new();
    for item in &reply.trailers {
        if let Some(trailer) = bake_header(&item.name, &item.value, item.always, req) {
            trailers.push(trailer);
        }
    }
    out.trailers = trailers;
    for item in &extra {
        bake_or_defer(
            &item.name,
            &item.value,
            item.always,
            req,
            defer_cache_status,
            &mut headers,
            &mut deferred,
        );
    }
    out.headers = headers;
    out.body.doc_uri = req.uri.clone();
    let document_root = req.get("document_root");
    out.body.set_ssi_request_snapshot(
        req.uri.clone(),
        req.args.clone(),
        req.request_uri.clone(),
        req.method.clone(),
        document_root,
        ssi_request_headers_snapshot(request_headers),
    );
    if !out.body.sub_filters.is_empty() {
        let mut baked = Vec::with_capacity(out.body.sub_filters.len());
        for pair in &out.body.sub_filters {
            // nginx: complex value обеих частей раскрывается на запрос;
            // раскрытый шаблон поиска дополнительно приводится к нижнему
            // регистру (сравнение всегда регистронезависимое).
            let (Ok(search), Ok(replacement)) =
                (req.expand(&pair.search), req.expand(&pair.replacement))
            else {
                continue;
            };
            baked.push(crate::config::SubFilter {
                search: vars::Template::literal(search.to_ascii_lowercase()),
                replacement: vars::Template::literal(replacement),
            });
        }
        out.body.sub_filters = baked;
    }
    (out, deferred)
}

fn bake_or_defer(
    name: &str,
    value: &vars::Template,
    always: bool,
    req: &mut vars::Req<'_>,
    defer_cache_status: bool,
    headers: &mut Vec<AddHeader>,
    deferred: &mut Vec<DeferredHeader>,
) {
    if defer_cache_status && value.mentions("upstream_cache_status") {
        deferred.push(DeferredHeader {
            index: headers.len(),
            name: name.to_string(),
            value: value.clone(),
            always,
        });
        // Пока оставляем шаблон; до вызова polish он будет заменён
        // вычисленным литералом (apply_add_headers не умеет шаблоны).
        headers.push(AddHeader {
            name: name.to_string(),
            value: value.clone(),
            always,
        });
        return;
    }
    if let Some(header) = bake_header(name, value, always, req) {
        headers.push(header);
    }
}

/// Подставить `$upstream_cache_status` в отложенные add_header после
/// получения ответа proxy. Ошибка раскрытия/проверки значения — заголовок
/// опускается (как и для обычного bake_header).
fn finish_deferred_headers(
    reply: &mut Reply,
    deferred: &[DeferredHeader],
    req: &mut vars::Req<'_>,
) {
    for item in deferred {
        let Some(slot) = reply.headers.get_mut(item.index) else {
            continue;
        };
        match bake_header(&item.name, &item.value, item.always, req) {
            Some(header) => *slot = header,
            // apply_add_headers пропускает значения с NUL.
            None => slot.value = vars::Template::literal("\0"),
        }
    }
}

fn bake_header(
    name: &str,
    value: &vars::Template,
    always: bool,
    req: &mut vars::Req<'_>,
) -> Option<AddHeader> {
    let text = req.expand(value).ok()?;
    if text.bytes().any(|byte| matches!(byte, b'\r' | b'\n' | 0)) {
        return None;
    }
    if header::HeaderValue::from_str(&text).is_err() {
        return None;
    }
    Some(AddHeader {
        name: name.to_string(),
        value: vars::Template::literal(text),
        always,
    })
}

fn retarget(
    mut request: Request<Incoming>,
    path: &str,
    args: &str,
) -> Result<Request<Incoming>, Response<RespBody>> {
    let next = if args.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{args}")
    };
    let Ok(uri) = next.parse() else {
        return Err(text_response(StatusCode::BAD_REQUEST));
    };
    *request.uri_mut() = uri;
    Ok(request)
}

fn host_name(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(header::HOST)?.to_str().ok()?;
    let name = if let Some(rest) = value.strip_prefix('[') {
        rest.split_once(']')?.0
    } else {
        value.split_once(':').map(|(host, _)| host).unwrap_or(value)
    };
    if name.is_empty() {
        return None;
    }
    Some(name.to_ascii_lowercase())
}

fn select_site<'a>(sites: &'a [Site], host: Option<&str>) -> Option<&'a Site> {
    if let Some(host) = host {
        if let Some(site) = sites
            .iter()
            .find(|site| site.names.iter().any(|name| name == host))
        {
            return Some(site);
        }
    }
    sites.iter().find(|site| site.default)
}

fn proxy_cache_key(proxy: &crate::proxy::Proxy, req: &mut vars::Req<'_>) -> Option<String> {
    proxy.cache.as_ref()?;
    req.bind("proxy_host", proxy.host_label.clone());
    req.expand(&proxy.cache_key).ok()
}

/// Условие `proxy_cache_bypass`/`proxy_no_cache`: истинно, если хотя бы один
/// аргумент после раскрытия request-time переменных непуст и не равен "0".
/// Вычисляется один раз перед походом в upstream (снимок на запрос).
fn cache_predicate(
    proxy: &crate::proxy::Proxy,
    conditions: &[vars::Template],
    req: &mut vars::Req<'_>,
) -> bool {
    if proxy.cache.is_none() {
        return false;
    }
    conditions.iter().any(
        |condition| matches!(req.expand(condition), Ok(value) if !value.is_empty() && value != "0"),
    )
}

fn mirror_dest(
    proxy: &crate::proxy::Proxy,
    locations: &[Location],
    req: &mut vars::Req<'_>,
    authorized: bool,
) -> Option<crate::proxy::MirrorDest> {
    let spec = proxy.mirror.as_ref()?;
    let path = spec.uri.split('?').next().unwrap_or("/").to_string();
    let location = select_location(locations, &path)?;
    let target = location.proxy.clone()?;
    let raw = if spec.uri.contains('?') {
        spec.uri.clone()
    } else if req.args.is_empty() {
        path.clone()
    } else {
        format!("{path}?{}", req.args)
    };
    let saved_uri = req.uri.clone();
    let saved_request = req.request_uri.clone();
    req.uri = path.clone();
    req.request_uri = raw.clone();
    let cache_key = if authorized || target.cache.is_none() {
        None
    } else {
        req.bind("proxy_host", target.host_label.clone());
        req.expand(&target.cache_key).ok()
    };
    let cache_bypass = if authorized || target.cache.is_none() {
        false
    } else {
        cache_predicate(&target, &target.cache_bypass, req)
    };
    let cache_no_cache = if authorized || target.cache.is_none() {
        false
    } else {
        cache_predicate(&target, &target.cache_no_cache, req)
    };
    // Шаблоны заголовков/метода/тела зеркала раскрываются в контексте URI
    // зеркального подзапроса (`$uri` уже подменён выше). Ошибка раскрытия
    // пропускает зеркало, но не основной ответ.
    let target = match target.resolve_bind_with_req(req) {
        Ok(Some(resolved)) => *resolved,
        Ok(None) => target,
        Err(()) => {
            req.uri = saved_uri;
            req.request_uri = saved_request;
            return None;
        }
    };
    let target = match resolve_proxy_request(&target, req, false) {
        Ok(Some(resolved)) => resolved,
        Ok(None) => target,
        Err(()) => {
            req.uri = saved_uri;
            req.request_uri = saved_request;
            return None;
        }
    };
    req.uri = saved_uri;
    req.request_uri = saved_request;
    Some(crate::proxy::MirrorDest {
        kind: location.kind.clone(),
        proxy: target,
        slice: location.reply.slice,
        cache_key,
        cache_bypass,
        cache_no_cache,
        raw,
        path,
    })
}

/// Раскрыть шаблонные `proxy_set_header` / `proxy_method` / `proxy_set_body`
/// после access-фазы (включая `auth_request_set`). Legacy-значения
/// (`$proxy_host`, `$remote_addr`, `$http_*`, ...) остаются `HeaderVal` и
/// вычисляются в `proxy::protocol`. `Ok(None)` — раскрывать нечего.
fn resolve_proxy_request(
    proxy: &crate::proxy::Proxy,
    req: &mut vars::Req<'_>,
    inject_otel: bool,
) -> Result<Option<crate::proxy::Proxy>, ()> {
    use crate::proxy::{HeaderVal, ProxyBody, ProxyMethod, SetHeader};
    let injection = if inject_otel {
        req.otel_injection()
    } else {
        None
    };
    let needs = matches!(proxy.method, Some(ProxyMethod::Template(_)))
        || matches!(proxy.set_body, Some(ProxyBody::Template(_)))
        || proxy.headers.iter().any(|set| set.template.is_some());
    if !needs && injection.is_none() {
        return Ok(None);
    }
    let mut resolved = proxy.clone();
    if let Some(ProxyMethod::Template(template)) = &resolved.method {
        let text = req.expand(template)?;
        let method = Method::from_bytes(text.as_bytes()).map_err(|_| ())?;
        resolved.method = Some(ProxyMethod::Literal(method));
    }
    if let Some(ProxyBody::Template(template)) = &resolved.set_body {
        let text = req.expand(template)?;
        resolved.set_body = Some(ProxyBody::Literal(Bytes::from(text)));
    }
    for set in &mut resolved.headers {
        if let Some(template) = &set.template {
            let text = req.expand(template)?;
            set.value = HeaderVal::Literal(text);
            set.template = None;
        }
    }
    if let Some(injection) = injection {
        // OTel добавляет свои заголовки последними (как nginx-otel после
        // proxy_set_header), поэтому они перекрывают статический конфиг.
        resolved.headers_custom = true;
        for (name, value) in injection.pairs() {
            resolved.headers.push(SetHeader {
                name,
                value: HeaderVal::Literal(value),
                template: None,
            });
        }
    }
    Ok(Some(resolved))
}

pub(crate) fn select_location<'a>(locations: &'a [Location], path: &str) -> Option<&'a Location> {
    let mut best_prefix: Option<(usize, bool, &Location)> = None;
    for location in locations {
        match &location.kind {
            LocationKind::Exact(exact) if exact == path => return Some(location),
            LocationKind::Prefix {
                path: prefix,
                skip_regex,
            } if prefix_matches(prefix, path) => {
                let replace = best_prefix
                    .map(|(len, _, _)| prefix.len() > len)
                    .unwrap_or(true);
                if replace {
                    best_prefix = Some((prefix.len(), *skip_regex, location));
                }
            }
            _ => {}
        }
    }
    if let Some((_, true, location)) = best_prefix {
        return Some(location);
    }
    for location in locations {
        if let LocationKind::Regex { compiled, .. } = &location.kind {
            if compiled.is_match(path) {
                return Some(location);
            }
        }
    }
    best_prefix.map(|(_, _, location)| location)
}

fn prefix_matches(prefix: &str, path: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/');
    }
    if prefix.ends_with('/') {
        return path.starts_with(prefix);
    }
    path == prefix || (path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/'))
}

fn mapped_path(base: &FileBase, kind: &LocationKind, decoded: &str) -> Result<String, StatusCode> {
    match base {
        FileBase::Root(_) => Ok(decoded.to_string()),
        FileBase::Alias(_) => match kind {
            LocationKind::Regex { .. } => Err(StatusCode::INTERNAL_SERVER_ERROR),
            LocationKind::Exact(path) => {
                // Обычно exact-URI совпадает с путём location и даёт `/`;
                // после try_files r->uri может быть `path + candidate`, как в
                // nginx alias-location (`alias` = длина имени location).
                match decoded.strip_prefix(path.as_str()) {
                    Some("") | None => Ok("/".to_string()),
                    Some(rest) if rest.starts_with('/') => Ok(rest.to_string()),
                    // exact "/" + alias: nginx склеивает имя location ("/")
                    // с относительным путём файла, поэтому остаток без
                    // ведущего слеша — это путь внутри alias.
                    Some(rest) => Ok(format!("/{rest}")),
                }
            }
            LocationKind::Prefix { path, .. } => {
                Ok(strip_location_prefix(path, decoded).to_string())
            }
        },
    }
}

fn strip_location_prefix<'a>(prefix: &str, path: &'a str) -> &'a str {
    if prefix == "/" {
        return path;
    }
    if path == prefix {
        return "/";
    }
    path.strip_prefix(prefix).unwrap_or("/")
}

struct FileRead<'a> {
    head: bool,
    query: Option<&'a str>,
    max_body: u64,
    xslt: &'a [(String, String)],
}

async fn static_answer(
    location: &Location,
    target_uri: &str,
    read: FileRead<'_>,
    headers: &HeaderMap,
    https: bool,
    live: &extra::Live,
    reply: &Reply,
) -> Response<RespBody> {
    let head = read.head;
    let referer = match headers.get(header::REFERER) {
        None => None,
        Some(value) => Some(value.to_str().unwrap_or("")),
    };
    if extra::referer_blocked(&location.extra, referer) {
        return text_response(StatusCode::FORBIDDEN);
    }
    if location.extra.stub_status {
        return page_response(
            StatusCode::OK,
            "text/plain; charset=utf-8",
            extra::stub_body(live),
            head,
        );
    }
    let path = if let Some(secret) = &location.extra.secure {
        match extra::unlock_uri(target_uri, secret) {
            Ok(path) => path,
            Err(()) => return text_response(StatusCode::FORBIDDEN),
        }
    } else {
        target_uri.to_string()
    };
    let Some(files) = &location.files else {
        return text_response(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let mut relative = match mapped_path(&files.base, &location.kind, &path) {
        Ok(relative) => relative,
        Err(status) => return error_response(files, status, head, reply, headers).await,
    };
    // Совместимость: exact-location не перенаправляется на `path/` (такой URI
    // уже не попал бы в него). Если его URI отображается на каталог, отдаём
    // первый существующий index статически, как это делал прежний runtime.
    if matches!(location.kind, LocationKind::Exact(_)) && !path.ends_with('/') {
        if let Ok(base) = cached_root(files.base.path()).await {
            if let Ok(directory) = join_decoded(&base, &relative) {
                if existing_dir_checked(&reply.core, &base, &directory)
                    .await
                    .unwrap_or(false)
                {
                    for name in &files.index {
                        if name.starts_with('/') {
                            continue;
                        }
                        let candidate_uri = format!("{}/{}", path.trim_end_matches('/'), name);
                        let Ok(candidate_rel) =
                            mapped_path(&files.base, &location.kind, &candidate_uri)
                        else {
                            continue;
                        };
                        let Ok(candidate) = join_decoded(&base, &candidate_rel) else {
                            continue;
                        };
                        if existing_file_checked(&reply.core, &base, &candidate)
                            .await
                            .unwrap_or(None)
                            .is_some()
                        {
                            relative = candidate_rel;
                            break;
                        }
                    }
                }
            }
        }
    }
    let response = open_mapped(
        files,
        &relative,
        &location.extra,
        &path,
        read,
        reply,
        headers,
    )
    .await;
    stamp_userid(response, &location.extra, https, headers)
}

async fn open_mapped(
    files: &Files,
    relative: &str,
    spec: &extra::Extra,
    uri: &str,
    read: FileRead<'_>,
    reply: &Reply,
    headers: &HeaderMap,
) -> Response<RespBody> {
    let mut open = trace::start_child("static.open", trace::SpanKind::Internal);
    if open.is_recording() {
        open.set_str("url.path", relative.to_string());
    }
    let response = open_mapped_inner(files, relative, spec, uri, read, reply, headers).await;
    let status = response.status();
    if open.is_recording() {
        open.set_i64("http.response.status_code", i64::from(status.as_u16()));
        if let Some(len) = response
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<i64>().ok())
        {
            open.set_i64("http.response.body.size", len);
        }
        if status == StatusCode::NOT_FOUND {
            open.record_error("not_found");
        } else if status.is_server_error() {
            open.record_error("static_open");
        } else if status.is_client_error() {
            open.record_error("bad_request");
        } else {
            open.set_bool("static.found", true);
        }
    }
    open.finish();
    response
}

async fn open_mapped_inner(
    files: &Files,
    relative: &str,
    spec: &extra::Extra,
    uri: &str,
    read: FileRead<'_>,
    reply: &Reply,
    headers: &HeaderMap,
) -> Response<RespBody> {
    let FileRead {
        head,
        query,
        max_body,
        xslt,
    } = read;
    let base = match cached_root(files.base.path()).await {
        Ok(base) => base,
        Err(()) => return error_response(files, StatusCode::NOT_FOUND, head, reply, headers).await,
    };
    let candidate = match join_decoded(&base, relative) {
        Ok(path) => path,
        Err(status) => return error_response(files, status, head, reply, headers).await,
    };
    let resolved = match resolve_under_checked(&reply.core, &base, &candidate).await {
        Ok(Some((path, file_type))) => Some((path, file_type)),
        Ok(None) => None,
        Err(status) => return error_response(files, status, head, reply, headers).await,
    };
    let is_dir = resolved
        .as_ref()
        .map(|(_, file_type)| file_type.is_dir())
        .unwrap_or(false);
    if is_dir && spec.random_index {
        return match extra::random_regular(&base, &candidate).await {
            Ok(path) => file_response(&base, path, head, StatusCode::OK, reply, headers).await,
            Err(status) => text_response(status),
        };
    }
    if is_dir {
        if spec.autoindex {
            return match extra::autoindex(&base, &candidate, uri, query, spec).await {
                Ok(page) => page_response(StatusCode::OK, page.content_type, page.body, head),
                Err(status) => error_response(files, status, head, reply, headers).await,
            };
        }
        // Каталог существует, но index не найден (index-модуль вернул
        // NGX_DECLINED): nginx отдаёт 403, если autoindex выключен.
        return error_response(files, StatusCode::FORBIDDEN, head, reply, headers).await;
    }
    let is_file = resolved
        .as_ref()
        .map(|(_, file_type)| file_type.is_file())
        .unwrap_or(false);
    if !is_file || relative.ends_with('/') {
        // `/file/` (завершающий слеш у обычного файла) — не файл: ENOTDIR.
        return error_response(files, StatusCode::NOT_FOUND, head, reply, headers).await;
    }
    let file = resolved.expect("is_file").0;
    if let Some(response) = media_response(&file, spec, query, head).await {
        return response;
    }
    if spec.image != extra::ImageFilter::Off {
        return filtered_file(&file, spec, head, max_body).await;
    }
    let content_kind = content_type(&file, &reply.types);
    if !spec.xslt.is_empty() && type_matches(content_kind, &spec.xslt_types) {
        return transformed_file(&file, spec, xslt, head, max_body, reply, headers).await;
    }
    file_response(&base, file, head, StatusCode::OK, reply, headers).await
}

fn stamp_userid(
    mut response: Response<RespBody>,
    spec: &extra::Extra,
    https: bool,
    headers: &HeaderMap,
) -> Response<RespBody> {
    let cookie = headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok());
    let Some(value) = extra::userid_cookie(&spec.userid, https, cookie) else {
        return response;
    };
    if let Ok(value) = header::HeaderValue::from_str(&value) {
        response.headers_mut().insert(header::SET_COOKIE, value);
    }
    response
}

async fn dav_answer(
    location: &Location,
    target_uri: &str,
    ask: &Ask,
    carried: Option<Request<Incoming>>,
    max_body: u64,
    https: bool,
    read_timeout: Duration,
) -> Response<RespBody> {
    let path = match opened_path(location, target_uri, &ask.headers) {
        Ok(path) => path,
        Err(status) => return text_response(status),
    };
    let response = match ask.method.as_str() {
        "PUT" => {
            dav_put(
                location,
                &path,
                &ask.headers,
                carried,
                max_body,
                read_timeout,
            )
            .await
        }
        "DELETE" => dav_delete(location, &path).await,
        "MKCOL" => dav_mkcol(location, &path, &ask.headers).await,
        "COPY" => dav_transfer(location, &path, &ask.headers, false).await,
        "MOVE" => dav_transfer(location, &path, &ask.headers, true).await,
        "PROPFIND" => {
            dav_propfind(
                location,
                &path,
                &ask.headers,
                carried,
                max_body,
                read_timeout,
            )
            .await
        }
        _ => method_denied(location.extra.dav),
    };
    stamp_userid(response, &location.extra, https, &ask.headers)
}

fn opened_path(
    location: &Location,
    target_uri: &str,
    headers: &HeaderMap,
) -> Result<String, StatusCode> {
    let referer = match headers.get(header::REFERER) {
        None => None,
        Some(value) => Some(value.to_str().unwrap_or("")),
    };
    if extra::referer_blocked(&location.extra, referer) {
        return Err(StatusCode::FORBIDDEN);
    }
    if let Some(secret) = &location.extra.secure {
        extra::unlock_uri(target_uri, secret).map_err(|_| StatusCode::FORBIDDEN)
    } else {
        Ok(target_uri.to_string())
    }
}

fn relative_of(
    location: &Location,
    path: &str,
) -> Result<(std::path::PathBuf, String), StatusCode> {
    let files = location
        .files
        .as_ref()
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    let relative = mapped_path(&files.base, &location.kind, path)?;
    Ok((files.base.path().to_path_buf(), relative))
}

fn one_text<'a>(headers: &'a HeaderMap, name: &'static str) -> Result<Option<&'a str>, ()> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(());
    }
    first.to_str().map(Some).map_err(|_| ())
}

async fn dav_put(
    location: &Location,
    path: &str,
    headers: &HeaderMap,
    carried: Option<Request<Incoming>>,
    max_body: u64,
    read_timeout: Duration,
) -> Response<RespBody> {
    let declared = match content_length(headers) {
        Ok(Some(len)) if len <= max_body => Some(len),
        Ok(Some(_)) => return text_response(StatusCode::PAYLOAD_TOO_LARGE),
        Ok(None) => None,
        Err(()) => return text_response(StatusCode::BAD_REQUEST),
    };
    if declared.is_some_and(|len| len > 0) && carried.is_none() {
        return text_response(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let (root, relative) = match relative_of(location, path) {
        Ok(pair) => pair,
        Err(status) => return text_response(status),
    };
    let access = location.extra.dav_access;
    if let Some(len) = declared {
        // Content-Length: прежний потоковый путь без буферизации клиентского
        // тела в client_body_temp_path.
        let put =
            match extra::begin_put(&root, &relative, location.extra.create_parents, access).await {
                Ok(put) => put,
                Err(status) => return text_response(status),
            };
        if len > 0 {
            let Some(request) = carried else {
                drop(put);
                return text_response(StatusCode::PAYLOAD_TOO_LARGE);
            };
            if let Err(status) = write_put(&put, request.into_body(), len).await {
                drop(put);
                return text_response(status);
            }
        }
        return commit_put(put).await;
    }
    // Без Content-Length: HTTP/1.1 Transfer-Encoding: chunked или HTTP/2 DATA.
    // В H3 тело сюда не передаётся; HTTP/1.1 без CL и TE, как и раньше,
    // отвергается 413.
    let Some(request) = carried else {
        return text_response(StatusCode::PAYLOAD_TOO_LARGE);
    };
    let framed = request.version() == Version::HTTP_2
        || header_has_token(headers, header::TRANSFER_ENCODING, "chunked");
    if !framed {
        return text_response(StatusCode::PAYLOAD_TOO_LARGE);
    }
    // Сначала читаем тело общим client-body буфером: лимит действует по
    // фактическим байтам, большие тела уходят в client_body_temp_path и
    // удаляются при успехе, ошибке и обрыве. Назначение до конца чтения не
    // создаётся/не меняется.
    let stored = match crate::client_body::buffer_request(
        request.into_body(),
        max_body,
        &location.reply.client_body,
        read_timeout,
    )
    .await
    {
        Ok((stored, _)) => stored,
        Err(crate::client_body::BodyError::Limit) => {
            return text_response(StatusCode::PAYLOAD_TOO_LARGE)
        }
        Err(crate::client_body::BodyError::Timeout) => {
            return text_response(StatusCode::REQUEST_TIMEOUT)
        }
        Err(crate::client_body::BodyError::Io) => return text_response(StatusCode::BAD_REQUEST),
        Err(crate::client_body::BodyError::Storage) => {
            return text_response(StatusCode::INTERNAL_SERVER_ERROR)
        }
    };
    let put = match extra::begin_put(&root, &relative, location.extra.create_parents, access).await
    {
        Ok(put) => put,
        Err(status) => return text_response(status),
    };
    if let Err(status) = write_stored(&put, &stored).await {
        drop(put);
        return text_response(status);
    }
    commit_put(put).await
}

async fn commit_put(put: extra::PendingPut) -> Response<RespBody> {
    match put.commit().await {
        Ok(fresh) => empty_status(if fresh {
            StatusCode::CREATED
        } else {
            StatusCode::NO_CONTENT
        }),
        Err(status) => text_response(status),
    }
}

async fn write_stored(
    put: &extra::PendingPut,
    stored: &crate::client_body::StoredBody,
) -> Result<(), StatusCode> {
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(put.temp_path())
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    match stored {
        crate::client_body::StoredBody::Memory(bytes) => file
            .write_all(bytes)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
        crate::client_body::StoredBody::Temp { file: source, len } => {
            let mut input = tokio::fs::File::open(source.path())
                .await
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            let copied = tokio::io::copy(&mut input, &mut file)
                .await
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            if copied != *len {
                return Err(StatusCode::INTERNAL_SERVER_ERROR);
            }
        }
    }
    file.sync_all()
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn write_put(put: &extra::PendingPut, body: Incoming, len: u64) -> Result<(), StatusCode> {
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(put.temp_path())
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    write_exact(&mut file, body, len).await?;
    file.sync_all()
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn write_exact(
    file: &mut tokio::fs::File,
    mut body: Incoming,
    len: u64,
) -> Result<(), StatusCode> {
    let mut left = len;
    while left > 0 {
        let Some(next) = body.frame().await else {
            return Err(StatusCode::BAD_REQUEST);
        };
        let frame = next.map_err(|_| StatusCode::BAD_REQUEST)?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if data.is_empty() {
            continue;
        }
        let room = usize::try_from(left).unwrap_or(data.len());
        let n = data.len().min(room);
        file.write_all(&data[..n])
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        left -= u64::try_from(n).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    }
    Ok(())
}

async fn dav_delete(location: &Location, path: &str) -> Response<RespBody> {
    let (root, relative) = match relative_of(location, path) {
        Ok(pair) => pair,
        Err(status) => return text_response(status),
    };
    match extra::delete_jailed(&root, &relative, location.extra.min_delete_depth).await {
        Ok(()) => empty_status(StatusCode::NO_CONTENT),
        Err(status) => text_response(status),
    }
}

async fn dav_mkcol(location: &Location, path: &str, headers: &HeaderMap) -> Response<RespBody> {
    if headers.contains_key(header::TRANSFER_ENCODING) {
        return text_response(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    match content_length(headers) {
        Ok(None) | Ok(Some(0)) => {}
        Ok(Some(_)) => return text_response(StatusCode::UNSUPPORTED_MEDIA_TYPE),
        Err(()) => return text_response(StatusCode::BAD_REQUEST),
    }
    let (root, relative) = match relative_of(location, path) {
        Ok(pair) => pair,
        Err(status) => return text_response(status),
    };
    match extra::mkcol_jailed(&root, &relative, location.extra.dav_access).await {
        Ok(()) => empty_status(StatusCode::CREATED),
        Err(status) => text_response(status),
    }
}

async fn dav_transfer(
    location: &Location,
    path: &str,
    headers: &HeaderMap,
    relocate: bool,
) -> Response<RespBody> {
    let dest_raw = match one_text(headers, "destination") {
        Ok(Some(value)) => value,
        Ok(None) | Err(()) => return text_response(StatusCode::BAD_REQUEST),
    };
    let decoded = match extra::destination_path(dest_raw, host_name(headers).as_deref()) {
        Ok(path) => path,
        Err(()) => return text_response(StatusCode::BAD_REQUEST),
    };
    let Some(files) = &location.files else {
        return text_response(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let from_rel = match mapped_path(&files.base, &location.kind, path) {
        Ok(relative) => relative,
        Err(status) => return text_response(status),
    };
    let dest_rel = match mapped_path(&files.base, &location.kind, &decoded) {
        Ok(relative) => relative,
        Err(status) => return text_response(status),
    };
    let root = files.base.path();
    let result = if relocate {
        extra::move_jailed(root, &from_rel, &dest_rel).await
    } else {
        extra::copy_jailed(root, &from_rel, &dest_rel).await
    };
    match result {
        Ok(fresh) => empty_status(if fresh {
            StatusCode::CREATED
        } else {
            StatusCode::NO_CONTENT
        }),
        Err(status) => text_response(status),
    }
}

async fn dav_propfind(
    location: &Location,
    path: &str,
    headers: &HeaderMap,
    carried: Option<Request<Incoming>>,
    max_body: u64,
    read_timeout: Duration,
) -> Response<RespBody> {
    let depth_raw = match one_text(headers, "depth") {
        Ok(value) => value,
        Err(()) => return text_response(StatusCode::BAD_REQUEST),
    };
    let Some(depth) = extra::propfind_depth(depth_raw) else {
        return text_response(StatusCode::FORBIDDEN);
    };
    // Тело PROPFIND (allprop/propname/prop) маленькое; читаем его не больше
    // чем на байт сверх лимита dav.rs, чтобы отличить «ровно лимит» от
    // «больше лимита» и ответить 413, не разбирая XML.
    const PROPFIND_BODY_CAP: u64 = 64 * 1024 + 1;
    match content_length(headers) {
        Ok(Some(len)) if len >= PROPFIND_BODY_CAP => {
            return text_response(StatusCode::PAYLOAD_TOO_LARGE)
        }
        Err(()) => return text_response(StatusCode::BAD_REQUEST),
        _ => {}
    }
    let (root, relative) = match relative_of(location, path) {
        Ok(pair) => pair,
        Err(status) => return text_response(status),
    };
    let body = match carried {
        Some(request) => {
            let limit = max_body.min(PROPFIND_BODY_CAP);
            match crate::client_body::buffer_request(
                request.into_body(),
                limit,
                &location.reply.client_body,
                read_timeout,
            )
            .await
            {
                Ok((stored, _)) => match stored.into_bytes().await {
                    Ok(bytes) => bytes,
                    Err(_) => return text_response(StatusCode::BAD_REQUEST),
                },
                Err(crate::client_body::BodyError::Limit) => {
                    return text_response(StatusCode::PAYLOAD_TOO_LARGE)
                }
                Err(crate::client_body::BodyError::Timeout) => {
                    return text_response(StatusCode::REQUEST_TIMEOUT)
                }
                Err(crate::client_body::BodyError::Io) => {
                    return text_response(StatusCode::BAD_REQUEST)
                }
                Err(crate::client_body::BodyError::Storage) => {
                    return text_response(StatusCode::INTERNAL_SERVER_ERROR)
                }
            }
        }
        None => Bytes::new(),
    };
    match extra::propfind_xml_body(
        &root,
        &relative,
        depth,
        &body,
        location.reply.core.etag,
        &location.reply.types,
    )
    .await
    {
        Ok(body) => page_response(
            StatusCode::MULTI_STATUS,
            "application/xml; charset=utf-8",
            body,
            false,
        ),
        Err(status) => text_response(status),
    }
}

async fn media_response(
    path: &Path,
    spec: &extra::Extra,
    query: Option<&str>,
    head: bool,
) -> Option<Response<RespBody>> {
    if !spec.flv && !spec.mp4 {
        return None;
    }
    let start = query.and_then(extra::query_start)?;
    if spec.flv {
        return Some(flv_at(path, start, head).await);
    }
    Some(mp4_at(path, start, spec.mp4_key_frame, head).await)
}

async fn flv_at(path: &Path, start: &str, head: bool) -> Response<RespBody> {
    let Ok(offset) = extra::parse_byte_offset(start) else {
        return text_response(StatusCode::BAD_REQUEST);
    };
    let mut file = match tokio::fs::File::open(path).await {
        Ok(file) => file,
        Err(err) => {
            tracing::error!(%err, "файл не открыт");
            return text_response(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    let len = match file.metadata().await {
        Ok(meta) => meta.len(),
        Err(err) => {
            tracing::error!(%err, "файл не открыт");
            return text_response(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    if offset > len {
        return text_response(StatusCode::RANGE_NOT_SATISFIABLE);
    }
    if let Err(err) = file.seek(std::io::SeekFrom::Start(offset)).await {
        tracing::error!(%err, "файл не открыт");
        return text_response(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let Some(total) = (len - offset).checked_add(extra::FLV_PREFIX.len() as u64) else {
        return text_response(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let body = if head {
        empty_body()
    } else {
        let reader = PrefixRead {
            prefix: extra::FLV_PREFIX,
            at: 0,
            inner: file,
        };
        StreamBody::new(read_body(reader).map_ok(Frame::data)).boxed()
    };
    file_headers(body, StatusCode::OK, "video/x-flv", total, None)
}

async fn mp4_at(path: &Path, start: &str, key_frame: bool, head: bool) -> Response<RespBody> {
    if !extra::valid_seconds(start) {
        return text_response(StatusCode::BAD_REQUEST);
    }
    let mut file = match tokio::fs::File::open(path).await {
        Ok(file) => file,
        Err(err) => {
            tracing::error!(%err, "файл не открыт");
            return text_response(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    let len = match file.metadata().await {
        Ok(meta) => meta.len(),
        Err(err) => {
            tracing::error!(%err, "файл не открыт");
            return text_response(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    let capped = len.min(extra::MP4_SCAN);
    let Ok(take) = usize::try_from(capped) else {
        return text_response(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let mut buf = vec![0u8; take];
    if take > 0 && file.read_exact(&mut buf).await.is_err() {
        return text_response(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let offset = match extra::mp4_offset(&buf, len <= extra::MP4_SCAN, start, key_frame) {
        Ok(offset) => offset,
        Err(extra::Mp4Fail::Query) => return text_response(StatusCode::BAD_REQUEST),
        Err(extra::Mp4Fail::Past) => return text_response(StatusCode::RANGE_NOT_SATISFIABLE),
        Err(extra::Mp4Fail::File) => return text_response(StatusCode::INTERNAL_SERVER_ERROR),
    };
    drop(buf);
    if offset > len {
        return text_response(StatusCode::RANGE_NOT_SATISFIABLE);
    }
    if let Err(err) = file.seek(std::io::SeekFrom::Start(offset)).await {
        tracing::error!(%err, "файл не открыт");
        return text_response(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let remain = len - offset;
    let body = if head {
        empty_body()
    } else {
        StreamBody::new(read_body(file).map_ok(Frame::data)).boxed()
    };
    file_headers(body, StatusCode::OK, "video/mp4", remain, None)
}

struct PrefixRead<R> {
    prefix: [u8; 13],
    at: usize,
    inner: R,
}

impl<R: AsyncRead + Unpin> AsyncRead for PrefixRead<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.at < this.prefix.len() {
            let n = (this.prefix.len() - this.at).min(buf.remaining());
            if n == 0 {
                return Poll::Ready(Ok(()));
            }
            buf.put_slice(&this.prefix[this.at..this.at + n]);
            this.at += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

fn empty_status(status: StatusCode) -> Response<RespBody> {
    let mut response = Response::new(empty_body());
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_LENGTH,
        header::HeaderValue::from_static("0"),
    );
    response
}

fn page_response(
    status: StatusCode,
    content_type: &'static str,
    body: String,
    head: bool,
) -> Response<RespBody> {
    let bytes = Bytes::from(body);
    let len = bytes.len();
    let payload = if head { Bytes::new() } else { bytes };
    let mut response = Response::new(empty_full(payload));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static(content_type),
    );
    if let Ok(value) = header::HeaderValue::from_str(&len.to_string()) {
        headers.insert(header::CONTENT_LENGTH, value);
    }
    response
}

/// Решение precontent/контент-фазы ROUTE-03.
enum PreContent {
    /// Продолжить с обработчиком location; `uri` — URI после try_files.
    Proceed { uri: String },
    /// Внутренний redirect (новый поиск location, rewrite и access).
    Redirect { uri: String, args: String },
    /// Завершить запрос кодом (error_page обслуживается вызывающим).
    Error(StatusCode),
}

enum TryFilesResult {
    Status(StatusCode),
    Redirect { uri: String, args: String },
    File(String),
    Dir(String),
}

/// Раскрыть переменные nginx в элементе try_files через тот же runtime, что
/// `rewrite`/`fastcgi_param`. `$fastcgi_script_name`/`$fastcgi_path_info` видят
/// fastcgi_split_path_info текущего location (важно для Debian snippet с
/// `try_files $fastcgi_script_name =404;`).
fn try_text(text: &str, req: &mut vars::Req<'_>) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len() + req.uri.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] != b'$' {
            let Some(ch) = text[at..].chars().next() else {
                break;
            };
            out.push(ch);
            at += ch.len_utf8();
            continue;
        }
        let rest = &text[at + 1..];
        let name_len = rest
            .bytes()
            .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
            .count();
        let name = &rest[..name_len];
        if name.is_empty() {
            out.push('$');
            at += 1;
            continue;
        }
        out.push_str(&req.get(name));
        at += 1 + name_len;
    }
    out
}

/// Перевести кандидата try_files (абсолютный URI-путь) в URI и путь
/// относительно `root`/`alias`. Для root URI и путь совпадают; alias
/// отрезает префикс location, а кандидат вне префикса приклеивается к нему
/// так, чтобы повторное `mapped_path` дало тот же файл.
fn try_candidate_mapping(
    base: &FileBase,
    kind: &LocationKind,
    candidate: &str,
) -> (String, String) {
    match base {
        FileBase::Root(_) => (candidate.to_string(), candidate.to_string()),
        FileBase::Alias(_) => match kind {
            LocationKind::Prefix { path, .. } => {
                if prefix_matches(path, candidate) {
                    (
                        candidate.to_string(),
                        strip_location_prefix(path, candidate).to_string(),
                    )
                } else {
                    let joined = format!(
                        "{}/{}",
                        path.trim_end_matches('/'),
                        candidate.trim_start_matches('/')
                    );
                    let uri = if joined.starts_with('/') {
                        joined
                    } else {
                        format!("/{joined}")
                    };
                    let relative = strip_location_prefix(path, &uri).to_string();
                    (uri, relative)
                }
            }
            LocationKind::Exact(path) => {
                let uri = format!("{}{}", path.trim_end_matches('/'), candidate);
                let uri = if uri.is_empty() { "/".to_string() } else { uri };
                let relative = if let Some(rest) = uri.strip_prefix(path.as_str()) {
                    if rest.is_empty() {
                        "/".to_string()
                    } else if rest.starts_with('/') {
                        rest.to_string()
                    } else {
                        "/".to_string()
                    }
                } else {
                    "/".to_string()
                };
                (uri, relative)
            }
            // alias у regex-location отклоняется парсером.
            LocationKind::Regex { .. } => (candidate.to_string(), candidate.to_string()),
        },
    }
}

async fn resolve_try_files(
    files: &Files,
    kind: &LocationKind,
    core: &HttpCore,
    req: &mut vars::Req<'_>,
) -> Result<TryFilesResult, StatusCode> {
    let uri = req.uri.clone();
    // Если корень не существует/недоступен, ни один кандидат не совпадает,
    // но последний fallback (URI/код) всё равно должен сработать.
    let base = cached_root(files.base.path()).await.ok();
    for item in &files.try_files {
        match item {
            TryItem::Status(code) => {
                return Ok(TryFilesResult::Status(
                    StatusCode::from_u16(*code).unwrap_or(StatusCode::NOT_FOUND),
                ));
            }
            TryItem::Fallback(template) => {
                let expanded = try_text(template, req);
                let (path, query) = match expanded.split_once('?') {
                    Some((path, query)) => (path, Some(query)),
                    None => (expanded.as_str(), None),
                };
                if !path.starts_with('/')
                    || path.contains(['\\', '\0'])
                    || path.split('/').any(|part| part == "." || part == "..")
                {
                    return Err(StatusCode::BAD_REQUEST);
                }
                // Как ngx_http_split_args: параметры fallback-URI заменяют
                // исходные args целиком; без `?` они очищаются. Сохранить
                // исходные можно только явным `?$args`.
                let args = query.unwrap_or("").to_string();
                return Ok(TryFilesResult::Redirect {
                    uri: path.to_string(),
                    args,
                });
            }
            TryItem::Uri | TryItem::UriDir => {
                let Some(base) = &base else {
                    continue;
                };
                let relative = mapped_path(&files.base, kind, &uri)?;
                let candidate = join_decoded(base, &relative)?;
                let found = if matches!(item, TryItem::Uri) {
                    existing_file_checked(core, base, &candidate)
                        .await?
                        .is_some()
                } else {
                    existing_dir_checked(core, base, &candidate).await?
                };
                if !found {
                    continue;
                }
                return Ok(if matches!(item, TryItem::Uri) {
                    TryFilesResult::File(uri.clone())
                } else {
                    TryFilesResult::Dir(uri.clone())
                });
            }
            TryItem::File(template) | TryItem::FileDir(template) => {
                let expanded = try_text(template, req);
                if !expanded.starts_with('/') {
                    continue;
                }
                let (new_uri, relative) = try_candidate_mapping(&files.base, kind, &expanded);
                let Some(base) = &base else {
                    continue;
                };
                let candidate = join_decoded(base, &relative)?;
                let found = if matches!(item, TryItem::File(_)) {
                    existing_file_checked(core, base, &candidate)
                        .await?
                        .is_some()
                } else {
                    existing_dir_checked(core, base, &candidate).await?
                };
                if !found {
                    continue;
                }
                return Ok(if matches!(item, TryItem::File(_)) {
                    TryFilesResult::File(new_uri)
                } else {
                    TryFilesResult::Dir(new_uri)
                });
            }
        }
    }
    Err(StatusCode::NOT_FOUND)
}

/// Index-модуль: ищет кандидатов только для URI, заканчивающегося `/`.
/// Возвращает URI для внутреннего redirect (авторские args сохраняются) или
/// None, если ни один индекс не найден.
async fn resolve_index(
    files: &Files,
    kind: &LocationKind,
    core: &HttpCore,
    uri: &str,
) -> Result<Option<String>, StatusCode> {
    let current = if uri.is_empty() { "/" } else { uri };
    let base = cached_root(files.base.path()).await.ok();
    let mut dir_checked = false;
    for name in &files.index {
        if name.starts_with('/') {
            // nginx: абсолютный index — сразу internal redirect, без stat.
            return Ok(Some(name.clone()));
        }
        let Some(base) = &base else {
            return Err(StatusCode::NOT_FOUND);
        };
        if !dir_checked {
            let relative = mapped_path(&files.base, kind, current)?;
            let directory = join_decoded(base, &relative)?;
            if !existing_dir_checked(core, base, &directory).await? {
                return Err(StatusCode::NOT_FOUND);
            }
            dir_checked = true;
        }
        let candidate_uri = format!("{current}{name}");
        let relative = mapped_path(&files.base, kind, &candidate_uri)?;
        let candidate = join_decoded(base, &relative)?;
        if existing_file_checked(core, base, &candidate)
            .await?
            .is_some()
        {
            return Ok(Some(candidate_uri));
        }
    }
    Ok(None)
}

async fn directory_exists(
    files: &Files,
    kind: &LocationKind,
    core: &HttpCore,
    uri: &str,
) -> Result<bool, StatusCode> {
    let Ok(base) = cached_root(files.base.path()).await else {
        return Ok(false);
    };
    let relative = mapped_path(&files.base, kind, uri)?;
    let candidate = join_decoded(&base, &relative)?;
    existing_dir_checked(core, &base, &candidate).await
}

/// Precontent-фаза: try_files, затем index. Index-модуль nginx — content-фазовый
/// обработчик, поэтому он работает только там, где нет собственного content
/// handler'а (proxy/grpc/app): для app-location'ов индекс подставляет
/// `fastcgi_index`/само приложение (например, `/folder/` + fastcgi_index).
async fn precontent(
    files: &Files,
    kind: &LocationKind,
    core: &HttpCore,
    is_static: bool,
    random_index: bool,
    allow_index: bool,
    req: &mut vars::Req<'_>,
) -> Result<PreContent, StatusCode> {
    let mut current = req.uri.clone();
    let args = req.args.clone();
    let mut tried_dir = false;
    if !files.try_files.is_empty() {
        match resolve_try_files(files, kind, core, req).await? {
            TryFilesResult::Status(code) => return Ok(PreContent::Error(code)),
            TryFilesResult::Redirect { uri, args } => {
                return Ok(PreContent::Redirect { uri, args });
            }
            TryFilesResult::File(new_uri) => {
                return Ok(PreContent::Proceed { uri: new_uri });
            }
            TryFilesResult::Dir(new_uri) => {
                current = new_uri;
                tried_dir = true;
            }
        }
    }
    let trailing = current.is_empty() || current.ends_with('/');
    if is_static && allow_index && !random_index && trailing && !files.index.is_empty() {
        if let Some(new_uri) = resolve_index(files, kind, core, &current).await? {
            return Ok(PreContent::Redirect {
                uri: new_uri,
                args: args.to_string(),
            });
        }
    }
    // Каталог без завершающего `/`: для статического location nginx отдаёт
    // внешний 301. Здесь сохраняем прежнее поведение (сервис индекса) через
    // внутренний redirect; exact-location не перенаправляем — его URI не
    // должен попадать в другой location (обрабатывается в static_answer).
    let exact = matches!(kind, LocationKind::Exact(_));
    if (is_static || tried_dir)
        && !exact
        && !current.is_empty()
        && !current.ends_with('/')
        && directory_exists(files, kind, core, &current).await?
    {
        return Ok(PreContent::Redirect {
            uri: format!("{current}/"),
            args: args.to_string(),
        });
    }
    Ok(PreContent::Proceed { uri: current })
}

const ERROR_PAGE_MAX_HOPS: u8 = 10;

async fn error_response(
    files: &Files,
    status: StatusCode,
    head: bool,
    reply: &Reply,
    headers: &HeaderMap,
) -> Response<RespBody> {
    let mut status = status;
    let mut hops: u8 = 0;
    let mut recursion = reply.core.recursive_error_pages;
    loop {
        if let Some(page) = files.error_page.get(&status.as_u16()) {
            if let Ok(base) = cached_root(files.base.path()).await {
                if let Ok(candidate) = join_decoded(&base, page) {
                    if let Ok(Some(path)) =
                        existing_file_checked(&reply.core, &base, &candidate).await
                    {
                        return file_response(&base, path, head, status, reply, headers).await;
                    }
                }
            }
            if !recursion {
                // Без recursive_error_pages — прежнее поведение: исходный
                // статус и стандартное текстовое тело.
                return text_response(status);
            }
            hops = hops.saturating_add(1);
            if hops > ERROR_PAGE_MAX_HOPS {
                if status == StatusCode::INTERNAL_SERVER_ERROR {
                    return text_response(StatusCode::INTERNAL_SERVER_ERROR);
                }
                // Как исчерпание внутренних redirect'ов nginx: последняя
                // попытка отдать error_page 500, дальше — голый 500.
                status = StatusCode::INTERNAL_SERVER_ERROR;
                recursion = false;
                continue;
            }
            // Цель error_page не открылась: nginx получает 404 на внутреннем
            // redirect'е, и при recursive_error_pages on этот 404 снова идёт
            // через таблицу error_page.
            status = StatusCode::NOT_FOUND;
        } else {
            return text_response(status);
        }
    }
}

async fn filtered_file(
    path: &Path,
    spec: &extra::Extra,
    head: bool,
    max_body: u64,
) -> Response<RespBody> {
    let bytes = match read_capped(path, max_body).await {
        Ok(bytes) => bytes,
        Err(status) => return text_response(status),
    };
    let mode = spec.image;
    let encode = extra::ImageEncode {
        jpeg_quality: spec.jpeg_quality,
        webp_quality: spec.webp_quality,
        interlace: spec.image_interlace,
        transparency: spec.image_transparency,
    };
    let outcome = extra::filter_image_blocking(bytes, mode, encode).await;
    match outcome {
        Ok(Ok(extra::ImageOut::Empty)) => empty_status(StatusCode::NO_CONTENT),
        Ok(Ok(extra::ImageOut::Bytes { content_type, body })) => {
            bytes_response(StatusCode::OK, content_type, body, head)
        }
        Ok(Err(_)) => text_response(StatusCode::UNSUPPORTED_MEDIA_TYPE),
        Err(_) => text_response(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

async fn transformed_file(
    path: &Path,
    spec: &extra::Extra,
    params: &[(String, String)],
    head: bool,
    max_body: u64,
    reply: &Reply,
    request_headers: &HeaderMap,
) -> Response<RespBody> {
    if spec.xslt.is_empty() {
        return text_response(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let meta = match tokio::fs::metadata(path).await {
        Ok(meta) => meta,
        Err(err) => {
            tracing::error!(%err, "файл не открыт");
            return text_response(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    let modified = file_mtime(&meta);
    let len = meta.len();
    // not_modified идёт в nginx раньше xslt: 304/412 считаются по исходному
    // файлу до преобразования. 304 не проходит через xslt body filter и
    // сохраняет сильные исходные валидаторы.
    if let Some(status) = xslt_conditional_status(reply, request_headers, modified, len) {
        if status == StatusCode::NOT_MODIFIED {
            return not_modified_response(reply, modified, len);
        }
        return text_response(status);
    }
    // Для HEAD nginx отправляет заголовки до body filter: XSLT не выполняется,
    // Content-Type/Length и валидаторы остаются от исходного файла.
    if head {
        let mut response = Response::new(empty_body());
        *response.status_mut() = StatusCode::OK;
        let headers = response.headers_mut();
        if let Ok(value) = header::HeaderValue::from_str(content_type(path, &reply.types)) {
            headers.insert(header::CONTENT_TYPE, value);
        }
        if let Ok(value) = header::HeaderValue::from_str(&len.to_string()) {
            headers.insert(header::CONTENT_LENGTH, value);
        }
        set_static_validators(headers, reply, StatusCode::OK, modified, len);
        return response;
    }
    let doc = match read_capped(path, max_body).await {
        Ok(bytes) => bytes,
        Err(status) => return text_response(status),
    };
    let Ok(mut doc) = String::from_utf8(doc) else {
        return text_response(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let mut last = None;
    for sheet_path in &spec.xslt {
        let sheet = match read_capped(sheet_path, STYLESHEET_CAP).await {
            Ok(bytes) => bytes,
            Err(_) => return text_response(StatusCode::INTERNAL_SERVER_ERROR),
        };
        let Ok(sheet) = String::from_utf8(sheet) else {
            return text_response(StatusCode::INTERNAL_SERVER_ERROR);
        };
        let dir = sheet_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let outcome = match spec.xml_entities.clone() {
            Some(entities) => {
                extra::transform_xml_blocking_with_entities(
                    dir,
                    sheet,
                    doc.clone(),
                    params.to_vec(),
                    Some(entities),
                )
                .await
            }
            None => extra::transform_xml_blocking(dir, sheet, doc.clone(), params.to_vec()).await,
        };
        match outcome {
            Ok(Ok(out)) => {
                doc = out.body.clone();
                last = Some(out);
            }
            Ok(Err(_)) | Err(_) => return text_response(StatusCode::INTERNAL_SERVER_ERROR),
        }
    }
    let Some(out) = last else {
        return text_response(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let mut response = bytes_response(
        StatusCode::OK,
        &out.content_type,
        out.body.into_bytes(),
        false,
    );
    set_xslt_validators(response.headers_mut(), spec, reply, modified, len);
    response
}

/// Условия запроса для XSLT-ответа по исходному файлу, как в
/// `ngx_http_not_modified_filter_module` (он выполняется до xslt-фильтра).
fn xslt_conditional_status(
    reply: &Reply,
    headers: &HeaderMap,
    modified: i64,
    len: u64,
) -> Option<StatusCode> {
    if headers.contains_key(header::IF_UNMODIFIED_SINCE) {
        let ius = headers
            .get(header::IF_UNMODIFIED_SINCE)
            .and_then(|value| value.to_str().ok())
            .and_then(reply::parse_http_date)
            .unwrap_or(-1);
        if ius < modified {
            return Some(StatusCode::PRECONDITION_FAILED);
        }
    }
    if let Some(value) = headers.get(header::IF_MATCH) {
        let etag = reply.core.etag.then(|| static_etag(modified, len));
        if !etag_matches(value, etag.as_deref(), false) {
            return Some(StatusCode::PRECONDITION_FAILED);
        }
    }

    let ims_present = headers.contains_key(header::IF_MODIFIED_SINCE);
    let inm_present = headers.contains_key(header::IF_NONE_MATCH);
    if !ims_present && !inm_present {
        return None;
    }
    if ims_present && xslt_if_modified(reply, headers, modified) {
        return None;
    }
    if let Some(value) = headers.get(header::IF_NONE_MATCH) {
        let etag = reply.core.etag.then(|| static_etag(modified, len));
        if !etag_matches(value, etag.as_deref(), true) {
            return None;
        }
    }
    Some(StatusCode::NOT_MODIFIED)
}

fn xslt_if_modified(reply: &Reply, headers: &HeaderMap, modified: i64) -> bool {
    if matches!(reply.core.if_modified_since, IfModifiedSince::Off) {
        return true;
    }
    let ims = headers
        .get(header::IF_MODIFIED_SINCE)
        .and_then(|value| value.to_str().ok())
        .and_then(reply::parse_http_date)
        .unwrap_or(-1);
    if ims == modified {
        return false;
    }
    matches!(reply.core.if_modified_since, IfModifiedSince::Exact) || ims < modified
}

/// Проверка `If-Match`/`If-None-Match` по алгоритму nginx: при weak
/// сравниваются теги без `W/`, при strong — строки целиком.
fn etag_matches(value: &header::HeaderValue, etag: Option<&str>, weak: bool) -> bool {
    let Ok(list) = value.to_str() else {
        return false;
    };
    let bytes = list.as_bytes();
    if bytes == b"*" {
        return true;
    }
    let Some(mut etag) = etag else {
        return false;
    };
    if weak {
        etag = etag.strip_prefix("W/").unwrap_or(etag);
    }
    let wanted = etag.as_bytes();
    let mut start = 0;
    while start < bytes.len() {
        if weak && bytes.len() - start > 2 && bytes.get(start..start + 2) == Some(b"W/".as_slice())
        {
            start += 2;
        }
        if wanted.len() > bytes.len() - start {
            return false;
        }
        if bytes.get(start..start + wanted.len()) != Some(wanted) {
            start = skip_etag(bytes, start);
            continue;
        }
        start += wanted.len();
        while start < bytes.len() && matches!(bytes[start], b' ' | b'\t') {
            start += 1;
        }
        if start == bytes.len() || bytes[start] == b',' {
            return true;
        }
        start = skip_etag(bytes, start);
    }
    false
}

fn skip_etag(bytes: &[u8], mut start: usize) -> usize {
    while start < bytes.len() && bytes[start] != b',' {
        start += 1;
    }
    while start < bytes.len() && matches!(bytes[start], b' ' | b'\t' | b',') {
        start += 1;
    }
    start
}

/// `xslt_last_modified off` очищает оба валидатора; `on` оставляет
/// Last-Modified и ослабляет ETag до `W/"..."`, как nginx.
fn set_xslt_validators(
    headers: &mut HeaderMap,
    spec: &extra::Extra,
    reply: &Reply,
    modified: i64,
    len: u64,
) {
    if !spec.xslt_last_modified {
        headers.remove(header::LAST_MODIFIED);
        headers.remove(header::ETAG);
        return;
    }
    if let Ok(value) = header::HeaderValue::from_str(&reply::http_date(modified)) {
        headers.insert(header::LAST_MODIFIED, value);
    }
    if reply.core.etag {
        if let Ok(value) =
            header::HeaderValue::from_str(&format!("W/{}", static_etag(modified, len)))
        {
            headers.insert(header::ETAG, value);
        }
    } else {
        headers.remove(header::ETAG);
    }
}

fn type_matches(header_value: &str, types: &[String]) -> bool {
    let base = header_value.split(';').next().unwrap_or("").trim();
    types.iter().any(|item| item.eq_ignore_ascii_case(base))
}

const STYLESHEET_CAP: u64 = 1024 * 1024;

async fn read_capped(path: &Path, max_body: u64) -> Result<Vec<u8>, StatusCode> {
    let mut file = match tokio::fs::File::open(path).await {
        Ok(file) => file,
        Err(err) => {
            tracing::error!(%err, "файл не открыт");
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    let len = match file.metadata().await {
        Ok(meta) => meta.len(),
        Err(err) => {
            tracing::error!(%err, "файл не открыт");
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    if len > max_body {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let read = match file.read(&mut chunk).await {
            Ok(0) => break,
            Ok(read) => read,
            Err(err) => {
                tracing::error!(%err, "файл не открыт");
                return Err(StatusCode::INTERNAL_SERVER_ERROR);
            }
        };
        if buf.len() as u64 + read as u64 > max_body {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        buf.extend_from_slice(&chunk[..read]);
    }
    Ok(buf)
}

fn bytes_response(
    status: StatusCode,
    content_type: &str,
    body: Vec<u8>,
    head: bool,
) -> Response<RespBody> {
    let len = body.len();
    let payload = if head {
        Bytes::new()
    } else {
        Bytes::from(body)
    };
    let mut response = Response::new(empty_full(payload));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    if let Ok(value) = header::HeaderValue::from_str(content_type) {
        headers.insert(header::CONTENT_TYPE, value);
    }
    if let Ok(value) = header::HeaderValue::from_str(&len.to_string()) {
        headers.insert(header::CONTENT_LENGTH, value);
    }
    response
}

/// Прикрепить `static.stream` к успешному файловому ответу: завершится он
/// только вместе с `AccessBody`, когда станут известны фактические байты.
/// Для ошибочного ответа (файл не доехал до тела) спан закрывается сразу.
fn attach_static_stream(
    mut stream: trace::Span,
    mut response: Response<RespBody>,
    range: Option<(u64, u64)>,
    gzip: bool,
) -> Response<RespBody> {
    let status = response.status();
    // Файл мог быть прочитан и для error_page с кодом 4xx: тело у него есть
    // и байты считает AccessBody. 5xx здесь — ошибка чтения/проверки файла,
    // до фактической отдачи такого тела дело не дошло.
    let transfer = !status.is_server_error();
    if transfer {
        if stream.is_recording() {
            stream.set_i64("http.response.status_code", i64::from(status.as_u16()));
            if let Some((start, end)) = range {
                stream.set_i64("range.start", i64::try_from(start).unwrap_or(i64::MAX));
                stream.set_i64("range.end", i64::try_from(end).unwrap_or(i64::MAX));
            }
            if gzip {
                stream.set_str("content.encoding", "gzip".to_string());
            }
            response
                .extensions_mut()
                .insert(StaticStreamSlot::new(stream));
        }
    } else {
        if stream.is_recording() {
            stream.set_i64("http.response.status_code", i64::from(status.as_u16()));
            stream.record_error("static_stream");
        }
        stream.finish();
    }
    response
}

/// mtime файла в секундах Unix epoch (как `time_t` в nginx).
pub(crate) fn file_mtime(meta: &std::fs::Metadata) -> i64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.mtime()
    }
    #[cfg(not(unix))]
    {
        meta.modified()
            .ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0)
    }
}

/// ETag статики в формате nginx: `"<mtime в hex>-<длина в hex>"`.
pub(crate) fn static_etag(modified: i64, len: u64) -> String {
    format!("\"{modified:x}-{len:x}\"")
}

fn if_none_match_matches(headers: &HeaderMap, etag: &str) -> bool {
    for value in headers.get_all(header::IF_NONE_MATCH).iter() {
        let Ok(text) = value.to_str() else {
            continue;
        };
        for token in text.split(',') {
            let token = token.trim();
            if token == "*" {
                return true;
            }
            let tag = token.strip_prefix("W/").unwrap_or(token);
            if tag == etag {
                return true;
            }
        }
    }
    false
}

/// Семантика `ngx_http_not_modified_filter_module` для static 200-ответа.
/// Сначала IMS (если он есть и говорит «изменён» — полный ответ, даже при
/// совпавшем If-None-Match), затем weak-сравнение If-None-Match с ETag.
fn is_not_modified(reply: &Reply, request_headers: &HeaderMap, modified: i64, len: u64) -> bool {
    let ims_present = request_headers.contains_key(header::IF_MODIFIED_SINCE);
    let inm_present = request_headers.contains_key(header::IF_NONE_MATCH);
    if !ims_present && !inm_present {
        return false;
    }
    if ims_present {
        let ims = request_headers
            .get(header::IF_MODIFIED_SINCE)
            .and_then(|value| value.to_str().ok())
            .and_then(reply::parse_http_date);
        let changed = match (reply.core.if_modified_since, ims) {
            (IfModifiedSince::Off, _) => true,
            (IfModifiedSince::Exact, Some(ims)) => ims != modified,
            (IfModifiedSince::Before, Some(ims)) => ims < modified,
            (_, None) => true,
        };
        if changed {
            return false;
        }
    }
    if inm_present {
        if !reply.core.etag {
            return false;
        }
        if !if_none_match_matches(request_headers, &static_etag(modified, len)) {
            return false;
        }
    }
    true
}

fn set_static_validators(
    headers: &mut HeaderMap,
    reply: &Reply,
    status: StatusCode,
    modified: i64,
    len: u64,
) {
    // Как header filter nginx: Last-Modified только у 200/206/304.
    if matches!(
        status,
        StatusCode::OK | StatusCode::PARTIAL_CONTENT | StatusCode::NOT_MODIFIED
    ) {
        if let Ok(value) = header::HeaderValue::from_str(&reply::http_date(modified)) {
            headers.insert(header::LAST_MODIFIED, value);
        }
    }
    if reply.core.etag {
        if let Ok(value) = header::HeaderValue::from_str(&static_etag(modified, len)) {
            headers.insert(header::ETAG, value);
        }
    }
}

fn not_modified_response(reply: &Reply, modified: i64, len: u64) -> Response<RespBody> {
    let mut response = Response::new(empty_body());
    *response.status_mut() = StatusCode::NOT_MODIFIED;
    set_static_validators(
        response.headers_mut(),
        reply,
        StatusCode::NOT_MODIFIED,
        modified,
        len,
    );
    response
}

/// Ответ `empty_gif`: точные 43 байта image/gif, Last-Modified из nginx и
/// отсутствие ETag. Условные заголовки обрабатываются как
/// `ngx_http_not_modified_filter_module` (у empty_gif он не отключён).
fn empty_gif_response(
    head: bool,
    reply: &Reply,
    request_headers: &HeaderMap,
) -> Response<RespBody> {
    let modified = extra::EMPTY_GIF_MODIFIED;
    let parsed_date = |name: header::HeaderName| {
        request_headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .and_then(reply::parse_http_date)
    };
    if request_headers.contains_key(header::IF_UNMODIFIED_SINCE) {
        let iums = parsed_date(header::IF_UNMODIFIED_SINCE).unwrap_or(-1);
        if iums < modified {
            return text_response(StatusCode::PRECONDITION_FAILED);
        }
    }
    if let Some(value) = request_headers.get(header::IF_MATCH) {
        if value.as_bytes() != b"*" {
            return text_response(StatusCode::PRECONDITION_FAILED);
        }
    }
    let full = || {
        let mut response =
            bytes_response(StatusCode::OK, "image/gif", extra::EMPTY_GIF.to_vec(), head);
        if let Ok(value) = header::HeaderValue::from_str(&reply::http_date(modified)) {
            response.headers_mut().insert(header::LAST_MODIFIED, value);
        }
        response
    };
    let has_ims = request_headers.contains_key(header::IF_MODIFIED_SINCE);
    let has_inm = request_headers.contains_key(header::IF_NONE_MATCH);
    if !has_ims && !has_inm {
        return full();
    }
    if has_ims {
        let parsed = parsed_date(header::IF_MODIFIED_SINCE).unwrap_or(-1);
        let changed = match reply.core.if_modified_since {
            IfModifiedSince::Off => true,
            IfModifiedSince::Exact => parsed != modified,
            IfModifiedSince::Before => parsed < modified,
        };
        if changed {
            return full();
        }
    }
    if has_inm {
        let star = request_headers
            .get(header::IF_NONE_MATCH)
            .is_some_and(|value| value.as_bytes() == b"*");
        if !star {
            return full();
        }
    }
    let mut response = Response::new(empty_body());
    *response.status_mut() = StatusCode::NOT_MODIFIED;
    if let Ok(value) = header::HeaderValue::from_str(&reply::http_date(modified)) {
        response.headers_mut().insert(header::LAST_MODIFIED, value);
    }
    response
}

async fn file_response(
    base: &Path,
    path: PathBuf,
    head: bool,
    status: StatusCode,
    reply: &Reply,
    request_headers: &HeaderMap,
) -> Response<RespBody> {
    let file = match tokio::fs::File::open(&path).await {
        Ok(file) => file,
        Err(err) => {
            tracing::error!(%err, "файл не открыт");
            return text_response(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    let meta = match file.metadata().await {
        Ok(meta) => meta,
        Err(err) => {
            tracing::error!(%err, "файл не открыт");
            return text_response(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    let len = meta.len();
    let modified = file_mtime(&meta);
    let mut stream = trace::start_child("static.stream", trace::SpanKind::Internal);
    if stream.is_recording() {
        stream.set_i64("file.size", i64::try_from(len).unwrap_or(i64::MAX));
    }
    let range_text = request_headers
        .get(header::RANGE)
        .and_then(|value| value.to_str().ok());
    if range_text.is_none() {
        if let Some(response) = static_gzip(base, &path, head, status, reply, request_headers).await
        {
            return attach_static_stream(stream, response, None, true);
        }
    }
    // Условные запросы проверяются до range/gzip-фильтров, как not_modified
    // header filter nginx; 304 не несёт тело, Content-Type/Length/Encoding.
    if status == StatusCode::OK && is_not_modified(reply, request_headers, modified, len) {
        let response = not_modified_response(reply, modified, len);
        return attach_static_stream(stream, response, None, false);
    }
    match reply::classify_range(range_text, len, reply.max_ranges) {
        Ranges::Unsatisfiable { len } => {
            if stream.is_recording() {
                stream.set_i64(
                    "http.response.status_code",
                    i64::from(StatusCode::RANGE_NOT_SATISFIABLE.as_u16()),
                );
                stream.record_error("range");
            }
            stream.finish();
            unsatisfiable(len)
        }
        Ranges::One { start, end } => {
            let mut response = ranged_file(file, &path, head, start, end, len, reply).await;
            set_static_validators(
                response.headers_mut(),
                reply,
                StatusCode::PARTIAL_CONTENT,
                modified,
                len,
            );
            attach_static_stream(stream, response, Some((start, end)), false)
        }
        Ranges::Absent | Ranges::Ignore => {
            let mut response = stream_file(file, &path, head, status, len, reply).await;
            set_static_validators(response.headers_mut(), reply, status, modified, len);
            attach_static_stream(stream, response, None, false)
        }
    }
}

async fn static_gzip(
    base: &Path,
    path: &Path,
    head: bool,
    status: StatusCode,
    reply: &Reply,
    request_headers: &HeaderMap,
) -> Option<Response<RespBody>> {
    let serve = match reply.gzip_static {
        GzipStatic::Off => return None,
        GzipStatic::On => reply::accepts_gzip(request_headers),
        GzipStatic::Always => true,
    };
    if !serve {
        return None;
    }
    let mut gz_name = path.as_os_str().to_os_string();
    gz_name.push(".gz");
    let gz_path = PathBuf::from(gz_name);
    let real = existing_file_checked(&reply.core, base, &gz_path)
        .await
        .ok()
        .flatten()?;
    let file = tokio::fs::File::open(&real).await.ok()?;
    let meta = file.metadata().await.ok()?;
    let len = meta.len();
    let modified = file_mtime(&meta);
    // gzip_static отдаёт `.gz`, поэтому Last-Modified/ETag — от него (nginx).
    let mut response =
        if status == StatusCode::OK && is_not_modified(reply, request_headers, modified, len) {
            not_modified_response(reply, modified, len)
        } else {
            let mut response = stream_file(file, path, head, status, len, reply).await;
            response.headers_mut().insert(
                header::CONTENT_ENCODING,
                header::HeaderValue::from_static("gzip"),
            );
            if reply.gzip.vary {
                reply::add_vary(response.headers_mut());
            }
            response
        };
    let current_status = response.status();
    set_static_validators(response.headers_mut(), reply, current_status, modified, len);
    Some(response)
}

async fn stream_file(
    file: tokio::fs::File,
    path: &Path,
    head: bool,
    status: StatusCode,
    len: u64,
    reply: &Reply,
) -> Response<RespBody> {
    let content_type = content_type(path, &reply.types);
    let body = match ready_body(file, len, head).await {
        Ok(body) => body,
        Err(()) => return text_response(StatusCode::INTERNAL_SERVER_ERROR),
    };
    file_headers(body, status, content_type, len, None)
}

async fn ready_body(mut file: tokio::fs::File, len: u64, head: bool) -> Result<RespBody, ()> {
    if head || len == 0 {
        return Ok(empty_body());
    }
    if len > SMALL_FILE {
        return Ok(StreamBody::new(read_body(file).map_ok(Frame::data)).boxed());
    }
    let size = usize::try_from(len).map_err(|_| ())?;
    let mut buf = vec![0u8; size];
    file.read_exact(&mut buf).await.map_err(|_| ())?;
    Ok(empty_full(Bytes::from(buf)))
}

async fn cached_root(path: &Path) -> Result<PathBuf, ()> {
    {
        let guard = ROOTS.lock().unwrap_or_else(|err| err.into_inner());
        if let Some(found) = guard.get(path) {
            return Ok(found.clone());
        }
    }
    let real = tokio::fs::canonicalize(path).await.map_err(|_| ())?;
    let mut guard = ROOTS.lock().unwrap_or_else(|err| err.into_inner());
    Ok(guard
        .entry(path.to_path_buf())
        .or_insert_with(|| real.clone())
        .clone())
}

async fn ranged_file(
    mut file: tokio::fs::File,
    path: &Path,
    head: bool,
    start: u64,
    end: u64,
    total: u64,
    reply: &Reply,
) -> Response<RespBody> {
    let count = end - start + 1;
    if let Err(err) = file.seek(std::io::SeekFrom::Start(start)).await {
        tracing::error!(%err, "файл не открыт");
        return text_response(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let content_type = content_type(path, &reply.types);
    let body = if head {
        empty_body()
    } else if count <= SMALL_FILE {
        match ready_body(file, count, false).await {
            Ok(body) => body,
            Err(()) => return text_response(StatusCode::INTERNAL_SERVER_ERROR),
        }
    } else {
        let limited = file.take(count);
        StreamBody::new(read_body(limited).map_ok(Frame::data)).boxed()
    };
    let content_range = format!("bytes {start}-{end}/{total}");
    file_headers(
        body,
        StatusCode::PARTIAL_CONTENT,
        content_type,
        count,
        Some(content_range),
    )
}

fn file_headers(
    body: RespBody,
    status: StatusCode,
    content_type: &str,
    len: u64,
    content_range: Option<String>,
) -> Response<RespBody> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    let headers = response.headers_mut();
    if let Ok(value) = header::HeaderValue::from_str(content_type) {
        headers.insert(header::CONTENT_TYPE, value);
    }
    if let Ok(value) = header::HeaderValue::from_str(&len.to_string()) {
        headers.insert(header::CONTENT_LENGTH, value);
    }
    if let Some(value) = content_range {
        if let Ok(value) = header::HeaderValue::from_str(&value) {
            headers.insert(header::CONTENT_RANGE, value);
        }
    }
    response
}

fn unsatisfiable(len: u64) -> Response<RespBody> {
    let mut response = text_response(StatusCode::RANGE_NOT_SATISFIABLE);
    if let Ok(value) = header::HeaderValue::from_str(&format!("bytes */{len}")) {
        response.headers_mut().insert(header::CONTENT_RANGE, value);
    }
    response
}

pub(crate) fn text_response(status: StatusCode) -> Response<RespBody> {
    let msg = match status.as_u16() {
        400 => "неверный запрос\n",
        401 => "нужна авторизация\n",
        403 => "запрещено\n",
        404 => "не найдено\n",
        405 => "метод не поддерживается\n",
        409 => "конфликт\n",
        413 => "тело больше лимита\n",
        415 => "тип не поддерживается\n",
        416 => "диапазон вне файла\n",
        500 => "ошибка сервера\n",
        502 => "ошибка шлюза\n",
        503 => "сервис недоступен\n",
        504 => "таймаут шлюза\n",
        _ => "ошибка\n",
    };
    let bytes = Bytes::from(msg);
    let len = bytes.len();
    let mut response = Response::new(empty_full(bytes));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    if let Ok(value) = header::HeaderValue::from_str(&len.to_string()) {
        headers.insert(header::CONTENT_LENGTH, value);
    }
    response
}

/// Поток готового файла: читает крупными порциями, а отдаёт куски не больше
/// `chunk` байт. `Bytes::split_to` делит буфер без копирования данных.
struct FileChunks<R> {
    reader: ReaderStream<R>,
    pending: Bytes,
    chunk: usize,
}

impl<R: AsyncRead + Unpin> FileChunks<R> {
    fn new(reader: R, read_size: usize, chunk: usize) -> Self {
        Self {
            reader: ReaderStream::with_capacity(reader, read_size),
            pending: Bytes::new(),
            chunk,
        }
    }
}

impl<R: AsyncRead + Unpin> Stream for FileChunks<R> {
    type Item = io::Result<Bytes>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        loop {
            if !this.pending.is_empty() {
                let n = this.chunk.min(this.pending.len());
                return Poll::Ready(Some(Ok(this.pending.split_to(n))));
            }
            match Pin::new(&mut this.reader).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Some(Err(err))),
                Poll::Ready(Some(Ok(bytes))) => {
                    if bytes.is_empty() {
                        continue;
                    }
                    this.pending = bytes;
                }
            }
        }
    }
}

/// Потоковое чтение уже готового файла. В HTTP/2 файл читается порциями
/// `max(STREAM_FILE_CHUNK, http2_chunk_size)`, а тело нарезается на куски по
/// `http2_chunk_size` из H2_CHUNK без копирования. HTTP/1.1 (plain и TLS) и
/// HTTP/3 читают и отдают порциями STREAM_FILE_CHUNK.
fn read_body<R: AsyncRead + Unpin>(reader: R) -> FileChunks<R> {
    match H2_CHUNK.try_with(|chunk| *chunk) {
        Ok(chunk) if chunk > 0 => FileChunks::new(reader, chunk.max(STREAM_FILE_CHUNK), chunk),
        _ => FileChunks::new(reader, STREAM_FILE_CHUNK, STREAM_FILE_CHUNK),
    }
}

fn empty_body() -> RespBody {
    empty_full(Bytes::new())
}

fn empty_full(bytes: Bytes) -> RespBody {
    Full::new(bytes).map_err(|err| match err {}).boxed()
}

/// Content-Type из таблицы `types`/`default_type`, унаследованной выбранным
/// location (вместе со встроенной таблицей). Последнее расширение пути,
/// регистр не важен; файл без расширения и неизвестное расширение получают
/// `default_type` либо встроенный `application/octet-stream`.
fn content_type<'a>(path: &Path, types: &'a crate::config::ContentTypes) -> &'a str {
    types.for_path(path)
}

fn join_decoded(base: &Path, decoded: &str) -> Result<PathBuf, StatusCode> {
    if decoded.as_bytes().contains(&0) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut out = base.to_path_buf();
    for comp in decoded.split(['/', '\\']) {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." || comp.contains([':', '\0']) {
            return Err(StatusCode::BAD_REQUEST);
        }
        out.push(comp);
    }
    Ok(out)
}

fn percent_decode(input: &str) -> Result<String, ()> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return Err(());
            }
            let hi = hex(bytes[index + 1])?;
            let lo = hex(bytes[index + 2])?;
            out.push((hi << 4) | lo);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

fn hex(byte: u8) -> Result<u8, ()> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(()),
    }
}

#[cfg(test)]
async fn existing_file(base: &Path, candidate: &Path) -> Result<Option<PathBuf>, StatusCode> {
    existing_file_checked(&HttpCore::default(), base, candidate).await
}

async fn existing_file_checked(
    core: &HttpCore,
    base: &Path,
    candidate: &Path,
) -> Result<Option<PathBuf>, StatusCode> {
    match resolve_under_checked(core, base, candidate).await? {
        Some((path, kind)) if kind.is_file() => Ok(Some(path)),
        _ => Ok(None),
    }
}

async fn existing_dir_checked(
    core: &HttpCore,
    base: &Path,
    candidate: &Path,
) -> Result<bool, StatusCode> {
    match resolve_under_checked(core, base, candidate).await? {
        Some((_, kind)) if kind.is_dir() => Ok(true),
        _ => Ok(false),
    }
}

async fn resolve_under_checked(
    core: &HttpCore,
    base: &Path,
    candidate: &Path,
) -> Result<Option<(PathBuf, std::fs::FileType)>, StatusCode> {
    if !candidate.starts_with(base) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let relative = candidate
        .strip_prefix(base)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    // from= действует, только если путь начинается с этого префикса; иначе
    // проверяются все компоненты (ngx_http_set_disable_symlinks).
    let from = match (&core.disable_symlinks_from, core.disable_symlinks) {
        (Some(from), mode) if mode != DisableSymlinks::Off => {
            if candidate.starts_with(from) {
                Some(from.clone())
            } else {
                match tokio::fs::canonicalize(from).await {
                    Ok(real) if candidate.starts_with(&real) => Some(real),
                    _ => None,
                }
            }
        }
        _ => None,
    };
    let mut current = base.to_path_buf();
    let mut kind = None;
    for comp in relative.components() {
        match comp {
            std::path::Component::Normal(part) => current.push(part),
            std::path::Component::CurDir => continue,
            _ => return Err(StatusCode::BAD_REQUEST),
        }
        // Компоненты до from= включительно не проверяются.
        let skip = from
            .as_ref()
            .is_some_and(|start| start.starts_with(&current));
        let check = core.disable_symlinks != DisableSymlinks::Off && !skip;
        match tokio::fs::symlink_metadata(&current).await {
            Ok(meta) if meta.file_type().is_symlink() => {
                if check {
                    match core.disable_symlinks {
                        DisableSymlinks::On => return Err(StatusCode::FORBIDDEN),
                        DisableSymlinks::IfNotOwner => {
                            #[cfg(unix)]
                            {
                                use std::os::unix::fs::MetadataExt;
                                let link_uid = meta.uid();
                                let Ok(real) = tokio::fs::canonicalize(&current).await else {
                                    return Ok(None);
                                };
                                let Ok(target) = tokio::fs::metadata(&real).await else {
                                    return Ok(None);
                                };
                                if link_uid != target.uid() {
                                    return Err(StatusCode::FORBIDDEN);
                                }
                            }
                            #[cfg(not(unix))]
                            {
                                let _ = &meta;
                                return Err(StatusCode::FORBIDDEN);
                            }
                        }
                        DisableSymlinks::Off => {}
                    }
                }
                let real = match tokio::fs::canonicalize(&current).await {
                    Ok(real) => real,
                    Err(_) => return Ok(None),
                };
                if !real.starts_with(base) {
                    return Err(StatusCode::BAD_REQUEST);
                }
                let meta = match tokio::fs::symlink_metadata(&real).await {
                    Ok(meta) => meta,
                    Err(_) => return Ok(None),
                };
                current = real;
                kind = Some(meta.file_type());
            }
            Ok(meta) => kind = Some(meta.file_type()),
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => return Ok(None),
        }
    }
    if let Some(kind) = kind {
        return Ok(Some((current, kind)));
    }
    match tokio::fs::symlink_metadata(&current).await {
        Ok(meta) => Ok(Some((current, meta.file_type()))),
        Err(_) => Ok(None),
    }
}

struct LimitedIo<S> {
    inner: S,
    read_timeout: Duration,
    write_timeout: Duration,
    header_limit: usize,
    headers_seen: usize,
    headers_done: bool,
    tail: [u8; 3],
    tail_len: usize,
    read_deadline: Option<tokio::time::Instant>,
    read_sleep: Option<Pin<Box<Sleep>>>,
    write_deadline: Option<tokio::time::Instant>,
    write_sleep: Option<Pin<Box<Sleep>>>,
    pace: Arc<Pace>,
    seen_epoch: u64,
    idle_phase: bool,
    scan_headers: bool,
}

impl<S> LimitedIo<S> {
    fn new(
        inner: S,
        read_timeout: Duration,
        write_timeout: Duration,
        header_limit: usize,
        pace: Arc<Pace>,
        scan_headers: bool,
    ) -> Self {
        Self {
            inner,
            read_timeout,
            write_timeout,
            header_limit,
            headers_seen: 0,
            headers_done: false,
            tail: [0; 3],
            tail_len: 0,
            read_deadline: None,
            read_sleep: None,
            write_deadline: None,
            write_sleep: None,
            pace,
            seen_epoch: 0,
            idle_phase: false,
            scan_headers,
        }
    }

    fn sync_epoch(&mut self) {
        let epoch = self.pace.epoch.load(Ordering::Relaxed);
        if epoch != self.seen_epoch {
            self.seen_epoch = epoch;
            self.headers_done = false;
            self.headers_seen = 0;
            self.tail_len = 0;
            self.read_deadline = None;
            self.read_sleep = None;
            self.idle_phase = true;
        }
    }

    fn begin_read(&mut self) {
        if self.read_deadline.is_none() {
            let pause = if self.idle_phase {
                let ms = self.pace.idle_ms.load(Ordering::Relaxed);
                Duration::from_millis(ms.max(1))
            } else {
                self.read_timeout
            };
            self.read_deadline = Some(tokio::time::Instant::now() + pause);
        }
    }

    fn begin_write(&mut self) {
        if self.write_deadline.is_none() {
            self.write_deadline = Some(tokio::time::Instant::now() + self.write_timeout);
        }
    }

    /// Таймер создаётся только при реальном ожидании: успешные записи и чтения
    /// не трогают timer wheel и не выделяют Sleep на каждый chunk.
    fn poll_read_timer(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let deadline = self.read_deadline.expect("дедлайн чтения установлен");
        if self.read_sleep.is_none() {
            self.read_sleep = Some(Box::pin(sleep_until(deadline)));
        }
        self.read_sleep
            .as_mut()
            .expect("Sleep создан выше")
            .as_mut()
            .poll(cx)
    }

    fn poll_write_timer(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let deadline = self.write_deadline.expect("дедлайн записи установлен");
        if self.write_sleep.is_none() {
            self.write_sleep = Some(Box::pin(sleep_until(deadline)));
        }
        self.write_sleep
            .as_mut()
            .expect("Sleep создан выше")
            .as_mut()
            .poll(cx)
    }

    fn finish_write(&mut self) {
        self.write_deadline = None;
        self.write_sleep = None;
    }

    fn observe_headers(&mut self, new_bytes: &[u8]) -> bool {
        let mut window = Vec::with_capacity(self.tail_len + new_bytes.len());
        window.extend_from_slice(&self.tail[..self.tail_len]);
        window.extend_from_slice(new_bytes);
        if let Some(at) = window.windows(4).position(|part| part == b"\r\n\r\n") {
            let new_header = (at + 4).saturating_sub(self.tail_len);
            self.headers_seen += new_header;
            self.headers_done = true;
            self.tail_len = 0;
        } else {
            self.headers_seen += new_bytes.len();
            let keep = window.len().min(3);
            self.tail[..keep].copy_from_slice(&window[window.len() - keep..]);
            self.tail_len = keep;
        }
        self.headers_seen > self.header_limit
    }
}

impl<S> AsyncRead for LimitedIo<S>
where
    S: AsyncRead + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.sync_epoch();
        this.begin_read();
        let deadline = this.read_deadline.expect("дедлайн чтения установлен");
        if tokio::time::Instant::now() >= deadline {
            return Poll::Ready(Err(io::Error::new(ErrorKind::TimedOut, "таймаут чтения")));
        }
        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Pending => {
                if this.poll_read_timer(cx).is_ready() {
                    return Poll::Ready(Err(io::Error::new(ErrorKind::TimedOut, "таймаут чтения")));
                }
                Poll::Pending
            }
            Poll::Ready(Err(err)) => {
                this.read_deadline = None;
                this.read_sleep = None;
                Poll::Ready(Err(err))
            }
            Poll::Ready(Ok(())) => {
                this.read_deadline = None;
                this.read_sleep = None;
                if this.idle_phase && buf.filled().len() > before {
                    this.idle_phase = false;
                }
                if this.scan_headers && !this.headers_done {
                    let new_bytes = buf.filled()[before..].to_vec();
                    if this.observe_headers(&new_bytes) {
                        buf.set_filled(before);
                        return Poll::Ready(Err(io::Error::new(
                            ErrorKind::InvalidData,
                            "заголовок больше лимита",
                        )));
                    }
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl<S> AsyncWrite for LimitedIo<S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.begin_write();
        if tokio::time::Instant::now() >= this.write_deadline.expect("дедлайн записи установлен")
        {
            return Poll::Ready(Err(io::Error::new(ErrorKind::TimedOut, "таймаут записи")));
        }
        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Pending => {
                if this.poll_write_timer(cx).is_ready() {
                    return Poll::Ready(Err(io::Error::new(ErrorKind::TimedOut, "таймаут записи")));
                }
                Poll::Pending
            }
            Poll::Ready(Ok(n)) if n > 0 => {
                this.finish_write();
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.begin_write();
        if tokio::time::Instant::now() >= this.write_deadline.expect("дедлайн записи установлен")
        {
            return Poll::Ready(Err(io::Error::new(ErrorKind::TimedOut, "таймаут записи")));
        }
        match Pin::new(&mut this.inner).poll_write_vectored(cx, bufs) {
            Poll::Pending => {
                if this.poll_write_timer(cx).is_ready() {
                    return Poll::Ready(Err(io::Error::new(ErrorKind::TimedOut, "таймаут записи")));
                }
                Poll::Pending
            }
            Poll::Ready(Ok(n)) if n > 0 => {
                this.finish_write();
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.begin_write();
        if tokio::time::Instant::now() >= this.write_deadline.expect("дедлайн записи установлен")
        {
            return Poll::Ready(Err(io::Error::new(ErrorKind::TimedOut, "таймаут записи")));
        }
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Pending => {
                if this.poll_write_timer(cx).is_ready() {
                    return Poll::Ready(Err(io::Error::new(ErrorKind::TimedOut, "таймаут записи")));
                }
                Poll::Pending
            }
            Poll::Ready(Ok(())) => {
                this.finish_write();
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.begin_write();
        if tokio::time::Instant::now() >= this.write_deadline.expect("дедлайн записи установлен")
        {
            return Poll::Ready(Err(io::Error::new(ErrorKind::TimedOut, "таймаут записи")));
        }
        match Pin::new(&mut this.inner).poll_shutdown(cx) {
            Poll::Pending => {
                if this.poll_write_timer(cx).is_ready() {
                    return Poll::Ready(Err(io::Error::new(ErrorKind::TimedOut, "таймаут записи")));
                }
                Poll::Pending
            }
            Poll::Ready(Ok(())) => {
                this.finish_write();
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

#[cfg(test)]
pub(crate) async fn read_response<R>(socket: &mut R) -> io::Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let mut raw = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if raw.len() > 1024 * 1024 {
            return Err(io::Error::new(ErrorKind::InvalidData, "заголовок ответа"));
        }
        let n = socket.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(ErrorKind::UnexpectedEof, "обрыв"));
        }
        raw.extend_from_slice(&tmp[..n]);
        if let Some(pos) = raw.windows(4).position(|part| part == b"\r\n\r\n") {
            break pos;
        }
    };
    let head = &raw[..header_end];
    let mut body = raw[header_end + 4..].to_vec();
    let header_bytes = raw[..header_end + 4].to_vec();
    if let Some(len) = header_content_length(head) {
        while body.len() < len {
            let n = socket.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(len);
        let mut out = header_bytes;
        out.extend(body);
        return Ok(out);
    }
    if header_is_chunked(head) {
        let decoded = read_chunks(socket, &mut body, &mut tmp).await?;
        let mut out = header_bytes;
        out.extend(decoded);
        return Ok(out);
    }
    loop {
        match socket.read(&mut tmp).await {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&tmp[..n]),
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
                ) =>
            {
                break
            }
            Err(err) => return Err(err),
        }
    }
    let mut out = header_bytes;
    out.extend(body);
    Ok(out)
}

#[cfg(test)]
fn header_content_length(head: &[u8]) -> Option<usize> {
    let text = String::from_utf8_lossy(head);
    for line in text.split("\r\n") {
        let Some(rest) = line
            .strip_prefix("Content-Length:")
            .or_else(|| line.strip_prefix("content-length:"))
        else {
            continue;
        };
        return rest.trim().parse().ok();
    }
    None
}

#[cfg(test)]
fn header_is_chunked(head: &[u8]) -> bool {
    let text = String::from_utf8_lossy(head);
    text.split("\r\n").any(|line| {
        let Some(rest) = line
            .strip_prefix("Transfer-Encoding:")
            .or_else(|| line.strip_prefix("transfer-encoding:"))
        else {
            return false;
        };
        rest.split(',')
            .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
    })
}

#[cfg(test)]
async fn read_chunks<R>(socket: &mut R, rest: &mut Vec<u8>, tmp: &mut [u8]) -> io::Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let mut decoded = Vec::new();
    loop {
        let line_end = loop {
            if let Some(pos) = rest.windows(2).position(|part| part == b"\r\n") {
                break pos;
            }
            let n = socket.read(tmp).await?;
            if n == 0 {
                return Err(io::Error::new(ErrorKind::UnexpectedEof, "обрыв"));
            }
            rest.extend_from_slice(&tmp[..n]);
        };
        let line = std::str::from_utf8(&rest[..line_end]).unwrap_or("");
        let size_hex = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| io::Error::new(ErrorKind::InvalidData, "chunk"))?;
        rest.drain(..line_end + 2);
        if size == 0 {
            break;
        }
        while rest.len() < size + 2 {
            let n = socket.read(tmp).await?;
            if n == 0 {
                return Err(io::Error::new(ErrorKind::UnexpectedEof, "обрыв"));
            }
            rest.extend_from_slice(&tmp[..n]);
        }
        decoded.extend_from_slice(&rest[..size]);
        rest.drain(..size + 2);
    }
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn join_request(base: &Path, raw: &str) -> Result<PathBuf, StatusCode> {
        let decoded = percent_decode(raw).map_err(|_| StatusCode::BAD_REQUEST)?;
        join_decoded(base, &decoded)
    }

    fn marker(kind: LocationKind, name: &str) -> Location {
        Location {
            kind,
            files: Some(Files {
                base: FileBase::Root(PathBuf::from(name)),
                index: vec!["index.html".to_string()],
                try_files: vec![TryItem::Uri, TryItem::UriDir, TryItem::Status(404)],
                error_page: std::collections::BTreeMap::new(),
            }),
            proxy: None,
            grpc: None,
            app: None,
            reply: Reply::default(),
            access: crate::access::Access::default(),
            script: Vec::new(),
            rewrite_log: false,
            extra: extra::Extra::default(),
        }
    }

    fn chosen<'a>(locations: &'a [Location], path: &str) -> &'a str {
        let location = select_location(locations, path).unwrap();
        location
            .files
            .as_ref()
            .unwrap()
            .base
            .path()
            .to_str()
            .unwrap()
    }

    #[test]
    fn dotdot_and_percent_dotdot_stay_out() {
        let base = Path::new("jail");
        for path in [
            "/../secret.txt",
            "/%2e%2e/secret.txt",
            "/%2E%2E/secret.txt",
            "/%2e%2e%5Csecret.txt",
            "/foo/%2e%2e/secret.txt",
        ] {
            assert!(
                matches!(join_request(base, path), Err(StatusCode::BAD_REQUEST)),
                "{path}"
            );
        }
        let inside = join_request(base, "/hello.txt").unwrap();
        assert!(inside.ends_with("hello.txt"));
        assert!(!inside.ends_with("secret.txt"));
    }

    #[tokio::test]
    async fn disable_nagle_sets_nodelay() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connect = tokio::spawn(async move {
            let socket = tokio::net::TcpStream::connect(addr).await.unwrap();
            disable_nagle(&socket);
            assert!(socket.nodelay().unwrap());
        });
        let _accepted = listener.accept().await.unwrap();
        connect.await.unwrap();
    }

    #[tokio::test]
    async fn small_and_large_files_return_every_byte() {
        use http_body_util::BodyExt;
        let dir = tempfile::tempdir().unwrap();
        let small_path = dir.path().join("small.txt");
        let large_path = dir.path().join("large.bin");
        std::fs::write(&small_path, b"abc").unwrap();
        let mut big = vec![0u8; 70 * 1024];
        big[0] = b'A';
        big[70 * 1024 - 1] = b'Z';
        std::fs::write(&large_path, &big).unwrap();
        let base = tokio::fs::canonicalize(dir.path()).await.unwrap();
        let reply = Reply::default();
        let headers = HeaderMap::new();
        let small = file_response(&base, small_path, false, StatusCode::OK, &reply, &headers).await;
        let large = file_response(&base, large_path, false, StatusCode::OK, &reply, &headers).await;
        let small_body = small.into_body().collect().await.unwrap().to_bytes();
        let large_body = large.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(small_body.as_ref(), b"abc");
        assert_eq!(large_body.len(), 70 * 1024);
        assert_eq!(large_body[0], b'A');
        assert_eq!(large_body[large_body.len() - 1], b'Z');
    }

    #[tokio::test]
    async fn symlink_outside_root_is_rejected_and_inside_is_served() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.txt");
        std::fs::write(&secret, b"SECRET").unwrap();
        std::fs::write(root.path().join("inside.txt"), b"INSIDE").unwrap();
        let leak = root.path().join("leak.txt");
        let alias = root.path().join("alias.txt");
        let linked = {
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(secret.as_path(), leak.as_path()).is_ok()
                    && std::os::unix::fs::symlink(root.path().join("inside.txt"), alias.as_path())
                        .is_ok()
            }
            #[cfg(windows)]
            {
                std::os::windows::fs::symlink_file(&secret, &leak).is_ok()
                    && std::os::windows::fs::symlink_file(root.path().join("inside.txt"), &alias)
                        .is_ok()
            }
        };
        if !linked {
            return;
        }
        let base = tokio::fs::canonicalize(root.path()).await.unwrap();
        let outside_hit = existing_file(&base, &base.join("leak.txt")).await;
        assert!(matches!(outside_hit, Err(StatusCode::BAD_REQUEST)));
        let inside = existing_file(&base, &base.join("alias.txt")).await.unwrap();
        let inside = inside.expect("файл внутри корня");
        let bytes = tokio::fs::read(&inside).await.unwrap();
        assert_eq!(bytes, b"INSIDE");
    }

    #[test]
    fn nul_and_broken_percent_are_rejected() {
        assert!(matches!(
            join_request(Path::new("jail"), "/%00"),
            Err(StatusCode::BAD_REQUEST)
        ));
        assert!(matches!(
            join_request(Path::new("jail"), "/%2"),
            Err(StatusCode::BAD_REQUEST)
        ));
        assert!(matches!(
            join_request(Path::new("jail"), "/%zz"),
            Err(StatusCode::BAD_REQUEST)
        ));
    }

    #[test]
    fn most_specific_location_wins() {
        let locations = vec![
            marker(
                LocationKind::Prefix {
                    path: "/".to_string(),
                    skip_regex: false,
                },
                "root",
            ),
            marker(
                LocationKind::Prefix {
                    path: "/assets".to_string(),
                    skip_regex: false,
                },
                "assets",
            ),
            marker(LocationKind::Exact("/exact.txt".to_string()), "exact"),
            marker(
                LocationKind::Prefix {
                    path: "/safe".to_string(),
                    skip_regex: true,
                },
                "safe",
            ),
            marker(
                LocationKind::Regex {
                    ignore_case: false,
                    compiled: regex::Regex::new(r"\.txt$").unwrap(),
                },
                "regex",
            ),
        ];
        assert_eq!(chosen(&locations, "/"), "root");
        assert_eq!(chosen(&locations, "/assets/page.html"), "assets");
        assert_eq!(chosen(&locations, "/assets-evil"), "root");
        assert_eq!(chosen(&locations, "/note.txt"), "regex");
        assert_eq!(chosen(&locations, "/exact.txt"), "exact");
        assert_eq!(chosen(&locations, "/safe/a.txt"), "safe");
    }

    #[test]
    fn unknown_host_uses_default_server() {
        let sites = vec![
            Site {
                names: vec!["app.test".to_string()],
                default: false,
                extra: crate::extra::Extra::default(),
                redirect: None,
                reply: Reply::default(),
                access: crate::access::Access::default(),
                script: Vec::new(),
                rewrite_log: false,
                locations: vec![marker(
                    LocationKind::Prefix {
                        path: "/".to_string(),
                        skip_regex: false,
                    },
                    "app",
                )],
            },
            Site {
                names: vec!["default.test".to_string()],
                default: true,
                extra: crate::extra::Extra::default(),
                redirect: None,
                reply: Reply::default(),
                access: crate::access::Access::default(),
                script: Vec::new(),
                rewrite_log: false,
                locations: vec![marker(
                    LocationKind::Prefix {
                        path: "/".to_string(),
                        skip_regex: false,
                    },
                    "default",
                )],
            },
        ];
        let app = select_site(&sites, Some("app.test")).unwrap();
        assert_eq!(
            app.locations[0]
                .files
                .as_ref()
                .unwrap()
                .base
                .path()
                .to_str()
                .unwrap(),
            "app"
        );
        let fallback = select_site(&sites, Some("other.test")).unwrap();
        assert_eq!(
            fallback.locations[0]
                .files
                .as_ref()
                .unwrap()
                .base
                .path()
                .to_str()
                .unwrap(),
            "default"
        );
        let missing = select_site(&sites, None).unwrap();
        assert!(missing.default);
    }

    // --- access-лог после фактической передачи тела (O1) ---

    use std::collections::{BTreeMap, VecDeque};

    /// Потокобезопасный приёмник событий выбранного target для одного потока теста.
    #[derive(Clone)]
    struct AccessCapture {
        target: &'static str,
        events: Arc<std::sync::Mutex<Vec<BTreeMap<String, String>>>>,
    }

    impl Default for AccessCapture {
        fn default() -> Self {
            Self {
                target: "access",
                events: Arc::new(std::sync::Mutex::new(Vec::new())),
            }
        }
    }

    impl AccessCapture {
        fn events(&self) -> Vec<BTreeMap<String, String>> {
            self.events.lock().unwrap().clone()
        }

        fn one(&self) -> BTreeMap<String, String> {
            let events = self.events();
            assert_eq!(events.len(), 1, "ожидалось одно событие: {events:?}");
            events.into_iter().next().unwrap()
        }
    }

    struct CapturedFields(BTreeMap<String, String>);

    impl tracing::field::Visit for CapturedFields {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0
                .insert(field.name().to_string(), format!("{value:?}"));
        }

        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.0.insert(field.name().to_string(), value.to_string());
        }

        fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
            self.0.insert(field.name().to_string(), value.to_string());
        }

        fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
            self.0.insert(field.name().to_string(), value.to_string());
        }

        fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
            self.0.insert(field.name().to_string(), value.to_string());
        }
    }

    impl tracing::Subscriber for AccessCapture {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            if event.metadata().target() != self.target {
                return;
            }
            let mut fields = CapturedFields(BTreeMap::new());
            event.record(&mut fields);
            self.events.lock().unwrap().push(fields.0);
        }

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    #[derive(Clone, Copy)]
    enum TestFrame {
        Data(&'static [u8]),
        Trailers,
        Error,
        Pending,
    }

    struct TestBody {
        frames: VecDeque<TestFrame>,
    }

    impl TestBody {
        fn new(frames: impl IntoIterator<Item = TestFrame>) -> Self {
            Self {
                frames: frames.into_iter().collect(),
            }
        }
    }

    impl Body for TestBody {
        type Data = Bytes;
        type Error = io::Error;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
            match self.frames.pop_front() {
                Some(TestFrame::Data(bytes)) => {
                    Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(bytes)))))
                }
                Some(TestFrame::Trailers) => {
                    let mut trailers = HeaderMap::new();
                    trailers.insert(
                        header::HeaderName::from_static("x-test-trailer"),
                        header::HeaderValue::from_static("1"),
                    );
                    Poll::Ready(Some(Ok(Frame::trailers(trailers))))
                }
                Some(TestFrame::Error) => Poll::Ready(Some(Err(io::Error::other("тестовое тело")))),
                Some(TestFrame::Pending) => Poll::Pending,
                None => Poll::Ready(None),
            }
        }
    }

    fn test_access_fields(method: Method, status: StatusCode) -> AccessFields {
        AccessFields {
            request_id: 7,
            peer: "127.0.0.1:8080".parse().unwrap(),
            method,
            path: AccessPath::Owned("/stream".to_string()),
            status: status.as_u16(),
            started: Instant::now(),
            span: None,
            trace_root: None,
            static_stream: None,
            access_logs: Vec::new(),
            log: None,
        }
    }

    fn test_access_response(
        status: StatusCode,
        method: Method,
        body: RespBody,
    ) -> (Response<RespBody>, AccessFields) {
        (
            Response::builder().status(status).body(body).unwrap(),
            test_access_fields(method, status),
        )
    }

    fn poll_test_body(
        response: &mut Response<RespBody>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        Pin::new(response.body_mut()).poll_frame(&mut cx)
    }

    fn next_frame(response: &mut Response<RespBody>) -> Option<Result<Frame<Bytes>, io::Error>> {
        match poll_test_body(response) {
            Poll::Ready(item) => item,
            Poll::Pending => panic!("тело неожиданно вернуло Pending"),
        }
    }

    fn full_resp(bytes: &'static [u8]) -> RespBody {
        Full::new(Bytes::from_static(bytes))
            .map_err(|err: std::convert::Infallible| match err {})
            .boxed()
    }

    fn field<'a>(event: &'a BTreeMap<String, String>, name: &str) -> &'a str {
        event
            .get(name)
            .unwrap_or_else(|| panic!("нет поля {name}: {event:?}"))
    }

    #[test]
    fn access_stats_counts_only_data_frames() {
        let mut stats = AccessStats::default();
        stats.add_frame(&Frame::data(Bytes::from_static(b"abc")));
        let mut trailers = HeaderMap::new();
        trailers.insert(
            header::HeaderName::from_static("x-test-trailer"),
            header::HeaderValue::from_static("1"),
        );
        stats.add_frame(&Frame::trailers(trailers));
        stats.add_frame(&Frame::data(Bytes::new()));
        stats.add_frame(&Frame::data(Bytes::from_static(b"defg")));
        assert_eq!(stats.bytes_sent, 7);
        assert!(stats.finish(AccessOutcome::Complete));
        assert!(!stats.finish(AccessOutcome::Aborted));
        assert!(!stats.finish(AccessOutcome::Error));
        assert_eq!(stats.outcome, Some(AccessOutcome::Complete));
    }

    #[test]
    fn access_path_collapses_acme_token() {
        let path = AccessPath::new("/.well-known/acme-challenge/secret-token".to_string());
        assert_eq!(path.as_str(), "/.well-known/acme-challenge/");
        let path = AccessPath::new("/stream".to_string());
        assert_eq!(path.as_str(), "/stream");
    }

    #[test]
    fn access_log_hides_acme_token() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let fields = AccessFields {
            path: AccessPath::new("/.well-known/acme-challenge/secret-token".to_string()),
            ..test_access_fields(Method::GET, StatusCode::OK)
        };
        drop(access_logged(Response::new(empty_body()), fields));
        let event = capture.one();
        assert_eq!(field(&event, "path"), "/.well-known/acme-challenge/");
        assert!(!format!("{event:?}").contains("secret-token"));
    }

    #[test]
    fn access_body_logs_sum_of_data_frames_once_at_end() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let body: RespBody = TestBody::new([
            TestFrame::Data(b"ab"),
            TestFrame::Data(b""),
            TestFrame::Data(b"cde"),
        ])
        .boxed();
        let (response, fields) = test_access_response(StatusCode::OK, Method::GET, body);
        let mut response = access_logged(response, fields);

        assert!(capture.events().is_empty());
        let frame = next_frame(&mut response).unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"ab"));
        let frame = next_frame(&mut response).unwrap().unwrap();
        assert!(frame.into_data().unwrap().is_empty());
        assert!(capture.events().is_empty());
        let frame = next_frame(&mut response).unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"cde"));
        assert!(capture.events().is_empty());
        assert!(next_frame(&mut response).is_none());

        let event = capture.one();
        assert_eq!(field(&event, "message"), "доступ");
        assert_eq!(field(&event, "bytes_sent"), "5");
        assert_eq!(field(&event, "outcome"), "complete");
        assert_eq!(field(&event, "request_id"), "7");
        assert_eq!(field(&event, "method"), "GET");
        assert_eq!(field(&event, "path"), "/stream");
        assert_eq!(field(&event, "status"), "200");
        assert_eq!(field(&event, "peer"), "127.0.0.1:8080");
        assert!(field(&event, "duration_ms").parse::<u64>().is_ok());
        assert!(!event.contains_key("phase"));
        assert!(!event.contains_key("bytes"));

        drop(response);
        assert_eq!(capture.events().len(), 1);
    }

    #[test]
    fn access_body_trailers_complete_without_adding_bytes() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let body: RespBody = TestBody::new([
            TestFrame::Data(b"abc"),
            TestFrame::Trailers,
            TestFrame::Data(b"zzz"),
        ])
        .boxed();
        let (response, fields) = test_access_response(StatusCode::OK, Method::GET, body);
        let mut response = access_logged(response, fields);

        let frame = next_frame(&mut response).unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"abc"));
        assert!(capture.events().is_empty());
        let frame = next_frame(&mut response).unwrap().unwrap();
        assert!(frame.trailers_ref().is_some());
        // trailers завершают поток; даже если тело опросить дальше, событие одно.
        let frame = next_frame(&mut response).unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"zzz"));
        assert!(next_frame(&mut response).is_none());

        let event = capture.one();
        assert_eq!(field(&event, "bytes_sent"), "3");
        assert_eq!(field(&event, "outcome"), "complete");
        drop(response);
        assert_eq!(capture.events().len(), 1);
    }

    #[test]
    fn access_body_error_logs_partial_bytes_once() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let body: RespBody = TestBody::new([
            TestFrame::Data(b"abc"),
            TestFrame::Error,
            TestFrame::Data(b"ignored"),
        ])
        .boxed();
        let (response, fields) = test_access_response(StatusCode::OK, Method::GET, body);
        let mut response = access_logged(response, fields);

        let frame = next_frame(&mut response).unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"abc"));
        assert!(capture.events().is_empty());
        let error = next_frame(&mut response).unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Other);

        let event = capture.one();
        assert_eq!(field(&event, "bytes_sent"), "3");
        assert_eq!(field(&event, "outcome"), "error");
        drop(response);
        assert_eq!(capture.events().len(), 1);
    }

    #[test]
    fn access_body_drop_logs_aborted_with_partial_bytes() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let body: RespBody = TestBody::new([TestFrame::Data(b"abcd"), TestFrame::Pending]).boxed();
        let (response, fields) = test_access_response(StatusCode::OK, Method::GET, body);
        let mut response = access_logged(response, fields);

        let frame = next_frame(&mut response).unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"abcd"));
        assert!(matches!(poll_test_body(&mut response), Poll::Pending));
        assert!(capture.events().is_empty());
        drop(response);

        let event = capture.one();
        assert_eq!(field(&event, "bytes_sent"), "4");
        assert_eq!(field(&event, "outcome"), "aborted");
    }

    #[test]
    fn access_body_full_body_completes_when_hyper_stops_after_last_frame() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let (response, fields) =
            test_access_response(StatusCode::OK, Method::GET, full_resp(b"abc"));
        let mut response = access_logged(response, fields);

        let frame = next_frame(&mut response).unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"abc"));
        // hyper h1 после последнего data-кадра спрашивает is_end_stream() и
        // выбрасывает тело, не вызывая poll_frame() до Ready(None).
        let event = capture.one();
        assert_eq!(field(&event, "bytes_sent"), "3");
        assert_eq!(field(&event, "outcome"), "complete");
        drop(response);
        assert_eq!(capture.events().len(), 1);
    }

    #[test]
    fn access_body_empty_body_dropped_without_poll_is_complete() {
        let cases = [
            (Method::HEAD, StatusCode::OK, full_resp(b"abc"), Some("3")),
            (Method::GET, StatusCode::NO_CONTENT, empty_body(), None),
            (Method::GET, StatusCode::NOT_MODIFIED, empty_body(), None),
            (Method::GET, StatusCode::OK, empty_body(), None),
            (
                Method::GET,
                StatusCode::OK,
                TestBody::new([TestFrame::Pending]).boxed(),
                Some("0"),
            ),
        ];
        for (method, status, body, length) in cases {
            let capture = AccessCapture::default();
            let guard = tracing::subscriber::set_default(capture.clone());
            let mut response = Response::builder().status(status).body(body).unwrap();
            if let Some(length) = length {
                response.headers_mut().insert(
                    header::CONTENT_LENGTH,
                    header::HeaderValue::from_static(length),
                );
            }
            let fields = test_access_fields(method, status);
            let response = access_logged(response, fields);
            drop(response);
            drop(guard);
            let event = capture.one();
            assert_eq!(field(&event, "outcome"), "complete", "{status}");
            assert_eq!(field(&event, "bytes_sent"), "0", "{status}");
        }
    }

    /// Настоящий hyper h1: один запрос по TCP, возвращает сырой ответ и события
    /// access-лога, снятые с потока теста (без глобального subscriber).
    async fn http1_access_exchange(
        request: &'static [u8],
        response: Response<RespBody>,
        fields: AccessFields,
    ) -> (String, Vec<BTreeMap<String, String>>) {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let response = access_logged(response, fields);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let pending = std::sync::Mutex::new(Some(response));
            let service = service_fn(move |_request: Request<Incoming>| {
                let response = pending.lock().unwrap().take().expect("один запрос");
                async move { Ok::<_, std::convert::Infallible>(response) }
            });
            let _ = http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client.write_all(request).await.unwrap();
        let mut received = Vec::new();
        client.read_to_end(&mut received).await.unwrap();
        server.await.unwrap();
        (
            String::from_utf8_lossy(&received).into_owned(),
            capture.events(),
        )
    }

    #[tokio::test]
    async fn access_log_fires_after_http1_body_frames() {
        let body: RespBody =
            TestBody::new([TestFrame::Data(b"hello "), TestFrame::Data(b"world")]).boxed();
        let response = Response::builder()
            .header(header::CONNECTION, "close")
            .body(body)
            .unwrap();
        let (received, events) = http1_access_exchange(
            b"GET /stream HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
            response,
            test_access_fields(Method::GET, StatusCode::OK),
        )
        .await;
        // Без Content-Length h1 кодирует тело chunked: куски не склеены в сыром ответе.
        assert!(received.contains("hello") && received.contains("world"));
        assert_eq!(events.len(), 1, "{events:?}");
        let event = &events[0];
        assert_eq!(field(event, "bytes_sent"), "11");
        assert_eq!(field(event, "outcome"), "complete");
        assert_eq!(field(event, "path"), "/stream");
    }

    #[tokio::test]
    async fn access_log_content_length_is_complete_without_final_poll() {
        let body: RespBody =
            TestBody::new([TestFrame::Data(b"hello "), TestFrame::Data(b"world")]).boxed();
        let response = Response::builder()
            .header(header::CONTENT_LENGTH, "11")
            .header(header::CONNECTION, "close")
            .body(body)
            .unwrap();
        let (received, events) = http1_access_exchange(
            b"GET /stream HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
            response,
            test_access_fields(Method::GET, StatusCode::OK),
        )
        .await;
        // h1 останавливается по Content-Length и выбрасывает тело, не опрашивая его
        // до Ready(None): исход всё равно complete, а байты — фактические 11.
        assert!(received.contains("hello world"));
        assert_eq!(events.len(), 1, "{events:?}");
        let event = &events[0];
        assert_eq!(field(event, "bytes_sent"), "11");
        assert_eq!(field(event, "outcome"), "complete");
    }

    #[tokio::test]
    async fn access_log_head_without_body_is_complete() {
        let response = Response::builder()
            .header(header::CONTENT_LENGTH, "3")
            .header(header::CONNECTION, "close")
            .body(full_resp(b"abc"))
            .unwrap();
        let (received, events) = http1_access_exchange(
            b"HEAD /stream HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
            response,
            test_access_fields(Method::HEAD, StatusCode::OK),
        )
        .await;
        assert!(received.starts_with("HTTP/1.1 200"));
        assert!(!received.contains("abc"));
        assert_eq!(events.len(), 1, "{events:?}");
        let event = &events[0];
        assert_eq!(field(event, "bytes_sent"), "0");
        assert_eq!(field(event, "outcome"), "complete");
        assert_eq!(field(event, "method"), "HEAD");
    }

    // --- потоковая отдача длинных файлов (O6) ---

    /// Детерминированный двоичный паттерн: границы буфера не совпадают с
    /// повторяющимся содержимым, а исходник не раздувается большими массивами.
    fn stream_pattern(len: usize) -> Vec<u8> {
        let mut state = 0x9E37_79B9_u32;
        (0..len)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (state >> 24) as u8
            })
            .collect()
    }

    fn content_length(headers: &HeaderMap) -> Option<&str> {
        headers
            .get(header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
    }

    fn split_http1_response(received: &[u8]) -> (StatusCode, HeaderMap, Vec<u8>) {
        let end = received
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .expect("заголовки ответа");
        let head = std::str::from_utf8(&received[..end]).unwrap();
        let mut lines = head.split("\r\n");
        let status = lines
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .expect("строка статуса");
        let mut headers = HeaderMap::new();
        for line in lines {
            let (name, value) = line.split_once(':').expect("заголовок");
            headers.append(
                header::HeaderName::from_bytes(name.trim().as_bytes()).unwrap(),
                header::HeaderValue::from_str(value.trim()).unwrap(),
            );
        }
        (
            StatusCode::from_u16(status).unwrap(),
            headers,
            received[end + 4..].to_vec(),
        )
    }

    /// Настоящий HTTP/1.1 через TCP: `file_response` формирует ответ, hyper
    /// пишет его в сокет, клиент разбирает заголовки и тело.
    async fn http1_file_exchange(
        base: &Path,
        path: &Path,
        method: Method,
        extra_headers: &[(&str, &str)],
        reply: Reply,
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = base.to_path_buf();
        let path = path.to_path_buf();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let pending = std::sync::Mutex::new(Some((base, path, reply)));
            let service = service_fn(move |request: Request<Incoming>| {
                let (base, path, reply) = pending.lock().unwrap().take().expect("один запрос");
                let head = request.method() == Method::HEAD;
                async move {
                    let response =
                        file_response(&base, path, head, StatusCode::OK, &reply, request.headers())
                            .await;
                    Ok::<_, std::convert::Infallible>(response)
                }
            });
            let _ = http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut request = format!("{method} /file HTTP/1.1\r\nHost: test\r\nConnection: close\r\n");
        for (name, value) in extra_headers {
            request.push_str(name);
            request.push_str(": ");
            request.push_str(value);
            request.push_str("\r\n");
        }
        request.push_str("\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        let mut received = Vec::new();
        client.read_to_end(&mut received).await.unwrap();
        server.await.unwrap();
        split_http1_response(&received)
    }

    async fn collect_data_frames(mut body: RespBody) -> Vec<Bytes> {
        use http_body_util::BodyExt;

        let mut frames = Vec::new();
        while let Some(frame) = body.frame().await {
            if let Ok(data) = frame.unwrap().into_data() {
                frames.push(data);
            }
        }
        frames
    }

    #[tokio::test]
    async fn http1_streamed_file_sizes_preserve_bytes_and_content_length() {
        let dir = tempfile::tempdir().unwrap();
        let base = tokio::fs::canonicalize(dir.path()).await.unwrap();
        let sizes = [
            0usize,
            1,
            SMALL_FILE as usize,
            SMALL_FILE as usize + 1,
            2 * 1024 * 1024 + 17,
        ];
        for (index, len) in sizes.into_iter().enumerate() {
            let payload = stream_pattern(len);
            let path = base.join(format!("file-{index}.bin"));
            std::fs::write(&path, &payload).unwrap();
            let (status, headers, body) =
                http1_file_exchange(&base, &path, Method::GET, &[], Reply::default()).await;
            let expected_len = len.to_string();
            assert_eq!(status, StatusCode::OK, "размер {len}");
            assert_eq!(
                content_length(&headers),
                Some(expected_len.as_str()),
                "размер {len}"
            );
            assert!(
                headers.get(header::TRANSFER_ENCODING).is_none(),
                "размер {len}"
            );
            assert_eq!(body.as_slice(), payload.as_slice(), "размер {len}");
        }
    }

    #[tokio::test]
    async fn streamed_file_uses_64k_frames_and_keeps_h2_chunk_size() {
        let dir = tempfile::tempdir().unwrap();
        let base = tokio::fs::canonicalize(dir.path()).await.unwrap();
        let len = STREAM_FILE_CHUNK * 3 + 5;
        let payload = stream_pattern(len);
        let path = base.join("stream.bin");
        std::fs::write(&path, &payload).unwrap();
        let reply = Reply::default();
        let headers = HeaderMap::new();

        let response =
            file_response(&base, path.clone(), false, StatusCode::OK, &reply, &headers).await;
        let frames = collect_data_frames(response.into_body()).await;
        assert!(frames.iter().all(|frame| frame.len() <= STREAM_FILE_CHUNK));
        assert_eq!(
            frames.iter().map(Bytes::len).max(),
            Some(STREAM_FILE_CHUNK),
            "HTTP/1.1 должен читать порциями STREAM_FILE_CHUNK"
        );
        assert_eq!(frames.iter().map(Bytes::len).sum::<usize>(), len);

        let h2_chunk = 8 * 1024;
        let response = H2_CHUNK
            .scope(h2_chunk, async {
                file_response(&base, path.clone(), false, StatusCode::OK, &reply, &headers).await
            })
            .await;
        let frames = collect_data_frames(response.into_body()).await;
        assert!(frames.iter().all(|frame| frame.len() <= h2_chunk));
        assert_eq!(
            frames.iter().map(Bytes::len).max(),
            Some(h2_chunk),
            "HTTP/2 должен сохранять http2_chunk_size"
        );
        assert_eq!(frames.iter().map(Bytes::len).sum::<usize>(), len);
    }

    #[tokio::test]
    async fn h2_reads_files_in_64k_blocks_and_keeps_data_frame_chunk_size() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct ReadStats {
            calls: AtomicUsize,
            max_request: AtomicUsize,
        }

        struct StatsReader {
            data: Bytes,
            at: usize,
            stats: Arc<ReadStats>,
        }

        impl AsyncRead for StatsReader {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                self.stats.calls.fetch_add(1, Ordering::Relaxed);
                self.stats
                    .max_request
                    .fetch_max(buf.remaining(), Ordering::Relaxed);
                let this = self.get_mut();
                let take = this.data.len().saturating_sub(this.at).min(buf.remaining());
                buf.put_slice(&this.data[this.at..this.at + take]);
                this.at += take;
                Poll::Ready(Ok(()))
            }
        }

        let len = STREAM_FILE_CHUNK * 3 + 5;
        let payload = stream_pattern(len);
        let stats = Arc::new(ReadStats {
            calls: AtomicUsize::new(0),
            max_request: AtomicUsize::new(0),
        });
        let h2_chunk = 8 * 1024;
        let reader = StatsReader {
            data: Bytes::from(payload.clone()),
            at: 0,
            stats: Arc::clone(&stats),
        };
        let frames = H2_CHUNK
            .scope(h2_chunk, async {
                let body = StreamBody::new(read_body(reader).map_ok(Frame::data)).boxed();
                collect_data_frames(body).await
            })
            .await;
        assert_eq!(
            stats.calls.load(Ordering::Relaxed),
            len.div_ceil(STREAM_FILE_CHUNK) + 1,
            "файл должен читаться блоками по 64 КиБ (плюс чтение в EOF)"
        );
        assert_eq!(
            stats.max_request.load(Ordering::Relaxed),
            STREAM_FILE_CHUNK,
            "буфер чтения должен быть не меньше 64 КиБ"
        );
        assert!(frames.iter().all(|frame| frame.len() <= h2_chunk));
        assert_eq!(frames.iter().map(Bytes::len).max(), Some(h2_chunk));
        let joined: Vec<u8> = frames
            .iter()
            .flat_map(|frame| frame.iter().copied())
            .collect();
        assert_eq!(joined, payload);

        let big_chunk = 128 * 1024;
        let stats = Arc::new(ReadStats {
            calls: AtomicUsize::new(0),
            max_request: AtomicUsize::new(0),
        });
        let reader = StatsReader {
            data: Bytes::from(payload.clone()),
            at: 0,
            stats: Arc::clone(&stats),
        };
        let frames = H2_CHUNK
            .scope(big_chunk, async {
                let body = StreamBody::new(read_body(reader).map_ok(Frame::data)).boxed();
                collect_data_frames(body).await
            })
            .await;
        assert_eq!(
            stats.calls.load(Ordering::Relaxed),
            len.div_ceil(big_chunk) + 1
        );
        assert_eq!(stats.max_request.load(Ordering::Relaxed), big_chunk);
        assert!(frames.iter().all(|frame| frame.len() <= big_chunk));
        assert_eq!(frames.iter().map(Bytes::len).max(), Some(big_chunk));
        assert_eq!(frames.iter().map(Bytes::len).sum::<usize>(), len);
    }

    #[tokio::test]
    async fn http1_head_ranges_and_static_gzip_are_preserved() {
        use std::io::{Read, Write};

        let dir = tempfile::tempdir().unwrap();
        let base = tokio::fs::canonicalize(dir.path()).await.unwrap();
        let len = 2 * 1024 * 1024 + 17;
        let payload = stream_pattern(len);
        let path = base.join("asset.bin");
        std::fs::write(&path, &payload).unwrap();

        let (status, headers, body) =
            http1_file_exchange(&base, &path, Method::HEAD, &[], Reply::default()).await;
        let expected_len = len.to_string();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(content_length(&headers), Some(expected_len.as_str()));
        assert!(body.is_empty(), "HEAD не должен присылать тело");

        let ranges = [
            (1_000usize, 1_000 + SMALL_FILE as usize - 1),
            (5_000usize, 5_000 + SMALL_FILE as usize),
        ];
        for (start, end) in ranges {
            let range = format!("bytes={start}-{end}");
            let (status, headers, body) = http1_file_exchange(
                &base,
                &path,
                Method::GET,
                &[("Range", range.as_str())],
                Reply::default(),
            )
            .await;
            let count = end - start + 1;
            let expected_count = count.to_string();
            assert_eq!(status, StatusCode::PARTIAL_CONTENT, "{range}");
            assert_eq!(
                content_length(&headers),
                Some(expected_count.as_str()),
                "{range}"
            );
            let expected_range = format!("bytes {start}-{end}/{len}");
            assert_eq!(
                headers
                    .get(header::CONTENT_RANGE)
                    .and_then(|value| value.to_str().ok()),
                Some(expected_range.as_str()),
                "{range}"
            );
            assert_eq!(body.as_slice(), &payload[start..=end], "{range}");
        }

        let plain = stream_pattern(256 * 1024 + 3);
        let plain_path = base.join("bundle.txt");
        std::fs::write(&plain_path, &plain).unwrap();
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&plain).unwrap();
        let gz = encoder.finish().unwrap();
        assert!(
            gz.len() as u64 > SMALL_FILE,
            "gzip-файл должен идти потоковым путём"
        );
        std::fs::write(base.join("bundle.txt.gz"), &gz).unwrap();
        let reply = Reply {
            gzip_static: GzipStatic::On,
            ..Reply::default()
        };
        let (status, headers, body) = http1_file_exchange(
            &base,
            &plain_path,
            Method::GET,
            &[("Accept-Encoding", "gzip")],
            reply,
        )
        .await;
        let expected_gz = gz.len().to_string();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers
                .get(header::CONTENT_ENCODING)
                .and_then(|value| value.to_str().ok()),
            Some("gzip")
        );
        assert_eq!(content_length(&headers), Some(expected_gz.as_str()));
        assert_eq!(body, gz);
        let mut decoder = flate2::read::GzDecoder::new(body.as_slice());
        let mut decoded = Vec::new();
        decoder.read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, plain);
    }

    // --- H3-путь и отложенный OTel-спан ---

    #[tokio::test]
    async fn h3_body_frame_loop_counts_data_and_completes_only_after_finish() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let body: RespBody = TestBody::new([
            TestFrame::Data(b"hello "),
            TestFrame::Trailers,
            TestFrame::Data(b"world"),
        ])
        .boxed();
        let (response, fields) = test_access_response(StatusCode::OK, Method::GET, body);
        let mut response = access_body(response, fields, AccessMode::H3);

        // Как write_h3: BodyExt::frame() -> poll_frame, не-data кадры пропускаются,
        // цикл идёт до EOF.
        let mut sent = Vec::new();
        while let Some(next) = response.body_mut().frame().await {
            let frame = next.expect("тело без ошибок");
            let Ok(data) = frame.into_data() else {
                continue;
            };
            sent.push(data);
        }
        assert_eq!(
            sent,
            vec![Bytes::from_static(b"hello "), Bytes::from_static(b"world")]
        );
        assert!(
            capture.events().is_empty(),
            "H3 complete пишется только после finish()"
        );
        response.body_mut().finish(AccessOutcome::Complete);
        let event = capture.one();
        assert_eq!(field(&event, "bytes_sent"), "11");
        assert_eq!(field(&event, "outcome"), "complete");
        assert_eq!(field(&event, "path"), "/stream");
        drop(response);
        assert_eq!(capture.events().len(), 1);
    }

    #[tokio::test]
    async fn h3_body_error_logs_error_once_with_partial_bytes() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let body: RespBody = TestBody::new([
            TestFrame::Data(b"abc"),
            TestFrame::Error,
            TestFrame::Data(b"ignored"),
        ])
        .boxed();
        let (response, fields) = test_access_response(StatusCode::OK, Method::GET, body);
        let mut response = access_body(response, fields, AccessMode::H3);

        let frame = response.body_mut().frame().await.unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"abc"));
        assert!(capture.events().is_empty());
        let error = response.body_mut().frame().await.unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Other);
        let event = capture.one();
        assert_eq!(field(&event, "bytes_sent"), "3");
        assert_eq!(field(&event, "outcome"), "error");
        drop(response);
        assert_eq!(capture.events().len(), 1);
    }

    #[tokio::test]
    async fn h3_drop_before_finish_is_aborted_even_after_last_full_body_frame() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let (response, fields) =
            test_access_response(StatusCode::OK, Method::GET, full_resp(b"abc"));
        let mut response = access_body(response, fields, AccessMode::H3);

        let frame = response.body_mut().frame().await.unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"abc"));
        assert!(
            capture.events().is_empty(),
            "H3 не должен считать is_end_stream/size_hint завершением до FIN"
        );
        // send_data/finish упали или задачу отменили: Drop без finish() => aborted.
        drop(response);
        let event = capture.one();
        assert_eq!(field(&event, "bytes_sent"), "3");
        assert_eq!(field(&event, "outcome"), "aborted");
    }

    #[tokio::test]
    async fn h3_empty_bodies_and_head_complete_after_finish() {
        let cases = [
            (Method::HEAD, StatusCode::OK, empty_body(), Some("3")),
            (Method::GET, StatusCode::NO_CONTENT, empty_body(), None),
            (Method::GET, StatusCode::NOT_MODIFIED, empty_body(), None),
            (Method::GET, StatusCode::OK, empty_body(), None),
        ];
        for (method, status, body, length) in cases {
            let capture = AccessCapture::default();
            let guard = tracing::subscriber::set_default(capture.clone());
            let mut response = Response::builder().status(status).body(body).unwrap();
            if let Some(length) = length {
                response.headers_mut().insert(
                    header::CONTENT_LENGTH,
                    header::HeaderValue::from_static(length),
                );
            }
            let fields = test_access_fields(method, status);
            let mut response = access_body(response, fields, AccessMode::H3);
            assert!(response.body_mut().frame().await.is_none(), "{status}");
            assert!(
                capture.events().is_empty(),
                "H3 пишет complete только после finish(): {status}"
            );
            response.body_mut().finish(AccessOutcome::Complete);
            drop(guard);
            let event = capture.one();
            assert_eq!(field(&event, "outcome"), "complete", "{status}");
            assert_eq!(field(&event, "bytes_sent"), "0", "{status}");
        }
    }

    fn trace_spans(capture: &trace::Capture) -> Vec<trace::SpanData> {
        capture
            .lock()
            .unwrap()
            .iter()
            .flat_map(|batch| batch.spans.iter().cloned())
            .collect()
    }

    fn trace_i64(span: &trace::SpanData, key: &str) -> Option<i64> {
        span.attributes.iter().find_map(|attribute| {
            match (attribute.key == key, &attribute.value) {
                (true, trace::AttributeValue::Int(value)) => Some(*value),
                _ => None,
            }
        })
    }

    #[test]
    fn access_body_finishes_trace_root_with_final_status_bytes_and_ids() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let (root, trace_capture) = trace::build_test_root("http.request", 7, None, true, 1_000, 8);
        let context = root.context();
        let body: RespBody =
            TestBody::new([TestFrame::Data(b"abc"), TestFrame::Data(b"xy")]).boxed();
        let (response, mut fields) = test_access_response(StatusCode::CREATED, Method::POST, body);
        fields.trace_root = Some(root);
        let mut response = access_logged(response, fields);

        assert!(trace_spans(&trace_capture).is_empty());
        assert!(next_frame(&mut response)
            .unwrap()
            .unwrap()
            .into_data()
            .is_ok());
        assert!(next_frame(&mut response)
            .unwrap()
            .unwrap()
            .into_data()
            .is_ok());
        assert!(
            trace_spans(&trace_capture).is_empty(),
            "root не должен завершаться до конца тела"
        );
        assert!(next_frame(&mut response).is_none());

        let event = capture.one();
        assert_eq!(field(&event, "trace_id"), context.trace_id_hex());
        assert_eq!(field(&event, "span_id"), context.span_id_hex());
        assert_eq!(field(&event, "outcome"), "complete");
        assert_eq!(field(&event, "bytes_sent"), "5");
        let spans = trace_spans(&trace_capture);
        assert_eq!(spans.len(), 1);
        let span = &spans[0];
        assert_eq!(span.name, "http.request");
        assert_eq!(span.outcome, "complete");
        assert_eq!(span.parent_span_id, None);
        assert_eq!(span.trace_id, context.trace_id);
        assert_eq!(span.span_id, context.span_id);
        assert_eq!(trace_i64(span, "request_id"), Some(7));
        assert_eq!(trace_i64(span, "http.response.status_code"), Some(201));
        assert_eq!(trace_i64(span, "bytes_sent"), Some(5));
    }

    #[test]
    fn access_body_finishes_trace_root_once_on_error() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let (root, trace_capture) = trace::build_test_root("http.request", 7, None, true, 1_000, 8);
        let body: RespBody = TestBody::new([TestFrame::Data(b"xy"), TestFrame::Error]).boxed();
        let (response, mut fields) = test_access_response(StatusCode::OK, Method::GET, body);
        fields.trace_root = Some(root);
        let mut response = access_logged(response, fields);
        assert!(next_frame(&mut response)
            .unwrap()
            .unwrap()
            .into_data()
            .is_ok());
        assert!(next_frame(&mut response).unwrap().is_err());
        let spans = trace_spans(&trace_capture);
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].outcome, "error");
        assert_eq!(trace_i64(&spans[0], "bytes_sent"), Some(2));
        drop(response);
        assert_eq!(trace_spans(&trace_capture).len(), 1);
    }

    #[test]
    fn access_body_finishes_trace_root_once_on_aborted_drop() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let (root, trace_capture) = trace::build_test_root("http.request", 7, None, true, 1_000, 8);
        let body: RespBody = TestBody::new([TestFrame::Data(b"xy"), TestFrame::Pending]).boxed();
        let (response, mut fields) = test_access_response(StatusCode::OK, Method::GET, body);
        fields.trace_root = Some(root);
        let mut response = access_logged(response, fields);
        assert!(next_frame(&mut response)
            .unwrap()
            .unwrap()
            .into_data()
            .is_ok());
        assert!(trace_spans(&trace_capture).is_empty());
        drop(response);
        let spans = trace_spans(&trace_capture);
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].outcome, "aborted");
        assert_eq!(trace_i64(&spans[0], "bytes_sent"), Some(2));
    }

    #[tokio::test]
    async fn h3_access_body_finishes_trace_root_only_after_explicit_finish() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let (root, trace_capture) = trace::build_test_root("http.request", 7, None, true, 1_000, 8);
        let context = root.context();
        let body: RespBody = TestBody::new([TestFrame::Data(b"abc")]).boxed();
        let (response, mut fields) = test_access_response(StatusCode::OK, Method::GET, body);
        fields.trace_root = Some(root);
        let mut response = access_body(response, fields, AccessMode::H3);
        let frame = response.body_mut().frame().await.unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"abc"));
        assert!(response.body_mut().frame().await.is_none());
        assert!(
            trace_spans(&trace_capture).is_empty(),
            "H3 не закрывает root до успешного FIN"
        );
        response.body_mut().finish(AccessOutcome::Complete);
        let spans = trace_spans(&trace_capture);
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].outcome, "complete");
        assert_eq!(trace_i64(&spans[0], "bytes_sent"), Some(3));
        let event = capture.one();
        assert_eq!(field(&event, "trace_id"), context.trace_id_hex());
        assert_eq!(field(&event, "span_id"), context.span_id_hex());
        drop(response);
        assert_eq!(trace_spans(&trace_capture).len(), 1);
    }

    #[test]
    fn access_body_finishes_static_stream_with_same_outcome_and_bytes() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let (root, trace_capture) = trace::build_test_root("http.request", 7, None, true, 1_000, 8);
        let context = root.context();
        let child = root.start_child("static.stream", trace::SpanKind::Internal);
        let body: RespBody =
            TestBody::new([TestFrame::Data(b"abc"), TestFrame::Data(b"xy")]).boxed();
        let (response, mut fields) = test_access_response(StatusCode::OK, Method::GET, body);
        fields.trace_root = Some(root);
        fields.static_stream = Some(child);
        let mut response = access_logged(response, fields);
        assert!(next_frame(&mut response)
            .unwrap()
            .unwrap()
            .into_data()
            .is_ok());
        assert!(next_frame(&mut response)
            .unwrap()
            .unwrap()
            .into_data()
            .is_ok());
        assert!(trace_spans(&trace_capture).is_empty());
        assert!(next_frame(&mut response).is_none());
        let spans = trace_spans(&trace_capture);
        assert_eq!(spans.len(), 2);
        let root_span = spans
            .iter()
            .find(|span| span.name == "http.request")
            .unwrap();
        let stream_span = spans
            .iter()
            .find(|span| span.name == "static.stream")
            .unwrap();
        assert_eq!(stream_span.parent_span_id, Some(root_span.span_id));
        assert_eq!(stream_span.trace_id, context.trace_id);
        assert_eq!(stream_span.outcome, "complete");
        assert_eq!(trace_i64(stream_span, "bytes_sent"), Some(5));
    }

    #[test]
    fn access_log_omits_trace_ids_as_empty_without_a_recording_root() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        drop(access_logged(
            Response::new(empty_body()),
            test_access_fields(Method::GET, StatusCode::OK),
        ));
        let event = capture.one();
        assert_eq!(field(&event, "trace_id"), "");
        assert_eq!(field(&event, "span_id"), "");
    }

    #[test]
    fn incoming_traceparent_parser_accepts_only_one_valid_header() {
        const VALID: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let mut headers = HeaderMap::new();
        headers.insert("traceparent", header::HeaderValue::from_static(VALID));
        let parent = parse_incoming_parent(&headers).expect("валидный traceparent");
        assert_eq!(parent.trace_id_hex(), "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(parent.span_id_hex(), "00f067aa0ba902b7");
        assert!(!parent.is_recording());

        headers.append("traceparent", header::HeaderValue::from_static(VALID));
        assert!(parse_incoming_parent(&headers).is_none());

        let invalid = [
            "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0",
        ];
        for value in invalid {
            let mut headers = HeaderMap::new();
            headers.insert("traceparent", header::HeaderValue::from_static(value));
            assert!(parse_incoming_parent(&headers).is_none(), "{value}");
        }
    }

    #[test]
    fn http_request_span_uses_tls_parent_unless_traceparent() {
        let (handshake, _capture) =
            trace::build_test_root("tls.handshake", 0, None, true, 1_000, 8);
        let tls_parent = handshake.context();
        handshake.finish_with("complete");
        assert_ne!(tls_parent.trace_id, [0; 16]);

        let linked = http_request_context(None, Some(tls_parent.clone()));
        assert_eq!(linked.trace_id, tls_parent.trace_id);
        assert_eq!(linked.parent_span_id, Some(tls_parent.span_id));

        let mut traced = Request::builder().uri("/").body(()).unwrap();
        traced.headers_mut().insert(
            "traceparent",
            header::HeaderValue::from_static(
                "00-11111111111111111111111111111111-2222222222222222-01",
            ),
        );
        let incoming = parse_incoming_parent(traced.headers()).unwrap();
        let linked = http_request_context(Some(incoming.clone()), Some(tls_parent.clone()));
        assert_eq!(linked.trace_id, incoming.trace_id);
        assert_eq!(linked.parent_span_id, Some(incoming.span_id));
        assert_ne!(linked.trace_id, tls_parent.trace_id);

        let zero = trace::TraceContext::disabled();
        assert_eq!(zero.trace_id, [0; 16]);
        let linked = http_request_context(None, Some(zero));
        assert_ne!(linked.trace_id, [0; 16]);
        assert!(linked.parent_span_id.is_none());
    }

    /// Пока сбор выключен, `start_root_with_remote` не выдаёт идентификаторы.
    /// Выбор родителя проверяется через `choose_http_parent`, а связь
    /// идентификаторов — тем же `build_test_root_remote`, что пишет корень.
    fn http_request_context(
        incoming: Option<trace::TraceContext>,
        tls_parent: Option<trace::TraceContext>,
    ) -> trace::TraceContext {
        let parent = choose_http_parent(incoming, tls_parent);
        let (span, _capture) = trace::build_test_root_remote(
            "http.request",
            1,
            parent,
            trace::RemoteState::default(),
            true,
            1_000,
            8,
        );
        span.context()
    }

    #[test]
    fn access_log_prints_trace_ids_for_valid_non_recording_root() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let (root, trace_capture) = trace::build_test_root_tail(
            "http.request",
            7,
            None,
            false,
            1_000,
            8,
            trace::TraceTail::Off,
        );
        assert!(!root.is_recording(), "tail=off unsampled root не пишется");
        let context = root.context();
        assert!(context.is_valid());
        let mut fields = test_access_fields(Method::GET, StatusCode::OK);
        fields.trace_root = Some(root);
        drop(access_logged(Response::new(empty_body()), fields));
        let event = capture.one();
        assert_eq!(field(&event, "trace_id"), context.trace_id_hex());
        assert_eq!(field(&event, "span_id"), context.span_id_hex());
        assert!(
            trace_capture.lock().unwrap().is_empty(),
            "не-recording root не должен экспортироваться"
        );
    }

    #[test]
    fn incoming_trace_state_parser_keeps_valid_and_drops_invalid() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "tracestate",
            header::HeaderValue::from_static("rojo=1, congo=2"),
        );
        headers.insert(
            "baggage",
            header::HeaderValue::from_static("userId=alice%20smith;prop=1, serverNode=DF%2028"),
        );
        let state = incoming_state(&headers);
        assert_eq!(state.tracestate(), Some("rojo=1,congo=2"));
        assert_eq!(
            state.baggage(),
            Some("userId=alice%20smith;prop=1,serverNode=DF%2028")
        );

        // Повторяющиеся заголовки-списки объединяются через запятую.
        let mut headers = HeaderMap::new();
        headers.append("tracestate", header::HeaderValue::from_static("rojo=1"));
        headers.append("tracestate", header::HeaderValue::from_static("congo=2"));
        headers.append("baggage", header::HeaderValue::from_static("a=b"));
        headers.append("baggage", header::HeaderValue::from_static("c=d%20e"));
        let state = incoming_state(&headers);
        assert_eq!(state.tracestate(), Some("rojo=1,congo=2"));
        assert_eq!(state.baggage(), Some("a=b,c=d%20e"));

        // Невалидный заголовок игнорируется целиком, второй остаётся.
        let mut headers = HeaderMap::new();
        headers.insert("tracestate", header::HeaderValue::from_static("Bad=1"));
        headers.insert(
            "baggage",
            header::HeaderValue::from_static("userId=alice%20smith"),
        );
        let state = incoming_state(&headers);
        assert_eq!(state.tracestate(), None);
        assert_eq!(state.baggage(), Some("userId=alice%20smith"));
        let mut headers = HeaderMap::new();
        headers.insert("tracestate", header::HeaderValue::from_static("rojo=1"));
        headers.insert("baggage", header::HeaderValue::from_static("userId=%ZZ"));
        let state = incoming_state(&headers);
        assert_eq!(state.tracestate(), Some("rojo=1"));
        assert_eq!(state.baggage(), None);

        // Слишком длинные заголовки отбрасываются до валидации/копирования.
        let mut headers = HeaderMap::new();
        let long_state = format!("a={}", "b".repeat(512));
        assert!(long_state.len() > 512);
        headers.insert(
            "tracestate",
            header::HeaderValue::from_str(&long_state).unwrap(),
        );
        let long_baggage = format!("a={}", "b".repeat(4096));
        assert!(long_baggage.len() > 4096);
        headers.insert(
            "baggage",
            header::HeaderValue::from_str(&long_baggage).unwrap(),
        );
        assert!(incoming_state(&headers).is_empty());

        let mut headers = HeaderMap::new();
        headers.insert("tracestate", header::HeaderValue::from_static(""));
        headers.insert("baggage", header::HeaderValue::from_static(""));
        assert!(incoming_state(&headers).is_empty());
    }

    #[tokio::test]
    async fn in_context_parents_http_children_under_the_root() {
        let (root, trace_capture) = trace::build_test_root("http.request", 7, None, true, 1_000, 8);
        let context = root.context();
        trace::in_context(context, async {
            let mut child = trace::start_child("http.limits", trace::SpanKind::Internal);
            child.set_i64("limit.max_body", 10);
            child.finish();
        })
        .await;
        root.finish_with("complete");
        let spans = trace_spans(&trace_capture);
        assert_eq!(spans.len(), 2);
        let root_span = spans
            .iter()
            .find(|span| span.name == "http.request")
            .unwrap();
        let child_span = spans
            .iter()
            .find(|span| span.name == "http.limits")
            .unwrap();
        assert_eq!(child_span.parent_span_id, Some(root_span.span_id));
        assert_eq!(child_span.trace_id, root_span.trace_id);
        assert_eq!(child_span.outcome, "complete");
        assert_eq!(trace_i64(child_span, "limit.max_body"), Some(10));
    }

    #[test]
    fn root_auxiliary_formatters_are_bounded() {
        assert_eq!(protocol_version(Version::HTTP_10), "1.0");
        assert_eq!(protocol_version(Version::HTTP_11), "1.1");
        assert_eq!(protocol_version(Version::HTTP_2), "2");
        assert_eq!(protocol_version(Version::HTTP_3), "3");
        assert!(safe_server_name("example.com"));
        assert!(safe_server_name("::1"));
        assert!(!safe_server_name("bad host"));
        assert!(!safe_server_name("bad\r\nhost"));
    }

    #[tokio::test]
    async fn file_response_static_stream_slot_reaches_access_body() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("slot.txt");
        tokio::fs::write(&file, b"hello").await.unwrap();
        let base = tokio::fs::canonicalize(dir.path()).await.unwrap();
        let file = base.join("slot.txt");
        let (root, trace_capture) = trace::build_test_root("http.request", 7, None, true, 1_000, 8);
        let context = root.context();
        let reply = Reply::default();
        let request_headers = HeaderMap::new();
        let (response, child) = trace::in_context(context, async move {
            let mut response =
                file_response(&base, file, false, StatusCode::OK, &reply, &request_headers).await;
            let child = take_static_stream(&mut response);
            (response, child)
        })
        .await;
        let child = child.expect("file_response должен прикрепить static.stream");
        assert!(trace_spans(&trace_capture).is_empty());
        let mut fields = test_access_fields(Method::GET, StatusCode::OK);
        fields.trace_root = Some(root);
        fields.static_stream = Some(child);
        let mut tracked = access_logged(response, fields);
        loop {
            match next_frame(&mut tracked) {
                Some(Ok(_)) => {}
                Some(Err(error)) => panic!("тело файла: {error}"),
                None => break,
            }
        }
        let spans = trace_spans(&trace_capture);
        assert_eq!(spans.len(), 2);
        let root_span = spans
            .iter()
            .find(|span| span.name == "http.request")
            .unwrap();
        let stream_span = spans
            .iter()
            .find(|span| span.name == "static.stream")
            .unwrap();
        assert_eq!(stream_span.parent_span_id, Some(root_span.span_id));
        assert_eq!(stream_span.outcome, "complete");
        assert_eq!(trace_i64(stream_span, "bytes_sent"), Some(5));
        assert_eq!(trace_i64(stream_span, "file.size"), Some(5));
        assert_eq!(trace_i64(root_span, "bytes_sent"), Some(5));
        assert_eq!(trace_i64(root_span, "http.response.status_code"), Some(200));
    }

    #[test]
    fn access_body_tail_keeps_unsampled_5xx_root_with_complete_outcome() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let (root, trace_capture) =
            trace::build_test_root("http.request", 7, None, false, 1_000, 8);
        let mut fields = test_access_fields(Method::GET, StatusCode::BAD_GATEWAY);
        fields.trace_root = Some(root);
        let response = Response::builder()
            .status(StatusCode::BAD_GATEWAY)
            .body(empty_body())
            .unwrap();
        drop(access_logged(response, fields));
        let event = capture.one();
        assert_eq!(field(&event, "outcome"), "complete");
        let spans = trace_spans(&trace_capture);
        assert_eq!(spans.len(), 1, "unsampled 5xx должен сохраняться tail");
        assert_eq!(spans[0].outcome, "complete");
        assert_eq!(trace_i64(&spans[0], "http.response.status_code"), Some(502));
    }

    fn trace_text<'a>(span: &'a trace::SpanData, key: &str) -> Option<&'a str> {
        span.attributes.iter().find_map(|attribute| {
            match (attribute.key == key, &attribute.value) {
                (true, trace::AttributeValue::Str(value)) => Some(value.as_str()),
                _ => None,
            }
        })
    }

    fn trace_flag(span: &trace::SpanData, key: &str) -> Option<bool> {
        span.attributes.iter().find_map(|attribute| {
            match (attribute.key == key, &attribute.value) {
                (true, trace::AttributeValue::Bool(value)) => Some(*value),
                _ => None,
            }
        })
    }

    fn span_by_name<'a>(spans: &'a [trace::SpanData], name: &str) -> Option<&'a trace::SpanData> {
        spans.iter().find(|span| span.name == name)
    }

    fn access_check_under_root(spans: &[trace::SpanData]) -> &trace::SpanData {
        let root = spans
            .iter()
            .find(|span| span.name == "http.request")
            .expect("http.request root");
        spans
            .iter()
            .find(|span| span.name == "access.check" && span.parent_span_id == Some(root.span_id))
            .expect("access.check под http.request")
    }

    fn span_text_contains(spans: &[trace::SpanData], needle: &str) -> bool {
        spans.iter().any(|span| {
            span.attributes
                .iter()
                .any(|attribute| match &attribute.value {
                    trace::AttributeValue::Str(value) => value.contains(needle),
                    _ => false,
                })
        })
    }

    async fn trace_screen(
        access: &crate::access::Access,
        sites: &[Site],
        peer: SocketAddr,
        headers: &HeaderMap,
    ) -> (Option<(StatusCode, Option<String>)>, Vec<trace::SpanData>) {
        let (root, capture) = trace::build_test_root("http.request", 7, None, true, 1_000, 64);
        let context = root.context();
        let live = extra::Live::new();
        let http_vars = HttpVars::default();
        let gate = Gate {
            sites,
            max_body: 1 << 20,
            max_response_body: 1 << 20,
            max_header: 64 * 1024,
            live: &live,
            https: false,
            http_vars: &http_vars,
        };
        let screened = trace::in_context(context, screen(access, peer, headers, gate, true)).await;
        let Screened { guard, stop, .. } = screened;
        drop(guard);
        root.finish();
        (stop, trace_spans(&capture))
    }

    fn basic_auth_fixture(realm: &str, user: &str, password: &str) -> crate::access::BasicAuth {
        crate::access::BasicAuth {
            realm: realm.to_string(),
            users: Arc::new(vec![crate::access::BasicUser::sha1(user, password)]),
        }
    }

    fn req_limit_access(
        rate: i64,
        burst: u32,
        nodelay: bool,
        status: u16,
    ) -> crate::access::Access {
        let mut zones = crate::access::Zones::default();
        let key =
            crate::vars::parse_template("$remote_addr", false, &std::collections::HashSet::new())
                .unwrap();
        zones.insert_req("requests".to_string(), key, 1024, rate);
        let zone = zones.req("requests").unwrap();
        crate::access::Access {
            req: vec![crate::access::ReqLimit {
                zone,
                burst,
                nodelay,
                delay: 0,
            }],
            req_status: status,
            ..crate::access::Access::default()
        }
    }

    fn auth_request_config(backend: SocketAddr) -> String {
        format!(
            "events {{ worker_connections 64; }}\n\
             http {{\n\
             proxy_connect_timeout 1s;\n\
             proxy_read_timeout 1s;\n\
             proxy_send_timeout 1s;\n\
             server {{\n\
             listen 127.0.0.1:0;\n\
             server_name app.test;\n\
             location / {{\n\
             root .;\n\
             auth_request /auth?canary=auth-request-uri-canary;\n\
             }}\n\
             location = /auth {{\n\
             proxy_pass http://{backend};\n\
             }}\n\
             }}\n\
             }}\n"
        )
    }

    fn auth_request_fixture(
        backend: SocketAddr,
    ) -> (
        tempfile::TempDir,
        crate::config::Config,
        crate::access::Access,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nginx.conf");
        std::fs::write(&path, auth_request_config(backend)).unwrap();
        let config = crate::config::load(&path).unwrap();
        let access = config.sites[0]
            .locations
            .iter()
            .find(|location| location.access.auth_request.is_some())
            .expect("location с auth_request")
            .access
            .clone();
        (dir, config, access)
    }

    fn auth_request_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, header::HeaderValue::from_static("app.test"));
        headers.insert(
            header::AUTHORIZATION,
            header::HeaderValue::from_static("Basic Y2FuYXJ5LWF1dGgtaGVhZGVy"),
        );
        headers.insert(
            header::COOKIE,
            header::HeaderValue::from_static("session=auth-cookie-canary"),
        );
        headers
    }

    async fn auth_backend(reply: &'static str) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = socket.read(&mut buf).await;
                let _ = socket.write_all(reply.as_bytes()).await;
            }
        });
        (addr, task)
    }

    #[tokio::test]
    async fn access_check_traces_ip_rule_allow_and_deny_without_client_data() {
        let headers = HeaderMap::new();
        let peer: SocketAddr = "203.0.113.9:4242".parse().unwrap();

        let allow = crate::access::Access {
            rules: vec![crate::access::Rule {
                allow: true,
                target: crate::access::Target::All,
            }],
            ..crate::access::Access::default()
        };
        let (stop, spans) = trace_screen(&allow, &[], peer, &headers).await;
        assert!(stop.is_none());
        let check = access_check_under_root(&spans);
        assert_eq!(trace_text(check, "decision"), Some("allow"));
        assert_eq!(trace_text(check, "reason"), Some("ip_rules"));
        assert_eq!(check.outcome, "complete");
        assert_eq!(trace_i64(check, "wait_ms"), Some(0));
        assert_eq!(trace_i64(check, "http.response.status_code"), None);
        assert_eq!(trace_flag(check, "error"), None);
        assert!(span_by_name(&spans, "access.limit_conn").is_none());
        assert!(span_by_name(&spans, "access.limit_req").is_none());
        assert!(span_by_name(&spans, "access.auth_request").is_none());

        let deny = crate::access::Access {
            rules: vec![crate::access::Rule {
                allow: false,
                target: crate::access::Target::All,
            }],
            ..crate::access::Access::default()
        };
        let (stop, spans) = trace_screen(&deny, &[], peer, &headers).await;
        let (status, realm) = stop.expect("deny all должен остановить доступ");
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(realm.is_none());
        let check = access_check_under_root(&spans);
        assert_eq!(trace_text(check, "decision"), Some("deny"));
        assert_eq!(trace_text(check, "reason"), Some("ip_rules"));
        assert_eq!(trace_i64(check, "http.response.status_code"), Some(403));
        assert_eq!(check.outcome, "complete", "403 — решение deny, не ошибка");
        assert_eq!(trace_flag(check, "error"), None);
        assert_eq!(trace_text(check, "error.kind"), None);
        assert!(!span_text_contains(&spans, "203.0.113.9"));
    }

    #[tokio::test]
    async fn access_check_basic_challenge_and_pass_hide_credentials() {
        let access = crate::access::Access {
            basic: Some(basic_auth_fixture(
                "Restricted Realm",
                "canary-user",
                "canary-pass",
            )),
            ..crate::access::Access::default()
        };
        let peer: SocketAddr = "198.51.100.7:5555".parse().unwrap();
        let token = "Y2FuYXJ5LXVzZXI6Y2FuYXJ5LXBhc3M=";
        let cookie = "session=basic-cookie-canary";
        let with_headers = |authorization: Option<String>| {
            let mut headers = HeaderMap::new();
            if let Some(value) = authorization {
                headers.insert(
                    header::AUTHORIZATION,
                    header::HeaderValue::from_str(&value).unwrap(),
                );
            }
            headers.insert(header::COOKIE, header::HeaderValue::from_static(cookie));
            headers
        };

        let headers = with_headers(None);
        let (stop, spans) = trace_screen(&access, &[], peer, &headers).await;
        let (status, realm) = stop.expect("без Authorization должен быть challenge");
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(realm.as_deref(), Some("Restricted Realm"));
        let check = access_check_under_root(&spans);
        assert_eq!(trace_text(check, "decision"), Some("challenge"));
        assert_eq!(trace_text(check, "reason"), Some("basic"));
        assert_eq!(trace_i64(check, "http.response.status_code"), Some(401));
        assert_eq!(check.outcome, "complete");
        assert_eq!(trace_flag(check, "error"), None);
        for secret in [
            "canary-user",
            "canary-pass",
            token,
            cookie,
            "Restricted Realm",
        ] {
            assert!(
                !span_text_contains(&spans, secret),
                "секрет в атрибутах: {secret}"
            );
        }

        let headers = with_headers(Some(format!("Basic {token}")));
        let (stop, spans) = trace_screen(&access, &[], peer, &headers).await;
        assert!(stop.is_none(), "верный Basic должен пропустить");
        let check = access_check_under_root(&spans);
        assert_eq!(trace_text(check, "decision"), Some("allow"));
        assert_eq!(trace_text(check, "reason"), Some("basic"));
        assert_eq!(check.outcome, "complete");
        assert_eq!(trace_flag(check, "error"), None);
        for secret in [
            "canary-user",
            "canary-pass",
            token,
            cookie,
            "Authorization",
            "Basic ",
        ] {
            assert!(
                !span_text_contains(&spans, secret),
                "секрет в атрибутах: {secret}"
            );
        }
    }

    #[tokio::test]
    async fn access_check_conn_limit_reports_limit_decision_and_recovers() {
        let peer: SocketAddr = "192.0.2.10:1234".parse().unwrap();
        let headers = HeaderMap::new();
        let mut zones = crate::access::Zones::default();
        let key =
            crate::vars::parse_template("$remote_addr", false, &std::collections::HashSet::new())
                .unwrap();
        zones.insert_conn("conn_zone".to_string(), key, 1024);
        let zone = zones.conn("conn_zone").unwrap();
        let client_key = peer.ip().to_string();
        let access = crate::access::Access {
            conn: vec![crate::access::ConnLimit {
                zone: zone.clone(),
                limit: 1,
            }],
            ..crate::access::Access::default()
        };
        assert_eq!(zone.active(&client_key), 0);
        let held =
            crate::access::acquire_conn(&access, peer.ip(), std::slice::from_ref(&client_key))
                .unwrap();
        assert!(!held.is_empty());
        assert_eq!(zone.active(&client_key), 1);

        let (stop, spans) = trace_screen(&access, &[], peer, &headers).await;
        let (status, realm) = stop.expect("лимит соединений должен остановить");
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(realm.is_none());
        let check = access_check_under_root(&spans);
        assert_eq!(trace_text(check, "decision"), Some("deny"));
        assert_eq!(trace_text(check, "reason"), Some("limit_conn"));
        assert_eq!(trace_i64(check, "http.response.status_code"), Some(503));
        assert_eq!(check.outcome, "error");
        assert_eq!(trace_flag(check, "error"), Some(true));
        assert_eq!(trace_text(check, "error.kind"), Some("limit"));
        assert_eq!(trace_i64(check, "wait_ms"), Some(0));

        let limit = span_by_name(&spans, "access.limit_conn").expect("access.limit_conn");
        assert_eq!(limit.parent_span_id, Some(check.span_id));
        assert_eq!(trace_flag(limit, "acquired"), Some(false));
        assert_eq!(trace_i64(limit, "wait_ms"), Some(0));
        assert_eq!(trace_i64(limit, "limit.zones"), Some(1));
        assert_eq!(trace_i64(limit, "limit.max"), Some(1));
        assert_eq!(trace_i64(limit, "limit.active"), Some(1));
        assert_eq!(trace_text(limit, "limit.key_kind"), Some("text"));
        assert_eq!(limit.outcome, "error");
        assert_eq!(trace_text(limit, "error.kind"), Some("limit"));
        assert_eq!(trace_i64(limit, "http.response.status_code"), Some(503));
        assert!(span_by_name(&spans, "access.limit_req").is_none());
        assert!(!span_text_contains(&spans, "192.0.2.10"));
        assert!(!span_text_contains(&spans, "conn_zone"));

        drop(held);
        assert_eq!(zone.active(&client_key), 0);
        let (stop, spans) = trace_screen(&access, &[], peer, &headers).await;
        assert!(
            stop.is_none(),
            "после освобождения слота доступ должен вернуться"
        );
        let check = access_check_under_root(&spans);
        assert_eq!(trace_text(check, "decision"), Some("allow"));
        assert_eq!(trace_text(check, "reason"), Some("none"));
        assert_eq!(check.outcome, "complete");
        assert_eq!(trace_flag(check, "error"), None);
        let limit = span_by_name(&spans, "access.limit_conn").unwrap();
        assert_eq!(trace_flag(limit, "acquired"), Some(true));
        assert_eq!(trace_i64(limit, "limit.active"), Some(1));
        assert_eq!(trace_text(limit, "limit.key_kind"), Some("text"));
        assert_eq!(limit.outcome, "complete");
        assert_eq!(trace_text(limit, "error.kind"), None);
        assert_eq!(
            zone.active(&client_key),
            0,
            "trace_screen отпускает SlotGuard после проверки"
        );
    }

    #[tokio::test]
    async fn access_check_conn_limit_active_counts_concurrent_slots() {
        let peer: SocketAddr = "192.0.2.11:1234".parse().unwrap();
        let headers = HeaderMap::new();
        let mut zones = crate::access::Zones::default();
        let key =
            crate::vars::parse_template("$remote_addr", false, &std::collections::HashSet::new())
                .unwrap();
        zones.insert_conn("conn_text_zone".to_string(), key, 1024);
        let zone = zones.conn("conn_text_zone").unwrap();
        let client_key = peer.ip().to_string();
        let access = crate::access::Access {
            conn: vec![crate::access::ConnLimit {
                zone: zone.clone(),
                limit: 2,
            }],
            ..crate::access::Access::default()
        };
        let first =
            crate::access::acquire_conn(&access, peer.ip(), std::slice::from_ref(&client_key))
                .unwrap();
        assert_eq!(zone.active(&client_key), 1);
        let second =
            crate::access::acquire_conn(&access, peer.ip(), std::slice::from_ref(&client_key))
                .unwrap();
        assert_eq!(zone.active(&client_key), 2);

        let (stop, spans) = trace_screen(&access, &[], peer, &headers).await;
        assert!(stop.is_some(), "оба слота заняты — отказ");
        let limit = span_by_name(&spans, "access.limit_conn").unwrap();
        assert_eq!(trace_flag(limit, "acquired"), Some(false));
        assert_eq!(trace_i64(limit, "limit.active"), Some(2));
        assert_eq!(trace_i64(limit, "limit.max"), Some(2));
        assert_eq!(trace_text(limit, "limit.key_kind"), Some("text"));
        assert_eq!(limit.outcome, "error");
        assert_eq!(trace_text(limit, "error.kind"), Some("limit"));
        assert_eq!(zone.active(&client_key), 2, "отказ не меняет счётчик");

        drop(second);
        assert_eq!(zone.active(&client_key), 1);
        let (stop, spans) = trace_screen(&access, &[], peer, &headers).await;
        assert!(stop.is_none(), "один слот свободен");
        let limit = span_by_name(&spans, "access.limit_conn").unwrap();
        assert_eq!(trace_flag(limit, "acquired"), Some(true));
        assert_eq!(trace_i64(limit, "limit.active"), Some(2));
        assert_eq!(trace_text(limit, "limit.key_kind"), Some("text"));
        assert_eq!(zone.active(&client_key), 1, "guard отпущен после проверки");

        drop(first);
        assert_eq!(zone.active(&client_key), 0);
        assert!(!span_text_contains(&spans, "192.0.2.11"));
        assert!(!span_text_contains(&spans, "conn_text_zone"));
    }

    #[tokio::test]
    async fn access_check_req_limit_allows_delays_and_reports_excess() {
        let peer: SocketAddr = "192.0.2.20:1234".parse().unwrap();
        let client = peer.ip();
        let headers = HeaderMap::new();

        let access = req_limit_access(10_000, 1, false, 429);
        let (stop, spans) = trace_screen(&access, &[], peer, &headers).await;
        assert!(stop.is_none(), "первый запрос проходит без задержки");
        let check = access_check_under_root(&spans);
        assert_eq!(trace_text(check, "decision"), Some("allow"));
        assert_eq!(trace_text(check, "reason"), Some("none"));
        assert_eq!(trace_i64(check, "wait_ms"), Some(0));
        let limit = span_by_name(&spans, "access.limit_req").expect("access.limit_req");
        assert_eq!(limit.parent_span_id, Some(check.span_id));
        assert_eq!(trace_flag(limit, "allowed"), Some(true));
        assert_eq!(trace_flag(limit, "delayed"), Some(false));
        assert_eq!(trace_flag(limit, "excess"), Some(false));
        assert_eq!(trace_i64(limit, "wait_ms"), Some(0));
        assert_eq!(limit.outcome, "complete");
        assert_eq!(trace_i64(limit, "limit.burst"), Some(1));
        assert_eq!(trace_i64(limit, "limit.zones"), Some(1));
        assert_eq!(trace_i64(limit, "limit.rate"), Some(10_000));
        assert_eq!(trace_text(limit, "limit.key_kind"), Some("text"));
        assert_eq!(trace_flag(limit, "limit.dry_run"), Some(false));

        // charge_req планирует паузу; screen обязан дождаться её и только потом allow.
        let access = req_limit_access(10_000, 1, false, 429);
        let charged = crate::access::charge_req(&access, client, &[client.to_string()]).unwrap();
        assert!(charged.is_empty(), "первый вызов создаёт слот без паузы");
        let (stop, spans) = trace_screen(&access, &[], peer, &headers).await;
        assert!(stop.is_none());
        let check = access_check_under_root(&spans);
        assert_eq!(trace_text(check, "decision"), Some("allow"));
        let waited = trace_i64(check, "wait_ms").unwrap();
        assert!(waited > 0, "ожидание должно попасть в wait_ms");
        let limit = span_by_name(&spans, "access.limit_req").unwrap();
        assert_eq!(trace_flag(limit, "allowed"), Some(true));
        assert_eq!(trace_flag(limit, "delayed"), Some(true));
        assert_eq!(trace_flag(limit, "excess"), Some(false));
        assert_eq!(trace_i64(limit, "wait_ms"), Some(waited));
        assert_eq!(trace_i64(limit, "limit.rate"), Some(10_000));
        assert_eq!(trace_text(limit, "limit.key_kind"), Some("text"));
        assert_eq!(limit.outcome, "complete");
        assert!(limit.duration_ms >= u64::try_from(waited).unwrap());

        // Превышение burst: decision deny/limit + error.kind limit на обоих спанах.
        let access = req_limit_access(1_000, 0, false, 429);
        let (stop, _spans) = trace_screen(&access, &[], peer, &headers).await;
        assert!(stop.is_none(), "первый запрос без задержки");
        let (stop, spans) = trace_screen(&access, &[], peer, &headers).await;
        let (status, realm) = stop.expect("превышение limit_req должно остановить");
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert!(realm.is_none());
        let check = access_check_under_root(&spans);
        assert_eq!(trace_text(check, "decision"), Some("deny"));
        assert_eq!(trace_text(check, "reason"), Some("limit_req"));
        assert_eq!(trace_i64(check, "http.response.status_code"), Some(429));
        assert_eq!(check.outcome, "error");
        assert_eq!(trace_flag(check, "error"), Some(true));
        assert_eq!(trace_text(check, "error.kind"), Some("limit"));
        let limit = span_by_name(&spans, "access.limit_req").unwrap();
        assert_eq!(limit.parent_span_id, Some(check.span_id));
        assert_eq!(trace_flag(limit, "allowed"), Some(false));
        assert_eq!(trace_flag(limit, "delayed"), Some(false));
        assert_eq!(trace_flag(limit, "excess"), Some(true));
        assert_eq!(limit.outcome, "error");
        assert_eq!(trace_text(limit, "error.kind"), Some("limit"));
        assert_eq!(trace_i64(limit, "http.response.status_code"), Some(429));
        assert_eq!(trace_i64(limit, "limit.rate"), Some(1_000));
        assert_eq!(trace_text(limit, "limit.key_kind"), Some("text"));
        assert!(span_by_name(&spans, "access.limit_conn").is_none());
        assert!(!span_text_contains(&spans, "192.0.2.20"));
    }

    #[tokio::test]
    async fn access_check_multi_zone_conn_limit_writes_only_zone_count() {
        let peer: SocketAddr = "192.0.2.12:1234".parse().unwrap();
        let headers = HeaderMap::new();
        let mut zones = crate::access::Zones::default();
        let key =
            crate::vars::parse_template("$remote_addr", false, &std::collections::HashSet::new())
                .unwrap();
        zones.insert_conn("conn_a".to_string(), key.clone(), 1024);
        zones.insert_conn("conn_b".to_string(), key, 1024);
        let access = crate::access::Access {
            conn: vec![
                crate::access::ConnLimit {
                    zone: zones.conn("conn_a").unwrap(),
                    limit: 8,
                },
                crate::access::ConnLimit {
                    zone: zones.conn("conn_b").unwrap(),
                    limit: 8,
                },
            ],
            ..crate::access::Access::default()
        };
        let (stop, spans) = trace_screen(&access, &[], peer, &headers).await;
        assert!(stop.is_none());
        let limit = span_by_name(&spans, "access.limit_conn").expect("access.limit_conn");
        assert_eq!(trace_flag(limit, "acquired"), Some(true));
        assert_eq!(trace_i64(limit, "limit.zones"), Some(2));
        assert_eq!(trace_i64(limit, "limit.max"), None);
        assert_eq!(trace_i64(limit, "limit.declared"), None);
        assert_eq!(trace_i64(limit, "limit.active"), None);
        assert_eq!(trace_text(limit, "limit.key_kind"), None);
        assert!(!span_text_contains(&spans, "192.0.2.12"));
        assert!(!span_text_contains(&spans, "conn_a"));
        assert!(!span_text_contains(&spans, "conn_b"));
    }

    #[tokio::test]
    async fn access_check_multi_zone_req_limit_writes_only_zone_count() {
        let peer: SocketAddr = "192.0.2.21:1234".parse().unwrap();
        let headers = HeaderMap::new();
        let mut zones = crate::access::Zones::default();
        let key =
            crate::vars::parse_template("$remote_addr", false, &std::collections::HashSet::new())
                .unwrap();
        zones.insert_req("req_a".to_string(), key.clone(), 1024, 10_000);
        zones.insert_req("req_b".to_string(), key, 1024, 10_000);
        let access = crate::access::Access {
            req: vec![
                crate::access::ReqLimit {
                    zone: zones.req("req_a").unwrap(),
                    burst: 1,
                    nodelay: false,
                    delay: 0,
                },
                crate::access::ReqLimit {
                    zone: zones.req("req_b").unwrap(),
                    burst: 1,
                    nodelay: false,
                    delay: 0,
                },
            ],
            ..crate::access::Access::default()
        };
        let (stop, spans) = trace_screen(&access, &[], peer, &headers).await;
        assert!(stop.is_none());
        let limit = span_by_name(&spans, "access.limit_req").expect("access.limit_req");
        assert_eq!(trace_flag(limit, "allowed"), Some(true));
        assert_eq!(trace_i64(limit, "limit.zones"), Some(2));
        assert_eq!(trace_i64(limit, "limit.burst"), None);
        assert_eq!(trace_flag(limit, "limit.nodelay"), None);
        assert_eq!(trace_i64(limit, "limit.declared"), None);
        assert_eq!(trace_i64(limit, "limit.rate"), None);
        assert_eq!(trace_text(limit, "limit.key_kind"), None);
        assert!(!span_text_contains(&spans, "192.0.2.21"));
        assert!(!span_text_contains(&spans, "req_a"));
        assert!(!span_text_contains(&spans, "req_b"));
    }

    #[tokio::test]
    async fn access_check_and_req_limit_are_aborted_when_wait_is_cancelled() {
        let peer: SocketAddr = "192.0.2.40:1234".parse().unwrap();
        let headers = HeaderMap::new();
        let access = req_limit_access(1_000, 1, false, 429);
        let charged =
            crate::access::charge_req(&access, peer.ip(), &[peer.ip().to_string()]).unwrap();
        assert!(charged.is_empty());

        let (root, capture) = trace::build_test_root("http.request", 7, None, true, 1_000, 64);
        let context = root.context();
        let live = extra::Live::new();
        let http_vars = HttpVars::default();
        let gate = Gate {
            sites: &[],
            max_body: 1 << 20,
            max_response_body: 1 << 20,
            max_header: 64 * 1024,
            live: &live,
            https: false,
            http_vars: &http_vars,
        };
        let mut fut = Box::pin(trace::in_context(
            context,
            screen(&access, peer, &headers, gate, true),
        ));
        let timed = tokio::time::timeout(Duration::from_millis(20), &mut fut).await;
        assert!(timed.is_err(), "screen должен ещё спать по limit_req");
        drop(fut);
        root.finish();

        let spans = trace_spans(&capture);
        let check = access_check_under_root(&spans);
        assert_eq!(check.outcome, "aborted");
        let limit = span_by_name(&spans, "access.limit_req").expect("access.limit_req");
        assert_eq!(limit.outcome, "aborted");
        assert_eq!(limit.parent_span_id, Some(check.span_id));
        assert_eq!(trace_flag(limit, "delayed"), Some(true));
        assert!(trace_i64(limit, "wait_ms").unwrap() >= 900);
        assert_eq!(
            trace_text(check, "decision"),
            None,
            "решение не принято до отмены"
        );
    }

    #[tokio::test]
    async fn access_check_auth_request_status_is_traced_without_uri_or_headers() {
        let (addr, backend) = auth_backend(
            "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        let (dir, config, access) = auth_request_fixture(addr);
        let headers = auth_request_headers();
        let peer: SocketAddr = "192.0.2.30:4321".parse().unwrap();
        let (stop, spans) = trace_screen(&access, &config.sites, peer, &headers).await;
        backend.await.unwrap();
        drop(dir);

        let (status, realm) = stop.expect("403 auth backend должен запретить");
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(realm.is_none());
        let check = access_check_under_root(&spans);
        assert_eq!(trace_text(check, "decision"), Some("deny"));
        assert_eq!(trace_text(check, "reason"), Some("auth_request"));
        assert_eq!(trace_i64(check, "http.response.status_code"), Some(403));
        assert_eq!(check.outcome, "complete");
        assert_eq!(trace_flag(check, "error"), None);

        let auth = span_by_name(&spans, "access.auth_request").expect("access.auth_request");
        assert_eq!(auth.parent_span_id, Some(check.span_id));
        assert_eq!(auth.trace_id, check.trace_id);
        assert_eq!(trace_i64(auth, "http.response.status_code"), Some(403));
        assert_eq!(auth.outcome, "complete");
        assert_eq!(trace_flag(auth, "error"), None);
        let nested = spans
            .iter()
            .find(|span| span.name == "access.check" && span.parent_span_id == Some(auth.span_id))
            .expect("вложенный access.check для location auth_request");
        assert_eq!(trace_text(nested, "decision"), Some("allow"));
        assert_eq!(trace_text(nested, "reason"), Some("none"));
        for secret in [
            "auth-request-uri-canary",
            "auth-cookie-canary",
            "Y2FuYXJ5LWF1dGgtaGVhZGVy",
            "192.0.2.30",
            "/auth",
        ] {
            assert!(
                !span_text_contains(&spans, secret),
                "секрет в атрибутах: {secret}"
            );
        }
    }

    #[tokio::test]
    async fn access_check_auth_request_timeout_is_classified_as_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let slow = tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = socket.read(&mut buf).await;
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
        let (dir, mut config, access) = auth_request_fixture(addr);
        for location in &mut config.sites[0].locations {
            if let Some(proxy) = location.proxy.as_mut() {
                proxy.read_timeout = Duration::from_millis(100);
            }
        }
        let headers = auth_request_headers();
        let peer: SocketAddr = "192.0.2.31:4321".parse().unwrap();
        let started = Instant::now();
        let (stop, spans) = trace_screen(&access, &config.sites, peer, &headers).await;
        let elapsed = started.elapsed();
        slow.abort();
        drop(dir);
        assert!(
            elapsed < Duration::from_secs(3),
            "таймаут должен сработать раньше 5s: {elapsed:?}"
        );

        let (status, realm) = stop.expect("таймаут auth backend должен запретить");
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(realm.is_none());
        let check = access_check_under_root(&spans);
        assert_eq!(trace_text(check, "decision"), Some("deny"));
        assert_eq!(trace_text(check, "reason"), Some("auth_request"));
        assert_eq!(trace_i64(check, "http.response.status_code"), Some(500));
        assert_eq!(check.outcome, "error");
        assert_eq!(trace_flag(check, "error"), Some(true));
        assert_eq!(trace_text(check, "error.kind"), Some("timeout"));

        let auth = span_by_name(&spans, "access.auth_request").expect("access.auth_request");
        assert_eq!(trace_i64(auth, "http.response.status_code"), Some(504));
        assert_eq!(auth.outcome, "error");
        assert_eq!(trace_flag(auth, "error"), Some(true));
        assert_eq!(trace_text(auth, "error.kind"), Some("timeout"));
    }

    #[tokio::test]
    async fn access_check_auth_request_backend_reset_reports_connect() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let reset = tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = socket.read(&mut buf).await;
            }
        });
        let (dir, config, access) = auth_request_fixture(addr);
        let headers = auth_request_headers();
        let peer: SocketAddr = "192.0.2.32:4321".parse().unwrap();
        let (stop, spans) = trace_screen(&access, &config.sites, peer, &headers).await;
        reset.await.unwrap();
        drop(dir);

        let (status, _) = stop.expect("reserved auth backend должен запретить");
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        let check = access_check_under_root(&spans);
        assert_eq!(trace_text(check, "decision"), Some("deny"));
        assert_eq!(trace_text(check, "reason"), Some("auth_request"));
        assert_eq!(trace_text(check, "error.kind"), Some("connect"));
        assert_eq!(check.outcome, "error");
        let auth = span_by_name(&spans, "access.auth_request").expect("access.auth_request");
        assert_eq!(trace_i64(auth, "http.response.status_code"), Some(502));
        assert_eq!(trace_text(auth, "error.kind"), Some("connect"));
        assert_eq!(auth.outcome, "error");
    }

    fn limited_io_pace() -> Arc<Pace> {
        Arc::new(Pace {
            epoch: AtomicU64::new(0),
            idle_ms: AtomicU64::new(75_000),
        })
    }

    #[tokio::test]
    async fn limited_io_vectored_writes_preserve_slices_and_partial_writes() {
        struct RecordingIo {
            output: Vec<u8>,
            vectored_calls: usize,
            plain_calls: usize,
            max_write: usize,
        }

        impl AsyncWrite for RecordingIo {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.plain_calls += 1;
                Poll::Ready(Err(io::Error::other("ожидалась vectored-запись")))
            }

            fn poll_write_vectored(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                bufs: &[IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                self.vectored_calls += 1;
                let mut left = self.max_write;
                let mut total = 0;
                for buf in bufs {
                    if left == 0 {
                        break;
                    }
                    let n = buf.len().min(left);
                    self.output.extend_from_slice(&buf[..n]);
                    left -= n;
                    total += n;
                }
                Poll::Ready(Ok(total))
            }

            fn is_write_vectored(&self) -> bool {
                true
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let mut io = LimitedIo::new(
            RecordingIo {
                output: Vec::new(),
                vectored_calls: 0,
                plain_calls: 0,
                max_write: 5,
            },
            Duration::from_secs(60),
            Duration::from_secs(60),
            8192,
            limited_io_pace(),
            false,
        );
        assert!(io.is_write_vectored());

        let buffers = [
            b"abc".to_vec(),
            Vec::new(),
            b"defghij".to_vec(),
            b"kl".to_vec(),
        ];
        let mut offsets = vec![0usize; buffers.len()];
        let total: usize = buffers.iter().map(Vec::len).sum();
        let mut written = 0;
        while written < total {
            let mut slices = Vec::new();
            for (buf, offset) in buffers.iter().zip(&offsets) {
                if *offset < buf.len() {
                    slices.push(IoSlice::new(&buf[*offset..]));
                }
            }
            let n = std::future::poll_fn(|cx| Pin::new(&mut io).poll_write_vectored(cx, &slices))
                .await
                .unwrap();
            assert!(n > 0 && n <= total - written, "n={n}");
            let mut left = n;
            for (buf, offset) in buffers.iter().zip(offsets.iter_mut()) {
                if left == 0 {
                    break;
                }
                let take = (buf.len() - *offset).min(left);
                *offset += take;
                left -= take;
            }
            assert_eq!(left, 0);
            written += n;
        }

        assert_eq!(io.inner.output.as_slice(), b"abcdefghijkl");
        assert_eq!(io.inner.plain_calls, 0);
        assert_eq!(
            io.inner.vectored_calls, 3,
            "max_write=5 должен дать частичные записи"
        );
    }

    #[tokio::test]
    async fn limited_io_vectored_falls_back_for_plain_writer() {
        struct PlainIo {
            output: Vec<u8>,
            plain_calls: usize,
            max_write: usize,
        }

        impl AsyncWrite for PlainIo {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.plain_calls += 1;
                let n = buf.len().min(self.max_write);
                self.output.extend_from_slice(&buf[..n]);
                Poll::Ready(Ok(n))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let mut io = LimitedIo::new(
            PlainIo {
                output: Vec::new(),
                plain_calls: 0,
                max_write: 4,
            },
            Duration::from_secs(60),
            Duration::from_secs(60),
            8192,
            limited_io_pace(),
            false,
        );
        assert!(!io.is_write_vectored());
        let first = std::future::poll_fn(|cx| {
            Pin::new(&mut io)
                .poll_write_vectored(cx, &[IoSlice::new(b"ab"), IoSlice::new(b"cdefgh")])
        })
        .await
        .unwrap();
        assert_eq!(
            first, 2,
            "не-векторный writer пишет только первый непустой буфер"
        );
        let mut rest: &[u8] = b"cdefgh";
        while !rest.is_empty() {
            let n = std::future::poll_fn(|cx| {
                Pin::new(&mut io).poll_write_vectored(cx, &[IoSlice::new(rest)])
            })
            .await
            .unwrap();
            assert!(n > 0);
            rest = &rest[n..];
        }
        assert_eq!(io.inner.output.as_slice(), b"abcdefgh");
        assert!(io.inner.plain_calls > 0);
    }

    #[tokio::test]
    async fn limited_io_vectored_write_times_out_when_blocked() {
        struct PendingIo {
            vectored_calls: usize,
        }

        impl AsyncWrite for PendingIo {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Pending
            }

            fn poll_write_vectored(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _bufs: &[IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                self.vectored_calls += 1;
                Poll::Pending
            }

            fn is_write_vectored(&self) -> bool {
                true
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Pending
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }

        let mut io = LimitedIo::new(
            PendingIo { vectored_calls: 0 },
            Duration::from_secs(60),
            Duration::from_millis(20),
            8192,
            limited_io_pace(),
            false,
        );
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            std::future::poll_fn(|cx| {
                Pin::new(&mut io).poll_write_vectored(cx, &[IoSlice::new(b"abc")])
            }),
        )
        .await
        .expect("LimitedIo должен сам снять таймаут");
        assert_eq!(result.unwrap_err().kind(), ErrorKind::TimedOut);
        assert_eq!(
            io.inner.vectored_calls, 1,
            "после истечения таймаута inner не опрашивается"
        );
    }

    #[tokio::test]
    async fn limited_io_vectored_write_timeout_is_inactivity_based() {
        struct ScriptedIo {
            first: bool,
        }

        impl AsyncWrite for ScriptedIo {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Pending
            }

            fn poll_write_vectored(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _bufs: &[IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                if self.first {
                    self.first = false;
                    Poll::Ready(Ok(1))
                } else {
                    Poll::Pending
                }
            }

            fn is_write_vectored(&self) -> bool {
                true
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Pending
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }

        let mut io = LimitedIo::new(
            ScriptedIo { first: true },
            Duration::from_secs(60),
            Duration::from_millis(100),
            8192,
            limited_io_pace(),
            false,
        );
        let first = std::future::poll_fn(|cx| {
            Pin::new(&mut io).poll_write_vectored(cx, &[IoSlice::new(b"abc")])
        })
        .await
        .unwrap();
        assert_eq!(first, 1);
        tokio::time::sleep(Duration::from_millis(150)).await;
        let started = Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            std::future::poll_fn(|cx| {
                Pin::new(&mut io).poll_write_vectored(cx, &[IoSlice::new(b"abc")])
            }),
        )
        .await
        .expect("вторая операция должна сама снять таймаут");
        assert_eq!(result.unwrap_err().kind(), ErrorKind::TimedOut);
        assert!(
            started.elapsed() >= Duration::from_millis(80),
            "простой между успешными операциями не должен расходовать write timeout"
        );
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    /// Полный путь конфиг → сервер → HTTP/1.1: `types`/`default_type`,
    /// подключённые через `include mime.types;`, управляют Content-Type
    /// обычной отдачи, HEAD, Range и gzip_static.
    #[tokio::test]
    async fn loaded_types_and_default_type_set_static_content_type() {
        use std::io::Write as _;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("public");
        std::fs::create_dir_all(root.join("override")).unwrap();
        for name in [
            "index.html",
            "site.css",
            "app.js",
            "data.json",
            "font.woff2",
            "x.custom",
            "notes",
            "mystery.unknown",
            "UPPER.HTML",
            "archive.tar.gz",
            "override/index.html",
            "override/plain",
            "override/x.custom",
        ] {
            std::fs::write(root.join(name), format!("BODY {name}")).unwrap();
        }
        // gzip_static: Content-Type должен браться по исходному пути, а не по `.gz`.
        let plain = stream_pattern(256 * 1024 + 3);
        std::fs::write(root.join("gzfile.css"), &plain).unwrap();
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&plain).unwrap();
        let gz = encoder.finish().unwrap();
        std::fs::write(root.join("gzfile.css.gz"), &gz).unwrap();

        std::fs::write(
            dir.path().join("mime.types"),
            r#"
            # типичный nginx mime.types, подключаемый относительно конфига
            types {
                text/html html htm;
                text/css css;
                text/javascript js;
                application/json json;
                font/woff2 woff2;
                application/x-custom custom;
            }
            "#,
        )
        .unwrap();
        let root_text = root.display().to_string().replace('\\', "/");
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    include mime.types;
                    default_type text/x-default;
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        gzip_static on;
                        location / {{ }}
                        location /override/ {{
                            default_type text/x-override;
                            types {{
                                text/x-local-html html;
                                application/x-local-ext custom;
                            }}
                        }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });

        async fn get(addr: SocketAddr, request: &str) -> String {
            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            client.write_all(request.as_bytes()).await.unwrap();
            let raw = tokio::time::timeout(Duration::from_secs(2), read_response(&mut client))
                .await
                .unwrap()
                .unwrap();
            String::from_utf8_lossy(&raw).into_owned()
        }
        fn status(response: &str) -> &str {
            response.lines().next().unwrap_or("")
        }
        fn header<'a>(response: &'a str, name: &str) -> Option<&'a str> {
            let end = response.find("\r\n\r\n").unwrap_or(response.len());
            response[..end].split("\r\n").skip(1).find_map(|line| {
                let (key, value) = line.split_once(':')?;
                if key.eq_ignore_ascii_case(name) {
                    Some(value.trim())
                } else {
                    None
                }
            })
        }

        for (name, expected) in [
            ("index.html", "text/html"),
            ("site.css", "text/css"),
            ("app.js", "text/javascript"),
            ("data.json", "application/json"),
            ("font.woff2", "font/woff2"),
            ("x.custom", "application/x-custom"),
            ("notes", "text/x-default"),
            ("mystery.unknown", "text/x-default"),
            ("UPPER.HTML", "text/html"),
            ("archive.tar.gz", "text/x-default"),
            ("override/index.html", "text/x-local-html"),
            ("override/plain", "text/x-override"),
            ("override/x.custom", "application/x-local-ext"),
        ] {
            let response = get(
                addr,
                &format!("GET /{name} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"),
            )
            .await;
            assert!(
                status(&response).contains("200"),
                "{name} -> {}",
                status(&response)
            );
            assert_eq!(header(&response, "content-type"), Some(expected), "{name}");
            assert_eq!(
                response.split("\r\n\r\n").nth(1).unwrap_or(""),
                format!("BODY {name}"),
                "{name}: тело не должно меняться"
            );
        }

        // HEAD: заголовок типа тот же, тела нет.
        let head = get(
            addr,
            "HEAD /site.css HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(status(&head).contains("200"), "{head}");
        assert_eq!(header(&head, "content-type"), Some("text/css"));
        assert_eq!(header(&head, "content-length"), Some("13"));
        assert_eq!(head.split("\r\n\r\n").nth(1).unwrap_or(""), "");

        // Range: у 206 Content-Type тот же, что у полного файла.
        let ranged = get(
            addr,
            "GET /site.css HTTP/1.1\r\nHost: t\r\nRange: bytes=0-3\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(status(&ranged).contains("206"), "{ranged}");
        assert_eq!(header(&ranged, "content-type"), Some("text/css"));
        assert_eq!(header(&ranged, "content-range"), Some("bytes 0-3/13"));
        assert_eq!(ranged.split("\r\n\r\n").nth(1).unwrap_or(""), "BODY");

        // gzip_static: тип исходного файла `.css`, а не `.gz`.
        let gz_response = get(
            addr,
            "GET /gzfile.css HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            status(&gz_response).contains("200"),
            "{}",
            status(&gz_response)
        );
        assert_eq!(header(&gz_response, "content-type"), Some("text/css"));
        assert_eq!(header(&gz_response, "content-encoding"), Some("gzip"));
        let expected_gz = gz.len().to_string();
        assert_eq!(
            header(&gz_response, "content-length"),
            Some(expected_gz.as_str())
        );

        shutdown.cancel();
        serve.await.unwrap();
    }

    // --- P0-02/P0-03: снимок переменных и файловые access-логи ---

    fn unit_access_sink(dir: &tempfile::TempDir, name: &str, format: &str) -> Arc<AccessLogSink> {
        use crate::config::{AccessLogDestination, LogFile, LogFormat};
        let path = dir.path().join(name);
        let template =
            vars::parse_template(format, false, &std::collections::HashSet::new()).unwrap();
        Arc::new(AccessLogSink {
            format: Arc::new(LogFormat {
                name: "unit".to_string(),
                template,
                escape: vars::LogEscape::Default,
            }),
            destination: AccessLogDestination::File {
                path: path.clone(),
                file: LogFile::open(&path).unwrap(),
            },
            condition: None,
        })
    }

    fn unit_log_snapshot(sent_headers: HeaderMap) -> vars::LogSnapshot {
        vars::LogSnapshot {
            parts: vars::Parts {
                uri: "/stream".into(),
                args: "x=1".into(),
                request_uri: "/stream?x=1".into(),
                host: "t".into(),
                remote_addr: "127.0.0.1".into(),
                scheme: "http".into(),
                method: "GET".into(),
                server_name: "t".into(),
                content_length: String::new(),
                protocol: "HTTP/1.1".into(),
                remote_port: "8080".into(),
                server_addr: "127.0.0.1".into(),
                server_port: "80".into(),
                https: false,
                request_id: "0000000000000007".into(),
                request_length: 42,
            },
            headers: HeaderMap::new(),
            sent_headers,
            http_vars: Arc::new(HttpVars::default()),
            proxy: None,
            secure: None,
            fastcgi: None,
            extra: crate::extra::Extra::default(),
            upstream_cache_status: String::new(),
            auth_vars: HashMap::new(),
        }
    }

    #[tokio::test]
    async fn file_access_log_uses_final_body_values_for_complete_and_aborted_h3() {
        let dir = tempfile::tempdir().unwrap();
        let format =
            "$status|$body_bytes_sent|$bytes_sent|$request_time|$sent_http_x_unit|$request";
        let sink = unit_access_sink(&dir, "complete.log", format);
        let mut sent = HeaderMap::new();
        sent.insert("x-unit", "yes".parse().unwrap());
        let body: RespBody =
            TestBody::new([TestFrame::Data(b"ab"), TestFrame::Data(b"cde")]).boxed();
        let response = Response::builder()
            .status(StatusCode::OK)
            .header("x-unit", "yes")
            .body(body)
            .unwrap();
        let mut fields = test_access_fields(Method::GET, StatusCode::OK);
        fields.access_logs = vec![Arc::clone(&sink)];
        fields.log = Some(unit_log_snapshot(sent.clone()));
        let mut response = access_logged(response, fields);
        while next_frame(&mut response).is_some() {}
        let text = std::fs::read_to_string(sink.path().unwrap()).unwrap();
        let fields: Vec<&str> = text.trim_end().split('|').collect();
        assert_eq!(fields.len(), 6, "{text}");
        assert_eq!(fields[0], "200");
        assert_eq!(fields[1], "5");
        // 5 байт тела + статус-строка "HTTP/1.1 200 OK\r\n" (17) + пустая
        // строка (2) + заголовок "x-unit: yes\r\n" (13) = 5 + 32.
        assert_eq!(fields[2], "37", "{text}");
        assert_eq!(fields[3].split_once('.').unwrap().1.len(), 3);
        assert_eq!(fields[4], "yes");
        assert_eq!(fields[5], "GET /stream?x=1 HTTP/1.1");
        drop(response);
        assert_eq!(
            std::fs::read_to_string(sink.path().unwrap())
                .unwrap()
                .lines()
                .count(),
            1
        );

        let sink = unit_access_sink(&dir, "abort.log", "$status|$body_bytes_sent|$bytes_sent");
        let body: RespBody = TestBody::new([TestFrame::Data(b"abc"), TestFrame::Pending]).boxed();
        let response = Response::builder()
            .status(StatusCode::OK)
            .body(body)
            .unwrap();
        let mut fields = test_access_fields(Method::GET, StatusCode::OK);
        fields.access_logs = vec![Arc::clone(&sink)];
        fields.log = Some(unit_log_snapshot(HeaderMap::new()));
        let mut response = access_body(response, fields, AccessMode::H3);
        let frame = response.body_mut().frame().await.unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"abc"));
        assert!(
            std::fs::read_to_string(sink.path().unwrap())
                .unwrap()
                .is_empty(),
            "до завершения H3-тела строка не пишется"
        );
        drop(response);
        let text = std::fs::read_to_string(sink.path().unwrap()).unwrap();
        // 3 байта тела + 19 байт оценки заголовков (статус-строка 17 + CRLF 2).
        assert_eq!(text.trim_end(), "200|3|22", "{text}");

        // H1/H2 (AccessMode::Hyper): Drop до конца тела — aborted, но строка
        // пишется с уже отданными байтами и итоговым статусом.
        let sink = unit_access_sink(
            &dir,
            "hyper-abort.log",
            "$status|$body_bytes_sent|$bytes_sent",
        );
        let body: RespBody = TestBody::new([TestFrame::Data(b"ab"), TestFrame::Pending]).boxed();
        let response = Response::builder()
            .status(StatusCode::OK)
            .body(body)
            .unwrap();
        let mut fields = test_access_fields(Method::GET, StatusCode::OK);
        fields.access_logs = vec![Arc::clone(&sink)];
        fields.log = Some(unit_log_snapshot(HeaderMap::new()));
        let mut response = access_logged(response, fields);
        let frame = next_frame(&mut response).unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"ab"));
        drop(response);
        let text = std::fs::read_to_string(sink.path().unwrap()).unwrap();
        assert_eq!(text.trim_end(), "200|2|21", "{text}");
    }

    async fn wait_log_lines(path: &std::path::Path, want: usize) -> String {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let text = std::fs::read_to_string(path).unwrap_or_default();
            if text.lines().count() >= want {
                return text;
            }
            assert!(
                Instant::now() < deadline,
                "нет {want} строк в {}: {text:?}",
                path.display()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn h1_exchange(addr: SocketAddr, request: &str) -> (String, u16) {
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let local_port = client.local_addr().unwrap().port();
        client.write_all(request.as_bytes()).await.unwrap();
        let raw = tokio::time::timeout(Duration::from_secs(2), read_response(&mut client))
            .await
            .unwrap()
            .unwrap();
        (String::from_utf8_lossy(&raw).into_owned(), local_port)
    }

    /// `<PRI>Mmm dd hh:mm:ss ` — ровно 15 символов локального времени nginx
    /// (`%s %2d %02d:%02d:%02d`), день дополнен пробелом.
    fn assert_syslog_timestamp(timestamp: &str) {
        let bytes = timestamp.as_bytes();
        assert_eq!(bytes.len(), 15, "{timestamp:?}");
        assert!(
            bytes[..3].iter().all(|byte| byte.is_ascii_alphabetic()),
            "{timestamp:?}"
        );
        assert_eq!(bytes[3], b' ', "{timestamp:?}");
        assert!(
            bytes[4] == b' ' || bytes[4].is_ascii_digit(),
            "day must be space padded: {timestamp:?}"
        );
        assert!(bytes[5].is_ascii_digit(), "{timestamp:?}");
        assert_eq!(bytes[6], b' ', "{timestamp:?}");
        for index in [7, 8, 10, 11, 13, 14] {
            assert!(bytes[index].is_ascii_digit(), "{timestamp:?}");
        }
        assert_eq!(bytes[9], b':', "{timestamp:?}");
        assert_eq!(bytes[12], b':', "{timestamp:?}");
    }

    /// Разобрать датаграмму на PRI, timestamp и остаток заголовка+сообщения.
    fn parse_syslog_datagram(datagram: &[u8]) -> (u16, String, String) {
        let text = std::str::from_utf8(datagram).expect("syslog datagram is UTF-8");
        assert!(
            !text.ends_with('\n'),
            "syslog access_log не добавляет перевод строки файла: {text:?}"
        );
        let rest = text.strip_prefix('<').expect("syslog PRI");
        let (priority, rest) = rest.split_once('>').expect("syslog PRI close");
        let priority: u16 = priority.parse().expect("numeric syslog PRI");
        assert!(rest.len() > 16, "short syslog header: {text:?}");
        let (timestamp, rest) = rest.split_at(15);
        assert_syslog_timestamp(timestamp);
        let rest = rest
            .strip_prefix(' ')
            .expect("space after syslog timestamp");
        (priority, timestamp.to_string(), rest.to_string())
    }

    async fn recv_syslog_datagram(socket: &tokio::net::UdpSocket) -> Vec<u8> {
        let mut buffer = vec![0u8; 8192];
        let (size, _) = tokio::time::timeout(Duration::from_secs(3), socket.recv_from(&mut buffer))
            .await
            .expect("syslog datagram was not delivered")
            .unwrap();
        buffer.truncate(size);
        buffer
    }

    #[tokio::test]
    async fn nginx_access_log_file_gets_final_snapshot_and_off_silences() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("index.html"), b"hello body").unwrap();
        std::fs::write(root.join("own"), b"own-body").unwrap();
        let root_text = root.display().to_string().replace('\\', "/");
        let log_text = dir
            .path()
            .join("access.log")
            .display()
            .to_string()
            .replace('\\', "/");
        let own_text = dir
            .path()
            .join("own.log")
            .display()
            .to_string()
            .replace('\\', "/");
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    log_format snap '$remote_addr|$remote_port|$server_addr|$server_port|$status|$request_time|$request_length|$body_bytes_sent|$bytes_sent|$request|$is_args|$content_type|$https|$request_id|$cookie_sid|$sent_http_content_type|$sent_http_x_custom|$sent_http_connection';
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        add_header X-Custom yes;
                        access_log "{log_text}" snap;
                        location / {{ }}
                        location /quiet {{ access_log off; }}
                        location /own {{ access_log "{own_text}" combined; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });

        let request = "GET /index.html?x=1 HTTP/1.1\r\nHost: t\r\nCookie: sid=abc123\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n";
        let (response, client_port) = h1_exchange(addr, request).await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(
            response.to_ascii_lowercase().contains("x-custom: yes"),
            "{response}"
        );
        let text = wait_log_lines(&dir.path().join("access.log"), 1).await;
        let fields: Vec<&str> = text.lines().next().unwrap().split('|').collect();
        assert_eq!(fields.len(), 18, "{text}");
        assert_eq!(fields[0], "127.0.0.1");
        assert_eq!(fields[1].parse::<u16>().unwrap(), client_port);
        assert_eq!(fields[2], "127.0.0.1");
        assert_eq!(fields[3].parse::<u16>().unwrap(), addr.port());
        assert_eq!(fields[4], "200");
        let (whole, frac) = fields[5].split_once('.').unwrap();
        assert!(
            !whole.is_empty() && whole.bytes().all(|b| b.is_ascii_digit()),
            "{}",
            fields[5]
        );
        assert_eq!(frac.len(), 3, "{}", fields[5]);
        // Для HTTP/1.1 оценка совпадает с реально отправленными байтами
        // (строка запроса + заголовки, тела нет).
        assert_eq!(fields[6], request.len().to_string());
        assert_eq!(fields[7], "10");
        assert!(fields[8].parse::<u64>().unwrap() > 10, "{}", fields[8]);
        assert_eq!(fields[9], "GET /index.html?x=1 HTTP/1.1");
        assert_eq!(fields[10], "?");
        assert_eq!(fields[11], "text/plain");
        assert_eq!(fields[12], "-");
        assert_eq!(fields[13].len(), 16);
        assert_eq!(u64::from_str_radix(fields[13], 16).unwrap(), 1);
        assert_eq!(fields[14], "abc123");
        assert!(fields[15].contains("text/html"), "{}", fields[15]);
        assert_eq!(fields[16], "yes");
        assert_eq!(fields[17], "close");
        let before_quiet = std::fs::read_to_string(dir.path().join("access.log")).unwrap();

        let quiet_request = "GET /quiet HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
        let (quiet_response, _) = h1_exchange(addr, quiet_request).await;
        assert!(
            quiet_response.starts_with("HTTP/1.1 404"),
            "{quiet_response}"
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(
            std::fs::read_to_string(dir.path().join("access.log")).unwrap(),
            before_quiet,
            "access_log off не должен писать файл"
        );

        let own_request = "GET /own HTTP/1.1\r\nHost: t\r\nCookie: sid=CANARY_COOKIE_VALUE\r\nAuthorization: Basic YWxpY2U6c2VjcmV0LWNhbmFyeQ==\r\nUser-Agent: test-agent\r\nConnection: close\r\n\r\n";
        let (own_response, _) = h1_exchange(addr, own_request).await;
        assert!(
            own_response.starts_with("HTTP/1.1 200 OK"),
            "{own_response}"
        );
        let own_text = wait_log_lines(&dir.path().join("own.log"), 1).await;
        let own_line = own_text.lines().next().unwrap();
        assert!(own_line.starts_with("127.0.0.1 - alice "), "{own_line}");
        assert!(
            own_line.contains("\"GET /own HTTP/1.1\" 200 8 \"-\" \"test-agent\""),
            "{own_line}"
        );
        // Authorization/Cookie не попадают в combined ни значением, ни токеном.
        assert!(!own_line.contains("CANARY_COOKIE_VALUE"), "{own_line}");
        assert!(!own_line.contains("secret-canary"), "{own_line}");
        assert!(
            !own_line.contains("YWxpY2U6c2VjcmV0LWNhbmFyeQ"),
            "{own_line}"
        );
        assert_eq!(
            std::fs::read_to_string(dir.path().join("access.log")).unwrap(),
            before_quiet,
            "свой формат location не должен дублироваться в server-лог"
        );

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn nginx_access_log_syslog_udp_default_combined_and_repeated_messages() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("index.html"), b"syslog-body").unwrap();
        let root_text = root.display().to_string().replace('\\', "/");
        let listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let syslog_port = listener.local_addr().unwrap().port();
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        access_log syslog:server=127.0.0.1:{syslog_port};
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let sink = config.sites[0].reply.access_logs[0]
            .syslog()
            .expect("default syslog sink")
            .clone();
        assert_eq!((sink.facility(), sink.severity()), (23, 6));
        assert_eq!(sink.tag(), "nginx");
        let hostname = sink
            .hostname()
            .expect("default syslog header includes hostname")
            .to_string();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });

        let request = "GET /index.html HTTP/1.1\r\nHost: t\r\nUser-Agent: agent-x\r\nConnection: close\r\n\r\n";
        for _ in 0..2 {
            let (response, _) = h1_exchange(addr, request).await;
            assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        }
        for _ in 0..2 {
            let datagram = recv_syslog_datagram(&listener).await;
            let (priority, _timestamp, rest) = parse_syslog_datagram(&datagram);
            assert_eq!(priority, 190, "PRI по умолчанию: local7 * 8 + info");
            let message = rest
                .strip_prefix(&format!("{hostname} nginx: "))
                .unwrap_or_else(|| panic!("unexpected syslog header: {rest:?}"));
            assert!(message.starts_with("127.0.0.1 - - ["), "{message}");
            assert!(
                message.contains("\"GET /index.html HTTP/1.1\" 200 11 \"-\" \"agent-x\""),
                "{message}"
            );
            assert!(!message.contains('\n'), "{message:?}");
        }

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn nginx_access_log_syslog_udp_params_condition_nohostname_and_file_sink_coexist() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("index.html"), b"ok-bytes").unwrap();
        let root_text = root.display().to_string().replace('\\', "/");
        let file_log = dir.path().join("file.log");
        let file_text = file_log.display().to_string().replace('\\', "/");
        let listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let syslog_port = listener.local_addr().unwrap().port();
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    log_format probe '$status|$uri';
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        access_log syslog:server=127.0.0.1:{syslog_port},facility=authpriv,severity=debug,tag=Custom_Tag,nohostname probe if=$arg_log;
                        access_log syslog:server=127.0.0.1:{syslog_port},facility=local2,severity=notice,tag=second probe;
                        access_log "{file_text}" probe;
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let sinks = &config.sites[0].reply.access_logs;
        assert_eq!(sinks.len(), 3);
        let conditional = sinks[0].syslog().unwrap().clone();
        let unconditional = sinks[1].syslog().unwrap().clone();
        assert_eq!(conditional.priority(), 87, "authpriv(10)*8 + debug(7)");
        assert!(conditional.hostname().is_none(), "nohostname убирает хост");
        assert_eq!(unconditional.priority(), 149, "local2(18)*8 + notice(5)");
        let second_host = unconditional.hostname().unwrap().to_string();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });

        // if=$arg_log=1: пишут оба syslog-приёмника и файл.
        let (response, _) = h1_exchange(
            addr,
            "GET /index.html?log=1 HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        let (priority, timestamp, rest) =
            parse_syslog_datagram(&recv_syslog_datagram(&listener).await);
        assert_eq!(priority, 87);
        assert_syslog_timestamp(&timestamp);
        assert_eq!(rest, "Custom_Tag: 200|/index.html");
        let (priority, timestamp, rest) =
            parse_syslog_datagram(&recv_syslog_datagram(&listener).await);
        assert_eq!(priority, 149);
        assert_syslog_timestamp(&timestamp);
        assert_eq!(rest, format!("{second_host} second: 200|/index.html"));
        assert_eq!(wait_log_lines(&file_log, 1).await, "200|/index.html\n");

        // if=$arg_log=0: условный приёмник молчит, остальные пишут.
        let (response, _) = h1_exchange(
            addr,
            "GET /index.html?log=0 HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        let (priority, _, rest) = parse_syslog_datagram(&recv_syslog_datagram(&listener).await);
        assert_eq!(priority, 149);
        assert_eq!(rest, format!("{second_host} second: 200|/index.html"));
        let mut extra = [0u8; 256];
        assert!(
            tokio::time::timeout(Duration::from_millis(250), listener.recv_from(&mut extra))
                .await
                .is_err(),
            "if=$arg_log=0 должен подавлять только свой приёмник"
        );
        assert_eq!(
            wait_log_lines(&file_log, 2).await,
            "200|/index.html\n200|/index.html\n"
        );

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn nginx_access_log_syslog_delivery_error_never_fails_request() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("index.html"), b"still-served").unwrap();
        let root_text = root.display().to_string().replace('\\', "/");
        let file_log = dir.path().join("file.log");
        let file_text = file_log.display().to_string().replace('\\', "/");
        // Порт, который больше никто не слушает: UDP-датаграмма уходит в
        // никуда, а на Windows/Linux возможна ошибка send/ICMP unreachable.
        let closed = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    log_format probe '$status|$uri';
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        access_log syslog:server=127.0.0.1:{closed_port},tag=dead probe;
                        access_log "{file_text}" probe;
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        assert!(config.sites[0].reply.access_logs[0].syslog().is_some());
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });

        let request = "GET /index.html HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
        for _ in 0..3 {
            let (response, _) = h1_exchange(addr, request).await;
            assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
            assert!(response.contains("still-served"), "{response}");
        }
        // Ошибка доставки в syslog не мешает остальным приёмникам.
        let lines = wait_log_lines(&file_log, 3).await;
        assert_eq!(lines, "200|/index.html\n200|/index.html\n200|/index.html\n");

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn nginx_access_log_syslog_unix_datagram_socket() {
        use std::os::unix::net::UnixDatagram;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("index.html"), b"unix-dgram").unwrap();
        let root_text = root.display().to_string().replace('\\', "/");
        let socket_path = dir.path().join("syslog.sock");
        let listener = UnixDatagram::bind(&socket_path).unwrap();
        listener
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let socket_text = socket_path.display().to_string().replace('\\', "/");
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    log_format probe '$status|$uri';
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        access_log syslog:server=unix:{socket_text},tag=unix probe;
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let sink = config.sites[0].reply.access_logs[0]
            .syslog()
            .unwrap()
            .clone();
        let hostname = sink.hostname().unwrap().to_string();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });

        let (response, _) = h1_exchange(
            addr,
            "GET /index.html HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        let received = tokio::task::spawn_blocking(move || {
            let mut buffer = vec![0u8; 8192];
            let size = listener.recv(&mut buffer).expect("unix syslog datagram");
            buffer.truncate(size);
            buffer
        })
        .await
        .unwrap();
        let (priority, timestamp, rest) = parse_syslog_datagram(&received);
        assert_eq!(priority, 190);
        assert_syslog_timestamp(&timestamp);
        assert_eq!(rest, format!("{hostname} unix: 200|/index.html"));

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn nginx_error_log_syslog_udp_captures_rewrite_debug_and_cycle_error() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let root_text = slash_text(&root);
        let listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let syslog_port = listener.local_addr().unwrap().port();
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    error_log syslog:server=127.0.0.1:{syslog_port},facility=local5,tag=http_probe,nohostname,severity=debug debug;
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        rewrite_log on;
                        location = /old {{ rewrite ^/old$ /echo?x=1 last; }}
                        location = /echo {{ return 200 "ok-body"; }}
                        location = /loop {{ rewrite ^ /loop last; }}
                        location / {{ return 200 root; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        use tracing_subscriber::layer::SubscriberExt as _;
        let subscriber = tracing_subscriber::registry().with(config.error_log_layer());
        let _guard = tracing::subscriber::set_default(subscriber);
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        // Реальный запрос порождает tracing::debug!(target: "rewrite"). Его
        // должна получить syslog-цель http-контекста (унаследованная server/
        // location через task-local error_log).
        let (response, _) = h1_exchange(
            addr,
            "GET /old?token=topsecret HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.contains("ok-body"), "{response}");

        let mut seen = Vec::new();
        let mut rewrite_seen = false;
        let mut buffer = vec![0u8; 8192];
        for _ in 0..12 {
            let Ok(Ok((size, _))) =
                tokio::time::timeout(Duration::from_millis(500), listener.recv_from(&mut buffer))
                    .await
            else {
                break;
            };
            let (priority, timestamp, rest) = parse_syslog_datagram(&buffer[..size]);
            assert_syslog_timestamp(&timestamp);
            seen.push(format!("<{priority}> {rest}"));
            if priority != 175 {
                continue;
            }
            let Some(message) = rest.strip_prefix("http_probe: ") else {
                continue;
            };
            if !message.contains(" [debug] ") || !message.contains("rewrite") {
                continue;
            }
            assert!(message.contains("/old"), "{message:?}");
            assert!(!message.contains("topsecret"), "{message:?}");
            // Сообщение — уже готовая строка error_log: syslog-заголовок
            // добавляется один раз, новых `<PRI>`/`http_probe:` внутри нет.
            assert!(!message.contains('<'), "{message:?}");
            assert!(!message.contains("http_probe: "), "{message:?}");
            rewrite_seen = true;
            break;
        }
        assert!(rewrite_seen, "rewrite debug не пришёл в syslog: {seen:?}");

        // Настоящая ошибка (цикл rewrite) получает severity error (PRI 171)
        // независимо от severity=debug в параметрах syslog-пира.
        let (response, _) = h1_exchange(
            addr,
            "GET /loop HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            response.starts_with("HTTP/1.1 500 Internal Server Error"),
            "{response}"
        );
        let mut seen = Vec::new();
        let mut error_seen = false;
        for _ in 0..20 {
            let Ok(Ok((size, _))) =
                tokio::time::timeout(Duration::from_millis(500), listener.recv_from(&mut buffer))
                    .await
            else {
                break;
            };
            let (priority, timestamp, rest) = parse_syslog_datagram(&buffer[..size]);
            assert_syslog_timestamp(&timestamp);
            seen.push(format!("<{priority}> {rest}"));
            if priority != 171 {
                continue;
            }
            let Some(message) = rest.strip_prefix("http_probe: ") else {
                continue;
            };
            if message.contains(" [error] ")
                && message.contains("rewrite or internal redirection cycle")
            {
                assert!(!message.contains('<'), "{message:?}");
                assert!(!message.contains("http_probe: "), "{message:?}");
                error_seen = true;
                break;
            }
        }
        assert!(
            error_seen,
            "rewrite cycle error не пришёл в syslog: {seen:?}"
        );

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn nginx_error_log_syslog_delivery_error_never_fails_request_and_file_sink_coexists() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let root_text = slash_text(&root);
        let file_log = dir.path().join("error.log");
        let file_text = slash_text(&file_log);
        // Порт, который больше никто не слушает: connect/send могут вернуть
        // ошибку, но запрос не должен из-за этого упасть.
        let closed = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                error_log syslog:server=127.0.0.1:{closed_port},tag=dead debug;
                error_log "{file_text}" debug;
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        rewrite_log on;
                        location = /ok {{ rewrite ^/never$ /none break; return 200 "still-ok"; }}
                        location / {{ return 200 "still-ok"; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let entries = config.error_log.as_ref().unwrap().entries();
        assert_eq!(entries.len(), 2);
        assert!(matches!(
            entries[0].target,
            crate::config::ErrorLogTarget::Syslog(_)
        ));
        assert!(matches!(
            entries[1].target,
            crate::config::ErrorLogTarget::File(_)
        ));
        use tracing_subscriber::layer::SubscriberExt as _;
        let subscriber = tracing_subscriber::registry().with(config.error_log_layer());
        let _guard = tracing::subscriber::set_default(subscriber);
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        for _ in 0..3 {
            let (response, _) = h1_exchange(
                addr,
                "GET /ok HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
            )
            .await;
            assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
            assert!(response.contains("still-ok"), "{response}");
        }
        let _ = wait_log_lines(&file_log, 1).await;
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let text = std::fs::read_to_string(&file_log).unwrap_or_default();
            if text.contains("[debug]") && text.contains("rewrite") {
                assert!(text.contains("/ok"), "{text:?}");
                break;
            }
            assert!(
                Instant::now() < deadline,
                "rewrite debug не записан в файл: {text:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn nginx_access_log_works_for_cleartext_http2() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("index.html"), b"h2 body").unwrap();
        let root_text = root.display().to_string().replace('\\', "/");
        let log_text = dir
            .path()
            .join("h2.log")
            .display()
            .to_string()
            .replace('\\', "/");
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    log_format h2 '$request|$status|$body_bytes_sent|$bytes_sent|$cookie_theme|$sent_http_content_type';
                    server {{
                        listen 127.0.0.1:0 http2;
                        root "{root_text}";
                        access_log "{log_text}" h2;
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });

        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut client, conn) = h2::client::handshake(tcp).await.unwrap();
        tokio::spawn(conn);
        let request = Request::builder()
            .method(Method::GET)
            .uri("/index.html")
            .header("cookie", "theme=dark")
            .body(())
            .unwrap();
        let (response, _send) = client.send_request(request, true).unwrap();
        let response = tokio::time::timeout(Duration::from_secs(3), response)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = response.into_body();
        let mut received = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            received.extend_from_slice(&chunk);
            let _ = body.flow_control().release_capacity(chunk.len());
        }
        assert_eq!(received, b"h2 body");
        drop(client);
        let text = wait_log_lines(&dir.path().join("h2.log"), 1).await;
        let fields: Vec<&str> = text.lines().next().unwrap().split('|').collect();
        assert_eq!(fields.len(), 6, "{text}");
        assert_eq!(fields[0], "GET /index.html HTTP/2.0");
        assert_eq!(fields[1], "200");
        assert_eq!(fields[2], "7");
        assert!(fields[3].parse::<u64>().unwrap() > 7, "{}", fields[3]);
        assert_eq!(fields[4], "dark");
        assert!(fields[5].contains("text/html"), "{}", fields[5]);

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn nginx_access_log_buffer_full_flush_timer_and_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("index.html"), b"buffered body").unwrap();
        let root_text = root.display().to_string().replace('\\', "/");
        let buffered_path = dir.path().join("buffered.log");
        let timer_path = dir.path().join("timer.log");
        let buffered_text = buffered_path.display().to_string().replace('\\', "/");
        let timer_text = timer_path.display().to_string().replace('\\', "/");
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    log_format line '$status|$uri|$body_bytes_sent';
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        access_log "{buffered_text}" line buffer=64;
                        access_log "{timer_text}" line buffer=4k flush=120ms;
                        location / {{ }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });

        let request = "GET /index.html HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
        let (response, _) = h1_exchange(addr, request).await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        // flush=120ms: строка должна попасть на диск по таймеру без остановки.
        let timer = wait_log_lines(&timer_path, 1).await;
        assert_eq!(timer.lines().count(), 1, "{timer:?}");
        assert_eq!(timer.trim_end(), "200|/index.html|13");
        // Без flush и без переполнения строка остаётся в памяти.
        assert!(
            std::fs::read(&buffered_path).unwrap().is_empty(),
            "buffer-only access_log не должен писать до переполнения"
        );

        // 5 строк по 19 байт при buffer=64: на 4-й происходит сброс первых
        // трёх строк, затем в буфере остаются 2 строки до остановки.
        for _ in 0..4 {
            let (response, _) = h1_exchange(addr, request).await;
            assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        }
        let before = std::fs::read_to_string(&buffered_path).unwrap();
        assert_eq!(before.lines().count(), 3, "{before:?}");
        assert!(before.lines().all(|line| line == "200|/index.html|13"));

        shutdown.cancel();
        serve.await.unwrap();
        let after = std::fs::read_to_string(&buffered_path).unwrap();
        assert_eq!(after.lines().count(), 5, "{after:?}");
        assert!(after.lines().all(|line| line == "200|/index.html|13"));
        let timer_after = std::fs::read_to_string(&timer_path).unwrap();
        assert_eq!(timer_after.lines().count(), 5, "{timer_after:?}");
    }

    fn read_multi_gzip_log(path: &std::path::Path) -> String {
        use std::io::Read as _;
        let bytes = std::fs::read(path).unwrap();
        assert!(!bytes.is_empty(), "{} пуст", path.display());
        assert_eq!(&bytes[..2], &[0x1f, 0x8b], "{} не gzip", path.display());
        let mut decoder = flate2::read::MultiGzDecoder::new(bytes.as_slice());
        let mut text = String::new();
        decoder.read_to_string(&mut text).unwrap();
        text
    }

    #[tokio::test]
    async fn nginx_access_log_gzip_levels_if_conditions_and_duplicate_sink() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        for sub in ["cond", "gzip", "dup"] {
            std::fs::create_dir_all(root.join(sub)).unwrap();
            std::fs::write(root.join(sub).join("index.html"), b"ok").unwrap();
        }
        let root_text = root.display().to_string().replace('\\', "/");
        let path = |name: &str| {
            dir.path()
                .join(name)
                .display()
                .to_string()
                .replace('\\', "/")
        };
        let cond = path("cond.log");
        let a = path("a.log");
        let b = path("b.log");
        let status_log = path("status.log");
        let all = path("all.log");
        let g1 = path("g1.log");
        let g9 = path("g9.log");
        let gd = path("gd.log");
        let dup = path("dup.log");
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    log_format cl '$status|$uri|$arg_log|$arg_a|$arg_b';
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        location /cond/ {{
                            access_log "{cond}" cl if=$arg_log;
                            access_log "{a}" cl if=$arg_a;
                            access_log "{b}" cl if=$arg_b;
                            access_log "{status_log}" cl if=$status;
                            access_log "{all}" cl;
                        }}
                        location /gzip/ {{
                            access_log "{g1}" cl buffer=128 gzip=1;
                            access_log "{g9}" cl buffer=128 gzip=9;
                            access_log "{gd}" cl gzip;
                        }}
                        location /dup/ {{
                            access_log "{dup}" cl;
                            access_log "{dup}" cl;
                        }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });

        // if=...: пусто и ровно "0" не пишут, "1", "00" и "yes" пишут.
        for query in [
            "log=1",
            "log=0",
            "log=",
            "log=yes",
            "log=00",
            "log=0&a=1&b=1",
            "a=1&b=0",
            "a=0&b=1",
        ] {
            let request = format!(
                "GET /cond/index.html?{query} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"
            );
            let (response, _) = h1_exchange(addr, &request).await;
            assert!(
                response.starts_with("HTTP/1.1 200 OK"),
                "{query}: {response}"
            );
        }
        let cond_text = wait_log_lines(&dir.path().join("cond.log"), 3).await;
        assert_eq!(cond_text.lines().count(), 3, "{cond_text:?}");
        let logged: Vec<&str> = cond_text
            .lines()
            .map(|line| line.split('|').nth(2).unwrap())
            .collect();
        assert_eq!(logged, ["1", "yes", "00"], "{cond_text:?}");
        let a_text = wait_log_lines(&dir.path().join("a.log"), 2).await;
        assert_eq!(a_text.lines().count(), 2, "{a_text:?}");
        assert!(a_text
            .lines()
            .all(|line| line.split('|').nth(3) == Some("1")));
        let b_text = wait_log_lines(&dir.path().join("b.log"), 2).await;
        assert_eq!(b_text.lines().count(), 2, "{b_text:?}");
        assert!(b_text
            .lines()
            .all(|line| line.split('|').nth(4) == Some("1")));
        let status_text = wait_log_lines(&dir.path().join("status.log"), 8).await;
        assert_eq!(status_text.lines().count(), 8, "{status_text:?}");
        let all_text = wait_log_lines(&dir.path().join("all.log"), 8).await;
        assert_eq!(all_text.lines().count(), 8, "{all_text:?}");

        // gzip: уровни 1 и 9 с маленьким буфером (несколько gzip members),
        // gzip без buffer — неявный буфер 64k, поэтому до остановки пуст.
        for _ in 0..5 {
            let request = "GET /gzip/index.html HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
            let (response, _) = h1_exchange(addr, request).await;
            assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !std::fs::read(dir.path().join("g1.log")).unwrap().is_empty(),
            "buffer=128 должен был сброситься на 5-й строке"
        );
        assert!(
            std::fs::read(dir.path().join("gd.log")).unwrap().is_empty(),
            "gzip без buffer держит 64k в памяти до остановки"
        );

        // Два access_log на один путь и формат пишут две строки.
        let request = "GET /dup/index.html HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
        let (response, _) = h1_exchange(addr, request).await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        let dup_text = wait_log_lines(&dir.path().join("dup.log"), 2).await;
        assert_eq!(dup_text.lines().count(), 2, "{dup_text:?}");
        let lines: Vec<&str> = dup_text.lines().collect();
        assert_eq!(lines[0], lines[1]);
        assert!(lines[0].starts_with("200|/dup/index.html|"), "{dup_text:?}");

        shutdown.cancel();
        serve.await.unwrap();
        for path in [
            &dir.path().join("g1.log"),
            &dir.path().join("g9.log"),
            &dir.path().join("gd.log"),
        ] {
            let text = read_multi_gzip_log(path);
            assert_eq!(text.lines().count(), 5, "{}: {text:?}", path.display());
            assert!(
                text.lines()
                    .all(|line| line.starts_with("200|/gzip/index.html|")),
                "{}: {text:?}",
                path.display()
            );
        }
        // Условия независимы для каждого sink и не меняются после остановки.
        assert_eq!(
            std::fs::read_to_string(dir.path().join("cond.log"))
                .unwrap()
                .lines()
                .count(),
            3
        );
        assert_eq!(
            std::fs::read_to_string(dir.path().join("all.log"))
                .unwrap()
                .lines()
                .count(),
            8
        );
    }

    #[tokio::test]
    async fn nginx_access_log_buffered_concurrent_lines_stay_whole() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("index.html"), b"concurrent").unwrap();
        let root_text = root.display().to_string().replace('\\', "/");
        let log_text = dir
            .path()
            .join("concurrent.log")
            .display()
            .to_string()
            .replace('\\', "/");
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    log_format cc '$request_id|$status|$uri|$arg_n';
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        access_log "{log_text}" cc buffer=256;
                        location / {{ }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });

        let mut tasks = tokio::task::JoinSet::new();
        for index in 0..24u32 {
            let request = format!(
                "GET /index.html?n={index} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"
            );
            tasks.spawn(async move { h1_exchange(addr, &request).await });
        }
        let mut completed = 0;
        while let Some(result) = tasks.join_next().await {
            let (response, _) = result.unwrap();
            assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
            completed += 1;
        }
        assert_eq!(completed, 24);

        shutdown.cancel();
        serve.await.unwrap();
        let text = std::fs::read_to_string(dir.path().join("concurrent.log")).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 24, "{text:?}");
        let mut seen = std::collections::BTreeSet::new();
        for line in lines {
            let fields: Vec<&str> = line.split('|').collect();
            assert_eq!(fields.len(), 4, "склеенная строка: {line:?}");
            assert_eq!(fields[0].len(), 16, "{line:?}");
            assert!(fields[0].bytes().all(|byte| byte.is_ascii_hexdigit()));
            assert_eq!(fields[1], "200", "{line:?}");
            assert_eq!(fields[2], "/index.html", "{line:?}");
            let n: u32 = fields[3].parse().unwrap();
            assert!(n < 24, "{line:?}");
            assert!(seen.insert(n), "дубль строки {line:?}");
        }
        assert_eq!(seen.len(), 24);
    }

    #[tokio::test]
    async fn nginx_access_log_buffer_flushes_when_last_sink_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let log_text = dir
            .path()
            .join("drop.log")
            .display()
            .to_string()
            .replace('\\', "/");
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{}}
                http {{
                    log_format line '$status|$uri';
                    server {{
                        listen 127.0.0.1:9;
                        root t;
                        access_log "{log_text}" line buffer=1k;
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let sink = Arc::clone(&config.sites[0].reply.access_logs[0]);
        let snapshot = unit_log_snapshot(HeaderMap::new());
        let access = vars::AccessValues {
            status: 200,
            request_time: Duration::from_millis(1),
            body_bytes_sent: 2,
            bytes_sent: 3,
            sent_headers: HeaderMap::new(),
        };
        sink.write(&snapshot, &access);
        assert!(
            std::fs::read(dir.path().join("drop.log"))
                .unwrap()
                .is_empty(),
            "буфер ещё в памяти"
        );
        drop(sink);
        assert!(
            std::fs::read(dir.path().join("drop.log"))
                .unwrap()
                .is_empty(),
            "config ещё владеет sink"
        );
        drop(config);
        let text = std::fs::read_to_string(dir.path().join("drop.log")).unwrap();
        assert_eq!(text.trim_end(), "200|/stream", "{text:?}");
    }

    fn gzip_fixture(data: &[u8]) -> Vec<u8> {
        use std::io::Write as _;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    async fn h1_parsed(addr: SocketAddr, request: &str) -> (StatusCode, HeaderMap, Vec<u8>) {
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client.write_all(request.as_bytes()).await.unwrap();
        let raw = tokio::time::timeout(Duration::from_secs(3), read_response(&mut client))
            .await
            .unwrap()
            .unwrap();
        split_http1_response(&raw)
    }

    fn header_values(headers: &HeaderMap, name: header::HeaderName) -> Vec<String> {
        headers
            .get_all(name)
            .iter()
            .map(|value| value.to_str().unwrap().to_string())
            .collect()
    }

    /// Полный путь конфиг → сервер → HTTP/1.1 и HTTP/2: `expires`, `add_header`,
    /// `gunzip` и `gzip_static always` на потоковом большом файле.
    #[tokio::test]
    async fn expires_and_gunzip_work_over_http1_and_http2() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(root.join("off")).unwrap();
        let plain = stream_pattern(128 * 1024 + 17);
        let compressed = gzip_fixture(&plain);
        for base in [&root, &root.join("off")] {
            std::fs::write(base.join("blob.bin"), &plain).unwrap();
            std::fs::write(base.join("blob.bin.gz"), &compressed).unwrap();
        }
        let root_text = root.display().to_string().replace('\\', "/");
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    client_max_body_size 1m;
                    gzip_static always;
                    gunzip on;
                    expires max;
                    add_header Cache-Control private;
                    server {{
                        listen 127.0.0.1:0 http2;
                        root "{root_text}";
                        location / {{ }}
                        location /off/ {{ gunzip off; expires off; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });

        // Нет Accept-Encoding: клиент не gzip-ok, статический .gz разжимается.
        let (status, headers, body) = h1_parsed(
            addr,
            "GET /blob.bin HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            headers.get(header::CONTENT_ENCODING).is_none(),
            "{headers:?}"
        );
        assert_eq!(
            headers
                .get(header::CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok()),
            Some(plain.len().to_string().as_str())
        );
        assert_eq!(
            headers
                .get(header::EXPIRES)
                .and_then(|value| value.to_str().ok()),
            Some("Thu, 31 Dec 2037 23:55:55 GMT")
        );
        assert_eq!(
            header_values(&headers, header::CACHE_CONTROL),
            vec!["max-age=315360000".to_string(), "private".to_string()]
        );
        assert_eq!(body, plain);

        // Accept-Encoding: gzip и не-проксированный ответ — gunzip не вмешивается.
        let (status, headers, body) = h1_parsed(
            addr,
            "GET /blob.bin HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers
                .get(header::CONTENT_ENCODING)
                .and_then(|value| value.to_str().ok()),
            Some("gzip")
        );
        assert_eq!(
            headers
                .get(header::CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok()),
            Some(compressed.len().to_string().as_str())
        );
        assert_eq!(body, compressed);

        // off: gzip_static always отдаёт .gz, но gunzip/expires выключены локально.
        let (status, headers, body) = h1_parsed(
            addr,
            "GET /off/blob.bin HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers
                .get(header::CONTENT_ENCODING)
                .and_then(|value| value.to_str().ok()),
            Some("gzip")
        );
        assert!(headers.get(header::EXPIRES).is_none());
        assert_eq!(body, compressed);

        // HEAD: те же заголовки без тела; CE/CL сняты, Expires остался.
        let (status, headers, body) = h1_parsed(
            addr,
            "HEAD /blob.bin HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            headers.get(header::CONTENT_ENCODING).is_none(),
            "{headers:?}"
        );
        assert!(headers.get(header::CONTENT_LENGTH).is_none(), "{headers:?}");
        assert_eq!(
            headers
                .get(header::EXPIRES)
                .and_then(|value| value.to_str().ok()),
            Some("Thu, 31 Dec 2037 23:55:55 GMT")
        );
        assert!(body.is_empty());

        // 404 не входит в safe_status для expires/add_header.
        let (status, headers, _) = h1_parsed(
            addr,
            "GET /missing HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(headers.get(header::EXPIRES).is_none());
        assert!(headers.get(header::CACHE_CONTROL).is_none());

        // HTTP/2: то же соединение, потоковый .gz буферизуется и декодируется.
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut client, conn) = h2::client::handshake(tcp).await.unwrap();
        tokio::spawn(conn);
        let request = Request::builder()
            .method(Method::GET)
            .uri("/blob.bin")
            .body(())
            .unwrap();
        let (response, _send) = client.send_request(request, true).unwrap();
        let response = tokio::time::timeout(Duration::from_secs(3), response)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().get(header::CONTENT_ENCODING).is_none());
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok()),
            Some(plain.len().to_string().as_str())
        );
        assert_eq!(
            response
                .headers()
                .get(header::EXPIRES)
                .and_then(|value| value.to_str().ok()),
            Some("Thu, 31 Dec 2037 23:55:55 GMT")
        );
        let mut body = response.into_body();
        let mut received = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            received.extend_from_slice(&chunk);
            let _ = body.flow_control().release_capacity(chunk.len());
        }
        assert_eq!(received, plain);
        drop(client);

        shutdown.cancel();
        serve.await.unwrap();
    }

    /// Реальный chunked-ответ upstream через proxy_pass: gunzip собирает тело
    /// из потока, декодирует и меняет Content-Length/ETag; gzip_proxied any
    /// делает клиента gzip-ok и оставляет upstream-сжатие как есть.
    #[tokio::test]
    async fn gunzip_decodes_chunked_proxy_response_over_http1() {
        let plain = b"proxied gzip payload; ".repeat(120);
        let compressed = gzip_fixture(&plain);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = listener.local_addr().unwrap();
        let payload = compressed.clone();
        let upstream_task = tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let mut buf = [0u8; 4096];
                let _ = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut buf)).await;
                let mut wire = Vec::new();
                wire.extend_from_slice(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nETag: \"up\"\r\nAccept-Ranges: bytes\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                );
                for chunk in payload.chunks(7) {
                    wire.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
                    wire.extend_from_slice(chunk);
                    wire.extend_from_slice(b"\r\n");
                }
                wire.extend_from_slice(b"0\r\n\r\n");
                let _ = socket.write_all(&wire).await;
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    client_max_body_size 1m;
                    proxy_connect_timeout 2s;
                    proxy_read_timeout 2s;
                    proxy_send_timeout 2s;
                    server {{
                        listen 127.0.0.1:0;
                        location /p/ {{ proxy_pass http://{upstream}; gunzip on; }}
                        location /gzipok/ {{ proxy_pass http://{upstream}; gunzip on; gzip_proxied any; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });

        for (request, decoded) in [
            (
                "GET /p/x HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
                true,
            ),
            (
                "GET /p/x HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
                true,
            ),
            (
                "GET /gzipok/x HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
                false,
            ),
        ] {
            let (status, headers, body) = h1_parsed(addr, request).await;
            assert_eq!(status, StatusCode::OK, "{request}");
            assert_eq!(
                headers
                    .get(header::ETAG)
                    .and_then(|value| value.to_str().ok()),
                Some(if decoded { "W/\"up\"" } else { "\"up\"" }),
                "{request}"
            );
            if decoded {
                assert!(headers.get(header::CONTENT_ENCODING).is_none(), "{headers:?}");
                assert!(headers.get(header::ACCEPT_RANGES).is_none(), "{headers:?}");
                assert_eq!(
                    headers
                        .get(header::CONTENT_LENGTH)
                        .and_then(|value| value.to_str().ok()),
                    Some(plain.len().to_string().as_str()),
                    "{request}"
                );
                assert_eq!(body, plain, "{request}");
            } else {
                assert_eq!(
                    headers
                        .get(header::CONTENT_ENCODING)
                        .and_then(|value| value.to_str().ok()),
                    Some("gzip"),
                    "{request}"
                );
                assert_eq!(body, compressed, "{request}");
            }
        }
        upstream_task.await.unwrap();
        shutdown.cancel();
        serve.await.unwrap();
    }

    fn h1_request(method: &str, target: &str, headers: &str) -> String {
        format!("{method} {target} HTTP/1.1\r\nHost: t\r\n{headers}Connection: close\r\n\r\n")
    }

    async fn h2_call(addr: SocketAddr, method: Method, uri: &str) -> (StatusCode, Vec<u8>) {
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut client, conn) = h2::client::handshake(tcp).await.unwrap();
        tokio::spawn(conn);
        let request = Request::builder().method(method).uri(uri).body(()).unwrap();
        let (response, _send) = client.send_request(request, true).unwrap();
        let response = tokio::time::timeout(Duration::from_secs(3), response)
            .await
            .unwrap()
            .unwrap();
        let status = response.status();
        let mut body = response.into_body();
        let mut received = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            received.extend_from_slice(&chunk);
            let _ = body.flow_control().release_capacity(chunk.len());
        }
        (status, received)
    }

    #[tokio::test]
    async fn limit_except_enforces_methods_and_merges_outer_access_h1_h2() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        for name in [
            "getonly",
            "postonly",
            "outerdeny",
            "below",
            "headonly",
            "basicloc",
            "outerauth",
            "offauth",
        ] {
            std::fs::write(root.join(name), b"ok").unwrap();
        }
        let users = dir.path().join("users.htpasswd");
        std::fs::write(&users, "alice:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n").unwrap();
        let root_text = root.display().to_string().replace('\\', "/");
        let users_text = users.display().to_string().replace('\\', "/");
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0 http2;
                        root "{root_text}";
                        location /getonly {{ limit_except GET {{ deny all; }} }}
                        location /postonly {{ limit_except POST {{ deny all; }} }}
                        location /outerdeny {{
                            deny all;
                            limit_except GET {{ allow all; }}
                        }}
                        location /below {{
                            allow all;
                            limit_except GET {{ deny all; }}
                        }}
                        location /headonly {{ limit_except HEAD {{ deny all; }} }}
                        location /basicloc {{
                            limit_except GET {{
                                auth_basic "inner realm";
                                auth_basic_user_file "{users_text}";
                            }}
                        }}
                        location /outerauth {{
                            auth_basic "outer realm";
                            auth_basic_user_file "{users_text}";
                            limit_except GET {{ }}
                        }}
                        location /offauth {{
                            auth_basic "outer realm";
                            auth_basic_user_file "{users_text}";
                            limit_except GET {{ auth_basic off; }}
                        }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });

        // --- HTTP/1.1
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/getonly", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"ok");
        let (status, _, body) = h1_parsed(addr, &h1_request("HEAD", "/getonly", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.is_empty());
        for method in ["POST", "OPTIONS", "PUT", "DELETE", "PATCH"] {
            let (status, _, _) = h1_parsed(addr, &h1_request(method, "/getonly", "")).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{method} /getonly");
        }
        // Регистр имени метода не превращает его в GET, query и
        // percent-кодирование путь не меняют.
        let (status, _, _) = h1_parsed(addr, &h1_request("get", "/getonly", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "get /getonly");
        let (status, _, _) = h1_parsed(addr, &h1_request("POST", "/getonly?method=GET", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _, body) =
            h1_parsed(addr, &h1_request("GET", "/getonly?method=POST", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"ok");
        let (status, _, _) = h1_parsed(addr, &h1_request("POST", "/%67etonly", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "percent-encoded path");

        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/postonly", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _, _) = h1_parsed(addr, &h1_request("OPTIONS", "/postonly", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _, _) = h1_parsed(addr, &h1_request("POST", "/postonly", "")).await;
        assert_eq!(
            status,
            StatusCode::METHOD_NOT_ALLOWED,
            "POST перечислен и проходит access"
        );

        // Внешний allow/deny действует на перечисленные методы, вложенный — на
        // остальные; собственные правила блока заменяют внешние целиком.
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/below", "")).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _, _) = h1_parsed(addr, &h1_request("POST", "/below", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/outerdeny", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _, _) = h1_parsed(addr, &h1_request("POST", "/outerdeny", "")).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);

        // HEAD без GET ничего не освобождает.
        for method in ["GET", "HEAD", "POST"] {
            let (status, _, _) = h1_parsed(addr, &h1_request(method, "/headonly", "")).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{method} /headonly");
        }

        let auth = "Authorization: Basic YWxpY2U6cGFzc3dvcmQ=\r\n";
        let wrong = "Authorization: Basic YWxpY2U6d3Jvbmc=\r\n";
        // Basic из limit_except: GET/HEAD перечислены и проходят без него.
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/basicloc", "")).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _, _) = h1_parsed(addr, &h1_request("HEAD", "/basicloc", "")).await;
        assert_eq!(status, StatusCode::OK);
        let (status, headers, _) = h1_parsed(addr, &h1_request("POST", "/basicloc", "")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            headers
                .get(header::WWW_AUTHENTICATE)
                .and_then(|value| value.to_str().ok()),
            Some("Basic realm=\"inner realm\"")
        );
        let (status, _, _) = h1_parsed(addr, &h1_request("POST", "/basicloc", auth)).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        let (status, _, _) = h1_parsed(addr, &h1_request("POST", "/basicloc", wrong)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _, _) = h1_parsed(addr, &h1_request("OPTIONS", "/basicloc", auth)).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);

        // Внешний auth_basic наследуется вложенным блоком, даже пустым.
        let (status, headers, _) = h1_parsed(addr, &h1_request("GET", "/outerauth", "")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            headers
                .get(header::WWW_AUTHENTICATE)
                .and_then(|value| value.to_str().ok()),
            Some("Basic realm=\"outer realm\"")
        );
        let (status, _, _) = h1_parsed(addr, &h1_request("POST", "/outerauth", "")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/outerauth", auth)).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _, _) = h1_parsed(addr, &h1_request("POST", "/outerauth", auth)).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);

        // auth_basic off во вложенном блоке отключает Basic только для
        // не-перечисленных методов, внешний конфиг для GET/HEAD остаётся.
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/offauth", "")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _, _) = h1_parsed(addr, &h1_request("HEAD", "/offauth", "")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _, _) = h1_parsed(addr, &h1_request("POST", "/offauth", "")).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);

        // --- HTTP/2 с тем же конфигом (listen ... http2)
        let (status, _) = h2_call(addr, Method::GET, "/getonly").await;
        assert_eq!(status, StatusCode::OK, "h2 GET /getonly");
        let (status, _) = h2_call(addr, Method::POST, "/getonly").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "h2 POST /getonly");
        let (status, _) = h2_call(addr, Method::GET, "/outerdeny").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "h2 GET /outerdeny");
        let (status, _) = h2_call(addr, Method::POST, "/outerdeny").await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "h2 POST /outerdeny");

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn internal_location_hides_external_requests_and_allows_internal_redirects_h1_h2() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        for (name, body) in [
            ("public", "public-body"),
            ("private", "secret-body"),
            ("guarded", "guarded-body"),
            ("auth-internal", "auth-internal-body"),
            ("locked", "locked-body"),
            ("private-limit", "limit-internal-body"),
        ] {
            std::fs::write(root.join(name), body).unwrap();
        }
        let root_text = root.display().to_string().replace('\\', "/");
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0 http2;
                        root "{root_text}";
                        rewrite ^/server-go$ /private last;
                        rewrite ^/server-go-break$ /private break;
                        location /public {{ }}
                        location /private {{ internal; }}
                        location /hop {{ internal; rewrite ^ /private last; }}
                        location /go {{ rewrite ^ /private last; }}
                        location /go-chain {{ rewrite ^ /hop last; }}
                        location /go-post {{ rewrite ^ /private last; }}
                        location /locked {{ internal; deny all; }}
                        location /go-locked {{ rewrite ^ /locked last; }}
                        location /private-limit {{
                            internal;
                            limit_except GET {{ deny all; }}
                        }}
                        location /go-limit {{ rewrite ^ /private-limit last; }}
                        location /guarded {{ auth_request /auth-internal; }}
                        location /auth-internal {{ internal; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });

        // --- HTTP/1.1: внешний запрос в internal-location — 404 при любом методе.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/public", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"public-body");
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/private", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_ne!(body, b"secret-body");
        for method in ["GET", "HEAD", "POST", "OPTIONS", "PUT", "FOO"] {
            let (status, _, body) = h1_parsed(addr, &h1_request(method, "/private", "")).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method} /private");
            assert_ne!(body, b"secret-body", "{method} /private");
        }
        // query, percent-кодирование пути и заголовки не делают запрос внутренним.
        for target in [
            "/private?x=1",
            "/%70rivate",
            "/privat%65",
            "/private%2fsecret",
        ] {
            let (status, _, _) = h1_parsed(addr, &h1_request("GET", target, "")).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{target}");
        }
        let spoof = "X-Accel-Redirect: /private\r\nX-Internal-Request: 1\r\nX-Rewrite-URL: /private\r\nX-Original-URL: /private\r\nX-Forwarded-Uri: /go\r\n";
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/private", spoof)).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_ne!(body, b"secret-body");

        // rewrite ... last — внутренний redirect: internal-location доступен.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/go", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"secret-body");
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/go-chain", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"secret-body");
        // rewrite на уровне server тоже помечает запрос внутренним, как
        // ngx_http_script_regex_end_code (и last, и break).
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/server-go", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"secret-body");
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/server-go-break", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"secret-body");
        let (status, _, _) = h1_parsed(addr, &h1_request("POST", "/go-post", "")).await;
        assert_eq!(
            status,
            StatusCode::METHOD_NOT_ALLOWED,
            "internal-location доступен POST после redirect"
        );

        // Access-фаза после redirect всё ещё работает, а internal проверяется до неё.
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/locked", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/go-locked", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // limit_except применяется и после внутреннего redirect.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/go-limit", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"limit-internal-body");
        let (status, _, _) = h1_parsed(addr, &h1_request("POST", "/go-limit", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/private-limit", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // auth_request — внутренний подзапрос: его цель с internal; внешний
        // клиент по тому же URI всё равно получает 404.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/guarded", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"guarded-body");
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/auth-internal", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // --- HTTP/2
        let (status, body) = h2_call(addr, Method::GET, "/public").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"public-body");
        let (status, body) = h2_call(addr, Method::GET, "/private").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_ne!(body, b"secret-body");
        let (status, body) = h2_call(addr, Method::GET, "/go").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"secret-body");
        let (status, _) = h2_call(addr, Method::GET, "/go-limit").await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = h2_call(addr, Method::POST, "/go-limit").await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        shutdown.cancel();
        serve.await.unwrap();
    }

    async fn h3_call(config: &Config, method: Method, uri: &str) -> (StatusCode, Vec<u8>) {
        use http_body_util::BodyExt as _;
        let live = extra::Live::new();
        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let request = Request::builder().method(method).uri(uri).body(()).unwrap();
        let (response, _fields) = answer_h3_inner(
            request,
            Bytes::new(),
            7,
            peer,
            local,
            config,
            &config.sites,
            &live,
        )
        .await;
        let status = response.status();
        let body = response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        (status, body)
    }

    #[tokio::test]
    async fn internal_and_limit_except_apply_to_http3_answer_path() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("private"), b"secret-body").unwrap();
        std::fs::write(root.join("getonly"), b"ok").unwrap();
        let root_text = root.display().to_string().replace('\\', "/");
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        location /getonly {{ limit_except GET {{ deny all; }} }}
                        location /private {{ internal; }}
                        location /go {{ rewrite ^ /private last; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();

        let (status, body) = h3_call(&config, Method::GET, "/private").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_ne!(body, b"secret-body");
        let (status, _) = h3_call(&config, Method::POST, "/private").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, body) = h3_call(&config, Method::GET, "/go").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"secret-body");
        let (status, body) = h3_call(&config, Method::GET, "/getonly").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"ok");
        let (status, _) = h3_call(&config, Method::POST, "/getonly").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    /// Мини-бэкенд для auth-подзапроса: выбирает ответ по X-Want клиента и
    /// всегда закрывает соединение, поэтому каждый вызов считается отдельно.
    async fn auth_set_backend(hits: Arc<AtomicU32>) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let hits = Arc::clone(&hits);
                tokio::spawn(async move {
                    let mut seen = Vec::new();
                    let mut chunk = [0u8; 2048];
                    let end = loop {
                        let Ok(n) = socket.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        seen.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos;
                        }
                        if seen.len() > 64 * 1024 {
                            return;
                        }
                    };
                    let head = String::from_utf8_lossy(&seen[..end]).to_ascii_lowercase();
                    hits.fetch_add(1, Ordering::Relaxed);
                    let reply = if head.contains("\r\nx-want: 401") {
                        "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\nWWW-Authenticate: Bearer realm=\"auth-set\", error=\"invalid_token\"\r\nX-User: denied-user-canary\r\nX-Reason: expired-token-canary\r\n\r\n"
                    } else if head.contains("\r\nx-want: 403") {
                        "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\nX-User: forbidden-user-canary\r\nX-Reason: forbidden-reason-canary\r\n\r\n"
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\nX-User: alice-from-auth\r\nX-Role: editor-from-auth\r\nSet-Cookie: authsession=canary-cookie-token; HttpOnly\r\n\r\n"
                    };
                    let _ = socket.write_all(reply.as_bytes()).await;
                });
            }
        });
        (addr, task)
    }

    #[tokio::test]
    async fn auth_request_set_captures_2xx_and_401_403_into_headers_and_access_log() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("index.html"), b"allowed-body").unwrap();
        let root_text = root.display().to_string().replace('\\', "/");
        let log = dir.path().join("auth-set.log");
        let log_text = log.display().to_string().replace('\\', "/");
        let hits = Arc::new(AtomicU32::new(0));
        let (backend, backend_task) = auth_set_backend(Arc::clone(&hits)).await;
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    proxy_connect_timeout 1s;
                    proxy_read_timeout 1s;
                    proxy_send_timeout 1s;
                    log_format authset '$auth_user|$auth_status|$auth_cookie|$auth_role|$auth_chain|$auth_reason|$auth_bounce';
                    server {{
                        listen 127.0.0.1:0 http2;
                        root "{root_text}";
                        if ($arg_early_server = 1) {{ return 200 "server[$auth_user]"; }}
                        location / {{
                            set $auth_user "rewrite-before-auth";
                            auth_request /auth;
                            auth_request_set $auth_user $upstream_http_x_user;
                            auth_request_set $auth_status $upstream_status;
                            auth_request_set $auth_cookie $upstream_http_set_cookie;
                            auth_request_set $auth_role $upstream_http_x_role;
                            auth_request_set $auth_chain "$auth_user:$auth_role:$auth_status";
                            auth_request_set $auth_reason $upstream_http_x_reason;
                            auth_request_set $auth_bounce "$auth_user";
                            auth_request_set $auth_bounce "$auth_bounce+second";
                            add_header X-Auth-User $auth_user always;
                            add_header X-Auth-Status $auth_status always;
                            add_header X-Auth-Reason $auth_reason always;
                            add_header X-Auth-Chain $auth_chain always;
                            add_header X-Auth-Bounce $auth_bounce always;
                            access_log "{log_text}" authset;
                        }}
                        location = /auth {{
                            internal;
                            proxy_pass http://{backend};
                        }}
                        location = /early {{
                            auth_request /auth;
                            auth_request_set $early_user $upstream_http_x_user;
                            add_header X-Early $early_user always;
                            return 200 "[$early_user]";
                        }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });

        let (status, headers, body) =
            h1_parsed(addr, &h1_request("GET", "/", "X-Want: 200\r\n")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"allowed-body");
        assert_eq!(
            headers.get("x-auth-user").unwrap().to_str().unwrap(),
            "alice-from-auth"
        );
        assert_eq!(
            headers.get("x-auth-status").unwrap().to_str().unwrap(),
            "200"
        );
        assert_eq!(
            headers.get("x-auth-chain").unwrap().to_str().unwrap(),
            "alice-from-auth:editor-from-auth:200"
        );
        assert_eq!(
            headers.get("x-auth-bounce").unwrap().to_str().unwrap(),
            "alice-from-auth+second"
        );
        assert!(headers
            .get("x-auth-reason")
            .map(|value| value.is_empty())
            .unwrap_or(true));
        assert!(headers.get(header::SET_COOKIE).is_none());
        // ROUTE-03: GET / — index-модуль делает внутренний redirect на
        // /index.html; access-фаза (включая auth_request) выполняется заново.
        assert_eq!(hits.load(Ordering::Relaxed), 2);

        let (status, headers, _) =
            h1_parsed(addr, &h1_request("GET", "/", "X-Want: 401\r\n")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            headers
                .get(header::WWW_AUTHENTICATE)
                .unwrap()
                .to_str()
                .unwrap(),
            "Bearer realm=\"auth-set\", error=\"invalid_token\""
        );
        assert_eq!(
            headers.get("x-auth-user").unwrap().to_str().unwrap(),
            "denied-user-canary"
        );
        assert_eq!(
            headers.get("x-auth-reason").unwrap().to_str().unwrap(),
            "expired-token-canary"
        );
        assert_eq!(
            headers.get("x-auth-status").unwrap().to_str().unwrap(),
            "401"
        );
        assert_eq!(
            headers.get("x-auth-chain").unwrap().to_str().unwrap(),
            "denied-user-canary::401"
        );
        // 401 останавливает запрос в access-фазе, до index-модуля.
        assert_eq!(hits.load(Ordering::Relaxed), 3);

        let (status, headers, _) =
            h1_parsed(addr, &h1_request("GET", "/", "X-Want: 403\r\n")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(headers.get(header::WWW_AUTHENTICATE).is_none());
        assert_eq!(
            headers.get("x-auth-user").unwrap().to_str().unwrap(),
            "forbidden-user-canary"
        );
        assert_eq!(
            headers.get("x-auth-reason").unwrap().to_str().unwrap(),
            "forbidden-reason-canary"
        );
        assert_eq!(
            headers.get("x-auth-status").unwrap().to_str().unwrap(),
            "403"
        );
        assert_eq!(hits.load(Ordering::Relaxed), 4);

        // Один и тот же снимок значений доступен лог-фазе, включая 401/403.
        let logged = std::fs::read_to_string(&log).unwrap();
        let lines: Vec<&str> = logged.lines().collect();
        assert_eq!(lines.len(), 3, "{logged}");
        assert_eq!(
            lines[0],
            "alice-from-auth|200|authsession=canary-cookie-token; HttpOnly|editor-from-auth|alice-from-auth:editor-from-auth:200|-|alice-from-auth+second"
        );
        assert_eq!(
            lines[1],
            "denied-user-canary|401|-|-|denied-user-canary::401|expired-token-canary|denied-user-canary+second"
        );
        assert_eq!(
            lines[2],
            "forbidden-user-canary|403|-|-|forbidden-user-canary::403|forbidden-reason-canary|forbidden-user-canary+second"
        );

        // return/rewrite идут до access/auth: значение ещё не присвоено, а сам
        // auth-подзапрос для этого location не отправляется.
        let (status, headers, body) = h1_parsed(addr, &h1_request("GET", "/early", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"[]");
        assert!(headers
            .get("x-early")
            .map(|value| value.is_empty())
            .unwrap_or(true));
        assert_eq!(hits.load(Ordering::Relaxed), 4);

        // return из server rewrite (через if) тоже до access/auth.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/?early_server=1", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"server[]");
        assert_eq!(hits.load(Ordering::Relaxed), 4);

        // Тот же auth_request_set на HTTP/2.
        let (status, body) = h2_call(addr, Method::GET, "/").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"allowed-body");
        assert_eq!(hits.load(Ordering::Relaxed), 6);

        shutdown.cancel();
        serve.await.unwrap();
        backend_task.abort();
    }

    fn slash_text(path: &std::path::Path) -> String {
        path.display().to_string().replace('\\', "/")
    }

    async fn bind_conf_server(
        config: crate::config::Config,
    ) -> (
        SocketAddr,
        tokio_util::sync::CancellationToken,
        tokio::task::JoinHandle<()>,
    ) {
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = tokio_util::sync::CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });
        (addr, shutdown, serve)
    }

    #[tokio::test]
    async fn route01_if_operators_truthiness_file_tests_and_captures_h1_h2() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        for sub in ["ft", "fx", "fn", "fe", "fp", "al"] {
            std::fs::create_dir_all(root.join(sub)).unwrap();
        }
        let alias = dir.path().join("aliased");
        std::fs::create_dir_all(alias.join("data.txt").parent().unwrap()).unwrap();
        std::fs::write(root.join("ft").join("file.txt"), b"file").unwrap();
        std::fs::create_dir_all(root.join("ft").join("sub")).unwrap();
        std::fs::write(root.join("fx").join("plain.txt"), b"plain").unwrap();
        let exec_name = if cfg!(windows) { "tool.exe" } else { "tool.sh" };
        let exec_path = root.join("fx").join(exec_name);
        std::fs::write(&exec_path, b"#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&exec_path).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&exec_path, perms).unwrap();
        }
        std::fs::write(root.join("fn").join("file"), b"x").unwrap();
        std::fs::create_dir_all(root.join("fe").join("dir")).unwrap();
        std::fs::write(root.join("fe").join("file"), b"x").unwrap();
        std::fs::write(root.join("fp").join("file.txt"), b"x").unwrap();
        std::fs::write(root.join("al").join("data.txt"), b"x").unwrap();
        std::fs::write(alias.join("data.txt"), b"x").unwrap();
        let literal = root.join("literal file.txt");
        std::fs::write(&literal, b"x").unwrap();

        let root_text = slash_text(&root);
        let alias_text = slash_text(&alias);
        let literal_text = slash_text(&literal);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0 http2;
                        root "{root_text}";
                        location = /truthy {{
                            if ($arg_x) {{ return 200 "truthy:$arg_x"; }}
                            return 200 falsy;
                        }}
                        location = /eq {{
                            if ($arg_a = $arg_b) {{ return 200 equal; }}
                            if ($arg_a != $arg_b) {{ return 200 different; }}
                            return 200 none;
                        }}
                        location = /re {{
                            if ($arg_s ~ "^/Foo/(.*)$") {{ return 200 "cs:$1"; }}
                            if ($arg_s ~* "^/foo/(.*)$") {{ return 200 "ci:$1"; }}
                            return 200 no;
                        }}
                        location = /negative {{
                            if ($arg_s !~* "^abc") {{ return 200 "not-ci"; }}
                            if ($arg_s !~ "^ABC") {{ return 200 "not-cs"; }}
                            return 200 matched;
                        }}
                        location = /cap {{
                            if ($arg_s ~ "^([a-z]+)-([0-9]+)$") {{
                                set $a $1;
                                set $b $2;
                                return 200 "$a|$b|$1";
                            }}
                            return 200 nobody;
                        }}
                        location = /capneg {{
                            if ($arg_s ~ "^(x)$") {{ set $dummy $1; }}
                            if ($arg_s !~ "^(x)$") {{ return 200 "[$1]"; }}
                            return 200 matched;
                        }}
                        location /ft/ {{
                            if (-f $request_filename) {{ return 200 "file"; }}
                            if (-d $request_filename) {{ return 200 "dir"; }}
                            if (-e $request_filename) {{ return 200 "exists"; }}
                            return 200 none;
                        }}
                        location /fx/ {{
                            if (-x $request_filename) {{ return 200 exec; }}
                            if (!-x $request_filename) {{ return 200 noexec; }}
                            return 200 weird;
                        }}
                        location /fn/ {{
                            if (!-f $request_filename) {{ return 200 notfile; }}
                            return 200 isfile;
                        }}
                        location /fe/ {{
                            if (-d $request_filename) {{ return 200 dir; }}
                            if (-e $request_filename) {{ return 200 exists; }}
                            return 200 none;
                        }}
                        location /fp/ {{
                            set $probe "$document_root/fp/file.txt";
                            if (-f $probe) {{ return 200 templated; }}
                            return 200 no;
                        }}
                        location = /literal {{
                            if (-f "{literal_text}") {{ return 200 literal-yes; }}
                            return 200 literal-no;
                        }}
                        location /al/ {{
                            alias "{alias_text}/";
                            if (-f $request_filename) {{ return 200 "alias-file"; }}
                            if (!-f $request_filename) {{ return 200 "alias-no"; }}
                            return 200 alias-other;
                        }}
                        location / {{
                            if (-e $request_filename) {{ return 200 "root-exists"; }}
                            return 200 "root-missing";
                        }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        let get = |target: &'static str| h1_request("GET", target, "");
        let (status, _, body) = h1_parsed(addr, &get("/truthy?x=1")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"truthy:1");
        for target in ["/truthy", "/truthy?x=0", "/truthy?x="] {
            let (status, _, body) = h1_parsed(addr, &h1_request("GET", target, "")).await;
            assert_eq!(status, StatusCode::OK, "{target}");
            assert_eq!(body, b"falsy", "{target}");
        }
        let (_, _, body) = h1_parsed(addr, &get("/eq?a=one&b=one")).await;
        assert_eq!(body, b"equal");
        let (_, _, body) = h1_parsed(addr, &get("/eq?a=one&b=two")).await;
        assert_eq!(body, b"different");
        let (_, _, body) = h1_parsed(addr, &get("/eq?a=one")).await;
        assert_eq!(body, b"different");
        let (_, _, body) = h1_parsed(addr, &get("/re?s=/Foo/abc")).await;
        assert_eq!(body, b"cs:abc");
        let (_, _, body) = h1_parsed(addr, &get("/re?s=/foo/abc")).await;
        assert_eq!(body, b"ci:abc");
        let (_, _, body) = h1_parsed(addr, &get("/re?s=/bar/abc")).await;
        assert_eq!(body, b"no");
        let (_, _, body) = h1_parsed(addr, &get("/negative?s=ABC")).await;
        assert_eq!(body, b"matched");
        let (_, _, body) = h1_parsed(addr, &get("/negative?s=abc")).await;
        assert_eq!(body, b"not-cs");
        let (_, _, body) = h1_parsed(addr, &get("/negative?s=xyz")).await;
        assert_eq!(body, b"not-ci");
        let (_, _, body) = h1_parsed(addr, &get("/cap?s=abc-42")).await;
        assert_eq!(body, b"abc|42|abc");
        let (_, _, body) = h1_parsed(addr, &get("/capneg?s=y")).await;
        assert_eq!(body, b"[]");

        let (_, _, body) = h1_parsed(addr, &get("/ft/file.txt")).await;
        assert_eq!(body, b"file");
        let (_, _, body) = h1_parsed(addr, &get("/ft/sub")).await;
        assert_eq!(body, b"dir");
        let (_, _, body) = h1_parsed(addr, &get("/ft/missing")).await;
        assert_eq!(body, b"none");
        let (_, _, body) = h1_parsed(addr, &get("/fx/plain.txt")).await;
        assert_eq!(body, b"noexec");
        let exec_request = format!("/fx/{exec_name}");
        let (_, _, body) = h1_parsed(addr, &h1_request("GET", &exec_request, "")).await;
        assert_eq!(body, b"exec", "{exec_request}");
        let (_, _, body) = h1_parsed(addr, &get("/fn/file")).await;
        assert_eq!(body, b"isfile");
        let (_, _, body) = h1_parsed(addr, &get("/fn/missing")).await;
        assert_eq!(body, b"notfile");
        let (_, _, body) = h1_parsed(addr, &get("/fe/dir")).await;
        assert_eq!(body, b"dir");
        let (_, _, body) = h1_parsed(addr, &get("/fe/file")).await;
        assert_eq!(body, b"exists");
        let (_, _, body) = h1_parsed(addr, &get("/fe/missing")).await;
        assert_eq!(body, b"none");
        let (_, _, body) = h1_parsed(addr, &get("/fp/anything")).await;
        assert_eq!(body, b"templated");
        let (_, _, body) = h1_parsed(addr, &get("/literal")).await;
        assert_eq!(body, b"literal-yes");
        let (_, _, body) = h1_parsed(addr, &get("/al/data.txt")).await;
        assert_eq!(body, b"alias-file");
        let (_, _, body) = h1_parsed(addr, &get("/al/missing.txt")).await;
        assert_eq!(body, b"alias-no");
        let (_, _, body) = h1_parsed(addr, &get("/nope")).await;
        assert_eq!(body, b"root-missing");

        // HTTP/2 использует тот же rewrite/if runtime.
        let (status, body) = h2_call(addr, Method::GET, "/truthy?x=h2").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"truthy:h2");
        let (status, body) = h2_call(addr, Method::GET, "/ft/file.txt").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"file");

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn route02_rewrite_flags_query_redirects_and_if_interactions() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("plain.txt"), b"PLAIN").unwrap();
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    absolute_redirect off;
                    server {{
                        listen 127.0.0.1:0 http2;
                        root "{root_text}";
                        rewrite ^/srvlast$ /echo/server-last last;
                        rewrite ^/srvbreak$ /echo/server-break break;
                        rewrite ^/srvstop$ /echo/srv-stop last;
                        rewrite ^/srvstop$ /echo/second-server last;
                        rewrite ^/srvbreak$ /echo/second-break last;
                        location /echo {{
                            return 200 "$uri|$args|$request_uri|$is_args";
                        }}
                        location = /flag {{ return 200 "$flag"; }}
                        location = /r1 {{ rewrite ^/r1$ /echo last; }}
                        location = /r2 {{ rewrite ^/r2$ /echo?c=3 last; }}
                        location = /r3 {{ rewrite ^/r3$ /echo?c=3? last; }}
                        location = /r4 {{ rewrite ^/r4$ /echo? last; }}
                        location = /r5 {{ rewrite ^/r5$ /echo?c=3&d=4 last; }}
                        location /r6/ {{
                            rewrite ^/r6/([a-z]+)$ /echo/$1-$arg_x last;
                        }}
                        location = /only {{ rewrite ^/only$ /echo/only last; }}
                        location = /rno {{
                            rewrite ^/only$ /echo/bad last;
                            return 200 nomatch;
                        }}
                        location = /nomatch {{
                            rewrite ^/never$ /echo/bad last;
                            return 200 stayed;
                        }}
                        location = /brk {{
                            rewrite ^/brk$ /plain.txt break;
                            rewrite ^ /echo/notlast last;
                            add_header X-Final-Uri $uri always;
                        }}
                        location = /brkif {{
                            if ($arg_stop = 1) {{ break; }}
                            return 200 "after";
                        }}
                        location = /laststop {{
                            rewrite ^/laststop$ /echo/first last;
                            rewrite ^ /echo/second last;
                        }}
                        location = /red1 {{ rewrite ^/red1$ /target redirect; }}
                        location = /red2 {{ rewrite ^/red2$ /target?x=5 redirect; }}
                        location = /red3 {{ rewrite ^/red3$ /target?x=5? redirect; }}
                        location = /red4 {{ rewrite ^/red4$ /target? redirect; }}
                        location = /red5 {{ rewrite ^/red5$ /target permanent; }}
                        location = /red6 {{
                            rewrite ^/red6$ "https://example.test/p?q=1" redirect;
                        }}
                        location = /red7 {{ rewrite ^/red7$ http://example.test/auto; }}
                        location = /red8 {{ rewrite ^/red8$ $scheme://$host/auto2; }}
                        location = /red9 {{ rewrite ^/red9$ //example.test/proto redirect; }}
                        location = /ifrw {{
                            if ($arg_go = 1) {{ rewrite ^/ifrw$ /echo/ifgo last; }}
                            return 200 "no-if";
                        }}
                        location = /ifset {{
                            set $flag base;
                            if ($arg_go = 1) {{ set $flag changed; }}
                            return 200 "$flag";
                        }}
                        location = /ifsetlast {{
                            set $flag before;
                            if ($arg_go = 1) {{
                                set $flag after;
                                rewrite ^/ifsetlast$ /flag last;
                            }}
                            return 200 "$flag";
                        }}
                        location / {{ return 200 fallback; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;
        let ask_text = |target: &str| {
            let request = h1_request("GET", target, "");
            async move {
                let (status, headers, body) = h1_parsed(addr, &request).await;
                (status, headers, String::from_utf8(body).unwrap())
            }
        };

        let (status, _, body) = ask_text("/r1?a=1&b=2").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "/echo|a=1&b=2|/r1?a=1&b=2|?");
        let (_, _, body) = ask_text("/r1").await;
        assert_eq!(body, "/echo||/r1|");
        let (_, _, body) = ask_text("/r2?a=1").await;
        assert_eq!(body, "/echo|c=3&a=1|/r2?a=1|?");
        let (_, _, body) = ask_text("/r3?a=1").await;
        assert_eq!(body, "/echo|c=3|/r3?a=1|?");
        let (_, _, body) = ask_text("/r4?a=1").await;
        assert_eq!(body, "/echo||/r4?a=1|");
        let (_, _, body) = ask_text("/r5?a=1").await;
        assert_eq!(body, "/echo|c=3&d=4&a=1|/r5?a=1|?");
        let (_, _, body) = ask_text("/r6/foo?x=7&y=8").await;
        assert_eq!(body, "/echo/foo-7|x=7&y=8|/r6/foo?x=7&y=8|?");
        // regex видит только URI (не args), args не влияют на match
        let (_, _, body) = ask_text("/only?x=/other").await;
        assert_eq!(body, "/echo/only|x=/other|/only?x=/other|?");
        let (_, _, body) = ask_text("/rno?x=/only").await;
        assert_eq!(body, "nomatch");
        let (_, _, body) = ask_text("/nomatch").await;
        assert_eq!(body, "stayed");
        let (_, _, body) = ask_text("/laststop").await;
        assert_eq!(body, "/echo/first||/laststop|");

        // break: последующие rewrite не выполняются, location не меняется,
        // но URI и add_header видят новый путь.
        let (status, headers, body) = ask_text("/brk").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "PLAIN");
        assert_eq!(
            headers.get("x-final-uri").and_then(|v| v.to_str().ok()),
            Some("/plain.txt")
        );
        // break внутри if останавливает весь script location (дальше return не идёт)
        let (status, _, body) = ask_text("/brkif?stop=1").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_ne!(body, "after");
        let (_, _, body) = ask_text("/brkif").await;
        assert_eq!(body, "after");

        // server-level rewrite: last/break меняют URI до выбора location,
        // первый сработавший останавливает остальные server-rewrite.
        let (_, _, body) = ask_text("/srvlast").await;
        assert_eq!(body, "/echo/server-last||/srvlast|");
        let (_, _, body) = ask_text("/srvbreak").await;
        assert_eq!(body, "/echo/server-break||/srvbreak|");
        let (_, _, body) = ask_text("/srvstop").await;
        assert_eq!(body, "/echo/srv-stop||/srvstop|");

        // redirect 302/301, query-правила и абсолютные/схемо-относительные URL
        let redirect = |target: &str| {
            let request = h1_request("GET", target, "");
            async move {
                let (status, headers, _) = h1_parsed(addr, &request).await;
                (
                    status,
                    headers
                        .get(header::LOCATION)
                        .and_then(|value| value.to_str().ok())
                        .map(str::to_string),
                )
            }
        };
        assert_eq!(
            redirect("/red1?a=1").await,
            (StatusCode::FOUND, Some("/target?a=1".to_string()))
        );
        assert_eq!(
            redirect("/red2?a=1").await,
            (StatusCode::FOUND, Some("/target?x=5&a=1".to_string()))
        );
        assert_eq!(
            redirect("/red3?a=1").await,
            (StatusCode::FOUND, Some("/target?x=5".to_string()))
        );
        assert_eq!(
            redirect("/red4?a=1").await,
            (StatusCode::FOUND, Some("/target".to_string()))
        );
        assert_eq!(
            redirect("/red5?a=1").await,
            (
                StatusCode::MOVED_PERMANENTLY,
                Some("/target?a=1".to_string())
            )
        );
        assert_eq!(
            redirect("/red6?a=1").await,
            (
                StatusCode::FOUND,
                Some("https://example.test/p?q=1&a=1".to_string())
            )
        );
        assert_eq!(
            redirect("/red7?z=9").await,
            (
                StatusCode::FOUND,
                Some("http://example.test/auto?z=9".to_string())
            )
        );
        assert_eq!(
            redirect("/red8").await,
            (StatusCode::FOUND, Some("http://t/auto2".to_string()))
        );
        assert_eq!(
            redirect("/red9").await,
            (StatusCode::FOUND, Some("//example.test/proto".to_string()))
        );

        // if + rewrite/return/set/break
        let (_, _, body) = ask_text("/ifrw?go=1").await;
        assert_eq!(body, "/echo/ifgo|go=1|/ifrw?go=1|?");
        let (_, _, body) = ask_text("/ifrw").await;
        assert_eq!(body, "no-if");
        let (_, _, body) = ask_text("/ifset").await;
        assert_eq!(body, "base");
        let (_, _, body) = ask_text("/ifset?go=1").await;
        assert_eq!(body, "changed");
        let (_, _, body) = ask_text("/ifsetlast?go=1").await;
        assert_eq!(body, "after");
        let (_, _, body) = ask_text("/ifsetlast").await;
        assert_eq!(body, "before");

        // HTTP/2: rewrite last + query handling
        let (status, body) = h2_call(addr, Method::GET, "/r2?a=1").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"/echo|c=3&a=1|/r2?a=1|?");
        let (status, body) = h2_call(addr, Method::GET, "/brk").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"PLAIN");

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn route02_rewrite_cycle_limit_break_and_server_hop_accounting() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("loopbreak"), b"BROKEN").unwrap();
        let root_text = slash_text(&root);
        let mut locations = String::new();
        for step in 0..11 {
            locations.push_str(&format!(
                "location = /c{step} {{ rewrite ^/c{step}$ /c{} last; }}\n",
                step + 1
            ));
        }
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0 http2;
                        root "{root_text}";
                        rewrite ^/srv-hop$ /c1 last;
                        rewrite ^/srv-short$ /c2 last;
                        {locations}
                        location = /c11 {{ return 200 chain-done; }}
                        location = /loop {{ rewrite ^ /loop last; }}
                        location = /loop2 {{ rewrite ^ /loop3 last; }}
                        location = /loop3 {{ rewrite ^ /loop2 last; }}
                        location = /loopbreak {{ rewrite ^/loopbreak$ /loopbreak break; }}
                        location = /gonematch {{ rewrite ^/gonematch$ /missing-location last; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        // 10 внутренних переходов разрешены, 11-й — 500 (nginx uri_changes).
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/c1", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"chain-done");
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/c0", "")).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/srv-short", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"chain-done");
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/srv-hop", "")).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        // Циклы (включая взаимный) ограничены и возвращают 500, не зависая.
        for target in ["/loop", "/loop2"] {
            let (status, _, _) = h1_parsed(addr, &h1_request("GET", target, "")).await;
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{target}");
        }
        // break не перезапускает поиск location: тот же location отдаёт файл.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/loopbreak", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"BROKEN");
        // last в несуществующий location — 404.
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/gonematch", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        // HTTP/2 на том же лимите
        let (status, _) = h2_call(addr, Method::GET, "/loop").await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn route02_rewrite_log_writes_sanitized_debug_and_cycle_error_to_error_log() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        let error_log = dir.path().join("error.log");
        let root_text = slash_text(&root);
        let log_text = slash_text(&error_log);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                error_log "{log_text}" debug;
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        rewrite_log on;
                        location = /old {{
                            rewrite ^/old$ /echo?token=$arg_token last;
                        }}
                        location = /leak {{
                            rewrite ^/leak$ /echo/$arg_token last;
                        }}
                        location = /off {{
                            rewrite_log off;
                            rewrite ^/off$ /echo/off last;
                        }}
                        location = /loop {{ rewrite ^ /loop last; }}
                        location /echo {{ return 200 "$uri|$args"; }}
                        location / {{ return 200 root; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        use tracing_subscriber::layer::SubscriberExt as _;
        let subscriber = tracing_subscriber::registry().with(config.error_log_layer());
        let _guard = tracing::subscriber::set_default(subscriber);
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        let (status, _, body) =
            h1_parsed(addr, &h1_request("GET", "/old?token=topsecret", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"/echo|token=topsecret&token=topsecret");
        let after_old = std::fs::read_to_string(&error_log).unwrap();
        assert!(after_old.contains("rewrite"), "{after_old}");
        assert!(after_old.contains("/old"), "{after_old}");
        assert!(!after_old.contains("topsecret"), "{after_old}");
        let rewrite_lines = |text: &str| {
            text.lines()
                .filter(|line| line.contains("rewrite \""))
                .count()
        };
        let before_off = rewrite_lines(&after_old);
        assert!(before_off >= 1, "{after_old}");

        // rewrite_log off в location перекрывает server on: новых rewrite-строк нет.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/off", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"/echo/off|");
        let after_off = std::fs::read_to_string(&error_log).unwrap();
        assert_eq!(rewrite_lines(&after_off), before_off, "{after_off}");

        // Секрет из args не попадает в лог, даже если он попал в URI.
        let (status, _, body) =
            h1_parsed(addr, &h1_request("GET", "/leak?token=topsecret", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"/echo/topsecret|token=topsecret");
        let after_leak = std::fs::read_to_string(&error_log).unwrap();
        let text = after_leak.clone();
        assert!(text.contains("<redacted>"), "{after_leak}");
        assert!(!text.contains("topsecret"), "{after_leak}");

        // Цикл пишет nginx-подобную ошибку в error_log и отвечает 500.
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/loop", "")).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        let after_loop = std::fs::read_to_string(&error_log).unwrap();
        assert!(
            after_loop.contains("rewrite or internal redirection cycle"),
            "{after_loop}"
        );
        assert!(!after_loop.contains("topsecret"), "{after_loop}");

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn route02_internal_redirect_preserves_post_method_body_and_args() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        let root_text = slash_text(&root);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = listener.local_addr().unwrap();
        type Seen = Option<(String, String, Vec<u8>)>;
        let seen: Arc<Mutex<Seen>> = Arc::new(Mutex::new(None));
        let seen_task = Arc::clone(&seen);
        let upstream_task = tokio::spawn(async move {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            let header_end = loop {
                if let Some(pos) = buf.windows(4).position(|part| part == b"\r\n\r\n") {
                    break pos;
                }
                let n = socket.read(&mut tmp).await.unwrap();
                if n == 0 {
                    return;
                }
                buf.extend_from_slice(&tmp[..n]);
            };
            let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
            let mut lines = head.split("\r\n");
            let request_line = lines.next().unwrap_or("");
            let mut parts = request_line.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let target = parts.next().unwrap_or("").to_string();
            let len = lines
                .filter_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    if name.eq_ignore_ascii_case("content-length") {
                        value.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .next()
                .unwrap_or(0);
            while buf.len() < header_end + 4 + len {
                let n = socket.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            let body = buf[header_end + 4..header_end + 4 + len].to_vec();
            *seen_task.lock().unwrap() = Some((method, target, body.clone()));
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            socket.write_all(reply.as_bytes()).await.unwrap();
            socket.write_all(&body).await.unwrap();
        });

        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        location = /go-post {{ rewrite ^/go-post$ /echo last; }}
                        location = /echo {{ proxy_pass http://{upstream}; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;
        let payload = "payload-123";
        let request = format!(
            "POST /go-post?x=1 HTTP/1.1\r\nHost: t\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        let (status, _, body) = h1_parsed(addr, &request).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, payload.as_bytes());
        let seen = seen
            .lock()
            .unwrap()
            .clone()
            .expect("upstream не получил запрос");
        assert_eq!(seen.0, "POST");
        assert_eq!(seen.1, "/echo?x=1");
        assert_eq!(seen.2, payload.as_bytes());

        upstream_task.await.unwrap();
        shutdown.cancel();
        serve.await.unwrap();
    }

    #[derive(Clone, Debug)]
    struct FcgiSeen {
        method: String,
        script_name: String,
        script_filename: String,
        path_info: String,
        query: String,
        request_uri: String,
        content_type: String,
        body: Vec<u8>,
    }

    fn fcgi_record(kind: u8, content: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + content.len());
        out.push(1);
        out.push(kind);
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&(content.len() as u16).to_be_bytes());
        out.push(0);
        out.push(0);
        out.extend_from_slice(content);
        out
    }

    async fn read_fcgi_record(socket: &mut tokio::net::TcpStream) -> Option<(u8, Vec<u8>)> {
        use tokio::io::AsyncReadExt;
        let mut head = [0u8; 8];
        socket.read_exact(&mut head).await.ok()?;
        let kind = head[1];
        let len = usize::from(u16::from_be_bytes([head[4], head[5]]));
        let pad = usize::from(head[6]);
        let mut content = vec![0u8; len];
        socket.read_exact(&mut content).await.ok()?;
        if pad > 0 {
            let mut padding = vec![0u8; pad];
            socket.read_exact(&mut padding).await.ok()?;
        }
        Some((kind, content))
    }

    fn fcgi_nv_length(raw: &[u8], at: &mut usize) -> Option<usize> {
        let first = *raw.get(*at)?;
        if first < 0x80 {
            *at += 1;
            return Some(usize::from(first));
        }
        let bytes = raw.get(*at..*at + 4)?;
        let len = u32::from_be_bytes([bytes[0] & 0x7f, bytes[1], bytes[2], bytes[3]]) as usize;
        *at += 4;
        Some(len)
    }

    fn fcgi_params(raw: &[u8]) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        let mut at = 0;
        while at < raw.len() {
            let Some(name_len) = fcgi_nv_length(raw, &mut at) else {
                break;
            };
            let Some(value_len) = fcgi_nv_length(raw, &mut at) else {
                break;
            };
            let Some(name) = raw.get(at..at + name_len) else {
                break;
            };
            at += name_len;
            let Some(value) = raw.get(at..at + value_len) else {
                break;
            };
            at += value_len;
            out.insert(
                String::from_utf8_lossy(name).into_owned(),
                String::from_utf8_lossy(value).into_owned(),
            );
        }
        out
    }

    /// Минимальный FastCGI-responder для ROUTE-03: собирает PARAMS/STDIN и
    /// отвечает маркером, по которому видны method/script/query/path_info/body.
    async fn start_fcgi_mock() -> (
        SocketAddr,
        Arc<std::sync::Mutex<Vec<FcgiSeen>>>,
        tokio::task::JoinHandle<()>,
    ) {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen: Arc<std::sync::Mutex<Vec<FcgiSeen>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let collector = Arc::clone(&seen);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let collector = Arc::clone(&collector);
                tokio::spawn(async move {
                    let mut params_raw = Vec::new();
                    let mut body = Vec::new();
                    loop {
                        let Some((kind, content)) = read_fcgi_record(&mut socket).await else {
                            return;
                        };
                        match kind {
                            4 => params_raw.extend_from_slice(&content),
                            5 => {
                                if content.is_empty() {
                                    break;
                                }
                                body.extend_from_slice(&content);
                            }
                            _ => {}
                        }
                    }
                    let params = fcgi_params(&params_raw);
                    let get = |name: &str| params.get(name).cloned().unwrap_or_default();
                    let item = FcgiSeen {
                        method: get("REQUEST_METHOD"),
                        script_name: get("SCRIPT_NAME"),
                        script_filename: get("SCRIPT_FILENAME"),
                        path_info: get("PATH_INFO"),
                        query: get("QUERY_STRING"),
                        request_uri: get("REQUEST_URI"),
                        content_type: get("CONTENT_TYPE"),
                        body: body.clone(),
                    };
                    let text = format!(
                        "Status: 200 OK\r\nContent-Type: text/plain\r\nX-Fcgi-Mock: yes\r\n\r\nFCGI_OK script={} query={} method={} path={} uri={} body={}\n",
                        item.script_name,
                        item.query,
                        item.method,
                        item.path_info,
                        item.request_uri,
                        String::from_utf8_lossy(&body)
                    );
                    collector.lock().unwrap().push(item);
                    let mut response = fcgi_record(6, text.as_bytes());
                    response.extend_from_slice(&fcgi_record(6, &[]));
                    response.extend_from_slice(&fcgi_record(3, &[0, 0, 0, 0, 0, 0, 0, 0]));
                    let _ = socket.write_all(&response).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        (addr, seen, task)
    }

    fn last_fcgi_seen(seen: &Arc<std::sync::Mutex<Vec<FcgiSeen>>>) -> FcgiSeen {
        seen.lock()
            .unwrap()
            .last()
            .cloned()
            .expect("FastCGI mock не получил запрос")
    }

    #[tokio::test]
    async fn route03_index_internal_redirect_executes_php_and_never_leaks_source() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("index.php"), b"<?php SECRET_SOURCE ?>\n").unwrap();
        std::fs::write(root.join("sub").join("index.php"), b"<?php SUB_SECRET ?>\n").unwrap();
        std::fs::write(root.join("index.html"), b"STATIC_HOME").unwrap();
        std::fs::write(root.join("plain.txt"), b"STATIC_OK").unwrap();
        let (backend, seen, mock) = start_fcgi_mock().await;
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        index index.php index.html;
                        location / {{ try_files $uri $uri/ =404; }}
                        location ~ \.php$ {{ fastcgi_pass {backend}; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        // GET /: try_files находит каталог, index-module внутренне
        // перенаправляет на /index.php, и его уже исполняет FastCGI-location.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/", "")).await;
        assert_eq!(status, StatusCode::OK);
        let text = String::from_utf8_lossy(&body).into_owned();
        assert!(text.contains("FCGI_OK script=/index.php"), "{text}");
        assert!(!text.contains("SECRET_SOURCE"), "{text}");
        assert!(!text.contains("<?php"), "{text}");
        let first = last_fcgi_seen(&seen);
        assert_eq!(first.method, "GET");
        assert_eq!(first.script_name, "/index.php");
        assert_eq!(first.script_filename, format!("{root_text}/index.php"));
        assert_eq!(first.request_uri, "/");
        assert_eq!(first.query, "");

        // Вложенный каталог: index.php выбирается внутри /sub/ и исполняется.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/sub/", "")).await;
        assert_eq!(status, StatusCode::OK);
        let text = String::from_utf8_lossy(&body).into_owned();
        assert!(text.contains("FCGI_OK script=/sub/index.php"), "{text}");
        assert!(!text.contains("SUB_SECRET"), "{text}");

        // /sub без слеша: внутренний redirect на /sub/ и тот же index.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/sub", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(String::from_utf8_lossy(&body).contains("FCGI_OK script=/sub/index.php"));

        // Статический файл и статический index.html не идут в FastCGI.
        let calls = seen.lock().unwrap().len();
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/plain.txt", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"STATIC_OK");
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/index.html", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"STATIC_HOME");
        assert_eq!(seen.lock().unwrap().len(), calls);

        // Отсутствующий файл/каталог — 404, без исходника PHP.
        for target in ["/missing", "/missing/"] {
            let (status, _, body) = h1_parsed(addr, &h1_request("GET", target, "")).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{target}");
            assert!(
                !String::from_utf8_lossy(&body).contains("<?php"),
                "{target}"
            );
        }

        shutdown.cancel();
        serve.await.unwrap();
        mock.abort();
    }

    #[tokio::test]
    async fn route03_try_files_front_controller_preserves_post_body_and_query_semantics() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("index.php"), b"<?php FRONT_SECRET ?>\n").unwrap();
        std::fs::write(root.join("plain.txt"), b"STATIC_OK").unwrap();
        std::fs::write(dir.path().join("secret.txt"), b"OUTSIDE_SECRET").unwrap();
        let (backend, seen, mock) = start_fcgi_mock().await;
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        index index.php;
                        location / {{ try_files $uri $uri/ /index.php?$args; }}
                        location /noq/ {{ try_files $uri /index.php; }}
                        location ~ \.php$ {{ fastcgi_pass {backend}; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        // Front controller с ?$args: исходная строка запроса доходит до PHP.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/foo/bar?x=1&y=two", "")).await;
        assert_eq!(status, StatusCode::OK);
        let text = String::from_utf8_lossy(&body).into_owned();
        assert!(
            text.contains("FCGI_OK script=/index.php query=x=1&y=two"),
            "{text}"
        );
        assert!(!text.contains("FRONT_SECRET"), "{text}");
        let seen_get = last_fcgi_seen(&seen);
        assert_eq!(seen_get.request_uri, "/foo/bar?x=1&y=two");
        assert_eq!(seen_get.script_name, "/index.php");
        assert_eq!(seen_get.method, "GET");

        // POST к несуществующему статическому пути: method и тело сохраняются.
        let payload = "a=hello&b=2";
        let request = format!(
            "POST /foo/bar?x=1 HTTP/1.1\r\nHost: t\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        let (status, _, body) = h1_parsed(addr, &request).await;
        assert_eq!(status, StatusCode::OK);
        let text = String::from_utf8_lossy(&body).into_owned();
        assert!(
            text.contains("FCGI_OK script=/index.php query=x=1 method=POST"),
            "{text}"
        );
        assert!(text.contains("body=a=hello&b=2"), "{text}");
        let seen_post = last_fcgi_seen(&seen);
        assert_eq!(seen_post.method, "POST");
        assert_eq!(seen_post.body, b"a=hello&b=2");
        assert_eq!(seen_post.content_type, "application/x-www-form-urlencoded");

        // Существующий статический файл обрабатывается статикой, не PHP.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/plain.txt?z=9", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"STATIC_OK");

        // try_files /index.php без `?` очищает args (ngx_http_split_args),
        // как nginx; REQUEST_URI при этом остаётся исходным.
        let before = seen.lock().unwrap().len();
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/noq/missing?x=1", "")).await;
        assert_eq!(status, StatusCode::OK);
        let text = String::from_utf8_lossy(&body).into_owned();
        assert!(
            text.contains("FCGI_OK script=/index.php query= method=GET"),
            "{text}"
        );
        assert_eq!(seen.lock().unwrap().len(), before + 1);
        assert_eq!(last_fcgi_seen(&seen).request_uri, "/noq/missing?x=1");

        // Traversal (сырой и percent-encoded) не должен выйти из root.
        for target in [
            "/../secret.txt",
            "/%2e%2e/secret.txt",
            "/%2E%2E%5Csecret.txt",
        ] {
            let (status, _, body) = h1_parsed(addr, &h1_request("GET", target, "")).await;
            assert!(
                matches!(status, StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND),
                "{target}: {status}"
            );
            assert!(
                !String::from_utf8_lossy(&body).contains("OUTSIDE_SECRET"),
                "{target}"
            );
        }

        shutdown.cancel();
        serve.await.unwrap();
        mock.abort();
    }

    #[tokio::test]
    async fn route03_try_files_status_app_candidate_and_cycle_limit() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("app.php"), b"<?php APP_SOURCE ?>\n").unwrap();
        let (backend, seen, mock) = start_fcgi_mock().await;
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        index index.html;
                        location = /deny {{ try_files /nope =418; }}
                        location = /a {{ try_files /nope /b; }}
                        location = /b {{ try_files /nope /a; }}
                        location = /app.php {{
                            try_files $uri =404;
                            fastcgi_pass {backend};
                        }}
                        location = /front {{
                            try_files /app.php =404;
                            fastcgi_pass {backend};
                        }}
                        location ~ \.php$ {{
                            try_files $uri =404;
                            fastcgi_pass {backend};
                        }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        // try_files =418 завершает запрос без статики/приложения.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/deny", "")).await;
        assert_eq!(status, StatusCode::IM_A_TEAPOT);
        assert_eq!(seen.lock().unwrap().len(), 0, "{body:?}");

        // Найденный файл в app-location идёт в fastcgi_pass, а не в статику.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/app.php", "")).await;
        assert_eq!(status, StatusCode::OK);
        let text = String::from_utf8_lossy(&body).into_owned();
        assert!(text.contains("FCGI_OK script=/app.php"), "{text}");
        assert!(!text.contains("APP_SOURCE"), "{text}");

        // Последний аргумент — URI (не candidat-файл): внутренний redirect в
        // том же location, r->uri = /app.php, SCRIPT_NAME приложения — /app.php.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/front", "")).await;
        assert_eq!(status, StatusCode::OK);
        let text = String::from_utf8_lossy(&body).into_owned();
        assert!(text.contains("FCGI_OK script=/app.php"), "{text}");
        assert!(!text.contains("APP_SOURCE"), "{text}");

        // try_files $uri =404 в PHP location: несуществующий .php — 404 от
        // nginx, в FastCGI не уходит.
        let calls = seen.lock().unwrap().len();
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/nope.php", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body:?}");
        assert_eq!(seen.lock().unwrap().len(), calls);

        // Взаимный fallback /a → /b → /a ограничен общим ROUTE-02 лимитом.
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/a", "")).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

        shutdown.cancel();
        serve.await.unwrap();
        mock.abort();
    }

    #[tokio::test]
    async fn route03_internal_marker_limit_except_and_static_directory_indexes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(root.join("dir")).unwrap();
        std::fs::create_dir_all(root.join("empty")).unwrap();
        std::fs::create_dir_all(root.join("list")).unwrap();
        std::fs::write(root.join("dir").join("index.html"), b"DIR_INDEX").unwrap();
        std::fs::write(root.join("list").join("a.txt"), b"A").unwrap();
        std::fs::write(root.join("locked.html"), b"LOCKED").unwrap();
        std::fs::write(root.join("private.php"), b"<?php PRIVATE_SOURCE ?>\n").unwrap();
        let (backend, seen, mock) = start_fcgi_mock().await;
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        index index.html;
                        location = /go {{ try_files /nope /locked.html; }}
                        location = /locked.html {{
                            internal;
                            limit_except GET {{ deny all; }}
                        }}
                        location = /gate-php {{ try_files /nope /private.php; }}
                        location = /private.php {{
                            internal;
                            fastcgi_pass {backend};
                        }}
                        location /list/ {{ autoindex on; }}
                        location / {{ try_files $uri $uri/ =404; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        // internal-location доступен только после внутреннего redirect.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/go", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"LOCKED");
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/locked.html", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_ne!(body, b"LOCKED");

        // limit_except целевого location перепроверяется после redirect:
        // GET разрешён, POST — 403 (метод/тело сохранены).
        let (status, _, _) =
            h1_parsed(addr, &h1_request("POST", "/go", "Content-Length: 0\r\n")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // PHP-location с internal; после try_files redirect попадает внутрь.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/gate-php", "")).await;
        assert_eq!(status, StatusCode::OK);
        let text = String::from_utf8_lossy(&body).into_owned();
        assert!(text.contains("FCGI_OK script=/private.php"), "{text}");
        assert!(!text.contains("PRIVATE_SOURCE"), "{text}");
        let calls = seen.lock().unwrap().len();
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/private.php", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(seen.lock().unwrap().len(), calls);

        // Статический index.html: /dir/ и /dir срабатывают через внутренний
        // redirect, содержимое отдаётся статикой.
        for target in ["/dir/", "/dir"] {
            let (status, _, body) = h1_parsed(addr, &h1_request("GET", target, "")).await;
            assert_eq!(status, StatusCode::OK, "{target}");
            assert_eq!(body, b"DIR_INDEX", "{target}");
        }

        // Каталог без index: autoindex on — листинг, off — 403.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/list/", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(String::from_utf8_lossy(&body).contains("a.txt"));
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/empty/", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/missing/", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        shutdown.cancel();
        serve.await.unwrap();
        mock.abort();
    }

    #[tokio::test]
    async fn route03_absolute_index_is_last_resort_and_named_try_files_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("index.php"), b"<?php ABS_SECRET ?>\n").unwrap();
        let (backend, _, mock) = start_fcgi_mock().await;
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        index index.html /index.php;
                        location / {{ try_files $uri $uri/ =404; }}
                        location ~ \.php$ {{ fastcgi_pass {backend}; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;
        // /sub/ не содержит index.html → абсолютный /index.php как fallback.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/sub/", "")).await;
        assert_eq!(status, StatusCode::OK);
        let text = String::from_utf8_lossy(&body).into_owned();
        assert!(text.contains("FCGI_OK script=/index.php"), "{text}");
        assert!(!text.contains("ABS_SECRET"), "{text}");
        shutdown.cancel();
        serve.await.unwrap();
        mock.abort();

        // Именованные location в try_files пока не поддерживаются: явный
        // отказ при загрузке конфига (а не тихий поиск файла с именем @name).
        let named = dir.path().join("named.conf");
        std::fs::write(
            &named,
            format!(
                "events {{ worker_connections 8; }} http {{ server {{ listen 127.0.0.1:0; root \"{root_text}\"; location / {{ try_files $uri @fallback; }} }} }}"
            ),
        )
        .unwrap();
        let err = crate::config::load(&named).unwrap_err().to_string();
        assert!(err.contains("именованный"), "{err}");
    }

    #[tokio::test]
    async fn route03_alias_try_files_and_static_index_stay_inside_alias() {
        let dir = tempfile::tempdir().unwrap();
        let alias_dir = dir.path().join("aliases");
        std::fs::create_dir_all(&alias_dir).unwrap();
        std::fs::write(alias_dir.join("index.html"), b"ALIAS_HOME").unwrap();
        std::fs::write(alias_dir.join("file.txt"), b"ALIAS_FILE").unwrap();
        std::fs::write(alias_dir.join("other.txt"), b"ALIAS_OTHER").unwrap();
        std::fs::write(dir.path().join("secret.txt"), b"OUTSIDE_SECRET").unwrap();
        let alias_text = slash_text(&alias_dir);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        root "{alias_text}";
                        location /a/ {{
                            alias "{alias_text}";
                            index index.html;
                            try_files $uri $uri/ =404;
                        }}
                        location /b/ {{
                            alias "{alias_text}";
                            try_files /other.txt =404;
                        }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/a/file.txt", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"ALIAS_FILE");
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/a/", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"ALIAS_HOME");
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/a/missing", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        // Литеральный try_files-кандидат в alias-location остаётся внутри alias.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/b/anything", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"ALIAS_OTHER");
        let (status, _, body) =
            h1_parsed(addr, &h1_request("GET", "/a/%2e%2e/secret.txt", "")).await;
        assert!(matches!(
            status,
            StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND
        ));
        assert!(!String::from_utf8_lossy(&body).contains("OUTSIDE_SECRET"));

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn route03_try_files_expands_fastcgi_script_name() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("index.php"), b"<?php SNIPPET_SECRET ?>\n").unwrap();
        let (backend, seen, mock) = start_fcgi_mock().await;
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        location ~ \.php(/|$) {{
                            fastcgi_split_path_info ^(.+?\.php)(/.*)$;
                            fastcgi_index index.php;
                            try_files $fastcgi_script_name =404;
                            fastcgi_pass {backend};
                        }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        let (status, _, body) =
            h1_parsed(addr, &h1_request("GET", "/index.php/extra?x=1", "")).await;
        assert_eq!(status, StatusCode::OK);
        let text = String::from_utf8_lossy(&body).into_owned();
        assert!(
            text.contains("FCGI_OK script=/index.php query=x=1"),
            "{text}"
        );
        assert!(!text.contains("SNIPPET_SECRET"), "{text}");
        let got = last_fcgi_seen(&seen);
        assert_eq!(got.script_name, "/index.php");
        assert_eq!(got.request_uri, "/index.php/extra?x=1");

        let calls = seen.lock().unwrap().len();
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/missing.php/extra", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(seen.lock().unwrap().len(), calls);

        shutdown.cancel();
        serve.await.unwrap();
        mock.abort();
    }

    // ---------------------------------------------------------------------
    // HTTP-CORE-01: server_tokens/etag/if_modified_since/redirect-флаги/
    // recursive_error_pages/disable_symlinks/merge_slashes/заголовки/
    // chunked_transfer_encoding.
    // ---------------------------------------------------------------------

    fn h1_host(method: &str, target: &str, host: &str, extra: &str) -> String {
        format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\n{extra}Connection: close\r\n\r\n")
    }

    async fn h2_call_headers(
        addr: SocketAddr,
        method: Method,
        uri: &str,
        extra: &[(&str, &str)],
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut client, conn) = h2::client::handshake(tcp).await.unwrap();
        tokio::spawn(conn);
        let mut builder = Request::builder().method(method).uri(uri);
        for (name, value) in extra {
            builder = builder.header(*name, *value);
        }
        let request = builder.body(()).unwrap();
        let (response, _send) = client.send_request(request, true).unwrap();
        let response = tokio::time::timeout(Duration::from_secs(3), response)
            .await
            .unwrap()
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let mut body = response.into_body();
        let mut received = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            received.extend_from_slice(&chunk);
            let _ = body.flow_control().release_capacity(chunk.len());
        }
        (status, headers, received)
    }

    async fn h3_call_headers(
        config: &Config,
        method: Method,
        uri: &str,
        extra: &[(&str, &str)],
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        use http_body_util::BodyExt as _;
        let live = extra::Live::new();
        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let mut builder = Request::builder().method(method).uri(uri);
        for (name, value) in extra {
            builder = builder.header(*name, *value);
        }
        let request = builder.body(()).unwrap();
        let (response, _fields) = answer_h3_inner(
            request,
            Bytes::new(),
            7,
            peer,
            local,
            config,
            &config.sites,
            &live,
        )
        .await;
        let status = response.status();
        let headers = response.headers().clone();
        let body = response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        (status, headers, body)
    }

    fn gunzip_body(compressed: &[u8]) -> Vec<u8> {
        use std::io::Read as _;
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(compressed)
            .read_to_end(&mut out)
            .unwrap();
        out
    }

    #[tokio::test]
    async fn http_core_server_tokens_on_off_build_h1_h2_h3() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(&root).unwrap();
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0 http2;
                        root "{root_text}";
                        location / {{ return 200 ok; }}
                        location /off {{ server_tokens off; return 200 ok; }}
                        location /build {{ server_tokens build; return 200 ok; }}
                        location /error {{ server_tokens off; return 404; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let h3_config = config.clone();
        let (addr, shutdown, serve) = bind_conf_server(config).await;
        let version = env!("CARGO_PKG_VERSION");
        let on = format!("nginr/{version}");

        let (status, headers, _) = h1_parsed(addr, &h1_request("GET", "/", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers.get(header::SERVER).and_then(|v| v.to_str().ok()),
            Some(on.as_str())
        );

        let (_, headers, _) = h1_parsed(addr, &h1_request("GET", "/off", "")).await;
        assert_eq!(
            headers.get(header::SERVER).and_then(|v| v.to_str().ok()),
            Some("nginr")
        );

        let (_, headers, _) = h1_parsed(addr, &h1_request("GET", "/build", "")).await;
        let build = headers
            .get(header::SERVER)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_string();
        assert!(build.starts_with(&on), "{build}");
        assert!(
            build.contains("build") || build.contains("commit"),
            "{build}"
        );

        // Заголовок добавляется и к error-ответам (404), и к HEAD.
        let (status, headers, _) = h1_parsed(addr, &h1_request("GET", "/error", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(
            headers.get(header::SERVER).and_then(|v| v.to_str().ok()),
            Some("nginr")
        );
        let (status, headers, body) = h1_parsed(addr, &h1_request("HEAD", "/off", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.is_empty());
        assert_eq!(
            headers.get(header::SERVER).and_then(|v| v.to_str().ok()),
            Some("nginr")
        );

        // HTTP/2
        let (status, headers, _) = h2_call_headers(addr, Method::GET, "/off", &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers.get(header::SERVER).and_then(|v| v.to_str().ok()),
            Some("nginr")
        );
        let (_, headers, _) = h2_call_headers(addr, Method::GET, "/", &[]).await;
        assert_eq!(
            headers.get(header::SERVER).and_then(|v| v.to_str().ok()),
            Some(on.as_str())
        );

        // HTTP/3
        let (status, headers, _) = h3_call_headers(&h3_config, Method::GET, "/off", &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers.get(header::SERVER).and_then(|v| v.to_str().ok()),
            Some("nginr")
        );
        let (_, headers, _) = h3_call_headers(&h3_config, Method::GET, "/", &[]).await;
        assert_eq!(
            headers.get(header::SERVER).and_then(|v| v.to_str().ok()),
            Some(on.as_str())
        );

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn http_core_etag_if_none_match_static_h1_h2_with_gzip_and_ranges() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(&root).unwrap();
        let hello = b"hello etag world";
        let gzip_plain = "gzipped body text ".repeat(20);
        let static_plain = b"static gzip payload ".repeat(30);
        std::fs::write(root.join("hello.txt"), hello).unwrap();
        std::fs::write(root.join("gzip.txt"), &gzip_plain).unwrap();
        std::fs::write(root.join("staticonly.txt"), &static_plain).unwrap();
        std::fs::write(root.join("staticonly.txt.gz"), gzip_fixture(&static_plain)).unwrap();
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    gzip on;
                    gzip_min_length 10;
                    gzip_types text/plain;
                    gzip_vary on;
                    server {{
                        listen 127.0.0.1:0 http2;
                        root "{root_text}";
                        location / {{ }}
                        location /noetag/ {{ alias "{root_text}/"; etag off; }}
                        location /static/ {{ alias "{root_text}/"; gzip_static on; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        let hello_meta = std::fs::metadata(root.join("hello.txt")).unwrap();
        let hello_mtime = file_mtime(&hello_meta);
        let hello_len = hello_meta.len();
        let hello_etag = static_etag(hello_mtime, hello_len);
        let (status, headers, body) = h1_parsed(addr, &h1_request("GET", "/hello.txt", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, hello);
        assert_eq!(
            headers.get(header::ETAG).and_then(|v| v.to_str().ok()),
            Some(hello_etag.as_str())
        );
        let hello_lm = headers
            .get(header::LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_string();
        assert_eq!(reply::parse_http_date(&hello_lm), Some(hello_mtime));

        // If-None-Match: точное совпадение, weak-форма, список и `*`.
        for value in [
            hello_etag.clone(),
            format!("W/{hello_etag}"),
            format!("\"other\", {hello_etag}"),
            "*".to_string(),
        ] {
            let extra = format!("If-None-Match: {value}\r\n");
            let (status, headers, body) =
                h1_parsed(addr, &h1_request("GET", "/hello.txt", &extra)).await;
            assert_eq!(status, StatusCode::NOT_MODIFIED, "{value}");
            assert!(body.is_empty(), "{value}");
            assert_eq!(
                headers.get(header::ETAG).and_then(|v| v.to_str().ok()),
                Some(hello_etag.as_str()),
                "{value}"
            );
            assert_eq!(
                headers
                    .get(header::LAST_MODIFIED)
                    .and_then(|v| v.to_str().ok()),
                Some(hello_lm.as_str()),
                "{value}"
            );
            assert!(headers.get(header::CONTENT_LENGTH).is_none(), "{value}");
            assert!(headers.get(header::CONTENT_TYPE).is_none(), "{value}");
        }
        let (status, _, body) = h1_parsed(
            addr,
            &h1_request("GET", "/hello.txt", "If-None-Match: \"other\"\r\n"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, hello);

        // HEAD и range: условный 304 выигрывает у диапазона.
        let (status, _, body) = h1_parsed(
            addr,
            &h1_request(
                "HEAD",
                "/hello.txt",
                &format!("If-None-Match: {hello_etag}\r\n"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_MODIFIED);
        assert!(body.is_empty());
        let (status, headers, body) = h1_parsed(
            addr,
            &h1_request("GET", "/hello.txt", "Range: bytes=0-4\r\n"),
        )
        .await;
        assert_eq!(status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(body, b"hello");
        assert_eq!(
            headers
                .get(header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok()),
            Some("bytes 0-4/16")
        );
        assert_eq!(
            headers.get(header::ETAG).and_then(|v| v.to_str().ok()),
            Some(hello_etag.as_str())
        );
        assert!(headers.get(header::LAST_MODIFIED).is_some());
        let (status, _, body) = h1_parsed(
            addr,
            &h1_request(
                "GET",
                "/hello.txt",
                &format!("Range: bytes=0-4\r\nIf-None-Match: {hello_etag}\r\n"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_MODIFIED);
        assert!(body.is_empty());

        // If-Modified-Since продолжает работать при etag off, а If-None-Match — нет.
        let (status, headers, _) = h1_parsed(
            addr,
            &h1_request(
                "GET",
                "/noetag/hello.txt",
                &format!("If-None-Match: {hello_etag}\r\n"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(headers.get(header::ETAG).is_none());
        assert!(headers.get(header::LAST_MODIFIED).is_some());
        let (status, headers, body) = h1_parsed(
            addr,
            &h1_request(
                "GET",
                "/noetag/hello.txt",
                &format!("If-Modified-Since: {hello_lm}\r\n"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_MODIFIED);
        assert!(body.is_empty());
        assert!(headers.get(header::ETAG).is_none());
        let (_, headers, body) = h1_parsed(addr, &h1_request("GET", "/noetag/hello.txt", "")).await;
        assert_eq!(body, hello);
        assert!(headers.get(header::ETAG).is_none());

        // Динамический gzip: ETag ослабляется, 304 по weak-форме без тела.
        let gzip_meta = std::fs::metadata(root.join("gzip.txt")).unwrap();
        let gzip_etag = format!("W/{}", static_etag(file_mtime(&gzip_meta), gzip_meta.len()));
        let accept = "Accept-Encoding: gzip\r\n";
        let (status, headers, body) =
            h1_parsed(addr, &h1_request("GET", "/gzip.txt", accept)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers
                .get(header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok()),
            Some("gzip")
        );
        assert_eq!(
            headers.get(header::ETAG).and_then(|v| v.to_str().ok()),
            Some(gzip_etag.as_str())
        );
        assert!(headers.get(header::CONTENT_LENGTH).is_none());
        assert_eq!(gunzip_body(&body), gzip_plain.as_bytes());
        let extra = format!("{accept}If-None-Match: {gzip_etag}\r\n");
        let (status, headers, body) =
            h1_parsed(addr, &h1_request("GET", "/gzip.txt", &extra)).await;
        assert_eq!(status, StatusCode::NOT_MODIFIED);
        assert!(body.is_empty());
        assert!(headers.get(header::CONTENT_ENCODING).is_none());

        // gzip_static: ETag берётся от .gz-файла (mtime/размер .gz).
        let gz_meta = std::fs::metadata(root.join("staticonly.txt.gz")).unwrap();
        let gz_etag = static_etag(file_mtime(&gz_meta), gz_meta.len());
        let (status, headers, body) =
            h1_parsed(addr, &h1_request("GET", "/static/staticonly.txt", accept)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers
                .get(header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok()),
            Some("gzip")
        );
        assert_eq!(
            headers.get(header::ETAG).and_then(|v| v.to_str().ok()),
            Some(gz_etag.as_str())
        );
        assert_eq!(gunzip_body(&body), static_plain.as_slice());
        let (status, _, body) = h1_parsed(
            addr,
            &h1_request(
                "GET",
                "/static/staticonly.txt",
                &format!("{accept}If-None-Match: {gz_etag}\r\n"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_MODIFIED);
        assert!(body.is_empty());

        // HTTP/2: те же ETag/304.
        let (status, headers, body) = h2_call_headers(addr, Method::GET, "/hello.txt", &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, hello);
        assert_eq!(
            headers.get(header::ETAG).and_then(|v| v.to_str().ok()),
            Some(hello_etag.as_str())
        );
        let (status, headers, body) = h2_call_headers(
            addr,
            Method::GET,
            "/hello.txt",
            &[("if-none-match", hello_etag.as_str())],
        )
        .await;
        assert_eq!(status, StatusCode::NOT_MODIFIED);
        assert!(body.is_empty());
        assert_eq!(
            headers.get(header::ETAG).and_then(|v| v.to_str().ok()),
            Some(hello_etag.as_str())
        );

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn http_core_if_modified_since_modes_h1_h2() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("plain.txt"), b"ims test").unwrap();
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0 http2;
                        root "{root_text}";
                        location / {{ }}
                        location /before/ {{ alias "{root_text}/"; if_modified_since before; }}
                        location /off/ {{ alias "{root_text}/"; if_modified_since off; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        let (status, headers, _) = h1_parsed(addr, &h1_request("GET", "/plain.txt", "")).await;
        assert_eq!(status, StatusCode::OK);
        let etag = headers
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_string();
        let lm = headers
            .get(header::LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_string();
        let t = reply::parse_http_date(&lm).unwrap();

        // (путь, режим)
        for (path, mode) in [
            ("/plain.txt", "exact"),
            ("/before/plain.txt", "before"),
            ("/off/plain.txt", "off"),
        ] {
            for ts in [t - 1, t, t + 1] {
                let extra = format!("If-Modified-Since: {}\r\n", reply::http_date(ts));
                let (status, _, body) = h1_parsed(addr, &h1_request("GET", path, &extra)).await;
                let want_304 = match mode {
                    "exact" => ts == t,
                    "before" => ts >= t,
                    _ => false,
                };
                assert_eq!(
                    status == StatusCode::NOT_MODIFIED,
                    want_304,
                    "{mode} ts={ts} t={t}"
                );
                assert_eq!(body.is_empty(), want_304, "{mode} ts={ts}");
            }
            let (status, _, _) = h1_parsed(
                addr,
                &h1_request("GET", path, "If-Modified-Since: not a date\r\n"),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{mode} invalid IMS");
        }

        // Взаимодействие IMS и If-None-Match как в nginx: изменившийся по IMS
        // ответ отдаётся целиком, даже если ETag совпал.
        let encoded = reply::http_date(t);
        let (status, _, body) = h1_parsed(
            addr,
            &h1_request(
                "GET",
                "/plain.txt",
                &format!(
                    "If-Modified-Since: {}\r\nIf-None-Match: {etag}\r\n",
                    reply::http_date(t - 1)
                ),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"ims test");
        let (status, _, _) = h1_parsed(
            addr,
            &h1_request(
                "GET",
                "/plain.txt",
                &format!("If-Modified-Since: {encoded}\r\nIf-None-Match: \"other\"\r\n"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _, body) = h1_parsed(
            addr,
            &h1_request(
                "GET",
                "/plain.txt",
                &format!("If-Modified-Since: {encoded}\r\nIf-None-Match: {etag}\r\n"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_MODIFIED);
        assert!(body.is_empty());

        // HTTP/2: before принимает более позднюю дату, exact — нет.
        let later = reply::http_date(t + 1);
        let (status, _, _) = h2_call_headers(
            addr,
            Method::GET,
            "/before/plain.txt",
            &[("if-modified-since", later.as_str())],
        )
        .await;
        assert_eq!(status, StatusCode::NOT_MODIFIED);
        let (status, _, _) = h2_call_headers(
            addr,
            Method::GET,
            "/plain.txt",
            &[("if-modified-since", later.as_str())],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _, _) = h2_call_headers(
            addr,
            Method::GET,
            "/off/plain.txt",
            &[("if-modified-since", encoded.as_str())],
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[test]
    fn http_core_redirect_flags_default_ports_ipv6_and_port_toggle() {
        let base = || {
            let mut response = Response::new(empty_body());
            response
                .headers_mut()
                .insert(header::LOCATION, header::HeaderValue::from_static("/x?y=1"));
            response
        };
        let request_headers = || {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::HOST,
                header::HeaderValue::from_static("Example.test:9999"),
            );
            headers
        };
        let location = |response: &Response<RespBody>| {
            response
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .unwrap()
                .to_string()
        };

        let reply = Reply::default();
        let mut response = base();
        finalize_core_response(
            &mut response,
            &reply,
            &request_headers(),
            false,
            "127.0.0.1:80".parse().unwrap(),
            &[],
        );
        assert_eq!(location(&response), "http://example.test/x?y=1");
        assert_eq!(
            response
                .headers()
                .get(header::SERVER)
                .and_then(|v| v.to_str().ok()),
            Some(format!("nginr/{}", env!("CARGO_PKG_VERSION")).as_str())
        );

        let mut response = base();
        finalize_core_response(
            &mut response,
            &reply,
            &request_headers(),
            true,
            "127.0.0.1:443".parse().unwrap(),
            &[],
        );
        assert_eq!(location(&response), "https://example.test/x?y=1");

        let mut response = base();
        finalize_core_response(
            &mut response,
            &reply,
            &request_headers(),
            true,
            "127.0.0.1:8443".parse().unwrap(),
            &[],
        );
        assert_eq!(location(&response), "https://example.test:8443/x?y=1");

        let mut no_port = Reply::default();
        no_port.core.port_in_redirect = false;
        let mut response = base();
        finalize_core_response(
            &mut response,
            &no_port,
            &request_headers(),
            false,
            "127.0.0.1:8080".parse().unwrap(),
            &[],
        );
        assert_eq!(location(&response), "http://example.test/x?y=1");

        let mut relative = Reply::default();
        relative.core.absolute_redirect = false;
        let mut response = base();
        finalize_core_response(
            &mut response,
            &relative,
            &request_headers(),
            false,
            "127.0.0.1:8080".parse().unwrap(),
            &[],
        );
        assert_eq!(location(&response), "/x?y=1");

        // IPv6-литерал в Host получает скобки; порт берётся из локального
        // сокета, а не из Host.
        let mut v6 = HeaderMap::new();
        v6.insert(header::HOST, header::HeaderValue::from_static("[::1]:9999"));
        let mut response = base();
        finalize_core_response(
            &mut response,
            &reply,
            &v6,
            false,
            "127.0.0.1:8080".parse().unwrap(),
            &[],
        );
        assert_eq!(location(&response), "http://[::1]:8080/x?y=1");

        // Без Host — локальный адрес соединения.
        let mut response = base();
        finalize_core_response(
            &mut response,
            &reply,
            &HeaderMap::new(),
            false,
            "127.0.0.1:8080".parse().unwrap(),
            &[],
        );
        assert_eq!(location(&response), "http://127.0.0.1:8080/x?y=1");
    }

    #[tokio::test]
    async fn http_core_redirect_flags_rewrite_proxy_h1_h2_h3() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = listener.local_addr().unwrap();
        let mock = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 302 Found\r\nLocation: /moved?x=1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    proxy_connect_timeout 2s;
                    proxy_read_timeout 2s;
                    proxy_send_timeout 2s;
                    server {{
                        listen 127.0.0.1:0 http2;
                        server_name primary.test;
                        root t;
                        location /default {{ return 302 /target?a=1; }}
                        location /rel {{ absolute_redirect off; return 302 /target?a=1; }}
                        location /noport {{ port_in_redirect off; return 302 /target?a=1; }}
                        location /sname {{ server_name_in_redirect on; return 302 /target?a=1; }}
                        location /permanent {{ rewrite ^/permanent$ /target?q=2 permanent; }}
                        location /proxy {{ proxy_pass http://{upstream}; }}
                        location /proxyrel {{ absolute_redirect off; proxy_pass http://{upstream}; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let h3_config = config.clone();
        let (addr, shutdown, serve) = bind_conf_server(config).await;
        let port = addr.port();

        let (status, headers, _) =
            h1_parsed(addr, &h1_host("GET", "/default", "example.test", "")).await;
        assert_eq!(status, StatusCode::FOUND);
        assert_eq!(
            headers.get(header::LOCATION).and_then(|v| v.to_str().ok()),
            Some(format!("http://example.test:{port}/target?a=1").as_str())
        );

        // Порт из Host не используется — только порт локального сокета.
        let (_, headers, _) =
            h1_parsed(addr, &h1_host("GET", "/default", "example.test:7777", "")).await;
        assert_eq!(
            headers.get(header::LOCATION).and_then(|v| v.to_str().ok()),
            Some(format!("http://example.test:{port}/target?a=1").as_str())
        );

        let (_, headers, _) = h1_parsed(addr, &h1_host("GET", "/rel", "example.test", "")).await;
        assert_eq!(
            headers.get(header::LOCATION).and_then(|v| v.to_str().ok()),
            Some("/target?a=1")
        );

        let (_, headers, _) = h1_parsed(addr, &h1_host("GET", "/noport", "example.test", "")).await;
        assert_eq!(
            headers.get(header::LOCATION).and_then(|v| v.to_str().ok()),
            Some("http://example.test/target?a=1")
        );

        // server_name_in_redirect on: первое server_name вместо Host.
        let (_, headers, _) = h1_parsed(addr, &h1_host("GET", "/sname", "other.test", "")).await;
        assert_eq!(
            headers.get(header::LOCATION).and_then(|v| v.to_str().ok()),
            Some(format!("http://primary.test:{port}/target?a=1").as_str())
        );

        let (status, headers, _) =
            h1_parsed(addr, &h1_host("GET", "/permanent", "example.test", "")).await;
        assert_eq!(status, StatusCode::MOVED_PERMANENTLY);
        assert_eq!(
            headers.get(header::LOCATION).and_then(|v| v.to_str().ok()),
            Some(format!("http://example.test:{port}/target?q=2").as_str())
        );

        // Относительный Location от upstream абсолютизируется тем же фильтром.
        let (status, headers, _) =
            h1_parsed(addr, &h1_host("GET", "/proxy", "front.test", "")).await;
        assert_eq!(status, StatusCode::FOUND);
        assert_eq!(
            headers.get(header::LOCATION).and_then(|v| v.to_str().ok()),
            Some(format!("http://front.test:{port}/moved?x=1").as_str())
        );
        let (_, headers, _) = h1_parsed(addr, &h1_host("GET", "/proxyrel", "front.test", "")).await;
        assert_eq!(
            headers.get(header::LOCATION).and_then(|v| v.to_str().ok()),
            Some("/moved?x=1")
        );

        // HTTP/2 и HTTP/3 (https-схема).
        let (status, headers, _) =
            h2_call_headers(addr, Method::GET, "/default", &[("host", "h2.test")]).await;
        assert_eq!(status, StatusCode::FOUND);
        assert_eq!(
            headers.get(header::LOCATION).and_then(|v| v.to_str().ok()),
            Some(format!("http://h2.test:{port}/target?a=1").as_str())
        );
        let (status, headers, _) =
            h3_call_headers(&h3_config, Method::GET, "/default", &[("host", "h3.test")]).await;
        assert_eq!(status, StatusCode::FOUND);
        assert_eq!(
            headers.get(header::LOCATION).and_then(|v| v.to_str().ok()),
            Some("https://h3.test:8080/target?a=1")
        );

        shutdown.cancel();
        serve.await.unwrap();
        mock.abort();
    }

    #[tokio::test]
    async fn http_core_disable_symlinks_on_from_and_default_h1_h2() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.join("dir")).unwrap();
        std::fs::write(root.join("real.txt"), b"REAL").unwrap();
        std::fs::write(root.join("dir").join("child.txt"), b"CHILD").unwrap();
        let secret = outside.path().join("secret.txt");
        std::fs::write(&secret, b"SECRET").unwrap();
        let inside = root.join("inside.txt");
        let leak = root.join("leak.txt");
        let from = root.join("from");
        let linked = {
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(root.join("real.txt"), inside.as_path()).is_ok()
                    && std::os::unix::fs::symlink(secret.as_path(), leak.as_path()).is_ok()
                    && std::os::unix::fs::symlink(root.join("dir"), from.as_path()).is_ok()
            }
            #[cfg(windows)]
            {
                std::os::windows::fs::symlink_file(root.join("real.txt"), &inside).is_ok()
                    && std::os::windows::fs::symlink_file(&secret, &leak).is_ok()
                    && std::os::windows::fs::symlink_dir(root.join("dir"), &from).is_ok()
            }
        };
        if !linked {
            // Windows без права symlink (или ОС без поддержки) — тест пропущен.
            return;
        }
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0 http2;
                        root "{root_text}";
                        location / {{ }}
                        location /on/ {{ alias "{root_text}/"; disable_symlinks on; }}
                        location /onfrom/ {{
                            alias "{root_text}/";
                            # nginx treats a quote inside an unquoted token as
                            # a literal character, so from= must be unquoted.
                            disable_symlinks on from={root_text}/from;
                        }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        // disable_symlinks off (default): ссылка внутри корня работает.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/inside.txt", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"REAL");

        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/on/real.txt", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"REAL");
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/on/inside.txt", "")).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "symlink внутри корня запрещён"
        );
        assert_ne!(body, b"REAL");
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/on/leak.txt", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(!body.windows(6).any(|w| w == b"SECRET"));
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/on/from/child.txt", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // from= исключает компоненты до указанного префикса из проверки.
        let (status, _, body) =
            h1_parsed(addr, &h1_request("GET", "/onfrom/from/child.txt", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"CHILD");
        // Ссылка вне from-префикса по-прежнему запрещена.
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/onfrom/inside.txt", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // HTTP/2: то же решение (403).
        let (status, _, _) = h2_call_headers(addr, Method::GET, "/on/inside.txt", &[]).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn http_core_disable_symlinks_if_not_owner_unix() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("real.txt"), b"REAL").unwrap();
        let link = root.join("same.txt");
        if std::os::unix::fs::symlink(root.join("real.txt"), link.as_path()).is_err() {
            return;
        }
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        location /owner/ {{ alias "{root_text}/"; disable_symlinks if_not_owner; }}
                        location /on/ {{ alias "{root_text}/"; disable_symlinks on; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;
        // Владелец ссылки и цели совпадает — if_not_owner пропускает.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/owner/same.txt", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"REAL");
        // on запрещает любую ссылку.
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/on/same.txt", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn http_core_merge_slashes_on_off_uri_locations_and_raw_request_uri_h1_h2() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(root.join("files")).unwrap();
        std::fs::write(root.join("files").join("a.txt"), b"FILE").unwrap();
        let root_text = slash_text(&root);

        for (merge_off, cases) in [
            (
                false,
                vec![
                    (
                        "//foo///bar?q=//x",
                        StatusCode::OK,
                        "exact|/foo/bar|//foo///bar?q=//x|q=//x",
                    ),
                    (
                        "/%2Ffoo///bar?q=//x",
                        StatusCode::OK,
                        "exact|/foo/bar|/%2Ffoo///bar?q=//x|q=//x",
                    ),
                    ("/re///x", StatusCode::OK, "regex|/re/x|/re///x"),
                    (
                        "/foo//bar?q=1",
                        StatusCode::OK,
                        "exact|/foo/bar|/foo//bar?q=1|q=1",
                    ),
                ],
            ),
            (
                true,
                vec![
                    (
                        "//foo///bar?q=//x",
                        StatusCode::OK,
                        "root|//foo///bar|//foo///bar?q=//x",
                    ),
                    (
                        "/%2Ffoo///bar?q=//x",
                        StatusCode::OK,
                        "root|//foo///bar|/%2Ffoo///bar?q=//x",
                    ),
                    ("/re///x", StatusCode::OK, "root|/re///x|/re///x"),
                    (
                        "/foo//bar?q=1",
                        StatusCode::OK,
                        "root|/foo//bar|/foo//bar?q=1",
                    ),
                ],
            ),
        ] {
            let merge_line = if merge_off { "merge_slashes off;" } else { "" };
            let conf = dir.path().join(if merge_off {
                "nginx-off.conf"
            } else {
                "nginx-on.conf"
            });
            std::fs::write(
                &conf,
                format!(
                    r#"
                    events {{ worker_connections 64; }}
                    http {{
                        {merge_line}
                        server {{
                            listen 127.0.0.1:0 http2;
                            root "{root_text}";
                            location = /foo/bar {{ return 200 "exact|$uri|$request_uri|$args"; }}
                            location ~ ^/re/x$ {{ return 200 "regex|$uri|$request_uri"; }}
                            location /files/ {{ }}
                            location / {{ return 200 "root|$uri|$request_uri"; }}
                        }}
                    }}
                    "#
                ),
            )
            .unwrap();
            let config = crate::config::load(&conf).unwrap();
            let (addr, shutdown, serve) = bind_conf_server(config).await;
            for (target, want_status, want_body) in cases {
                let (status, _, body) = h1_parsed(addr, &h1_request("GET", target, "")).await;
                assert_eq!(status, want_status, "{target} merge_off={merge_off}");
                assert_eq!(
                    String::from_utf8_lossy(&body),
                    want_body,
                    "{target} merge_off={merge_off}"
                );
            }
            // Статика по схлопнутому URI находится в обоих режимах (пустые
            // компоненты пути не создают файловых сегментов).
            let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/files//a.txt", "")).await;
            assert_eq!(status, StatusCode::OK, "merge_off={merge_off}");
            assert_eq!(body, b"FILE");
            // Выход из корня через .. запрещён в обоих режимах.
            for target in ["/files/../a.txt", "/files//../a.txt", "/files/%2e%2e/a.txt"] {
                let (status, _, _) = h1_parsed(addr, &h1_request("GET", target, "")).await;
                assert_eq!(
                    status,
                    StatusCode::BAD_REQUEST,
                    "{target} merge_off={merge_off}"
                );
            }
            // HTTP/2: тот же URI и тот же результат.
            let (status, _, body) = h2_call_headers(addr, Method::GET, "/re///x", &[]).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(
                String::from_utf8_lossy(&body),
                if merge_off {
                    "root|/re///x|/re///x"
                } else {
                    "regex|/re/x|/re///x"
                },
                "merge_off={merge_off}"
            );
            shutdown.cancel();
            serve.await.unwrap();
        }
    }

    #[tokio::test]
    async fn http_core_underscores_and_invalid_headers_h1_h2() {
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            r#"
            events { worker_connections 64; }
            http {
                server {
                    listen 127.0.0.1:0 http2;
                    server_name default.test;
                    root t;
                    location / { return 200 "default|$http_x_private"; }
                }
                server {
                    listen 127.0.0.1:0 http2;
                    server_name allow.test;
                    root t;
                    underscores_in_headers on;
                    location / { return 200 "allow|$http_x_private"; }
                }
                server {
                    listen 127.0.0.1:0 http2;
                    server_name strict.test;
                    root t;
                    ignore_invalid_headers off;
                    location / { return 200 "strict|$http_x_private"; }
                }
                server {
                    listen 127.0.0.1:0 http2;
                    server_name strictallow.test;
                    root t;
                    underscores_in_headers on;
                    ignore_invalid_headers off;
                    location / { return 200 "strictallow|$http_x_private"; }
                }
            }
            "#,
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        // По умолчанию underscore-заголовок отбрасывается (ignore on).
        let (status, _, body) = h1_parsed(
            addr,
            &h1_host("GET", "/", "default.test", "X_Private: secret\r\n"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"default|");

        // underscores_in_headers on — заголовок виден как $http_x_private.
        let (status, _, body) = h1_parsed(
            addr,
            &h1_host("GET", "/", "allow.test", "X_Private: secret\r\n"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"allow|secret");

        // ignore_invalid_headers off + underscores off → 400 на underscore.
        let (status, _, _) = h1_parsed(
            addr,
            &h1_host("GET", "/", "strict.test", "X_Private: secret\r\n"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _, body) = h1_parsed(addr, &h1_host("GET", "/", "strict.test", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"strict|");

        // underscore разрешён, но другой невалидный символ имени (`.`) — нет.
        let (status, _, body) = h1_parsed(
            addr,
            &h1_host("GET", "/", "strictallow.test", "X_Private: secret\r\n"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"strictallow|secret");
        let (status, _, _) = h1_parsed(
            addr,
            &h1_host("GET", "/", "strictallow.test", "X.Bad: nope\r\n"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _, body) = h1_parsed(
            addr,
            &h1_host("GET", "/", "default.test", "X.Bad: nope\r\n"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"default|");

        // HTTP/2: та же политика.
        let (status, _, body) = h2_call_headers(
            addr,
            Method::GET,
            "/",
            &[("host", "allow.test"), ("x_private", "secret")],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"allow|secret");
        let (status, _, body) = h2_call_headers(
            addr,
            Method::GET,
            "/",
            &[("host", "default.test"), ("x_private", "secret")],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"default|");
        let (status, _, _) = h2_call_headers(
            addr,
            Method::GET,
            "/",
            &[("host", "strict.test"), ("x_private", "secret")],
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn http_core_chunked_transfer_encoding_off_buffers_with_content_length() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(&root).unwrap();
        let plain = "chunked transfer body ".repeat(200);
        std::fs::write(root.join("big.txt"), &plain).unwrap();
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    gzip on;
                    gzip_min_length 16;
                    gzip_types text/plain;
                    server {{
                        listen 127.0.0.1:0 http2;
                        root "{root_text}";
                        location / {{ }}
                        location /off/ {{ alias "{root_text}/"; chunked_transfer_encoding off; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        let accept = "Accept-Encoding: gzip\r\n";
        // on (default): гипер использует chunked для неизвестной длины gzip-тела.
        let (status, headers, body) = h1_parsed(addr, &h1_request("GET", "/big.txt", accept)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers
                .get(header::TRANSFER_ENCODING)
                .and_then(|v| v.to_str().ok()),
            Some("chunked")
        );
        assert!(headers.get(header::CONTENT_LENGTH).is_none());
        assert_eq!(
            headers
                .get(header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok()),
            Some("gzip")
        );
        assert_eq!(gunzip_body(&body), plain.as_bytes());

        // off: нет Transfer-Encoding, тело буферизовано и получает Content-Length.
        let (status, headers, body) =
            h1_parsed(addr, &h1_request("GET", "/off/big.txt", accept)).await;
        assert_eq!(status, StatusCode::OK);
        assert!(headers.get(header::TRANSFER_ENCODING).is_none());
        assert_eq!(
            headers
                .get(header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok()),
            Some("gzip")
        );
        assert_eq!(
            headers
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok()),
            Some(body.len().to_string().as_str())
        );
        assert_eq!(gunzip_body(&body), plain.as_bytes());

        // Без gzip (Content-Length известен) поведение не меняется.
        let (status, headers, body) = h1_parsed(addr, &h1_request("GET", "/off/big.txt", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(headers.get(header::TRANSFER_ENCODING).is_none());
        assert_eq!(
            headers
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok()),
            Some(plain.len().to_string().as_str())
        );
        assert_eq!(body, plain.as_bytes());

        // HEAD при off: без chunked и без тела.
        let (status, headers, body) =
            h1_parsed(addr, &h1_request("HEAD", "/off/big.txt", accept)).await;
        assert_eq!(status, StatusCode::OK);
        assert!(headers.get(header::TRANSFER_ENCODING).is_none());
        assert!(body.is_empty());

        // HTTP/2 не использует chunked в любом случае; off не ломает gzip.
        let (status, headers, body) = h2_call_headers(
            addr,
            Method::GET,
            "/off/big.txt",
            &[("accept-encoding", "gzip")],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(headers.get(header::TRANSFER_ENCODING).is_none());
        assert_eq!(
            headers
                .get(header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok()),
            Some("gzip")
        );
        assert_eq!(gunzip_body(&body), plain.as_bytes());
        let (status, _, body) = h2_call_headers(addr, Method::GET, "/off/big.txt", &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, plain.as_bytes());

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn http_core_recursive_error_pages_bounded_chains() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(root.join("chain").join("emptydir")).unwrap();
        std::fs::create_dir_all(root.join("chain-off").join("emptydir")).unwrap();
        std::fs::write(root.join("e404.html"), b"E404").unwrap();
        std::fs::write(root.join("e500.html"), b"E500").unwrap();
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0 http2;
                        root "{root_text}";
                        error_page 404 /e404.html;
                        location /plain {{ }}
                        location /rec {{
                            recursive_error_pages on;
                            error_page 404 /missing.html;
                            error_page 500 /e500.html;
                        }}
                        location /rec-off {{
                            error_page 404 /missing.html;
                            error_page 500 /e500.html;
                        }}
                        location /chain {{
                            recursive_error_pages on;
                            error_page 403 /missing403.html;
                            error_page 404 /e404.html;
                            error_page 500 /e500.html;
                        }}
                        location /chain-off {{
                            error_page 403 /missing403.html;
                            error_page 404 /e404.html;
                            error_page 500 /e500.html;
                        }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        // Существующий файл error_page: прежнее поведение (404 + тело файла).
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/plain/nothere.txt", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body, b"E404");

        // Без recursive_error_pages: ошибка цели error_page не рекурсирует.
        let (status, _, body) =
            h1_parsed(addr, &h1_request("GET", "/rec-off/nothere.txt", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(!body.windows(4).any(|w| w == b"E500"));
        let (status, _, body) =
            h1_parsed(addr, &h1_request("GET", "/chain-off/emptydir/", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(!body.windows(4).any(|w| w == b"E404"));

        // recursive on: 404 → отсутствующая страница (again 404) ... → после
        // исчерпания переходов — error_page 500.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/rec/nothere.txt", "")).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body, b"E500");

        // recursive on: 403 → отсутствующая 403-страница → 404 → error_page 404.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/chain/emptydir/", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body, b"E404");

        // Тот же рекурсивный переход по HTTP/2.
        let (status, body) = h2_call(addr, Method::GET, "/chain/emptydir/").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body, b"E404");

        shutdown.cancel();
        serve.await.unwrap();
    }

    /// BODY-01: chunked-тело без Content-Length проверяется по фактически
    /// прочитанным байтам на путях, которые тело не используют: статика,
    /// `return` и ответ об ошибке (404). Content-Length проверяется по
    /// заголовку до чтения (граница ровно `client_max_body_size` разрешена).
    #[tokio::test]
    async fn chunked_body_limit_is_enforced_on_static_return_and_error_paths() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(root.join("static")).unwrap();
        std::fs::write(root.join("static").join("plain.txt"), b"ok").unwrap();
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    client_max_body_size 4;
                    server {{
                        listen 127.0.0.1:0;
                        root "{}";
                        location /static/ {{ }}
                        location /ret {{ return 200 "ok"; }}
                    }}
                }}
                "#,
                slash_text(&root)
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        for path in ["/static/plain.txt", "/ret", "/missing.txt"] {
            let request = format!(
                "GET {path} HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nabcde\r\n0\r\n\r\n"
            );
            let (status, _, body) = h1_parsed(addr, &request).await;
            assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{path}: {body:?}");
        }

        // Ровно лимит (4 байта) проходит, 5 — 413 ещё по Content-Length до чтения.
        let exact = "GET /static/plain.txt HTTP/1.1\r\nHost: t\r\nContent-Length: 4\r\nConnection: close\r\n\r\nabcd";
        let (status, _, body) = h1_parsed(addr, exact).await;
        assert_eq!(status, StatusCode::OK, "{body:?}");
        assert_eq!(body, b"ok");

        let over = "GET /ret HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nConnection: close\r\n\r\n";
        let (status, _, body) = h1_parsed(addr, over).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body:?}");

        let chunked_exact = "GET /static/plain.txt HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\nabcd\r\n0\r\n\r\n";
        let (status, _, body) = h1_parsed(addr, chunked_exact).await;
        assert_eq!(status, StatusCode::OK, "{body:?}");
        assert_eq!(body, b"ok");

        shutdown.cancel();
        serve.await.unwrap();
    }

    /// `client_max_body_size 0` отключает проверку: большой chunked-поток
    /// на пути `return` дочитывается и не даёт 413.
    #[tokio::test]
    async fn client_max_body_size_zero_disables_chunked_limit() {
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            r#"
            events { worker_connections 64; }
            http {
                client_max_body_size 0;
                server {
                    listen 127.0.0.1:0;
                    root t;
                    location /ret { return 200 "ok"; }
                }
            }
            "#,
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        assert_eq!(config.max_body_bytes, u64::MAX);
        let (addr, shutdown, serve) = bind_conf_server(config).await;
        let body = "z".repeat(32 * 1024);
        let request = format!(
            "GET /ret HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            body.len(),
            body
        );
        let (status, _, response_body) = h1_parsed(addr, &request).await;
        assert_eq!(status, StatusCode::OK, "{response_body:?}");
        assert_eq!(response_body, b"ok");
        shutdown.cancel();
        serve.await.unwrap();
    }

    /// `client_max_body_size 0` отключает только лимит входного тела: фильтры
    /// ответа (sub_filter/body edit и gunzip) остаются ограничены безопасным
    /// `max_response_body_bytes` (1 MiB по умолчанию для этого случая).
    #[tokio::test]
    async fn client_max_body_size_zero_keeps_response_filter_cap() {
        const CAP: u64 = 1024 * 1024;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        let mut page = vec![b'a'; usize::try_from(CAP + 1).unwrap()];
        page[..3].copy_from_slice(b"foo");
        std::fs::write(root.join("big.html"), &page).unwrap();

        let plain = vec![b'a'; usize::try_from(CAP + 1).unwrap()];
        let compressed = gzip_fixture(&plain);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = listener.local_addr().unwrap();
        let payload = compressed.clone();
        let upstream_task = tokio::spawn(async move {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut head = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                let Ok(n) = socket.read(&mut tmp).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                head.extend_from_slice(&tmp[..n]);
                if head.windows(4).any(|part| part == b"\r\n\r\n") {
                    break;
                }
            }
            let mut wire = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            )
            .into_bytes();
            wire.extend_from_slice(&payload);
            let _ = socket.write_all(&wire).await;
        });

        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    client_max_body_size 0;
                    proxy_connect_timeout 2s;
                    proxy_read_timeout 5s;
                    proxy_send_timeout 2s;
                    server {{
                        listen 127.0.0.1:0;
                        root "{}";
                        location / {{
                            sub_filter foo BAR;
                            sub_filter_once on;
                        }}
                        location /gzip {{
                            gunzip on;
                            proxy_pass http://{upstream};
                        }}
                    }}
                }}
                "#,
                slash_text(&root)
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        assert_eq!(config.max_body_bytes, u64::MAX);
        assert_eq!(config.max_response_body_bytes, CAP);
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        let (status, _, body) = h1_parsed(
            addr,
            "GET /big.html HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "body_len={}", body.len());
        assert_eq!(
            body.len(),
            page.len(),
            "oversized ответ не должен буферизоваться"
        );
        assert!(
            body.starts_with(b"foo"),
            "sub_filter не должен применяться к ответу сверх безопасного cap"
        );

        let (status, _, body) = h1_parsed(
            addr,
            "GET /gzip HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "gunzip сверх cap должен отклоняться"
        );
        assert!(
            body.len() < 1024,
            "gunzip-бомба не должна разжиматься без ограничения: {} байт",
            body.len()
        );

        shutdown.cancel();
        serve.await.unwrap();
        upstream_task.await.unwrap();
    }

    #[test]
    fn absorb_h3_body_joins_chunks_and_rejects_limits_and_short_reads() {
        let chunks = [Ok(Some(&b"ab"[..])), Ok(Some(&b"c"[..])), Ok(None)];
        assert_eq!(absorb_h3_body(&chunks, None, 10).unwrap(), b"abc".to_vec());
        assert_eq!(
            absorb_h3_body(&[Ok(Some(&b"abcde"[..]))], None, 4),
            Err(H3BodyFail::Limit)
        );
        assert_eq!(
            absorb_h3_body(&[Ok(Some(&b"abcd"[..]))], Some(9), 4),
            Err(H3BodyFail::Limit)
        );
        assert_eq!(
            absorb_h3_body(&[Err(())], None, 10),
            Err(H3BodyFail::Closed)
        );
        assert_eq!(
            absorb_h3_body(&[Ok(Some(&b"a"[..])), Ok(None)], Some(2), 10),
            Err(H3BodyFail::Closed)
        );
        assert_eq!(
            absorb_h3_body(&[Ok(None)], None, 10).unwrap(),
            Vec::<u8>::new()
        );
    }

    #[tokio::test]
    async fn read_h3_request_body_times_out_when_recv_never_completes() {
        let result =
            read_h3_request_body(std::future::pending, None, 10, Duration::from_millis(20)).await;
        assert_eq!(result, Err(H3BodyFail::Timeout));
    }

    #[tokio::test]
    async fn http3_buffered_proxy_forwards_body() {
        use http_body_util::BodyExt as _;
        use std::sync::atomic::AtomicBool;

        async fn read_upstream(sock: &mut tokio::net::TcpStream) -> (String, String, Vec<u8>) {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            let header_end = loop {
                let n = sock.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let head = String::from_utf8_lossy(&buf[..header_end - 4]).to_string();
            let mut content_length = 0usize;
            for line in head.split("\r\n").skip(1) {
                let lower = line.to_ascii_lowercase();
                if let Some(value) = lower.strip_prefix("content-length:") {
                    content_length = value.trim().parse().unwrap_or(0);
                }
            }
            let mut body = buf[header_end..].to_vec();
            while body.len() < content_length {
                let n = sock.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                body.extend_from_slice(&tmp[..n]);
            }
            body.truncate(content_length);
            let request_line = head.split("\r\n").next().unwrap_or("");
            let mut parts = request_line.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let path = parts.next().unwrap_or("").to_string();
            (method, path, body)
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&seen);
        tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let item = read_upstream(&mut sock).await;
                recorded.lock().unwrap().push(item);
                sock.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                )
                .await
                .unwrap();
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        location / {{ proxy_pass http://127.0.0.1:{port}; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let live = extra::Live::new();
        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:8080".parse().unwrap();

        let post = Request::builder()
            .method(Method::POST)
            .uri("/")
            .header(header::CONTENT_LENGTH, "2")
            .body(())
            .unwrap();
        let (response, _) = answer_h3_inner(
            post,
            Bytes::from_static(b"hi"),
            7,
            peer,
            local,
            &config,
            &config.sites,
            &live,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let post_body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(post_body.as_ref(), b"ok");

        let get = Request::builder()
            .method(Method::GET)
            .uri("/")
            .body(())
            .unwrap();
        let (response, _) = answer_h3_inner(
            get,
            Bytes::new(),
            7,
            peer,
            local,
            &config,
            &config.sites,
            &live,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let got = seen.lock().unwrap().clone();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].0, "POST");
        assert_eq!(got[0].1, "/");
        assert_eq!(got[0].2, b"hi");
        assert_eq!(got[1].0, "GET");
        assert_eq!(got[1].2, b"");

        let limited = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let limited_port = limited.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&accepted);
        let accept = tokio::spawn(async move {
            if tokio::time::timeout(Duration::from_millis(200), limited.accept())
                .await
                .is_ok()
            {
                flag.store(true, Ordering::Relaxed);
            }
        });
        let limit_dir = tempfile::tempdir().unwrap();
        let limit_conf = limit_dir.path().join("nginx.conf");
        std::fs::write(
            &limit_conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    client_max_body_size 4;
                    server {{
                        listen 127.0.0.1:0;
                        location / {{ proxy_pass http://127.0.0.1:{limited_port}; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let limited_config = crate::config::load(&limit_conf).unwrap();
        let too_big = Request::builder()
            .method(Method::POST)
            .uri("/")
            .header(header::CONTENT_LENGTH, "5")
            .body(())
            .unwrap();
        let (response, _) = answer_h3_inner(
            too_big,
            Bytes::from_static(b"hello"),
            7,
            peer,
            local,
            &limited_config,
            &limited_config.sites,
            &live,
        )
        .await;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        accept.await.unwrap();
        assert!(!accepted.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn http3_grpc_forwards_body_and_keeps_trailers() {
        use http_body_util::BodyExt as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::<u8>::new()));
        let recorded = Arc::clone(&seen);
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut connection = h2::server::handshake(socket).await.unwrap();
            let Some(Ok((request, mut respond))) = connection.accept().await else {
                return;
            };
            let (_parts, mut body) = request.into_parts();
            let mut payload = Vec::new();
            while let Some(chunk) = body.data().await {
                let Ok(chunk) = chunk else { break };
                let _ = body.flow_control().release_capacity(chunk.len());
                payload.extend_from_slice(&chunk);
            }
            *recorded.lock().unwrap() = payload;
            let response = Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let mut send = respond.send_response(response, false).unwrap();
            send.send_data(Bytes::from_static(b"pong"), false).unwrap();
            let mut trailers = HeaderMap::new();
            trailers.insert("grpc-status", "0".parse().unwrap());
            send.send_trailers(trailers).unwrap();
            while connection.accept().await.is_some() {}
        });

        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        location / {{ grpc_pass grpc://127.0.0.1:{port}; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let live = extra::Live::new();
        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let request = Request::builder()
            .method(Method::POST)
            .uri("/demo.Svc/Call")
            .header(header::CONTENT_TYPE, "application/grpc")
            .header(header::CONTENT_LENGTH, "4")
            .body(())
            .unwrap();
        let (response, _) = answer_h3_inner(
            request,
            Bytes::from_static(b"ping"),
            7,
            peer,
            local,
            &config,
            &config.sites,
            &live,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = response.into_body();
        let mut data = Vec::new();
        let mut status = None;
        while let Some(frame) = body.frame().await {
            let frame = frame.unwrap();
            if let Some(chunk) = frame.data_ref() {
                data.extend_from_slice(chunk);
            } else if let Some(trailers) = frame.trailers_ref() {
                status = trailers
                    .get("grpc-status")
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_string);
            }
        }
        assert_eq!(data, b"pong");
        assert_eq!(status.as_deref(), Some("0"));
        assert_eq!(seen.lock().unwrap().as_slice(), b"ping");
    }

    #[tokio::test]
    async fn http3_fastcgi_forwards_buffered_body() {
        use http_body_util::BodyExt as _;

        fn fcgi_record(kind: u8, content: &[u8]) -> Vec<u8> {
            let pad = (8 - (content.len() % 8)) % 8;
            let mut out = vec![1, kind, 0, 1];
            out.extend_from_slice(&(content.len() as u16).to_be_bytes());
            out.push(pad as u8);
            out.push(0);
            out.extend_from_slice(content);
            out.resize(out.len() + pad, 0);
            out
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::<u8>::new()));
        let recorded = Arc::clone(&seen);
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut raw = Vec::new();
            let mut tmp = [0u8; 1024];
            loop {
                let n = socket.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&tmp[..n]);
                if raw
                    .windows(8)
                    .any(|window| window == [1, 5, 0, 1, 0, 0, 0, 0])
                {
                    break;
                }
            }
            *recorded.lock().unwrap() = raw;
            let page =
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\n\r\nfast-body";
            let mut reply = fcgi_record(6, page.as_bytes());
            reply.extend(fcgi_record(3, &[0, 0, 0, 0, 0, 0, 0, 0]));
            socket.write_all(&reply).await.unwrap();
        });

        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        location / {{ fastcgi_pass 127.0.0.1:{port}; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let live = extra::Live::new();
        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let request = Request::builder()
            .method(Method::POST)
            .uri("/app")
            .header(header::CONTENT_LENGTH, "4")
            .body(())
            .unwrap();
        let (response, _) = answer_h3_inner(
            request,
            Bytes::from_static(b"ping"),
            7,
            peer,
            local,
            &config,
            &config.sites,
            &live,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), b"fast-body");
        let recorded = seen.lock().unwrap().clone();
        let dump = String::from_utf8_lossy(&recorded);
        assert!(dump.contains("ping"), "{dump}");
    }

    #[tokio::test]
    async fn http3_ignore_client_abort_drains_upstream_when_route_is_cancelled() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let wrote = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ready = Arc::clone(&started);
        let go = Arc::clone(&release);
        let flag = Arc::clone(&wrote);
        let upstream = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let mut got = Vec::new();
            loop {
                let n = sock.read(&mut buf).await.unwrap();
                assert!(n > 0);
                got.extend_from_slice(&buf[..n]);
                if got.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            ready.notify_one();
            go.notified().await;
            let payload = vec![b'x'; 64 * 1024];
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            let exchange = async {
                sock.write_all(head.as_bytes()).await?;
                sock.write_all(&payload).await?;
                let mut tmp = [0u8; 1];
                let n = sock.read(&mut tmp).await?;
                Ok::<usize, std::io::Error>(n)
            };
            if tokio::time::timeout(Duration::from_secs(2), exchange)
                .await
                .is_ok_and(|result| matches!(result, Ok(0)))
            {
                flag.store(true, Ordering::Relaxed);
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        location / {{
                            proxy_pass http://127.0.0.1:{port};
                            proxy_ignore_client_abort on;
                        }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let live = extra::Live::new();
        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let request = Request::builder()
            .method(Method::POST)
            .uri("/")
            .header(header::CONTENT_LENGTH, "2")
            .body(())
            .unwrap();
        let route = tokio::spawn(async move {
            answer_h3_inner(
                request,
                Bytes::from_static(b"hi"),
                7,
                peer,
                local,
                &config,
                &config.sites,
                &live,
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(2), started.notified())
            .await
            .unwrap();
        route.abort();
        release.notify_one();
        upstream.await.unwrap();
        assert!(
            wrote.load(Ordering::Relaxed),
            "апстрим должен дописать тело после отмены маршрута"
        );
    }
}
