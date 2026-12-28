use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::{header, Method, Request, Response, StatusCode, Version};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::config::{Config, Site};
use crate::extra;
use crate::reply::{self, OutMeta};
use crate::trace;

use super::{
    access_body, acme_challenge_lookup, build_log_snapshot, challenge_response, check_limits,
    content_length, finalize_core_response, host_name, note_span, prepare_h1_trailers,
    protocol_version, reply_for, route, sanitize_headers, select_site, start_http_root,
    take_static_stream, text_response, AccessBody, AccessFields, AccessMode, AccessOutcome,
    AccessPath, AccessStats, Ask, LogContext, Noted, RespBody, Routed, Scope, H3_TUNNEL,
};

/// Обрыв чтения тела HTTP/3. Апстрим при этом не открывается.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum H3BodyFail {
    Limit,
    Timeout,
    Closed,
}

impl H3BodyFail {
    pub(super) fn status(self) -> StatusCode {
        match self {
            Self::Limit => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Timeout => StatusCode::REQUEST_TIMEOUT,
            Self::Closed => StatusCode::BAD_REQUEST,
        }
    }
}

pub(super) type H3RecvFuture = Pin<Box<dyn Future<Output = Result<Option<Bytes>, ()>> + Send>>;
pub(super) type H3Recv = Arc<dyn Fn() -> H3RecvFuture + Send + Sync>;

pub(super) struct H3Stream {
    recv: H3Recv,
    declared: Option<u64>,
    consumed: AtomicBool,
}

#[derive(Clone)]
pub(super) enum H3Body {
    Buffered(Bytes),
    Stream(Arc<H3Stream>),
}

impl From<Bytes> for H3Body {
    fn from(body: Bytes) -> Self {
        Self::Buffered(body)
    }
}

impl H3Body {
    pub(super) fn stream(recv: H3Recv, declared: Option<u64>) -> Self {
        Self::Stream(Arc::new(H3Stream {
            recv,
            declared,
            consumed: AtomicBool::new(false),
        }))
    }

    pub(super) async fn collect(
        &self,
        max: u64,
        read_timeout: Duration,
    ) -> Result<Bytes, H3BodyFail> {
        match self {
            Self::Buffered(body) => {
                if body.len() as u64 > max {
                    Err(H3BodyFail::Limit)
                } else {
                    Ok(body.clone())
                }
            }
            Self::Stream(stream) => {
                if stream.consumed.swap(true, Ordering::AcqRel) {
                    return Err(H3BodyFail::Closed);
                }
                read_h3_request_body(|| (*stream.recv)(), stream.declared, max, read_timeout).await
            }
        }
    }

    pub(super) async fn drain(&self, max: u64, read_timeout: Duration) -> Result<(), H3BodyFail> {
        match self {
            Self::Buffered(body) => {
                if body.len() as u64 > max {
                    Err(H3BodyFail::Limit)
                } else {
                    Ok(())
                }
            }
            Self::Stream(stream) => {
                if stream.consumed.swap(true, Ordering::AcqRel) {
                    return Ok(());
                }
                drain_h3_request_body(|| (*stream.recv)(), stream.declared, max, read_timeout).await
            }
        }
    }
}

/// Собрать тело из уже полученных чанков. `Ok(None)` — конец потока.
#[allow(dead_code)] // вызывается только из тестов
pub(super) fn absorb_h3_body(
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
pub(super) async fn read_h3_request_body<F, Fut>(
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

/// Дочитать тело HTTP/3 до конца, не сохраняя его. Лимит и таймаут
/// срабатывают на очередном чанке, не после полного чтения.
pub(super) async fn drain_h3_request_body<F, Fut>(
    mut recv: F,
    declared: Option<u64>,
    max: u64,
    read_timeout: Duration,
) -> Result<(), H3BodyFail>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<Option<Bytes>, ()>>,
{
    if matches!(declared, Some(declared) if declared > max) {
        return Err(H3BodyFail::Limit);
    }
    let mut total = 0u64;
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
        total = total.saturating_add(chunk.len() as u64);
        if total > max {
            return Err(H3BodyFail::Limit);
        }
    }
    if matches!(declared, Some(declared) if declared != total) {
        return Err(H3BodyFail::Closed);
    }
    Ok(())
}

/// Одно соединение QUIC: файлы того же сайта и того же корня, затем `reply::polish`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_h3(
    connection: quinn::Connection,
    peer: SocketAddr,
    config: Arc<Config>,
    sites: Arc<[Site]>,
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
    let phase = super::phase::PhaseGuard::enter_reading(Arc::clone(&live));
    let mut tasks = JoinSet::new();
    loop {
        if tasks.is_empty() {
            phase.waiting();
        }
        tokio::select! {
            () = shutdown.cancelled() => break,
            next = h3.accept() => {
                match next {
                    Ok(Some(resolver)) => {
                        phase.reading();
                        let config = Arc::clone(&config);
                        let sites = Arc::clone(&sites);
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
                                        config.write_timeout,
                                    )
                                    .await;
                                    return;
                                }
                                Ok(declared) => declared,
                            };
                            // Поток живёт в слоте, чтобы recv был 'static: тело читается
                            // только после access-фазы и маршрутизации.
                            let slot = Arc::new(tokio::sync::Mutex::new(Some(stream)));
                            // CONNECT держит поток открытым: тело туннеля приходит после 200.
                            // Остальные запросы собирают тело по требованию; *_request_buffering off на HTTP/3 не стримит.
                            let body = if connect {
                                H3Body::Buffered(Bytes::new())
                            } else {
                                let reading = Arc::clone(&slot);
                                let recv: H3Recv = Arc::new(move || -> H3RecvFuture {
                                    let reading = Arc::clone(&reading);
                                    Box::pin(async move {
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
                                    })
                                });
                                H3Body::stream(recv, declared)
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
                                    let Some(stream) = slot.lock().await.take() else {
                                        return;
                                    };
                                    if let Some(tunnel) = tunnel {
                                        let _ = write_h3_connect(stream, response, tunnel).await;
                                    } else {
                                        let _ = write_h3(stream, response, config.write_timeout)
                                            .await;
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
    drop(phase);
}

#[allow(clippy::too_many_arguments)]
async fn answer_h3(
    request: Request<()>,
    body: H3Body,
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
    let error_log = reply_for(request.headers(), sites, request.uri().path())
        .error_log
        .clone();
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
pub(super) async fn answer_h3_inner(
    mut request: Request<()>,
    body: impl Into<H3Body>,
    request_id: u64,
    peer: SocketAddr,
    local: SocketAddr,
    config: &Config,
    sites: &[Site],
    live: &extra::Live,
) -> (Response<RespBody>, AccessFields) {
    let body = body.into();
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
    let ambiguous_request = request.headers().get_all(header::HOST).iter().count() > 1
        || request
            .headers()
            .get_all(header::CONTENT_LENGTH)
            .iter()
            .count()
            > 1
        || request.headers().contains_key(header::TRANSFER_ENCODING)
        || (request.headers().contains_key(header::CONTENT_LENGTH)
            && request.headers().contains_key(header::TRANSFER_ENCODING));
    let invalid_headers = sanitize_headers(request.headers_mut(), &header_core);
    let ask = Ask {
        method: method.clone(),
        uri: request.uri().clone(),
        headers: request.headers().clone(),
    };
    let headers = &ask.headers;
    let mut limits = trace::start_child("http.limits", trace::SpanKind::Internal);
    if limits.is_recording() {
        limits.set_i64(
            "limit.max_body",
            i64::try_from(config.max_body_bytes).unwrap_or(i64::MAX),
        );
    }
    let limited = check_limits(headers, config.max_body_bytes).err();
    if let Some(status) = limited {
        if limits.is_recording() {
            limits.set_i64("http.response.status_code", i64::from(status.as_u16()));
        }
        limits.record_error("limit");
    }
    limits.finish();
    let drain_body = !invalid_headers && limited.is_none();
    let mut routed = if ambiguous_request || invalid_headers {
        Routed {
            response: text_response(StatusCode::BAD_REQUEST),
            reply: reply_for(headers, sites, &path),
            proxied: false,
            auth_vars: HashMap::new(),
            otel: None,
        }
    } else {
        match limited {
            Some(status) => Routed {
                response: text_response(status),
                reply: reply_for(headers, sites, &path),
                proxied: false,
                auth_vars: HashMap::new(),
                otel: None,
            },
            None => match acme_challenge_lookup(&config.challenges, &method, &path) {
                Some(body) => Routed {
                    response: challenge_response(&method, body),
                    reply: reply_for(headers, sites, &path),
                    proxied: false,
                    auth_vars: HashMap::new(),
                    otel: None,
                },
                None if acme_on && path.starts_with("/.well-known/acme-challenge/") => Routed {
                    response: text_response(StatusCode::NOT_FOUND),
                    reply: reply_for(headers, sites, &path),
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
                            read_timeout: config.body_timeout,
                            https: true,
                            http_vars: &config.http_vars,
                            files_only: true,
                            h3_body: body.clone(),
                            live,
                        },
                    ))
                    .await
                }
            },
        }
    };
    if drain_body {
        if let Err(fail) = body.drain(config.max_body_bytes, config.body_timeout).await {
            routed = Routed {
                response: text_response(fail.status()),
                reply: routed.reply,
                proxied: false,
                auth_vars: routed.auth_vars,
                otel: routed.otel,
            };
        }
    }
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
            headers,
            proxied: routed.proxied,
        },
        &reply,
        config.max_response_body_bytes,
    )
    .await;
    finalize_core_response(&mut response, &reply, headers, true, local, sites);
    response = prepare_h1_trailers(
        response,
        &reply,
        &method,
        Version::HTTP_3,
        config.max_response_body_bytes,
    )
    .await;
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
            headers,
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
            headers,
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

async fn write_h3<S>(
    mut stream: h3::server::RequestStream<S, Bytes>,
    response: Response<AccessBody>,
    write_timeout: Duration,
) -> Result<(), ()>
where
    S: h3::quic::SendStream<Bytes>,
{
    let (out, mut body) = h3_parts(response);
    let result = async {
        tokio::time::timeout(write_timeout, stream.send_response(out))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        while let Some(next) = body.frame().await {
            let frame = next.map_err(|_| ())?;
            if frame.is_data() {
                let Ok(data) = frame.into_data() else {
                    continue;
                };
                tokio::time::timeout(write_timeout, stream.send_data(data))
                    .await
                    .map_err(|_| ())?
                    .map_err(|_| ())?;
            } else if frame.is_trailers() {
                let Ok(trailers) = frame.into_trailers() else {
                    continue;
                };
                tokio::time::timeout(write_timeout, stream.send_trailers(trailers))
                    .await
                    .map_err(|_| ())?
                    .map_err(|_| ())?;
            }
        }
        tokio::time::timeout(write_timeout, stream.finish())
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        Ok::<(), ()>(())
    }
    .await;
    if result.is_err() {
        stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
        drop(body);
        return Err(());
    }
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
