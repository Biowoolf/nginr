use std::io::{self, ErrorKind};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body, Incoming};
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Response, StatusCode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{timeout, Instant};

use crate::http::{text_response, RespBody};

use super::fastcgi::{
    fastcgi_response, read_fcgi, read_fcgi_stream_head, stream_fcgi_body, with_optional_context,
    FcgiStreamBody, FcgiStreamHead,
};
use super::memcached::read_memcached;
use super::observe::{
    finish_traced, outcome_for_failure, outcome_for_io_fail, usize_i64, AppOutcome, AttemptTrace,
    ResponseTrace,
};
use super::response::{
    bytes_response, http_stream_body, parse_response_head, read_http, read_http_head,
    stream_http_body, stream_response,
};
use super::{App, Endpoint, Kind};

pub(super) const MAX_HEADER: usize = 64 * 1024;
pub(super) const MAX_REPLY: usize = 8 * 1024 * 1024;
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Fail {
    Timeout,
    Error,
    /// Memcached sent a syntactically invalid response (nginx
    /// `invalid_response` / `NGX_HTTP_UPSTREAM_FT_INVALID_HEADER`).
    InvalidResponse,
    /// FastCGI/SCGI/uWSGI sent a malformed response header before the
    /// response was accepted (nginx `invalid_header`). Kept separate from
    /// `Error`/`InvalidResponse`: retries only when that flag is configured.
    InvalidHeader,
    /// Memcached `END` without a VALUE (nginx `not_found`, HTTP 404).
    NotFound,
}

pub(super) struct Miss {
    pub(super) fail: Fail,
    pub(super) sent: bool,
    pub(super) saw_response: bool,
}

pub(super) struct Outgoing {
    pub(super) prelude: Vec<u8>,
    pub(super) body: Bytes,
    pub(super) epilogue: Vec<u8>,
    /// Expanded memcached key; used to validate the `VALUE <key>` response.
    pub(super) memcached_key: Option<String>,
}

/// Соединение с приложением: обычный TCP или Unix domain socket. Оба
/// варианта реализуют AsyncRead/AsyncWrite, поэтому FastCGI/SCGI/uwsgi/
/// memcached-код и пул не зависят от транспорта.
#[derive(Debug)]
pub(crate) enum Stream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Tcp(stream) => Pin::new(stream).poll_read(cx, buf),
            #[cfg(unix)]
            Stream::Unix(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Stream::Tcp(stream) => Pin::new(stream).poll_write(cx, buf),
            #[cfg(unix)]
            Stream::Unix(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Tcp(stream) => Pin::new(stream).poll_flush(cx),
            #[cfg(unix)]
            Stream::Unix(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Tcp(stream) => Pin::new(stream).poll_shutdown(cx),
            #[cfg(unix)]
            Stream::Unix(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

pub(super) async fn connect_endpoint(
    addr: &Endpoint,
    bind: Option<crate::proxy::ProxyBind>,
    socket_keepalive: bool,
) -> io::Result<Stream> {
    match addr {
        Endpoint::Tcp(addr) => {
            let stream = crate::proxy::connect_upstream(*addr, bind, socket_keepalive).await?;
            crate::http::disable_nagle(&stream);
            Ok(Stream::Tcp(stream))
        }
        Endpoint::Unix(path) => {
            #[cfg(unix)]
            {
                Ok(Stream::Unix(tokio::net::UnixStream::connect(path).await?))
            }
            #[cfg(not(unix))]
            {
                let _ = path;
                Err(io::Error::new(
                    ErrorKind::Unsupported,
                    "unix domain sockets are not supported on this platform",
                ))
            }
        }
    }
}

/// Per-request retry budget for `fastcgi_next_upstream_tries` and
/// `fastcgi_next_upstream_timeout`. `tries == 0` and `timeout == Zero` mean
/// "no limit" (nginx defaults). The first attempt is always allowed; both
/// limits only gate retries, including the pooled-stale-connection retry.
pub(super) struct RetryBudget {
    started: std::time::Instant,
    tries: u32,
    max_tries: u32,
    timeout: Duration,
}

impl RetryBudget {
    pub(super) fn new(app: &App) -> Self {
        Self {
            started: std::time::Instant::now(),
            tries: 0,
            max_tries: app.next_upstream_tries,
            timeout: app.next_upstream_timeout,
        }
    }

    /// Whether one more attempt (a retry) is allowed right now.
    pub(super) fn retry_allowed(&self) -> bool {
        if self.max_tries != 0 && self.tries >= self.max_tries {
            return false;
        }
        if !self.timeout.is_zero() && self.started.elapsed() >= self.timeout {
            return false;
        }
        true
    }

    /// Account for one actual upstream attempt.
    pub(super) fn record(&mut self) {
        self.tries = self.tries.saturating_add(1);
    }
}

pub(super) fn may_retry(miss: &Miss, app: &App) -> bool {
    let allowed = match miss.fail {
        Fail::Timeout => app.next_timeout,
        Fail::Error => app.next_error,
        Fail::InvalidResponse => app.next_invalid_response,
        Fail::InvalidHeader => app.next_invalid_header,
        Fail::NotFound => app.next_not_found,
    };
    if !allowed {
        return false;
    }
    // A 404 FROM `END` is a complete, header-only upstream reply: nginx may
    // still pass the request to the next server.
    if miss.fail == Fail::NotFound {
        return true;
    }
    // Once a VALUE header was accepted nginx has already sent the response
    // headers to the client; a later error cannot be retried.
    if miss.saw_response {
        return false;
    }
    if !miss.sent {
        return true;
    }
    app.next_non_idempotent
}

pub(super) fn status_of(fail: Fail) -> StatusCode {
    match fail {
        Fail::Timeout => StatusCode::GATEWAY_TIMEOUT,
        Fail::Error => StatusCode::BAD_GATEWAY,
        Fail::InvalidResponse => StatusCode::BAD_GATEWAY,
        Fail::InvalidHeader => StatusCode::BAD_GATEWAY,
        Fail::NotFound => StatusCode::NOT_FOUND,
    }
}

pub(super) fn method_not_allowed() -> Response<RespBody> {
    let mut response = text_response(StatusCode::METHOD_NOT_ALLOWED);
    response
        .headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static("GET"));
    response
}

pub(super) fn content_length(headers: &HeaderMap) -> Result<Option<u64>, ()> {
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

pub(super) async fn read_body(
    incoming: Incoming,
    max_body: u64,
    send_timeout: Duration,
    client_body: &crate::config::ClientBody,
) -> Result<Bytes, crate::client_body::BodyError> {
    crate::client_body::collect(incoming, max_body, client_body, send_timeout).await
}

/// `fastcgi_pass_request_body off`: тело не уходит приложению, но дочитывается
/// с проверкой `client_max_body_size` (chunked тоже).
pub(super) async fn drain_body(
    incoming: Incoming,
    max_body: u64,
    send_timeout: Duration,
) -> Result<(), crate::client_body::BodyError> {
    crate::client_body::drain(incoming, max_body, send_timeout)
        .await
        .map(|_| ())
}

pub(super) fn body_status(error: crate::client_body::BodyError) -> StatusCode {
    match error {
        crate::client_body::BodyError::Limit => StatusCode::PAYLOAD_TOO_LARGE,
        crate::client_body::BodyError::Timeout => StatusCode::GATEWAY_TIMEOUT,
        crate::client_body::BodyError::Io => StatusCode::BAD_GATEWAY,
        crate::client_body::BodyError::Storage => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

enum FastcgiRead {
    /// `fastcgi_buffering on`: complete stdout collected by `read_fcgi`.
    Full(Vec<u8>),
    /// `fastcgi_buffering off`: CGI header plus first body bytes; the rest
    /// is streamed by the spawned body task.
    Stream(FcgiStreamHead),
}

pub(super) async fn try_one(
    app: &App,
    addr: &Endpoint,
    outgoing: &Outgoing,
    index: usize,
    addrs_count: usize,
    budget: &mut RetryBudget,
    head_only: bool,
) -> Result<Response<RespBody>, Miss> {
    let request_bytes = outgoing
        .prelude
        .len()
        .saturating_add(outgoing.body.len())
        .saturating_add(outgoing.epilogue.len());
    let mut attempt = AttemptTrace::start(app, index, addrs_count, request_bytes);
    let key = super::pool::Key {
        kind: app.kind,
        addr: addr.clone(),
    };
    let group = app.fastcgi_pool_group(addr);
    let mut recycled = match group {
        Some(group) => group.fcgi_acquire(key.clone()),
        None => None,
    };
    let mut retried_fresh = false;
    let body_sent = !outgoing.body.is_empty();
    loop {
        let was_reused = recycled.is_some();
        let mut conn = match recycled.take() {
            Some(conn) => conn,
            None => {
                let connect = attempt.child("app.connect");
                match timeout(
                    app.connect_timeout,
                    connect_endpoint(addr, app.bind, app.socket_keepalive),
                )
                .await
                {
                    Ok(Ok(stream)) => {
                        finish_traced(connect, AppOutcome::Complete);
                        super::pool::Pooled {
                            stream,
                            created: std::time::Instant::now(),
                            requests: 0,
                        }
                    }
                    Ok(Err(_)) => {
                        finish_traced(connect, AppOutcome::Error("connect"));
                        attempt.finish(AppOutcome::Error("connect"));
                        return Err(Miss {
                            fail: Fail::Error,
                            sent: false,
                            saw_response: false,
                        });
                    }
                    Err(_) => {
                        finish_traced(connect, AppOutcome::Timeout("timeout"));
                        attempt.finish(AppOutcome::Timeout("timeout"));
                        return Err(Miss {
                            fail: Fail::Timeout,
                            sent: false,
                            saw_response: false,
                        });
                    }
                }
            }
        };
        conn.requests = conn.requests.saturating_add(1);
        let mut send = attempt.child("app.send_request");
        if send.is_recording() {
            send.set_i64("request.bytes", usize_i64(request_bytes));
        }
        let send_deadline = Instant::now() + app.send_timeout;
        match send_outgoing(&mut conn.stream, outgoing, send_deadline).await {
            Ok(()) => finish_traced(send, AppOutcome::Complete),
            Err((fail, sent)) => {
                let outcome = outcome_for_io_fail(fail);
                finish_traced(send, outcome);
                drop(conn);
                // Idle-соединение могло быть закрыто сервером прямо перед
                // отправкой (гонка с FIN). Ровно один раз пробуем свежее
                // соединение к тому же адресу.
                if was_reused && !retried_fresh && fail == Fail::Error && budget.retry_allowed() {
                    retried_fresh = true;
                    budget.record();
                    continue;
                }
                attempt.finish(outcome);
                return Err(Miss {
                    fail,
                    sent,
                    saw_response: false,
                });
            }
        }
        let mut response_trace = ResponseTrace::start(&attempt);
        let read_deadline = Instant::now() + app.read_timeout;
        return match app.kind {
            Kind::Fastcgi => {
                // `fastcgi_buffering on` (default) keeps the historical
                // full-buffer path. `off` only waits for the complete CGI
                // header block, then hands the connection to a bounded
                // streaming body task; the attempt is committed at that point
                // (errors after the header are never retried, exactly like
                // the buffered path).
                let read = if app.buffering {
                    read_fcgi(
                        &mut conn.stream,
                        read_deadline,
                        &app.hide,
                        &mut response_trace,
                    )
                    .await
                    .map(FastcgiRead::Full)
                } else {
                    read_fcgi_stream_head(
                        &mut conn.stream,
                        read_deadline,
                        &app.hide,
                        &mut response_trace,
                    )
                    .await
                    .map(FastcgiRead::Stream)
                };
                match read {
                    Ok(FastcgiRead::Full(stdout)) => {
                        let (response, head_ok) = fastcgi_response(&stdout, &app.hide);
                        let status = response.status();
                        let bytes = response
                            .body()
                            .size_hint()
                            .exact()
                            .and_then(|len| usize::try_from(len).ok())
                            .unwrap_or(0);
                        let outcome = if head_ok {
                            AppOutcome::Complete
                        } else {
                            AppOutcome::Error("protocol")
                        };
                        attempt.record_response(status, bytes);
                        response_trace.finish(outcome, Some(status), Some(bytes));
                        let pooled = if head_ok {
                            match group {
                                Some(group) => group.fcgi_release(key, conn),
                                None => {
                                    drop(conn);
                                    false
                                }
                            }
                        } else {
                            // Битый CGI-заголовок: ответ невалиден, соединение
                            // не возвращаем в пул.
                            drop(conn);
                            false
                        };
                        attempt
                            .finish_with_release(outcome, if pooled { "pooled" } else { "closed" });
                        Ok(response)
                    }
                    Ok(FastcgiRead::Stream(head)) => {
                        let status = head.status;
                        let (tx, rx) =
                            tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(2);
                        let body = FcgiStreamBody::new(rx).boxed();
                        let response = stream_response(status, head.headers, body);
                        let Ok(handle) = tokio::runtime::Handle::try_current() else {
                            // Unreachable while polling inside a runtime, but
                            // keep a non-panicking fallback for direct polls.
                            drop(conn);
                            let outcome = AppOutcome::Error("runtime");
                            response_trace.finish(outcome, Some(status), None);
                            attempt.finish(outcome);
                            return Ok(text_response(StatusCode::BAD_GATEWAY));
                        };
                        let context = crate::trace::current();
                        handle.spawn(with_optional_context(
                            context,
                            stream_fcgi_body(
                                conn,
                                head.first,
                                app.read_timeout,
                                tx,
                                group.cloned(),
                                key.clone(),
                                response_trace,
                                attempt,
                                status,
                                head_only
                                    || matches!(
                                        status,
                                        StatusCode::NO_CONTENT
                                            | StatusCode::NOT_MODIFIED
                                            | StatusCode::RESET_CONTENT
                                    ),
                            ),
                        ));
                        Ok(response)
                    }
                    Err((error, saw_response)) => {
                        let outcome = outcome_for_failure(error.fail, error.kind);
                        response_trace.finish(outcome, None, None);
                        drop(conn);
                        // Закрытое сервером idle-соединение упало до первых
                        // байтов ответа: одна попытка на свежем соединении.
                        if was_reused
                            && !retried_fresh
                            && !saw_response
                            && error.fail == Fail::Error
                            && budget.retry_allowed()
                        {
                            retried_fresh = true;
                            budget.record();
                            continue;
                        }
                        attempt.finish(outcome);
                        Err(Miss {
                            fail: error.fail,
                            sent: body_sent,
                            saw_response,
                        })
                    }
                }
            }
            Kind::Scgi | Kind::Uwsgi => {
                if app.buffering {
                    match read_http(
                        &mut conn.stream,
                        read_deadline,
                        &app.hide,
                        &mut response_trace,
                    )
                    .await
                    {
                        Ok((head, body)) => match parse_response_head(&head, &app.hide) {
                            Ok((status, headers)) => {
                                drop(conn);
                                let bytes = body.len();
                                attempt.record_response(status, bytes);
                                response_trace.finish(
                                    AppOutcome::Complete,
                                    Some(status),
                                    Some(bytes),
                                );
                                attempt.finish(AppOutcome::Complete);
                                Ok(bytes_response(status, headers, Bytes::from(body)))
                            }
                            Err(()) => {
                                drop(conn);
                                let outcome = AppOutcome::Error("protocol");
                                response_trace.finish(outcome, None, None);
                                attempt.finish(outcome);
                                Err(Miss {
                                    fail: Fail::InvalidHeader,
                                    sent: body_sent,
                                    saw_response: false,
                                })
                            }
                        },
                        Err((error, saw_response)) => {
                            drop(conn);
                            let outcome = outcome_for_failure(error.fail, error.kind);
                            response_trace.finish(outcome, None, None);
                            attempt.finish(outcome);
                            Err(Miss {
                                fail: error.fail,
                                sent: body_sent,
                                saw_response,
                            })
                        }
                    }
                } else {
                    match read_http_head(
                        &mut conn.stream,
                        read_deadline,
                        &app.hide,
                        &mut response_trace,
                    )
                    .await
                    {
                        Ok((head, first, content_length)) => {
                            match parse_response_head(&head, &app.hide) {
                                Ok((status, headers)) => {
                                    let (tx, rx) = tokio::sync::mpsc::channel::<
                                        Result<Bytes, std::io::Error>,
                                    >(2);
                                    let response =
                                        stream_response(status, headers, http_stream_body(rx));
                                    let Ok(handle) = tokio::runtime::Handle::try_current() else {
                                        drop(conn);
                                        let outcome = AppOutcome::Error("runtime");
                                        response_trace.finish(outcome, Some(status), None);
                                        attempt.finish(outcome);
                                        return Ok(text_response(StatusCode::BAD_GATEWAY));
                                    };
                                    let discard = matches!(
                                        status,
                                        StatusCode::NO_CONTENT
                                            | StatusCode::NOT_MODIFIED
                                            | StatusCode::RESET_CONTENT
                                    );
                                    let context = crate::trace::current();
                                    handle.spawn(with_optional_context(
                                        context,
                                        stream_http_body(
                                            conn,
                                            first,
                                            content_length,
                                            app.read_timeout,
                                            tx,
                                            response_trace,
                                            attempt,
                                            status,
                                            discard,
                                        ),
                                    ));
                                    Ok(response)
                                }
                                Err(()) => {
                                    drop(conn);
                                    let outcome = AppOutcome::Error("protocol");
                                    response_trace.finish(outcome, None, None);
                                    attempt.finish(outcome);
                                    Err(Miss {
                                        fail: Fail::InvalidHeader,
                                        sent: body_sent,
                                        saw_response: false,
                                    })
                                }
                            }
                        }
                        Err((error, saw_response)) => {
                            drop(conn);
                            let outcome = outcome_for_failure(error.fail, error.kind);
                            response_trace.finish(outcome, None, None);
                            attempt.finish(outcome);
                            Err(Miss {
                                fail: error.fail,
                                sent: body_sent,
                                saw_response,
                            })
                        }
                    }
                }
            }
            Kind::Memcached => {
                let key = outgoing.memcached_key.as_deref().unwrap_or("");
                match read_memcached(
                    &mut conn.stream,
                    read_deadline,
                    &mut response_trace,
                    key,
                    app.gzip_flag,
                )
                .await
                {
                    Ok(Some(value)) => {
                        drop(conn);
                        let status = StatusCode::OK;
                        let bytes = value.body.len();
                        attempt.record_response(status, bytes);
                        response_trace.finish(AppOutcome::Complete, Some(status), Some(bytes));
                        attempt.finish(AppOutcome::Complete);
                        let mut headers = HeaderMap::new();
                        if value.gzip {
                            headers
                                .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
                        }
                        Ok(bytes_response(status, headers, value.body))
                    }
                    Ok(None) => {
                        drop(conn);
                        let status = StatusCode::NOT_FOUND;
                        attempt.record_response(status, 0);
                        response_trace.finish(AppOutcome::Complete, Some(status), Some(0));
                        attempt.finish(AppOutcome::Complete);
                        Err(Miss {
                            fail: Fail::NotFound,
                            sent: body_sent,
                            saw_response: true,
                        })
                    }
                    Err((error, saw_response)) => {
                        drop(conn);
                        let outcome = outcome_for_failure(error.fail, error.kind);
                        response_trace.finish(outcome, None, None);
                        attempt.finish(outcome);
                        let fail = if error.kind == "protocol" {
                            Fail::InvalidResponse
                        } else {
                            error.fail
                        };
                        Err(Miss {
                            fail,
                            sent: body_sent,
                            saw_response,
                        })
                    }
                }
            }
        };
    }
}

async fn send_outgoing(
    stream: &mut Stream,
    outgoing: &Outgoing,
    send_deadline: Instant,
) -> Result<(), (Fail, bool)> {
    if let Err(fail) = write_deadline(stream, &outgoing.prelude, send_deadline).await {
        return Err((fail, false));
    }
    let mut sent = false;
    if !outgoing.body.is_empty() {
        sent = true;
        if let Err(fail) = write_deadline(stream, &outgoing.body, send_deadline).await {
            return Err((fail, sent));
        }
    }
    if let Err(fail) = write_deadline(stream, &outgoing.epilogue, send_deadline).await {
        return Err((fail, sent));
    }
    Ok(())
}

async fn write_deadline(stream: &mut Stream, bytes: &[u8], deadline: Instant) -> Result<(), Fail> {
    if bytes.is_empty() {
        return Ok(());
    }
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(Fail::Timeout);
    }
    match timeout(left, stream.write_all(bytes)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => Err(io_fail(err)),
        Err(_) => Err(Fail::Timeout),
    }
}

pub(super) async fn read_exact_deadline(
    stream: &mut Stream,
    buf: &mut [u8],
    deadline: Instant,
) -> Result<(), Fail> {
    if buf.is_empty() {
        return Ok(());
    }
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(Fail::Timeout);
    }
    match timeout(left, stream.read_exact(buf)).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(err)) => Err(io_fail(err)),
        Err(_) => Err(Fail::Timeout),
    }
}

fn io_fail(err: io::Error) -> Fail {
    if err.kind() == ErrorKind::TimedOut {
        Fail::Timeout
    } else {
        Fail::Error
    }
}

#[derive(Clone, Copy)]
pub(super) struct ReadFailure {
    pub(super) fail: Fail,
    pub(super) kind: &'static str,
}

impl ReadFailure {
    pub(super) fn protocol() -> Self {
        Self {
            fail: Fail::Error,
            kind: "protocol",
        }
    }
}

pub(super) fn read_failure(fail: Fail) -> ReadFailure {
    ReadFailure {
        fail,
        kind: if fail == Fail::Timeout {
            "timeout"
        } else {
            "io"
        },
    }
}
