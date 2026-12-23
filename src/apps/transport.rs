use std::io::{self, ErrorKind};
use std::pin::Pin;
use std::sync::Arc;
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
    continue_fcgi_buffered, continue_fcgi_busy, encode_stdin, fastcgi_response, read_fcgi,
    read_fcgi_stream_head, stream_fcgi_body, with_optional_context, FcgiBuffered, FcgiStreamBody,
    FcgiStreamHead,
};
use super::memcached::{
    drain_memcached_value, read_memcached, read_memcached_head, stream_memcached_body,
};
use super::observe::{
    finish_traced, outcome_for_failure, outcome_for_io_fail, usize_i64, AppOutcome, AttemptTrace,
    ResponseTrace,
};
use super::response::{
    attach_upstream_headers, buffer_http_body, busy_stream_response, bytes_response,
    continue_http_busy, effective_response_buffering, full_body, http_stream_body,
    parse_response_head, read_http, read_http_head, stream_http_body, stream_response,
    HttpBuffered,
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

pub(super) enum AttemptError {
    Miss(Miss),
    Client(crate::client_body::BodyError),
}

pub(super) struct StreamPump<'a> {
    pub(super) incoming: &'a mut Incoming,
    pub(super) max_body: u64,
    pub(super) started: &'a mut bool,
    pub(super) timeout: Duration,
}

pub(super) struct Outgoing {
    pub(super) prelude: Vec<u8>,
    pub(super) body: Bytes,
    pub(super) spool: Option<SpoolBody>,
    pub(super) epilogue: Vec<u8>,
    /// Expanded memcached key; used to validate the `VALUE <key>` response.
    pub(super) memcached_key: Option<String>,
}

pub(super) struct SpoolBody {
    pub(super) file: Arc<crate::client_body::TempFile>,
    pub(super) len: u64,
}

impl Outgoing {
    pub(super) fn body_len(&self) -> u64 {
        match &self.spool {
            Some(spool) => spool.len,
            None => self.body.len() as u64,
        }
    }

    pub(super) fn has_body(&self) -> bool {
        self.body_len() > 0
    }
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

/// Effective `*_socket_rcvbuf`, `*_socket_sndbuf` and `*_send_lowat` for one
/// outgoing app connection. `0` means leave the OS default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SocketOpts {
    pub rcvbuf: usize,
    pub sndbuf: usize,
    pub send_lowat: usize,
}

pub(super) async fn connect_endpoint(
    addr: &Endpoint,
    bind: Option<crate::proxy::ProxyBind>,
    socket_keepalive: bool,
    opts: SocketOpts,
) -> io::Result<Stream> {
    match addr {
        Endpoint::Tcp(addr) => {
            let stream =
                crate::proxy::connect_upstream(*addr, bind, socket_keepalive, false).await?;
            crate::http::disable_nagle(&stream);
            apply_socket_opts(socket2::SockRef::from(&stream), opts, true)?;
            Ok(Stream::Tcp(stream))
        }
        Endpoint::Unix(path) => {
            #[cfg(unix)]
            {
                let stream = tokio::net::UnixStream::connect(path).await?;
                apply_socket_opts(socket2::SockRef::from(&stream), opts, false)?;
                Ok(Stream::Unix(stream))
            }
            #[cfg(not(unix))]
            {
                let _ = path;
                let _ = opts;
                Err(io::Error::new(
                    ErrorKind::Unsupported,
                    "unix domain sockets are not supported on this platform",
                ))
            }
        }
    }
}

/// Apply non-zero buffer sizes with `socket2::SockRef`. TCP treats any
/// setsockopt failure as a connect error. Unix sockets leave the OS default
/// when the option is unsupported.
fn apply_socket_opts(
    sock: socket2::SockRef<'_>,
    opts: SocketOpts,
    required: bool,
) -> io::Result<()> {
    if opts.rcvbuf != 0 {
        set_socket_size(&sock, opts.rcvbuf, true, required)?;
    }
    if opts.sndbuf != 0 {
        set_socket_size(&sock, opts.sndbuf, false, required)?;
    }
    apply_send_lowat(&sock, opts.send_lowat, required)
}

fn set_socket_size(
    sock: &socket2::SockRef<'_>,
    size: usize,
    recv: bool,
    required: bool,
) -> io::Result<()> {
    let result = if recv {
        sock.set_recv_buffer_size(size)
    } else {
        sock.set_send_buffer_size(size)
    };
    match result {
        Ok(()) => Ok(()),
        Err(err) if !required && socket_opt_unsupported(&err) => Ok(()),
        Err(err) => Err(err),
    }
}

/// nginx ignores `*_send_lowat` on Linux, Solaris and Windows. Other
/// platforms would use `SO_SNDLOWAT`; `socket2` does not expose that option
/// and this crate forbids `unsafe`, so a non-zero value is stored and left
/// as the OS default rather than failing the request.
fn apply_send_lowat(sock: &socket2::SockRef<'_>, lowat: usize, required: bool) -> io::Result<()> {
    let _ = (sock, required);
    if lowat == 0 {
        return Ok(());
    }
    if send_lowat_ignored() {
        return Ok(());
    }
    Ok(())
}

fn send_lowat_ignored() -> bool {
    cfg!(any(
        windows,
        target_os = "linux",
        target_os = "android",
        target_os = "solaris",
        target_os = "illumos"
    ))
}

fn socket_opt_unsupported(err: &io::Error) -> bool {
    if err.kind() == ErrorKind::Unsupported {
        return true;
    }
    match err.raw_os_error() {
        #[cfg(windows)]
        Some(10042 | 10045) => true, // WSAENOPROTOOPT, WSAEOPNOTSUPP
        #[cfg(any(target_os = "linux", target_os = "android"))]
        Some(92 | 95) => true, // ENOPROTOOPT, EOPNOTSUPP
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        Some(42 | 45) => true, // ENOPROTOOPT, EOPNOTSUPP on BSD
        _ => false,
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
) -> Result<crate::client_body::StoredBody, crate::client_body::BodyError> {
    let (stored, _) =
        crate::client_body::buffer_request(incoming, max_body, client_body, send_timeout).await?;
    Ok(stored)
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
    /// Buffered reply: complete stdout collected by `read_fcgi`.
    Full(Vec<u8>),
    /// Buffered reply after `*_busy_buffers_size` (or memory full
    /// with temp files disabled) while the reply is still outstanding.
    Busy(super::fastcgi::FcgiBusy),
    /// Streamed reply: CGI header plus first body bytes; the rest
    /// is streamed by the spawned body task.
    Stream(FcgiStreamHead),
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn try_one(
    app: &App,
    addr: &Endpoint,
    outgoing: &Outgoing,
    index: usize,
    addrs_count: usize,
    budget: &mut RetryBudget,
    head_only: bool,
    mut pump: Option<StreamPump<'_>>,
) -> Result<Response<RespBody>, AttemptError> {
    let request_bytes = outgoing
        .prelude
        .len()
        .saturating_add(usize::try_from(outgoing.body_len()).unwrap_or(usize::MAX))
        .saturating_add(outgoing.epilogue.len());
    let mut attempt = AttemptTrace::start(app, index, addrs_count, request_bytes);
    let key = super::pool::Key {
        kind: app.kind,
        addr: addr.clone(),
        socket_rcvbuf: app.socket_rcvbuf,
        socket_sndbuf: app.socket_sndbuf,
        send_lowat: app.send_lowat,
    };
    let group = app.fastcgi_pool_group(addr);
    let mut recycled = match group {
        Some(group) => group.fcgi_acquire(key.clone()),
        None => None,
    };
    let mut retried_fresh = false;
    let body_sent = outgoing.has_body();
    loop {
        let was_reused = recycled.is_some();
        let mut conn = match recycled.take() {
            Some(conn) => conn,
            None => {
                let connect = attempt.child("app.connect");
                match timeout(
                    app.connect_timeout,
                    connect_endpoint(addr, app.bind, app.socket_keepalive, app.socket_opts()),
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
                        return Err(AttemptError::Miss(Miss {
                            fail: Fail::Error,
                            sent: false,
                            saw_response: false,
                        }));
                    }
                    Err(_) => {
                        finish_traced(connect, AppOutcome::Timeout("timeout"));
                        attempt.finish(AppOutcome::Timeout("timeout"));
                        return Err(AttemptError::Miss(Miss {
                            fail: Fail::Timeout,
                            sent: false,
                            saw_response: false,
                        }));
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
        match send_outgoing(
            &mut conn.stream,
            outgoing,
            send_deadline,
            pump.as_mut(),
            app,
        )
        .await
        {
            Ok(()) => finish_traced(send, AppOutcome::Complete),
            Err(AttemptError::Client(fail)) => {
                finish_traced(send, AppOutcome::Error("client"));
                drop(conn);
                attempt.finish(AppOutcome::Error("client"));
                return Err(AttemptError::Client(fail));
            }
            Err(AttemptError::Miss(Miss { fail, sent, .. })) => {
                let outcome = outcome_for_io_fail(fail);
                finish_traced(send, outcome);
                drop(conn);
                let body_started = pump.as_ref().is_some_and(|item| *item.started);
                // Idle-соединение могло быть закрыто сервером прямо перед
                // отправкой (гонка с FIN). Ровно один раз пробуем свежее
                // соединение к тому же адресу. После начала тела повтор
                // невозможен: клиентский поток уже частично прочитан.
                if was_reused
                    && !retried_fresh
                    && fail == Fail::Error
                    && budget.retry_allowed()
                    && !body_started
                {
                    retried_fresh = true;
                    budget.record();
                    continue;
                }
                attempt.finish(outcome);
                return Err(AttemptError::Miss(Miss {
                    fail,
                    sent,
                    saw_response: false,
                }));
            }
        }
        let mut response_trace = ResponseTrace::start(&attempt);
        let read_deadline = Instant::now() + app.read_timeout;
        return match app.kind {
            Kind::Fastcgi => {
                // Buffering is decided only after the complete CGI header.
                // `*_buffering on` (default) keeps the historical full-buffer
                // path unless `X-Accel-Buffering: no` switches this reply to
                // stream. `off` waits for the header, then streams unless
                // `X-Accel-Buffering: yes` continues on the buffered reader.
                // The attempt is committed once the header is accepted.
                let read = if app.buffering {
                    read_fcgi(
                        &mut conn.stream,
                        read_deadline,
                        &app.hide,
                        &mut response_trace,
                        app.header_buffer_size,
                        app.spill_cfg(),
                        app.ignore_headers,
                        app.buffering,
                        app.intercept_errors(),
                        head_only,
                    )
                    .await
                    .map(|item| match item {
                        FcgiBuffered::Full(stdout) => FastcgiRead::Full(stdout),
                        FcgiBuffered::Busy(busy) => FastcgiRead::Busy(busy),
                        FcgiBuffered::Stream(head) => FastcgiRead::Stream(head),
                    })
                } else {
                    match read_fcgi_stream_head(
                        &mut conn.stream,
                        read_deadline,
                        &app.hide,
                        &mut response_trace,
                        app.header_buffer_size,
                    )
                    .await
                    {
                        Ok(head) => {
                            if effective_response_buffering(
                                app.buffering,
                                app.intercept_errors(),
                                app.ignore_headers,
                                &head.raw,
                                head.status,
                                head_only,
                            ) {
                                continue_fcgi_buffered(
                                    &mut conn.stream,
                                    read_deadline,
                                    &mut response_trace,
                                    app.spill_cfg(),
                                    head.saved_head,
                                    &head.first,
                                    head.status,
                                    !app.intercept_errors() && !head_only,
                                )
                                .await
                                .map(|item| match item {
                                    FcgiBuffered::Full(stdout) => FastcgiRead::Full(stdout),
                                    FcgiBuffered::Busy(busy) => FastcgiRead::Busy(busy),
                                    FcgiBuffered::Stream(head) => FastcgiRead::Stream(head),
                                })
                            } else {
                                Ok(FastcgiRead::Stream(head))
                            }
                        }
                        Err(error) => Err(error),
                    }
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
                    Ok(FastcgiRead::Busy(busy)) => {
                        match parse_response_head(&busy.saved_head, &[]) {
                            Ok((status, raw)) => {
                                let headers = parse_response_head(&busy.saved_head, &app.hide)
                                    .map(|(_, headers)| headers)
                                    .unwrap_or_else(|_| raw.clone());
                                let (tx, rx) =
                                    tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(2);
                                let cache = super::cache::BusyCacheHandle::new();
                                let mut response = attach_upstream_headers(
                                    busy_stream_response(
                                        status,
                                        headers,
                                        FcgiStreamBody::new(rx).boxed(),
                                        busy.content_length,
                                    ),
                                    raw,
                                );
                                response.extensions_mut().insert(cache.clone());
                                let Ok(handle) = tokio::runtime::Handle::try_current() else {
                                    cache.skip();
                                    drop(conn);
                                    let outcome = AppOutcome::Error("runtime");
                                    response_trace.finish(outcome, Some(status), None);
                                    attempt.finish(outcome);
                                    return Ok(text_response(StatusCode::BAD_GATEWAY));
                                };
                                let context = crate::trace::current();
                                handle.spawn(with_optional_context(
                                    context,
                                    continue_fcgi_busy(
                                        conn,
                                        busy,
                                        read_deadline,
                                        tx,
                                        group.cloned(),
                                        key.clone(),
                                        response_trace,
                                        attempt,
                                        status,
                                        Some(cache),
                                    ),
                                ));
                                Ok(response)
                            }
                            Err(()) => {
                                drop(conn);
                                let outcome = AppOutcome::Error("protocol");
                                response_trace.finish(outcome, None, None);
                                attempt.finish(outcome);
                                Ok(text_response(StatusCode::BAD_GATEWAY))
                            }
                        }
                    }
                    Ok(FastcgiRead::Stream(head)) => {
                        let status = head.status;
                        let (tx, rx) =
                            tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(2);
                        let body = FcgiStreamBody::new(rx).boxed();
                        let response = attach_upstream_headers(
                            stream_response(status, head.headers, body),
                            head.raw,
                        );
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
                        // После начала потокового тела повтор невозможен:
                        // клиентский поток уже частично прочитан.
                        let body_started = pump.as_ref().is_some_and(|item| *item.started);
                        if was_reused
                            && !retried_fresh
                            && !saw_response
                            && error.fail == Fail::Error
                            && budget.retry_allowed()
                            && !body_started
                        {
                            retried_fresh = true;
                            budget.record();
                            continue;
                        }
                        attempt.finish(outcome);
                        Err(AttemptError::Miss(Miss {
                            fail: error.fail,
                            sent: body_sent,
                            saw_response,
                        }))
                    }
                }
            }
            Kind::Scgi | Kind::Uwsgi => {
                let buffered = if app.buffering {
                    read_http(
                        &mut conn.stream,
                        read_deadline,
                        &app.hide,
                        &mut response_trace,
                        app.header_buffer_size,
                        app.spill_cfg(),
                        app.ignore_headers,
                        app.buffering,
                        app.intercept_errors(),
                        head_only,
                    )
                    .await
                } else {
                    match read_http_head(
                        &mut conn.stream,
                        read_deadline,
                        &app.hide,
                        &mut response_trace,
                        app.header_buffer_size,
                    )
                    .await
                    {
                        Ok((head, first, content_length)) => {
                            match parse_response_head(&head, &[]) {
                                Ok((status, raw)) => {
                                    if effective_response_buffering(
                                        app.buffering,
                                        app.intercept_errors(),
                                        app.ignore_headers,
                                        &raw,
                                        status,
                                        head_only,
                                    ) {
                                        buffer_http_body(
                                            &mut conn.stream,
                                            read_deadline,
                                            &mut response_trace,
                                            head,
                                            first,
                                            status,
                                            app.spill_cfg(),
                                            !app.intercept_errors() && !head_only,
                                        )
                                        .await
                                    } else {
                                        Ok(HttpBuffered::Stream {
                                            head,
                                            first,
                                            content_length,
                                            raw,
                                        })
                                    }
                                }
                                Err(()) => Err((
                                    ReadFailure {
                                        fail: Fail::InvalidHeader,
                                        kind: "protocol",
                                    },
                                    false,
                                )),
                            }
                        }
                        Err(error) => Err(error),
                    }
                };
                match buffered {
                    Ok(HttpBuffered::Full(head, body)) => match parse_response_head(&head, &[]) {
                        Ok((status, raw)) => {
                            let headers = parse_response_head(&head, &app.hide)
                                .map(|(_, headers)| headers)
                                .unwrap_or_else(|_| raw.clone());
                            drop(conn);
                            let bytes = body.len();
                            attempt.record_response(status, bytes);
                            response_trace.finish(AppOutcome::Complete, Some(status), Some(bytes));
                            attempt.finish(AppOutcome::Complete);
                            Ok(attach_upstream_headers(
                                bytes_response(status, headers, Bytes::from(body)),
                                raw,
                            ))
                        }
                        Err(()) => {
                            drop(conn);
                            let outcome = AppOutcome::Error("protocol");
                            response_trace.finish(outcome, None, None);
                            attempt.finish(outcome);
                            Err(AttemptError::Miss(Miss {
                                fail: Fail::InvalidHeader,
                                sent: body_sent,
                                saw_response: false,
                            }))
                        }
                    },
                    Ok(HttpBuffered::Busy(busy)) => match parse_response_head(&busy.head, &[]) {
                        Ok((status, raw)) => {
                            let headers = parse_response_head(&busy.head, &app.hide)
                                .map(|(_, headers)| headers)
                                .unwrap_or_else(|_| raw.clone());
                            let (tx, rx) =
                                tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(2);
                            let cache = super::cache::BusyCacheHandle::new();
                            let mut response = attach_upstream_headers(
                                busy_stream_response(
                                    status,
                                    headers,
                                    http_stream_body(rx),
                                    Some(busy.need),
                                ),
                                raw,
                            );
                            response.extensions_mut().insert(cache.clone());
                            let Ok(handle) = tokio::runtime::Handle::try_current() else {
                                cache.skip();
                                drop(conn);
                                let outcome = AppOutcome::Error("runtime");
                                response_trace.finish(outcome, Some(status), None);
                                attempt.finish(outcome);
                                return Ok(text_response(StatusCode::BAD_GATEWAY));
                            };
                            let context = crate::trace::current();
                            handle.spawn(with_optional_context(
                                context,
                                continue_http_busy(
                                    conn,
                                    busy,
                                    read_deadline,
                                    tx,
                                    response_trace,
                                    attempt,
                                    status,
                                    Some(cache),
                                ),
                            ));
                            Ok(response)
                        }
                        Err(()) => {
                            drop(conn);
                            let outcome = AppOutcome::Error("protocol");
                            response_trace.finish(outcome, None, None);
                            attempt.finish(outcome);
                            Err(AttemptError::Miss(Miss {
                                fail: Fail::InvalidHeader,
                                sent: body_sent,
                                saw_response: false,
                            }))
                        }
                    },
                    Ok(HttpBuffered::Stream {
                        head,
                        first,
                        content_length,
                        raw,
                    }) => match parse_response_head(&head, &app.hide) {
                        Ok((status, headers)) => {
                            let (tx, rx) =
                                tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(2);
                            let response = attach_upstream_headers(
                                stream_response(status, headers, http_stream_body(rx)),
                                raw,
                            );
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
                            Err(AttemptError::Miss(Miss {
                                fail: Fail::InvalidHeader,
                                sent: body_sent,
                                saw_response: false,
                            }))
                        }
                    },
                    Err((error, saw_response)) => {
                        drop(conn);
                        let outcome = outcome_for_failure(error.fail, error.kind);
                        response_trace.finish(outcome, None, None);
                        attempt.finish(outcome);
                        Err(AttemptError::Miss(Miss {
                            fail: error.fail,
                            sent: body_sent,
                            saw_response,
                        }))
                    }
                }
            }
            Kind::Memcached => {
                let key = outgoing.memcached_key.as_deref().unwrap_or("");
                if app.buffering {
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
                            Ok(bytes_response(
                                status,
                                memcached_headers(value.gzip),
                                value.body,
                            ))
                        }
                        Ok(None) => memcached_not_found(conn, attempt, response_trace, body_sent),
                        Err((error, saw_response)) => memcached_read_miss(
                            conn,
                            attempt,
                            response_trace,
                            error,
                            saw_response,
                            body_sent,
                        ),
                    }
                } else {
                    match read_memcached_head(
                        &mut conn.stream,
                        read_deadline,
                        &mut response_trace,
                        key,
                        app.gzip_flag,
                    )
                    .await
                    {
                        Ok(Some(head)) => {
                            let status = StatusCode::OK;
                            let headers = memcached_headers(head.gzip);
                            if head_only {
                                match drain_memcached_value(
                                    &mut conn.stream,
                                    head.size,
                                    read_deadline,
                                    &mut response_trace,
                                )
                                .await
                                {
                                    Ok(()) => {
                                        drop(conn);
                                        attempt.record_response(status, head.size);
                                        response_trace.finish(
                                            AppOutcome::Complete,
                                            Some(status),
                                            Some(head.size),
                                        );
                                        attempt.finish(AppOutcome::Complete);
                                        Ok(busy_stream_response(
                                            status,
                                            headers,
                                            full_body(Bytes::new()),
                                            Some(head.size),
                                        ))
                                    }
                                    Err((error, saw_response)) => memcached_read_miss(
                                        conn,
                                        attempt,
                                        response_trace,
                                        error,
                                        saw_response,
                                        body_sent,
                                    ),
                                }
                            } else {
                                let (tx, rx) =
                                    tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(2);
                                let response = busy_stream_response(
                                    status,
                                    headers,
                                    http_stream_body(rx),
                                    Some(head.size),
                                );
                                let Ok(handle) = tokio::runtime::Handle::try_current() else {
                                    drop(conn);
                                    let outcome = AppOutcome::Error("runtime");
                                    response_trace.finish(outcome, Some(status), None);
                                    attempt.finish(outcome);
                                    return Ok(text_response(StatusCode::BAD_GATEWAY));
                                };
                                let context = crate::trace::current();
                                handle.spawn(with_optional_context(
                                    context,
                                    stream_memcached_body(
                                        conn,
                                        head.size,
                                        app.read_timeout,
                                        tx,
                                        response_trace,
                                        attempt,
                                        status,
                                    ),
                                ));
                                Ok(response)
                            }
                        }
                        Ok(None) => memcached_not_found(conn, attempt, response_trace, body_sent),
                        Err((error, saw_response)) => memcached_read_miss(
                            conn,
                            attempt,
                            response_trace,
                            error,
                            saw_response,
                            body_sent,
                        ),
                    }
                }
            }
        };
    }
}

fn memcached_headers(gzip: bool) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if gzip {
        headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    }
    headers
}

fn memcached_not_found(
    conn: super::pool::Pooled,
    mut attempt: AttemptTrace,
    response_trace: ResponseTrace,
    body_sent: bool,
) -> Result<Response<RespBody>, AttemptError> {
    drop(conn);
    let status = StatusCode::NOT_FOUND;
    attempt.record_response(status, 0);
    response_trace.finish(AppOutcome::Complete, Some(status), Some(0));
    attempt.finish(AppOutcome::Complete);
    Err(AttemptError::Miss(Miss {
        fail: Fail::NotFound,
        sent: body_sent,
        saw_response: true,
    }))
}

fn memcached_read_miss(
    conn: super::pool::Pooled,
    attempt: AttemptTrace,
    response_trace: ResponseTrace,
    error: ReadFailure,
    saw_response: bool,
    body_sent: bool,
) -> Result<Response<RespBody>, AttemptError> {
    drop(conn);
    let outcome = outcome_for_failure(error.fail, error.kind);
    response_trace.finish(outcome, None, None);
    attempt.finish(outcome);
    let fail = if error.kind == "protocol" {
        Fail::InvalidResponse
    } else {
        error.fail
    };
    Err(AttemptError::Miss(Miss {
        fail,
        sent: body_sent,
        saw_response,
    }))
}

async fn send_outgoing(
    stream: &mut Stream,
    outgoing: &Outgoing,
    send_deadline: Instant,
    pump: Option<&mut StreamPump<'_>>,
    app: &App,
) -> Result<(), AttemptError> {
    if let Err(fail) = write_deadline(stream, &outgoing.prelude, send_deadline).await {
        return Err(AttemptError::Miss(Miss {
            fail,
            sent: false,
            saw_response: false,
        }));
    }
    let mut sent = false;
    let streamed = pump.is_some() || outgoing.spool.is_some();
    if let Some(pump) = pump {
        pump_client_body(stream, app, pump).await?;
        sent = *pump.started;
    } else if let Some(spool) = &outgoing.spool {
        sent = spool.len > 0;
        write_spool(stream, app, spool).await?;
    } else if !outgoing.body.is_empty() {
        sent = true;
        if let Err(fail) = write_deadline(stream, &outgoing.body, send_deadline).await {
            return Err(AttemptError::Miss(Miss {
                fail,
                sent,
                saw_response: false,
            }));
        }
    }
    let epilogue_deadline = if streamed {
        Instant::now() + app.send_timeout
    } else {
        send_deadline
    };
    if let Err(fail) = write_deadline(stream, &outgoing.epilogue, epilogue_deadline).await {
        return Err(AttemptError::Miss(Miss {
            fail,
            sent,
            saw_response: false,
        }));
    }
    Ok(())
}

async fn write_spool(
    stream: &mut Stream,
    app: &App,
    spool: &SpoolBody,
) -> Result<(), AttemptError> {
    let fail = |fail| {
        AttemptError::Miss(Miss {
            fail,
            sent: true,
            saw_response: false,
        })
    };
    let mut file = tokio::fs::File::open(spool.file.path())
        .await
        .map_err(|_| fail(Fail::Error))?;
    let mut left = spool.len;
    let mut buf = vec![0u8; 32 * 1024];
    while left > 0 {
        let want = usize::try_from(left.min(buf.len() as u64)).unwrap_or(buf.len());
        file.read_exact(&mut buf[..want])
            .await
            .map_err(|error| fail(io_fail(error)))?;
        let deadline = Instant::now() + app.send_timeout;
        if app.kind == Kind::Fastcgi {
            let payload = encode_stdin(&buf[..want]).map_err(|_| fail(Fail::Error))?;
            write_deadline(stream, &payload, deadline)
                .await
                .map_err(fail)?;
        } else {
            write_deadline(stream, &buf[..want], deadline)
                .await
                .map_err(fail)?;
        }
        left -= want as u64;
    }
    Ok(())
}

async fn pump_client_body(
    stream: &mut Stream,
    app: &App,
    pump: &mut StreamPump<'_>,
) -> Result<(), AttemptError> {
    let mut total = 0u64;
    loop {
        let next = match timeout(pump.timeout, pump.incoming.frame()).await {
            Ok(frame) => frame,
            Err(_) => return Err(AttemptError::Client(crate::client_body::BodyError::Timeout)),
        };
        let Some(next) = next else {
            break;
        };
        let frame = next.map_err(|_| AttemptError::Client(crate::client_body::BodyError::Io))?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if data.is_empty() {
            continue;
        }
        total = total.saturating_add(data.len() as u64);
        if total > pump.max_body {
            return Err(AttemptError::Client(crate::client_body::BodyError::Limit));
        }
        let payload = if app.kind == Kind::Fastcgi {
            encode_stdin(&data).map_err(|_| {
                AttemptError::Miss(Miss {
                    fail: Fail::Error,
                    sent: *pump.started,
                    saw_response: false,
                })
            })?
        } else {
            data.to_vec()
        };
        if !payload.is_empty() {
            *pump.started = true;
        }
        let write_deadline_at = Instant::now() + app.send_timeout;
        if let Err(fail) = write_deadline(stream, &payload, write_deadline_at).await {
            return Err(AttemptError::Miss(Miss {
                fail,
                sent: true,
                saw_response: false,
            }));
        }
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
