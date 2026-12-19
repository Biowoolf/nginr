use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Response, StatusCode};
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;
use tokio::time::{timeout, Instant};

use crate::http::RespBody;

use super::observe::{AppOutcome, AttemptTrace, ResponseTrace};
use super::pool::Pooled;
use super::temp::{ReplyStore, SpillCfg};
use super::transport::{read_failure, Fail, ReadFailure, Stream};

pub(super) enum HttpBuffered {
    Full(Vec<u8>, Vec<u8>),
    Busy(HttpBusy),
    /// Header accepted and this reply streams (`buffering off` or
    /// `X-Accel-Buffering: no`).
    Stream {
        head: Vec<u8>,
        first: Vec<u8>,
        content_length: Option<usize>,
        raw: HeaderMap,
    },
}

pub(super) struct HttpBusy {
    pub head: Vec<u8>,
    pub store: ReplyStore,
    pub need: usize,
}

pub(super) fn empty_body_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED | StatusCode::RESET_CONTENT
    )
}

/// Effective buffering for this reply. `X-Accel-Buffering` is read from the
/// raw upstream header (hide may drop `X-Accel-*`). HEAD and 204/304/205 keep
/// the configured complete/drain path. `*_intercept_errors on` keeps a
/// configured buffered path so `error_page` can replace the body.
pub(super) fn effective_response_buffering(
    configured: bool,
    intercept_errors: bool,
    ignore_headers: u32,
    raw: &HeaderMap,
    status: StatusCode,
    head_only: bool,
) -> bool {
    if head_only || empty_body_status(status) {
        return configured;
    }
    let buffering =
        crate::proxy::accel_buffering_override(raw, ignore_headers).unwrap_or(configured);
    if !buffering && intercept_errors && configured {
        return true;
    }
    buffering
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn read_http(
    stream: &mut Stream,
    deadline: Instant,
    hide: &[String],
    trace: &mut ResponseTrace,
    max_header: usize,
    spill: SpillCfg,
    ignore_headers: u32,
    configured_buffering: bool,
    intercept_errors: bool,
    head_only: bool,
) -> Result<HttpBuffered, (ReadFailure, bool)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let (head_end, body_at) = loop {
        if buf.len() > max_header {
            return Err((ReadFailure::protocol(), true));
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err((read_failure(Fail::Timeout), !buf.is_empty()));
        }
        match timeout(left, stream.read(&mut tmp)).await {
            Ok(Ok(0)) => {
                return Err((read_failure(Fail::Error), !buf.is_empty()));
            }
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
            Ok(Err(_)) => return Err((read_failure(Fail::Error), !buf.is_empty())),
            Err(_) => return Err((read_failure(Fail::Timeout), !buf.is_empty())),
        }
        if let Some(split) = find_split(&buf) {
            break split;
        }
    };
    if head_end > max_header {
        return Err((
            ReadFailure {
                fail: Fail::InvalidHeader,
                kind: "protocol",
            },
            false,
        ));
    }
    let head = buf[..head_end].to_vec();
    let mut body = buf[body_at..].to_vec();
    // A syntactically malformed HTTP header block is nginx's
    // NGX_HTTP_UPSTREAM_INVALID_HEADER (`invalid_header`), not a generic I/O
    // error: detect it before the Content-Length requirement below so the
    // response can still be retried on the next upstream when configured.
    let Ok((parsed_status, raw)) = parse_response_head(&head, &[]) else {
        return Err((
            ReadFailure {
                fail: Fail::InvalidHeader,
                kind: "protocol",
            },
            false,
        ));
    };
    let status = if trace.is_recording() {
        parse_response_head(&head, hide)
            .ok()
            .map(|(status, _)| status)
    } else {
        None
    };
    trace.headers_ready(status.or(Some(parsed_status)), body_at);
    if !effective_response_buffering(
        configured_buffering,
        intercept_errors,
        ignore_headers,
        &raw,
        parsed_status,
        head_only,
    ) {
        let content_length = content_length_header(&head);
        if let Some(need) = content_length {
            if body.len() > need {
                body.truncate(need);
            }
        }
        return Ok(HttpBuffered::Stream {
            head,
            first: body,
            content_length,
            raw,
        });
    }
    buffer_http_body(
        stream,
        deadline,
        trace,
        head,
        body,
        parsed_status,
        spill,
        !intercept_errors && !head_only,
    )
    .await
}

/// Finish a buffered SCGI/uWSGI body after the header was accepted.
/// Content-Length is required except 204/304/205. Busy send and temp spill
/// match `*_buffering on`.
#[allow(clippy::too_many_arguments)]
pub(super) async fn buffer_http_body(
    stream: &mut Stream,
    deadline: Instant,
    trace: &mut ResponseTrace,
    head: Vec<u8>,
    mut body: Vec<u8>,
    parsed_status: StatusCode,
    spill: SpillCfg,
    allow_early: bool,
) -> Result<HttpBuffered, (ReadFailure, bool)> {
    let mut tmp = [0u8; 4096];
    // 204/304/205 не несут тела: Content-Length может отсутствовать.
    // Остальные буферизованные ответы SCGI/uWSGI по-прежнему требуют длину.
    let need = match content_length_header(&head) {
        Some(need) => need,
        None if empty_body_status(parsed_status) => 0,
        None => return Err((ReadFailure::protocol(), true)),
    };
    if spill.rejects_known_length(need) {
        return Err((ReadFailure::protocol(), true));
    }
    let early = allow_early && !empty_body_status(parsed_status);
    if need <= spill.memory {
        while body.len() < need {
            if early && spill.should_start_send(body.len(), false) {
                let mut store = ReplyStore::new(spill.clone());
                if store.push(&body, body.len()).await.is_err() {
                    return Err((ReadFailure::protocol(), true));
                }
                return Ok(HttpBuffered::Busy(HttpBusy { head, store, need }));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err((read_failure(Fail::Timeout), true));
            }
            match timeout(left, stream.read(&mut tmp)).await {
                Ok(Ok(0)) => return Err((read_failure(Fail::Error), true)),
                Ok(Ok(n)) => body.extend_from_slice(&tmp[..n]),
                Ok(Err(_)) => return Err((read_failure(Fail::Error), true)),
                Err(_) => return Err((read_failure(Fail::Timeout), true)),
            }
        }
        body.truncate(need);
        trace.body_ready(body.len());
        return Ok(HttpBuffered::Full(head, body));
    }
    let mut store = ReplyStore::new(spill.clone());
    let first = body.len().min(need);
    if store.push(&body[..first], first).await.is_err() {
        return Err((ReadFailure::protocol(), true));
    }
    if early && store.len() < need && spill.should_start_send(store.len(), false) {
        return Ok(HttpBuffered::Busy(HttpBusy { head, store, need }));
    }
    while store.len() < need {
        if early && spill.should_start_send(store.len(), false) {
            return Ok(HttpBuffered::Busy(HttpBusy { head, store, need }));
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err((read_failure(Fail::Timeout), true));
        }
        match timeout(left, stream.read(&mut tmp)).await {
            Ok(Ok(0)) => return Err((read_failure(Fail::Error), true)),
            Ok(Ok(n)) => {
                let take = n.min(need.saturating_sub(store.len()));
                let next = store.len().saturating_add(take);
                if store.push(&tmp[..take], next).await.is_err() {
                    return Err((ReadFailure::protocol(), true));
                }
            }
            Ok(Err(_)) => return Err((read_failure(Fail::Error), true)),
            Err(_) => return Err((read_failure(Fail::Timeout), true)),
        }
    }
    let body = store
        .finish()
        .await
        .map_err(|_| (ReadFailure::protocol(), true))?;
    trace.body_ready(body.len());
    Ok(HttpBuffered::Full(head, body))
}

/// Continue an SCGI/uWSGI buffered reply after busy send has started.
/// Memory/temp limits stay in force. After client bytes have gone out, a
/// later overflow or read error ends the body instead of inventing a second
/// status.
#[allow(clippy::too_many_arguments)]
pub(super) async fn continue_http_busy(
    mut conn: super::pool::Pooled,
    mut busy: HttpBusy,
    deadline: Instant,
    tx: mpsc::Sender<Result<Bytes, io::Error>>,
    response_trace: ResponseTrace,
    mut attempt: super::observe::AttemptTrace,
    status: StatusCode,
    cache: Option<super::cache::BusyCacheHandle>,
) {
    let mut sent = false;
    let mut client_gone = false;
    let mut total = 0usize;
    let mut held = None;
    let hold_last = cache.is_some();
    if let Err(outcome) = async {
        let prefix = busy
            .store
            .copy_all()
            .await
            .map_err(|_| AppOutcome::Error("protocol"))?;
        send_busy_chunk(
            &tx,
            prefix,
            &mut total,
            &mut sent,
            &mut client_gone,
            hold_last,
            &mut held,
        )
        .await;
        let mut tmp = [0u8; 8192];
        while busy.store.len() < busy.need {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(AppOutcome::Timeout("timeout"));
            }
            match timeout(left, conn.stream.read(&mut tmp)).await {
                Ok(Ok(0)) => return Err(AppOutcome::Error("io")),
                Ok(Ok(n)) => {
                    let take = n.min(busy.need.saturating_sub(busy.store.len()));
                    let next = busy.store.len().saturating_add(take);
                    if busy.store.push(&tmp[..take], next).await.is_err() {
                        return Err(AppOutcome::Error("protocol"));
                    }
                    if !client_gone {
                        send_busy_chunk(
                            &tx,
                            tmp[..take].to_vec(),
                            &mut total,
                            &mut sent,
                            &mut client_gone,
                            hold_last,
                            &mut held,
                        )
                        .await;
                    } else {
                        total = total.saturating_add(take);
                    }
                }
                Ok(Err(_)) => return Err(AppOutcome::Error("io")),
                Err(_) => return Err(AppOutcome::Timeout("timeout")),
            }
        }
        Ok(())
    }
    .await
    {
        if let Some(cache) = cache {
            cache.finish(None).await;
        }
        if sent && !client_gone {
            let _ = tx
                .send(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "upstream response failed",
                )))
                .await;
        }
        attempt.record_response(status, total);
        response_trace.finish(outcome, Some(status), Some(total));
        attempt.finish(outcome);
        drop(conn);
        return;
    }
    let body = busy.store.finish().await.ok();
    if let Some(cache) = cache {
        cache.finish(body.as_deref()).await;
    }
    if let Some(byte) = held.take() {
        if !client_gone {
            send_busy_chunk(
                &tx,
                vec![byte],
                &mut total,
                &mut sent,
                &mut client_gone,
                false,
                &mut held,
            )
            .await;
        } else {
            total = total.saturating_add(1);
        }
    }
    attempt.record_response(status, total);
    response_trace.finish(AppOutcome::Complete, Some(status), Some(total));
    attempt.finish(AppOutcome::Complete);
    drop(conn);
}

async fn send_busy_chunk(
    tx: &mpsc::Sender<Result<Bytes, io::Error>>,
    mut bytes: Vec<u8>,
    total: &mut usize,
    sent: &mut bool,
    client_gone: &mut bool,
    hold_last: bool,
    held: &mut Option<u8>,
) {
    if hold_last {
        if let Some(prev) = held.take() {
            let mut out = Vec::with_capacity(bytes.len().saturating_add(1));
            out.push(prev);
            if let Some((last, rest)) = bytes.split_last() {
                out.extend_from_slice(rest);
                *held = Some(*last);
            } else {
                *held = Some(prev);
                return;
            }
            bytes = out;
        } else if let Some((last, rest)) = bytes.split_last() {
            *held = Some(*last);
            bytes = rest.to_vec();
        }
    }
    if bytes.is_empty() {
        return;
    }
    *total = total.saturating_add(bytes.len());
    *sent = true;
    if tx.send(Ok(Bytes::from(bytes))).await.is_err() {
        *client_gone = true;
    }
}

/// Заголовок HTTP-ответа SCGI/uWSGI без требования Content-Length и без
/// предела buffered body cap. Уже прочитанный кусок тела после разделителя
/// возвращается как есть. Если Content-Length есть и этот кусок длиннее
/// него, заголовок считается битым (`invalid_header`, повтор возможен).
pub(super) async fn read_http_head(
    stream: &mut Stream,
    deadline: Instant,
    hide: &[String],
    trace: &mut ResponseTrace,
    max_header: usize,
) -> Result<(Vec<u8>, Vec<u8>, Option<usize>), (ReadFailure, bool)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let (head_end, body_at) = loop {
        if buf.len() > max_header {
            return Err((ReadFailure::protocol(), true));
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err((read_failure(Fail::Timeout), !buf.is_empty()));
        }
        match timeout(left, stream.read(&mut tmp)).await {
            Ok(Ok(0)) => {
                return Err((read_failure(Fail::Error), !buf.is_empty()));
            }
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
            Ok(Err(_)) => return Err((read_failure(Fail::Error), !buf.is_empty())),
            Err(_) => return Err((read_failure(Fail::Timeout), !buf.is_empty())),
        }
        if let Some(split) = find_split(&buf) {
            break split;
        }
    };
    if head_end > max_header {
        return Err((
            ReadFailure {
                fail: Fail::InvalidHeader,
                kind: "protocol",
            },
            false,
        ));
    }
    let head = buf[..head_end].to_vec();
    let body = buf[body_at..].to_vec();
    if parse_response_head(&head, &[]).is_err() {
        return Err((
            ReadFailure {
                fail: Fail::InvalidHeader,
                kind: "protocol",
            },
            false,
        ));
    }
    let content_length = content_length_header(&head);
    if let Some(need) = content_length {
        if body.len() > need {
            return Err((
                ReadFailure {
                    fail: Fail::InvalidHeader,
                    kind: "protocol",
                },
                false,
            ));
        }
    }
    let status = if trace.is_recording() {
        parse_response_head(&head, hide)
            .ok()
            .map(|(status, _)| status)
    } else {
        None
    };
    trace.headers_ready(status, body_at);
    Ok((head, body, content_length))
}

struct HttpStreamBody {
    receiver: mpsc::Receiver<Result<Bytes, io::Error>>,
    done: bool,
}

impl HttpStreamBody {
    fn new(receiver: mpsc::Receiver<Result<Bytes, io::Error>>) -> Self {
        Self {
            receiver,
            done: false,
        }
    }
}

impl Body for HttpStreamBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(None);
        }
        loop {
            match this.receiver.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(bytes))) => {
                    if bytes.is_empty() {
                        continue;
                    }
                    return Poll::Ready(Some(Ok(Frame::data(bytes))));
                }
                Poll::Ready(Some(Err(error))) => {
                    this.done = true;
                    return Poll::Ready(Some(Err(error)));
                }
                Poll::Ready(None) => {
                    this.done = true;
                    return Poll::Ready(None);
                }
            }
        }
    }
}

pub(super) fn http_stream_body(receiver: mpsc::Receiver<Result<Bytes, io::Error>>) -> RespBody {
    HttpStreamBody::new(receiver).boxed()
}

/// Потоковое тело SCGI/uWSGI (`buffering off`). Content-Length клиенту не
/// ставится. Соединение не возвращается в пул: в конце всегда закрывается.
/// `discard` — 204/304/205: тело дочитывается по тем же правилам и выбрасывается.
#[allow(clippy::too_many_arguments)]
pub(super) async fn stream_http_body(
    mut conn: Pooled,
    first: Vec<u8>,
    content_length: Option<usize>,
    read_timeout: Duration,
    tx: mpsc::Sender<Result<Bytes, io::Error>>,
    response_trace: ResponseTrace,
    mut attempt: AttemptTrace,
    status: StatusCode,
    discard: bool,
) {
    let mut total = 0usize;
    if let Err(outcome) = forward_http_body(
        &mut conn.stream,
        first,
        content_length,
        read_timeout,
        &tx,
        discard,
        &mut total,
    )
    .await
    {
        if !matches!(outcome, AppOutcome::Error("client")) {
            let _ = tx
                .send(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "upstream response failed",
                )))
                .await;
        }
        attempt.record_response(status, total);
        response_trace.finish(outcome, Some(status), Some(total));
        attempt.finish(outcome);
        drop(conn);
        return;
    }
    attempt.record_response(status, total);
    response_trace.finish(AppOutcome::Complete, Some(status), Some(total));
    attempt.finish(AppOutcome::Complete);
    drop(conn);
}

async fn forward_http_body(
    stream: &mut Stream,
    first: Vec<u8>,
    content_length: Option<usize>,
    read_timeout: Duration,
    tx: &mpsc::Sender<Result<Bytes, io::Error>>,
    discard: bool,
    total: &mut usize,
) -> Result<(), AppOutcome> {
    match content_length {
        Some(need) => {
            let have = first.len();
            if !discard {
                send_body_chunk(tx, first, total).await?;
            } else {
                *total = total.saturating_add(have);
            }
            let mut left = need.saturating_sub(have);
            let mut tmp = [0u8; 8192];
            while left > 0 {
                let chunk = left.min(tmp.len());
                let n =
                    read_body_chunk(stream, &mut tmp[..chunk], read_timeout, tx, discard).await?;
                if n == 0 {
                    return Err(AppOutcome::Error("io"));
                }
                left -= n;
                if discard {
                    *total = total.saturating_add(n);
                } else {
                    send_body_chunk(tx, tmp[..n].to_vec(), total).await?;
                }
            }
            Ok(())
        }
        None => {
            if !discard {
                send_body_chunk(tx, first, total).await?;
            } else {
                *total = total.saturating_add(first.len());
            }
            let mut tmp = [0u8; 8192];
            loop {
                let n = read_body_chunk(stream, &mut tmp, read_timeout, tx, discard).await?;
                if n == 0 {
                    return Ok(());
                }
                if discard {
                    *total = total.saturating_add(n);
                } else {
                    send_body_chunk(tx, tmp[..n].to_vec(), total).await?;
                }
            }
        }
    }
}

async fn send_body_chunk(
    tx: &mpsc::Sender<Result<Bytes, io::Error>>,
    bytes: Vec<u8>,
    total: &mut usize,
) -> Result<(), AppOutcome> {
    if bytes.is_empty() {
        return Ok(());
    }
    *total = total.saturating_add(bytes.len());
    if tx.send(Ok(Bytes::from(bytes))).await.is_err() {
        Err(AppOutcome::Error("client"))
    } else {
        Ok(())
    }
}

/// Очередное чтение тела со свежим `read_timeout`. `Ok(0)` — чистый EOF.
/// Закрытый канал (клиент ушёл) прерывает чтение, кроме режима `discard`,
/// где тело всё равно нужно дочитать и выбросить.
async fn read_body_chunk(
    stream: &mut Stream,
    buf: &mut [u8],
    read_timeout: Duration,
    tx: &mpsc::Sender<Result<Bytes, io::Error>>,
    discard: bool,
) -> Result<usize, AppOutcome> {
    if buf.is_empty() {
        return Ok(0);
    }
    let read = timeout(read_timeout, stream.read(buf));
    let result = if discard {
        read.await
    } else {
        tokio::select! {
            biased;
            _ = tx.closed() => return Err(AppOutcome::Error("client")),
            result = read => result,
        }
    };
    match result {
        Ok(Ok(n)) => Ok(n),
        Ok(Err(_)) => Err(AppOutcome::Error("io")),
        Err(_) => Err(AppOutcome::Timeout("timeout")),
    }
}

pub(super) fn content_length_header(head: &[u8]) -> Option<usize> {
    let text = String::from_utf8_lossy(head);
    let value = header_value(&text, "content-length")?;
    value.parse().ok()
}
pub(super) fn find_split(buf: &[u8]) -> Option<(usize, usize)> {
    if let Some(pos) = buf.windows(4).position(|part| part == b"\r\n\r\n") {
        return Some((pos, pos + 4));
    }
    buf.windows(2)
        .position(|part| part == b"\n\n")
        .map(|pos| (pos, pos + 2))
}

/// Original CGI/HTTP response headers before `*_hide_header`. Cacheability
/// (`X-Accel-Expires`, Set-Cookie, Vary, …) uses this map even if a later
/// hide removes the field from the client response.
#[derive(Clone)]
pub(super) struct UpstreamHeaders(pub HeaderMap);

pub(super) fn attach_upstream_headers(
    mut response: Response<RespBody>,
    headers: HeaderMap,
) -> Response<RespBody> {
    response.extensions_mut().insert(UpstreamHeaders(headers));
    response
}

pub(super) fn parse_response_head(
    head: &[u8],
    hide: &[String],
) -> Result<(StatusCode, HeaderMap), ()> {
    let text = String::from_utf8_lossy(head);
    let mut status = StatusCode::OK;
    let mut headers = HeaderMap::new();
    let mut lines = text.split('\n').map(|line| line.trim_end_matches('\r'));
    let Some(first) = lines.next() else {
        return Ok((status, headers));
    };
    let mut rest_first = true;
    if let Some(code) = first.strip_prefix("HTTP/") {
        let token = code.split_whitespace().nth(1).ok_or(())?;
        status = StatusCode::from_u16(token.parse().map_err(|_| ())?).map_err(|_| ())?;
        rest_first = false;
    }
    if rest_first {
        push_header(&mut headers, &mut status, first, hide)?;
    }
    for line in lines {
        if line.is_empty() {
            continue;
        }
        push_header(&mut headers, &mut status, line, hide)?;
    }
    Ok((status, headers))
}

fn push_header(
    headers: &mut HeaderMap,
    status: &mut StatusCode,
    line: &str,
    hide: &[String],
) -> Result<(), ()> {
    let Some((name, value)) = line.split_once(':') else {
        return Err(());
    };
    let name = name.trim();
    let value = value.trim();
    if name.eq_ignore_ascii_case("status") {
        let token = value.split_whitespace().next().ok_or(())?;
        *status = StatusCode::from_u16(token.parse().map_err(|_| ())?).map_err(|_| ())?;
        return Ok(());
    }
    if matches!(
        name.to_ascii_lowercase().as_str(),
        "connection" | "keep-alive" | "transfer-encoding" | "content-length"
    ) {
        return Ok(());
    }
    if hide.iter().any(|item| item.eq_ignore_ascii_case(name)) {
        return Ok(());
    }
    let Ok(header_name) = HeaderName::from_bytes(name.as_bytes()) else {
        return Ok(());
    };
    let Ok(header_value) = HeaderValue::from_str(value) else {
        return Ok(());
    };
    headers.append(header_name, header_value);
    Ok(())
}

fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    for line in head.split('\n') {
        let line = line.trim_end_matches('\r');
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case(name) {
            return Some(value.trim());
        }
    }
    None
}

pub(super) fn bytes_response(
    status: StatusCode,
    mut headers: HeaderMap,
    body: Bytes,
) -> Response<RespBody> {
    let len = body.len();
    let mut response = Response::new(full_body(body));
    *response.status_mut() = status;
    if let Ok(value) = HeaderValue::from_str(&len.to_string()) {
        headers.insert(header::CONTENT_LENGTH, value);
    }
    *response.headers_mut() = headers;
    response
}

pub(super) fn full_body(bytes: Bytes) -> RespBody {
    Full::new(bytes).map_err(|err| match err {}).boxed()
}

/// Ответ с потоковым телом (`fastcgi_buffering off`). Content-Length и
/// Transfer-Encoding апстрима уже удалены `parse_response_head`; отсутствие
/// Content-Length заставляет hyper отдать HTTP/1.1-тело chunked, а
/// HTTP/2/3 — DATA-фреймами без объявленной длины.
pub(super) fn stream_response(
    status: StatusCode,
    headers: HeaderMap,
    body: RespBody,
) -> Response<RespBody> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    response
}

/// Busy send with a length already known from the upstream header keeps
/// `Content-Length`. Unknown length stays chunked, matching buffering off.
pub(super) fn busy_stream_response(
    status: StatusCode,
    mut headers: HeaderMap,
    body: RespBody,
    content_length: Option<usize>,
) -> Response<RespBody> {
    if let Some(len) = content_length {
        if let Ok(value) = HeaderValue::from_str(&len.to_string()) {
            headers.insert(header::CONTENT_LENGTH, value);
        }
    }
    stream_response(status, headers, body)
}
