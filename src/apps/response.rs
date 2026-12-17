use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Response, StatusCode};
use tokio::io::AsyncReadExt;
use tokio::time::{timeout, Instant};

use crate::http::RespBody;

use super::observe::ResponseTrace;
use super::transport::{read_failure, Fail, ReadFailure, Stream, MAX_HEADER, MAX_REPLY};

pub(super) async fn read_http(
    stream: &mut Stream,
    deadline: Instant,
    hide: &[String],
    trace: &mut ResponseTrace,
) -> Result<(Vec<u8>, Vec<u8>), (ReadFailure, bool)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let (head_end, body_at) = loop {
        if buf.len() > MAX_HEADER {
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
    let head = buf[..head_end].to_vec();
    let mut body = buf[body_at..].to_vec();
    // A syntactically malformed HTTP header block is nginx's
    // NGX_HTTP_UPSTREAM_INVALID_HEADER (`invalid_header`), not a generic I/O
    // error: detect it before the Content-Length requirement below so the
    // response can still be retried on the next upstream when configured.
    if parse_response_head(&head, &[]).is_err() {
        return Err((
            ReadFailure {
                fail: Fail::InvalidHeader,
                kind: "protocol",
            },
            false,
        ));
    }
    let Some(need) = content_length_header(&head) else {
        return Err((ReadFailure::protocol(), true));
    };
    if need > MAX_REPLY {
        return Err((ReadFailure::protocol(), true));
    }
    let status = if trace.is_recording() {
        parse_response_head(&head, hide)
            .ok()
            .map(|(status, _)| status)
    } else {
        None
    };
    trace.headers_ready(status, body_at);
    while body.len() < need {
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
    Ok((head, body))
}

fn content_length_header(head: &[u8]) -> Option<usize> {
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
