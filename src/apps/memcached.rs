use std::io;
use std::time::Duration;

use bytes::Bytes;
use hyper::StatusCode;
use tokio::sync::mpsc;
use tokio::time::Instant;

use super::observe::{AppOutcome, AttemptTrace, ResponseTrace};
use super::pool::Pooled;
use super::transport::{
    read_exact_deadline, read_failure, Fail, ReadFailure, Stream, MAX_HEADER, MAX_REPLY,
};

/// Chunk size for `memcached_buffering off` VALUE reads. Bounded so a large
/// declared length never allocates the whole body at once.
const STREAM_CHUNK: usize = 8192;

/// Decoded `VALUE <key> <flags> <bytes>` reply. `gzip` is true when the
/// configured `memcached_gzip_flag` bit was present in the upstream flags.
pub(super) struct MemcachedValue {
    pub(super) body: Bytes,
    pub(super) gzip: bool,
}

/// Accepted `VALUE` header for a streaming (`memcached_buffering off`) reply.
pub(super) struct MemcachedHead {
    pub(super) size: usize,
    pub(super) gzip: bool,
}

/// Read one memcached GET reply.
///
/// nginx's `ngx_http_memcached_process_header` compares the key in the VALUE
/// line with the requested key, validates the flags as a number only when
/// `memcached_gzip_flag` is configured, and treats the rest of the line as
/// the decimal data length. `END` means 404. A line not terminated by CRLF,
/// a wrong key, a non-numeric flag/length or an invalid terminator is an
/// invalid response (`invalid_response` for `memcached_next_upstream`).
///
/// The boolean in the error is "response headers were already accepted":
/// nginx has sent them to the client by then, so a later protocol/body error
/// cannot be retried on another upstream server.
pub(super) async fn read_memcached(
    stream: &mut Stream,
    deadline: Instant,
    trace: &mut ResponseTrace,
    key: &str,
    gzip_flag: u32,
) -> Result<Option<MemcachedValue>, (ReadFailure, bool)> {
    let Some(head) = read_memcached_head(stream, deadline, trace, key, gzip_flag).await? else {
        return Ok(None);
    };
    let mut data = vec![0u8; head.size];
    if let Err(fail) = read_exact_deadline(stream, &mut data, deadline).await {
        return Err((read_failure(fail), true));
    }
    finish_memcached_value(stream, deadline).await?;
    trace.body_ready(data.len());
    Ok(Some(MemcachedValue {
        body: Bytes::from(data),
        gzip: head.gzip,
    }))
}

/// Read and validate the memcached reply header without consuming the VALUE
/// body. `Ok(None)` is `END` (404). Header failures stay retryable.
pub(super) async fn read_memcached_head(
    stream: &mut Stream,
    deadline: Instant,
    trace: &mut ResponseTrace,
    key: &str,
    gzip_flag: u32,
) -> Result<Option<MemcachedHead>, (ReadFailure, bool)> {
    let (line, line_bytes) = match read_line(stream, deadline).await {
        Ok(line) => line,
        Err(error) => return Err((error, false)),
    };
    if line == "END" {
        trace.headers_ready(Some(StatusCode::NOT_FOUND), line_bytes);
        trace.body_ready(0);
        return Ok(None);
    }
    let Some((size, gzip)) = value_header(&line, key, gzip_flag) else {
        return Err((ReadFailure::protocol(), false));
    };
    trace.headers_ready(Some(StatusCode::OK), line_bytes);
    Ok(Some(MemcachedHead { size, gzip }))
}

/// Drain the declared VALUE body, trailing CRLF and `END` without sending
/// bytes to the client. Used by HEAD with `memcached_buffering off`.
pub(super) async fn drain_memcached_value(
    stream: &mut Stream,
    size: usize,
    deadline: Instant,
    trace: &mut ResponseTrace,
) -> Result<(), (ReadFailure, bool)> {
    let mut left = size;
    let mut tmp = [0u8; STREAM_CHUNK];
    while left > 0 {
        let want = left.min(tmp.len());
        if let Err(fail) = read_exact_deadline(stream, &mut tmp[..want], deadline).await {
            return Err((read_failure(fail), true));
        }
        left -= want;
    }
    finish_memcached_value(stream, deadline).await?;
    trace.body_ready(size);
    Ok(())
}

/// Stream the declared VALUE body to the client with bounded reads, then
/// require the trailing CRLF and `END`. The memcached connection is closed
/// at the end; nothing is written to a cache.
#[allow(clippy::too_many_arguments)]
pub(super) async fn stream_memcached_body(
    mut conn: Pooled,
    size: usize,
    read_timeout: Duration,
    tx: mpsc::Sender<Result<Bytes, io::Error>>,
    response_trace: ResponseTrace,
    mut attempt: AttemptTrace,
    status: StatusCode,
) {
    let mut total = 0usize;
    if let Err(outcome) =
        forward_memcached_body(&mut conn.stream, size, read_timeout, &tx, &mut total).await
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

async fn forward_memcached_body(
    stream: &mut Stream,
    size: usize,
    read_timeout: Duration,
    tx: &mpsc::Sender<Result<Bytes, io::Error>>,
    total: &mut usize,
) -> Result<(), AppOutcome> {
    let mut left = size;
    let mut tmp = [0u8; STREAM_CHUNK];
    while left > 0 {
        let want = left.min(tmp.len());
        let deadline = Instant::now() + read_timeout;
        tokio::select! {
            biased;
            _ = tx.closed() => return Err(AppOutcome::Error("client")),
            result = read_exact_deadline(stream, &mut tmp[..want], deadline) => {
                if let Err(fail) = result {
                    return Err(stream_fail(fail));
                }
            }
        }
        left -= want;
        *total = total.saturating_add(want);
        if tx
            .send(Ok(Bytes::copy_from_slice(&tmp[..want])))
            .await
            .is_err()
        {
            return Err(AppOutcome::Error("client"));
        }
    }
    let deadline = Instant::now() + read_timeout;
    finish_memcached_value(stream, deadline)
        .await
        .map_err(|(error, _)| stream_fail(error.fail))
}

async fn finish_memcached_value(
    stream: &mut Stream,
    deadline: Instant,
) -> Result<(), (ReadFailure, bool)> {
    let mut crlf = [0u8; 2];
    if let Err(fail) = read_exact_deadline(stream, &mut crlf, deadline).await {
        return Err((read_failure(fail), true));
    }
    if &crlf != b"\r\n" {
        return Err((ReadFailure::protocol(), true));
    }
    let (end, _end_bytes) = match read_line(stream, deadline).await {
        Ok(line) => line,
        Err(error) => return Err((error, true)),
    };
    if end != "END" {
        return Err((ReadFailure::protocol(), true));
    }
    Ok(())
}

fn stream_fail(fail: Fail) -> AppOutcome {
    if fail == Fail::Timeout {
        AppOutcome::Timeout("timeout")
    } else {
        AppOutcome::Error("io")
    }
}

fn value_header(line: &str, key: &str, gzip_flag: u32) -> Option<(usize, bool)> {
    let rest = line.strip_prefix("VALUE ")?;
    let rest = rest.strip_prefix(key)?;
    let rest = rest.strip_prefix(' ')?;
    let (length_text, gzip) = if gzip_flag != 0 {
        let (flags_text, rest) = rest.split_once(' ')?;
        if flags_text.is_empty() || !flags_text.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        // ngx_atoi returns NGX_ERROR once the value no longer fits ngx_int_t.
        let flags: u64 = flags_text.parse().ok()?;
        if flags > i64::MAX as u64 {
            return None;
        }
        (rest, flags & u64::from(gzip_flag) != 0)
    } else {
        // With gzip_flag unset nginx skips the flags token without parsing it.
        let (_flags, rest) = rest.split_once(' ')?;
        (rest, false)
    };
    if length_text.is_empty() || !length_text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let length: u64 = length_text.parse().ok()?;
    if length > MAX_REPLY as u64 {
        return None;
    }
    usize::try_from(length).ok().map(|size| (size, gzip))
}

async fn read_line(stream: &mut Stream, deadline: Instant) -> Result<(String, usize), ReadFailure> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    let mut read = 0usize;
    loop {
        if buf.len() > MAX_HEADER {
            return Err(ReadFailure::protocol());
        }
        if let Err(fail) = read_exact_deadline(stream, &mut byte, deadline).await {
            return Err(read_failure(fail));
        }
        read += 1;
        if byte[0] == b'\n' {
            break;
        }
        buf.push(byte[0]);
    }
    // nginx requires every memcached line to end with CRLF.
    if buf.last() != Some(&b'\r') {
        return Err(ReadFailure::protocol());
    }
    buf.pop();
    String::from_utf8(buf)
        .map(|text| (text, read))
        .map_err(|_| ReadFailure::protocol())
}
