use bytes::Bytes;
use hyper::StatusCode;
use tokio::time::Instant;

use super::observe::ResponseTrace;
use super::transport::{
    read_exact_deadline, read_failure, ReadFailure, Stream, MAX_HEADER, MAX_REPLY,
};

/// Decoded `VALUE <key> <flags> <bytes>` reply. `gzip` is true when the
/// configured `memcached_gzip_flag` bit was present in the upstream flags.
pub(super) struct MemcachedValue {
    pub(super) body: Bytes,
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
    let mut data = vec![0u8; size];
    if let Err(fail) = read_exact_deadline(stream, &mut data, deadline).await {
        return Err((read_failure(fail), true));
    }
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
    trace.body_ready(data.len());
    Ok(Some(MemcachedValue {
        body: Bytes::from(data),
        gzip,
    }))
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
