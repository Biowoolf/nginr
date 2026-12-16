use bytes::Bytes;
use hyper::{Response, StatusCode};

use tokio::time::Instant;

use crate::http::{text_response, RespBody};

use super::observe::ResponseTrace;
use super::response::{bytes_response, find_split, parse_response_head};
use super::transport::{
    read_exact_deadline, read_failure, Fail, Outgoing, ReadFailure, Stream, MAX_HEADER, MAX_REPLY,
};

pub(super) const FCGI_BEGIN: u8 = 1;
pub(super) const FCGI_END: u8 = 3;
pub(super) const FCGI_PARAMS: u8 = 4;
pub(super) const FCGI_STDIN: u8 = 5;
pub(super) const FCGI_STDOUT: u8 = 6;
pub(super) const FCGI_STDERR: u8 = 7;
pub(super) fn build_fastcgi(
    pairs: &[(String, String)],
    body: &[u8],
    keep_conn: bool,
) -> Result<Outgoing, ()> {
    let mut prelude = fcgi_record(FCGI_BEGIN, &begin_body(keep_conn))?;
    prelude.extend(encode_params(pairs)?);
    Ok(Outgoing {
        prelude,
        body: Bytes::from(encode_stdin(body)?),
        epilogue: fcgi_record(FCGI_STDIN, &[])?,
        memcached_key: None,
    })
}

fn begin_body(keep_conn: bool) -> [u8; 8] {
    // appRole = RESPONDER (1), flags = FCGI_KEEP_CONN (1) при
    // `fastcgi_keep_conn on` — как nginx: флаг уходит в BEGIN_REQUEST даже
    // без upstream keepalive (пул тогда всё равно не создаётся, и nginx
    // закроет соединение сам).
    [0, 1, u8::from(keep_conn), 0, 0, 0, 0, 0]
}

fn encode_params(pairs: &[(String, String)]) -> Result<Vec<u8>, ()> {
    let mut records = Vec::new();
    let mut current = Vec::new();
    for (name, value) in pairs {
        let mut one = Vec::new();
        write_nv(&mut one, name, value)?;
        if one.len() > 65_535 {
            return Err(());
        }
        if current.len() + one.len() > 65_535 && !current.is_empty() {
            records.extend(fcgi_record(FCGI_PARAMS, &current)?);
            current.clear();
        }
        current.extend_from_slice(&one);
    }
    if !current.is_empty() {
        records.extend(fcgi_record(FCGI_PARAMS, &current)?);
    }
    records.extend(fcgi_record(FCGI_PARAMS, &[])?);
    Ok(records)
}

fn write_nv(out: &mut Vec<u8>, name: &str, value: &str) -> Result<(), ()> {
    push_len(out, name.len())?;
    push_len(out, value.len())?;
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

fn push_len(out: &mut Vec<u8>, len: usize) -> Result<(), ()> {
    if len < 128 {
        out.push(u8::try_from(len).map_err(|_| ())?);
        return Ok(());
    }
    if len > 0x7fff_ffff {
        return Err(());
    }
    let len = u32::try_from(len).map_err(|_| ())?;
    out.push(u8::try_from((len >> 24) | 0x80).map_err(|_| ())?);
    out.push(u8::try_from((len >> 16) & 0xff).map_err(|_| ())?);
    out.push(u8::try_from((len >> 8) & 0xff).map_err(|_| ())?);
    out.push(u8::try_from(len & 0xff).map_err(|_| ())?);
    Ok(())
}

fn encode_stdin(body: &[u8]) -> Result<Vec<u8>, ()> {
    let mut out = Vec::new();
    for chunk in body.chunks(32_768) {
        out.extend(fcgi_record(FCGI_STDIN, chunk)?);
    }
    Ok(out)
}

pub(super) fn fcgi_record(kind: u8, content: &[u8]) -> Result<Vec<u8>, ()> {
    let len = u16::try_from(content.len()).map_err(|_| ())?;
    let pad = (8 - (content.len() % 8)) % 8;
    let mut out = Vec::with_capacity(8 + content.len() + pad);
    out.push(1);
    out.push(kind);
    out.push(0);
    out.push(1);
    out.extend_from_slice(&len.to_be_bytes());
    out.push(u8::try_from(pad).map_err(|_| ())?);
    out.push(0);
    out.extend_from_slice(content);
    out.resize(out.len() + pad, 0);
    Ok(out)
}
/// Read failure classification while the FastCGI response header is still
/// outstanding. nginx returns `NGX_HTTP_UPSTREAM_INVALID_HEADER` for a bad
/// FastCGI record (version / request id / record type), for a zero-length
/// `FCGI_STDOUT` before the CGI header is complete, for an `END_REQUEST`
/// before the CGI header is complete, and for an oversized/malformed CGI
/// header; a peer EOF / I/O error before the header is complete is
/// `NGX_HTTP_UPSTREAM_FT_ERROR`, not `invalid_header`.
///
/// `headers_seen` says whether a complete, syntactically valid CGI header
/// block was already accepted. From that moment the response counts as
/// started: later failures are ordinary errors and never retried.
fn fcgi_read_failure(fail: Fail, headers_seen: bool) -> (ReadFailure, bool) {
    if fail == Fail::Timeout {
        return (
            ReadFailure {
                fail: Fail::Timeout,
                kind: "timeout",
            },
            headers_seen,
        );
    }
    if headers_seen {
        // Malformed record after the CGI header has been accepted: the
        // response is already committed, connection must be closed.
        (ReadFailure::protocol(), true)
    } else {
        // EOF / I/O error before the header was complete (nginx FT_ERROR).
        (read_failure(fail), false)
    }
}

/// Mark the read as invalid_header before headers have been accepted.
fn invalid_header() -> (ReadFailure, bool) {
    (
        ReadFailure {
            fail: Fail::InvalidHeader,
            kind: "protocol",
        },
        false,
    )
}

pub(super) async fn read_fcgi(
    stream: &mut Stream,
    deadline: Instant,
    hide: &[String],
    trace: &mut ResponseTrace,
) -> Result<Vec<u8>, (ReadFailure, bool)> {
    let mut stdout = Vec::new();
    // `Some(body_at)` once the CGI header block was found and parsed
    // successfully: from here on failures must not be retried.
    let mut body_start: Option<usize> = None;
    loop {
        let mut header = [0u8; 8];
        if let Err(fail) = read_exact_deadline(stream, &mut header, deadline).await {
            return Err(fcgi_read_failure(fail, body_start.is_some()));
        }
        // version = 1, requestId = 1: записи чужого запроса не должны
        // попасть в этот ответ (и тем более в переиспользуемое соединение).
        if header[0] != 1 || header[2] != 0 || header[3] != 1 {
            return Err(match body_start {
                Some(_) => (ReadFailure::protocol(), true),
                None => invalid_header(),
            });
        }
        let kind = header[1];
        // nginx's record parser only accepts STDOUT / STDERR / END_REQUEST;
        // anything else before the header is `invalid_header`.
        if !matches!(kind, FCGI_STDOUT | FCGI_STDERR | FCGI_END) {
            return Err(match body_start {
                Some(_) => (ReadFailure::protocol(), true),
                None => invalid_header(),
            });
        }
        let len = usize::from(u16::from_be_bytes([header[4], header[5]]));
        let pad = usize::from(header[6]);
        let mut content = vec![0u8; len];
        if let Err(fail) = read_exact_deadline(stream, &mut content, deadline).await {
            return Err(fcgi_read_failure(fail, body_start.is_some()));
        }
        if pad > 0 {
            let mut padding = vec![0u8; pad];
            if let Err(fail) = read_exact_deadline(stream, &mut padding, deadline).await {
                return Err(fcgi_read_failure(fail, body_start.is_some()));
            }
        }
        match kind {
            FCGI_STDOUT => {
                if content.is_empty() {
                    if body_start.is_none() {
                        // Empty STDOUT before the CGI header is complete is
                        // "upstream prematurely closed FastCGI stdout".
                        return Err(invalid_header());
                    }
                    // The end-of-stdout marker after accepted headers.
                    continue;
                }
                if stdout.len().saturating_add(content.len()) > MAX_REPLY {
                    return Err(match body_start {
                        Some(_) => (ReadFailure::protocol(), true),
                        None => invalid_header(),
                    });
                }
                stdout.extend_from_slice(&content);
                if body_start.is_none() {
                    if let Some((head_end, body_at)) = find_split(&stdout) {
                        if head_end > MAX_HEADER {
                            return Err(invalid_header());
                        }
                        match parse_response_head(&stdout[..head_end], hide) {
                            Ok((status, _)) => {
                                body_start = Some(body_at);
                                trace.headers_ready(Some(status), body_at);
                            }
                            Err(()) => return Err(invalid_header()),
                        }
                    } else if stdout.len() > MAX_HEADER {
                        // nginx: "upstream sent too big header" ->
                        // NGX_HTTP_UPSTREAM_FT_INVALID_HEADER.
                        return Err(invalid_header());
                    }
                }
            }
            FCGI_STDERR => {}
            FCGI_END => {
                let Some(body_at) = body_start else {
                    // END_REQUEST before the CGI header was parsed: nginx
                    // treats a non-STDOUT/STDERR record here as invalid_header.
                    return Err(invalid_header());
                };
                // END_REQUEST body: appStatus(4) + protocolStatus(1) +
                // reserved(3). Только REQUEST_COMPLETE (0) означает, что
                // поток ответа завершён корректно и соединение можно
                // переиспользовать. appStatus — прикладной код, nginx его не
                // трактует как ошибку протокола.
                if content.len() != 8 || content[4] != 0 {
                    return Err((ReadFailure::protocol(), true));
                }
                trace.body_ready(stdout.len().saturating_sub(body_at));
                return Ok(stdout);
            }
            _ => unreachable!("record type was validated above"),
        }
    }
}

pub(super) fn fastcgi_response(stdout: &[u8], hide: &[String]) -> (Response<RespBody>, bool) {
    let Some((head_end, body_at)) = find_split(stdout) else {
        // read_fcgi only returns stdout after a valid CGI header block; a
        // headerless stdout is not a valid FastCGI response (nginx rejects it
        // as invalid_header).
        return (text_response(StatusCode::BAD_GATEWAY), false);
    };
    match parse_response_head(&stdout[..head_end], hide) {
        Ok((status, headers)) => (
            bytes_response(status, headers, Bytes::copy_from_slice(&stdout[body_at..])),
            true,
        ),
        Err(()) => (text_response(StatusCode::BAD_GATEWAY), false),
    }
}
