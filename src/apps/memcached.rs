use bytes::Bytes;
use hyper::StatusCode;
use tokio::net::TcpStream;
use tokio::time::Instant;

use super::observe::ResponseTrace;
use super::transport::{read_exact_deadline, read_failure, ReadFailure, MAX_HEADER, MAX_REPLY};

pub(super) async fn read_memcached(
    stream: &mut TcpStream,
    deadline: Instant,
    trace: &mut ResponseTrace,
) -> Result<Option<Bytes>, (ReadFailure, bool)> {
    let (line, line_bytes) = match read_line(stream, deadline).await {
        Ok(line) => line,
        Err(error) => return Err((error, false)),
    };
    if line == "END" {
        trace.headers_ready(Some(StatusCode::NOT_FOUND), line_bytes);
        trace.body_ready(0);
        return Ok(None);
    }
    let Some(size) = value_size(&line) else {
        return Err((ReadFailure::protocol(), true));
    };
    if size > MAX_REPLY {
        return Err((ReadFailure::protocol(), true));
    }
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
    Ok(Some(Bytes::from(data)))
}

fn value_size(line: &str) -> Option<usize> {
    let mut parts = line.split(' ');
    if parts.next() != Some("VALUE") {
        return None;
    }
    let _key = parts.next()?;
    let _flags = parts.next()?;
    parts.next()?.parse().ok()
}

async fn read_line(
    stream: &mut TcpStream,
    deadline: Instant,
) -> Result<(String, usize), ReadFailure> {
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
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    String::from_utf8(buf)
        .map(|text| (text, read))
        .map_err(|_| ReadFailure::protocol())
}
