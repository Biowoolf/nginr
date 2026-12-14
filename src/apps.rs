//! FastCGI, SCGI, uwsgi, memcached и туннель CONNECT к уже настроенному прокси.

use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{timeout, Instant};

use crate::http::{text_response, RespBody};
use crate::proxy::{Proxy, Target};
use crate::vars::{self, Template};

const FCGI_BEGIN: u8 = 1;
const FCGI_END: u8 = 3;
const FCGI_PARAMS: u8 = 4;
const FCGI_STDIN: u8 = 5;
const FCGI_STDOUT: u8 = 6;
const FCGI_STDERR: u8 = 7;
const MAX_HEADER: usize = 64 * 1024;
const MAX_REPLY: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Fastcgi,
    Scgi,
    Uwsgi,
    Memcached,
}

#[derive(Clone)]
pub(crate) struct Param {
    pub name: String,
    pub value: Template,
}

/// Один из четырёх прокси приложения. Тело запроса читается до соединения.
#[derive(Clone)]
pub struct App {
    kind: Kind,
    addrs: Vec<SocketAddr>,
    params: Vec<Param>,
    hide: Vec<String>,
    key: Option<Template>,
    connect_timeout: Duration,
    read_timeout: Duration,
    send_timeout: Duration,
    next_error: bool,
    next_timeout: bool,
    next_non_idempotent: bool,
}

impl std::fmt::Debug for App {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("App")
            .field("kind", &self.kind)
            .field("addrs", &self.addrs)
            .field("connect_timeout", &self.connect_timeout)
            .field("read_timeout", &self.read_timeout)
            .field("send_timeout", &self.send_timeout)
            .finish()
    }
}

pub(crate) struct Spec {
    pub kind: Kind,
    pub addrs: Vec<SocketAddr>,
    pub params: Vec<Param>,
    pub hide: Vec<String>,
    pub key: Option<Template>,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub send_timeout: Duration,
    pub next_error: bool,
    pub next_timeout: bool,
    pub next_non_idempotent: bool,
}

pub(crate) fn open(spec: Spec) -> App {
    App {
        kind: spec.kind,
        addrs: spec.addrs,
        params: spec.params,
        hide: spec.hide,
        key: spec.key,
        connect_timeout: spec.connect_timeout,
        read_timeout: spec.read_timeout,
        send_timeout: spec.send_timeout,
        next_error: spec.next_error,
        next_timeout: spec.next_timeout,
        next_non_idempotent: spec.next_non_idempotent,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fail {
    Timeout,
    Error,
    Limit,
}

struct Miss {
    fail: Fail,
    sent: bool,
    saw_response: bool,
}

struct Outgoing {
    prelude: Vec<u8>,
    body: Bytes,
    epilogue: Vec<u8>,
}

pub(crate) async fn forward(
    request: Request<Incoming>,
    app: &App,
    req: &mut vars::Req<'_>,
    max_body: u64,
) -> Response<RespBody> {
    match content_length(request.headers()) {
        Err(()) => return text_response(StatusCode::BAD_REQUEST),
        Ok(Some(len)) if len > max_body => return text_response(StatusCode::PAYLOAD_TOO_LARGE),
        Ok(_) => {}
    }
    if app.kind == Kind::Memcached && request.method() != Method::GET {
        return method_not_allowed();
    }
    let (_, incoming) = request.into_parts();
    let body = match read_body(incoming, max_body, app.send_timeout).await {
        Ok(body) => body,
        Err(fail) => return text_response(status_of(fail)),
    };
    let outgoing = match build_outgoing(app, req, &body) {
        Ok(outgoing) => outgoing,
        Err(()) => return text_response(StatusCode::BAD_REQUEST),
    };
    if app.addrs.is_empty() {
        return text_response(StatusCode::BAD_GATEWAY);
    }
    let mut last = Fail::Error;
    for (index, addr) in app.addrs.iter().copied().enumerate() {
        let missed = match try_one(app, addr, &outgoing).await {
            Ok(response) => return response,
            Err(missed) => missed,
        };
        last = missed.fail;
        let more = index + 1 < app.addrs.len();
        if !more || !may_retry(&missed, app) {
            return text_response(status_of(missed.fail));
        }
    }
    text_response(status_of(last))
}

/// CONNECT к адресу `proxy_pass`. Хост из строки запроса не используется.
pub(crate) async fn connect(
    mut request: Request<Incoming>,
    proxy: &Proxy,
    max_body: u64,
) -> Response<RespBody> {
    match content_length(request.headers()) {
        Err(()) => return text_response(StatusCode::BAD_REQUEST),
        Ok(Some(len)) if len > max_body => return text_response(StatusCode::PAYLOAD_TOO_LARGE),
        Ok(_) => {}
    }
    let Some(addr) = proxy_addrs(proxy).into_iter().next() else {
        return text_response(StatusCode::BAD_GATEWAY);
    };
    let upstream = match timeout(proxy.connect_timeout, TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => {
            crate::http::disable_nagle(&stream);
            stream
        }
        Ok(Err(_)) => return text_response(StatusCode::BAD_GATEWAY),
        Err(_) => return text_response(StatusCode::GATEWAY_TIMEOUT),
    };
    let upgraded = hyper::upgrade::on(&mut request);
    let read_timeout = proxy.read_timeout;
    let send_timeout = proxy.send_timeout;
    tokio::spawn(async move {
        let Ok(upgraded) = upgraded.await else {
            return;
        };
        let client = TokioIo::new(upgraded);
        let (client_read, client_write) = tokio::io::split(client);
        let (upstream_read, upstream_write) = tokio::io::split(upstream);
        let _ = tokio::join!(
            pipe(client_read, upstream_write, send_timeout),
            pipe(upstream_read, client_write, read_timeout),
        );
    });
    let mut response = Response::new(full_body(Bytes::new()));
    *response.status_mut() = StatusCode::OK;
    response
}

fn proxy_addrs(proxy: &Proxy) -> Vec<SocketAddr> {
    match &proxy.target {
        Target::Addr(addr) => vec![*addr],
        Target::Group(group) => group.live_addrs(),
    }
}

fn may_retry(miss: &Miss, app: &App) -> bool {
    let allowed = match miss.fail {
        Fail::Timeout => app.next_timeout,
        Fail::Error => app.next_error,
        Fail::Limit => false,
    };
    if !allowed || miss.saw_response {
        return false;
    }
    if !miss.sent {
        return true;
    }
    app.next_non_idempotent
}

fn status_of(fail: Fail) -> StatusCode {
    match fail {
        Fail::Timeout => StatusCode::GATEWAY_TIMEOUT,
        Fail::Error => StatusCode::BAD_GATEWAY,
        Fail::Limit => StatusCode::PAYLOAD_TOO_LARGE,
    }
}

fn method_not_allowed() -> Response<RespBody> {
    let mut response = text_response(StatusCode::METHOD_NOT_ALLOWED);
    response
        .headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static("GET"));
    response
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

async fn read_body(
    mut incoming: Incoming,
    max_body: u64,
    send_timeout: Duration,
) -> Result<Bytes, Fail> {
    let mut buf = Vec::new();
    let deadline = Instant::now() + send_timeout;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Fail::Timeout);
        }
        match timeout(left, incoming.frame()).await {
            Err(_) => return Err(Fail::Timeout),
            Ok(None) => break,
            Ok(Some(Ok(frame))) => {
                let Some(data) = frame.data_ref() else {
                    continue;
                };
                let next = u64::try_from(buf.len())
                    .unwrap_or(u64::MAX)
                    .saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
                if next > max_body {
                    return Err(Fail::Limit);
                }
                buf.extend_from_slice(data);
            }
            Ok(Some(Err(_))) => return Err(Fail::Error),
        }
    }
    Ok(Bytes::from(buf))
}

fn build_outgoing(app: &App, req: &mut vars::Req<'_>, body: &Bytes) -> Result<Outgoing, ()> {
    if app.kind == Kind::Memcached {
        let key = memcached_key(app, req)?;
        return Ok(Outgoing {
            prelude: format!("get {key}\r\n").into_bytes(),
            body: Bytes::new(),
            epilogue: Vec::new(),
        });
    }
    let pairs = merged_params(app, req, body.len())?;
    match app.kind {
        Kind::Fastcgi => build_fastcgi(&pairs, body),
        Kind::Scgi => build_scgi(&pairs, body),
        Kind::Uwsgi => build_uwsgi(&pairs, body),
        Kind::Memcached => Err(()),
    }
}

fn memcached_key(app: &App, req: &mut vars::Req<'_>) -> Result<String, ()> {
    let key = if let Some(template) = &app.key {
        req.expand(template)?
    } else if req.uri.is_empty() {
        "/".to_string()
    } else {
        req.uri.clone()
    };
    if key.is_empty()
        || key
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte < 0x20 || byte == 0x7f)
    {
        return Err(());
    }
    Ok(key)
}

fn merged_params(
    app: &App,
    req: &mut vars::Req<'_>,
    body_len: usize,
) -> Result<Vec<(String, String)>, ()> {
    let mut pairs = default_params(app.kind, req, body_len);
    for param in &app.params {
        let value = req.expand(&param.value)?;
        if let Some(slot) = pairs.iter_mut().find(|(name, _)| name == &param.name) {
            slot.1 = value;
        } else {
            pairs.push((param.name.clone(), value));
        }
    }
    Ok(pairs)
}

fn default_params(kind: Kind, req: &vars::Req<'_>, body_len: usize) -> Vec<(String, String)> {
    let len = body_len.to_string();
    let script = if req.uri.is_empty() {
        "/".to_string()
    } else {
        req.uri.clone()
    };
    match kind {
        Kind::Fastcgi => vec![
            ("REQUEST_METHOD".to_string(), req.method.clone()),
            ("SCRIPT_NAME".to_string(), script.clone()),
            ("SCRIPT_FILENAME".to_string(), script),
            ("QUERY_STRING".to_string(), req.args.clone()),
            ("CONTENT_LENGTH".to_string(), len),
        ],
        Kind::Scgi => vec![
            ("CONTENT_LENGTH".to_string(), len),
            ("SCGI".to_string(), "1".to_string()),
            ("REQUEST_METHOD".to_string(), req.method.clone()),
            ("REQUEST_URI".to_string(), req.request_uri.clone()),
        ],
        Kind::Uwsgi => vec![
            ("REQUEST_METHOD".to_string(), req.method.clone()),
            ("REQUEST_URI".to_string(), req.request_uri.clone()),
            ("QUERY_STRING".to_string(), req.args.clone()),
            ("CONTENT_LENGTH".to_string(), len),
        ],
        Kind::Memcached => Vec::new(),
    }
}

fn build_fastcgi(pairs: &[(String, String)], body: &[u8]) -> Result<Outgoing, ()> {
    let mut prelude = fcgi_record(FCGI_BEGIN, &begin_body())?;
    prelude.extend(encode_params(pairs)?);
    Ok(Outgoing {
        prelude,
        body: Bytes::from(encode_stdin(body)?),
        epilogue: fcgi_record(FCGI_STDIN, &[])?,
    })
}

fn begin_body() -> [u8; 8] {
    [0, 1, 0, 0, 0, 0, 0, 0]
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

fn fcgi_record(kind: u8, content: &[u8]) -> Result<Vec<u8>, ()> {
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

fn build_scgi(pairs: &[(String, String)], body: &[u8]) -> Result<Outgoing, ()> {
    let mut encoded = Vec::new();
    for (name, value) in pairs {
        if name.as_bytes().contains(&0) || value.as_bytes().contains(&0) {
            return Err(());
        }
        encoded.extend_from_slice(name.as_bytes());
        encoded.push(0);
        encoded.extend_from_slice(value.as_bytes());
        encoded.push(0);
    }
    let mut prelude = Vec::new();
    prelude.extend_from_slice(encoded.len().to_string().as_bytes());
    prelude.push(b':');
    prelude.extend_from_slice(&encoded);
    prelude.push(b',');
    Ok(Outgoing {
        prelude,
        body: Bytes::copy_from_slice(body),
        epilogue: Vec::new(),
    })
}

fn build_uwsgi(pairs: &[(String, String)], body: &[u8]) -> Result<Outgoing, ()> {
    let mut payload = Vec::new();
    for (name, value) in pairs {
        let key = name.as_bytes();
        let val = value.as_bytes();
        let key_len = u16::try_from(key.len()).map_err(|_| ())?;
        let val_len = u16::try_from(val.len()).map_err(|_| ())?;
        payload.extend_from_slice(&key_len.to_le_bytes());
        payload.extend_from_slice(key);
        payload.extend_from_slice(&val_len.to_le_bytes());
        payload.extend_from_slice(val);
    }
    let size = u16::try_from(payload.len()).map_err(|_| ())?;
    let mut prelude = Vec::new();
    prelude.push(0);
    prelude.extend_from_slice(&size.to_le_bytes());
    prelude.push(0);
    prelude.extend_from_slice(&payload);
    Ok(Outgoing {
        prelude,
        body: Bytes::copy_from_slice(body),
        epilogue: Vec::new(),
    })
}

async fn try_one(
    app: &App,
    addr: SocketAddr,
    outgoing: &Outgoing,
) -> Result<Response<RespBody>, Miss> {
    let mut stream = match timeout(app.connect_timeout, TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => {
            crate::http::disable_nagle(&stream);
            stream
        }
        Ok(Err(_)) => {
            return Err(Miss {
                fail: Fail::Error,
                sent: false,
                saw_response: false,
            });
        }
        Err(_) => {
            return Err(Miss {
                fail: Fail::Timeout,
                sent: false,
                saw_response: false,
            });
        }
    };
    let send_deadline = Instant::now() + app.send_timeout;
    if let Err(fail) = write_deadline(&mut stream, &outgoing.prelude, send_deadline).await {
        return Err(Miss {
            fail,
            sent: false,
            saw_response: false,
        });
    }
    let mut sent = false;
    if !outgoing.body.is_empty() {
        sent = true;
        if let Err(fail) = write_deadline(&mut stream, &outgoing.body, send_deadline).await {
            return Err(Miss {
                fail,
                sent,
                saw_response: false,
            });
        }
    }
    if let Err(fail) = write_deadline(&mut stream, &outgoing.epilogue, send_deadline).await {
        return Err(Miss {
            fail,
            sent,
            saw_response: false,
        });
    }
    let read_deadline = Instant::now() + app.read_timeout;
    match app.kind {
        Kind::Fastcgi => match read_fcgi(&mut stream, read_deadline).await {
            Ok(stdout) => Ok(fastcgi_response(&stdout, &app.hide)),
            Err((fail, saw_response)) => Err(Miss {
                fail,
                sent,
                saw_response,
            }),
        },
        Kind::Scgi | Kind::Uwsgi => match read_http(&mut stream, read_deadline).await {
            Ok((head, body)) => match parse_response_head(&head, &app.hide) {
                Ok((status, headers)) => Ok(bytes_response(status, headers, Bytes::from(body))),
                Err(()) => Err(Miss {
                    fail: Fail::Error,
                    sent,
                    saw_response: true,
                }),
            },
            Err((fail, saw_response)) => Err(Miss {
                fail,
                sent,
                saw_response,
            }),
        },
        Kind::Memcached => match read_memcached(&mut stream, read_deadline).await {
            Ok(Some(body)) => Ok(bytes_response(StatusCode::OK, HeaderMap::new(), body)),
            Ok(None) => Ok(text_response(StatusCode::NOT_FOUND)),
            Err((fail, saw_response)) => Err(Miss {
                fail,
                sent,
                saw_response,
            }),
        },
    }
}

async fn write_deadline(
    stream: &mut TcpStream,
    bytes: &[u8],
    deadline: Instant,
) -> Result<(), Fail> {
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

async fn read_exact_deadline(
    stream: &mut TcpStream,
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

async fn read_fcgi(stream: &mut TcpStream, deadline: Instant) -> Result<Vec<u8>, (Fail, bool)> {
    let mut stdout = Vec::new();
    let mut saw = false;
    loop {
        let mut header = [0u8; 8];
        if let Err(fail) = read_exact_deadline(stream, &mut header, deadline).await {
            if !saw && stdout.is_empty() {
                return Err((fail, false));
            }
            if fail == Fail::Timeout {
                return Err((Fail::Timeout, true));
            }
            if !stdout.is_empty() {
                return Ok(stdout);
            }
            return Err((Fail::Error, saw));
        }
        saw = true;
        if header[0] != 1 {
            return Err((Fail::Error, true));
        }
        let kind = header[1];
        let len = usize::from(u16::from_be_bytes([header[4], header[5]]));
        let pad = usize::from(header[6]);
        let mut content = vec![0u8; len];
        if let Err(fail) = read_exact_deadline(stream, &mut content, deadline).await {
            return Err((fail, true));
        }
        if pad > 0 {
            let mut padding = vec![0u8; pad];
            if let Err(fail) = read_exact_deadline(stream, &mut padding, deadline).await {
                return Err((fail, true));
            }
        }
        match kind {
            FCGI_STDOUT => {
                if stdout.len().saturating_add(content.len()) > MAX_REPLY {
                    return Err((Fail::Error, true));
                }
                stdout.extend_from_slice(&content);
            }
            FCGI_STDERR => {}
            FCGI_END => return Ok(stdout),
            _ => return Err((Fail::Error, true)),
        }
    }
}

fn fastcgi_response(stdout: &[u8], hide: &[String]) -> Response<RespBody> {
    let Some((head_end, body_at)) = find_split(stdout) else {
        return bytes_response(
            StatusCode::OK,
            HeaderMap::new(),
            Bytes::copy_from_slice(stdout),
        );
    };
    match parse_response_head(&stdout[..head_end], hide) {
        Ok((status, headers)) => {
            bytes_response(status, headers, Bytes::copy_from_slice(&stdout[body_at..]))
        }
        Err(()) => text_response(StatusCode::BAD_GATEWAY),
    }
}

async fn read_http(
    stream: &mut TcpStream,
    deadline: Instant,
) -> Result<(Vec<u8>, Vec<u8>), (Fail, bool)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let (head_end, body_at) = loop {
        if buf.len() > MAX_HEADER {
            return Err((Fail::Error, true));
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err((Fail::Timeout, !buf.is_empty()));
        }
        match timeout(left, stream.read(&mut tmp)).await {
            Ok(Ok(0)) => {
                return Err((Fail::Error, !buf.is_empty()));
            }
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
            Ok(Err(_)) => return Err((Fail::Error, !buf.is_empty())),
            Err(_) => return Err((Fail::Timeout, !buf.is_empty())),
        }
        if let Some(split) = find_split(&buf) {
            break split;
        }
    };
    let head = buf[..head_end].to_vec();
    let mut body = buf[body_at..].to_vec();
    let Some(need) = content_length_header(&head) else {
        return Err((Fail::Error, true));
    };
    if need > MAX_REPLY {
        return Err((Fail::Error, true));
    }
    while body.len() < need {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err((Fail::Timeout, true));
        }
        match timeout(left, stream.read(&mut tmp)).await {
            Ok(Ok(0)) => return Err((Fail::Error, true)),
            Ok(Ok(n)) => body.extend_from_slice(&tmp[..n]),
            Ok(Err(_)) => return Err((Fail::Error, true)),
            Err(_) => return Err((Fail::Timeout, true)),
        }
    }
    body.truncate(need);
    Ok((head, body))
}

fn content_length_header(head: &[u8]) -> Option<usize> {
    let text = String::from_utf8_lossy(head);
    let value = header_value(&text, "content-length")?;
    value.parse().ok()
}

async fn read_memcached(
    stream: &mut TcpStream,
    deadline: Instant,
) -> Result<Option<Bytes>, (Fail, bool)> {
    let line = match read_line(stream, deadline).await {
        Ok(line) => line,
        Err(fail) => return Err((fail, false)),
    };
    if line == "END" {
        return Ok(None);
    }
    let Some(size) = value_size(&line) else {
        return Err((Fail::Error, true));
    };
    if size > MAX_REPLY {
        return Err((Fail::Error, true));
    }
    let mut data = vec![0u8; size];
    if let Err(fail) = read_exact_deadline(stream, &mut data, deadline).await {
        return Err((fail, true));
    }
    let mut crlf = [0u8; 2];
    if let Err(fail) = read_exact_deadline(stream, &mut crlf, deadline).await {
        return Err((fail, true));
    }
    if &crlf != b"\r\n" {
        return Err((Fail::Error, true));
    }
    let end = match read_line(stream, deadline).await {
        Ok(line) => line,
        Err(fail) => return Err((fail, true)),
    };
    if end != "END" {
        return Err((Fail::Error, true));
    }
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

async fn read_line(stream: &mut TcpStream, deadline: Instant) -> Result<String, Fail> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if buf.len() > MAX_HEADER {
            return Err(Fail::Error);
        }
        read_exact_deadline(stream, &mut byte, deadline).await?;
        if byte[0] == b'\n' {
            break;
        }
        buf.push(byte[0]);
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    String::from_utf8(buf).map_err(|_| Fail::Error)
}

fn find_split(buf: &[u8]) -> Option<(usize, usize)> {
    if let Some(pos) = buf.windows(4).position(|part| part == b"\r\n\r\n") {
        return Some((pos, pos + 4));
    }
    buf.windows(2)
        .position(|part| part == b"\n\n")
        .map(|pos| (pos, pos + 2))
}

fn parse_response_head(head: &[u8], hide: &[String]) -> Result<(StatusCode, HeaderMap), ()> {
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

fn bytes_response(status: StatusCode, mut headers: HeaderMap, body: Bytes) -> Response<RespBody> {
    let len = body.len();
    let mut response = Response::new(full_body(body));
    *response.status_mut() = status;
    if let Ok(value) = HeaderValue::from_str(&len.to_string()) {
        headers.insert(header::CONTENT_LENGTH, value);
    }
    *response.headers_mut() = headers;
    response
}

fn full_body(bytes: Bytes) -> RespBody {
    Full::new(bytes).map_err(|err| match err {}).boxed()
}

async fn pipe<R, W>(mut from: R, mut to: W, limit: Duration) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = [0u8; 8192];
    loop {
        let n = match timeout(limit, from.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => n,
            Ok(Err(err)) => return Err(err),
            Err(_) => return Err(io::Error::new(ErrorKind::TimedOut, "таймаут")),
        };
        match timeout(limit, to.write_all(&buf[..n])).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => return Err(err),
            Err(_) => return Err(io::Error::new(ErrorKind::TimedOut, "таймаут")),
        }
    }
    let _ = timeout(limit, to.shutdown()).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Arc, Mutex};

    use std::net::SocketAddr;
    use std::time::Duration;

    use super::{build_scgi, build_uwsgi, fcgi_record, FCGI_END, FCGI_STDOUT};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::{timeout, Instant};
    use tokio_util::sync::CancellationToken;

    struct Door {
        addr: SocketAddr,
        hits: Arc<Mutex<Vec<String>>>,
        accepts: Arc<AtomicU32>,
        shutdown: CancellationToken,
        task: tokio::task::JoinHandle<()>,
    }

    impl Door {
        async fn stop(self) {
            self.shutdown.cancel();
            let _ = self.task.await;
        }
    }

    fn seen(door: &Door) -> String {
        door.hits
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .join("\n---\n")
    }

    struct Running {
        addr: SocketAddr,
        shutdown: CancellationToken,
        task: tokio::task::JoinHandle<()>,
    }

    impl Running {
        async fn boot(text: &str) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("nginx.conf");
            std::fs::write(&path, text).unwrap();
            let config = crate::config::load(&path).unwrap();
            let server = crate::server::Server::bind(config).await.unwrap();
            let addr = server.local_addr();
            let shutdown = CancellationToken::new();
            let token = shutdown.clone();
            let task = tokio::spawn(async move {
                server.serve(token).await.unwrap();
            });
            Self {
                addr,
                shutdown,
                task,
            }
        }

        async fn stop(self) {
            self.shutdown.cancel();
            self.task.await.unwrap();
        }
    }

    fn conf(extra: &str, location: &str) -> String {
        format!(
            "events {{ worker_connections 64; }}\nhttp {{\nfastcgi_connect_timeout 2s;\nfastcgi_read_timeout 2s;\nfastcgi_send_timeout 2s;\nscgi_connect_timeout 2s;\nscgi_read_timeout 2s;\nscgi_send_timeout 2s;\nuwsgi_connect_timeout 2s;\nuwsgi_read_timeout 2s;\nuwsgi_send_timeout 2s;\nmemcached_connect_timeout 2s;\nmemcached_read_timeout 2s;\nmemcached_send_timeout 2s;\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\n{extra}\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\n{location}\n}}\n}}\n}}\n"
        )
    }

    async fn ask(addr: SocketAddr, request: &str) -> String {
        let mut socket = TcpStream::connect(addr).await.unwrap();
        socket.write_all(request.as_bytes()).await.unwrap();
        let buf = timeout(
            Duration::from_secs(8),
            crate::http::read_response(&mut socket),
        )
        .await
        .unwrap_or_else(|_| Ok(Vec::new()))
        .unwrap_or_default();
        String::from_utf8_lossy(&buf).into_owned()
    }

    fn get(path: &str) -> String {
        format!("GET {path} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
    }

    fn load_err(text: &str) -> String {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nginx.conf");
        std::fs::write(&path, text).unwrap();
        match crate::config::load(&path) {
            Err(err) => err.to_string(),
            Ok(_) => String::new(),
        }
    }

    async fn accept_loop<F>(job: F) -> Door
    where
        F: Fn(TcpStream) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(Mutex::new(Vec::new()));
        let accepts = Arc::new(AtomicU32::new(0));
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let opened = Arc::clone(&accepts);
        let job = Arc::new(job);
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = stop.cancelled() => break,
                    result = listener.accept() => result,
                };
                let Ok((socket, _)) = accepted else { break };
                opened.fetch_add(1, Ordering::SeqCst);
                let job = Arc::clone(&job);
                let stop = stop.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        () = stop.cancelled() => {}
                        () = async move { job.as_ref()(socket); } => {}
                    }
                });
            }
        });
        Door {
            addr,
            hits,
            accepts,
            shutdown,
            task,
        }
    }

    async fn stall_door() -> Door {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(Mutex::new(Vec::new()));
        let accepts = Arc::new(AtomicU32::new(0));
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let opened = Arc::clone(&accepts);
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = stop.cancelled() => break,
                    result = listener.accept() => result,
                };
                let Ok((socket, _)) = accepted else { break };
                opened.fetch_add(1, Ordering::SeqCst);
                let stop = stop.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        () = stop.cancelled() => {}
                        () = tokio::time::sleep(Duration::from_secs(30)) => {}
                    }
                    drop(socket);
                });
            }
        });
        Door {
            addr,
            hits,
            accepts,
            shutdown,
            task,
        }
    }

    fn push_hit(hits: &Arc<Mutex<Vec<String>>>, text: String) {
        hits.lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(text);
    }

    async fn read_some(socket: &mut TcpStream, idle: Duration) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            match timeout(idle, socket.read(&mut tmp)).await {
                Ok(Ok(0)) | Err(_) => break,
                Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
                Ok(Err(_)) => break,
            }
        }
        buf
    }

    fn fcgi_stdout(text: &str) -> Vec<u8> {
        let mut out = fcgi_record(FCGI_STDOUT, text.as_bytes()).unwrap();
        out.extend(fcgi_record(FCGI_END, &[0, 0, 0, 0, 0, 0, 0, 0]).unwrap());
        out
    }

    #[test]
    fn scgi_netstring_puts_comma_after_the_counted_bytes() {
        let outgoing = build_scgi(&[("CONTENT_LENGTH".into(), "0".into())], b"").unwrap();
        let text = String::from_utf8(outgoing.prelude).unwrap();
        let (len, rest) = text.split_once(':').unwrap();
        let len: usize = len.parse().unwrap();
        assert_eq!(rest.len(), len + 1);
        assert!(rest.ends_with(','));
        assert!(rest.contains("CONTENT_LENGTH"));
    }

    #[test]
    fn uwsgi_packet_is_modifier_zero_little_endian() {
        let outgoing = build_uwsgi(&[("A".into(), "B".into())], b"z").unwrap();
        assert_eq!(outgoing.prelude[0], 0);
        assert_eq!(outgoing.prelude[3], 0);
        let size = u16::from_le_bytes([outgoing.prelude[1], outgoing.prelude[2]]) as usize;
        assert_eq!(outgoing.prelude.len(), 4 + size);
        assert_eq!(&outgoing.body[..], b"z");
    }

    #[tokio::test]
    async fn fastcgi_returns_one_stdout_body() {
        let hits = Arc::new(Mutex::new(Vec::new()));
        let seen_hits = Arc::clone(&hits);
        let mut door = accept_loop(move |mut socket: TcpStream| {
            let hits = Arc::clone(&seen_hits);
            tokio::spawn(async move {
                let raw = read_some(&mut socket, Duration::from_millis(200)).await;
                push_hit(&hits, String::from_utf8_lossy(&raw).into_owned());
                let page = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Show: yes\r\nX-Hide: nope\r\nContent-Length: 9\r\n\r\nfast-body";
                let _ = socket.write_all(&fcgi_stdout(page)).await;
            });
        })
        .await;
        door.hits = hits;
        let running = Running::boot(&conf(
            "",
            &format!(
                "fastcgi_param NOTE hello;\nfastcgi_param VIA $request_method;\nfastcgi_hide_header X-Hide;\nfastcgi_pass {};",
                door.addr
            ),
        ))
        .await;
        let response = ask(
            running.addr,
            "GET /app?x=1 HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Length: 4\r\n\r\nping",
        )
        .await;
        assert!(response.contains("200"), "{response}");
        assert_eq!(response.matches("fast-body").count(), 1, "{response}");
        assert!(
            response.to_ascii_lowercase().contains("x-show"),
            "{response}"
        );
        assert!(
            !response.to_ascii_lowercase().contains("x-hide"),
            "{response}"
        );
        assert!(!response.contains("nope"), "{response}");
        let dump = seen(&door);
        assert!(dump.contains("REQUEST_METHOD"), "{dump}");
        assert!(dump.contains("SCRIPT_NAME"), "{dump}");
        assert!(dump.contains("SCRIPT_FILENAME"), "{dump}");
        assert!(dump.contains("QUERY_STRING"), "{dump}");
        assert!(dump.contains("CONTENT_LENGTH"), "{dump}");
        assert!(dump.contains("NOTE"), "{dump}");
        assert!(dump.contains("hello"), "{dump}");
        assert!(dump.contains("VIA"), "{dump}");
        assert!(dump.contains("GET"), "{dump}");
        assert!(dump.contains("ping"), "{dump}");
        running.stop().await;
        door.stop().await;
    }

    #[tokio::test]
    async fn scgi_returns_one_http_body() {
        let hits = Arc::new(Mutex::new(Vec::new()));
        let seen_hits = Arc::clone(&hits);
        let mut door = accept_loop(move |mut socket: TcpStream| {
            let hits = Arc::clone(&seen_hits);
            tokio::spawn(async move {
                let raw = read_some(&mut socket, Duration::from_millis(200)).await;
                push_hit(&hits, String::from_utf8_lossy(&raw).into_owned());
                let page = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\n\r\nscgi-body";
                let _ = socket.write_all(page).await;
            });
        })
        .await;
        door.hits = hits;
        let running = Running::boot(&conf("", &format!("scgi_pass {};", door.addr))).await;
        let response = ask(running.addr, &get("/deep")).await;
        assert!(response.contains("200"), "{response}");
        assert_eq!(response.matches("scgi-body").count(), 1, "{response}");
        let dump = seen(&door);
        assert!(dump.contains("CONTENT_LENGTH"), "{dump}");
        assert!(dump.contains("REQUEST_METHOD"), "{dump}");
        assert!(dump.contains("REQUEST_URI"), "{dump}");
        assert!(dump.contains("/deep"), "{dump}");
        running.stop().await;
        door.stop().await;
    }

    #[tokio::test]
    async fn uwsgi_returns_one_http_body() {
        let hits = Arc::new(Mutex::new(Vec::new()));
        let seen_hits = Arc::clone(&hits);
        let mut door = accept_loop(move |mut socket: TcpStream| {
            let hits = Arc::clone(&seen_hits);
            tokio::spawn(async move {
                let raw = read_some(&mut socket, Duration::from_millis(200)).await;
                let modifier = raw.first().copied().unwrap_or(0xff);
                push_hit(
                    &hits,
                    format!("mod {modifier}\n{}", String::from_utf8_lossy(&raw)),
                );
                let page = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\n\r\nuwsgi-body";
                let _ = socket.write_all(page).await;
            });
        })
        .await;
        door.hits = hits;
        let running = Running::boot(&conf("", &format!("uwsgi_pass {};", door.addr))).await;
        let response = ask(running.addr, &get("/run")).await;
        assert!(response.contains("200"), "{response}");
        assert_eq!(response.matches("uwsgi-body").count(), 1, "{response}");
        let dump = seen(&door);
        assert!(dump.contains("mod 0"), "{dump}");
        assert!(dump.contains("REQUEST_METHOD"), "{dump}");
        running.stop().await;
        door.stop().await;
    }

    #[tokio::test]
    async fn memcached_get_value_missing_and_other_method() {
        let hits = Arc::new(Mutex::new(Vec::new()));
        let seen_hits = Arc::clone(&hits);
        let mut door = accept_loop(move |mut socket: TcpStream| {
            let hits = Arc::clone(&seen_hits);
            tokio::spawn(async move {
                let mut line = Vec::new();
                let mut byte = [0u8; 1];
                loop {
                    if socket.read_exact(&mut byte).await.is_err() {
                        return;
                    }
                    line.push(byte[0]);
                    if byte[0] == b'\n' {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&line).into_owned();
                push_hit(&hits, text.clone());
                let reply = if text.starts_with("get /box") {
                    "VALUE /box 0 8\r\nbox-body\r\nEND\r\n"
                } else if text.starts_with("get stored") {
                    "VALUE stored 0 11\r\nstored-body\r\nEND\r\n"
                } else if text.starts_with("get /gone") {
                    "END\r\n"
                } else {
                    "ERROR\r\n"
                };
                let _ = socket.write_all(reply.as_bytes()).await;
            });
        })
        .await;
        door.hits = hits;
        let root = tempfile::tempdir().unwrap();
        let root_text = root.path().to_string_lossy().replace('\\', "/");
        let text = format!(
            "events {{ worker_connections 64; }}\nhttp {{\nmemcached_connect_timeout 2s;\nmemcached_read_timeout 2s;\nmemcached_send_timeout 2s;\nserver {{\nlisten 127.0.0.1:0;\nlocation /alias {{\nmemcached_pass {};\nmemcached_key stored;\n}}\nlocation / {{\nmemcached_pass {};\n}}\nlocation /plain {{\nroot {root_text};\n}}\n}}\n}}\n",
            door.addr, door.addr
        );
        let running = Running::boot(&text).await;
        let hit = ask(running.addr, &get("/box?x=1")).await;
        assert!(hit.contains("200"), "{hit}");
        assert_eq!(hit.matches("box-body").count(), 1, "{hit}");
        let keyed = ask(running.addr, &get("/alias")).await;
        assert!(keyed.contains("200"), "{keyed}");
        assert_eq!(keyed.matches("stored-body").count(), 1, "{keyed}");
        let missing = ask(running.addr, &get("/gone")).await;
        assert!(missing.contains("404"), "{missing}");
        let posted = ask(
            running.addr,
            "POST /box HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        assert!(posted.contains("405"), "{posted}");
        let dump = seen(&door);
        assert!(dump.contains("get /box"), "{dump}");
        assert!(!dump.contains("x=1"), "{dump}");
        assert!(dump.contains("get stored"), "{dump}");
        assert_eq!(door.accepts.load(Ordering::SeqCst), 3, "{dump}");
        running.stop().await;
        door.stop().await;
    }

    #[tokio::test]
    async fn accept_then_drop_is_502_and_stall_is_504() {
        let dropped = accept_loop(|mut socket: TcpStream| {
            tokio::spawn(async move {
                let _ = socket.shutdown().await;
            });
        })
        .await;
        let running = Running::boot(&conf("", &format!("fastcgi_pass {};", dropped.addr))).await;
        let reset = ask(running.addr, &get("/app")).await;
        assert!(reset.contains("502"), "{reset}");
        running.stop().await;
        dropped.stop().await;

        let quiet = stall_door().await;
        let running = Running::boot(&conf(
            "",
            &format!(
                "fastcgi_connect_timeout 1s;\nfastcgi_read_timeout 1s;\nfastcgi_send_timeout 1s;\nfastcgi_pass {};",
                quiet.addr
            ),
        ))
        .await;
        let timed = ask(running.addr, &get("/app")).await;
        assert!(timed.contains("504"), "{timed}");
        running.stop().await;
        quiet.stop().await;
    }

    #[tokio::test]
    async fn foreign_fastcgi_record_is_502() {
        let door = accept_loop(|mut socket: TcpStream| {
            tokio::spawn(async move {
                let _ = read_some(&mut socket, Duration::from_millis(200)).await;
                let odd = fcgi_record(9, b"nope").unwrap();
                let _ = socket.write_all(&odd).await;
            });
        })
        .await;
        let running = Running::boot(&conf("", &format!("fastcgi_pass {};", door.addr))).await;
        let response = ask(running.addr, &get("/app")).await;
        assert!(response.contains("502"), "{response}");
        running.stop().await;
        door.stop().await;
    }

    #[tokio::test]
    async fn retry_only_before_a_response() {
        let dropped = accept_loop(|mut socket: TcpStream| {
            tokio::spawn(async move {
                let _ = socket.shutdown().await;
            });
        })
        .await;
        let hits = Arc::new(Mutex::new(Vec::new()));
        let seen_hits = Arc::clone(&hits);
        let mut live = accept_loop(move |mut socket: TcpStream| {
            let hits = Arc::clone(&seen_hits);
            tokio::spawn(async move {
                let _ = read_some(&mut socket, Duration::from_millis(200)).await;
                push_hit(&hits, "served".to_string());
                let page = "HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nfrom-second";
                let _ = socket.write_all(&fcgi_stdout(page)).await;
            });
        })
        .await;
        live.hits = hits;
        let running = Running::boot(&conf(
            &format!(
                "upstream u {{ server {}; server {}; }}",
                dropped.addr, live.addr
            ),
            "fastcgi_pass u;",
        ))
        .await;
        let response = ask(running.addr, &get("/app")).await;
        assert_eq!(response.matches("from-second").count(), 1, "{response}");
        assert_eq!(seen(&live).matches("served").count(), 1, "{}", seen(&live));
        running.stop().await;
        dropped.stop().await;
        live.stop().await;

        let first_hits = Arc::new(Mutex::new(Vec::new()));
        let first_seen = Arc::clone(&first_hits);
        let mut first = accept_loop(move |mut socket: TcpStream| {
            let hits = Arc::clone(&first_seen);
            tokio::spawn(async move {
                let _ = read_some(&mut socket, Duration::from_millis(200)).await;
                push_hit(&hits, "first".to_string());
                let page = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nfrom-first";
                let _ = socket.write_all(&fcgi_stdout(page)).await;
            });
        })
        .await;
        first.hits = first_hits;
        let second = accept_loop(|_socket: TcpStream| {}).await;
        let running = Running::boot(&conf(
            &format!(
                "upstream u {{ server {}; server {}; }}",
                first.addr, second.addr
            ),
            "fastcgi_pass u;",
        ))
        .await;
        let response = ask(running.addr, &get("/app")).await;
        assert_eq!(response.matches("from-first").count(), 1, "{response}");
        assert!(!response.contains("from-second"), "{response}");
        assert_eq!(second.accepts.load(Ordering::SeqCst), 0);
        running.stop().await;
        first.stop().await;
        second.stop().await;
    }

    #[tokio::test]
    async fn connect_tunnels_to_the_configured_upstream() {
        let hits = Arc::new(Mutex::new(Vec::new()));
        let seen_hits = Arc::clone(&hits);
        let mut door = accept_loop(move |mut socket: TcpStream| {
            let hits = Arc::clone(&seen_hits);
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                let Ok(Ok(n)) = timeout(Duration::from_secs(3), socket.read(&mut buf)).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                push_hit(&hits, String::from_utf8_lossy(&buf[..n]).into_owned());
                let _ = socket.write_all(&buf[..n]).await;
                let _ = socket.shutdown().await;
            });
        })
        .await;
        door.hits = hits;
        let root = tempfile::tempdir().unwrap();
        let root_text = root.path().to_string_lossy().replace('\\', "/");
        let text = format!(
            "events {{ worker_connections 64; }}\nhttp {{\nclient_max_body_size 4;\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_pass http://{};\n}}\nlocation /plain {{\nroot {root_text};\n}}\n}}\n}}\n",
            door.addr
        );
        let running = Running::boot(&text).await;
        let mut socket = TcpStream::connect(running.addr).await.unwrap();
        socket
            .write_all(b"CONNECT evil.example:9 HTTP/1.1\r\nHost: evil.example:9\r\n\r\n")
            .await
            .unwrap();
        let mut raw = Vec::new();
        let mut tmp = [0u8; 1024];
        let head = loop {
            let n = timeout(Duration::from_secs(3), socket.read(&mut tmp))
                .await
                .unwrap()
                .unwrap();
            raw.extend_from_slice(&tmp[..n]);
            if let Some(pos) = raw.windows(4).position(|part| part == b"\r\n\r\n") {
                break pos;
            }
        };
        let head_text = String::from_utf8_lossy(&raw[..head]).into_owned();
        assert!(head_text.contains("200"), "{head_text}");
        socket.write_all(b"ping-tunnel").await.unwrap();
        let mut echoed = raw[head + 4..].to_vec();
        let mut wait = Duration::from_secs(3);
        while !echoed.windows(11).any(|part| part == b"ping-tunnel") {
            let start = Instant::now();
            let n = timeout(wait, socket.read(&mut tmp)).await.unwrap().unwrap();
            if n == 0 {
                break;
            }
            echoed.extend_from_slice(&tmp[..n]);
            wait = wait.saturating_sub(start.elapsed());
            if wait.is_zero() {
                break;
            }
        }
        let echoed_text = String::from_utf8_lossy(&echoed);
        assert!(echoed_text.contains("ping-tunnel"), "{echoed_text}");
        assert_eq!(
            seen(&door).matches("ping-tunnel").count(),
            1,
            "{}",
            seen(&door)
        );
        drop(socket);

        let denied = ask(
            running.addr,
            "CONNECT /plain HTTP/1.1\r\nHost: evil.example:9\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(denied.contains("405"), "{denied}");
        assert_eq!(door.accepts.load(Ordering::SeqCst), 1);

        let limited = ask(
            running.addr,
            "CONNECT / HTTP/1.1\r\nHost: evil.example:9\r\nContent-Length: 8\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(limited.contains("413"), "{limited}");
        assert_eq!(door.accepts.load(Ordering::SeqCst), 1);
        running.stop().await;
        door.stop().await;
    }

    #[test]
    fn rejected_directive_names_itself_and_buffer_stays_unknown() {
        let base =
            "events { worker_connections 8; } http { server { listen 127.0.0.1:0; location / { ";
        let tail = " } } }";
        let rejected = load_err(&format!("{base}fastcgi_cache zone;{tail}"));
        assert!(rejected.contains("ещё не принимается"), "{rejected}");
        assert!(rejected.contains("fastcgi_cache"), "{rejected}");
        let unknown = load_err(&format!("{base}fastcgi_buffer_size 4k;{tail}"));
        assert!(unknown.contains("неизвестная директива"), "{unknown}");
        assert!(unknown.contains("fastcgi_buffer_size"), "{unknown}");
        let scgi_buf = load_err(&format!("{base}scgi_buffers 4 4k;{tail}"));
        assert!(scgi_buf.contains("неизвестная директива"), "{scgi_buf}");
        assert!(scgi_buf.contains("scgi_buffers"), "{scgi_buf}");
        let uwsgi_sock = load_err(&format!("{base}uwsgi_socket_sndbuf 4k;{tail}"));
        assert!(uwsgi_sock.contains("неизвестная директива"), "{uwsgi_sock}");
        let variable = load_err(&format!("{base}fastcgi_pass $host;{tail}"));
        assert!(
            variable.contains("переменные в fastcgi_pass ещё не принимается"),
            "{variable}"
        );
        let unix = load_err(&format!("{base}scgi_pass unix:/tmp/app.sock;{tail}"));
        assert!(unix.contains("ещё не принимается"), "{unix}");
        let both = load_err(&format!(
            "{base}proxy_pass http://127.0.0.1:9; uwsgi_pass 127.0.0.1:9;{tail}"
        ));
        assert!(both.contains("uwsgi_pass"), "{both}");
        assert!(both.contains("proxy_pass"), "{both}");
        let param = load_err(&format!("{base}fastcgi_param NOTE $nope;{tail}"));
        assert!(param.contains("ещё не принимается"), "{param}");
        assert!(!param.contains("NOTE"), "{param}");
        let timeout = load_err(&format!("{base}memcached_read_timeout 0;{tail}"));
        assert!(timeout.contains("memcached_read_timeout"), "{timeout}");
        let next = load_err(&format!("{base}fastcgi_next_upstream http_500;{tail}"));
        assert!(next.contains("ещё не принимается"), "{next}");
        assert!(next.contains("http_500"), "{next}");
    }
}
