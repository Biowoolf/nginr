//! FastCGI, SCGI, uwsgi, memcached и туннель CONNECT к уже настроенному прокси.

use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{timeout, Instant};

use crate::http::{text_response, RespBody};
use crate::proxy::{Proxy, Target};
use crate::trace::{self, Span, SpanKind};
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

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Kind::Fastcgi => "fastcgi",
            Kind::Scgi => "scgi",
            Kind::Uwsgi => "uwsgi",
            Kind::Memcached => "memcached",
        }
    }

    fn attempt_span(self) -> &'static str {
        match self {
            Kind::Fastcgi => "app.fastcgi.attempt",
            Kind::Scgi => "app.scgi.attempt",
            Kind::Uwsgi => "app.uwsgi.attempt",
            Kind::Memcached => "app.memcached.attempt",
        }
    }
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
    index: Option<String>,
    split: Option<regex::Regex>,
    root: Option<String>,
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
    pub index: Option<String>,
    pub split: Option<regex::Regex>,
    pub root: Option<String>,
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
        index: spec.index,
        split: spec.split,
        root: spec.root,
        connect_timeout: spec.connect_timeout,
        read_timeout: spec.read_timeout,
        send_timeout: spec.send_timeout,
        next_error: spec.next_error,
        next_timeout: spec.next_timeout,
        next_non_idempotent: spec.next_non_idempotent,
    }
}

impl App {
    /// Политика переменных FastCGI этой локации (только для `fastcgi_pass`).
    pub(crate) fn fastcgi_policy(&self) -> Option<vars::FastcgiPolicy> {
        (self.kind == Kind::Fastcgi).then(|| vars::FastcgiPolicy {
            index: self.index.clone(),
            split: self.split.clone(),
        })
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

#[derive(Clone, Copy)]
enum AppOutcome {
    Complete,
    Error(&'static str),
    Timeout(&'static str),
    Aborted,
}

fn apply_outcome(span: &mut Span, outcome: AppOutcome) {
    match outcome {
        AppOutcome::Complete => {}
        AppOutcome::Error(kind) => span.record_error(kind),
        AppOutcome::Timeout(kind) => {
            span.record_error(kind);
            span.set_outcome("timeout");
        }
        AppOutcome::Aborted => span.set_outcome("aborted"),
    }
}

fn finish_traced(mut span: Span, outcome: AppOutcome) {
    apply_outcome(&mut span, outcome);
    span.finish();
}

fn usize_i64(value: usize) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn duration_millis(duration: Duration) -> i64 {
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}

fn annotate_response(span: &mut Span, status: StatusCode, bytes: usize) {
    if span.is_recording() {
        span.set_i64("response.status_code", i64::from(status.as_u16()));
        span.set_i64("response.bytes", usize_i64(bytes));
    }
}

fn outcome_for_failure(fail: Fail, kind: &'static str) -> AppOutcome {
    match fail {
        Fail::Timeout => AppOutcome::Timeout(kind),
        Fail::Error => AppOutcome::Error(kind),
        Fail::Limit => AppOutcome::Aborted,
    }
}

fn outcome_for_io_fail(fail: Fail) -> AppOutcome {
    let kind = if fail == Fail::Timeout {
        "timeout"
    } else {
        "io"
    };
    outcome_for_failure(fail, kind)
}

/// Спан попытки `app.<kind>.attempt` и его дочерние фазовые спаны.
///
/// Соединение всегда новое и закрывается по завершении попытки (в том числе
/// при отмене future или ошибке), поэтому `app.release_connection` с исходом
/// `closed` создаётся и в `Drop`.
struct AttemptTrace {
    span: Option<Span>,
    completed: bool,
}

impl AttemptTrace {
    fn start(app: &App, index: usize, addrs_count: usize, request_bytes: usize) -> Self {
        let mut span = trace::start_child(app.kind.attempt_span(), SpanKind::Client);
        if span.is_recording() {
            span.set_str("app.kind", app.kind.as_str());
            span.set_i64(
                "attempt",
                i64::try_from(index.saturating_add(1)).unwrap_or(i64::MAX),
            );
            span.set_i64("upstream.addrs_count", usize_i64(addrs_count));
            span.set_i64("upstream.peer.index", usize_i64(index));
            span.set_i64("request.bytes", usize_i64(request_bytes));
            span.set_i64(
                "app.connect_timeout_ms",
                duration_millis(app.connect_timeout),
            );
            span.set_i64("app.send_timeout_ms", duration_millis(app.send_timeout));
            span.set_i64("app.read_timeout_ms", duration_millis(app.read_timeout));
        }
        Self {
            span: Some(span),
            completed: false,
        }
    }

    fn child(&self, name: &'static str) -> Span {
        self.span
            .as_ref()
            .expect("attempt span is still active")
            .start_child(name, SpanKind::Client)
    }

    fn record_response(&mut self, status: StatusCode, bytes: usize) {
        if let Some(span) = self.span.as_mut() {
            annotate_response(span, status, bytes);
        }
    }

    fn finish(mut self, outcome: AppOutcome) {
        if self.completed {
            return;
        }
        let release = self.child("app.release_connection");
        release.finish_with("closed");
        self.completed = true;
        if let Some(mut span) = self.span.take() {
            apply_outcome(&mut span, outcome);
            span.finish();
        }
    }
}

impl Drop for AttemptTrace {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        self.completed = true;
        if let Some(parent) = self.span.as_ref() {
            let release = parent.start_child("app.release_connection", SpanKind::Client);
            release.finish_with("closed");
        }
        if let Some(mut span) = self.span.take() {
            span.set_outcome("aborted");
            span.finish();
        }
    }
}

/// Спан `app.response` и его фазовые дети `app.response_headers` /
/// `app.response_body`.
///
/// Заголовочная фаза начинается сразу после отправки запроса. Фаза тела
/// открывается только после получения заголовков (для FastCGI — CGI-заголовка
/// в потоке `FCGI_STDOUT`), поэтому при ошибке/таймауте до заголовков
/// `app.response_body` не создаётся. `finish` классифицирует исход для той
/// фазы, которая ещё открыта, и для общего `app.response`.
struct ResponseTrace {
    response: Span,
    headers: Option<Span>,
    body: Option<Span>,
}

impl ResponseTrace {
    fn start(attempt: &AttemptTrace) -> Self {
        let response = attempt.child("app.response");
        let headers = response.start_child("app.response_headers", SpanKind::Client);
        Self {
            response,
            headers: Some(headers),
            body: None,
        }
    }

    fn is_recording(&self) -> bool {
        self.response.is_recording()
    }

    fn headers_ready(&mut self, status: Option<StatusCode>, bytes_read: usize) {
        if let Some(mut headers) = self.headers.take() {
            if headers.is_recording() {
                if let Some(status) = status {
                    headers.set_i64("response.status_code", i64::from(status.as_u16()));
                }
                headers.set_i64("bytes_read", usize_i64(bytes_read));
            }
            finish_traced(headers, AppOutcome::Complete);
        }
        if self.body.is_none() {
            self.body = Some(
                self.response
                    .start_child("app.response_body", SpanKind::Client),
            );
        }
    }

    fn body_ready(&mut self, payload_bytes: usize) {
        if let Some(mut body) = self.body.take() {
            if body.is_recording() {
                body.set_i64("response.bytes", usize_i64(payload_bytes));
            }
            finish_traced(body, AppOutcome::Complete);
        }
    }

    fn finish(
        mut self,
        outcome: AppOutcome,
        status: Option<StatusCode>,
        payload_bytes: Option<usize>,
    ) {
        if let Some(mut headers) = self.headers.take() {
            apply_outcome(&mut headers, outcome);
            headers.finish();
        }
        if let Some(mut body) = self.body.take() {
            if let (true, Some(bytes)) = (body.is_recording(), payload_bytes) {
                body.set_i64("response.bytes", usize_i64(bytes));
            }
            apply_outcome(&mut body, outcome);
            body.finish();
        }
        if self.response.is_recording() {
            if let Some(status) = status {
                self.response
                    .set_i64("response.status_code", i64::from(status.as_u16()));
            }
            if let Some(bytes) = payload_bytes {
                self.response.set_i64("response.bytes", usize_i64(bytes));
            }
        }
        apply_outcome(&mut self.response, outcome);
        self.response.finish();
    }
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
        let mut span = trace::start_child("app.forward", SpanKind::Client);
        if span.is_recording() {
            span.set_str("app.kind", app.kind.as_str());
            span.set_i64(
                "request.bytes",
                usize_i64(
                    outgoing
                        .prelude
                        .len()
                        .saturating_add(outgoing.body.len())
                        .saturating_add(outgoing.epilogue.len()),
                ),
            );
        }
        span.record_error("no_upstream");
        span.finish();
        return text_response(StatusCode::BAD_GATEWAY);
    }
    let mut last = Fail::Error;
    for (index, addr) in app.addrs.iter().copied().enumerate() {
        let missed = match try_one(app, addr, &outgoing, index, app.addrs.len()).await {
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
    req.set_fastcgi(app.fastcgi_policy());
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
    let mut pairs = default_params(app, req, body_len);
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

fn default_params(app: &App, req: &vars::Req<'_>, body_len: usize) -> Vec<(String, String)> {
    let len = body_len.to_string();
    let script = if req.uri.is_empty() {
        "/".to_string()
    } else {
        req.uri.clone()
    };
    match app.kind {
        Kind::Fastcgi => {
            let (script, path) = match app.fastcgi_policy() {
                Some(policy) => policy.values(&script),
                None => (script, String::new()),
            };
            let filename = match &app.root {
                Some(root) => format!("{}{script}", root.trim_end_matches('/')),
                None => script.clone(),
            };
            vec![
                ("REQUEST_METHOD".to_string(), req.method.clone()),
                ("SCRIPT_NAME".to_string(), script.clone()),
                ("SCRIPT_FILENAME".to_string(), filename),
                ("PATH_INFO".to_string(), path),
                ("REQUEST_URI".to_string(), req.request_uri.clone()),
                (
                    "DOCUMENT_ROOT".to_string(),
                    app.root.clone().unwrap_or_default(),
                ),
                ("QUERY_STRING".to_string(), req.args.clone()),
                ("CONTENT_LENGTH".to_string(), len),
            ]
        }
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
    index: usize,
    addrs_count: usize,
) -> Result<Response<RespBody>, Miss> {
    let request_bytes = outgoing
        .prelude
        .len()
        .saturating_add(outgoing.body.len())
        .saturating_add(outgoing.epilogue.len());
    let mut attempt = AttemptTrace::start(app, index, addrs_count, request_bytes);

    let connect = attempt.child("app.connect");
    let mut stream = match timeout(app.connect_timeout, TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => {
            crate::http::disable_nagle(&stream);
            finish_traced(connect, AppOutcome::Complete);
            stream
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
    };
    let mut send = attempt.child("app.send_request");
    if send.is_recording() {
        send.set_i64("request.bytes", usize_i64(request_bytes));
    }
    let send_deadline = Instant::now() + app.send_timeout;
    if let Err(fail) = write_deadline(&mut stream, &outgoing.prelude, send_deadline).await {
        let outcome = outcome_for_io_fail(fail);
        finish_traced(send, outcome);
        attempt.finish(outcome);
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
            let outcome = outcome_for_io_fail(fail);
            finish_traced(send, outcome);
            attempt.finish(outcome);
            return Err(Miss {
                fail,
                sent,
                saw_response: false,
            });
        }
    }
    if let Err(fail) = write_deadline(&mut stream, &outgoing.epilogue, send_deadline).await {
        let outcome = outcome_for_io_fail(fail);
        finish_traced(send, outcome);
        attempt.finish(outcome);
        return Err(Miss {
            fail,
            sent,
            saw_response: false,
        });
    }
    finish_traced(send, AppOutcome::Complete);
    let mut response_trace = ResponseTrace::start(&attempt);
    let read_deadline = Instant::now() + app.read_timeout;
    match app.kind {
        Kind::Fastcgi => {
            match read_fcgi(&mut stream, read_deadline, &app.hide, &mut response_trace).await {
                Ok(stdout) => {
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
                    attempt.finish(outcome);
                    Ok(response)
                }
                Err((error, saw_response)) => {
                    let outcome = outcome_for_failure(error.fail, error.kind);
                    response_trace.finish(outcome, None, None);
                    attempt.finish(outcome);
                    Err(Miss {
                        fail: error.fail,
                        sent,
                        saw_response,
                    })
                }
            }
        }
        Kind::Scgi | Kind::Uwsgi => {
            match read_http(&mut stream, read_deadline, &app.hide, &mut response_trace).await {
                Ok((head, body)) => match parse_response_head(&head, &app.hide) {
                    Ok((status, headers)) => {
                        let bytes = body.len();
                        attempt.record_response(status, bytes);
                        response_trace.finish(AppOutcome::Complete, Some(status), Some(bytes));
                        attempt.finish(AppOutcome::Complete);
                        Ok(bytes_response(status, headers, Bytes::from(body)))
                    }
                    Err(()) => {
                        let outcome = AppOutcome::Error("protocol");
                        response_trace.finish(outcome, None, None);
                        attempt.finish(outcome);
                        Err(Miss {
                            fail: Fail::Error,
                            sent,
                            saw_response: true,
                        })
                    }
                },
                Err((error, saw_response)) => {
                    let outcome = outcome_for_failure(error.fail, error.kind);
                    response_trace.finish(outcome, None, None);
                    attempt.finish(outcome);
                    Err(Miss {
                        fail: error.fail,
                        sent,
                        saw_response,
                    })
                }
            }
        }
        Kind::Memcached => {
            match read_memcached(&mut stream, read_deadline, &mut response_trace).await {
                Ok(Some(body)) => {
                    let status = StatusCode::OK;
                    let bytes = body.len();
                    attempt.record_response(status, bytes);
                    response_trace.finish(AppOutcome::Complete, Some(status), Some(bytes));
                    attempt.finish(AppOutcome::Complete);
                    Ok(bytes_response(status, HeaderMap::new(), body))
                }
                Ok(None) => {
                    let status = StatusCode::NOT_FOUND;
                    attempt.record_response(status, 0);
                    response_trace.finish(AppOutcome::Complete, Some(status), Some(0));
                    attempt.finish(AppOutcome::Complete);
                    Ok(text_response(status))
                }
                Err((error, saw_response)) => {
                    let outcome = outcome_for_failure(error.fail, error.kind);
                    response_trace.finish(outcome, None, None);
                    attempt.finish(outcome);
                    Err(Miss {
                        fail: error.fail,
                        sent,
                        saw_response,
                    })
                }
            }
        }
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

#[derive(Clone, Copy)]
struct ReadFailure {
    fail: Fail,
    kind: &'static str,
}

impl ReadFailure {
    fn protocol() -> Self {
        Self {
            fail: Fail::Error,
            kind: "protocol",
        }
    }
}

fn read_failure(fail: Fail) -> ReadFailure {
    ReadFailure {
        fail,
        kind: if fail == Fail::Timeout {
            "timeout"
        } else {
            "io"
        },
    }
}

async fn read_fcgi(
    stream: &mut TcpStream,
    deadline: Instant,
    hide: &[String],
    trace: &mut ResponseTrace,
) -> Result<Vec<u8>, (ReadFailure, bool)> {
    let mut stdout = Vec::new();
    let mut saw = false;
    let mut body_start: Option<usize> = None;
    loop {
        let mut header = [0u8; 8];
        if let Err(fail) = read_exact_deadline(stream, &mut header, deadline).await {
            if !saw && stdout.is_empty() {
                return Err((read_failure(fail), false));
            }
            if fail == Fail::Timeout {
                return Err((
                    ReadFailure {
                        fail: Fail::Timeout,
                        kind: "timeout",
                    },
                    true,
                ));
            }
            if !stdout.is_empty() {
                return Ok(stdout);
            }
            return Err((read_failure(fail), saw));
        }
        saw = true;
        if header[0] != 1 {
            return Err((ReadFailure::protocol(), true));
        }
        let kind = header[1];
        let len = usize::from(u16::from_be_bytes([header[4], header[5]]));
        let pad = usize::from(header[6]);
        let mut content = vec![0u8; len];
        if let Err(fail) = read_exact_deadline(stream, &mut content, deadline).await {
            return Err((read_failure(fail), true));
        }
        if pad > 0 {
            let mut padding = vec![0u8; pad];
            if let Err(fail) = read_exact_deadline(stream, &mut padding, deadline).await {
                return Err((read_failure(fail), true));
            }
        }
        match kind {
            FCGI_STDOUT => {
                if stdout.len().saturating_add(content.len()) > MAX_REPLY {
                    return Err((ReadFailure::protocol(), true));
                }
                stdout.extend_from_slice(&content);
                if body_start.is_none() && trace.is_recording() {
                    if let Some((head_end, body_at)) = find_split(&stdout) {
                        let status = parse_response_head(&stdout[..head_end], hide)
                            .ok()
                            .map(|(status, _)| status);
                        trace.headers_ready(status, body_at);
                        body_start = Some(body_at);
                    }
                }
            }
            FCGI_STDERR => {}
            FCGI_END => {
                match body_start {
                    Some(body_at) => trace.body_ready(stdout.len().saturating_sub(body_at)),
                    None => {
                        // CGI-заголовка нет: весь stdout — тело ответа (как в
                        // fastcgi_response). Сеть читалась до FCGI_END, поэтому
                        // заголовочная фаза покрывает это чтение, а телесная —
                        // только финальную выдачу уже собранного payload.
                        trace.headers_ready(Some(StatusCode::OK), stdout.len());
                        trace.body_ready(stdout.len());
                    }
                }
                return Ok(stdout);
            }
            _ => return Err((ReadFailure::protocol(), true)),
        }
    }
}

fn fastcgi_response(stdout: &[u8], hide: &[String]) -> (Response<RespBody>, bool) {
    let Some((head_end, body_at)) = find_split(stdout) else {
        return (
            bytes_response(
                StatusCode::OK,
                HeaderMap::new(),
                Bytes::copy_from_slice(stdout),
            ),
            true,
        );
    };
    match parse_response_head(&stdout[..head_end], hide) {
        Ok((status, headers)) => (
            bytes_response(status, headers, Bytes::copy_from_slice(&stdout[body_at..])),
            true,
        ),
        Err(()) => (text_response(StatusCode::BAD_GATEWAY), false),
    }
}

async fn read_http(
    stream: &mut TcpStream,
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

async fn read_memcached(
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

    use super::{build_scgi, build_uwsgi, fcgi_record, Kind, Param, Spec, FCGI_END, FCGI_STDOUT};
    use crate::trace::{AttributeValue, SpanData, SpanKind};
    use crate::vars::Template;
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

    fn last_dump(door: &Door) -> String {
        seen(door)
            .rsplit("\n---\n")
            .next()
            .unwrap_or("")
            .to_string()
    }

    fn dump_value(dump: &str, name: &str) -> String {
        let prefix = format!("{name}=");
        dump.lines()
            .find_map(|line| line.strip_prefix(&prefix))
            .unwrap_or("")
            .to_string()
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

    /// FastCGI-заглушка: декодирует FCGI_PARAMS и отдаёт их построчно.
    async fn params_door() -> Door {
        let hits = Arc::new(Mutex::new(Vec::new()));
        let seen_hits = Arc::clone(&hits);
        let mut door = accept_loop(move |mut socket: TcpStream| {
            let hits = Arc::clone(&seen_hits);
            tokio::spawn(async move {
                let raw = read_some(&mut socket, Duration::from_millis(200)).await;
                let dump = fcgi_params(&raw)
                    .into_iter()
                    .map(|(name, value)| format!("{name}={value}"))
                    .collect::<Vec<_>>()
                    .join("\n");
                push_hit(&hits, dump);
                let page =
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok";
                let _ = socket.write_all(&fcgi_stdout(page)).await;
            });
        })
        .await;
        door.hits = hits;
        door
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

    /// Разобрать FCGI_PARAMS из записанного запроса в пары имя/значение.
    fn fcgi_params(raw: &[u8]) -> Vec<(String, String)> {
        let mut pairs = Vec::new();
        let mut pos = 0usize;
        while pos + 8 <= raw.len() {
            let kind = raw[pos + 1];
            let length = usize::from(u16::from_be_bytes([raw[pos + 4], raw[pos + 5]]));
            let padding = usize::from(raw[pos + 6]);
            let start = pos + 8;
            let Some(end) = start.checked_add(length).filter(|end| *end <= raw.len()) else {
                break;
            };
            if kind == 4 {
                let mut at = start;
                while at < end {
                    let Some((name_len, advance)) = fcgi_nv_len(raw, at, end) else {
                        break;
                    };
                    at += advance;
                    let Some((value_len, advance)) = fcgi_nv_len(raw, at, end) else {
                        break;
                    };
                    at += advance;
                    if at + name_len + value_len > end {
                        break;
                    }
                    let name = String::from_utf8_lossy(&raw[at..at + name_len]).into_owned();
                    let value =
                        String::from_utf8_lossy(&raw[at + name_len..at + name_len + value_len])
                            .into_owned();
                    pairs.push((name, value));
                    at += name_len + value_len;
                }
            }
            pos = end + padding;
        }
        pairs
    }

    fn fcgi_nv_len(raw: &[u8], at: usize, end: usize) -> Option<(usize, usize)> {
        let first = *raw.get(at)?;
        if first & 0x80 == 0 {
            return Some((usize::from(first), 1));
        }
        if at + 4 > end {
            return None;
        }
        let length = (usize::from(first & 0x7f) << 24)
            | (usize::from(raw[at + 1]) << 16)
            | (usize::from(raw[at + 2]) << 8)
            | usize::from(raw[at + 3]);
        Some((length, 4))
    }

    fn test_parts() -> crate::vars::Parts {
        crate::vars::Parts {
            uri: "/app".to_string(),
            args: String::new(),
            request_uri: "/app".to_string(),
            host: "t".to_string(),
            remote_addr: "127.0.0.1".to_string(),
            scheme: "http".to_string(),
            method: "GET".to_string(),
            server_name: "t".to_string(),
            content_length: "0".to_string(),
            ..crate::vars::Parts::default()
        }
    }

    fn test_app(kind: Kind, addrs: Vec<SocketAddr>) -> super::App {
        super::open(Spec {
            kind,
            addrs,
            params: Vec::new(),
            hide: Vec::new(),
            key: None,
            index: None,
            split: None,
            root: None,
            connect_timeout: Duration::from_secs(2),
            read_timeout: Duration::from_secs(2),
            send_timeout: Duration::from_secs(2),
            next_error: false,
            next_timeout: false,
            next_non_idempotent: false,
        })
    }

    async fn ask_forward(app: super::App, request: &str) -> (String, Vec<SpanData>) {
        ask_forward_parts(app, request, test_parts()).await
    }

    /// Прогоняет `apps::forward` внутри `trace::in_context` под локальным
    /// HTTP root и возвращает ответ и все записанные спаны.
    async fn ask_forward_parts(
        app: super::App,
        request: &str,
        parts: crate::vars::Parts,
    ) -> (String, Vec<SpanData>) {
        let (root, captured) =
            crate::trace::build_test_root("http.request", 1, None, true, 1_000, 64);
        let root_ctx = root.context();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let parts = Arc::new(parts);
        let server = tokio::spawn(async move {
            let (socket, _peer) = listener.accept().await.unwrap();
            let io = hyper_util::rt::TokioIo::new(socket);
            let service = hyper::service::service_fn(
                move |request: hyper::Request<hyper::body::Incoming>| {
                    let app = app.clone();
                    let ctx = root_ctx.clone();
                    let parts = Arc::clone(&parts);
                    async move {
                        let response = crate::trace::in_context(ctx, async move {
                            let http_vars = crate::vars::HttpVars::default();
                            let mut req = crate::vars::Req::from_parts(
                                crate::vars::Parts {
                                    uri: parts.uri.clone(),
                                    args: parts.args.clone(),
                                    request_uri: parts.request_uri.clone(),
                                    host: parts.host.clone(),
                                    remote_addr: parts.remote_addr.clone(),
                                    scheme: parts.scheme.clone(),
                                    method: parts.method.clone(),
                                    server_name: parts.server_name.clone(),
                                    content_length: parts.content_length.clone(),
                                    ..crate::vars::Parts::default()
                                },
                                hyper::HeaderMap::new(),
                                &http_vars,
                            );
                            super::forward(request, &app, &mut req, 1_048_576).await
                        })
                        .await;
                        Ok::<_, std::convert::Infallible>(response)
                    }
                },
            );
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(io, service)
                .await;
        });
        let mut socket = TcpStream::connect(addr).await.unwrap();
        socket.write_all(request.as_bytes()).await.unwrap();
        let buf = timeout(
            Duration::from_secs(8),
            crate::http::read_response(&mut socket),
        )
        .await
        .unwrap_or_else(|_| Ok(Vec::new()))
        .unwrap_or_default();
        let response = String::from_utf8_lossy(&buf).into_owned();
        let _ = server.await;
        root.finish();
        let mut spans = Vec::new();
        for batch in captured
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .iter()
        {
            spans.extend(batch.spans.iter().cloned());
        }
        spans.sort_by_key(|span| (span.start_unix_nanos, span.span_id));
        (response, spans)
    }

    fn named<'a>(spans: &'a [SpanData], name: &str) -> Vec<&'a SpanData> {
        spans.iter().filter(|span| span.name == name).collect()
    }

    fn attr_i64(span: &SpanData, key: &str) -> Option<i64> {
        span.attributes
            .iter()
            .find(|attribute| attribute.key == key)
            .and_then(|attribute| match &attribute.value {
                AttributeValue::Int(value) => Some(*value),
                _ => None,
            })
    }

    fn attr_bool(span: &SpanData, key: &str) -> Option<bool> {
        span.attributes
            .iter()
            .find(|attribute| attribute.key == key)
            .and_then(|attribute| match &attribute.value {
                AttributeValue::Bool(value) => Some(*value),
                _ => None,
            })
    }

    fn attr_str<'a>(span: &'a SpanData, key: &str) -> Option<&'a str> {
        span.attributes
            .iter()
            .find(|attribute| attribute.key == key)
            .and_then(|attribute| match &attribute.value {
                AttributeValue::Str(value) => Some(value.as_str()),
                _ => None,
            })
    }

    fn assert_no_canary(spans: &[SpanData], canaries: &[&str]) {
        for span in spans {
            for attribute in &span.attributes {
                let rendered = format!("{:?}", attribute.value);
                for canary in canaries {
                    assert!(
                        !rendered.contains(canary),
                        "секрет {canary:?} попал в атрибут {} спана {}: {rendered}",
                        attribute.key,
                        span.name
                    );
                }
            }
        }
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
    async fn fastcgi_index_and_split_path_info_build_params() {
        let door = params_door().await;
        let running = Running::boot(&conf(
            "",
            &format!(
                "root \"/srv/www\";\nfastcgi_index index.php;\nfastcgi_split_path_info ^(.+?\\.php)(/.*)$;\nfastcgi_param MY_SCRIPT $fastcgi_script_name;\nfastcgi_param MY_PATH $fastcgi_path_info;\nfastcgi_pass {};",
                door.addr
            ),
        ))
        .await;

        let response = ask(running.addr, &get("/")).await;
        assert!(response.contains("200"), "{response}");
        let dump = last_dump(&door);
        assert_eq!(dump_value(&dump, "SCRIPT_NAME"), "/index.php", "{dump}");
        assert_eq!(
            dump_value(&dump, "SCRIPT_FILENAME"),
            "/srv/www/index.php",
            "{dump}"
        );
        assert_eq!(dump_value(&dump, "PATH_INFO"), "", "{dump}");
        assert_eq!(dump_value(&dump, "QUERY_STRING"), "", "{dump}");
        assert_eq!(dump_value(&dump, "REQUEST_URI"), "/", "{dump}");
        assert_eq!(dump_value(&dump, "DOCUMENT_ROOT"), "/srv/www", "{dump}");
        assert_eq!(dump_value(&dump, "MY_SCRIPT"), "/index.php", "{dump}");
        assert_eq!(dump_value(&dump, "MY_PATH"), "", "{dump}");

        let response = ask(running.addr, &get("/app.php/extra?x=1")).await;
        assert!(response.contains("200"), "{response}");
        let dump = last_dump(&door);
        assert_eq!(dump_value(&dump, "SCRIPT_NAME"), "/app.php", "{dump}");
        assert_eq!(
            dump_value(&dump, "SCRIPT_FILENAME"),
            "/srv/www/app.php",
            "{dump}"
        );
        assert_eq!(dump_value(&dump, "PATH_INFO"), "/extra", "{dump}");
        assert_eq!(dump_value(&dump, "QUERY_STRING"), "x=1", "{dump}");
        assert_eq!(
            dump_value(&dump, "REQUEST_URI"),
            "/app.php/extra?x=1",
            "{dump}"
        );
        assert_eq!(dump_value(&dump, "MY_SCRIPT"), "/app.php", "{dump}");
        assert_eq!(dump_value(&dump, "MY_PATH"), "/extra", "{dump}");

        // Нет совпадения: исходное имя скрипта и пустой PATH_INFO.
        let response = ask(running.addr, &get("/plain.txt?y=2")).await;
        assert!(response.contains("200"), "{response}");
        let dump = last_dump(&door);
        assert_eq!(dump_value(&dump, "SCRIPT_NAME"), "/plain.txt", "{dump}");
        assert_eq!(dump_value(&dump, "PATH_INFO"), "", "{dump}");
        assert_eq!(dump_value(&dump, "QUERY_STRING"), "y=2", "{dump}");
        assert_eq!(dump_value(&dump, "MY_PATH"), "", "{dump}");

        let response = ask(running.addr, &get("/folder/")).await;
        assert!(response.contains("200"), "{response}");
        let dump = last_dump(&door);
        assert_eq!(
            dump_value(&dump, "SCRIPT_NAME"),
            "/folder/index.php",
            "{dump}"
        );
        assert_eq!(dump_value(&dump, "PATH_INFO"), "", "{dump}");
        running.stop().await;
        door.stop().await;
    }

    #[test]
    fn fastcgi_index_and_split_validation_and_inheritance() {
        let ok = |extra: &str, location: &str| {
            let pass = "fastcgi_pass 127.0.0.1:9;";
            load_err(&conf(extra, &format!("{location}\n{pass}")))
        };
        let duplicate_index = ok("", "fastcgi_index a.php; fastcgi_index b.php;");
        assert!(
            duplicate_index.contains("fastcgi_index") && duplicate_index.contains("повтор"),
            "{duplicate_index}"
        );
        let empty_index = ok("", "fastcgi_index \"\";");
        assert!(empty_index.contains("fastcgi_index"), "{empty_index}");
        let slash_index = ok("", "fastcgi_index \"a/b.php\";");
        assert!(slash_index.contains("fastcgi_index"), "{slash_index}");
        let variable_index = ok("", "fastcgi_index $script;");
        assert!(variable_index.contains("fastcgi_index"), "{variable_index}");

        let duplicate_split = ok(
            "",
            "fastcgi_split_path_info ^(.+?\\.php)(/.*)$; fastcgi_split_path_info ^(.+?\\.php)(/.*)$;",
        );
        assert!(
            duplicate_split.contains("fastcgi_split_path_info")
                && duplicate_split.contains("повтор"),
            "{duplicate_split}"
        );
        let bad_regex = ok("", "fastcgi_split_path_info \"(unclosed\";");
        assert!(bad_regex.contains("fastcgi_split_path_info"), "{bad_regex}");
        let one_capture = ok("", "fastcgi_split_path_info ^(.+?\\.php)$;");
        assert!(
            one_capture.contains("fastcgi_split_path_info") && one_capture.contains('2'),
            "{one_capture}"
        );
        let three_captures = ok("", "fastcgi_split_path_info ^(.+?\\.php)(/.*)$(.*)$;");
        assert!(
            three_captures.contains("fastcgi_split_path_info") && three_captures.contains('2'),
            "{three_captures}"
        );
        let wrong_family = ok("", "scgi_index index.php;");
        assert!(wrong_family.contains("scgi_index"), "{wrong_family}");

        assert!(
            ok("", "fastcgi_split_path_info ^(.+?\\.php)(/.*)$;").is_empty(),
            "{}",
            ok("", "fastcgi_split_path_info ^(.+?\\.php)(/.*)$;")
        );
        let inherited = ok(
            "fastcgi_index index.php;\nfastcgi_split_path_info ^(.+?\\.php)(/.*)$;",
            "",
        );
        assert!(inherited.is_empty(), "{inherited}");
        let overridden = ok(
            "fastcgi_index index.php;\nfastcgi_split_path_info ^(.+?\\.php)(/.*)$;",
            "fastcgi_index home.php;\nfastcgi_split_path_info ^(.+?\\.php)(/.*)$;",
        );
        assert!(overridden.is_empty(), "{overridden}");
        let server_level = load_err(
            "events { worker_connections 8; } http { server { listen 127.0.0.1:9; fastcgi_index index.php; fastcgi_split_path_info ^(.+?\\.php)(/.*)$; location / { fastcgi_pass 127.0.0.1:9; } } }",
        );
        assert!(server_level.is_empty(), "{server_level}");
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

    #[tokio::test]
    async fn trace_fastcgi_attempt_phases_and_bytes() {
        let page =
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\n\r\nfast-body";
        let page_body_at = page.find("\r\n\r\n").unwrap() + 4;
        let wire = Arc::new(Mutex::new(Vec::new()));
        let seen_wire = Arc::clone(&wire);
        let door = accept_loop(move |mut socket: TcpStream| {
            let seen_wire = Arc::clone(&seen_wire);
            tokio::spawn(async move {
                let raw = read_some(&mut socket, Duration::from_millis(100)).await;
                *seen_wire.lock().unwrap_or_else(|err| err.into_inner()) = raw;
                let _ = socket.write_all(&fcgi_stdout(page)).await;
            });
        })
        .await;
        let app = test_app(Kind::Fastcgi, vec![door.addr]);
        let body = "ping";
        let request = format!(
            "POST /app HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let (response, spans) = ask_forward(app, &request).await;
        assert!(
            response.contains("200") && response.contains("fast-body"),
            "{response}"
        );

        let roots = named(&spans, "http.request");
        assert_eq!(roots.len(), 1, "{spans:?}");
        let attempts = named(&spans, "app.fastcgi.attempt");
        assert_eq!(attempts.len(), 1, "{spans:?}");
        let attempt = attempts[0];
        assert_eq!(attempt.kind, SpanKind::Client);
        assert_eq!(attempt.parent_span_id, Some(roots[0].span_id));
        assert_eq!(attr_str(attempt, "app.kind"), Some("fastcgi"));
        assert_eq!(attr_i64(attempt, "attempt"), Some(1));
        assert_eq!(attr_i64(attempt, "upstream.addrs_count"), Some(1));
        assert_eq!(attr_i64(attempt, "upstream.peer.index"), Some(0));
        let wire_len = wire.lock().unwrap_or_else(|err| err.into_inner()).len();
        assert!(wire_len > body.len());
        assert_eq!(attr_i64(attempt, "request.bytes"), Some(wire_len as i64));
        assert_eq!(attr_i64(attempt, "response.bytes"), Some(9));
        assert_eq!(attr_i64(attempt, "response.status_code"), Some(200));
        assert_eq!(attr_i64(attempt, "app.connect_timeout_ms"), Some(2_000));
        assert_eq!(attempt.outcome, "complete");
        assert_eq!(attr_str(attempt, "error.kind"), None);

        for (name, outcome) in [
            ("app.connect", "complete"),
            ("app.send_request", "complete"),
            ("app.response", "complete"),
            ("app.release_connection", "closed"),
        ] {
            let children = named(&spans, name);
            assert_eq!(children.len(), 1, "{name}: {spans:?}");
            assert_eq!(children[0].parent_span_id, Some(attempt.span_id), "{name}");
            assert_eq!(children[0].kind, SpanKind::Client, "{name}");
            assert_eq!(children[0].outcome, outcome, "{name}");
        }
        let send = named(&spans, "app.send_request")[0];
        assert_eq!(attr_i64(send, "request.bytes"), Some(wire_len as i64));
        let response_span = named(&spans, "app.response")[0];
        assert_eq!(attr_i64(response_span, "response.bytes"), Some(9));
        assert_eq!(attr_i64(response_span, "response.status_code"), Some(200));
        let headers_phase = named(&spans, "app.response_headers");
        assert_eq!(headers_phase.len(), 1, "{spans:?}");
        let headers_phase = headers_phase[0];
        assert_eq!(headers_phase.parent_span_id, Some(response_span.span_id));
        assert_eq!(headers_phase.kind, SpanKind::Client);
        assert_eq!(headers_phase.outcome, "complete");
        assert_eq!(attr_i64(headers_phase, "response.status_code"), Some(200));
        assert_eq!(
            attr_i64(headers_phase, "bytes_read"),
            Some(page_body_at as i64)
        );
        let body_phase = named(&spans, "app.response_body");
        assert_eq!(body_phase.len(), 1, "{spans:?}");
        let body_phase = body_phase[0];
        assert_eq!(body_phase.parent_span_id, Some(response_span.span_id));
        assert_eq!(body_phase.kind, SpanKind::Client);
        assert_eq!(body_phase.outcome, "complete");
        assert_eq!(attr_i64(body_phase, "response.bytes"), Some(9));
        assert_eq!(
            attr_i64(headers_phase, "bytes_read").unwrap()
                + attr_i64(body_phase, "response.bytes").unwrap(),
            page.len() as i64,
            "сумма фаз должна покрывать весь CGI stdout"
        );
        let release = named(&spans, "app.release_connection")[0];
        assert_eq!(attr_str(release, "error.kind"), None);
        assert_eq!(attr_bool(release, "error"), None);

        {
            let raw = wire.lock().unwrap_or_else(|err| err.into_inner());
            assert!(
                !raw.windows(11).any(|part| part == b"traceparent"),
                "FastCGI не должен получать traceparent"
            );
        }
        door.stop().await;
    }

    #[tokio::test]
    async fn trace_fastcgi_attributes_do_not_leak_request_data() {
        let door = accept_loop(|mut socket: TcpStream| {
            tokio::spawn(async move {
                let _ = read_some(&mut socket, Duration::from_millis(100)).await;
                let page = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Secret: RESPONSE-HEADER-CANARY\r\nContent-Length: 20\r\n\r\nresponse-body-canary";
                let _ = socket.write_all(&fcgi_stdout(page)).await;
            });
        })
        .await;
        let mut app = test_app(Kind::Fastcgi, vec![door.addr]);
        app.params.push(Param {
            name: "PARAM-NAME-CANARY".into(),
            value: Template::literal("PARAM-VALUE-CANARY"),
        });
        let body = "BODY-CANARY";
        let request = format!(
            "POST /PATH-CANARY?q=QUERY-CANARY HTTP/1.1\r\nHost: HOST-CANARY\r\nAuthorization: Bearer AUTH-CANARY\r\nCookie: sid=COOKIE-CANARY\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let mut parts = test_parts();
        parts.uri = "/PATH-CANARY".into();
        parts.args = "q=QUERY-CANARY".into();
        parts.request_uri = "/PATH-CANARY?q=QUERY-CANARY".into();
        parts.host = "HOST-CANARY".into();
        parts.method = "POST".into();
        parts.content_length = body.len().to_string();
        let (response, spans) = ask_forward_parts(app, &request, parts).await;
        assert!(
            response.contains("200") && response.contains("response-body-canary"),
            "{response}"
        );
        assert!(
            !named(&spans, "app.fastcgi.attempt").is_empty(),
            "{spans:?}"
        );
        assert_no_canary(
            &spans,
            &[
                "PATH-CANARY",
                "QUERY-CANARY",
                "HOST-CANARY",
                "AUTH-CANARY",
                "COOKIE-CANARY",
                "BODY-CANARY",
                "PARAM-NAME-CANARY",
                "PARAM-VALUE-CANARY",
                "RESPONSE-HEADER-CANARY",
                "response-body-canary",
            ],
        );
        door.stop().await;
    }

    #[tokio::test]
    async fn trace_scgi_attempt_records_status_and_payload_bytes() {
        let body = "scgi-body";
        let page = format!(
            "HTTP/1.1 201 Created\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let page_body_at = page.find("\r\n\r\n").unwrap() + 4;
        let page_len = page.len();
        let door = accept_loop(move |mut socket: TcpStream| {
            let page = page.clone();
            tokio::spawn(async move {
                let _ = read_some(&mut socket, Duration::from_millis(100)).await;
                let _ = socket.write_all(page.as_bytes()).await;
            });
        })
        .await;
        let mut app = test_app(Kind::Scgi, vec![door.addr]);
        app.params.push(Param {
            name: "SCGI-PARAM-NAME-CANARY".into(),
            value: Template::literal("SCGI-PARAM-VALUE-CANARY"),
        });
        let mut parts = test_parts();
        parts.uri = "/SCGI-PATH-CANARY".into();
        parts.args = "q=SCGI-QUERY-CANARY".into();
        parts.request_uri = "/SCGI-PATH-CANARY?q=SCGI-QUERY-CANARY".into();
        let (response, spans) =
            ask_forward_parts(app, &get("/SCGI-PATH-CANARY?q=SCGI-QUERY-CANARY"), parts).await;
        assert!(
            response.contains("201") && response.contains(body),
            "{response}"
        );
        let attempts = named(&spans, "app.scgi.attempt");
        assert_eq!(attempts.len(), 1, "{spans:?}");
        let attempt = attempts[0];
        assert_eq!(attempt.kind, SpanKind::Client);
        assert_eq!(attr_str(attempt, "app.kind"), Some("scgi"));
        assert_eq!(attr_i64(attempt, "response.status_code"), Some(201));
        assert_eq!(attr_i64(attempt, "response.bytes"), Some(body.len() as i64));
        assert_eq!(attempt.outcome, "complete");
        for name in [
            "app.connect",
            "app.send_request",
            "app.response",
            "app.release_connection",
        ] {
            let children = named(&spans, name);
            assert_eq!(children.len(), 1, "{name}: {spans:?}");
            assert_eq!(children[0].parent_span_id, Some(attempt.span_id), "{name}");
        }
        let response_span = named(&spans, "app.response")[0];
        let headers_phase = named(&spans, "app.response_headers");
        assert_eq!(headers_phase.len(), 1, "{spans:?}");
        let headers_phase = headers_phase[0];
        assert_eq!(headers_phase.parent_span_id, Some(response_span.span_id));
        assert_eq!(headers_phase.outcome, "complete");
        assert_eq!(attr_i64(headers_phase, "response.status_code"), Some(201));
        assert_eq!(
            attr_i64(headers_phase, "bytes_read"),
            Some(page_body_at as i64)
        );
        let body_phase = named(&spans, "app.response_body");
        assert_eq!(body_phase.len(), 1, "{spans:?}");
        let body_phase = body_phase[0];
        assert_eq!(body_phase.parent_span_id, Some(response_span.span_id));
        assert_eq!(body_phase.outcome, "complete");
        assert_eq!(
            attr_i64(body_phase, "response.bytes"),
            Some(body.len() as i64)
        );
        assert_eq!(
            attr_i64(headers_phase, "bytes_read").unwrap()
                + attr_i64(body_phase, "response.bytes").unwrap(),
            page_len as i64
        );
        assert_no_canary(
            &spans,
            &[
                "SCGI-PATH-CANARY",
                "SCGI-QUERY-CANARY",
                "SCGI-PARAM-NAME-CANARY",
                "SCGI-PARAM-VALUE-CANARY",
            ],
        );
        door.stop().await;
    }

    #[tokio::test]
    async fn trace_uwsgi_attempt_records_status_and_payload_bytes() {
        let body = "uwsgi-body";
        let page = format!(
            "HTTP/1.1 202 Accepted\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let page_body_at = page.find("\r\n\r\n").unwrap() + 4;
        let page_len = page.len();
        let door = accept_loop(move |mut socket: TcpStream| {
            let page = page.clone();
            tokio::spawn(async move {
                let _ = read_some(&mut socket, Duration::from_millis(100)).await;
                let _ = socket.write_all(page.as_bytes()).await;
            });
        })
        .await;
        let mut app = test_app(Kind::Uwsgi, vec![door.addr]);
        app.params.push(Param {
            name: "UWSGI-PARAM-NAME-CANARY".into(),
            value: Template::literal("UWSGI-PARAM-VALUE-CANARY"),
        });
        let mut parts = test_parts();
        parts.uri = "/UWSGI-PATH-CANARY".into();
        parts.args = "q=UWSGI-QUERY-CANARY".into();
        parts.request_uri = "/UWSGI-PATH-CANARY?q=UWSGI-QUERY-CANARY".into();
        let (response, spans) =
            ask_forward_parts(app, &get("/UWSGI-PATH-CANARY?q=UWSGI-QUERY-CANARY"), parts).await;
        assert!(
            response.contains("202") && response.contains(body),
            "{response}"
        );
        let attempts = named(&spans, "app.uwsgi.attempt");
        assert_eq!(attempts.len(), 1, "{spans:?}");
        let attempt = attempts[0];
        assert_eq!(attempt.kind, SpanKind::Client);
        assert_eq!(attr_str(attempt, "app.kind"), Some("uwsgi"));
        assert_eq!(attr_i64(attempt, "response.status_code"), Some(202));
        assert_eq!(attr_i64(attempt, "response.bytes"), Some(body.len() as i64));
        assert_eq!(attempt.outcome, "complete");
        let response_span = named(&spans, "app.response")[0];
        let headers_phase = named(&spans, "app.response_headers");
        assert_eq!(headers_phase.len(), 1, "{spans:?}");
        let headers_phase = headers_phase[0];
        assert_eq!(headers_phase.parent_span_id, Some(response_span.span_id));
        assert_eq!(headers_phase.outcome, "complete");
        assert_eq!(attr_i64(headers_phase, "response.status_code"), Some(202));
        assert_eq!(
            attr_i64(headers_phase, "bytes_read"),
            Some(page_body_at as i64)
        );
        let body_phase = named(&spans, "app.response_body");
        assert_eq!(body_phase.len(), 1, "{spans:?}");
        let body_phase = body_phase[0];
        assert_eq!(body_phase.parent_span_id, Some(response_span.span_id));
        assert_eq!(body_phase.outcome, "complete");
        assert_eq!(
            attr_i64(body_phase, "response.bytes"),
            Some(body.len() as i64)
        );
        assert_eq!(
            attr_i64(headers_phase, "bytes_read").unwrap()
                + attr_i64(body_phase, "response.bytes").unwrap(),
            page_len as i64
        );
        assert_no_canary(
            &spans,
            &[
                "UWSGI-PATH-CANARY",
                "UWSGI-QUERY-CANARY",
                "UWSGI-PARAM-NAME-CANARY",
                "UWSGI-PARAM-VALUE-CANARY",
            ],
        );
        door.stop().await;
    }

    #[tokio::test]
    async fn trace_memcached_attempt_is_private_and_reports_size_and_404() {
        let value = "memcached-value-canary";
        let value_header_len = format!("VALUE MEMCACHED-KEY-CANARY 0 {}\r\n", value.len()).len();
        let door = accept_loop(move |mut socket: TcpStream| {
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
                if text.contains("MEMCACHED-MISSING-KEY") {
                    let _ = socket.write_all(b"END\r\n").await;
                } else {
                    let reply = format!(
                        "VALUE MEMCACHED-KEY-CANARY 0 {}\r\n{value}\r\nEND\r\n",
                        value.len()
                    );
                    let _ = socket.write_all(reply.as_bytes()).await;
                }
            });
        })
        .await;
        let mut parts = test_parts();
        parts.uri = "MEMCACHED-KEY-CANARY".into();
        let app = test_app(Kind::Memcached, vec![door.addr]);
        let (response, spans) = ask_forward_parts(app, &get("/MEMCACHED-KEY-CANARY"), parts).await;
        assert!(
            response.contains("200") && response.contains(value),
            "{response}"
        );
        let attempts = named(&spans, "app.memcached.attempt");
        assert_eq!(attempts.len(), 1, "{spans:?}");
        let attempt = attempts[0];
        assert_eq!(attempt.kind, SpanKind::Client);
        assert_eq!(attr_str(attempt, "app.kind"), Some("memcached"));
        assert_eq!(attr_i64(attempt, "response.status_code"), Some(200));
        assert_eq!(
            attr_i64(attempt, "response.bytes"),
            Some(value.len() as i64)
        );
        assert_eq!(
            attr_i64(attempt, "request.bytes"),
            Some("get MEMCACHED-KEY-CANARY\r\n".len() as i64)
        );
        assert_eq!(attempt.outcome, "complete");
        let response_span = named(&spans, "app.response")[0];
        let headers_phase = named(&spans, "app.response_headers");
        assert_eq!(headers_phase.len(), 1, "{spans:?}");
        let headers_phase = headers_phase[0];
        assert_eq!(headers_phase.parent_span_id, Some(response_span.span_id));
        assert_eq!(headers_phase.outcome, "complete");
        assert_eq!(attr_i64(headers_phase, "response.status_code"), Some(200));
        assert_eq!(
            attr_i64(headers_phase, "bytes_read"),
            Some(value_header_len as i64)
        );
        let body_phase = named(&spans, "app.response_body");
        assert_eq!(body_phase.len(), 1, "{spans:?}");
        let body_phase = body_phase[0];
        assert_eq!(body_phase.parent_span_id, Some(response_span.span_id));
        assert_eq!(body_phase.outcome, "complete");
        assert_eq!(
            attr_i64(body_phase, "response.bytes"),
            Some(value.len() as i64)
        );
        assert_no_canary(&spans, &["MEMCACHED-KEY-CANARY", "memcached-value-canary"]);
        for name in [
            "app.connect",
            "app.send_request",
            "app.response",
            "app.release_connection",
        ] {
            let children = named(&spans, name);
            assert_eq!(children.len(), 1, "{name}: {spans:?}");
            assert_eq!(children[0].parent_span_id, Some(attempt.span_id), "{name}");
        }

        let mut parts = test_parts();
        parts.uri = "MEMCACHED-MISSING-KEY".into();
        let app = test_app(Kind::Memcached, vec![door.addr]);
        let (response, spans) = ask_forward_parts(app, &get("/MEMCACHED-MISSING-KEY"), parts).await;
        assert!(response.contains("404"), "{response}");
        let attempts = named(&spans, "app.memcached.attempt");
        assert_eq!(attempts.len(), 1, "{spans:?}");
        assert_eq!(attr_i64(attempts[0], "response.status_code"), Some(404));
        assert_eq!(attr_i64(attempts[0], "response.bytes"), Some(0));
        assert_eq!(attempts[0].outcome, "complete");
        assert_no_canary(&spans, &["MEMCACHED-MISSING-KEY"]);
        let response_span = named(&spans, "app.response")[0];
        let headers_phase = named(&spans, "app.response_headers");
        assert_eq!(headers_phase.len(), 1, "{spans:?}");
        let headers_phase = headers_phase[0];
        assert_eq!(headers_phase.parent_span_id, Some(response_span.span_id));
        assert_eq!(headers_phase.outcome, "complete");
        assert_eq!(attr_i64(headers_phase, "response.status_code"), Some(404));
        assert_eq!(attr_i64(headers_phase, "bytes_read"), Some(5));
        let body_phase = named(&spans, "app.response_body");
        assert_eq!(body_phase.len(), 1, "{spans:?}");
        let body_phase = body_phase[0];
        assert_eq!(body_phase.parent_span_id, Some(response_span.span_id));
        assert_eq!(body_phase.outcome, "complete");
        assert_eq!(attr_i64(body_phase, "response.bytes"), Some(0));
        door.stop().await;
    }

    #[tokio::test]
    async fn trace_retry_attempts_are_root_siblings_and_connect_error_is_typed() {
        // Порт 0 отвергает connect сразу и на всех платформах, в отличие от
        // только что освобождённого эфемерного порта (его может занять другой
        // listener, а на Windows закрытый loopback-порт может ждать SYN).
        let dead_addr = SocketAddr::from(([127, 0, 0, 1], 0));
        let body = "after-retry";
        let live = accept_loop(move |mut socket: TcpStream| {
            tokio::spawn(async move {
                let _ = read_some(&mut socket, Duration::from_millis(100)).await;
                let page = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(&fcgi_stdout(&page)).await;
            });
        })
        .await;
        let mut app = test_app(Kind::Fastcgi, vec![dead_addr, live.addr]);
        app.next_error = true;
        let (response, spans) = ask_forward(app, &get("/app")).await;
        assert!(
            response.contains("200") && response.contains(body),
            "{response}"
        );
        let roots = named(&spans, "http.request");
        assert_eq!(roots.len(), 1, "{spans:?}");
        let root_id = roots[0].span_id;
        let attempts = named(&spans, "app.fastcgi.attempt");
        assert_eq!(attempts.len(), 2, "{spans:?}");
        for (index, attempt) in attempts.iter().enumerate() {
            assert_eq!(attempt.parent_span_id, Some(root_id));
            assert_eq!(attr_i64(attempt, "attempt"), Some(index as i64 + 1));
            assert_eq!(attr_i64(attempt, "upstream.peer.index"), Some(index as i64));
            assert_eq!(attr_i64(attempt, "upstream.addrs_count"), Some(2));
        }
        assert_ne!(attempts[0].span_id, attempts[1].span_id);
        assert_eq!(attempts[0].outcome, "error");
        assert_eq!(attr_str(attempts[0], "error.kind"), Some("connect"));
        assert_eq!(attr_i64(attempts[0], "response.status_code"), None);
        assert_eq!(attr_i64(attempts[0], "response.bytes"), None);
        assert_eq!(attempts[1].outcome, "complete");
        assert_eq!(attr_str(attempts[1], "error.kind"), None);

        let connects = named(&spans, "app.connect");
        assert_eq!(connects.len(), 2, "{spans:?}");
        let first = connects
            .iter()
            .find(|span| span.parent_span_id == Some(attempts[0].span_id))
            .expect("app.connect первой попытки");
        let second = connects
            .iter()
            .find(|span| span.parent_span_id == Some(attempts[1].span_id))
            .expect("app.connect второй попытки");
        assert_eq!(first.outcome, "error");
        assert_eq!(attr_str(first, "error.kind"), Some("connect"));
        assert_eq!(second.outcome, "complete");
        assert_eq!(
            named(&spans, "app.release_connection").len(),
            2,
            "{spans:?}"
        );
        let failed_responses = named(&spans, "app.response")
            .iter()
            .filter(|span| span.parent_span_id == Some(attempts[0].span_id))
            .count();
        assert_eq!(failed_responses, 0, "{spans:?}");
        live.stop().await;
    }

    #[tokio::test]
    async fn trace_read_deadline_timeout_has_timeout_error_kind() {
        let quiet = stall_door().await;
        let mut app = test_app(Kind::Fastcgi, vec![quiet.addr]);
        app.read_timeout = Duration::from_millis(100);
        let (response, spans) = ask_forward(app, &get("/app")).await;
        assert!(response.contains("504"), "{response}");
        let attempts = named(&spans, "app.fastcgi.attempt");
        assert_eq!(attempts.len(), 1, "{spans:?}");
        let attempt = attempts[0];
        assert_eq!(attempt.outcome, "timeout");
        assert_eq!(attr_str(attempt, "error.kind"), Some("timeout"));
        assert_eq!(attr_bool(attempt, "error"), Some(true));
        assert_eq!(named(&spans, "app.connect")[0].outcome, "complete");
        assert_eq!(named(&spans, "app.send_request")[0].outcome, "complete");
        let response_span = named(&spans, "app.response")[0];
        assert_eq!(response_span.parent_span_id, Some(attempt.span_id));
        assert_eq!(response_span.outcome, "timeout");
        assert_eq!(attr_str(response_span, "error.kind"), Some("timeout"));
        let headers_phase = named(&spans, "app.response_headers");
        assert_eq!(headers_phase.len(), 1, "{spans:?}");
        assert_eq!(headers_phase[0].parent_span_id, Some(response_span.span_id));
        assert_eq!(headers_phase[0].outcome, "timeout");
        assert_eq!(attr_str(headers_phase[0], "error.kind"), Some("timeout"));
        assert!(
            named(&spans, "app.response_body").is_empty(),
            "тело не начиналось до получения заголовков: {spans:?}"
        );
        let release = named(&spans, "app.release_connection");
        assert_eq!(release.len(), 1, "{spans:?}");
        assert_eq!(release[0].parent_span_id, Some(attempt.span_id));
        assert_eq!(release[0].outcome, "closed");
        quiet.stop().await;
    }

    #[tokio::test]
    async fn trace_foreign_fastcgi_record_classifies_as_protocol_error() {
        let door = accept_loop(|mut socket: TcpStream| {
            tokio::spawn(async move {
                let _ = read_some(&mut socket, Duration::from_millis(100)).await;
                let odd = fcgi_record(9, b"nope").unwrap();
                let _ = socket.write_all(&odd).await;
            });
        })
        .await;
        let app = test_app(Kind::Fastcgi, vec![door.addr]);
        let (response, spans) = ask_forward(app, &get("/app")).await;
        assert!(response.contains("502"), "{response}");
        let attempts = named(&spans, "app.fastcgi.attempt");
        assert_eq!(attempts.len(), 1, "{spans:?}");
        assert_eq!(attempts[0].outcome, "error");
        assert_eq!(attr_str(attempts[0], "error.kind"), Some("protocol"));
        let response_span = named(&spans, "app.response")[0];
        assert_eq!(response_span.outcome, "error");
        assert_eq!(attr_str(response_span, "error.kind"), Some("protocol"));
        let headers_phase = named(&spans, "app.response_headers");
        assert_eq!(headers_phase.len(), 1, "{spans:?}");
        assert_eq!(headers_phase[0].parent_span_id, Some(response_span.span_id));
        assert_eq!(headers_phase[0].outcome, "error");
        assert_eq!(attr_str(headers_phase[0], "error.kind"), Some("protocol"));
        assert!(
            named(&spans, "app.response_body").is_empty(),
            "битый record до заголовков не открывает тело: {spans:?}"
        );
        let release = named(&spans, "app.release_connection");
        assert_eq!(release.len(), 1, "{spans:?}");
        assert_eq!(release[0].outcome, "closed");
        door.stop().await;
    }

    #[tokio::test]
    async fn trace_cancelled_attempt_is_aborted_and_releases_connection() {
        let quiet = stall_door().await;
        let app = test_app(Kind::Fastcgi, vec![quiet.addr]);
        let (root, captured) =
            crate::trace::build_test_root("http.request", 1, None, true, 1_000, 64);
        let root_ctx = root.context();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, _peer) = listener.accept().await.unwrap();
            let io = hyper_util::rt::TokioIo::new(socket);
            let service = hyper::service::service_fn(
                move |request: hyper::Request<hyper::body::Incoming>| {
                    let app = app.clone();
                    let ctx = root_ctx.clone();
                    async move {
                        let response = crate::trace::in_context(ctx, async move {
                            let http_vars = crate::vars::HttpVars::default();
                            let mut req = crate::vars::Req::from_parts(
                                test_parts(),
                                hyper::HeaderMap::new(),
                                &http_vars,
                            );
                            super::forward(request, &app, &mut req, 1_048_576).await
                        })
                        .await;
                        Ok::<_, std::convert::Infallible>(response)
                    }
                },
            );
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(io, service)
                .await;
        });
        let mut socket = TcpStream::connect(addr).await.unwrap();
        socket.write_all(get("/app").as_bytes()).await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while quiet.accepts.load(Ordering::SeqCst) == 0 {
            assert!(Instant::now() < deadline, "апстрим не получил connect");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        server.abort();
        let _ = server.await;
        drop(socket);
        root.finish();

        let mut spans = Vec::new();
        {
            let batches = captured.lock().unwrap_or_else(|err| err.into_inner());
            for batch in batches.iter() {
                spans.extend(batch.spans.iter().cloned());
            }
        }
        let attempts = named(&spans, "app.fastcgi.attempt");
        assert_eq!(attempts.len(), 1, "{spans:?}");
        let attempt = attempts[0];
        assert_eq!(attempt.outcome, "aborted");
        assert_eq!(named(&spans, "app.connect")[0].outcome, "complete");
        assert_eq!(named(&spans, "app.send_request")[0].outcome, "complete");
        let response_span = named(&spans, "app.response");
        assert_eq!(response_span.len(), 1, "{spans:?}");
        assert_eq!(response_span[0].outcome, "aborted");
        let headers_phase = named(&spans, "app.response_headers");
        assert_eq!(headers_phase.len(), 1, "{spans:?}");
        assert_eq!(
            headers_phase[0].parent_span_id,
            Some(response_span[0].span_id)
        );
        assert_eq!(headers_phase[0].outcome, "aborted");
        assert!(
            named(&spans, "app.response_body").is_empty(),
            "отмена до заголовков не открывает тело: {spans:?}"
        );
        let release = named(&spans, "app.release_connection");
        assert_eq!(release.len(), 1, "{spans:?}");
        assert_eq!(release[0].parent_span_id, Some(attempt.span_id));
        assert_eq!(release[0].outcome, "closed");
        quiet.stop().await;
    }

    #[tokio::test]
    async fn trace_fastcgi_body_timeout_classifies_in_body_phase() {
        let header = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n";
        let header_len = header.len();
        let door = accept_loop(move |mut socket: TcpStream| {
            tokio::spawn(async move {
                let _ = read_some(&mut socket, Duration::from_millis(100)).await;
                let record = fcgi_record(FCGI_STDOUT, header.as_bytes()).unwrap();
                let _ = socket.write_all(&record).await;
                tokio::time::sleep(Duration::from_secs(30)).await;
                drop(socket);
            });
        })
        .await;
        let mut app = test_app(Kind::Fastcgi, vec![door.addr]);
        // Мок сначала дочитывает запрос (idle 100 мс), затем шлёт заголовок;
        // 300 мс хватает на заголовок, но не на тело.
        app.read_timeout = Duration::from_millis(300);
        let (response, spans) = ask_forward(app, &get("/app")).await;
        assert!(response.contains("504"), "{response}");
        let attempts = named(&spans, "app.fastcgi.attempt");
        assert_eq!(attempts.len(), 1, "{spans:?}");
        let attempt = attempts[0];
        assert_eq!(attempt.outcome, "timeout");
        assert_eq!(attr_str(attempt, "error.kind"), Some("timeout"));
        let response_span = named(&spans, "app.response")[0];
        assert_eq!(response_span.outcome, "timeout");
        assert_eq!(attr_str(response_span, "error.kind"), Some("timeout"));
        let headers_phase = named(&spans, "app.response_headers");
        assert_eq!(headers_phase.len(), 1, "{spans:?}");
        assert_eq!(headers_phase[0].parent_span_id, Some(response_span.span_id));
        assert_eq!(headers_phase[0].outcome, "complete");
        assert_eq!(
            attr_i64(headers_phase[0], "response.status_code"),
            Some(200)
        );
        assert_eq!(
            attr_i64(headers_phase[0], "bytes_read"),
            Some(header_len as i64)
        );
        let body_phase = named(&spans, "app.response_body");
        assert_eq!(body_phase.len(), 1, "{spans:?}");
        assert_eq!(body_phase[0].parent_span_id, Some(response_span.span_id));
        assert_eq!(body_phase[0].outcome, "timeout");
        assert_eq!(attr_str(body_phase[0], "error.kind"), Some("timeout"));
        door.stop().await;
    }

    #[tokio::test]
    async fn trace_scgi_body_eof_classifies_io_error_in_body_phase() {
        let header = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n";
        let header_len = header.len();
        let door = accept_loop(move |mut socket: TcpStream| {
            tokio::spawn(async move {
                let _ = read_some(&mut socket, Duration::from_millis(100)).await;
                let mut response = header.to_vec();
                response.extend_from_slice(b"ab");
                let _ = socket.write_all(&response).await;
                let _ = socket.shutdown().await;
            });
        })
        .await;
        let app = test_app(Kind::Scgi, vec![door.addr]);
        let (response, spans) = ask_forward(app, &get("/app")).await;
        assert!(response.contains("502"), "{response}");
        let attempts = named(&spans, "app.scgi.attempt");
        assert_eq!(attempts.len(), 1, "{spans:?}");
        let attempt = attempts[0];
        assert_eq!(attempt.outcome, "error");
        assert_eq!(attr_str(attempt, "error.kind"), Some("io"));
        let response_span = named(&spans, "app.response")[0];
        assert_eq!(response_span.outcome, "error");
        assert_eq!(attr_str(response_span, "error.kind"), Some("io"));
        let headers_phase = named(&spans, "app.response_headers");
        assert_eq!(headers_phase.len(), 1, "{spans:?}");
        assert_eq!(headers_phase[0].parent_span_id, Some(response_span.span_id));
        assert_eq!(headers_phase[0].outcome, "complete");
        assert_eq!(
            attr_i64(headers_phase[0], "response.status_code"),
            Some(200)
        );
        assert_eq!(
            attr_i64(headers_phase[0], "bytes_read"),
            Some(header_len as i64)
        );
        let body_phase = named(&spans, "app.response_body");
        assert_eq!(body_phase.len(), 1, "{spans:?}");
        assert_eq!(body_phase[0].parent_span_id, Some(response_span.span_id));
        assert_eq!(body_phase[0].outcome, "error");
        assert_eq!(attr_str(body_phase[0], "error.kind"), Some("io"));
        door.stop().await;
    }

    #[tokio::test]
    async fn trace_no_upstream_reports_error_kind() {
        let app = test_app(Kind::Uwsgi, Vec::new());
        let (response, spans) = ask_forward(app, &get("/app")).await;
        assert!(response.contains("502"), "{response}");
        let roots = named(&spans, "http.request");
        assert_eq!(roots.len(), 1, "{spans:?}");
        let forwards = named(&spans, "app.forward");
        assert_eq!(forwards.len(), 1, "{spans:?}");
        assert_eq!(forwards[0].kind, SpanKind::Client);
        assert_eq!(forwards[0].parent_span_id, Some(roots[0].span_id));
        assert_eq!(attr_str(forwards[0], "app.kind"), Some("uwsgi"));
        assert_eq!(forwards[0].outcome, "error");
        assert_eq!(attr_str(forwards[0], "error.kind"), Some("no_upstream"));
        assert!(named(&spans, "app.uwsgi.attempt").is_empty(), "{spans:?}");
    }
}
