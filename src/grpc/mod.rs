//! gRPC: один запрос HTTP/2 к апстриму. Кадры разбирает hyper, не мы.

mod attempt;
mod body;
mod metadata;
mod pool;
mod spans;
#[cfg(test)]
mod tests;
mod transport;

pub(crate) use pool::PoolSnapshot;

use attempt::*;
use body::*;
use metadata::*;
use pool::*;
use spans::*;
use transport::*;

use std::collections::HashMap;
use std::future::Future;
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::client::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout, Sleep};
use tokio_rustls::TlsConnector;

use crate::http::{text_response, RespBody};
use crate::proxy::{HeaderVal, ProxyBind, SetHeader};
use crate::trace::{self, Span, SpanKind, TraceContext};
use crate::vars::Template;

/// Заголовки, которые nginx не отдаёт клиенту по умолчанию для gRPC
/// (`ngx_http_grpc_hide_headers`). В отличие от прокси здесь нет `X-Pad`;
/// `grpc_pass_header` убирает имя из этого списка.
pub(crate) const DEFAULT_HIDE_HEADERS: &[&str] = &[
    "date",
    "server",
    "x-accel-expires",
    "x-accel-redirect",
    "x-accel-limit-rate",
    "x-accel-buffering",
    "x-accel-charset",
];

/// Прокси gRPC одного location. Тело запроса и ответ идут потоком.
#[derive(Clone)]
pub struct Grpc {
    addrs: Vec<SocketAddr>,
    tls: Option<TlsUp>,
    headers: Vec<SetHeader>,
    hide: Vec<String>,
    /// Битовая маска `grpc_ignore_headers` (`proxy::IGNORE_*`), как в nginx.
    /// Ответный путь gRPC в nginr пока не обрабатывает X-Accel-Redirect и
    /// X-Accel-Charset, поэтому маска только хранится и диагностируется.
    pub ignore_headers: u32,
    /// `grpc_intercept_errors on` (по умолчанию off).
    pub intercept_errors: bool,
    /// `grpc_bind`: статический локальный адрес для новых TCP-соединений.
    bind: Option<ProxyBind>,
    /// `grpc_socket_keepalive on` (по умолчанию off): SO_KEEPALIVE на новых
    /// TCP-соединениях, общий helper с `proxy_bind`/`proxy_socket_keepalive`.
    socket_keepalive: bool,
    /// `grpc_ssl_name` с переменными: раскрывается на каждый запрос.
    name_template: Option<Template>,
    connect_timeout: Duration,
    read_timeout: Duration,
    send_timeout: Duration,
    next_error: bool,
    next_timeout: bool,
    next_non_idempotent: bool,
    pool: Arc<GrpcPool>,
}

impl std::fmt::Debug for Grpc {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Grpc")
            .field("addrs", &self.addrs)
            .field("tls", &self.tls.is_some())
            .field("connect_timeout", &self.connect_timeout)
            .field("read_timeout", &self.read_timeout)
            .field("send_timeout", &self.send_timeout)
            .finish()
    }
}

impl Grpc {
    /// Снимок счётчиков пула соединений этого location.
    pub(crate) fn pool_snapshot(&self) -> PoolSnapshot {
        self.pool.snapshot()
    }

    /// Идентичность пула: клоны `Grpc` делят один `Arc<GrpcPool>`.
    pub(crate) fn pool_identity(&self) -> usize {
        Arc::as_ptr(&self.pool) as usize
    }

    /// Число настроенных адресов апстрима (сами адреса в снимок не попадают).
    pub(crate) fn addrs_count(&self) -> usize {
        self.addrs.len()
    }

    /// Раскрыть шаблонные `grpc_set_header` и `grpc_ssl_name` после access-фазы.
    /// Возвращает `None`, если раскрывать нечего. Ошибка раскрытия — как у
    /// прокси: запрос получает 500.
    pub(crate) fn resolve_request(
        &self,
        req: &mut crate::vars::Req<'_>,
    ) -> Result<Option<Grpc>, ()> {
        let needs_headers = self.headers.iter().any(|set| set.template.is_some());
        let needs_name = self.name_template.is_some() && self.tls.is_some();
        let injection = req.otel_injection();
        if !needs_headers && !needs_name && injection.is_none() {
            return Ok(None);
        }
        let mut resolved = self.clone();
        if let Some(template) = &self.name_template {
            let value = req.expand(template)?;
            if let Some(tls) = resolved.tls.as_mut() {
                tls.name = Some(value);
            }
            resolved.name_template = None;
        }
        for set in &mut resolved.headers {
            if let Some(template) = &set.template {
                let text = req.expand(template)?;
                set.value = HeaderVal::Literal(text);
                set.template = None;
            }
        }
        if let Some(injection) = injection {
            for (name, value) in injection.pairs() {
                resolved.headers.push(SetHeader {
                    name,
                    value: HeaderVal::Literal(value),
                    template: None,
                });
            }
        }
        Ok(Some(resolved))
    }
}

pub(crate) struct Spec {
    pub addrs: Vec<SocketAddr>,
    pub tls: bool,
    pub trusted: Option<PathBuf>,
    pub tls12: bool,
    pub tls13: bool,
    pub server_name: bool,
    pub name: Option<String>,
    /// Имя из `grpc_pass` для проверки сертификата, если `grpc_ssl_name` не задан.
    pub default_name: Option<String>,
    pub name_template: Option<Template>,
    pub verify: Option<bool>,
    pub client_cert: Option<PathBuf>,
    pub client_key: Option<PathBuf>,
    pub crl: Option<PathBuf>,
    pub ciphers: Option<crate::tls::CipherPolicy>,
    pub session_reuse: Option<bool>,
    pub headers: Vec<SetHeader>,
    pub hide: Vec<String>,
    pub ignore_headers: u32,
    pub intercept_errors: bool,
    pub bind: Option<ProxyBind>,
    pub socket_keepalive: bool,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub send_timeout: Duration,
    pub next_error: bool,
    pub next_timeout: bool,
    pub next_non_idempotent: bool,
}

pub(crate) struct Ctx {
    pub peer: SocketAddr,
    pub max_body: u64,
    pub http2: bool,
}

pub(crate) fn open(spec: Spec) -> Result<Grpc, String> {
    let tls = if spec.tls {
        let verify = spec.verify.unwrap_or(true);
        if verify && spec.trusted.is_none() {
            return Err("grpcs без grpc_ssl_trusted_certificate".to_string());
        }
        let config = client_config(&spec, verify)?;
        Some(TlsUp {
            config: Arc::new(config),
            server_name: spec.server_name,
            name: spec.name,
            default_name: spec.default_name,
        })
    } else {
        None
    };
    Ok(Grpc {
        addrs: spec.addrs,
        tls,
        headers: spec.headers,
        hide: spec.hide,
        ignore_headers: spec.ignore_headers,
        intercept_errors: spec.intercept_errors,
        bind: spec.bind,
        socket_keepalive: spec.socket_keepalive,
        name_template: spec.name_template,
        connect_timeout: spec.connect_timeout,
        read_timeout: spec.read_timeout,
        send_timeout: spec.send_timeout,
        next_error: spec.next_error,
        next_timeout: spec.next_timeout,
        next_non_idempotent: spec.next_non_idempotent,
        pool: GrpcPool::new(),
    })
}

pub(crate) async fn forward(
    request: Request<Incoming>,
    grpc: &Grpc,
    ctx: Ctx,
) -> Response<RespBody> {
    match content_length(request.headers()) {
        Err(()) => return text_response(StatusCode::BAD_REQUEST),
        Ok(Some(len)) if len > ctx.max_body => {
            return text_response(StatusCode::PAYLOAD_TOO_LARGE);
        }
        Ok(_) => {}
    }
    let method = request.method().clone();
    let target = request_target(request.uri());
    let (parts, incoming) = request.into_parts();
    let mut carried = Some(incoming);
    let mut replay = None;
    drive(
        method,
        target,
        parts.headers,
        grpc,
        ctx,
        &mut carried,
        &mut replay,
    )
    .await
}

/// HTTP/3 уже собрал тело. Повтор возможен, пока копия тела на месте.
pub(crate) async fn forward_buffered(
    method: Method,
    path_and_query: &str,
    headers: HeaderMap,
    body: Bytes,
    grpc: &Grpc,
    ctx: Ctx,
) -> Response<RespBody> {
    if body.len() as u64 > ctx.max_body {
        return text_response(StatusCode::PAYLOAD_TOO_LARGE);
    }
    match content_length(&headers) {
        Err(()) => return text_response(StatusCode::BAD_REQUEST),
        Ok(Some(len)) if len > ctx.max_body => {
            return text_response(StatusCode::PAYLOAD_TOO_LARGE);
        }
        Ok(_) => {}
    }
    let target = if path_and_query.starts_with('/') {
        path_and_query.to_string()
    } else {
        "/".to_string()
    };
    let mut carried = None;
    let mut replay = if body.is_empty() { None } else { Some(body) };
    drive(
        method,
        target,
        headers,
        grpc,
        ctx,
        &mut carried,
        &mut replay,
    )
    .await
}

async fn drive(
    method: Method,
    target: String,
    headers: HeaderMap,
    grpc: &Grpc,
    ctx: Ctx,
    carried: &mut Option<Incoming>,
    replay: &mut Option<Bytes>,
) -> Response<RespBody> {
    if grpc.addrs.is_empty() {
        return text_response(StatusCode::BAD_GATEWAY);
    }
    let mut last = Fail::Error;
    let ask = Ask {
        method: &method,
        headers: &headers,
        target: &target,
    };
    for (index, addr) in grpc.addrs.iter().copied().enumerate() {
        let missed = match try_one(
            grpc,
            addr,
            index,
            grpc.addrs.len(),
            &ctx,
            &ask,
            carried,
            replay,
        )
        .await
        {
            Ok(response) => return response,
            Err(missed) => missed,
        };
        last = missed.fail;
        let more = index + 1 < grpc.addrs.len();
        if !more || !may_retry(&missed, replay, grpc) {
            return text_response(status_of(missed.fail));
        }
        GrpcPool::add(&grpc.pool.retries_total, 1);
    }
    text_response(status_of(last))
}
