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
use std::path::{Path, PathBuf};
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
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::version::{TLS12, TLS13};
use rustls::RootCertStore;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout, Sleep};
use tokio_rustls::TlsConnector;

use crate::http::{text_response, RespBody};
use crate::proxy::{HeaderVal, SetHeader};
use crate::trace::{self, Span, SpanKind, TraceContext};

/// Прокси gRPC одного location. Тело запроса и ответ идут потоком.
#[derive(Clone)]
pub struct Grpc {
    addrs: Vec<SocketAddr>,
    tls: Option<TlsUp>,
    headers: Vec<SetHeader>,
    hide: Vec<String>,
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
}

pub(crate) struct Spec {
    pub addrs: Vec<SocketAddr>,
    pub tls: bool,
    pub trusted: Option<PathBuf>,
    pub tls12: bool,
    pub tls13: bool,
    pub server_name: bool,
    pub name: Option<String>,
    pub headers: Vec<SetHeader>,
    pub hide: Vec<String>,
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
        let path = spec
            .trusted
            .as_ref()
            .ok_or_else(|| "grpcs без grpc_ssl_trusted_certificate".to_string())?;
        let roots = load_roots(path)?;
        let config = client_config(roots, spec.tls12, spec.tls13)?;
        Some(TlsUp {
            config: Arc::new(config),
            server_name: spec.server_name,
            name: spec.name,
        })
    } else {
        None
    };
    Ok(Grpc {
        addrs: spec.addrs,
        tls,
        headers: spec.headers,
        hide: spec.hide,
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
    if grpc.addrs.is_empty() {
        return text_response(StatusCode::BAD_GATEWAY);
    }
    let method = request.method().clone();
    let target = request_target(request.uri());
    let (parts, incoming) = request.into_parts();
    let mut carried = Some(incoming);
    let mut replay = None;
    let mut last = Fail::Error;
    let ask = Ask {
        method: &method,
        headers: &parts.headers,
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
            &mut carried,
            &mut replay,
        )
        .await
        {
            Ok(response) => return response,
            Err(missed) => missed,
        };
        last = missed.fail;
        let more = index + 1 < grpc.addrs.len();
        if !more || !may_retry(&missed, &replay, grpc) {
            return text_response(status_of(missed.fail));
        }
        GrpcPool::add(&grpc.pool.retries_total, 1);
    }
    text_response(status_of(last))
}
