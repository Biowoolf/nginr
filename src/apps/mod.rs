//! FastCGI, SCGI, uwsgi, memcached и туннель CONNECT к уже настроенному прокси.

mod fastcgi;
mod memcached;
mod observe;
mod policy;
mod response;
mod scgi;
mod transport;
mod tunnel;
mod uwsgi;

#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::time::Duration;

use hyper::body::Incoming;
use hyper::{Method, Request, Response, StatusCode};

use crate::http::{text_response, RespBody};
use crate::trace::{self, SpanKind};
use crate::vars::{self, Template};

use self::observe::usize_i64;
use self::policy::build_outgoing;
use self::transport::{
    content_length, may_retry, method_not_allowed, read_body, status_of, try_one, Fail,
};

pub(crate) use self::tunnel::connect;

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
