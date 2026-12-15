//! FastCGI, SCGI, uwsgi, memcached и туннель CONNECT к уже настроенному прокси.

mod fastcgi;
mod memcached;
mod observe;
mod policy;
pub(crate) mod pool;
mod response;
mod scgi;
mod transport;
mod tunnel;
mod uwsgi;

#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use hyper::body::Incoming;
use hyper::{Method, Request, Response, StatusCode};

use crate::http::{text_response, RespBody};
use crate::proxy::Group;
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
    /// `fastcgi_keep_conn on` для этого location (nginx default off).
    keep_conn: bool,
    /// `upstream`-блок, на который смотрит `fastcgi_pass u`. Только он даёт
    /// пул: прямой `fastcgi_pass host:port` в nginx пула не имеет.
    group: Option<Arc<Group>>,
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
    pub keep_conn: bool,
    pub group: Option<Arc<Group>>,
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
        keep_conn: spec.keep_conn,
        group: spec.group,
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

    /// Upstream-блок для пула FastCGI. Пул включается только при
    /// `fastcgi_keep_conn on` и `keepalive N` в этом блоке (N > 0). Прямой
    /// адрес, `fastcgi_keep_conn off` и upstream без `keepalive` дают None:
    /// соединение закрывается после ответа, как в nginx.
    pub(super) fn fastcgi_pool_group(&self, addr: SocketAddr) -> Option<&Arc<Group>> {
        if self.kind != Kind::Fastcgi || !self.keep_conn {
            return None;
        }
        let group = self.group.as_ref()?;
        if group.keepalive == 0 || !self.addrs.contains(&addr) {
            return None;
        }
        Some(group)
    }

    #[cfg(test)]
    pub(crate) fn test_keep_conn(&self) -> bool {
        self.keep_conn
    }

    #[cfg(test)]
    pub(crate) fn test_pool_settings(&self) -> Option<(u32, Duration)> {
        self.group
            .as_ref()
            .map(|group| (group.keepalive, group.keepalive_timeout))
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
