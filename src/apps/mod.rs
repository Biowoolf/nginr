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
use std::path::PathBuf;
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
    body_status, content_length, drain_body, may_retry, method_not_allowed, read_body, status_of,
    try_one, Fail, RetryBudget,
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
    /// Третий аргумент `fastcgi_param ... if_not_empty`: не отправлять
    /// параметр, если раскрытое значение пусто (nginx `skip_empty`).
    pub if_not_empty: bool,
}

/// Куда подключается приложение: TCP-адрес или Unix domain socket.
/// Unix-вариант существует на всех платформах, чтобы конфигурация с
/// `fastcgi_pass unix:/path` проходила `--test` и на Windows; соединение
/// там возвращает ошибку (клиент получает 502), как и любая недоступная цель.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Endpoint {
    Tcp(SocketAddr),
    Unix(PathBuf),
}

/// Один из четырёх прокси приложения. Тело запроса читается до соединения.
#[derive(Clone)]
pub struct App {
    kind: Kind,
    addrs: Vec<Endpoint>,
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
    /// `fastcgi_next_upstream invalid_header` (nginx bitmask
    /// `NGX_HTTP_UPSTREAM_FT_INVALID_HEADER`). FastCGI/SCGI/uWSGI only;
    /// memcached uses `invalid_response` instead.
    next_invalid_header: bool,
    /// `fastcgi_intercept_errors on` (nginx default off).
    intercept_errors: bool,
    /// `fastcgi_next_upstream_timeout`; zero disables the limit.
    next_upstream_timeout: Duration,
    /// `fastcgi_next_upstream_tries`; zero means no limit.
    next_upstream_tries: u32,
    /// `fastcgi_pass_request_headers on` (nginx default on).
    pass_request_headers: bool,
    /// `fastcgi_pass_request_body on` (nginx default on).
    pass_request_body: bool,
    /// `fastcgi_keep_conn on` для этого location (nginx default off).
    keep_conn: bool,
    /// `fastcgi_buffering on|off` (nginx default on). `on` reads the whole
    /// FastCGI response into memory before replying (the historical nginr
    /// behaviour); `off` forwards `FCGI_STDOUT` chunks to the client as soon
    /// as the CGI header block is complete, with bounded backpressure.
    buffering: bool,
    /// `uwsgi_modifier1` / `uwsgi_modifier2` (nginx defaults 0). They only
    /// affect the uWSGI protocol packet; the other protocols ignore them.
    modifier1: u8,
    modifier2: u8,
    /// `memcached_gzip_flag`: bit tested in the VALUE flags (0 = disabled).
    gzip_flag: u32,
    /// `memcached_bind`: static local address/port for outgoing TCP connects.
    bind: Option<crate::proxy::ProxyBind>,
    /// `memcached_socket_keepalive`: SO_KEEPALIVE on outgoing sockets.
    socket_keepalive: bool,
    /// `memcached_next_upstream invalid_response`.
    next_invalid_response: bool,
    /// `memcached_next_upstream not_found`.
    next_not_found: bool,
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
    pub addrs: Vec<Endpoint>,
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
    pub next_invalid_header: bool,
    pub intercept_errors: bool,
    pub next_upstream_timeout: Duration,
    pub next_upstream_tries: u32,
    pub pass_request_headers: bool,
    pub pass_request_body: bool,
    pub keep_conn: bool,
    pub buffering: bool,
    pub modifier1: u8,
    pub modifier2: u8,
    pub gzip_flag: u32,
    pub bind: Option<crate::proxy::ProxyBind>,
    pub socket_keepalive: bool,
    pub next_invalid_response: bool,
    pub next_not_found: bool,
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
        next_invalid_header: spec.next_invalid_header,
        intercept_errors: spec.intercept_errors,
        next_upstream_timeout: spec.next_upstream_timeout,
        next_upstream_tries: spec.next_upstream_tries,
        pass_request_headers: spec.pass_request_headers,
        pass_request_body: spec.pass_request_body,
        keep_conn: spec.keep_conn,
        buffering: spec.buffering,
        modifier1: spec.modifier1,
        modifier2: spec.modifier2,
        gzip_flag: spec.gzip_flag,
        bind: spec.bind,
        socket_keepalive: spec.socket_keepalive,
        next_invalid_response: spec.next_invalid_response,
        next_not_found: spec.next_not_found,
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
    /// соединение закрывается после ответа, как в nginx. Peer'ы upstream-блока
    /// бывают и Unix-сокетами (`server unix:/path;`) — они входят в тот же
    /// пул группы, ключ пула различает TCP-адрес и путь сокета.
    /// Протоколы SCGI и uWSGI не определяют семантику постоянных соединений
    /// (nginx docs, ngx_http_upstream_module), поэтому их ответы завершаются
    /// EOF и соединение всегда закрывается: даже upstream `keepalive N` для
    /// них пул не включает.
    pub(super) fn fastcgi_pool_group(&self, addr: &Endpoint) -> Option<&Arc<Group>> {
        if self.kind != Kind::Fastcgi || !self.keep_conn {
            return None;
        }
        let group = self.group.as_ref()?;
        if group.keepalive == 0 {
            return None;
        }
        let in_group = match addr {
            Endpoint::Tcp(addr) => group.has_addr(*addr),
            Endpoint::Unix(path) => group.has_unix(path),
        };
        if !in_group {
            return None;
        }
        Some(group)
    }

    #[cfg(test)]
    pub(crate) fn test_keep_conn(&self) -> bool {
        self.keep_conn
    }

    #[cfg(test)]
    pub(crate) fn test_buffering(&self) -> bool {
        self.buffering
    }

    /// `fastcgi_intercept_errors` / `scgi_intercept_errors` /
    /// `uwsgi_intercept_errors` (all default off). Memcached has no switch
    /// because nginx hardcodes `intercept_errors = 1` and `intercept_404 = 1`
    /// for the module, so error_page interception is always enabled.
    pub(crate) fn intercept_errors(&self) -> bool {
        self.kind == Kind::Memcached || self.intercept_errors
    }

    #[cfg(test)]
    pub(crate) fn test_fastcgi_policy(&self) -> (bool, Duration, u32, bool, bool) {
        (
            self.intercept_errors,
            self.next_upstream_timeout,
            self.next_upstream_tries,
            self.pass_request_headers,
            self.pass_request_body,
        )
    }

    /// `(error, timeout, non_idempotent, invalid_header)` bits of
    /// `*_next_upstream`.
    #[cfg(test)]
    pub(crate) fn test_next_upstream(&self) -> (bool, bool, bool, bool) {
        (
            self.next_error,
            self.next_timeout,
            self.next_non_idempotent,
            self.next_invalid_header,
        )
    }

    #[cfg(test)]
    pub(crate) fn test_group_endpoints(&self) -> Vec<Endpoint> {
        self.group
            .as_ref()
            .map(|group| group.live_endpoints())
            .unwrap_or_default()
    }

    #[cfg(test)]
    pub(crate) fn test_pool_settings(&self) -> Option<(u32, Duration)> {
        self.group
            .as_ref()
            .map(|group| (group.keepalive, group.keepalive_timeout))
    }

    #[cfg(test)]
    pub(crate) fn test_pool_policy(&self) -> Option<(u32, Duration, Duration, u32)> {
        self.group.as_ref().map(|group| {
            (
                group.keepalive,
                group.keepalive_timeout,
                group.keepalive_time,
                group.keepalive_requests,
            )
        })
    }

    #[cfg(test)]
    pub(crate) fn test_endpoints(&self) -> &[Endpoint] {
        &self.addrs
    }

    #[cfg(test)]
    pub(crate) fn test_modifiers(&self) -> (u8, u8) {
        (self.modifier1, self.modifier2)
    }

    #[cfg(test)]
    pub(crate) fn test_memcached_settings(
        &self,
    ) -> (
        u32,
        Option<crate::proxy::ProxyBind>,
        bool,
        bool,
        bool,
        bool,
        bool,
    ) {
        (
            self.gzip_flag,
            self.bind,
            self.socket_keepalive,
            self.next_invalid_response,
            self.next_not_found,
            self.next_error,
            self.next_timeout,
        )
    }
}

pub(crate) async fn forward(
    request: Request<Incoming>,
    app: &App,
    req: &mut vars::Req<'_>,
    max_body: u64,
    client_body: &crate::config::ClientBody,
) -> Response<RespBody> {
    match content_length(request.headers()) {
        Err(()) => return text_response(StatusCode::BAD_REQUEST),
        Ok(Some(len)) if len > max_body => return text_response(StatusCode::PAYLOAD_TOO_LARGE),
        Ok(_) => {}
    }
    // nginx's memcached handler accepts GET and HEAD only
    // (`r->method & (NGX_HTTP_GET|NGX_HTTP_HEAD)`); it still sends `get`.
    if app.kind == Kind::Memcached
        && request.method() != Method::GET
        && request.method() != Method::HEAD
    {
        return method_not_allowed();
    }
    let head_only = request.method() == Method::HEAD;
    let (parts, incoming) = request.into_parts();
    // `fastcgi_pass_request_body off`: тело не прикладывается к запросу
    // приложения, но обязательно дочитывается с проверкой лимита: иначе
    // chunked-тело сверх `client_max_body_size` не дало бы 413. Объявленный
    // Content-Length проверен выше по заголовку, такое тело (как в nginx) не
    // ждём: его можно не отправлять и получить ответ.
    let body = if app.kind != Kind::Memcached && !app.pass_request_body {
        if !parts.headers.contains_key(hyper::header::CONTENT_LENGTH) {
            if let Err(fail) = drain_body(incoming, max_body, app.send_timeout).await {
                return text_response(body_status(fail));
            }
        } else {
            drop(incoming);
        }
        bytes::Bytes::new()
    } else {
        match read_body(incoming, max_body, app.send_timeout, client_body).await {
            Ok(body) => body,
            Err(fail) => return text_response(body_status(fail)),
        }
    };
    let outgoing = match build_outgoing(app, req, &body, &parts.headers) {
        Ok(outgoing) => outgoing,
        Err(()) => return text_response(StatusCode::BAD_REQUEST),
    };
    // An upstream block can contain `server ... resolve` slots. Refresh them
    // through the async DNS core before building this request's endpoint list;
    // static peers and non-group targets keep their configuration-time list.
    let addrs: Vec<Endpoint> = match &app.group {
        Some(group) => {
            if group.has_dynamic() {
                if let Err(error) = group.refresh_dynamic().await {
                    return text_response(crate::proxy::resolve_error_status(&error));
                }
            }
            group.live_endpoints()
        }
        None => app.addrs.clone(),
    };
    if addrs.is_empty() {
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
    let mut budget = RetryBudget::new(app);
    let mut started = false;
    // Пассивная проверка max_fails/fail_timeout общая с HTTP-группой и
    // применяется к FastCGI-upstream (SCGI/uWSGI не имеют keepalive-семантики
    // и здесь остаются в прежнем порядке адресов).
    let health_group = (app.kind == Kind::Fastcgi)
        .then_some(app.group.as_ref())
        .flatten();
    for (index, addr) in addrs.iter().enumerate() {
        // The first attempt is always made; both limits only gate retries,
        // exactly like nginx's next_upstream checks.
        if started && !budget.retry_allowed() {
            break;
        }
        let mut health = match (health_group, addr) {
            (Some(group), Endpoint::Tcp(addr)) => match group.begin_peer_addr(*addr) {
                Ok(guard) => guard,
                Err(()) => continue,
            },
            _ => None,
        };
        budget.record();
        started = true;
        let missed = match try_one(
            app,
            addr,
            &outgoing,
            index,
            addrs.len(),
            &mut budget,
            head_only,
        )
        .await
        {
            Ok(response) => {
                if let Some(guard) = health.as_mut() {
                    guard.ok();
                }
                return response;
            }
            Err(missed) => {
                if let Some(guard) = health.as_mut() {
                    guard.fail();
                }
                missed
            }
        };
        last = missed.fail;
        let more = index + 1 < addrs.len();
        if !more || !may_retry(&missed, app) {
            return text_response(status_of(missed.fail));
        }
    }
    text_response(status_of(last))
}
