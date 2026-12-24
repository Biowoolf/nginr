//! FastCGI, SCGI, uwsgi, memcached и туннель CONNECT к уже настроенному прокси.

mod cache;
mod fastcgi;
mod memcached;
mod observe;
mod policy;
pub(crate) mod pool;
mod response;
mod scgi;
mod temp;
mod transport;
mod tunnel;
mod uwsgi;

#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use hyper::body::{Body, Incoming};
use hyper::header::{self, HeaderMap};
use hyper::{Method, Request, Response, StatusCode};

use crate::client_body::StoredBody;
use crate::http::{text_response, RespBody};
use crate::proxy::Group;
use crate::trace::{self, SpanKind};
use crate::vars::{self, Template};

use self::observe::usize_i64;
use self::policy::{build_outgoing, build_outgoing_with_length};
use self::transport::{
    body_status, content_length, drain_body, may_retry, method_not_allowed, read_body, status_of,
    try_one, AttemptError, Fail, RetryBudget, StreamPump,
};

pub(crate) use self::tunnel::{connect, open_tunnel, H3Connect};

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

/// Один из четырёх прокси приложения. При `*_request_buffering on` тело
/// читается до соединения; при `off` оно уходит в апстрим по мере прихода.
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
    /// `*_buffering on|off` (nginx default on). `on` reads the whole
    /// FastCGI/SCGI/uWSGI response or memcached VALUE into memory before
    /// replying (the historical nginr behaviour); `off` forwards body chunks
    /// to the client as soon as the protocol header is complete, with
    /// bounded backpressure.
    buffering: bool,
    /// `*_request_buffering on|off` (nginx default on). `on` reads the whole
    /// client body before connecting. `off` sends the protocol prelude and
    /// then streams the body as it arrives.
    request_buffering: bool,
    /// `*_ignore_headers` bit mask (`IGNORE_*`). Empty default processes
    /// every listed upstream field for cacheability.
    ignore_headers: u32,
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
    /// Метка `$proxy_host` для ключа кэша: адрес `host:port`, имя upstream,
    /// `host:port` прямого имени или `unix:/path`.
    host_label: String,
    cache: Option<Arc<crate::proxy::CacheZone>>,
    cache_key: Template,
    cache_valid: Vec<crate::proxy::CacheTime>,
    cache_methods: Vec<Method>,
    /// `*_cache_lock on|off` семейства FastCGI/SCGI/uWSGI (nginx default off).
    cache_lock: bool,
    /// `*_cache_lock_timeout` (nginx default 5s).
    cache_lock_timeout: Duration,
    /// `*_cache_lock_age` (nginx default 5s).
    cache_lock_age: Duration,
    /// `*_cache_use_stale` terms for FastCGI, SCGI and uWSGI (nginx default: empty set).
    cache_stale_error: bool,
    cache_stale_timeout: bool,
    cache_stale_invalid_header: bool,
    /// `updating`: вместе с `*_cache_background_update on` отдаёт stale сразу.
    cache_stale_updating: bool,
    cache_stale_http_500: bool,
    cache_stale_http_502: bool,
    cache_stale_http_503: bool,
    cache_stale_http_504: bool,
    cache_stale_http_403: bool,
    cache_stale_http_404: bool,
    cache_stale_http_429: bool,
    /// `*_cache_bypass`: запрос не читает ответ из кэша, но ответ
    /// всё равно может быть сохранён, если не сработал `*_no_cache`.
    cache_bypass: Vec<Template>,
    /// `*_no_cache`: ответ с таким запросом не сохраняется в кэш.
    cache_no_cache: Vec<Template>,
    /// `*_cache_min_uses` (по умолчанию 1).
    cache_min_uses: u64,
    /// `*_cache_revalidate on|off` (nginx default off).
    cache_revalidate: bool,
    /// `*_cache_background_update on|off` (nginx default off).
    cache_background_update: bool,
    /// Effective `*_buffer_size` header accumulation cap. Unset keeps 64 KiB.
    header_buffer_size: usize,
    /// Effective buffered body cap: `*_buffers number * size`, or 8 MiB unset.
    reply_buffer_size: usize,
    /// Effective `*_busy_buffers_size`. With `*_buffering on`, body send
    /// starts once received body bytes reach this size.
    busy_buffers_size: usize,
    /// `*_max_temp_file_size`; 0 disables response temp files.
    max_temp_file_size: u64,
    /// `*_temp_file_write_size`.
    temp_file_write_size: usize,
    /// `*_temp_path` base directory for response spill files.
    temp_path: PathBuf,
    /// `*_temp_path` directory levels.
    temp_levels: Vec<usize>,
    /// `*_socket_rcvbuf`; 0 leaves the OS receive buffer.
    socket_rcvbuf: usize,
    /// `*_socket_sndbuf`; 0 leaves the OS send buffer.
    socket_sndbuf: usize,
    /// `*_send_lowat`; 0 disables. Linux, Solaris and Windows ignore a
    /// non-zero value at runtime, matching nginx.
    send_lowat: usize,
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
    pub request_buffering: bool,
    pub ignore_headers: u32,
    pub modifier1: u8,
    pub modifier2: u8,
    pub gzip_flag: u32,
    pub bind: Option<crate::proxy::ProxyBind>,
    pub socket_keepalive: bool,
    pub next_invalid_response: bool,
    pub next_not_found: bool,
    pub group: Option<Arc<Group>>,
    pub host_label: String,
    pub cache: Option<Arc<crate::proxy::CacheZone>>,
    pub cache_key: Template,
    pub cache_valid: Vec<crate::proxy::CacheTime>,
    pub cache_methods: Vec<Method>,
    pub cache_lock: bool,
    pub cache_lock_timeout: Duration,
    pub cache_lock_age: Duration,
    pub cache_stale_error: bool,
    pub cache_stale_timeout: bool,
    pub cache_stale_invalid_header: bool,
    pub cache_stale_updating: bool,
    pub cache_stale_http_500: bool,
    pub cache_stale_http_502: bool,
    pub cache_stale_http_503: bool,
    pub cache_stale_http_504: bool,
    pub cache_stale_http_403: bool,
    pub cache_stale_http_404: bool,
    pub cache_stale_http_429: bool,
    pub cache_bypass: Vec<Template>,
    pub cache_no_cache: Vec<Template>,
    pub cache_min_uses: u64,
    pub cache_revalidate: bool,
    pub cache_background_update: bool,
    pub header_buffer_size: usize,
    pub reply_buffer_size: usize,
    pub busy_buffers_size: usize,
    pub max_temp_file_size: u64,
    pub temp_file_write_size: usize,
    pub temp_path: PathBuf,
    pub temp_levels: Vec<usize>,
    pub socket_rcvbuf: usize,
    pub socket_sndbuf: usize,
    pub send_lowat: usize,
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
        request_buffering: spec.request_buffering,
        ignore_headers: spec.ignore_headers,
        modifier1: spec.modifier1,
        modifier2: spec.modifier2,
        gzip_flag: spec.gzip_flag,
        bind: spec.bind,
        socket_keepalive: spec.socket_keepalive,
        next_invalid_response: spec.next_invalid_response,
        next_not_found: spec.next_not_found,
        group: spec.group,
        host_label: spec.host_label,
        cache: spec.cache,
        cache_key: spec.cache_key,
        cache_valid: spec.cache_valid,
        cache_methods: spec.cache_methods,
        cache_lock: spec.cache_lock,
        cache_lock_timeout: spec.cache_lock_timeout,
        cache_lock_age: spec.cache_lock_age,
        cache_stale_error: spec.cache_stale_error,
        cache_stale_timeout: spec.cache_stale_timeout,
        cache_stale_invalid_header: spec.cache_stale_invalid_header,
        cache_stale_updating: spec.cache_stale_updating,
        cache_stale_http_500: spec.cache_stale_http_500,
        cache_stale_http_502: spec.cache_stale_http_502,
        cache_stale_http_503: spec.cache_stale_http_503,
        cache_stale_http_504: spec.cache_stale_http_504,
        cache_stale_http_403: spec.cache_stale_http_403,
        cache_stale_http_404: spec.cache_stale_http_404,
        cache_stale_http_429: spec.cache_stale_http_429,
        cache_bypass: spec.cache_bypass,
        cache_no_cache: spec.cache_no_cache,
        cache_min_uses: spec.cache_min_uses,
        cache_revalidate: spec.cache_revalidate,
        cache_background_update: spec.cache_background_update,
        header_buffer_size: spec.header_buffer_size,
        reply_buffer_size: spec.reply_buffer_size,
        busy_buffers_size: spec.busy_buffers_size,
        max_temp_file_size: spec.max_temp_file_size,
        temp_file_write_size: spec.temp_file_write_size,
        temp_path: spec.temp_path,
        temp_levels: spec.temp_levels,
        socket_rcvbuf: spec.socket_rcvbuf,
        socket_sndbuf: spec.socket_sndbuf,
        send_lowat: spec.send_lowat,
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

    #[cfg(test)]
    pub(crate) fn test_buffer_caps(&self) -> (usize, usize, usize) {
        (
            self.header_buffer_size,
            self.reply_buffer_size,
            self.busy_buffers_size,
        )
    }

    #[cfg(test)]
    pub(crate) fn test_temp_caps(&self) -> (u64, usize, PathBuf, Vec<usize>) {
        (
            self.max_temp_file_size,
            self.temp_file_write_size,
            self.temp_path.clone(),
            self.temp_levels.clone(),
        )
    }

    #[cfg(test)]
    pub(crate) fn test_socket_opts(&self) -> (usize, usize, usize) {
        (self.socket_rcvbuf, self.socket_sndbuf, self.send_lowat)
    }

    pub(crate) fn socket_opts(&self) -> transport::SocketOpts {
        transport::SocketOpts {
            rcvbuf: self.socket_rcvbuf,
            sndbuf: self.socket_sndbuf,
            send_lowat: self.send_lowat,
        }
    }

    pub(crate) fn spill_cfg(&self) -> temp::SpillCfg {
        temp::SpillCfg {
            memory: self.reply_buffer_size,
            max_temp: self.max_temp_file_size,
            write_size: self.temp_file_write_size,
            path: self.temp_path.clone(),
            levels: self.temp_levels.clone(),
            busy: self.busy_buffers_size,
        }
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
    let declared = match content_length(request.headers()) {
        Err(()) => return text_response(StatusCode::BAD_REQUEST),
        Ok(Some(len)) if len > max_body => return text_response(StatusCode::PAYLOAD_TOO_LARGE),
        Ok(len) => len,
    };
    // nginx's memcached handler accepts GET and HEAD only
    // (`r->method & (NGX_HTTP_GET|NGX_HTTP_HEAD)`); it still sends `get`.
    if app.kind == Kind::Memcached
        && request.method() != Method::GET
        && request.method() != Method::HEAD
    {
        return method_not_allowed();
    }
    let method = request.method().clone();
    let head_only = method == Method::HEAD;
    let (parts, incoming) = request.into_parts();
    // `fastcgi_pass_request_body off`: тело не прикладывается к запросу
    // приложения, но обязательно дочитывается с проверкой лимита: иначе
    // chunked-тело сверх `client_max_body_size` не дало бы 413. Объявленный
    // Content-Length проверен выше по заголовку, такое тело (как в nginx) не
    // ждём: его можно не отправлять и получить ответ.
    if app.kind != Kind::Memcached && !app.pass_request_body {
        if !parts.headers.contains_key(hyper::header::CONTENT_LENGTH) {
            if let Err(fail) = drain_body(incoming, max_body, app.send_timeout).await {
                return text_response(body_status(fail));
            }
        } else {
            drop(incoming);
        }
        return forward_ready(
            app,
            req,
            method,
            head_only,
            parts.headers,
            StoredBody::Memory(Bytes::new()),
            false,
            None,
            None,
        )
        .await;
    }
    let has_payload = match declared {
        Some(0) => false,
        Some(_) => true,
        None => !incoming.is_end_stream(),
    };
    if !app.request_buffering && app.kind != Kind::Memcached && has_payload {
        if matches!(app.kind, Kind::Scgi | Kind::Uwsgi) && declared.is_none() {
            // SCGI and uWSGI put the body length in the protocol header, so an
            // unknown chunked length is buffered first and then sent. FastCGI
            // STDIN is framed and can stream without CONTENT_LENGTH.
            let body = match read_body(incoming, max_body, app.send_timeout, client_body).await {
                Ok(body) => body,
                Err(fail) => return text_response(body_status(fail)),
            };
            return forward_ready(
                app,
                req,
                method,
                head_only,
                parts.headers,
                body,
                false,
                None,
                None,
            )
            .await;
        }
        return forward_ready(
            app,
            req,
            method,
            head_only,
            parts.headers,
            StoredBody::Memory(Bytes::new()),
            false,
            None,
            Some(StreamBody {
                incoming,
                declared,
                max_body,
            }),
        )
        .await;
    }
    let body = match read_body(incoming, max_body, app.send_timeout, client_body).await {
        Ok(body) => body,
        Err(fail) => return text_response(body_status(fail)),
    };
    forward_ready(
        app,
        req,
        method,
        head_only,
        parts.headers,
        body,
        false,
        None,
        None,
    )
    .await
}

/// HTTP/3 уже собрал тело. `*_request_buffering off` здесь не стримит.
pub(crate) async fn forward_buffered(
    method: Method,
    headers: HeaderMap,
    body: Bytes,
    app: &App,
    req: &mut vars::Req<'_>,
    max_body: u64,
) -> Response<RespBody> {
    if body.len() as u64 > max_body {
        return text_response(StatusCode::PAYLOAD_TOO_LARGE);
    }
    match content_length(&headers) {
        Err(()) => return text_response(StatusCode::BAD_REQUEST),
        Ok(Some(len)) if len > max_body => return text_response(StatusCode::PAYLOAD_TOO_LARGE),
        Ok(_) => {}
    }
    if app.kind == Kind::Memcached && method != Method::GET && method != Method::HEAD {
        return method_not_allowed();
    }
    let head_only = method == Method::HEAD;
    let body = if app.kind != Kind::Memcached && !app.pass_request_body {
        Bytes::new()
    } else {
        body
    };
    forward_ready(
        app,
        req,
        method,
        head_only,
        headers,
        StoredBody::Memory(body),
        false,
        None,
        None,
    )
    .await
}

struct StreamBody {
    incoming: Incoming,
    declared: Option<u64>,
    max_body: u64,
}

#[allow(clippy::too_many_arguments)]
async fn forward_ready(
    app: &App,
    req: &mut vars::Req<'_>,
    method: Method,
    head_only: bool,
    headers: HeaderMap,
    body: StoredBody,
    cache_refresh: bool,
    refresh_key: Option<String>,
    stream: Option<StreamBody>,
) -> Response<RespBody> {
    let cache_on = cache::cache_applicable(app, &method);
    let cache_key = if cache_refresh {
        refresh_key.filter(|_| cache_on)
    } else if cache_on {
        cache::expand_key(app, req)
    } else {
        None
    };
    let cache_bypass =
        !cache_refresh && cache_key.is_some() && cache::predicate(app, &app.cache_bypass, req);
    let cache_no_cache =
        !cache_refresh && cache_key.is_some() && cache::predicate(app, &app.cache_no_cache, req);
    let fill_status = if cache_bypass {
        crate::proxy::CacheStatus::Bypass
    } else {
        crate::proxy::CacheStatus::Miss
    };
    // Bypass сохраняет ответ без порога min_uses; обычный запрос должен
    // набрать `*_cache_min_uses`. `*_no_cache` запрещает запись.
    let mut cache_save = cache_bypass;
    let mut cache_fill: Option<crate::proxy::CacheFillLock> = None;
    let mut stale_hit: Option<crate::proxy::CachedHit> = None;
    if let Some(key) = cache_key.as_deref() {
        if cache_bypass {
            // Bypass не читает кэш, не берёт lock и не отдаёт stale.
            cache_save = !cache_no_cache;
        } else if cache_refresh {
            // Фоновое обновление не проходит min_uses и не берёт lock:
            // оно уже владеет слотом ключа. Свежая запись — HIT, исчезнувшая
            // заполняется как холодный промах, просроченная обновляется.
            cache_save = true;
            if let Some(hit) = cache::lookup(app, key, &method, &headers).await {
                if hit.fresh {
                    req.bind(
                        "upstream_cache_status",
                        crate::proxy::CacheStatus::Hit.as_str().to_string(),
                    );
                    return cache::fresh_response(hit, &method);
                }
                stale_hit = Some(hit);
            }
        } else {
            let uses = cache::note_use(app, key);
            if let Some(hit) = cache::lookup(app, key, &method, &headers).await {
                if hit.fresh {
                    req.bind(
                        "upstream_cache_status",
                        crate::proxy::CacheStatus::Hit.as_str().to_string(),
                    );
                    return cache::fresh_response(hit, &method);
                }
                // Просроченная запись: держим тело, пока идём на backend.
                // Это не cold miss, поэтому `*_cache_lock` не берём.
                // Обновление уже существующей записи не набирает min_uses снова.
                // `updating` без background_update сразу stale не отдаёт.
                stale_hit = Some(hit);
                cache_save = true;
            } else {
                cache_save = uses >= app.cache_min_uses;
                if app.cache_lock && cache_save {
                    let (hit, guard, save) = cache::acquire_fill_lock(app, key, &method).await;
                    if let Some(hit) = hit {
                        req.bind(
                            "upstream_cache_status",
                            crate::proxy::CacheStatus::Hit.as_str().to_string(),
                        );
                        return hit;
                    }
                    cache_fill = guard;
                    cache_save = save;
                }
            }
            if cache_no_cache {
                cache_save = false;
            }
        }
    }
    // `*_cache_use_stale updating` + background update: отдаём старую
    // запись сразу и запускаем не больше одной фоновой задачи на ключ.
    // Одного `background_update on` мало: без `updating` просроченная
    // запись идёт обычным путём в upstream.
    if !cache_refresh && stale_hit.is_some() && app.cache_stale_updating {
        if let Some(key) = cache_key.as_deref() {
            let refreshing = app
                .cache
                .as_ref()
                .is_some_and(|zone| zone.is_refreshing(key));
            if refreshing {
                let hit = stale_hit.take().expect("checked above");
                return cache::updating_response(req, hit, &method);
            }
            if app.cache_background_update && method == Method::GET {
                spawn_cache_refresh(app, req, &headers, key);
                let hit = stale_hit.take().expect("checked above");
                return cache::updating_response(req, hit, &method);
            }
        }
    }
    // Применимый кэш приложения снимает клиентские условные заголовки и Range.
    // Revalidate подставляет валидаторы просроченной записи; bypass их не шлёт.
    let cache_headers = cache_on.then(|| {
        cache::cache_request_headers(
            &headers,
            app.cache_revalidate,
            cache_bypass,
            stale_hit.as_ref(),
        )
    });
    let revalidate_used = cache_headers.as_ref().is_some_and(cache::revalidate_used);
    let outgoing_headers = cache_headers.as_ref().unwrap_or(&headers);
    let outgoing = match if stream.is_some() {
        build_outgoing_with_length(
            app,
            req,
            &body,
            outgoing_headers,
            stream.as_ref().and_then(|item| item.declared),
        )
    } else {
        build_outgoing(app, req, &body, outgoing_headers)
    } {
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
                        .saturating_add(usize::try_from(outgoing.body_len()).unwrap_or(usize::MAX))
                        .saturating_add(outgoing.epilogue.len()),
                ),
            );
        }
        span.record_error("no_upstream");
        span.finish();
        if let Some(response) =
            cache::maybe_stale(req, &mut stale_hit, &method, app.cache_stale_error)
        {
            drop(cache_fill);
            return response;
        }
        let mut response = text_response(StatusCode::BAD_GATEWAY);
        if cache_key.is_some() {
            cache::mark_status(&mut response, fill_status);
            req.bind("upstream_cache_status", fill_status.as_str().to_string());
        }
        return response;
    }
    let mut last = Fail::Error;
    let mut budget = RetryBudget::new(app);
    let mut started = false;
    let mut stream = stream;
    let mut body_started = false;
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
        let pump = stream.as_mut().map(|item| StreamPump {
            incoming: &mut item.incoming,
            max_body: item.max_body,
            started: &mut body_started,
            timeout: app.send_timeout,
        });
        let missed = match try_one(
            app,
            addr,
            &outgoing,
            index,
            addrs.len(),
            &mut budget,
            head_only,
            pump,
        )
        .await
        {
            Ok(response) => {
                if let Some(guard) = health.as_mut() {
                    guard.ok();
                }
                if cache::stale_http_allowed(app, response.status().as_u16()) {
                    if let Some(stale) = cache::maybe_stale(req, &mut stale_hit, &method, true) {
                        cache::skip_busy_store(&response);
                        drop(cache_fill);
                        return stale;
                    }
                }
                if response.status() == StatusCode::NOT_MODIFIED && revalidate_used {
                    if let (Some(key), Some(hit)) = (cache_key.as_deref(), stale_hit.take()) {
                        req.bind(
                            "upstream_cache_status",
                            crate::proxy::CacheStatus::Revalidated.as_str().to_string(),
                        );
                        cache::skip_busy_store(&response);
                        let response = cache::revalidated_response(
                            app,
                            key,
                            &method,
                            hit,
                            response.headers(),
                            cache_save,
                            &headers,
                        )
                        .await;
                        drop(cache_fill);
                        return response;
                    }
                }
                let response = finish_cache(
                    app,
                    req,
                    cache_key.as_deref(),
                    &method,
                    &headers,
                    response,
                    cache_save,
                    fill_status,
                )
                .await;
                drop(cache_fill);
                return response;
            }
            Err(AttemptError::Client(fail)) => {
                drop(cache_fill);
                return text_response(body_status(fail));
            }
            Err(AttemptError::Miss(missed)) => {
                if let Some(guard) = health.as_mut() {
                    guard.fail();
                }
                missed
            }
        };
        last = missed.fail;
        let more = index + 1 < addrs.len();
        // After any request-body byte has gone upstream the client body is
        // consumed and nginx cannot pass the request to the next server.
        if body_started || !more || !may_retry(&missed, app) {
            if let Some(response) = cache::maybe_stale(
                req,
                &mut stale_hit,
                &method,
                cache::stale_fail_allowed(app, missed.fail),
            ) {
                drop(cache_fill);
                return response;
            }
            let mut response = text_response(status_of(missed.fail));
            if cache_key.is_some() {
                cache::mark_status(&mut response, fill_status);
                req.bind("upstream_cache_status", fill_status.as_str().to_string());
            }
            drop(cache_fill);
            return response;
        }
    }
    if let Some(response) = cache::maybe_stale(
        req,
        &mut stale_hit,
        &method,
        cache::stale_fail_allowed(app, last),
    ) {
        drop(cache_fill);
        return response;
    }
    let mut response = text_response(status_of(last));
    if cache_key.is_some() {
        cache::mark_status(&mut response, fill_status);
        req.bind("upstream_cache_status", fill_status.as_str().to_string());
    }
    drop(cache_fill);
    response
}

#[allow(clippy::too_many_arguments)]
async fn finish_cache(
    app: &App,
    req: &mut vars::Req<'_>,
    cache_key: Option<&str>,
    method: &Method,
    request: &HeaderMap,
    response: Response<RespBody>,
    save: bool,
    status: crate::proxy::CacheStatus,
) -> Response<RespBody> {
    let Some(key) = cache_key else {
        cache::skip_busy_store(&response);
        return response;
    };
    req.bind("upstream_cache_status", status.as_str().to_string());
    cache::store_buffered(app, key, method, response, save, status, request).await
}

/// Отвязанное фоновое обновление просроченной записи. Задача не зависит от
/// клиентского future: обрыв клиента её не отменяет. Слот берётся из общей
/// таблицы зоны; если ключ занят или лимит исчерпан, задача не создаётся.
fn spawn_cache_refresh(app: &App, req: &vars::Req<'_>, headers: &HeaderMap, key: &str) {
    let Some(zone) = app.cache.as_ref() else {
        return;
    };
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let Some(guard) = crate::proxy::acquire_cache_refresh(zone, key) else {
        return;
    };
    let app = app.clone();
    let snapshot: vars::DetachedReq = req.detach();
    let mut headers = headers.clone();
    // Фоновый запрос — внутренний безусловный GET; revalidate сам добавит
    // валидаторы кэшированной записи.
    for name in [
        header::IF_MODIFIED_SINCE,
        header::IF_NONE_MATCH,
        header::IF_MATCH,
        header::IF_UNMODIFIED_SINCE,
        header::IF_RANGE,
        header::RANGE,
    ] {
        headers.remove(name);
    }
    let key = key.to_string();
    let trace_context = trace::current();
    runtime.spawn(async move {
        let _guard = guard;
        let mut snapshot = snapshot;
        snapshot.prepare_unconditional_get(headers.clone());
        let proxy = snapshot.proxy();
        let mut req = snapshot.as_req();
        let refresh = forward_ready(
            &app,
            &mut req,
            Method::GET,
            false,
            headers,
            StoredBody::Memory(Bytes::new()),
            true,
            Some(key),
            None,
        );
        // Фоновая задача не наследует task-local PROXY protocol клиентского
        // соединения, а `$proxy_protocol_*` могут входить в параметры апстрима.
        let refresh = async move {
            match proxy {
                Some(info) => crate::server::proxy_protocol::scope(info, refresh).await,
                None => refresh.await,
            }
        };
        let response = match trace_context {
            Some(context) => trace::in_context(context, refresh).await,
            None => refresh.await,
        };
        // store_buffered уже собрал тело; ошибки фона оставляют старую запись.
        drop(response);
    });
}
