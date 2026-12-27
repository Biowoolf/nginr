use super::*;

/// Static local endpoint for outgoing upstream connections (`proxy_bind`).
/// `port == 0` asks the operating system for an ephemeral port — the same as
/// omitting `:port` in the directive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProxyBind {
    pub ip: IpAddr,
    pub port: u16,
}

impl ProxyBind {
    /// Parse a literal `address[:port]` with the same rules as a static
    /// `proxy_bind`: IPv4, bracketed IPv6, optional port `0..=65535`.
    /// Hostnames and unbracketed IPv6 are rejected.
    pub fn parse_literal(text: &str) -> Result<Self, ()> {
        if text.is_empty() || text.contains('$') {
            return Err(());
        }
        if let Some(rest) = text.strip_prefix('[') {
            let Some(end) = rest.find(']') else {
                return Err(());
            };
            let (address, after) = (&rest[..end], &rest[end + 1..]);
            let ip: std::net::Ipv6Addr = address.parse().map_err(|_| ())?;
            let port = if after.is_empty() {
                0
            } else if let Some(port) = after.strip_prefix(':') {
                parse_literal_bind_port(port)?
            } else {
                return Err(());
            };
            return Ok(Self {
                ip: IpAddr::V6(ip),
                port,
            });
        }
        if let Some((address, port)) = text.rsplit_once(':') {
            if address.is_empty() || address.contains(':') {
                return Err(());
            }
            let ip: std::net::Ipv4Addr = address.parse().map_err(|_| ())?;
            return Ok(Self {
                ip: IpAddr::V4(ip),
                port: parse_literal_bind_port(port)?,
            });
        }
        let ip: std::net::Ipv4Addr = text.parse().map_err(|_| ())?;
        Ok(Self {
            ip: IpAddr::V4(ip),
            port: 0,
        })
    }
}

fn parse_literal_bind_port(text: &str) -> Result<u16, ()> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(());
    }
    text.parse::<u16>().map_err(|_| ())
}

/// Configured `proxy_bind`: a parsed literal, or a template expanded on each
/// new upstream connection attempt and then parsed with [`ProxyBind::parse_literal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyBindSpec {
    Literal(ProxyBind),
    Variable(Template),
}

impl ProxyBindSpec {
    pub fn literal(&self) -> Option<ProxyBind> {
        match self {
            Self::Literal(bind) => Some(*bind),
            Self::Variable(_) => None,
        }
    }

    pub fn resolve_with(
        &self,
        expand: impl FnOnce(&Template) -> Result<String, ()>,
    ) -> Result<ProxyBind, ()> {
        match self {
            Self::Literal(bind) => Ok(*bind),
            Self::Variable(template) => {
                let text = expand(template)?;
                ProxyBind::parse_literal(&text)
            }
        }
    }
}

/// Resolve a configured bind for one connection attempt. `None` is `off` or
/// an absent directive. A leftover variable template is an error so the
/// caller cannot silently fall back to the OS default source address.
pub fn resolve_attempt_bind(bind: Option<&ProxyBindSpec>) -> Result<Option<ProxyBind>, ()> {
    match bind {
        None => Ok(None),
        Some(ProxyBindSpec::Literal(local)) => Ok(Some(*local)),
        Some(ProxyBindSpec::Variable(_)) => Err(()),
    }
}

/// Open a new plain TCP connection to `addr`. With a static `proxy_bind`
/// address the local socket is bound before connect and its family is chosen
/// from the bind address: a peer of the other family, an unavailable local
/// address, or an already-used fixed source port becomes an ordinary
/// per-attempt connect error (502, or a retry through `proxy_next_upstream` to
/// another resolved address/peer). Without `bind` the OS default source
/// selection is left untouched. `proxy_socket_keepalive` is applied here,
/// before any TLS handshake, so plain and HTTPS upstreams share the same
/// behaviour.
pub(crate) async fn connect_upstream(
    addr: SocketAddr,
    bind: Option<ProxyBind>,
    socket_keepalive: bool,
    transparent: bool,
) -> io::Result<TcpStream> {
    let stream = match bind {
        None => TcpStream::connect(addr).await?,
        Some(local) => {
            if local.ip.is_ipv4() != addr.is_ipv4() {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "proxy_bind address family differs from upstream peer",
                ));
            }
            let socket = match local.ip {
                IpAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
                IpAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
            };
            if transparent {
                set_transparent(&socket, local.ip)?;
            }
            socket.bind(SocketAddr::new(local.ip, local.port))?;
            socket.connect(addr).await?
        }
    };
    if socket_keepalive {
        socket2::SockRef::from(&stream).set_keepalive(true)?;
    }
    Ok(stream)
}

/// `IP_TRANSPARENT` / `IPV6_TRANSPARENT` до bind. Без права или вне Linux
/// ошибка не глотается: обычный bind с чужого адреса не подставляется.
#[cfg(unix)]
pub(crate) fn set_transparent(socket: &impl std::os::fd::AsFd, ip: IpAddr) -> io::Result<()> {
    set_transparent_sock(socket2::SockRef::from(socket), ip)
}

#[cfg(windows)]
pub(crate) fn set_transparent(
    socket: &impl std::os::windows::io::AsSocket,
    ip: IpAddr,
) -> io::Result<()> {
    set_transparent_sock(socket2::SockRef::from(socket), ip)
}

fn set_transparent_sock(sock: socket2::SockRef<'_>, ip: IpAddr) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        match ip {
            IpAddr::V4(_) => sock.set_ip_transparent_v4(true),
            IpAddr::V6(_) => sock.set_ip_transparent_v6(true),
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (sock, ip);
        Err(io::Error::new(
            ErrorKind::Unsupported,
            "proxy_bind transparent requires Linux",
        ))
    }
}

impl Proxy {
    /// Ключ keepalive-пула: выбранный адрес плюс схема и полный TLS-профиль
    /// (id профиля покрывает версии, доверие/verifier, ALPN, SNI и mTLS;
    /// имя и флаги продублированы явно). Для plain HTTP профиль пустой.
    pub(super) fn pool_key(&self, addr: SocketAddr) -> PoolKey {
        let bind = self.bind.as_ref().and_then(ProxyBindSpec::literal);
        match &self.tls {
            Some(tls) => PoolKey {
                addr,
                secure: true,
                profile_id: tls.id,
                server_name: tls.name_label.clone(),
                verify: tls.verify,
                mtls: tls.mtls,
                bind,
                socket_keepalive: self.socket_keepalive,
                bind_transparent: self.bind_transparent,
            },
            None => PoolKey {
                addr,
                secure: false,
                profile_id: 0,
                server_name: String::new(),
                verify: false,
                mtls: false,
                bind,
                socket_keepalive: self.socket_keepalive,
                bind_transparent: self.bind_transparent,
            },
        }
    }

    /// Expand a variable `proxy_bind` with the full request variable set.
    /// `Ok(None)` means the bind is already a literal or absent.
    pub fn resolve_bind_with_req(
        &self,
        req: &mut crate::vars::Req<'_>,
    ) -> Result<Option<Box<Proxy>>, ()> {
        let Some(ProxyBindSpec::Variable(template)) = &self.bind else {
            return Ok(None);
        };
        let text = req.expand(template)?;
        let mut resolved = self.clone();
        resolved.bind = Some(ProxyBindSpec::Literal(ProxyBind::parse_literal(&text)?));
        Ok(Some(Box::new(resolved)))
    }

    /// Expand a leftover variable bind from request fields available to the
    /// proxy (`$remote_addr`, `$arg_*`, headers). Used when the HTTP layer
    /// did not already resolve the template.
    pub(super) fn resolve_bind_rewrite(
        &self,
        input: &Drive,
        decoded: &str,
        ctx: &Ctx,
    ) -> Result<Option<Box<Proxy>>, ()> {
        let Some(ProxyBindSpec::Variable(template)) = &self.bind else {
            return Ok(None);
        };
        let vars = RewriteVars::new(input, decoded, ctx);
        let text = vars.expand(template).ok_or(())?;
        let mut resolved = self.clone();
        resolved.bind = Some(ProxyBindSpec::Literal(ProxyBind::parse_literal(&text)?));
        Ok(Some(Box::new(resolved)))
    }

    /// Literal bind for this attempt after expansion. An unresolved variable
    /// template is a per-attempt error.
    pub fn connect_bind(&self) -> Result<Option<ProxyBind>, ()> {
        resolve_attempt_bind(self.bind.as_ref())
    }
}

/// Живое HTTP/1.1-соединение с метаданными nginx keepalive-модуля:
/// `created` — время создания (граница `keepalive_time`), `requests` — число
/// уже начатых через него запросов (граница `keepalive_requests`).
pub(super) struct Pooled {
    pub(super) sender: hyper::client::conn::http1::SendRequest<ReqBody>,
    pub(super) created: Instant,
    pub(super) requests: u32,
}

impl std::fmt::Debug for Pooled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pooled")
            .field("requests", &self.requests)
            .finish()
    }
}

#[derive(Debug)]
pub(super) struct Idle {
    pub(super) conn: Pooled,
    /// Момент возврата в idle-пул (граница `keepalive_timeout`).
    pub(super) since: Instant,
}

/// Полный ключ переиспользуемого HTTP/1.1-соединения. TLS-профили с разным
/// доверием, именем, SNI, версиями или клиентским сертификатом не смешиваются;
/// plain HTTP и TLS на одном адресе — тоже.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct PoolKey {
    pub(super) addr: SocketAddr,
    pub(super) secure: bool,
    pub(super) profile_id: u64,
    pub(super) server_name: String,
    pub(super) verify: bool,
    pub(super) mtls: bool,
    /// Static source bind of the proxy location that created the connection.
    /// `None` is the OS default and is kept distinct from every explicit bind.
    pub(super) bind: Option<ProxyBind>,
    /// Whether SO_KEEPALIVE was enabled on this connection.
    pub(super) socket_keepalive: bool,
    pub(super) bind_transparent: bool,
}

impl Group {
    pub(super) fn pools(&self) -> bool {
        self.keepalive > 0
    }

    fn purge_http_expired(&self, pool: &mut HashMap<PoolKey, VecDeque<Idle>>, now: Instant) {
        pool.retain(|_, idle| {
            idle.retain(|conn| {
                let idle_alive = self.keepalive_timeout.is_zero()
                    || now.saturating_duration_since(conn.since) < self.keepalive_timeout;
                let life_alive =
                    now.saturating_duration_since(conn.conn.created) < self.keepalive_time;
                let requests_left = conn.conn.requests < self.keepalive_requests;
                idle_alive && life_alive && requests_left
            });
            !idle.is_empty()
        });
    }

    fn idle_len(pool: &HashMap<PoolKey, VecDeque<Idle>>) -> usize {
        pool.values().map(VecDeque::len).sum()
    }

    pub(super) fn acquire(&self, key: &PoolKey) -> Option<Pooled> {
        if self.keepalive == 0 {
            return None;
        }
        let mut pool = lock(&self.pool);
        self.purge_http_expired(&mut pool, Instant::now());
        let idle = pool.get_mut(key)?;
        while let Some(conn) = idle.pop_front() {
            if !conn.conn.sender.is_closed() && conn.conn.sender.is_ready() {
                if idle.is_empty() {
                    pool.remove(key);
                }
                return Some(conn.conn);
            }
        }
        pool.remove(key);
        None
    }

    pub(super) fn release(&self, key: PoolKey, conn: Pooled) -> bool {
        if self.keepalive == 0 || conn.sender.is_closed() || !conn.sender.is_ready() {
            return false;
        }
        let now = Instant::now();
        if now.saturating_duration_since(conn.created) >= self.keepalive_time
            || conn.requests >= self.keepalive_requests
        {
            return false;
        }
        let mut pool = lock(&self.pool);
        self.purge_http_expired(&mut pool, now);
        if Self::idle_len(&pool) >= self.keepalive as usize {
            return false;
        }
        pool.entry(key)
            .or_default()
            .push_back(Idle { conn, since: now });
        true
    }
}

pub(super) struct Shut {
    pub(super) shared: SharedUpstream,
    pub(super) armed: bool,
}

impl Drop for Shut {
    fn drop(&mut self) {
        if self.armed {
            let waker = std::task::Waker::noop();
            let mut cx = Context::from_waker(waker);
            let _ = self.shared.poll_shutdown(&mut cx);
        }
    }
}

pub(super) fn shut_upstream(shared: &SharedUpstream) {
    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);
    let _ = shared.poll_shutdown(&mut cx);
}

/// Общий владеемый транспорт upstream: plain TCP или TLS поверх него. `Shut`
/// держит клон и при необходимости шлёт close_notify через TLS-половину, а не
/// закрывает голый TCP под шифрованием.
#[derive(Clone)]
pub(super) enum SharedUpstream {
    Plain(Arc<Mutex<TcpStream>>),
    Tls(Arc<Mutex<tokio_rustls::client::TlsStream<TcpStream>>>),
}

impl SharedUpstream {
    pub(super) fn plain(stream: TcpStream) -> Self {
        Self::Plain(Arc::new(Mutex::new(stream)))
    }

    pub(super) fn tls(stream: tokio_rustls::client::TlsStream<TcpStream>) -> Self {
        Self::Tls(Arc::new(Mutex::new(stream)))
    }

    pub(super) fn poll_shutdown(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Self::Plain(socket) => {
                let mut guard = socket.lock().unwrap_or_else(|err| err.into_inner());
                Pin::new(&mut *guard).poll_shutdown(cx)
            }
            Self::Tls(stream) => {
                let mut guard = stream.lock().unwrap_or_else(|err| err.into_inner());
                Pin::new(&mut *guard).poll_shutdown(cx)
            }
        }
    }
}

pub(super) struct SharedIo {
    pub(super) shared: SharedUpstream,
}

impl AsyncRead for SharedIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &self.shared {
            SharedUpstream::Plain(socket) => {
                let mut guard = socket.lock().unwrap_or_else(|err| err.into_inner());
                Pin::new(&mut *guard).poll_read(cx, buf)
            }
            SharedUpstream::Tls(stream) => {
                let mut guard = stream.lock().unwrap_or_else(|err| err.into_inner());
                Pin::new(&mut *guard).poll_read(cx, buf)
            }
        }
    }
}

impl AsyncWrite for SharedIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &self.shared {
            SharedUpstream::Plain(socket) => {
                let mut guard = socket.lock().unwrap_or_else(|err| err.into_inner());
                Pin::new(&mut *guard).poll_write(cx, buf)
            }
            SharedUpstream::Tls(stream) => {
                let mut guard = stream.lock().unwrap_or_else(|err| err.into_inner());
                Pin::new(&mut *guard).poll_write(cx, buf)
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &self.shared {
            SharedUpstream::Plain(socket) => {
                let mut guard = socket.lock().unwrap_or_else(|err| err.into_inner());
                Pin::new(&mut *guard).poll_flush(cx)
            }
            SharedUpstream::Tls(stream) => {
                let mut guard = stream.lock().unwrap_or_else(|err| err.into_inner());
                Pin::new(&mut *guard).poll_flush(cx)
            }
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shared.poll_shutdown(cx)
    }
}

/// Per-request budget for `proxy_next_upstream_tries` and
/// `proxy_next_upstream_timeout`. Zero means no limit. The first attempt is
/// always allowed; both limits gate retries, including the fresh-connection
/// retry of a stale pooled keepalive connection.
pub(super) struct RetryBudget {
    started: Instant,
    attempts: u32,
    max_tries: u32,
    timeout: Duration,
}

impl RetryBudget {
    pub(super) fn new(proxy: &Proxy) -> Self {
        Self {
            started: Instant::now(),
            attempts: 0,
            max_tries: proxy.next_upstream_tries,
            timeout: proxy.next_upstream_timeout,
        }
    }

    pub(super) fn unlimited() -> Self {
        Self {
            started: Instant::now(),
            attempts: 0,
            max_tries: 0,
            timeout: Duration::ZERO,
        }
    }

    pub(super) fn retry_allowed(&self) -> bool {
        if self.max_tries != 0 && self.attempts >= self.max_tries {
            return false;
        }
        if !self.timeout.is_zero() && self.started.elapsed() >= self.timeout {
            return false;
        }
        true
    }

    pub(super) fn record(&mut self) {
        self.attempts = self.attempts.saturating_add(1);
    }
}

pub(super) async fn send_once(
    once: Once<'_>,
    carry: &mut Option<Incoming>,
    replay: Option<Replay>,
    proxy: &Proxy,
    ctx: &Ctx,
    budget: &mut RetryBudget,
) -> Attempt {
    ProxyStats::add(&proxy.stats.attempts_total, 1);
    let Once {
        method,
        headers,
        path,
        choice,
        attempt,
    } = once;
    let addr = choice.addr();
    let group = choice.group();
    let mut trace = AttemptTrace::start(attempt, addr);
    let bind = match proxy.connect_bind() {
        Ok(bind) => bind,
        Err(()) => {
            ProxyStats::add(&proxy.stats.connect_failures, 1);
            trace.error("connect_reset", None);
            return Attempt::ConnectReset;
        }
    };
    let pool_key = proxy.pool_key(addr);
    let reusable = carry.is_none();
    if reusable && proxy.http_11 {
        if let Some(group) = &group {
            if let Some(sender) = group.acquire(&pool_key) {
                trace.note_reused(true);
                let result = dispatch(
                    sender,
                    Outgoing {
                        method,
                        headers,
                        proxy,
                        ctx,
                        path,
                        addr,
                        group: Some(Arc::clone(group)),
                    },
                    carry,
                    replay.clone(),
                    &mut trace,
                )
                .await;
                let retry_flag = match &result {
                    Attempt::SendReset => Some(proxy.next_error),
                    Attempt::SendTimeout => Some(proxy.next_timeout),
                    Attempt::SendInvalidHeader => Some(proxy.next_invalid_header),
                    _ => None,
                };
                match retry_flag {
                    Some(enabled)
                        if enabled && allows_retry(proxy, method) && budget.retry_allowed() => {}
                    _ => return attach_attempt_result(result, trace),
                }
                budget.record();
                ProxyStats::add(&proxy.stats.attempts_total, 1);
                ProxyStats::add(&proxy.stats.retries_total, 1);
            }
        }
    }
    trace.note_reused(false);
    let mut connect = trace.child("upstream.connect", SpanKind::Client);
    let connect_started = Instant::now();
    // Один deadline на TCP connect и TLS handshake.
    let deadline = tokio::time::Instant::now() + proxy.connect_timeout;
    let connected = tokio::time::timeout_at(
        deadline,
        connect_upstream(addr, bind, proxy.socket_keepalive, proxy.bind_transparent),
    )
    .await;
    let connect_micros = ProxyStats::add_duration(
        &proxy.stats.connect_micros_total,
        &proxy.stats.connect_count,
        connect_started,
    );
    crate::metrics::observe_micros(crate::metrics::HistogramKind::ProxyConnect, connect_micros);
    let stream = match connected {
        Ok(Ok(stream)) => {
            connect.finish();
            crate::http::disable_nagle(&stream);
            stream
        }
        Ok(Err(_)) => {
            connect.record_error("connect_reset");
            connect.finish_with("error");
            ProxyStats::add(&proxy.stats.connect_failures, 1);
            trace.error("connect_reset", None);
            return Attempt::ConnectReset;
        }
        Err(_) => {
            connect.record_error("timeout");
            connect.finish_with("error");
            ProxyStats::add(&proxy.stats.connect_timeouts, 1);
            trace.error("timeout", None);
            return Attempt::ConnectTimeout;
        }
    };
    let shared = match &proxy.tls {
        Some(profile) => {
            let mut handshake = trace.child("upstream.tls_handshake", SpanKind::Client);
            if handshake.is_recording() {
                handshake.set_bool("verify", profile.verify);
                handshake.set_bool("sni", profile.config.enable_sni);
                handshake.set_bool("mtls", profile.mtls);
            }
            let connector = tokio_rustls::TlsConnector::from(Arc::clone(&profile.config));
            match tokio::time::timeout_at(deadline, connector.connect(profile.name.clone(), stream))
                .await
            {
                Ok(Ok(tls)) => {
                    if handshake.is_recording() {
                        let connection = tls.get_ref().1;
                        handshake.set_str(
                            "version",
                            crate::tls::version_name(connection.protocol_version()),
                        );
                        handshake
                            .set_str("alpn", crate::tls::alpn_name(connection.alpn_protocol()));
                    }
                    handshake.finish();
                    SharedUpstream::tls(tls)
                }
                Ok(Err(_)) => {
                    handshake.record_error("tls");
                    handshake.finish_with("error");
                    ProxyStats::add(&proxy.stats.connect_failures, 1);
                    trace.error("tls", None);
                    return Attempt::ConnectReset;
                }
                Err(_) => {
                    handshake.record_error("timeout");
                    handshake.finish_with("error");
                    ProxyStats::add(&proxy.stats.connect_timeouts, 1);
                    trace.error("timeout", None);
                    return Attempt::ConnectTimeout;
                }
            }
        }
        None => SharedUpstream::plain(stream),
    };
    let io = TokioIo::new(SharedIo {
        shared: shared.clone(),
    });
    let mut builder = hyper::client::conn::http1::Builder::new();
    builder.max_buf_size(ctx.max_header.max(8 * 1024));
    let (sender, conn) = match builder.handshake::<_, ReqBody>(io).await {
        Ok(pair) => pair,
        Err(_) => {
            shut_upstream(&shared);
            ProxyStats::add(&proxy.stats.connect_failures, 1);
            trace.error("connect_reset", Some("error"));
            return Attempt::ConnectReset;
        }
    };
    tokio::spawn(async move {
        if let Err(err) = conn.with_upgrades().await {
            tracing::debug!(%err, "апстрим закрыт");
        }
    });
    let result = dispatch(
        Pooled {
            sender,
            created: Instant::now(),
            requests: 0,
        },
        Outgoing {
            method,
            headers,
            proxy,
            ctx,
            path,
            addr,
            group,
        },
        carry,
        replay,
        &mut trace,
    )
    .await;
    match result {
        Attempt::Response(mut delivered) => {
            delivered.closer = Some(Shut {
                shared,
                armed: true,
            });
            delivered.trace = Some(trace);
            Attempt::Response(delivered)
        }
        other => {
            shut_upstream(&shared);
            let kind = match &other {
                Attempt::Limit => "limit",
                Attempt::ConnectTimeout => "timeout",
                Attempt::ConnectReset => "connect_reset",
                Attempt::SendTimeout => "send_timeout",
                Attempt::SendReset => "send_reset",
                Attempt::SendInvalidHeader => "send_invalid_header",
                Attempt::Response(_) => "internal",
            };
            trace.error(kind, Some("error"));
            other
        }
    }
}
