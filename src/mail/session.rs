use super::*;

#[derive(Clone, Copy)]
pub(super) struct End {
    pub(super) outcome: &'static str,
    pub(super) kind: Option<&'static str>,
}

impl End {
    pub(super) fn complete() -> Self {
        Self {
            outcome: "complete",
            kind: None,
        }
    }

    pub(super) fn error(kind: &'static str) -> Self {
        Self {
            outcome: "error",
            kind: Some(kind),
        }
    }

    pub(super) fn aborted(kind: &'static str) -> Self {
        Self {
            outcome: "aborted",
            kind: Some(kind),
        }
    }
}

pub(super) fn apply_end(span: &mut trace::Span, end: End) {
    if !span.is_recording() {
        return;
    }
    if let Some(kind) = end.kind {
        span.set_str("error.kind", kind);
        if end.outcome == "error" {
            span.set_bool("error", true);
        }
    }
}

pub(super) fn saturating_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Imap,
    Pop3,
    Smtp,
}

pub const MAIL_AUTH_PLAIN: u8 = 1;
pub const MAIL_AUTH_LOGIN: u8 = 2;
pub const MAIL_AUTH_CRAM_MD5: u8 = 4;
pub const MAIL_AUTH_APOP: u8 = 8;
pub const MAIL_AUTH_EXTERNAL: u8 = 16;
pub const MAIL_AUTH_NONE: u8 = 32;

impl Protocol {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Imap => "imap",
            Self::Pop3 => "pop3",
            Self::Smtp => "smtp",
        }
    }

    pub(super) fn greeting(self) -> &'static str {
        match self {
            Self::Imap => "* OK nginr\r\n",
            Self::Pop3 => "+OK nginr\r\n",
            Self::Smtp => "220 nginr\r\n",
        }
    }

    /// Список возможностей, который nginx показывает при пустом массиве
    /// `*_capabilities` (см. merge_srv_conf в ngx_mail_*_module.c).
    pub fn default_capabilities(self) -> &'static [&'static str] {
        match self {
            Self::Smtp => &[],
            Self::Pop3 => &["TOP", "USER", "UIDL"],
            Self::Imap => &["IMAP4", "IMAP4rev1", "UIDPLUS"],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartTls {
    Off,
    On,
    Only,
}

/// Дополнительный заголовок `auth_http_header` (mail/server). В nginx
/// значения не раскрываются как переменные: строка отправляется буквально.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthHttpHeader {
    pub name: String,
    pub value: String,
}

/// Effective `auth_http` target of one mail server.
///
/// `host` is the authority used in the `Host:` header (as written in the URL)
/// and `port` is the TCP port. A non-literal hostname keeps its `name`:
/// without a `resolver` directive `static_addrs` was resolved once through the
/// OS at configuration time (like nginx's `auth_http` URL parsing); with a
/// mail/server `resolver` every authentication attempt resolves `name` through
/// the asynchronous DNS core (TTL, negative cache and single-flight coalescing
/// live there), so no OS lookup happens at configuration time.
pub struct AuthEndpoint {
    pub host: String,
    pub port: u16,
    pub name: Option<String>,
    pub static_addrs: Vec<SocketAddr>,
    pub(crate) resolver: Option<Arc<crate::dns::Resolver>>,
    /// Round-robin start offset over the current address set.
    pub(crate) cursor: AtomicUsize,
}

impl Clone for AuthEndpoint {
    fn clone(&self) -> Self {
        Self {
            host: self.host.clone(),
            port: self.port,
            name: self.name.clone(),
            static_addrs: self.static_addrs.clone(),
            resolver: self.resolver.clone(),
            cursor: AtomicUsize::new(self.cursor.load(std::sync::atomic::Ordering::Relaxed)),
        }
    }
}

impl AuthEndpoint {
    pub(crate) fn literal(host: String, port: u16, ip: IpAddr) -> Self {
        Self {
            host,
            port,
            name: None,
            static_addrs: vec![SocketAddr::new(ip, port)],
            resolver: None,
            cursor: AtomicUsize::new(0),
        }
    }

    pub(crate) fn static_host(
        host: String,
        port: u16,
        name: String,
        static_addrs: Vec<SocketAddr>,
    ) -> Self {
        Self {
            host,
            port,
            name: Some(name),
            static_addrs,
            resolver: None,
            cursor: AtomicUsize::new(0),
        }
    }

    pub(crate) fn dynamic(
        host: String,
        port: u16,
        name: String,
        resolver: Arc<crate::dns::Resolver>,
    ) -> Self {
        Self {
            host,
            port,
            name: Some(name),
            static_addrs: Vec::new(),
            resolver: Some(resolver),
            cursor: AtomicUsize::new(0),
        }
    }
}

#[derive(Clone)]
pub struct Session {
    pub protocol: Protocol,
    pub auth: AuthEndpoint,
    pub auth_path: String,
    pub auth_timeout: Duration,
    pub command_timeout: Duration,
    pub proxy_timeout: Duration,
    /// `smtp_greeting_delay`: пауза перед первым SMTP-приветствием, пока
    /// клиент не пришлёт байты раньше времени. Ноль — приветствие сразу.
    pub greeting_delay: Duration,
    pub max_errors: u32,
    pub starttls: StartTls,
    pub tls: Option<Arc<ServerConfig>>,
    /// Тот же профиль, что собрал `tls`. Reload переносит отсюда session cache.
    pub tls_setup: Option<crate::tls::TlsSetup>,
    /// Для TLS-профиля включена проверка клиентского сертификата.
    pub client_auth: bool,
    /// Клиентский TLS до почтового backend (`proxy_ssl on`). Без него после
    /// auth_http соединение к backend остаётся открытым текстом.
    pub proxy_tls: Option<Arc<MailProxyTls>>,
    /// `proxy_protocol on`: отправить PROXY v1 в backend до почтового prelude
    /// (после `proxy_ssl` handshake, если TLS включён).
    pub proxy_protocol_out: bool,
    /// `xclient on` (default): SMTP backend-диалог шлёт EHLO/XCLIENT.
    pub xclient: bool,
    /// `proxy_smtp_auth on` (default off): заново логиниться в SMTP backend
    /// через `AUTH PLAIN` эффективными login/passwd.
    pub proxy_smtp_auth: bool,
    /// `proxy_pass_error_message on`: при неожиданном ответе backend (4xx/5xx
    /// greeting/EHLO/XCLIENT/AUTH/MAIL/USER/PASS/LOGIN и т.п.) передать клиенту
    /// сырой ответ backend как есть (как nginx), а не protocol internal error.
    /// Default off — прежнее поведение (внутренняя ошибка протокола).
    pub proxy_pass_error_message: bool,
    /// Имя из `server_name`. Без него SMTP остаётся `220 nginr`.
    pub server_name: Option<String>,
    /// Итоговый список `smtp_capabilities` / `pop3_capabilities` /
    /// `imap_capabilities` для протокола этого сервера. Значения по умолчанию
    /// уже подставлены при сборке конфигурации.
    pub capabilities: Vec<String>,
    /// Битмаски `smtp_auth` / `pop3_auth` / `imap_auth`; каждая содержит
    /// эффективные механизмы для своего протокола.
    pub smtp_auth: u8,
    pub pop3_auth: u8,
    pub imap_auth: u8,
    /// `auth_http_header` в порядке объявления на действующем уровне.
    pub auth_http_headers: Vec<AuthHttpHeader>,
    /// `auth_http_pass_client_cert on`: передавать листовой сертификат
    /// клиента в `Auth-SSL-Cert` (только поверх TLS с проверкой клиента).
    pub auth_http_pass_client_cert: bool,
    /// `set_real_ip_from`: сети, чьим socket peer'ам разрешено брать
    /// effective remote адрес из входного PROXY protocol.
    pub real_ip_from: Vec<crate::access::Net>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Session")
            .field("protocol", &self.protocol)
            .field("auth_host", &self.auth.host)
            .field("auth_port", &self.auth.port)
            .field("auth_dynamic", &self.auth.resolver.is_some())
            .field("starttls", &self.starttls)
            .field("tls", &self.tls.is_some())
            .field("client_auth", &self.client_auth)
            .field("proxy_tls", &self.proxy_tls.is_some())
            .field("xclient", &self.xclient)
            .field("proxy_smtp_auth", &self.proxy_smtp_auth)
            .field("proxy_pass_error_message", &self.proxy_pass_error_message)
            .field("max_errors", &self.max_errors)
            .finish_non_exhaustive()
    }
}

/// Адрес `listen` почтового server: TCP `IP:port` или `unix:/path`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MailListen {
    Inet(std::net::SocketAddr),
    Unix(std::path::PathBuf),
}

#[derive(Debug, Clone)]
pub struct Door {
    pub listen: MailListen,
    pub session: Arc<Session>,
    /// Рукопожатие TLS выполняется до приветствия протокола.
    pub implicit_tls: bool,
    /// На этом listener'е перед TLS/приветствием обязателен PROXY protocol.
    pub proxy_protocol: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Runtime {
    pub doors: Vec<Door>,
}

#[derive(Clone)]
enum MailListener {
    Tcp(Arc<TcpListener>),
    #[cfg(unix)]
    Unix(Arc<tokio::net::UnixListener>),
}

#[derive(Clone)]
pub struct Bound {
    listener: MailListener,
    listen: MailListen,
    session: Arc<Session>,
    implicit_tls: bool,
    proxy_protocol: bool,
}

pub enum BindFail {
    Inet {
        addr: SocketAddr,
        source: std::io::Error,
    },
    Unix {
        path: String,
        source: std::io::Error,
    },
}

/// Клиентский поток почтовой сессии: TCP или unix-сокет `listen unix:`.
pub(super) enum MailStream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
}

impl MailStream {
    pub(super) fn inet_local_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Tcp(socket) => socket.local_addr().ok(),
            #[cfg(unix)]
            Self::Unix(_) => None,
        }
    }
}

impl AsyncRead for MailStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(socket) => Pin::new(socket).poll_read(cx, buf),
            #[cfg(unix)]
            Self::Unix(socket) => Pin::new(socket).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for MailStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(socket) => Pin::new(socket).poll_write(cx, buf),
            #[cfg(unix)]
            Self::Unix(socket) => Pin::new(socket).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(socket) => Pin::new(socket).poll_flush(cx),
            #[cfg(unix)]
            Self::Unix(socket) => Pin::new(socket).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(socket) => Pin::new(socket).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Unix(socket) => Pin::new(socket).poll_shutdown(cx),
        }
    }
}

pub struct Incoming {
    pub(super) socket: MailStream,
    pub(super) peer: SocketAddr,
    pub(super) session: Arc<Session>,
    pub(super) implicit_tls: bool,
    pub(super) proxy_protocol: bool,
}

pub(super) struct Busy(Arc<AtomicUsize>);

impl Busy {
    pub(super) fn enter(active: &Arc<AtomicUsize>) -> Self {
        active.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(active))
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

pub async fn bind_doors(runtime: &Runtime) -> Result<Vec<Bound>, BindFail> {
    bind_doors_reusing(runtime, &[]).await
}

pub async fn bind_doors_reusing(runtime: &Runtime, old: &[Bound]) -> Result<Vec<Bound>, BindFail> {
    let mut used = vec![false; old.len()];
    let mut doors = Vec::with_capacity(runtime.doors.len());
    for door in &runtime.doors {
        if let Some(index) = old.iter().enumerate().find_map(|(index, bound)| {
            if used[index] {
                return None;
            }
            same_mail_listen(&bound.listen, &door.listen).then_some(index)
        }) {
            used[index] = true;
            doors.push(Bound {
                listener: old[index].listener.clone(),
                listen: door.listen.clone(),
                session: Arc::clone(&door.session),
                implicit_tls: door.implicit_tls,
                proxy_protocol: door.proxy_protocol,
            });
            continue;
        }
        let listener = bind_mail_listener(&door.listen).await?;
        doors.push(Bound {
            listener,
            listen: door.listen.clone(),
            session: Arc::clone(&door.session),
            implicit_tls: door.implicit_tls,
            proxy_protocol: door.proxy_protocol,
        });
    }
    Ok(doors)
}

pub(crate) fn same_mail_listen(old: &MailListen, new: &MailListen) -> bool {
    match (old, new) {
        (MailListen::Inet(old_addr), MailListen::Inet(new_addr)) => {
            old_addr == new_addr
                || (new_addr.port() == 0 && old_addr.port() == 0 && old_addr.ip() == new_addr.ip())
        }
        (MailListen::Unix(old_path), MailListen::Unix(new_path)) => old_path == new_path,
        _ => false,
    }
}

async fn bind_mail_listener(listen: &MailListen) -> Result<MailListener, BindFail> {
    match listen {
        MailListen::Inet(addr) => {
            let listener = TcpListener::bind(*addr)
                .await
                .map_err(|source| BindFail::Inet {
                    addr: *addr,
                    source,
                })?;
            Ok(MailListener::Tcp(Arc::new(listener)))
        }
        MailListen::Unix(path) => bind_unix_listener(path),
    }
}

#[cfg(unix)]
fn bind_unix_listener(path: &std::path::Path) -> Result<MailListener, BindFail> {
    Ok(MailListener::Unix(Arc::new(bind_unix(path)?)))
}

#[cfg(not(unix))]
fn bind_unix_listener(path: &std::path::Path) -> Result<MailListener, BindFail> {
    Err(BindFail::Unix {
        path: path.display().to_string(),
        source: std::io::Error::new(std::io::ErrorKind::Unsupported, "unix"),
    })
}

#[cfg(unix)]
fn bind_unix(path: &std::path::Path) -> Result<tokio::net::UnixListener, BindFail> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(BindFail::Unix {
                path: path.display().to_string(),
                source,
            });
        }
    }
    tokio::net::UnixListener::bind(path).map_err(|source| BindFail::Unix {
        path: path.display().to_string(),
        source,
    })
}

impl Bound {
    pub fn inet_addr(&self) -> Option<SocketAddr> {
        match &self.listener {
            MailListener::Tcp(listener) => listener.local_addr().ok(),
            #[cfg(unix)]
            MailListener::Unix(_) => None,
        }
    }

    pub fn apply_incoming(&self, incoming: &mut Incoming) {
        incoming.session = Arc::clone(&self.session);
        incoming.implicit_tls = self.implicit_tls;
        incoming.proxy_protocol = self.proxy_protocol;
    }
}

pub async fn accept_conn(doors: &[Bound]) -> std::io::Result<(usize, Incoming)> {
    let mut waits = Vec::new();
    for (index, door) in doors.iter().enumerate() {
        let session = Arc::clone(&door.session);
        let implicit_tls = door.implicit_tls;
        let proxy_protocol = door.proxy_protocol;
        match &door.listener {
            MailListener::Tcp(listener) => {
                let listener = Arc::clone(listener);
                waits.push(
                    async move {
                        let (socket, peer) = listener.accept().await?;
                        crate::http::disable_nagle(&socket);
                        Ok((
                            index,
                            Incoming {
                                socket: MailStream::Tcp(socket),
                                peer,
                                session,
                                implicit_tls,
                                proxy_protocol,
                            },
                        ))
                    }
                    .boxed(),
                );
            }
            #[cfg(unix)]
            MailListener::Unix(listener) => {
                let listener = Arc::clone(listener);
                waits.push(
                    async move {
                        let (socket, _) = listener.accept().await?;
                        let peer = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
                        Ok((
                            index,
                            Incoming {
                                socket: MailStream::Unix(socket),
                                peer,
                                session,
                                implicit_tls,
                                proxy_protocol,
                            },
                        ))
                    }
                    .boxed(),
                );
            }
        }
    }
    if waits.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "нет почты",
        ));
    }
    let (result, _, _) = futures_util::future::select_all(waits).await;
    result
}

/// Поток с уже прочитанными байтами впереди. PROXY protocol читается до TLS
/// и до приветствия; его «хвост» (начало ClientHello или почтовой команды)
/// обязан вернуться в поток без потерь.
pub(super) struct Prefixed<IO> {
    pub(super) prefix: Vec<u8>,
    pub(super) pos: usize,
    pub(super) inner: IO,
}

impl<IO: AsyncRead + Unpin> AsyncRead for Prefixed<IO> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let rest = &this.prefix[this.pos..];
            let n = rest.len().min(buf.remaining());
            buf.put_slice(&rest[..n]);
            this.pos += n;
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for Prefixed<IO> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
