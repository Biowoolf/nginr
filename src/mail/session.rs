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

pub struct Session {
    pub protocol: Protocol,
    pub auth_addr: SocketAddr,
    pub auth_host: String,
    pub auth_path: String,
    pub auth_timeout: Duration,
    pub command_timeout: Duration,
    pub proxy_timeout: Duration,
    pub max_errors: u32,
    pub starttls: StartTls,
    pub tls: Option<Arc<ServerConfig>>,
    /// Для TLS-профиля включена проверка клиентского сертификата.
    pub client_auth: bool,
    /// Клиентский TLS до почтового backend (`proxy_ssl on`). Без него после
    /// auth_http соединение к backend остаётся открытым текстом.
    pub proxy_tls: Option<Arc<MailProxyTls>>,
    /// Имя из `server_name`. Без него SMTP остаётся `220 nginr`.
    pub server_name: Option<String>,
    /// Итоговый список `smtp_capabilities` / `pop3_capabilities` /
    /// `imap_capabilities` для протокола этого сервера. Значения по умолчанию
    /// уже подставлены при сборке конфигурации.
    pub capabilities: Vec<String>,
    /// `auth_http_header` в порядке объявления на действующем уровне.
    pub auth_http_headers: Vec<AuthHttpHeader>,
    /// `auth_http_pass_client_cert on`: передавать листовой сертификат
    /// клиента в `Auth-SSL-Cert` (только поверх TLS с проверкой клиента).
    pub auth_http_pass_client_cert: bool,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Session")
            .field("protocol", &self.protocol)
            .field("auth_addr", &self.auth_addr)
            .field("starttls", &self.starttls)
            .field("tls", &self.tls.is_some())
            .field("client_auth", &self.client_auth)
            .field("proxy_tls", &self.proxy_tls.is_some())
            .field("max_errors", &self.max_errors)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
pub struct Door {
    pub listen: SocketAddr,
    pub session: Arc<Session>,
    /// Рукопожатие TLS выполняется до приветствия протокола.
    pub implicit_tls: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Runtime {
    pub doors: Vec<Door>,
}

pub struct Bound {
    listener: TcpListener,
    session: Arc<Session>,
    implicit_tls: bool,
}

pub enum BindFail {
    Inet {
        addr: SocketAddr,
        source: std::io::Error,
    },
}

pub struct Incoming {
    pub(super) socket: TcpStream,
    pub(super) peer: SocketAddr,
    pub(super) session: Arc<Session>,
    pub(super) implicit_tls: bool,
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
    let mut doors = Vec::with_capacity(runtime.doors.len());
    for door in &runtime.doors {
        let listener = TcpListener::bind(door.listen)
            .await
            .map_err(|source| BindFail::Inet {
                addr: door.listen,
                source,
            })?;
        doors.push(Bound {
            listener,
            session: Arc::clone(&door.session),
            implicit_tls: door.implicit_tls,
        });
    }
    Ok(doors)
}

impl Bound {
    pub fn inet_addr(&self) -> Option<SocketAddr> {
        self.listener.local_addr().ok()
    }
}

pub async fn accept_conn(doors: &[Bound]) -> std::io::Result<Incoming> {
    let mut waits = Vec::new();
    for door in doors {
        let session = Arc::clone(&door.session);
        waits.push(
            async move {
                let (socket, peer) = door.listener.accept().await?;
                crate::http::disable_nagle(&socket);
                Ok(Incoming {
                    socket,
                    peer,
                    session,
                    implicit_tls: door.implicit_tls,
                })
            }
            .boxed(),
        );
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
