//! Почта IMAP, POP3 и SMTP. Логин проверяет внешний HTTP, затем байты склеиваются.
//! STARTTLS — рукопожатие rustls на уже принятом соединении. Своего стека TLS нет.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::FutureExt;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::version::{TLS12, TLS13};
use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{timeout, timeout_at};
use tokio_util::sync::CancellationToken;

const MAX_COMMAND: usize = 8 * 1024;
const MAX_HEAD: usize = 8 * 1024;
const MAX_PEM: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Imap,
    Pop3,
    Smtp,
}

impl Protocol {
    fn as_str(self) -> &'static str {
        match self {
            Self::Imap => "imap",
            Self::Pop3 => "pop3",
            Self::Smtp => "smtp",
        }
    }

    fn greeting(self) -> &'static str {
        match self {
            Self::Imap => "* OK nginr\r\n",
            Self::Pop3 => "+OK nginr\r\n",
            Self::Smtp => "220 nginr\r\n",
        }
    }
}

fn smtp_greeting(name: Option<&str>) -> String {
    match name {
        Some(name) => format!("220 {name} ESMTP ready\r\n"),
        None => Protocol::Smtp.greeting().to_string(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartTls {
    Off,
    On,
    Only,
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
    /// Имя из `server_name`. Без него SMTP остаётся `220 nginr`.
    pub server_name: Option<String>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Session")
            .field("protocol", &self.protocol)
            .field("auth_addr", &self.auth_addr)
            .field("starttls", &self.starttls)
            .field("tls", &self.tls.is_some())
            .field("max_errors", &self.max_errors)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
pub struct Door {
    pub listen: SocketAddr,
    pub session: Arc<Session>,
}

#[derive(Debug, Clone, Default)]
pub struct Runtime {
    pub doors: Vec<Door>,
}

pub struct Bound {
    listener: TcpListener,
    session: Arc<Session>,
}

pub enum BindFail {
    Inet {
        addr: SocketAddr,
        source: std::io::Error,
    },
}

pub struct Incoming {
    socket: TcpStream,
    peer: SocketAddr,
    session: Arc<Session>,
}

struct Busy(Arc<AtomicUsize>);

impl Busy {
    fn enter(active: &Arc<AtomicUsize>) -> Self {
        active.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(active))
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

struct Attempt {
    prelude: Vec<u8>,
    method: &'static str,
    user: String,
    pass: String,
    protocol: &'static str,
}

struct State {
    errors: u32,
    hello: bool,
    pop_user: Option<String>,
    pop_line: Option<String>,
}

enum Command {
    Line(String),
    TooLong,
    End,
}

#[derive(PartialEq, Eq)]
enum Talk {
    Upgrade,
    Stop,
}

enum Action {
    Continue,
    Upgrade,
    Stop,
}

pub(crate) fn server_tls(
    cert_path: &Path,
    key_path: &Path,
    tls12: bool,
    tls13: bool,
) -> Result<Arc<ServerConfig>, String> {
    let versions: &[&rustls::SupportedProtocolVersion] = match (tls12, tls13) {
        (true, true) => &[&TLS12, &TLS13],
        (true, false) => &[&TLS12],
        (false, true) => &[&TLS13],
        (false, false) => return Err("ssl_protocols пуст".into()),
    };
    let certs = load_certs(cert_path)?;
    let key = load_key(key_path)?;
    let config = ServerConfig::builder_with_provider(crate::tls::ring_provider())
        .with_protocol_versions(versions)
        .map_err(|_| "ssl_protocols не поддерживаются".to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|_| format!("ssl_certificate_key не принят: {}", key_path.display()))?;
    Ok(Arc::new(config))
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let bytes = read_pem(path, "ssl_certificate")?;
    let mut reader = std::io::BufReader::new(bytes.as_slice());
    let certs = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| format!("ssl_certificate не разобран: {}", path.display()))?;
    if certs.is_empty() {
        return Err(format!("ssl_certificate пуст: {}", path.display()));
    }
    Ok(certs)
}

fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>, String> {
    let bytes = read_pem(path, "ssl_certificate_key")?;
    let mut reader = std::io::BufReader::new(bytes.as_slice());
    rustls_pemfile::private_key(&mut reader)
        .map_err(|_| format!("ssl_certificate_key не разобран: {}", path.display()))?
        .ok_or_else(|| format!("ssl_certificate_key пуст: {}", path.display()))
}

fn read_pem(path: &Path, name: &str) -> Result<Vec<u8>, String> {
    let meta =
        std::fs::metadata(path).map_err(|_| format!("{name}: нет файла {}", path.display()))?;
    if meta.len() > MAX_PEM {
        return Err(format!("{name}: файл больше 1 МиБ"));
    }
    std::fs::read(path).map_err(|_| format!("{name}: нет файла {}", path.display()))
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

pub async fn drive(incoming: Incoming, shutdown: CancellationToken, active: Arc<AtomicUsize>) {
    let _busy = Busy::enter(&active);
    let Incoming {
        mut socket,
        peer,
        session,
    } = incoming;
    tracing::debug!(%peer, protocol = session.protocol.as_str(), "почта");
    if talk(&mut socket, false, true, &session, peer, &shutdown).await == Talk::Upgrade {
        let Some(config) = session.tls.clone() else {
            return;
        };
        let acceptor = tokio_rustls::TlsAcceptor::from(config);
        let accepted = tokio::select! {
            () = shutdown.cancelled() => return,
            result = timeout(session.command_timeout, acceptor.accept(socket)) => result,
        };
        let Ok(Ok(mut tls)) = accepted else {
            tracing::debug!(%peer, "starttls");
            return;
        };
        let _ = talk(&mut tls, true, false, &session, peer, &shutdown).await;
    }
}

async fn talk<S>(
    io: &mut S,
    secure: bool,
    greet: bool,
    session: &Session,
    peer: SocketAddr,
    shutdown: &CancellationToken,
) -> Talk
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if greet {
        let greeting = match session.protocol {
            Protocol::Smtp => smtp_greeting(session.server_name.as_deref()),
            other => other.greeting().to_string(),
        };
        if !send(io, &greeting, session.command_timeout).await {
            return Talk::Stop;
        }
    }
    let mut state = State {
        errors: 0,
        hello: false,
        pop_user: None,
        pop_line: None,
    };
    loop {
        if shutdown.is_cancelled() {
            return Talk::Stop;
        }
        let line = match read_command(io, session.command_timeout, shutdown).await {
            Command::Line(text) => text,
            Command::TooLong | Command::End => return Talk::Stop,
        };
        match dispatch(io, &line, secure, session, peer, shutdown, &mut state).await {
            Action::Continue => {}
            Action::Upgrade => return Talk::Upgrade,
            Action::Stop => return Talk::Stop,
        }
    }
}

async fn dispatch<S>(
    io: &mut S,
    line: &str,
    secure: bool,
    session: &Session,
    peer: SocketAddr,
    shutdown: &CancellationToken,
    state: &mut State,
) -> Action
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match session.protocol {
        Protocol::Imap => imap_line(io, line, secure, session, peer, shutdown, state).await,
        Protocol::Pop3 => pop_line(io, line, secure, session, peer, shutdown, state).await,
        Protocol::Smtp => smtp_line(io, line, secure, session, peer, shutdown, state).await,
    }
}

async fn imap_line<S>(
    io: &mut S,
    line: &str,
    secure: bool,
    session: &Session,
    peer: SocketAddr,
    shutdown: &CancellationToken,
    state: &mut State,
) -> Action
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some(tokens) = imap_tokens(line) else {
        return fail_line(io, state, session, "* BAD\r\n").await;
    };
    let Some(tag) = tokens.first() else {
        return fail_line(io, state, session, "* BAD\r\n").await;
    };
    let tag = imap_tag(tag);
    let command = tokens.get(1).map(|word| word.to_ascii_uppercase());
    match command.as_deref() {
        Some("STARTTLS") if tokens.len() == 2 => {
            starttls_imap(io, secure, session, state, tag).await
        }
        Some("LOGIN") if tokens.len() == 4 => {
            if clear_blocked(session, secure) {
                return fail_line(io, state, session, &format!("{tag} NO\r\n")).await;
            }
            let attempt = Attempt {
                prelude: format!("{line}\r\n").into_bytes(),
                method: "plain",
                user: tokens[2].clone(),
                pass: tokens[3].clone(),
                protocol: "imap",
            };
            login(
                io,
                session,
                peer,
                shutdown,
                attempt,
                &format!("{tag} NO\r\n"),
            )
            .await
        }
        Some("NOOP") if tokens.len() == 2 => {
            if send(io, &format!("{tag} OK\r\n"), session.command_timeout).await {
                Action::Continue
            } else {
                Action::Stop
            }
        }
        Some("LOGOUT") if tokens.len() == 2 => {
            let _ = send(io, &format!("{tag} OK\r\n"), session.command_timeout).await;
            Action::Stop
        }
        _ => fail_line(io, state, session, &format!("{tag} BAD\r\n")).await,
    }
}

async fn starttls_imap<S>(
    io: &mut S,
    secure: bool,
    session: &Session,
    state: &mut State,
    tag: &str,
) -> Action
where
    S: AsyncWrite + Unpin,
{
    if !tls_offer(session, secure) {
        return fail_line(io, state, session, &format!("{tag} BAD\r\n")).await;
    }
    if send(io, &format!("{tag} OK\r\n"), session.command_timeout).await {
        Action::Upgrade
    } else {
        Action::Stop
    }
}

async fn pop_line<S>(
    io: &mut S,
    line: &str,
    secure: bool,
    session: &Session,
    peer: SocketAddr,
    shutdown: &CancellationToken,
    state: &mut State,
) -> Action
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (command, rest) = split_cmd(line);
    match command.to_ascii_uppercase().as_str() {
        "STLS" if rest.is_empty() => {
            if !tls_offer(session, secure) {
                return fail_line(io, state, session, "-ERR\r\n").await;
            }
            if send(io, "+OK\r\n", session.command_timeout).await {
                Action::Upgrade
            } else {
                Action::Stop
            }
        }
        "USER" if !rest.is_empty() => {
            if clear_blocked(session, secure) || state.pop_user.is_some() {
                return fail_line(io, state, session, "-ERR\r\n").await;
            }
            state.pop_user = Some(rest.to_string());
            state.pop_line = Some(format!("{line}\r\n"));
            if send(io, "+OK\r\n", session.command_timeout).await {
                Action::Continue
            } else {
                Action::Stop
            }
        }
        "PASS" => {
            let Some(user) = state.pop_user.take() else {
                return fail_line(io, state, session, "-ERR\r\n").await;
            };
            let user_line = state.pop_line.take().unwrap_or_default();
            if clear_blocked(session, secure) {
                return fail_line(io, state, session, "-ERR\r\n").await;
            }
            let mut prelude = user_line.into_bytes();
            prelude.extend(format!("{line}\r\n").into_bytes());
            let attempt = Attempt {
                prelude,
                method: "plain",
                user,
                pass: rest.to_string(),
                protocol: "pop3",
            };
            login(io, session, peer, shutdown, attempt, "-ERR\r\n").await
        }
        "NOOP" if rest.is_empty() => {
            if send(io, "+OK\r\n", session.command_timeout).await {
                Action::Continue
            } else {
                Action::Stop
            }
        }
        "QUIT" if rest.is_empty() => {
            let _ = send(io, "+OK\r\n", session.command_timeout).await;
            Action::Stop
        }
        _ => fail_line(io, state, session, "-ERR\r\n").await,
    }
}

async fn smtp_line<S>(
    io: &mut S,
    line: &str,
    secure: bool,
    session: &Session,
    peer: SocketAddr,
    shutdown: &CancellationToken,
    state: &mut State,
) -> Action
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (command, rest) = split_cmd(line);
    match command.to_ascii_uppercase().as_str() {
        "EHLO" | "HELO" => {
            state.hello = true;
            let text = ehlo_text(session, secure);
            if send(io, &text, session.command_timeout).await {
                Action::Continue
            } else {
                Action::Stop
            }
        }
        "STARTTLS" if rest.is_empty() => {
            if !state.hello {
                return fail_line(io, state, session, "503 nginr\r\n").await;
            }
            if !tls_offer(session, secure) {
                return fail_line(io, state, session, "454 nginr\r\n").await;
            }
            if send(io, "220 nginr\r\n", session.command_timeout).await {
                Action::Upgrade
            } else {
                Action::Stop
            }
        }
        "AUTH" => {
            if !state.hello {
                return fail_line(io, state, session, "503 nginr\r\n").await;
            }
            if clear_blocked(session, secure) {
                return fail_line(io, state, session, "535 nginr\r\n").await;
            }
            smtp_auth(io, rest, session, peer, shutdown, state).await
        }
        "NOOP" => {
            if send(io, "250 nginr\r\n", session.command_timeout).await {
                Action::Continue
            } else {
                Action::Stop
            }
        }
        "RSET" if state.hello => {
            if send(io, "250 nginr\r\n", session.command_timeout).await {
                Action::Continue
            } else {
                Action::Stop
            }
        }
        "QUIT" => {
            let _ = send(io, "221 nginr\r\n", session.command_timeout).await;
            Action::Stop
        }
        _ => fail_line(io, state, session, "500 nginr\r\n").await,
    }
}

async fn smtp_auth<S>(
    io: &mut S,
    rest: &str,
    session: &Session,
    peer: SocketAddr,
    shutdown: &CancellationToken,
    state: &mut State,
) -> Action
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut parts = rest.split_whitespace();
    let Some(mechanism) = parts.next() else {
        return fail_line(io, state, session, "501 nginr\r\n").await;
    };
    let initial = parts.next().map(str::to_string);
    if parts.next().is_some() {
        return fail_line(io, state, session, "501 nginr\r\n").await;
    }
    match mechanism.to_ascii_uppercase().as_str() {
        "LOGIN" => smtp_login(io, initial, session, peer, shutdown, state).await,
        "PLAIN" => smtp_plain(io, initial, session, peer, shutdown, state).await,
        _ => fail_line(io, state, session, "504 nginr\r\n").await,
    }
}

async fn smtp_login<S>(
    io: &mut S,
    initial: Option<String>,
    session: &Session,
    peer: SocketAddr,
    shutdown: &CancellationToken,
    state: &mut State,
) -> Action
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let user_b64 = if let Some(initial) = initial {
        initial
    } else if !send(io, "334 VXNlcm5hbWU6\r\n", session.command_timeout).await {
        return Action::Stop;
    } else {
        let Command::Line(line) = read_command(io, session.command_timeout, shutdown).await else {
            return Action::Stop;
        };
        line
    };
    let Some(user) = crate::access::base64_decode(&user_b64).and_then(|bytes| utf8_clean(&bytes))
    else {
        return fail_line(io, state, session, "535 nginr\r\n").await;
    };
    if !send(io, "334 UGFzc3dvcmQ6\r\n", session.command_timeout).await {
        return Action::Stop;
    }
    let Command::Line(pass_b64) = read_command(io, session.command_timeout, shutdown).await else {
        return Action::Stop;
    };
    let Some(pass) = crate::access::base64_decode(&pass_b64).and_then(|bytes| utf8_clean(&bytes))
    else {
        return fail_line(io, state, session, "535 nginr\r\n").await;
    };
    let attempt = Attempt {
        prelude: format!("AUTH LOGIN\r\n{user_b64}\r\n{pass_b64}\r\n").into_bytes(),
        method: "login",
        user,
        pass,
        protocol: "smtp",
    };
    login(io, session, peer, shutdown, attempt, "535 nginr\r\n").await
}

async fn smtp_plain<S>(
    io: &mut S,
    initial: Option<String>,
    session: &Session,
    peer: SocketAddr,
    shutdown: &CancellationToken,
    state: &mut State,
) -> Action
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let raw = if let Some(initial) = initial {
        initial
    } else if !send(io, "334\r\n", session.command_timeout).await {
        return Action::Stop;
    } else {
        let Command::Line(line) = read_command(io, session.command_timeout, shutdown).await else {
            return Action::Stop;
        };
        line
    };
    let Some((user, pass)) = decode_plain(&raw) else {
        return fail_line(io, state, session, "535 nginr\r\n").await;
    };
    let attempt = Attempt {
        prelude: format!("AUTH PLAIN {raw}\r\n").into_bytes(),
        method: "plain",
        user,
        pass,
        protocol: "smtp",
    };
    login(io, session, peer, shutdown, attempt, "535 nginr\r\n").await
}

async fn login<S>(
    io: &mut S,
    session: &Session,
    peer: SocketAddr,
    shutdown: &CancellationToken,
    attempt: Attempt,
    reject: &str,
) -> Action
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some(backend) = auth_exchange(session, peer, &attempt, shutdown).await else {
        let _ = send(io, reject, session.command_timeout).await;
        return Action::Stop;
    };
    let connected = tokio::select! {
        () = shutdown.cancelled() => None,
        result = timeout(session.command_timeout, TcpStream::connect(backend)) => {
            result.ok().and_then(Result::ok)
        }
    };
    let Some(mut upstream) = connected else {
        let _ = send(io, reject, session.command_timeout).await;
        return Action::Stop;
    };
    crate::http::disable_nagle(&upstream);
    let wrote = timeout(
        session.command_timeout,
        upstream.write_all(&attempt.prelude),
    )
    .await;
    if !matches!(wrote, Ok(Ok(()))) {
        let _ = send(io, reject, session.command_timeout).await;
        return Action::Stop;
    }
    splice(io, &mut upstream, session.proxy_timeout, shutdown).await;
    Action::Stop
}

async fn auth_exchange(
    session: &Session,
    peer: SocketAddr,
    attempt: &Attempt,
    shutdown: &CancellationToken,
) -> Option<SocketAddr> {
    if shutdown.is_cancelled() || !header_safe(&attempt.user) || !header_safe(&attempt.pass) {
        return None;
    }
    let request = auth_request(session, peer, attempt)?;
    let deadline = tokio::time::Instant::now() + session.auth_timeout;
    let mut stream = tokio::select! {
        () = shutdown.cancelled() => return None,
        result = timeout_at(deadline, TcpStream::connect(session.auth_addr)) => {
            result.ok()?.ok()?
        }
    };
    crate::http::disable_nagle(&stream);
    timeout_at(deadline, stream.write_all(&request))
        .await
        .ok()?
        .ok()?;
    let head = read_http_head(&mut stream, deadline).await?;
    let (status, headers) = parse_status(&head)?;
    if status != 200 {
        return None;
    }
    if header_value(&headers, "Auth-Status")? != "OK" {
        return None;
    }
    let server = header_value(&headers, "Auth-Server")?;
    let port = header_value(&headers, "Auth-Port")?;
    let ip: IpAddr = server.parse().ok()?;
    let port: u16 = port.parse().ok()?;
    if port == 0 {
        return None;
    }
    Some(SocketAddr::new(ip, port))
}

fn auth_request(session: &Session, peer: SocketAddr, attempt: &Attempt) -> Option<Vec<u8>> {
    if session
        .auth_path
        .bytes()
        .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
    {
        return None;
    }
    let mut out = Vec::new();
    push_line(&mut out, &format!("GET {} HTTP/1.1", session.auth_path));
    push_line(&mut out, &format!("Host: {}", session.auth_host));
    push_line(&mut out, &format!("Auth-Method: {}", attempt.method));
    push_line(&mut out, &format!("Auth-User: {}", attempt.user));
    push_line(&mut out, &format!("Auth-Pass: {}", attempt.pass));
    push_line(&mut out, &format!("Auth-Protocol: {}", attempt.protocol));
    push_line(&mut out, "Auth-Login-Attempt: 1");
    push_line(&mut out, &format!("Client-IP: {}", peer.ip()));
    push_line(&mut out, "Connection: close");
    out.extend(b"\r\n");
    Some(out)
}

fn push_line(out: &mut Vec<u8>, line: &str) {
    out.extend(line.as_bytes());
    out.extend(b"\r\n");
}

async fn read_http_head<S>(io: &mut S, deadline: tokio::time::Instant) -> Option<Vec<u8>>
where
    S: AsyncRead + Unpin,
{
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while buf.len() < MAX_HEAD {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return None;
        }
        match timeout(left, io.read(&mut byte)).await {
            Ok(Ok(1)) => {
                buf.push(byte[0]);
                if buf.ends_with(b"\r\n\r\n") {
                    return Some(buf);
                }
            }
            _ => return None,
        }
    }
    None
}

fn parse_status(head: &[u8]) -> Option<(u16, Vec<(String, String)>)> {
    let text = std::str::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next()?;
    let mut parts = status_line.split(' ');
    let version = parts.next()?;
    if !version.starts_with("HTTP/1.") {
        return None;
    }
    let code: u16 = parts.next()?.parse().ok()?;
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':')?;
        if headers.len() >= 64 {
            return None;
        }
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }
    Some((code, headers))
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

async fn splice<C, U>(
    client: &mut C,
    upstream: &mut U,
    limit: Duration,
    shutdown: &CancellationToken,
) where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    tokio::select! {
        () = shutdown.cancelled() => {}
        _ = timeout(limit, tokio::io::copy_bidirectional(client, upstream)) => {}
    }
}

async fn send<S>(io: &mut S, text: &str, limit: Duration) -> bool
where
    S: AsyncWrite + Unpin,
{
    let write = timeout(limit, async {
        io.write_all(text.as_bytes()).await?;
        io.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await;
    matches!(write, Ok(Ok(())))
}

async fn fail_line<S>(io: &mut S, state: &mut State, session: &Session, line: &str) -> Action
where
    S: AsyncWrite + Unpin,
{
    let wrote = send(io, line, session.command_timeout).await;
    state.errors = state.errors.saturating_add(1);
    if !wrote || state.errors >= session.max_errors {
        Action::Stop
    } else {
        Action::Continue
    }
}

async fn read_command<S>(io: &mut S, limit: Duration, shutdown: &CancellationToken) -> Command
where
    S: AsyncRead + Unpin,
{
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let read = tokio::select! {
            () = shutdown.cancelled() => return Command::End,
            result = timeout(limit, io.read(&mut byte)) => result,
        };
        match read {
            Ok(Ok(1)) => {
                buf.push(byte[0]);
                if buf.ends_with(b"\r\n") {
                    buf.truncate(buf.len() - 2);
                    if buf.len() > MAX_COMMAND {
                        return Command::TooLong;
                    }
                    return match String::from_utf8(buf) {
                        Ok(text) => Command::Line(text),
                        Err(_) => Command::Line(String::new()),
                    };
                }
                // 8 КиБ текста и ещё один `\r`, пока не пришёл `\n`.
                if buf.len() > MAX_COMMAND + 1 {
                    return Command::TooLong;
                }
            }
            _ => return Command::End,
        }
    }
}

fn tls_offer(session: &Session, secure: bool) -> bool {
    !secure && matches!(session.starttls, StartTls::On | StartTls::Only)
}

fn clear_blocked(session: &Session, secure: bool) -> bool {
    !secure && session.starttls == StartTls::Only
}

fn ehlo_text(session: &Session, secure: bool) -> String {
    let mut text = String::from("250-nginr\r\n");
    if tls_offer(session, secure) {
        text.push_str("250-STARTTLS\r\n");
    }
    text.push_str("250 AUTH LOGIN PLAIN\r\n");
    text
}

fn imap_tag(tag: &str) -> &str {
    if tag
        .bytes()
        .all(|byte| byte.is_ascii_graphic() && byte != b'*')
    {
        tag
    } else {
        "*"
    }
}

fn imap_tokens(line: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut rest = line;
    loop {
        rest = rest.trim_start_matches(' ');
        if rest.is_empty() {
            return Some(out);
        }
        if let Some(stripped) = rest.strip_prefix('"') {
            let (token, next) = quoted(stripped)?;
            if !next.is_empty() && !next.starts_with(' ') {
                return None;
            }
            out.push(token);
            rest = next;
            continue;
        }
        let end = rest.find(' ').unwrap_or(rest.len());
        let token = &rest[..end];
        if token.is_empty() || token.bytes().any(|byte| byte < 0x20) {
            return None;
        }
        out.push(token.to_string());
        rest = &rest[end..];
    }
}

fn quoted(input: &str) -> Option<(String, &str)> {
    let mut chars = input.chars();
    let mut out = String::new();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some((out, chars.as_str())),
            '\\' => out.push(chars.next()?),
            ch if (ch as u32) >= 0x20 => out.push(ch),
            _ => return None,
        }
    }
    None
}

fn split_cmd(line: &str) -> (&str, &str) {
    let line = line.trim_start_matches(' ');
    match line.split_once(' ') {
        Some((command, rest)) => (command, rest.trim_start_matches(' ')),
        None => (line, ""),
    }
}

fn decode_plain(raw: &str) -> Option<(String, String)> {
    let bytes = crate::access::base64_decode(raw)?;
    let mut parts = bytes.split(|byte| *byte == 0);
    let first = parts.next()?;
    let second = parts.next()?;
    let third = parts.next();
    if parts.next().is_some() {
        return None;
    }
    let (user, pass) = if let Some(third) = third {
        (second, third)
    } else {
        (first, second)
    };
    Some((utf8_clean(user)?, utf8_clean(pass)?))
}

fn utf8_clean(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    if !header_safe(text) {
        return None;
    }
    Some(text.to_string())
}

fn header_safe(value: &str) -> bool {
    value.bytes().all(|byte| (0x20..0x7f).contains(&byte))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicU32};
    use std::sync::Mutex;

    use super::*;
    use tokio::net::TcpStream;

    fn pass_sample() -> &'static str {
        "s3cret-mail"
    }

    #[derive(Clone)]
    struct Seen {
        hits: Arc<AtomicU32>,
        reached: Arc<AtomicBool>,
        pass_ok: Arc<AtomicBool>,
        method: Arc<Mutex<String>>,
        user: Arc<Mutex<String>>,
        protocol: Arc<Mutex<String>>,
        attempt: Arc<Mutex<String>>,
        client_ip: Arc<Mutex<String>>,
    }

    struct Lab {
        auth_addr: SocketAddr,
        seen: Seen,
        stop: CancellationToken,
        auth_task: tokio::task::JoinHandle<()>,
        backend_task: tokio::task::JoinHandle<()>,
    }

    impl Lab {
        async fn open(status: &'static str) -> Self {
            let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let backend_addr = backend.local_addr().unwrap();
            let auth = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let auth_addr = auth.local_addr().unwrap();
            let seen = Seen {
                hits: Arc::new(AtomicU32::new(0)),
                reached: Arc::new(AtomicBool::new(false)),
                pass_ok: Arc::new(AtomicBool::new(false)),
                method: Arc::new(Mutex::new(String::new())),
                user: Arc::new(Mutex::new(String::new())),
                protocol: Arc::new(Mutex::new(String::new())),
                attempt: Arc::new(Mutex::new(String::new())),
                client_ip: Arc::new(Mutex::new(String::new())),
            };
            let stop = CancellationToken::new();
            let backend_task = spawn_backend(
                backend,
                Arc::clone(&seen.hits),
                Arc::clone(&seen.reached),
                stop.clone(),
            );
            let auth_task = spawn_auth(auth, backend_addr, status, seen.clone(), stop.clone());
            Self {
                auth_addr,
                seen,
                stop,
                auth_task,
                backend_task,
            }
        }

        async fn shutdown(self) {
            self.stop.cancel();
            let _ = self.auth_task.await;
            let _ = self.backend_task.await;
        }
    }

    impl Seen {
        fn text(&self, slot: &Mutex<String>) -> String {
            slot.lock().unwrap_or_else(|err| err.into_inner()).clone()
        }
    }

    fn spawn_backend(
        listener: TcpListener,
        hits: Arc<AtomicU32>,
        reached: Arc<AtomicBool>,
        stop: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = stop.cancelled() => break,
                    result = listener.accept() => result,
                };
                let Ok((mut socket, _)) = accepted else {
                    break;
                };
                hits.fetch_add(1, Ordering::SeqCst);
                let mut buf = vec![0u8; 1024];
                let n = match timeout(Duration::from_secs(2), socket.read(&mut buf)).await {
                    Ok(Ok(n)) => n,
                    _ => 0,
                };
                if n > 0 {
                    reached.store(login_marker(&buf[..n]), Ordering::SeqCst);
                }
                let _ = socket.write_all(b"READY\r\n").await;
                let _ = timeout(Duration::from_secs(3), socket.read(&mut buf)).await;
            }
        })
    }

    fn login_marker(buf: &[u8]) -> bool {
        let has = |needle: &[u8]| buf.windows(needle.len()).any(|window| window == needle);
        has(b"LOGIN alice") || has(b"USER alice") || has(b"AUTH LOGIN") || has(b"AUTH PLAIN")
    }

    fn spawn_auth(
        listener: TcpListener,
        backend: SocketAddr,
        status: &'static str,
        seen: Seen,
        stop: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let body = format!(
            "HTTP/1.1 200 OK\r\nAuth-Status: {status}\r\nAuth-Server: {}\r\nAuth-Port: {}\r\nConnection: close\r\n\r\n",
            backend.ip(),
            backend.port()
        )
        .into_bytes();
        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = stop.cancelled() => break,
                    result = listener.accept() => result,
                };
                let Ok((mut socket, _)) = accepted else {
                    break;
                };
                let mut buf = Vec::new();
                let mut byte = [0u8; 1];
                while buf.len() < 8192 {
                    match timeout(Duration::from_secs(2), socket.read(&mut byte)).await {
                        Ok(Ok(1)) => {
                            buf.push(byte[0]);
                            if buf.ends_with(b"\r\n\r\n") {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
                if let Ok(text) = std::str::from_utf8(&buf) {
                    note_auth(text, &seen);
                }
                let _ = socket.write_all(&body).await;
            }
        })
    }

    fn note_auth(text: &str, seen: &Seen) {
        let pass = header_of(text, "Auth-Pass");
        seen.pass_ok
            .store(pass == Some(pass_sample()), Ordering::SeqCst);
        store(&seen.method, header_of(text, "Auth-Method").unwrap_or(""));
        store(&seen.user, header_of(text, "Auth-User").unwrap_or(""));
        store(
            &seen.protocol,
            header_of(text, "Auth-Protocol").unwrap_or(""),
        );
        store(
            &seen.attempt,
            header_of(text, "Auth-Login-Attempt").unwrap_or(""),
        );
        store(&seen.client_ip, header_of(text, "Client-IP").unwrap_or(""));
    }

    fn store(slot: &Mutex<String>, value: &str) {
        *slot.lock().unwrap_or_else(|err| err.into_inner()) = value.to_string();
    }

    fn header_of<'a>(text: &'a str, name: &str) -> Option<&'a str> {
        for line in text.split("\r\n") {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            if key.eq_ignore_ascii_case(name) {
                return Some(value.trim());
            }
        }
        None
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

    fn mail_conf(protocol: &str, auth: SocketAddr, extra: &str) -> String {
        format!(
            "events {{ worker_connections 32; }}\nmail {{\nauth_http http://{auth}/auth;\nserver {{\nlisten 127.0.0.1:0;\nprotocol {protocol};\ntimeout 5s;\nproxy_timeout 5s;\nauth_http_timeout 5s;\n{extra}}}\n}}\n"
        )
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

    async fn read_line<S>(io: &mut S) -> String
    where
        S: AsyncRead + Unpin,
    {
        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        let end = std::time::Instant::now() + Duration::from_secs(4);
        while std::time::Instant::now() < end && buf.len() < 1024 {
            let left = end.saturating_duration_since(std::time::Instant::now());
            match timeout(left, io.read(&mut byte)).await {
                Ok(Ok(1)) => {
                    buf.push(byte[0]);
                    if buf.ends_with(b"\r\n") {
                        buf.truncate(buf.len() - 2);
                        return String::from_utf8_lossy(&buf).into_owned();
                    }
                }
                _ => break,
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    fn assert_auth(seen: &Seen, method: &str, protocol: &str) {
        assert_eq!(seen.text(&seen.method), method);
        assert_eq!(seen.text(&seen.user), "alice");
        assert_eq!(seen.text(&seen.protocol), protocol);
        assert_eq!(seen.text(&seen.attempt), "1");
        assert_eq!(seen.text(&seen.client_ip), "127.0.0.1");
        assert!(
            seen.pass_ok.load(Ordering::SeqCst),
            "пароль не дошёл до auth_http"
        );
    }

    #[tokio::test]
    async fn imap_login_reaches_backend() {
        let lab = Lab::open("OK").await;
        let running = Running::boot(&mail_conf("imap", lab.auth_addr, "")).await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        assert_eq!(read_line(&mut client).await, "* OK nginr");
        let pass = pass_sample();
        client
            .write_all(format!("a1 LOGIN alice {pass}\r\n").as_bytes())
            .await
            .unwrap();
        assert_eq!(read_line(&mut client).await, "READY");
        assert!(lab.seen.reached.load(Ordering::SeqCst), "LOGIN не дошёл");
        assert_auth(&lab.seen, "plain", "imap");
        assert_eq!(lab.seen.hits.load(Ordering::SeqCst), 1);
        running.stop().await;
        lab.shutdown().await;
    }

    #[tokio::test]
    async fn pop3_user_pass_reaches_backend() {
        let lab = Lab::open("OK").await;
        let running = Running::boot(&mail_conf("pop3", lab.auth_addr, "")).await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        assert_eq!(read_line(&mut client).await, "+OK nginr");
        client.write_all(b"USER alice\r\n").await.unwrap();
        assert_eq!(read_line(&mut client).await, "+OK");
        let pass = pass_sample();
        client
            .write_all(format!("PASS {pass}\r\n").as_bytes())
            .await
            .unwrap();
        assert_eq!(read_line(&mut client).await, "READY");
        assert!(lab.seen.reached.load(Ordering::SeqCst), "USER не дошёл");
        assert_auth(&lab.seen, "plain", "pop3");
        running.stop().await;
        lab.shutdown().await;
    }

    #[tokio::test]
    async fn smtp_auth_login_reaches_backend() {
        let lab = Lab::open("OK").await;
        let running = Running::boot(&mail_conf("smtp", lab.auth_addr, "")).await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        assert_eq!(read_line(&mut client).await, "220 nginr");
        client.write_all(b"EHLO client\r\n").await.unwrap();
        let first = read_line(&mut client).await;
        assert!(first.starts_with("250-"), "нет приветствия EHLO");
        let done = read_line(&mut client).await;
        assert!(done.starts_with("250 "), "EHLO не закончился");
        client.write_all(b"AUTH LOGIN\r\n").await.unwrap();
        assert!(
            read_line(&mut client).await.starts_with("334"),
            "нет запроса имени"
        );
        let user = crate::access::base64_encode(b"alice");
        client
            .write_all(format!("{user}\r\n").as_bytes())
            .await
            .unwrap();
        assert!(
            read_line(&mut client).await.starts_with("334"),
            "нет запроса пароля"
        );
        let pass = crate::access::base64_encode(pass_sample().as_bytes());
        client
            .write_all(format!("{pass}\r\n").as_bytes())
            .await
            .unwrap();
        assert_eq!(read_line(&mut client).await, "READY");
        assert!(
            lab.seen.reached.load(Ordering::SeqCst),
            "AUTH LOGIN не дошёл"
        );
        assert_auth(&lab.seen, "login", "smtp");
        running.stop().await;
        lab.shutdown().await;
    }

    #[tokio::test]
    async fn wrong_auth_status_does_not_connect() {
        let lab = Lab::open("ERR").await;
        let running = Running::boot(&mail_conf("imap", lab.auth_addr, "")).await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        assert_eq!(read_line(&mut client).await, "* OK nginr");
        let pass = pass_sample();
        client
            .write_all(format!("a1 LOGIN alice {pass}\r\n").as_bytes())
            .await
            .unwrap();
        let line = read_line(&mut client).await;
        assert!(line.starts_with("a1 NO"), "ожидался отказ");
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(lab.seen.hits.load(Ordering::SeqCst), 0);
        assert!(!lab.seen.reached.load(Ordering::SeqCst));
        running.stop().await;
        lab.shutdown().await;
    }

    #[tokio::test]
    async fn starttls_only_rejects_login_until_handshake() {
        let lab = Lab::open("OK").await;
        let issued = issue_cert();
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, &issued.cert_pem).unwrap();
        std::fs::write(&key, &issued.key_pem).unwrap();
        let extra = format!(
            "starttls only;\nssl_certificate \"{}\";\nssl_certificate_key \"{}\";\nssl_protocols TLSv1.2 TLSv1.3;\n",
            slash(&cert),
            slash(&key)
        );
        let running = Running::boot(&mail_conf("imap", lab.auth_addr, &extra)).await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        assert_eq!(read_line(&mut client).await, "* OK nginr");
        let pass = pass_sample();
        client
            .write_all(format!("a1 LOGIN alice {pass}\r\n").as_bytes())
            .await
            .unwrap();
        let denied = read_line(&mut client).await;
        assert!(
            denied.starts_with("a1 NO"),
            "логин до рукопожатия не отвергнут"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(lab.seen.hits.load(Ordering::SeqCst), 0);
        client.write_all(b"a2 STARTTLS\r\n").await.unwrap();
        let ready = read_line(&mut client).await;
        assert!(ready.starts_with("a2 OK"), "STARTTLS не принят");
        let connector = mail_connector(issued.der);
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut tls = connector.connect(name, client).await.unwrap();
        tls.write_all(format!("a3 LOGIN alice {pass}\r\n").as_bytes())
            .await
            .unwrap();
        assert_eq!(read_line(&mut tls).await, "READY");
        assert!(
            lab.seen.reached.load(Ordering::SeqCst),
            "LOGIN после STARTTLS не дошёл"
        );
        assert_auth(&lab.seen, "plain", "imap");
        assert_eq!(lab.seen.hits.load(Ordering::SeqCst), 1);
        running.stop().await;
        lab.shutdown().await;
    }

    #[tokio::test]
    async fn long_command_closes_without_crash() {
        let lab = Lab::open("OK").await;
        let running = Running::boot(&mail_conf("imap", lab.auth_addr, "")).await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        assert_eq!(read_line(&mut client).await, "* OK nginr");
        let mut big = vec![b'A'; MAX_COMMAND + 1];
        big.extend(b"\r\n");
        let _ = client.write_all(&big).await;
        let mut buf = [0u8; 8];
        let _ = timeout(Duration::from_secs(2), client.read(&mut buf)).await;
        drop(client);
        let mut again = TcpStream::connect(running.addr).await.unwrap();
        assert_eq!(read_line(&mut again).await, "* OK nginr");
        running.stop().await;
        lab.shutdown().await;
    }

    struct Issued {
        cert_pem: String,
        key_pem: String,
        der: CertificateDer<'static>,
    }

    fn issue_cert() -> Issued {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::KeyEncipherment,
        ];
        let cert = params.self_signed(&key).unwrap();
        Issued {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
            der: CertificateDer::from(cert.der().to_vec()),
        }
    }

    fn slash(path: &Path) -> String {
        path.display().to_string().replace('\\', "/")
    }

    fn mail_connector(der: CertificateDer<'static>) -> tokio_rustls::TlsConnector {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(der).unwrap();
        let config = rustls::ClientConfig::builder_with_provider(crate::tls::ring_provider())
            .with_protocol_versions(&[&TLS12, &TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tokio_rustls::TlsConnector::from(Arc::new(config))
    }

    #[test]
    fn plain_splits_user() {
        let raw = crate::access::base64_encode(b"\0alice\0secret");
        let (user, pass) = decode_plain(&raw).unwrap();
        assert_eq!(user, "alice");
        assert_eq!(pass.len(), 6);
    }

    #[test]
    fn xclient_is_not_accepted() {
        let err = load_err(
            "events { worker_connections 8; } mail { server { listen 127.0.0.1:9; protocol imap; auth_http http://127.0.0.1:9/a; xclient on; } }\n",
        );
        assert!(err.contains("xclient"), "{err}");
        assert!(err.contains("ещё не принимается"), "{err}");
    }

    #[test]
    fn buffer_directive_is_unknown() {
        let err = load_err(
            "events { worker_connections 8; } mail { server { listen 127.0.0.1:9; protocol imap; auth_http http://127.0.0.1:9/a; imap_client_buffer 4k; } }\n",
        );
        assert!(err.contains("неизвестная директива"), "{err}");
        assert!(err.contains("imap_client_buffer"), "{err}");
        assert!(!err.contains("ещё не принимается"), "{err}");
        let ssl = load_err(
            "events { worker_connections 8; } mail { server { listen 127.0.0.1:9; protocol imap; auth_http http://127.0.0.1:9/a; ssl_conf_command Options x; } }\n",
        );
        assert!(ssl.contains("неизвестная директива"), "{ssl}");
        assert!(ssl.contains("ssl_conf_command"), "{ssl}");
    }

    #[test]
    fn https_auth_and_missing_protocol_fail() {
        let https = load_err(
            "events { worker_connections 8; } mail { server { listen 127.0.0.1:9; protocol imap; auth_http https://127.0.0.1:9/a; } }\n",
        );
        assert!(https.contains("auth_http"), "{https}");
        assert!(https.contains("ещё не принимается"), "{https}");
        let missing = load_err(
            "events { worker_connections 8; } mail { server { listen 127.0.0.1:9; auth_http http://127.0.0.1:9/a; } }\n",
        );
        assert!(missing.contains("protocol"), "{missing}");
    }

    #[test]
    fn smtp_server_name_greeting_matches_nginx() {
        assert_eq!(super::smtp_greeting(None), "220 nginr\r\n");
        assert_eq!(
            super::smtp_greeting(Some("compare.local")),
            "220 compare.local ESMTP ready\r\n"
        );
        let loaded = load_err(
            "events { worker_connections 8; } mail { server { listen 127.0.0.1:9; protocol smtp; server_name compare.local; auth_http http://127.0.0.1:9/a; } }\n",
        );
        assert!(loaded.is_empty(), "{loaded}");
    }
}
