use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32};
use std::sync::Mutex;
use std::task::{Context, Poll};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::version::{TLS12, TLS13};

use super::*;
use tokio::io::ReadBuf;
use tokio::net::{TcpStream, UdpSocket};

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
    raw_request: Arc<Mutex<String>>,
}

struct Lab {
    auth_addr: SocketAddr,
    seen: Seen,
    stop: CancellationToken,
    auth_task: tokio::task::JoinHandle<()>,
    backend_task: tokio::task::JoinHandle<()>,
}

fn fresh_seen() -> Seen {
    Seen {
        hits: Arc::new(AtomicU32::new(0)),
        reached: Arc::new(AtomicBool::new(false)),
        pass_ok: Arc::new(AtomicBool::new(false)),
        method: Arc::new(Mutex::new(String::new())),
        user: Arc::new(Mutex::new(String::new())),
        protocol: Arc::new(Mutex::new(String::new())),
        attempt: Arc::new(Mutex::new(String::new())),
        client_ip: Arc::new(Mutex::new(String::new())),
        raw_request: Arc::new(Mutex::new(String::new())),
    }
}

impl Lab {
    async fn open(status: &'static str) -> Self {
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let auth = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let auth_addr = auth.local_addr().unwrap();
        let seen = fresh_seen();
        let stop = CancellationToken::new();
        let backend_task = spawn_backend(
            backend,
            Arc::clone(&seen.hits),
            Arc::clone(&seen.reached),
            stop.clone(),
            Arc::clone(&seen.protocol),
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
    protocol: Arc<Mutex<String>>,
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
            let proto = protocol
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .clone();
            mock_backend_session(&mut socket, &proto, &reached).await;
            let _ = socket.write_all(b"READY\r\n").await;
            let mut buf = vec![0u8; 1024];
            let _ = timeout(Duration::from_secs(2), socket.read(&mut buf)).await;
        }
    })
}

async fn mock_read_line(socket: &mut TcpStream, limit: Duration) -> Option<String> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match timeout(limit, socket.read(&mut byte)).await {
            Ok(Ok(1)) => {
                buf.push(byte[0]);
                if buf.ends_with(b"\r\n") {
                    buf.truncate(buf.len() - 2);
                    return Some(String::from_utf8_lossy(&buf).into_owned());
                }
                if buf.len() > 4096 {
                    return None;
                }
            }
            _ => return None,
        }
    }
}

/// M7-совместимый mock backend: сначала приветствие, затем nginx-style
/// диалог nginr (EHLO/XCLIENT/replay/AUTH PLAIN, USER/PASS или IMAP-литералы),
/// и только потом `READY` как полезная нагрузка туннеля. Протокол известен из
/// Auth-Protocol, который auth_http получил до подключения к backend.
async fn mock_backend_session(socket: &mut TcpStream, protocol: &str, reached: &AtomicBool) {
    let mut seen: Vec<u8> = Vec::new();
    let note = |seen: &mut Vec<u8>, line: &str| {
        seen.extend_from_slice(line.as_bytes());
        seen.extend_from_slice(b"\r\n");
        if login_marker(seen) {
            reached.store(true, Ordering::SeqCst);
        }
    };
    let limit = Duration::from_secs(2);
    match protocol {
        "smtp" => {
            let _ = socket.write_all(b"220 mock ESMTP\r\n").await;
            let Some(first) = mock_read_line(socket, limit).await else {
                return;
            };
            note(&mut seen, &first);
            let _ = socket.write_all(b"250 mock\r\n").await;
            let Some(second) = mock_read_line(socket, limit).await else {
                return;
            };
            note(&mut seen, &second);
            let upper = second.to_ascii_uppercase();
            if upper.starts_with("XCLIENT") {
                let _ = socket.write_all(b"250 mock\r\n").await;
                let Some(third) = mock_read_line(socket, limit).await else {
                    return;
                };
                note(&mut seen, &third);
                let upper = third.to_ascii_uppercase();
                if upper.starts_with("EHLO") || upper.starts_with("HELO") {
                    let _ = socket.write_all(b"250 mock\r\n").await;
                } else if upper.starts_with("AUTH PLAIN") {
                    let _ = socket.write_all(b"235 2.0.0 OK\r\n").await;
                }
            } else if upper.starts_with("AUTH PLAIN") {
                let _ = socket.write_all(b"235 2.0.0 OK\r\n").await;
            }
        }
        "pop3" => {
            let _ = socket.write_all(b"+OK mock\r\n").await;
            for _ in 0..2 {
                let Some(line) = mock_read_line(socket, limit).await else {
                    return;
                };
                note(&mut seen, &line);
                let _ = socket.write_all(b"+OK\r\n").await;
            }
        }
        _ => {
            let _ = socket.write_all(b"* OK mock\r\n").await;
            let Some(line) = mock_read_line(socket, limit).await else {
                return;
            };
            note(&mut seen, &line);
            let tag = line.split(' ').next().unwrap_or("a1").to_string();
            let _ = socket.write_all(b"+ \r\n").await;
            let Some(line) = mock_read_line(socket, limit).await else {
                return;
            };
            note(&mut seen, &line);
            let _ = socket.write_all(b"+ \r\n").await;
            let Some(line) = mock_read_line(socket, limit).await else {
                return;
            };
            note(&mut seen, &line);
            let _ = socket.write_all(format!("{tag} OK\r\n").as_bytes()).await;
        }
    }
}

fn login_marker(buf: &[u8]) -> bool {
    let has = |needle: &[u8]| buf.windows(needle.len()).any(|window| window == needle);
    has(b"LOGIN alice")
        || has(b"LOGIN=alice")
        || has(b"USER alice")
        || (has(b"LOGIN {5}") && has(b"alice"))
        || has(b"AUTH LOGIN")
        || has(b"AUTH PLAIN")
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
    store(&seen.raw_request, text);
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

/// Все значения заголовка (повторы сохраняются в порядке отправки).
fn header_values<'a>(text: &'a str, name: &str) -> Vec<&'a str> {
    text.split("\r\n")
        .filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name).then(|| value.trim())
        })
        .collect()
}

fn percent_decode(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hex = |byte: u8| (byte as char).to_digit(16);
            if let (Some(high), Some(low)) = (hex(bytes[index + 1]), hex(bytes[index + 2])) {
                out.push((high * 16 + low) as u8);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    out
}

struct Running {
    addr: SocketAddr,
    addrs: Vec<SocketAddr>,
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
        let addrs = server.local_addrs();
        let shutdown = CancellationToken::new();
        let token = shutdown.clone();
        let task = tokio::spawn(async move {
            server.serve(token).await.unwrap();
        });
        Self {
            addr,
            addrs,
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
    mail_conf_listen(protocol, auth, "listen 127.0.0.1:0;", extra)
}

fn mail_conf_listen(protocol: &str, auth: SocketAddr, listen: &str, extra: &str) -> String {
    format!(
        "events {{ worker_connections 32; }}\nmail {{\nauth_http http://{auth}/auth;\nserver {{\n{listen}\nprotocol {protocol};\ntimeout 5s;\nproxy_timeout 5s;\nauth_http_timeout 5s;\n{extra}}}\n}}\n"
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
    assert_eq!(read_line(&mut client).await, "a1 OK");
    assert_eq!(read_line(&mut client).await, "READY");
    assert!(lab.seen.reached.load(Ordering::SeqCst), "LOGIN не дошёл");
    assert_auth(&lab.seen, "plain", "imap");
    assert_eq!(lab.seen.hits.load(Ordering::SeqCst), 1);
    running.stop().await;
    lab.shutdown().await;
}

// ---------- M2: исходящий proxy_protocol on|off в backend ----------

struct M2Backend {
    addr: SocketAddr,
    captured: Arc<Mutex<Vec<u8>>>,
    stop: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl M2Backend {
    async fn start(protocol: Protocol) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_loop = Arc::clone(&captured);
        let stop = CancellationToken::new();
        let stop_loop = stop.clone();
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = stop_loop.cancelled() => break,
                    result = listener.accept() => result,
                };
                let Ok((mut socket, _)) = accepted else {
                    break;
                };
                let captured = Arc::clone(&captured_loop);
                tokio::spawn(async move {
                    // M7: backend приветствует первым, затем отвечает на
                    // nginx-style диалог nginr (EHLO/XCLIENT/replay,
                    // USER/PASS, IMAP-литералы). Все полученные байты
                    // записываются в captured.
                    match protocol {
                        Protocol::Smtp => {
                            let _ = socket.write_all(b"220 mock ESMTP\r\n").await;
                            let Some(_) = m2_capture_non_proxy_line(&mut socket, &captured).await
                            else {
                                return;
                            };
                            let _ = socket.write_all(b"250 mock\r\n").await;
                            let Some(second) =
                                m2_capture_non_proxy_line(&mut socket, &captured).await
                            else {
                                return;
                            };
                            if second.to_ascii_uppercase().starts_with("XCLIENT") {
                                let _ = socket.write_all(b"250 mock\r\n").await;
                                let Some(_) =
                                    m2_capture_non_proxy_line(&mut socket, &captured).await
                                else {
                                    return;
                                };
                                let _ = socket.write_all(b"250 mock\r\n").await;
                            }
                        }
                        Protocol::Pop3 => {
                            let _ = socket.write_all(b"+OK mock\r\n").await;
                            for _ in 0..2 {
                                let Some(_) =
                                    m2_capture_non_proxy_line(&mut socket, &captured).await
                                else {
                                    return;
                                };
                                let _ = socket.write_all(b"+OK\r\n").await;
                            }
                        }
                        Protocol::Imap => {
                            let _ = socket.write_all(b"* OK mock\r\n").await;
                            let Some(first) =
                                m2_capture_non_proxy_line(&mut socket, &captured).await
                            else {
                                return;
                            };
                            let tag = first.split(' ').next().unwrap_or("a1").to_string();
                            let _ = socket.write_all(b"+ \r\n").await;
                            let Some(_) = m2_capture_non_proxy_line(&mut socket, &captured).await
                            else {
                                return;
                            };
                            let _ = socket.write_all(b"+ \r\n").await;
                            let Some(_) = m2_capture_non_proxy_line(&mut socket, &captured).await
                            else {
                                return;
                            };
                            let _ = socket.write_all(format!("{tag} OK\r\n").as_bytes()).await;
                        }
                    }
                    let _ = socket.write_all(b"READY\r\n").await;
                    let mut buf = [0u8; 1024];
                    let _ = timeout(Duration::from_secs(2), socket.read(&mut buf)).await;
                });
            }
        });
        Self {
            addr,
            captured,
            stop,
            task,
        }
    }

    fn captured(&self) -> Vec<u8> {
        self.captured
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    async fn stop(self) {
        self.stop.cancel();
        let _ = self.task.await;
    }
}

async fn m2_capture_line(socket: &mut TcpStream, captured: &Arc<Mutex<Vec<u8>>>) -> Option<String> {
    let line = mock_read_line(socket, Duration::from_secs(2)).await?;
    {
        let mut raw = captured.lock().unwrap_or_else(|err| err.into_inner());
        raw.extend_from_slice(line.as_bytes());
        raw.extend_from_slice(b"\r\n");
    }
    Some(line)
}

async fn m2_capture_non_proxy_line(
    socket: &mut TcpStream,
    captured: &Arc<Mutex<Vec<u8>>>,
) -> Option<String> {
    loop {
        let line = m2_capture_line(socket, captured).await?;
        if !line.starts_with("PROXY ") {
            return Some(line);
        }
    }
}

struct FailFirstWrite {
    attempts: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl AsyncRead for FailFirstWrite {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for FailFirstWrite {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.attempts
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(buf.to_vec());
        Poll::Ready(Err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "injected write error",
        )))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[test]
fn mail_proxy_protocol_outgoing_parses_inherits_overrides_and_rejects_invalid() {
    let config = |top: &str, first: &str, second: &str| {
        format!(
            "events {{ worker_connections 8; }}\nmail {{\n{top}\n\
             server {{ listen 127.0.0.1:9; protocol smtp; auth_http http://127.0.0.1:9/a; {first} }}\n\
             server {{ listen 127.0.0.1:10; protocol imap; auth_http http://127.0.0.1:9/b; {second} }}\n}}\n"
        )
    };
    let default = load_ok(&config("", "", ""));
    assert!(!default.mail.doors[0].session.proxy_protocol_out);
    assert!(!default.mail.doors[1].session.proxy_protocol_out);

    let inherited = load_ok(&config("proxy_protocol on;", "", ""));
    assert!(inherited.mail.doors[0].session.proxy_protocol_out);
    assert!(inherited.mail.doors[1].session.proxy_protocol_out);

    let overridden = load_ok(&config("proxy_protocol on;", "proxy_protocol off;", ""));
    assert!(!overridden.mail.doors[0].session.proxy_protocol_out);
    assert!(overridden.mail.doors[1].session.proxy_protocol_out);

    let enabled = load_ok(&config("proxy_protocol off;", "proxy_protocol on;", ""));
    assert!(enabled.mail.doors[0].session.proxy_protocol_out);
    assert!(!enabled.mail.doors[1].session.proxy_protocol_out);

    for directive in [
        "proxy_protocol;",
        "proxy_protocol on off;",
        "proxy_protocol 1;",
        "proxy_protocol yes;",
        "proxy_protocol default;",
    ] {
        let err = load_err(&config("", directive, ""));
        assert!(!err.is_empty(), "accepted invalid directive: {directive}");
        assert!(
            err.contains("proxy_protocol")
                || err.contains("нужен один аргумент")
                || err.contains("on|off"),
            "{directive} -> {err}"
        );
    }
    let duplicate = load_err(&config("", "proxy_protocol on; proxy_protocol off;", ""));
    assert!(duplicate.contains("proxy_protocol"), "{duplicate}");
    assert!(duplicate.contains("повторяется"), "{duplicate}");
}

#[test]
fn mail_proxy_v1_header_formats_families_and_unknown() {
    let peer4: SocketAddr = "203.0.113.9:12345".parse().unwrap();
    let local4: SocketAddr = "127.0.0.1:2525".parse().unwrap();
    assert_eq!(
        String::from_utf8(super::mail_proxy_v1_header(peer4, Some(local4))).unwrap(),
        "PROXY TCP4 203.0.113.9 127.0.0.1 12345 2525\r\n"
    );
    let peer6: SocketAddr = "[2001:db8::9]:23456".parse().unwrap();
    let local6: SocketAddr = "[2001:db8::1]:143".parse().unwrap();
    assert_eq!(
        String::from_utf8(super::mail_proxy_v1_header(peer6, Some(local6))).unwrap(),
        "PROXY TCP6 2001:db8::9 2001:db8::1 23456 143\r\n"
    );
    assert_eq!(
        super::mail_proxy_v1_header(peer4, Some(local6)),
        b"PROXY UNKNOWN\r\n"
    );
    assert_eq!(
        super::mail_proxy_v1_header(peer6, Some(local4)),
        b"PROXY UNKNOWN\r\n"
    );
    assert_eq!(
        super::mail_proxy_v1_header(peer4, None),
        b"PROXY UNKNOWN\r\n"
    );
    assert_eq!(
        super::mail_proxy_v1_header(peer6, None),
        b"PROXY UNKNOWN\r\n"
    );
}

#[tokio::test]
async fn mail_proxy_protocol_outgoing_ipv4_uses_effective_peer_and_listener() {
    let backend = M2Backend::start(Protocol::Smtp).await;
    let auth = AuthLab::open(backend.addr).await;
    let extra = "set_real_ip_from 127.0.0.1;\nproxy_protocol on;\n";
    let text = mail_conf_listen(
        "smtp",
        auth.auth_addr,
        "listen 127.0.0.1:0 proxy_protocol;",
        extra,
    );
    let running = Running::boot(&text).await;
    let listener_port = running.addr.port();
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let incoming = proxy_v1_header("TCP4", "203.0.113.9", "198.51.100.5", 12345, 25);
    client.write_all(incoming.as_bytes()).await.unwrap();
    login_via(&mut client, Protocol::Smtp).await;
    let raw = backend.captured();
    let expected = format!(
        "PROXY TCP4 203.0.113.9 127.0.0.1 12345 {listener_port}\r\n\
         EHLO nginr\r\nXCLIENT ADDR=203.0.113.9 LOGIN=alice NAME=[UNAVAILABLE]\r\nEHLO client\r\n"
    );
    assert!(
        raw.starts_with(expected.as_bytes()),
        "backend получил {:?}, ожидалось начало {:?}",
        String::from_utf8_lossy(&raw),
        expected
    );
    running.stop().await;
    auth.shutdown().await;
    backend.stop().await;
}

/// UDP stub: PTR for 203.0.113.9 and one A answer. Other questions are NODATA.
struct XclientDns {
    addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl XclientDns {
    async fn start(ptr_target: &'static str, a_octets: [u8; 4]) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buffer = [0u8; 512];
            loop {
                let Ok((len, peer)) = socket.recv_from(&mut buffer).await else {
                    break;
                };
                let Some(query) = xclient_dns_query(&buffer[..len]) else {
                    continue;
                };
                let answer = if query.qtype == 12 && query.name == "9.113.0.203.in-addr.arpa" {
                    Some(xclient_dns_name_rdata(
                        &query.name,
                        12,
                        xclient_dns_wire(ptr_target),
                    ))
                } else if query.qtype == 1 && query.name == ptr_target {
                    Some(xclient_dns_name_rdata(&query.name, 1, a_octets.to_vec()))
                } else {
                    None
                };
                let reply = xclient_dns_response(&query, answer.as_deref());
                let _ = socket.send_to(&reply, peer).await;
            }
        });
        Self { addr, task }
    }
}

impl Drop for XclientDns {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct XclientDnsQuery {
    id: u16,
    name: String,
    qtype: u16,
}

fn xclient_dns_wire(name: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    for label in name.split('.') {
        bytes.push(label.len() as u8);
        bytes.extend_from_slice(label.as_bytes());
    }
    bytes.push(0);
    bytes
}

fn xclient_dns_query(packet: &[u8]) -> Option<XclientDnsQuery> {
    if packet.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let mut offset = 12;
    let mut labels = Vec::new();
    loop {
        let len = usize::from(*packet.get(offset)?);
        if len == 0 {
            offset += 1;
            break;
        }
        if len > 63 {
            return None;
        }
        offset += 1;
        let label = packet.get(offset..offset + len)?;
        labels.push(String::from_utf8(label.to_vec()).ok()?);
        offset += len;
    }
    let qtype = u16::from_be_bytes([*packet.get(offset)?, *packet.get(offset + 1)?]);
    Some(XclientDnsQuery {
        id,
        name: labels.join(".").to_ascii_lowercase(),
        qtype,
    })
}

fn xclient_dns_name_rdata(owner: &str, rtype: u16, rdata: Vec<u8>) -> Vec<u8> {
    let mut bytes = xclient_dns_wire(owner);
    bytes.extend_from_slice(&rtype.to_be_bytes());
    bytes.extend_from_slice(&1u16.to_be_bytes());
    bytes.extend_from_slice(&30u32.to_be_bytes());
    bytes.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
    bytes.extend_from_slice(&rdata);
    bytes
}

fn xclient_dns_response(query: &XclientDnsQuery, answer: Option<&[u8]>) -> Vec<u8> {
    let mut packet = Vec::new();
    packet.extend_from_slice(&query.id.to_be_bytes());
    packet.extend_from_slice(&0x8180u16.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&u16::from(answer.is_some()).to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&xclient_dns_wire(&query.name));
    packet.extend_from_slice(&query.qtype.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    if let Some(answer) = answer {
        packet.extend_from_slice(answer);
    }
    packet
}

async fn xclient_name_dialogue(ptr_target: &'static str, a_octets: [u8; 4]) -> String {
    let dns = XclientDns::start(ptr_target, a_octets).await;
    let backend = M2Backend::start(Protocol::Smtp).await;
    let auth = AuthLab::open(backend.addr).await;
    let extra = format!(
        "set_real_ip_from 127.0.0.1;\nproxy_protocol on;\nresolver 127.0.0.1:{} ipv6=off;\nresolver_timeout 2s;\n",
        dns.addr.port()
    );
    let text = mail_conf_listen(
        "smtp",
        auth.auth_addr,
        "listen 127.0.0.1:0 proxy_protocol;",
        &extra,
    );
    let running = Running::boot(&text).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let incoming = proxy_v1_header("TCP4", "203.0.113.9", "198.51.100.5", 12345, 25);
    client.write_all(incoming.as_bytes()).await.unwrap();
    login_via(&mut client, Protocol::Smtp).await;
    let raw = backend.captured();
    running.stop().await;
    auth.shutdown().await;
    backend.stop().await;
    String::from_utf8_lossy(&raw).into_owned()
}

#[tokio::test]
async fn xclient_name_uses_ptr_when_forward_matches_client() {
    let backend = xclient_name_dialogue("client.example", [203, 0, 113, 9]).await;
    assert!(backend.contains("NAME=client.example"), "{backend}");
    assert!(!backend.contains("NAME=[UNAVAILABLE]"), "{backend}");
}

#[tokio::test]
async fn xclient_name_unavailable_when_forward_address_differs() {
    let backend = xclient_name_dialogue("other.example", [198, 51, 100, 1]).await;
    assert!(backend.contains("NAME=[UNAVAILABLE]"), "{backend}");
}

#[tokio::test]
async fn xclient_name_rejects_ptr_with_whitespace_or_control() {
    for ptr in [
        "client.example login=root",
        "client.example\r\nxclient addr=evil",
    ] {
        assert!(!xclient_token_safe(ptr));
        let backend = xclient_name_dialogue(ptr, [203, 0, 113, 9]).await;
        assert!(backend.contains("NAME=[UNAVAILABLE]"), "{ptr:?}: {backend}");
        assert!(!backend.contains("login=root"), "{ptr:?}: {backend}");
        assert!(!backend.contains("addr=evil"), "{ptr:?}: {backend}");
    }
    assert!(xclient_token_safe("client.example"));
}

#[tokio::test]
async fn mail_proxy_protocol_outgoing_off_sends_only_prelude() {
    let pass = pass_sample();
    // M7: IMAP backend получает LOGIN-литералы с эффективными кредами.
    let expected = format!(
        "a1 LOGIN {{{}}}\r\nalice {{{}}}\r\n{pass}\r\n",
        5,
        pass.len()
    );
    let backend = M2Backend::start(Protocol::Imap).await;
    let auth = AuthLab::open(backend.addr).await;
    let running = Running::boot(&mail_conf("imap", auth.auth_addr, "proxy_protocol off;\n")).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    login_via(&mut client, Protocol::Imap).await;
    let raw = backend.captured();
    assert_eq!(
        String::from_utf8_lossy(&raw),
        expected,
        "off не должен добавлять PROXY в backend"
    );
    running.stop().await;
    auth.shutdown().await;
    backend.stop().await;
}

#[tokio::test]
async fn mail_proxy_protocol_outgoing_ipv6_uses_client_and_listener_addresses() {
    if TcpListener::bind("[::1]:0").await.is_err() {
        return;
    }
    let backend = M2Backend::start(Protocol::Smtp).await;
    let auth = AuthLab::open(backend.addr).await;
    let running = Running::boot(&mail_conf_listen(
        "smtp",
        auth.auth_addr,
        "listen [::1]:0;",
        "proxy_protocol on;\n",
    ))
    .await;
    assert!(running.addr.is_ipv6(), "IPv6 listener: {}", running.addr);
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let client_port = client.local_addr().unwrap().port();
    login_via(&mut client, Protocol::Smtp).await;
    let raw = backend.captured();
    let expected = format!(
        "PROXY TCP6 ::1 ::1 {client_port} {}\r\n\
         EHLO nginr\r\nXCLIENT ADDR=IPV6:::1 LOGIN=alice NAME=[UNAVAILABLE]\r\nEHLO client\r\n",
        running.addr.port()
    );
    assert!(
        raw.starts_with(expected.as_bytes()),
        "IPv6 backend получил {:?}, ожидалось начало {:?}",
        String::from_utf8_lossy(&raw),
        expected
    );
    running.stop().await;
    auth.shutdown().await;
    backend.stop().await;
}

#[tokio::test]
async fn mail_proxy_protocol_outgoing_unknown_on_family_mismatch() {
    if TcpListener::bind("[::1]:0").await.is_err() {
        return;
    }
    let pass = pass_sample();
    let backend = M2Backend::start(Protocol::Imap).await;
    let auth = AuthLab::open(backend.addr).await;
    let extra = "set_real_ip_from ::1;\nproxy_protocol on;\n";
    let running = Running::boot(&mail_conf_listen(
        "imap",
        auth.auth_addr,
        "listen [::1]:0 proxy_protocol;",
        extra,
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let incoming = proxy_v1_header("TCP4", "203.0.113.9", "198.51.100.5", 12345, 143);
    client.write_all(incoming.as_bytes()).await.unwrap();
    login_via(&mut client, Protocol::Imap).await;
    let raw = backend.captured();
    let expected = format!(
        "PROXY UNKNOWN\r\na1 LOGIN {{{}}}\r\nalice {{{}}}\r\n{pass}\r\n",
        5,
        pass.len()
    );
    assert_eq!(
        String::from_utf8_lossy(&raw),
        expected,
        "effective IPv4 + IPv6 listener должен дать PROXY UNKNOWN"
    );
    running.stop().await;
    auth.shutdown().await;
    backend.stop().await;
}

#[tokio::test]
async fn mail_proxy_protocol_outgoing_is_inside_tls_before_prelude() {
    let pki = ProxyPki::new();
    let server_config = pki.server_config(&[&TLS12, &TLS13], false);
    let mock = MailTlsMock::start_inner(server_config, Protocol::Smtp, true).await;
    let auth = AuthLab::open(mock.addr).await;
    let extra = proxy_ssl_extra(&pki, "proxy_protocol on;\n");
    let running = Running::boot(&mail_conf("smtp", auth.auth_addr, &extra)).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let client_port = client.local_addr().unwrap().port();
    login_via(&mut client, Protocol::Smtp).await;
    let expected = format!(
        "PROXY TCP4 127.0.0.1 127.0.0.1 {client_port} {}",
        running.addr.port()
    );
    let seen = mock.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0].lines.first().map(String::as_str),
        Some(expected.as_str()),
        "PROXY v1 должен идти первым внутри TLS"
    );
    assert_eq!(seen[0].lines.get(1).map(String::as_str), Some("EHLO nginr"));
    assert!(
        seen[0]
            .lines
            .get(2)
            .is_some_and(|line| line.starts_with("XCLIENT ADDR=")),
        "после EHLO должен идти XCLIENT: {:?}",
        seen[0].lines
    );
    for wire in mock.wires() {
        let raw = wire.read_bytes();
        assert!(
            !raw.windows(6).any(|part| part == b"PROXY "),
            "PROXY не должен передаваться открытым текстом до TLS"
        );
    }
    assert_eq!(mock.failures(), 0);
    running.stop().await;
    auth.shutdown().await;
    mock.stop().await;
}

#[tokio::test]
async fn mail_proxy_protocol_outgoing_write_error_skips_prelude_and_rejects() {
    let session = Session {
        protocol: Protocol::Smtp,
        auth: AuthEndpoint::literal(
            "auth.local".into(),
            1,
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        ),
        auth_path: "/auth".into(),
        auth_timeout: Duration::from_secs(1),
        command_timeout: Duration::from_secs(1),
        proxy_timeout: Duration::from_secs(1),
        greeting_delay: Duration::ZERO,
        max_errors: 3,
        starttls: StartTls::Off,
        tls: None,
        tls_setup: None,
        client_auth: false,
        proxy_tls: None,
        proxy_protocol_out: true,
        xclient: true,
        proxy_smtp_auth: false,
        proxy_pass_error_message: false,
        server_name: None,
        capabilities: Vec::new(),
        smtp_auth: MAIL_AUTH_PLAIN | MAIL_AUTH_LOGIN,
        pop3_auth: MAIL_AUTH_PLAIN,
        imap_auth: MAIL_AUTH_PLAIN,
        auth_http_headers: Vec::new(),
        auth_http_pass_client_cert: false,
        real_ip_from: Vec::new(),
    };
    let attempt = Attempt {
        method: AuthMethod::Plain,
        user: "alice".into(),
        pass: "secret".into(),
        salt: None,
        login: "alice".into(),
        passwd: Some("secret".into()),
        protocol: "smtp",
        client_cert_pem: None,
        local_addr: Some("127.0.0.1:2525".parse().unwrap()),
        smtp_helo: None,
        smtp_esmtp: false,
        smtp_from: None,
        smtp_to: None,
        tag: None,
    };
    let attempts = Arc::new(Mutex::new(Vec::new()));
    let mut upstream = FailFirstWrite {
        attempts: Arc::clone(&attempts),
    };
    let (mut client, mut client_peer) = tokio::io::duplex(1024);
    let shutdown = CancellationToken::new();
    let action = authenticated_tunnel(
        &mut client,
        &mut upstream,
        &attempt,
        "203.0.113.9:12345".parse().unwrap(),
        &session,
        &shutdown,
    )
    .await;
    match action {
        Action::Stop(end) => {
            assert_eq!(end.outcome, "error");
            assert_eq!(end.kind, Some("io"));
        }
        _ => panic!("ошибка записи PROXY должна остановить backend-этап"),
    }
    let attempted = attempts
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    assert_eq!(
        attempted,
        vec![b"PROXY TCP4 203.0.113.9 127.0.0.1 12345 2525\r\n".to_vec()],
        "после ошибки записи заголовка prelude не должен даже пытаться писаться"
    );
    let mut reply = vec![0u8; 64];
    let n = timeout(Duration::from_secs(1), client_peer.read(&mut reply))
        .await
        .expect("клиент не получил отказ после ошибки записи PROXY")
        .unwrap();
    assert_eq!(&reply[..n], b"451 4.3.2 Internal server error\r\n");
}

#[test]
fn smtp_greeting_delay_parses_inherits_overrides_and_rejects_invalid() {
    let config = |top: &str, first: &str, second: &str| {
        format!(
            "events {{ worker_connections 8; }}\nmail {{\n{top}\n\
             server {{ listen 127.0.0.1:9; protocol smtp; auth_http http://127.0.0.1:9/a; {first} }}\n\
             server {{ listen 127.0.0.1:10; protocol imap; auth_http http://127.0.0.1:9/b; {second} }}\n}}\n"
        )
    };
    let default = load_ok(&config("", "", ""));
    assert_eq!(default.mail.doors[0].session.greeting_delay, Duration::ZERO);
    assert_eq!(default.mail.doors[1].session.greeting_delay, Duration::ZERO);

    let inherited = load_ok(&config("smtp_greeting_delay 250ms;", "", ""));
    assert_eq!(
        inherited.mail.doors[0].session.greeting_delay,
        Duration::from_millis(250)
    );
    assert_eq!(
        inherited.mail.doors[1].session.greeting_delay,
        Duration::from_millis(250)
    );

    let overridden = load_ok(&config(
        "smtp_greeting_delay 250ms;",
        "smtp_greeting_delay 2s;",
        "",
    ));
    assert_eq!(
        overridden.mail.doors[0].session.greeting_delay,
        Duration::from_secs(2)
    );
    assert_eq!(
        overridden.mail.doors[1].session.greeting_delay,
        Duration::from_millis(250)
    );

    let zero = load_ok(&config("", "smtp_greeting_delay 0;", ""));
    assert_eq!(zero.mail.doors[0].session.greeting_delay, Duration::ZERO);

    for directive in [
        "smtp_greeting_delay;",
        "smtp_greeting_delay 1s 2s;",
        "smtp_greeting_delay -1ms;",
        "smtp_greeting_delay nonsense;",
        "smtp_greeting_delay 1h30m;",
        "smtp_greeting_delay 366d;",
    ] {
        let text = format!(
            "events {{ worker_connections 8; }}\nmail {{ server {{ listen 127.0.0.1:9; protocol smtp; auth_http http://127.0.0.1:9/a; {directive} }} }}\n"
        );
        let err = load_err(&text);
        assert!(!err.is_empty(), "accepted invalid directive: {directive}");
        assert!(
            err.contains("smtp_greeting_delay")
                || err.contains("нужен один аргумент")
                || err.contains("не время"),
            "{directive} -> {err}"
        );
    }
    let duplicate = load_err(&config(
        "",
        "smtp_greeting_delay 1s; smtp_greeting_delay 2s;",
        "",
    ));
    assert!(duplicate.contains("smtp_greeting_delay"), "{duplicate}");
    assert!(duplicate.contains("повторяется"), "{duplicate}");

    let http = load_err("events { worker_connections 8; } http { smtp_greeting_delay 1s; }\n");
    assert!(http.contains("smtp_greeting_delay"), "{http}");
    assert!(http.contains("неизвестная директива"), "{http}");
}

#[tokio::test]
async fn smtp_greeting_delay_waits_then_allows_normal_auth() {
    let lab = Lab::open("OK").await;
    let extra = "smtp_greeting_delay 200ms;\n";
    let running = Running::boot(&mail_conf("smtp", lab.auth_addr, extra)).await;
    let started = std::time::Instant::now();
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let greeting = timeout(Duration::from_secs(2), read_line(&mut client))
        .await
        .expect("SMTP greeting after delay hung");
    assert_eq!(greeting, "220 nginr");
    assert!(
        started.elapsed() >= Duration::from_millis(150),
        "SMTP greeting came before greeting_delay: {:?}",
        started.elapsed()
    );
    assert_eq!(lab.seen.hits.load(Ordering::SeqCst), 0);

    client.write_all(b"EHLO client\r\n").await.unwrap();
    assert_eq!(
        read_smtp_reply(&mut client).await,
        vec!["250-nginr", "250 AUTH PLAIN LOGIN"]
    );
    let mut plain = vec![0];
    plain.extend_from_slice(b"alice");
    plain.push(0);
    plain.extend_from_slice(pass_sample().as_bytes());
    let raw = crate::access::base64_encode(&plain);
    client
        .write_all(format!("AUTH PLAIN {raw}\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(read_line(&mut client).await, "235 2.0.0 OK");
    assert_eq!(read_line(&mut client).await, "READY");
    assert!(lab.seen.reached.load(Ordering::SeqCst), "AUTH не дошёл");
    assert_auth(&lab.seen, "plain", "smtp");
    assert_eq!(lab.seen.hits.load(Ordering::SeqCst), 1);
    running.stop().await;
    lab.shutdown().await;
}

#[tokio::test]
async fn smtp_greeting_delay_rejects_early_command_without_greeting_or_backend() {
    let lab = Lab::open("OK").await;
    let extra = "smtp_greeting_delay 5s;\n";
    let running = Running::boot(&mail_conf("smtp", lab.auth_addr, extra)).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    // Больше одного чтения discard-буфера и несколько pipelined команд:
    // остаток не должен привести к RST вместо доставленного 503.
    let early = format!("EHLO {}\r\nNOOP\r\n", "A".repeat(2048));
    client.write_all(early.as_bytes()).await.unwrap();
    let denied = timeout(Duration::from_secs(2), read_line(&mut client))
        .await
        .expect("early SMTP command was not rejected before greeting_delay");
    assert_eq!(denied, "503 5.5.0 Improper use of SMTP command pipelining");
    let mut rest = Vec::new();
    timeout(Duration::from_secs(2), client.read_to_end(&mut rest))
        .await
        .expect("connection stayed open after 503")
        .unwrap();
    assert!(rest.is_empty(), "unexpected trailing bytes: {rest:?}");
    assert_eq!(lab.seen.hits.load(Ordering::SeqCst), 0);
    assert_eq!(lab.seen.text(&lab.seen.raw_request), "");
    assert!(!lab.seen.reached.load(Ordering::SeqCst));
    running.stop().await;
    lab.shutdown().await;
}

#[tokio::test]
async fn smtp_greeting_delay_client_eof_and_non_smtp_are_unaffected() {
    let lab = Lab::open("OK").await;
    let extra = "smtp_greeting_delay 5s;\n";
    let smtp = Running::boot(&mail_conf("smtp", lab.auth_addr, extra)).await;
    let mut client = TcpStream::connect(smtp.addr).await.unwrap();
    client.shutdown().await.unwrap();
    let closed = timeout(Duration::from_secs(2), read_line(&mut client))
        .await
        .expect("server did not close after client EOF during greeting_delay");
    assert_eq!(closed, "");
    assert_eq!(lab.seen.hits.load(Ordering::SeqCst), 0);
    assert_eq!(lab.seen.text(&lab.seen.raw_request), "");
    smtp.stop().await;

    let pop3 = Running::boot(&mail_conf("pop3", lab.auth_addr, extra)).await;
    let mut client = TcpStream::connect(pop3.addr).await.unwrap();
    assert_eq!(read_line(&mut client).await, "+OK nginr");
    pop3.stop().await;

    let imap = Running::boot(&mail_conf("imap", lab.auth_addr, extra)).await;
    let mut client = TcpStream::connect(imap.addr).await.unwrap();
    assert_eq!(read_line(&mut client).await, "* OK nginr");
    imap.stop().await;
    lab.shutdown().await;
}

#[tokio::test]
async fn smtp_greeting_delay_applies_after_implicit_tls_handshake() {
    let lab = Lab::open("OK").await;
    let server = boot_implicit("smtp", lab.auth_addr, "smtp_greeting_delay 250ms;").await;
    let connector = mail_connector(server.der.clone());
    let tcp = TcpStream::connect(server.running.addr).await.unwrap();
    let mut tls = timeout(
        Duration::from_secs(4),
        connector.connect(server_name(), tcp),
    )
    .await
    .expect("SMTP TLS handshake завис")
    .expect("SMTP TLS handshake не прошёл");
    let started = std::time::Instant::now();
    assert_eq!(read_line(&mut tls).await, "220 nginr");
    assert!(
        started.elapsed() >= Duration::from_millis(200),
        "greeting_delay was not applied after implicit TLS: {:?}",
        started.elapsed()
    );
    assert_eq!(lab.seen.hits.load(Ordering::SeqCst), 0);
    server.running.stop().await;
    lab.shutdown().await;
}

#[tokio::test]
async fn smtp_greeting_delay_only_before_starttls_first_greeting() {
    let lab = Lab::open("OK").await;
    let issued = issue_cert();
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, &issued.cert_pem).unwrap();
    std::fs::write(&key, &issued.key_pem).unwrap();
    let extra = format!(
        "smtp_greeting_delay 2s;\nstarttls on;\n{}",
        tls_directives(&cert, &key)
    );
    let running = Running::boot(&mail_conf("smtp", lab.auth_addr, &extra)).await;
    let started = std::time::Instant::now();
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    assert_eq!(read_line(&mut client).await, "220 nginr");
    assert!(
        started.elapsed() >= Duration::from_millis(1500),
        "first SMTP greeting was not delayed: {:?}",
        started.elapsed()
    );
    client.write_all(b"EHLO client\r\n").await.unwrap();
    let ehlo = read_smtp_reply(&mut client).await;
    assert!(
        ehlo.iter().any(|line| line.ends_with("STARTTLS")),
        "{ehlo:?}"
    );
    client.write_all(b"STARTTLS\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "220 nginr");
    let connector = mail_connector(issued.der.clone());
    let mut tls = timeout(
        Duration::from_secs(4),
        connector.connect(server_name(), client),
    )
    .await
    .expect("SMTP STARTTLS handshake завис")
    .expect("SMTP STARTTLS handshake не прошёл");
    tls.write_all(b"EHLO client\r\n").await.unwrap();
    let reply = timeout(Duration::from_secs(1), read_smtp_reply(&mut tls))
        .await
        .expect("greeting_delay must not delay commands after STARTTLS");
    assert!(
        reply.first().is_some_and(|line| line.starts_with("250-")),
        "{reply:?}"
    );
    tls.write_all(b"QUIT\r\n").await.unwrap();
    assert_eq!(read_line(&mut tls).await, "221 nginr");
    assert_eq!(lab.seen.hits.load(Ordering::SeqCst), 0);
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
    assert_eq!(read_line(&mut client).await, "+OK");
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
    assert_eq!(read_line(&mut client).await, "235 2.0.0 OK");
    assert_eq!(read_line(&mut client).await, "READY");
    assert!(
        lab.seen.reached.load(Ordering::SeqCst),
        "AUTH LOGIN не дошёл"
    );
    assert_auth(&lab.seen, "plain", "smtp");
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
    assert_eq!(read_line(&mut tls).await, "a3 OK");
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
    mail_connector_with(der, None, &[&TLS12, &TLS13])
}

fn mail_connector_with(
    der: CertificateDer<'static>,
    identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> tokio_rustls::TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der).unwrap();
    let builder = rustls::ClientConfig::builder_with_provider(crate::tls::ring_provider())
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots);
    let config = match identity {
        Some((certs, key)) => builder.with_client_auth_cert(certs, key).unwrap(),
        None => builder.with_no_client_auth(),
    };
    tokio_rustls::TlsConnector::from(Arc::new(config))
}

fn server_name() -> ServerName<'static> {
    ServerName::try_from("localhost").unwrap()
}

fn tls_directives(cert: &Path, key: &Path) -> String {
    format!(
        "ssl_certificate \"{}\";\nssl_certificate_key \"{}\";\n",
        slash(cert),
        slash(key)
    )
}

struct ImplicitServer {
    running: Running,
    _dir: tempfile::TempDir,
    der: CertificateDer<'static>,
}

async fn boot_implicit(protocol: &str, auth: SocketAddr, extra: &str) -> ImplicitServer {
    let issued = issue_cert();
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, &issued.cert_pem).unwrap();
    std::fs::write(&key, &issued.key_pem).unwrap();
    let extra = format!("{}\n{extra}", tls_directives(&cert, &key));
    let text = mail_conf_listen(protocol, auth, "listen 127.0.0.1:0 ssl;", &extra);
    let running = Running::boot(&text).await;
    ImplicitServer {
        running,
        _dir: dir,
        der: issued.der,
    }
}

fn load_ok(text: &str) -> crate::config::Config {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    crate::config::load(&path).unwrap()
}

struct MtlsMaterial {
    _dir: tempfile::TempDir,
    ca_path: PathBuf,
    cert_path: PathBuf,
    key_path: PathBuf,
    server_der: CertificateDer<'static>,
    client_cert: CertificateDer<'static>,
    client_cert_pem: String,
    client_key: PrivateKeyDer<'static>,
}

fn mtls_material() -> MtlsMaterial {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(vec!["mail test ca".to_string()]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);

    let server_key = rcgen::KeyPair::generate().unwrap();
    let mut server_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    server_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    server_params.key_usages = vec![
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::KeyEncipherment,
    ];
    let server_cert = server_params.self_signed(&server_key).unwrap();

    let client_key = rcgen::KeyPair::generate().unwrap();
    let mut client_params =
        rcgen::CertificateParams::new(vec!["mail-client.invalid".to_string()]).unwrap();
    client_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    client_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    let client_cert = client_params.signed_by(&client_key, &issuer).unwrap();
    let client_cert_pem = client_cert.pem();

    let dir = tempfile::tempdir().unwrap();
    let ca_path = dir.path().join("ca.pem");
    let cert_path = dir.path().join("server.pem");
    let key_path = dir.path().join("server.key");
    std::fs::write(&ca_path, ca_cert.pem()).unwrap();
    std::fs::write(&cert_path, server_cert.pem()).unwrap();
    std::fs::write(&key_path, server_key.serialize_pem()).unwrap();
    MtlsMaterial {
        _dir: dir,
        ca_path,
        cert_path,
        key_path,
        server_der: CertificateDer::from(server_cert.der().to_vec()),
        client_cert: CertificateDer::from(client_cert.der().to_vec()),
        client_cert_pem,
        client_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client_key.serialize_der())),
    }
}

fn untrusted_client() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params =
        rcgen::CertificateParams::new(vec!["untrusted-client.invalid".to_string()]).unwrap();
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    let cert = params.self_signed(&key).unwrap();
    (
        CertificateDer::from(cert.der().to_vec()),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
}

#[test]
fn plain_splits_user() {
    let raw = crate::access::base64_encode(b"\0alice\0secret");
    let (user, pass) = decode_plain(&raw).unwrap();
    assert_eq!(user, "alice");
    assert_eq!(pass.len(), 6);
}

#[test]
fn xclient_proxy_smtp_auth_and_proxy_pass_error_message_are_accepted() {
    let ok = load_ok(
        "events { worker_connections 8; } mail { server { listen 127.0.0.1:9; protocol imap; auth_http http://127.0.0.1:9/a; xclient off; proxy_smtp_auth on; proxy_pass_error_message on; } }\n",
    );
    assert!(!ok.mail.doors[0].session.xclient);
    assert!(ok.mail.doors[0].session.proxy_smtp_auth);
    assert!(ok.mail.doors[0].session.proxy_pass_error_message);
    let default = load_ok(
        "events { worker_connections 8; } mail { server { listen 127.0.0.1:9; protocol imap; auth_http http://127.0.0.1:9/a; } }\n",
    );
    assert!(
        !default.mail.doors[0].session.proxy_pass_error_message,
        "proxy_pass_error_message по умолчанию off"
    );
    let off = load_ok(
        "events { worker_connections 8; } mail { proxy_pass_error_message on; server { listen 127.0.0.1:9; protocol smtp; auth_http http://127.0.0.1:9/a; proxy_pass_error_message off; } }\n",
    );
    assert!(!off.mail.doors[0].session.proxy_pass_error_message);
    let inherited = load_ok(
        "events { worker_connections 8; } mail { proxy_pass_error_message on; server { listen 127.0.0.1:9; protocol smtp; auth_http http://127.0.0.1:9/a; } }\n",
    );
    assert!(inherited.mail.doors[0].session.proxy_pass_error_message);
}

#[test]
fn buffer_directive_is_unknown() {
    let err = load_err(
        "events { worker_connections 8; } mail { server { listen 127.0.0.1:9; protocol imap; auth_http http://127.0.0.1:9/a; imap_client_buffer 4k; } }\n",
    );
    assert!(err.contains("неизвестная директива"), "{err}");
    assert!(err.contains("imap_client_buffer"), "{err}");
    assert!(!err.contains("есть в nginx, у нас пока нет"), "{err}");
    let ssl = load_err(
        "events { worker_connections 8; } mail { server { listen 127.0.0.1:9; protocol imap; auth_http http://127.0.0.1:9/a; ssl_conf_command Options x; } }\n",
    );
    assert!(ssl.contains("есть в nginx, у нас пока нет"), "{ssl}");
    assert!(ssl.contains("ssl_conf_command"), "{ssl}");
}

#[test]
fn https_auth_and_missing_protocol_fail() {
    let https = load_err(
        "events { worker_connections 8; } mail { server { listen 127.0.0.1:9; protocol imap; auth_http https://127.0.0.1:9/a; } }\n",
    );
    assert!(https.contains("auth_http"), "{https}");
    assert!(https.contains("есть в nginx, у нас пока нет"), "{https}");
    let missing = load_err(
        "events { worker_connections 8; } mail { server { listen 127.0.0.1:9; auth_http http://127.0.0.1:9/a; } }\n",
    );
    assert!(missing.contains("protocol"), "{missing}");
}

#[test]
fn auth_http_path_rejects_control_bytes() {
    let tab = load_err(
        "events { worker_connections 8; } mail { server { listen 127.0.0.1:9; protocol imap; auth_http \"http://127.0.0.1:9/a\\tb\"; } }\n",
    );
    assert!(tab.contains("auth_http"), "{tab}");
    let c0 = load_err(
        "events { worker_connections 8; } mail { server { listen 127.0.0.1:9; protocol imap; auth_http \"http://127.0.0.1:9/a\u{0b}b\"; } }\n",
    );
    assert!(c0.contains("auth_http"), "{c0}");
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
#[tokio::test]
async fn trace_mail_session_children_are_safe() {
    let lab = Lab::open("OK").await;
    let session = Arc::new(Session {
        protocol: Protocol::Imap,
        auth: AuthEndpoint::literal(
            "auth.local".into(),
            lab.auth_addr.port(),
            lab.auth_addr.ip(),
        ),
        auth_path: "/auth".into(),
        auth_timeout: Duration::from_secs(2),
        command_timeout: Duration::from_secs(2),
        proxy_timeout: Duration::from_millis(500),
        greeting_delay: Duration::ZERO,
        max_errors: 3,
        starttls: StartTls::Off,
        tls: None,
        tls_setup: None,
        client_auth: false,
        proxy_tls: None,
        proxy_protocol_out: false,
        xclient: true,
        proxy_smtp_auth: false,
        proxy_pass_error_message: false,
        server_name: None,
        capabilities: Vec::new(),
        smtp_auth: MAIL_AUTH_PLAIN | MAIL_AUTH_LOGIN,
        pop3_auth: MAIL_AUTH_PLAIN,
        imap_auth: MAIL_AUTH_PLAIN,
        auth_http_headers: Vec::new(),
        auth_http_pass_client_cert: false,
        real_ip_from: Vec::new(),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let pass = pass_sample();
    let client = tokio::spawn(async move {
        let mut socket = TcpStream::connect(addr).await.unwrap();
        assert_eq!(read_line(&mut socket).await, "* OK nginr");
        socket
            .write_all(format!("a1 LOGIN alice {pass}\r\n").as_bytes())
            .await
            .unwrap();
        assert_eq!(read_line(&mut socket).await, "a1 OK");
        assert_eq!(read_line(&mut socket).await, "READY");
    });
    let (socket, peer) = listener.accept().await.unwrap();
    let incoming = Incoming {
        socket: MailStream::Tcp(socket),
        peer,
        session,
        implicit_tls: false,
        proxy_protocol: false,
    };
    let shutdown = CancellationToken::new();
    let active = Arc::new(AtomicUsize::new(0));
    let (mut root, capture) = crate::trace::build_test_root("mail.session", 0, None, true, 0, 64);
    root.set_bool("background", true);
    root.set_str("protocol", "imap");
    let root_span_id = root.context().span_id;
    let context = root.context();
    let driven = timeout(
        Duration::from_secs(4),
        trace::in_context(context, async {
            drive(incoming, shutdown, active).await;
        }),
    )
    .await;
    assert!(driven.is_ok(), "mail.session не завершилась");
    root.finish_with("complete");
    timeout(Duration::from_secs(2), client)
        .await
        .unwrap()
        .unwrap();
    lab.shutdown().await;
    let batches = capture.lock().unwrap_or_else(|err| err.into_inner());
    let spans = &batches[0].spans;
    for name in [
        "mail.greeting",
        "mail.auth_backend",
        "mail.backend_connect",
        "mail.tunnel",
    ] {
        let span = spans
            .iter()
            .find(|span| span.name == name)
            .unwrap_or_else(|| panic!("нет {name}"));
        assert_eq!(span.parent_span_id, Some(root_span_id), "{name}");
        assert_eq!(span.outcome, "complete", "{name}");
        for attribute in &span.attributes {
            let rendered = format!("{:?}", attribute.value);
            assert!(!rendered.contains("alice"), "{attribute:?}");
            assert!(!rendered.contains(pass), "{attribute:?}");
            assert!(!rendered.contains("s3cret"), "{attribute:?}");
        }
    }
    let auth = spans
        .iter()
        .find(|span| span.name == "mail.auth_backend")
        .unwrap();
    assert!(auth.attributes.iter().any(|attribute| {
        attribute.key == "http.response.status_code"
            && attribute.value == crate::trace::AttributeValue::Int(200)
    }));
    let tunnel = spans
        .iter()
        .find(|span| span.name == "mail.tunnel")
        .unwrap();
    assert!(tunnel.attributes.iter().any(|attribute| {
        attribute.key == "bytes_rx"
            && matches!(
                attribute.value,
                crate::trace::AttributeValue::Int(bytes) if bytes >= 7
            )
    }));
}

#[test]
fn mail_implicit_tls_requires_certificate_and_key() {
    let missing = load_err(
        "events { worker_connections 8; } mail { server { listen 127.0.0.1:9 ssl; protocol imap; auth_http http://127.0.0.1:9/auth; } }\n",
    );
    assert!(missing.contains("нет ssl_certificate"), "{missing}");

    let issued = issue_cert();
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("cert.pem");
    std::fs::write(&cert, &issued.cert_pem).unwrap();
    let only_cert = format!(
        "events {{ worker_connections 8; }} mail {{ server {{ listen 127.0.0.1:9 ssl; protocol imap; auth_http http://127.0.0.1:9/auth; ssl_certificate \"{}\"; }} }}\n",
        slash(&cert)
    );
    let missing_key = load_err(&only_cert);
    assert!(
        missing_key.contains("нет ssl_certificate_key"),
        "{missing_key}"
    );
}

#[test]
fn mail_implicit_tls_profile_inherits_and_overrides() {
    let issued = issue_cert();
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, &issued.cert_pem).unwrap();
    std::fs::write(&key, &issued.key_pem).unwrap();
    let text = format!(
        "events {{ worker_connections 8; }}\n\
         mail {{\n\
           ssl_certificate \"{}\";\n\
           ssl_certificate_key \"{}\";\n\
           ssl_protocols TLSv1.2 TLSv1.3;\n\
           ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256;\n\
           ssl_prefer_server_ciphers on;\n\
           ssl_ecdh_curve X25519:prime256v1;\n\
           ssl_session_cache shared:MAIL:64k;\n\
           ssl_session_timeout 2m;\n\
           ssl_session_tickets off;\n\
           auth_http http://127.0.0.1:9/auth;\n\
           server {{\n\
             listen 127.0.0.1:9 ssl;\n\
             protocol imap;\n\
             ssl_protocols TLSv1.3;\n\
           }}\n\
           server {{\n\
             listen 127.0.0.1:10 ssl;\n\
             protocol pop3;\n\
             ssl_prefer_server_ciphers off;\n\
           }}\n\
         }}\n",
        slash(&cert),
        slash(&key)
    );
    let config = load_ok(&text);
    assert_eq!(config.mail.doors.len(), 2);
    assert!(config.mail.doors.iter().all(|door| door.implicit_tls));

    let first = config.mail.doors[0].session.tls.as_ref().unwrap();
    assert!(first.ignore_client_order, "server унаследовал prefer on");
    assert_eq!(first.send_tls13_tickets, 0, "tickets off унаследован");
    assert!(first.alpn_protocols.is_empty(), "почтовый ALPN не навязан");
    let second = config.mail.doors[1].session.tls.as_ref().unwrap();
    assert!(
        !second.ignore_client_order,
        "server перекрыл prefer_server_ciphers"
    );
    assert!(
        config
            .warnings
            .iter()
            .any(|warning| warning.contains("shared:MAIL")),
        "WARN TLS-кэша не дошёл до Config: {:?}",
        config.warnings
    );
}

#[test]
fn mail_listen_ssl_option_errors_are_explicit() {
    let cases = [
        ("listen 127.0.0.1:9 ssl ssl;", "ssl повторяется"),
        (
            "listen unix:/tmp/nginr-mail.sock ssl;",
            "ssl поддерживается только для TCP",
        ),
        (
            "listen 127.0.0.1:9 proxy_protocol proxy_protocol;",
            "proxy_protocol повторяется",
        ),
    ];
    for (listen, expected) in cases {
        let text = format!(
            "events {{ worker_connections 8; }} mail {{ server {{ {listen} protocol imap; auth_http http://127.0.0.1:9/a; }} }}\n"
        );
        let err = load_err(&text);
        assert!(err.contains(expected), "{listen} -> {err}");
    }
}

#[test]
fn mail_tls_profile_rejects_duplicates_and_unsupported_directives() {
    let issued = issue_cert();
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, &issued.cert_pem).unwrap();
    std::fs::write(&key, &issued.key_pem).unwrap();
    let base = tls_directives(&cert, &key).replace('\n', " ");

    for directive in [
        "ssl_verify_client optional_no_ca;",
        "ssl_verify_depth 2;",
        "ssl_dhparam dh.pem;",
        "ssl_password_file passwords.txt;",
        "ssl_conf_command Options x;",
        "ssl_session_ticket_key ticket.key;",
        "ssl_certificate_compression on;",
    ] {
        let text = format!(
            "events {{ worker_connections 8; }} mail {{ auth_http http://127.0.0.1:9/a; server {{ listen 127.0.0.1:9 ssl; protocol imap; {base} {directive} }} }}\n"
        );
        let err = load_err(&text);
        assert!(
            err.contains("есть в nginx, у нас пока нет"),
            "{directive} -> {err}"
        );
        assert!(
            err.contains(directive.split_whitespace().next().unwrap()),
            "{directive} -> {err}"
        );
    }

    for duplicate in [
        "ssl_protocols TLSv1.2; ssl_protocols TLSv1.3;",
        "ssl_prefer_server_ciphers on; ssl_prefer_server_ciphers off;",
        "ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256; ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384;",
        "ssl_session_tickets on; ssl_session_tickets off;",
        "ssl_session_cache builtin:8; ssl_session_cache none;",
    ] {
        let name = duplicate.split_whitespace().next().unwrap();
        let text = format!(
            "events {{ worker_connections 8; }} mail {{ auth_http http://127.0.0.1:9/a; server {{ listen 127.0.0.1:9 ssl; protocol imap; {base} {duplicate} }} }}\n"
        );
        let err = load_err(&text);
        assert!(err.contains("повторяется"), "{duplicate} -> {err}");
        assert!(err.contains(name), "{duplicate} -> {err}");
    }

    let cert_path = slash(&cert);
    let duplicate_cert = format!(
        "events {{ worker_connections 8; }} mail {{ auth_http http://127.0.0.1:9/a; server {{ listen 127.0.0.1:9 ssl; protocol imap; {base} ssl_certificate \"{cert_path}\"; }} }}\n"
    );
    let err = load_err(&duplicate_cert);
    assert!(err.contains("ssl_certificate повторяется"), "{err}");
}

#[test]
fn mail_listeners_are_not_merged_by_sni() {
    let issued = issue_cert();
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, &issued.cert_pem).unwrap();
    std::fs::write(&key, &issued.key_pem).unwrap();
    let base = tls_directives(&cert, &key);
    let text = format!(
        "events {{ worker_connections 8; }} mail {{\n\
         server {{ listen 127.0.0.1:9 ssl; protocol imap; auth_http http://127.0.0.1:9/a; {base} }}\n\
         server {{ listen 127.0.0.1:9 ssl; protocol pop3; auth_http http://127.0.0.1:9/a; {base} }}\n\
         }}\n"
    );
    let err = load_err(&text);
    assert!(err.contains("listen повторяется"), "{err}");
}

#[tokio::test]
async fn mail_implicit_tls_smtp_greeting_capabilities_and_auth() {
    let lab = Lab::open("OK").await;
    let server = boot_implicit("smtp", lab.auth_addr, "").await;
    let connector = mail_connector(server.der.clone());
    let tcp = TcpStream::connect(server.running.addr).await.unwrap();
    let mut tls = timeout(
        Duration::from_secs(4),
        connector.connect(server_name(), tcp),
    )
    .await
    .expect("SMTP TLS handshake завис")
    .expect("SMTP TLS handshake не прошёл");

    assert_eq!(read_line(&mut tls).await, "220 nginr");
    tls.write_all(b"EHLO client\r\n").await.unwrap();
    let first = read_line(&mut tls).await;
    let last = read_line(&mut tls).await;
    assert_eq!(first, "250-nginr");
    assert_eq!(
        last, "250 AUTH PLAIN LOGIN",
        "после implicit TLS STARTTLS не предлагается"
    );

    tls.write_all(b"AUTH LOGIN\r\n").await.unwrap();
    assert!(read_line(&mut tls).await.starts_with("334"));
    let user = crate::access::base64_encode(b"alice");
    tls.write_all(format!("{user}\r\n").as_bytes())
        .await
        .unwrap();
    assert!(read_line(&mut tls).await.starts_with("334"));
    let pass = crate::access::base64_encode(pass_sample().as_bytes());
    tls.write_all(format!("{pass}\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(read_line(&mut tls).await, "235 2.0.0 OK");
    assert_eq!(read_line(&mut tls).await, "READY");
    assert!(lab.seen.reached.load(Ordering::SeqCst), "AUTH не дошёл");
    assert_auth(&lab.seen, "plain", "smtp");
    assert_eq!(lab.seen.hits.load(Ordering::SeqCst), 1);

    server.running.stop().await;
    lab.shutdown().await;
}

#[tokio::test]
async fn mail_implicit_tls_pop3_greeting_and_auth() {
    let lab = Lab::open("OK").await;
    let server = boot_implicit("pop3", lab.auth_addr, "").await;
    let connector = mail_connector(server.der.clone());
    let tcp = TcpStream::connect(server.running.addr).await.unwrap();
    let mut tls = timeout(
        Duration::from_secs(4),
        connector.connect(server_name(), tcp),
    )
    .await
    .expect("POP3 TLS handshake завис")
    .expect("POP3 TLS handshake не прошёл");

    assert_eq!(read_line(&mut tls).await, "+OK nginr");
    tls.write_all(b"STLS\r\n").await.unwrap();
    assert_eq!(
        read_line(&mut tls).await,
        "-ERR",
        "STLS недопустим внутри уже установленного TLS"
    );
    tls.write_all(b"USER alice\r\n").await.unwrap();
    assert_eq!(read_line(&mut tls).await, "+OK");
    let pass = pass_sample();
    tls.write_all(format!("PASS {pass}\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(read_line(&mut tls).await, "+OK");
    assert_eq!(read_line(&mut tls).await, "READY");
    assert!(
        lab.seen.reached.load(Ordering::SeqCst),
        "USER/PASS не дошёл"
    );
    assert_auth(&lab.seen, "plain", "pop3");
    assert_eq!(lab.seen.hits.load(Ordering::SeqCst), 1);

    server.running.stop().await;
    lab.shutdown().await;
}

#[tokio::test]
async fn mail_implicit_tls_imap_greeting_and_auth() {
    let lab = Lab::open("OK").await;
    let server = boot_implicit("imap", lab.auth_addr, "").await;
    let connector = mail_connector(server.der.clone());
    let tcp = TcpStream::connect(server.running.addr).await.unwrap();
    let mut tls = timeout(
        Duration::from_secs(4),
        connector.connect(server_name(), tcp),
    )
    .await
    .expect("IMAP TLS handshake завис")
    .expect("IMAP TLS handshake не прошёл");

    assert_eq!(read_line(&mut tls).await, "* OK nginr");
    tls.write_all(b"a1 STARTTLS\r\n").await.unwrap();
    assert_eq!(
        read_line(&mut tls).await,
        "a1 BAD",
        "STARTTLS недопустим внутри уже установленного TLS"
    );
    let pass = pass_sample();
    tls.write_all(format!("a2 LOGIN alice {pass}\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(read_line(&mut tls).await, "a2 OK");
    assert_eq!(read_line(&mut tls).await, "READY");
    assert!(lab.seen.reached.load(Ordering::SeqCst), "LOGIN не дошёл");
    assert_auth(&lab.seen, "plain", "imap");
    assert_eq!(lab.seen.hits.load(Ordering::SeqCst), 1);

    server.running.stop().await;
    lab.shutdown().await;
}

#[tokio::test]
async fn mail_implicit_tls_plaintext_gets_no_protocol_greeting() {
    let lab = Lab::open("OK").await;
    let server = boot_implicit("smtp", lab.auth_addr, "").await;
    let mut tcp = TcpStream::connect(server.running.addr).await.unwrap();
    tcp.write_all(b"EHLO plaintext\r\n").await.unwrap();
    let received = timeout(Duration::from_secs(3), async {
        let mut received = Vec::new();
        let mut buf = [0u8; 128];
        loop {
            match tcp.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => received.extend_from_slice(&buf[..n]),
            }
        }
        received
    })
    .await
    .expect("открытый текст на implicit TLS порту не оборван");
    let text = String::from_utf8_lossy(&received);
    assert!(
        !text.starts_with("220"),
        "получено SMTP-приветствие: {text:?}"
    );
    assert!(!text.contains("250-"), "получен SMTP-ответ: {text:?}");
    assert_eq!(lab.seen.hits.load(Ordering::SeqCst), 0);

    let connector = mail_connector(server.der.clone());
    let after = TcpStream::connect(server.running.addr).await.unwrap();
    let mut tls = timeout(
        Duration::from_secs(4),
        connector.connect(server_name(), after),
    )
    .await
    .expect("TLS handshake после ошибки завис")
    .expect("TLS handshake после ошибки не прошёл");
    assert_eq!(read_line(&mut tls).await, "220 nginr");

    server.running.stop().await;
    lab.shutdown().await;
}

#[tokio::test]
async fn mail_implicit_tls_applies_ssl_protocols_to_handshake() {
    let lab = Lab::open("OK").await;
    let server = boot_implicit("smtp", lab.auth_addr, "ssl_protocols TLSv1.3;").await;

    let legacy = mail_connector_with(server.der.clone(), None, &[&TLS12]);
    let tcp = TcpStream::connect(server.running.addr).await.unwrap();
    let denied = timeout(Duration::from_secs(4), legacy.connect(server_name(), tcp))
        .await
        .expect("TLS1.2-клиент завис");
    assert!(denied.is_err(), "ssl_protocols TLSv1.3 не применился");

    let modern = mail_connector_with(server.der.clone(), None, &[&TLS13]);
    let tcp = TcpStream::connect(server.running.addr).await.unwrap();
    let mut tls = timeout(Duration::from_secs(4), modern.connect(server_name(), tcp))
        .await
        .expect("TLS1.3 handshake завис")
        .expect("TLS1.3 handshake не прошёл");
    assert_eq!(read_line(&mut tls).await, "220 nginr");

    server.running.stop().await;
    lab.shutdown().await;
}

#[tokio::test]
async fn mail_implicit_tls_verify_client_on_rejects_bad_clients() {
    let lab = Lab::open("OK").await;
    let material = mtls_material();
    let extra = format!(
        "{}\nssl_client_certificate \"{}\";\nssl_verify_client on;",
        tls_directives(&material.cert_path, &material.key_path),
        slash(&material.ca_path)
    );
    let text = mail_conf_listen("smtp", lab.auth_addr, "listen 127.0.0.1:0 ssl;", &extra);
    let running = Running::boot(&text).await;

    let without_cert = mail_connector_with(material.server_der.clone(), None, &[&TLS12, &TLS13]);
    let tcp = TcpStream::connect(running.addr).await.unwrap();
    let no_cert = timeout(
        Duration::from_secs(4),
        without_cert.connect(server_name(), tcp),
    )
    .await
    .expect("handshake без сертификата завис");
    let no_cert_greeting = match no_cert {
        Ok(mut tls) => read_line(&mut tls).await,
        Err(_) => String::new(),
    };
    assert!(
        !no_cert_greeting.starts_with("220"),
        "ssl_verify_client on принял клиента без сертификата: {no_cert_greeting:?}"
    );

    let (bad_cert, bad_key) = untrusted_client();
    let untrusted = mail_connector_with(
        material.server_der.clone(),
        Some((vec![bad_cert], bad_key)),
        &[&TLS12, &TLS13],
    );
    let tcp = TcpStream::connect(running.addr).await.unwrap();
    let bad = timeout(
        Duration::from_secs(4),
        untrusted.connect(server_name(), tcp),
    )
    .await
    .expect("handshake с чужим сертификатом завис");
    let bad_greeting = match bad {
        Ok(mut tls) => read_line(&mut tls).await,
        Err(_) => String::new(),
    };
    assert!(
        !bad_greeting.starts_with("220"),
        "ssl_verify_client on принял сертификат чужого CA: {bad_greeting:?}"
    );
    assert_eq!(lab.seen.hits.load(Ordering::SeqCst), 0);

    let client_cert = material.client_cert.clone();
    let client_key = material.client_key;
    let trusted = mail_connector_with(
        material.server_der.clone(),
        Some((vec![client_cert], client_key)),
        &[&TLS12, &TLS13],
    );
    let tcp = TcpStream::connect(running.addr).await.unwrap();
    let mut tls = timeout(Duration::from_secs(4), trusted.connect(server_name(), tcp))
        .await
        .expect("handshake с доверенным сертификатом завис")
        .expect("ssl_verify_client on отверг доверенный сертификат");
    assert_eq!(read_line(&mut tls).await, "220 nginr");
    tls.write_all(b"QUIT\r\n").await.unwrap();
    assert_eq!(read_line(&mut tls).await, "221 nginr");

    running.stop().await;
    lab.shutdown().await;
}

#[tokio::test]
async fn mail_implicit_tls_verify_client_optional_allows_absent_certificate() {
    let lab = Lab::open("OK").await;
    let material = mtls_material();
    let extra = format!(
        "{}\nssl_client_certificate \"{}\";\nssl_verify_client optional;",
        tls_directives(&material.cert_path, &material.key_path),
        slash(&material.ca_path)
    );
    let text = mail_conf_listen("smtp", lab.auth_addr, "listen 127.0.0.1:0 ssl;", &extra);
    let running = Running::boot(&text).await;
    let connector = mail_connector(material.server_der.clone());
    let tcp = TcpStream::connect(running.addr).await.unwrap();
    let mut tls = timeout(
        Duration::from_secs(4),
        connector.connect(server_name(), tcp),
    )
    .await
    .expect("optional handshake завис")
    .expect("ssl_verify_client optional отверг отсутствие сертификата");
    assert_eq!(read_line(&mut tls).await, "220 nginr");

    running.stop().await;
    lab.shutdown().await;
}

#[tokio::test]
async fn mail_implicit_tls_is_per_listener_and_keeps_starttls_flow() {
    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    let lab = Lab::open("OK").await;
    let issued = issue_cert();
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, &issued.cert_pem).unwrap();
    std::fs::write(&key, &issued.key_pem).unwrap();
    let implicit_port = free_port();
    let mut plain_port = free_port();
    while plain_port == implicit_port {
        plain_port = free_port();
    }
    let text = format!(
        "events {{ worker_connections 32; }}\n\
         mail {{\n\
           auth_http http://{}/auth;\n\
           server {{\n\
             listen 127.0.0.1:{implicit_port} ssl;\n\
             listen 127.0.0.1:{plain_port};\n\
             protocol imap;\n\
             timeout 5s;\n\
             proxy_timeout 5s;\n\
             auth_http_timeout 5s;\n\
             starttls only;\n\
             {}\n\
           }}\n\
         }}\n",
        lab.auth_addr,
        tls_directives(&cert, &key)
    );
    let running = Running::boot(&text).await;
    assert_eq!(running.addrs.len(), 2);

    let connector = mail_connector(issued.der.clone());
    let tcp = TcpStream::connect(running.addrs[0]).await.unwrap();
    let mut implicit = timeout(
        Duration::from_secs(4),
        connector.connect(server_name(), tcp),
    )
    .await
    .expect("implicit handshake завис")
    .expect("implicit handshake не прошёл");
    assert_eq!(read_line(&mut implicit).await, "* OK nginr");
    drop(implicit);

    let mut plain = TcpStream::connect(running.addrs[1]).await.unwrap();
    assert_eq!(read_line(&mut plain).await, "* OK nginr");
    let pass = pass_sample();
    plain
        .write_all(format!("a1 LOGIN alice {pass}\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(read_line(&mut plain).await, "a1 NO");
    assert_eq!(lab.seen.hits.load(Ordering::SeqCst), 0);
    plain.write_all(b"a2 STARTTLS\r\n").await.unwrap();
    assert_eq!(read_line(&mut plain).await, "a2 OK");
    let mut tls = timeout(
        Duration::from_secs(4),
        connector.connect(server_name(), plain),
    )
    .await
    .expect("STARTTLS handshake завис")
    .expect("STARTTLS handshake не прошёл");
    tls.write_all(format!("a3 LOGIN alice {pass}\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(read_line(&mut tls).await, "a3 OK");
    assert_eq!(read_line(&mut tls).await, "READY");
    assert!(lab.seen.reached.load(Ordering::SeqCst));
    assert_auth(&lab.seen, "plain", "imap");
    assert_eq!(lab.seen.hits.load(Ordering::SeqCst), 1);

    running.stop().await;
    lab.shutdown().await;
}

fn capability_list(config: &crate::config::Config, index: usize) -> Vec<&str> {
    config.mail.doors[index]
        .session
        .capabilities
        .iter()
        .map(String::as_str)
        .collect()
}

#[test]
fn mail_capabilities_defaults_follow_protocol() {
    let text = "events { worker_connections 8; }\n\
         mail {\n\
           auth_http http://127.0.0.1:9/auth;\n\
           server { listen 127.0.0.1:9; protocol smtp; }\n\
           server { listen 127.0.0.1:10; protocol pop3; }\n\
           server { listen 127.0.0.1:11; protocol imap; }\n\
         }\n";
    let config = load_ok(text);
    assert_eq!(capability_list(&config, 0), Vec::<&str>::new());
    assert_eq!(capability_list(&config, 1), vec!["TOP", "USER", "UIDL"]);
    assert_eq!(
        capability_list(&config, 2),
        vec!["IMAP4", "IMAP4rev1", "UIDPLUS"]
    );
}

#[test]
fn mail_capabilities_inherit_override_and_repeat() {
    let text = "events { worker_connections 8; }\n\
         mail {\n\
           auth_http http://127.0.0.1:9/auth;\n\
           smtp_capabilities \"SIZE 10485760\" 8BITMIME;\n\
           smtp_capabilities DSN auto;\n\
           pop3_capabilities LAST;\n\
           pop3_capabilities \"EXPIRE NEVER\";\n\
           imap_capabilities IDLE;\n\
           server { listen 127.0.0.1:9; protocol smtp; }\n\
           server { listen 127.0.0.1:10; protocol smtp; smtp_capabilities PIPELINING; }\n\
           server { listen 127.0.0.1:11; protocol smtp;\n\
             smtp_capabilities ENHANCEDSTATUSCODES;\n\
             smtp_capabilities \"SIZE 1\"; }\n\
           server { listen 127.0.0.1:12; protocol pop3; }\n\
           server { listen 127.0.0.1:13; protocol imap;\n\
             imap_capabilities \"LITERAL+\" QUOTA;\n\
             imap_capabilities IDLE; }\n\
         }\n";
    let config = load_ok(text);
    assert_eq!(
        capability_list(&config, 0),
        vec!["SIZE 10485760", "8BITMIME", "DSN", "auto"]
    );
    assert_eq!(capability_list(&config, 1), vec!["PIPELINING"]);
    assert_eq!(
        capability_list(&config, 2),
        vec!["ENHANCEDSTATUSCODES", "SIZE 1"]
    );
    assert_eq!(capability_list(&config, 3), vec!["LAST", "EXPIRE NEVER"]);
    assert_eq!(
        capability_list(&config, 4),
        vec!["LITERAL+", "QUOTA", "IDLE"]
    );
}

#[test]
fn mail_capabilities_reject_empty_and_injected_values() {
    let base = "events { worker_connections 8; }\n\
         mail { auth_http http://127.0.0.1:9/a;\n\
           server { listen 127.0.0.1:9; protocol smtp; ";
    let cases = [
        ("smtp_capabilities;", "нужен аргумент"),
        ("smtp_capabilities \"\";", "недопустимый аргумент"),
        ("smtp_capabilities \"   \";", "недопустимый аргумент"),
        (
            "smtp_capabilities \"SIZE 10\\r\\n250 INJECT\";",
            "недопустимый аргумент",
        ),
        ("pop3_capabilities TOP \"a\\nb\";", "недопустимый аргумент"),
        ("imap_capabilities IDLE \"\\tX\";", "недопустимый аргумент"),
    ];
    for (directive, expected) in cases {
        let text = format!("{base}{directive} }} }}\n");
        let err = load_err(&text);
        assert!(err.contains(expected), "{directive} -> {err}");
        assert!(err.contains("_capabilities"), "{directive} -> {err}");
    }
}

#[test]
fn mail_capabilities_are_rejected_outside_mail() {
    for text in [
        "events { worker_connections 8; }\n\
         http { server { listen 127.0.0.1:9; smtp_capabilities PIPELINING; } }\n",
        "events { worker_connections 8; }\n\
         stream { server { listen 127.0.0.1:9; pop3_capabilities TOP; } }\n",
    ] {
        let err = load_err(text);
        assert!(err.contains("_capabilities"), "{err}");
        assert!(!err.contains("есть в nginx, у нас пока нет"), "{err}");
    }
}

async fn read_smtp_reply<S>(io: &mut S) -> Vec<String>
where
    S: AsyncRead + Unpin,
{
    let mut lines = Vec::new();
    for _ in 0..64 {
        let line = read_line(io).await;
        let done = line.as_bytes().get(3) == Some(&b' ');
        lines.push(line);
        if done {
            break;
        }
    }
    lines
}

async fn read_dot_reply<S>(io: &mut S) -> Vec<String>
where
    S: AsyncRead + Unpin,
{
    let mut lines = Vec::new();
    for _ in 0..128 {
        let line = read_line(io).await;
        let done = line == "." || line.starts_with("-ERR") || line.is_empty();
        lines.push(line);
        if done {
            break;
        }
    }
    lines
}

#[tokio::test]
async fn smtp_ehlo_custom_capabilities_on_starttls() {
    let lab = Lab::open("OK").await;
    let issued = issue_cert();
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, &issued.cert_pem).unwrap();
    std::fs::write(&key, &issued.key_pem).unwrap();
    let extra = format!(
        "server_name mail.example.test;\n\
         smtp_capabilities \"SIZE 10485760\" 8BITMIME DSN;\n\
         starttls on;\n{}",
        tls_directives(&cert, &key)
    );
    let running = Running::boot(&mail_conf("smtp", lab.auth_addr, &extra)).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    assert_eq!(
        read_line(&mut client).await,
        "220 mail.example.test ESMTP ready"
    );
    client.write_all(b"EHLO client\r\n").await.unwrap();
    assert_eq!(
        read_smtp_reply(&mut client).await,
        vec![
            "250-mail.example.test",
            "250-SIZE 10485760",
            "250-8BITMIME",
            "250-DSN",
            "250-AUTH PLAIN LOGIN",
            "250 STARTTLS",
        ]
    );
    client.write_all(b"HELO client\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "250 mail.example.test");

    client.write_all(b"STARTTLS\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "220 nginr");
    let connector = mail_connector(issued.der.clone());
    let mut tls = timeout(
        Duration::from_secs(4),
        connector.connect(server_name(), client),
    )
    .await
    .expect("SMTP STARTTLS handshake завис")
    .expect("SMTP STARTTLS handshake не прошёл");
    tls.write_all(b"EHLO client\r\n").await.unwrap();
    assert_eq!(
        read_smtp_reply(&mut tls).await,
        vec![
            "250-mail.example.test",
            "250-SIZE 10485760",
            "250-8BITMIME",
            "250-DSN",
            "250 AUTH PLAIN LOGIN",
        ],
        "после TLS STARTTLS больше не рекламируется"
    );
    tls.write_all(b"QUIT\r\n").await.unwrap();
    assert_eq!(read_line(&mut tls).await, "221 nginr");

    running.stop().await;
    lab.shutdown().await;
}

#[tokio::test]
async fn smtp_ehlo_starttls_only_hides_auth_until_tls() {
    let lab = Lab::open("OK").await;
    let issued = issue_cert();
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, &issued.cert_pem).unwrap();
    std::fs::write(&key, &issued.key_pem).unwrap();
    let extra = format!(
        "server_name mail.example.test;\n\
         smtp_capabilities DSN;\n\
         starttls only;\n{}",
        tls_directives(&cert, &key)
    );
    let running = Running::boot(&mail_conf("smtp", lab.auth_addr, &extra)).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    assert_eq!(
        read_line(&mut client).await,
        "220 mail.example.test ESMTP ready"
    );
    client.write_all(b"EHLO client\r\n").await.unwrap();
    assert_eq!(
        read_smtp_reply(&mut client).await,
        vec!["250-mail.example.test", "250-DSN", "250 STARTTLS",],
        "в starttls only до TLS не должно быть AUTH"
    );
    client.write_all(b"STARTTLS\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "220 nginr");
    let connector = mail_connector(issued.der.clone());
    let mut tls = timeout(
        Duration::from_secs(4),
        connector.connect(server_name(), client),
    )
    .await
    .expect("SMTP STARTTLS-only handshake завис")
    .expect("SMTP STARTTLS-only handshake не прошёл");
    tls.write_all(b"EHLO client\r\n").await.unwrap();
    assert_eq!(
        read_smtp_reply(&mut tls).await,
        vec!["250-mail.example.test", "250-DSN", "250 AUTH PLAIN LOGIN",],
        "после TLS AUTH возвращается, STARTTLS исчезает"
    );
    tls.write_all(b"QUIT\r\n").await.unwrap();
    assert_eq!(read_line(&mut tls).await, "221 nginr");

    running.stop().await;
    lab.shutdown().await;
}

#[tokio::test]
async fn smtp_ehlo_default_and_custom_implicit_tls() {
    let lab = Lab::open("OK").await;
    let running = Running::boot(&mail_conf("smtp", lab.auth_addr, "")).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    assert_eq!(read_line(&mut client).await, "220 nginr");
    client.write_all(b"EHLO client\r\n").await.unwrap();
    assert_eq!(
        read_smtp_reply(&mut client).await,
        vec!["250-nginr", "250 AUTH PLAIN LOGIN"]
    );
    client.write_all(b"HELO client\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "250 nginr");
    client.write_all(b"QUIT\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "221 nginr");
    running.stop().await;

    let server = boot_implicit("smtp", lab.auth_addr, "smtp_capabilities PIPELINING;\n").await;
    let connector = mail_connector(server.der.clone());
    let tcp = TcpStream::connect(server.running.addr).await.unwrap();
    let mut tls = timeout(
        Duration::from_secs(4),
        connector.connect(server_name(), tcp),
    )
    .await
    .expect("SMTP implicit TLS handshake завис")
    .expect("SMTP implicit TLS handshake не прошёл");
    assert_eq!(read_line(&mut tls).await, "220 nginr");
    tls.write_all(b"EHLO client\r\n").await.unwrap();
    assert_eq!(
        read_smtp_reply(&mut tls).await,
        vec!["250-nginr", "250-PIPELINING", "250 AUTH PLAIN LOGIN"],
        "implicit TLS не рекламирует STARTTLS, но показывает custom caps"
    );
    tls.write_all(b"QUIT\r\n").await.unwrap();
    assert_eq!(read_line(&mut tls).await, "221 nginr");
    server.running.stop().await;
    lab.shutdown().await;
}

#[tokio::test]
async fn pop3_capa_defaults_custom_and_user_state() {
    let lab = Lab::open("OK").await;
    let running = Running::boot(&mail_conf("pop3", lab.auth_addr, "")).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    assert_eq!(read_line(&mut client).await, "+OK nginr");
    client.write_all(b"CAPA\r\n").await.unwrap();
    assert_eq!(
        read_dot_reply(&mut client).await,
        vec![
            "+OK Capability list follows",
            "TOP",
            "USER",
            "UIDL",
            "SASL PLAIN LOGIN",
            "."
        ]
    );
    client.write_all(b"CAPA extra\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "-ERR");
    client.write_all(b"USER alice\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "+OK");
    client.write_all(b"CAPA\r\n").await.unwrap();
    assert_eq!(
        read_dot_reply(&mut client).await,
        vec![
            "+OK Capability list follows",
            "TOP",
            "USER",
            "UIDL",
            "SASL PLAIN LOGIN",
            "."
        ]
    );
    let pass = pass_sample();
    client
        .write_all(format!("PASS {pass}\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(read_line(&mut client).await, "+OK");
    assert_eq!(read_line(&mut client).await, "READY");
    assert!(lab.seen.reached.load(Ordering::SeqCst));
    running.stop().await;

    let running = Running::boot(&mail_conf(
        "pop3",
        lab.auth_addr,
        "pop3_capabilities LAST \"EXPIRE NEVER\";\n",
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    assert_eq!(read_line(&mut client).await, "+OK nginr");
    client.write_all(b"CAPA\r\n").await.unwrap();
    assert_eq!(
        read_dot_reply(&mut client).await,
        vec![
            "+OK Capability list follows",
            "LAST",
            "EXPIRE NEVER",
            "SASL PLAIN LOGIN",
            "."
        ],
        "custom pop3_capabilities заменяет дефолты"
    );
    client.write_all(b"QUIT\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "+OK");
    running.stop().await;
    lab.shutdown().await;
}

#[tokio::test]
async fn pop3_capa_starttls_on_advertises_stls_before_user_only() {
    let lab = Lab::open("OK").await;
    let issued = issue_cert();
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, &issued.cert_pem).unwrap();
    std::fs::write(&key, &issued.key_pem).unwrap();
    let extra = format!("starttls on;\n{}", tls_directives(&cert, &key));
    let running = Running::boot(&mail_conf("pop3", lab.auth_addr, &extra)).await;

    let mut client = TcpStream::connect(running.addr).await.unwrap();
    assert_eq!(read_line(&mut client).await, "+OK nginr");
    client.write_all(b"CAPA\r\n").await.unwrap();
    assert_eq!(
        read_dot_reply(&mut client).await,
        vec![
            "+OK Capability list follows",
            "TOP",
            "USER",
            "UIDL",
            "SASL PLAIN LOGIN",
            "STLS",
            "."
        ]
    );
    client.write_all(b"USER alice\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "+OK");
    client.write_all(b"CAPA\r\n").await.unwrap();
    assert_eq!(
        read_dot_reply(&mut client).await,
        vec![
            "+OK Capability list follows",
            "TOP",
            "USER",
            "UIDL",
            "SASL PLAIN LOGIN",
            "."
        ],
        "после USER nginx больше не рекламирует STLS"
    );
    drop(client);

    let mut client = TcpStream::connect(running.addr).await.unwrap();
    assert_eq!(read_line(&mut client).await, "+OK nginr");
    client.write_all(b"STLS\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "+OK");
    let connector = mail_connector(issued.der.clone());
    let mut tls = timeout(
        Duration::from_secs(4),
        connector.connect(server_name(), client),
    )
    .await
    .expect("POP3 STLS handshake завис")
    .expect("POP3 STLS handshake не прошёл");
    tls.write_all(b"CAPA\r\n").await.unwrap();
    assert_eq!(
        read_dot_reply(&mut tls).await,
        vec![
            "+OK Capability list follows",
            "TOP",
            "USER",
            "UIDL",
            "SASL PLAIN LOGIN",
            "."
        ],
        "после TLS STLS не рекламируется"
    );
    tls.write_all(b"QUIT\r\n").await.unwrap();
    assert_eq!(read_line(&mut tls).await, "+OK");

    running.stop().await;
    lab.shutdown().await;
}

#[tokio::test]
async fn pop3_capa_starttls_only_hides_user_and_stls_after_tls() {
    let lab = Lab::open("OK").await;
    let issued = issue_cert();
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, &issued.cert_pem).unwrap();
    std::fs::write(&key, &issued.key_pem).unwrap();
    let extra = format!("starttls only;\n{}", tls_directives(&cert, &key));
    let running = Running::boot(&mail_conf("pop3", lab.auth_addr, &extra)).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    assert_eq!(read_line(&mut client).await, "+OK nginr");
    client.write_all(b"USER alice\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "-ERR");
    client.write_all(b"CAPA\r\n").await.unwrap();
    assert_eq!(
        read_dot_reply(&mut client).await,
        vec![
            "+OK Capability list follows",
            "TOP",
            "UIDL",
            "SASL PLAIN LOGIN",
            "STLS",
            "."
        ],
        "в starttls only USER скрыт до TLS"
    );
    client.write_all(b"STLS\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "+OK");
    let connector = mail_connector(issued.der.clone());
    let mut tls = timeout(
        Duration::from_secs(4),
        connector.connect(server_name(), client),
    )
    .await
    .expect("POP3 starttls-only handshake завис")
    .expect("POP3 starttls-only handshake не прошёл");
    tls.write_all(b"CAPA\r\n").await.unwrap();
    assert_eq!(
        read_dot_reply(&mut tls).await,
        vec![
            "+OK Capability list follows",
            "TOP",
            "USER",
            "UIDL",
            "SASL PLAIN LOGIN",
            "."
        ],
        "после TLS USER возвращается, STLS исчезает"
    );
    tls.write_all(b"QUIT\r\n").await.unwrap();
    assert_eq!(read_line(&mut tls).await, "+OK");
    running.stop().await;
    lab.shutdown().await;
}

#[tokio::test]
async fn pop3_capa_implicit_tls_has_custom_caps_without_stls() {
    let lab = Lab::open("OK").await;
    let server = boot_implicit(
        "pop3",
        lab.auth_addr,
        "pop3_capabilities LAST \"EXPIRE NEVER\";\n",
    )
    .await;
    let connector = mail_connector(server.der.clone());
    let tcp = TcpStream::connect(server.running.addr).await.unwrap();
    let mut tls = timeout(
        Duration::from_secs(4),
        connector.connect(server_name(), tcp),
    )
    .await
    .expect("POP3 implicit TLS handshake завис")
    .expect("POP3 implicit TLS handshake не прошёл");
    assert_eq!(read_line(&mut tls).await, "+OK nginr");
    tls.write_all(b"CAPA\r\n").await.unwrap();
    assert_eq!(
        read_dot_reply(&mut tls).await,
        vec![
            "+OK Capability list follows",
            "LAST",
            "EXPIRE NEVER",
            "SASL PLAIN LOGIN",
            "."
        ],
        "implicit TLS CAPA не рекламирует STLS"
    );
    tls.write_all(b"QUIT\r\n").await.unwrap();
    assert_eq!(read_line(&mut tls).await, "+OK");
    server.running.stop().await;
    lab.shutdown().await;
}

#[tokio::test]
async fn imap_capability_defaults_custom_case_and_args() {
    let lab = Lab::open("OK").await;
    let running = Running::boot(&mail_conf("imap", lab.auth_addr, "")).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    assert_eq!(read_line(&mut client).await, "* OK nginr");
    client.write_all(b"a1 CAPABILITY\r\n").await.unwrap();
    assert_eq!(
        read_line(&mut client).await,
        "* CAPABILITY IMAP4 IMAP4rev1 UIDPLUS AUTH=PLAIN"
    );
    assert_eq!(read_line(&mut client).await, "a1 OK");
    client.write_all(b"a2 capability\r\n").await.unwrap();
    assert_eq!(
        read_line(&mut client).await,
        "* CAPABILITY IMAP4 IMAP4rev1 UIDPLUS AUTH=PLAIN"
    );
    assert_eq!(read_line(&mut client).await, "a2 OK");
    client.write_all(b"a3 CAPABILITY extra\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "a3 BAD");
    let pass = pass_sample();
    client
        .write_all(format!("a4 LOGIN alice {pass}\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(read_line(&mut client).await, "a4 OK");
    assert_eq!(read_line(&mut client).await, "READY");
    assert!(lab.seen.reached.load(Ordering::SeqCst));
    running.stop().await;

    let running = Running::boot(&mail_conf(
        "imap",
        lab.auth_addr,
        "imap_capabilities IDLE \"LITERAL+\" QUOTA;\n",
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    assert_eq!(read_line(&mut client).await, "* OK nginr");
    client.write_all(b"b1 CAPABILITY\r\n").await.unwrap();
    assert_eq!(
        read_line(&mut client).await,
        "* CAPABILITY IDLE LITERAL+ QUOTA AUTH=PLAIN"
    );
    assert_eq!(read_line(&mut client).await, "b1 OK");
    running.stop().await;
    lab.shutdown().await;
}

#[tokio::test]
async fn imap_capability_starttls_variants() {
    let lab = Lab::open("OK").await;
    let issued = issue_cert();
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, &issued.cert_pem).unwrap();
    std::fs::write(&key, &issued.key_pem).unwrap();
    let tls = tls_directives(&cert, &key);
    let connector = mail_connector(issued.der.clone());

    let extra = format!("imap_capabilities IDLE QUOTA;\nstarttls on;\n{tls}");
    let running = Running::boot(&mail_conf("imap", lab.auth_addr, &extra)).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    assert_eq!(read_line(&mut client).await, "* OK nginr");
    client.write_all(b"a1 CAPABILITY\r\n").await.unwrap();
    assert_eq!(
        read_line(&mut client).await,
        "* CAPABILITY IDLE QUOTA AUTH=PLAIN STARTTLS"
    );
    assert_eq!(read_line(&mut client).await, "a1 OK");
    client.write_all(b"a2 STARTTLS\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "a2 OK");
    let mut tls_stream = timeout(
        Duration::from_secs(4),
        connector.connect(server_name(), client),
    )
    .await
    .expect("IMAP STARTTLS handshake завис")
    .expect("IMAP STARTTLS handshake не прошёл");
    tls_stream.write_all(b"a3 CAPABILITY\r\n").await.unwrap();
    assert_eq!(
        read_line(&mut tls_stream).await,
        "* CAPABILITY IDLE QUOTA AUTH=PLAIN"
    );
    assert_eq!(read_line(&mut tls_stream).await, "a3 OK");
    tls_stream.write_all(b"a4 LOGOUT\r\n").await.unwrap();
    assert_eq!(read_line(&mut tls_stream).await, "a4 OK");
    running.stop().await;

    let extra = format!("imap_capabilities IDLE QUOTA;\nstarttls only;\n{tls}");
    let running = Running::boot(&mail_conf("imap", lab.auth_addr, &extra)).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    assert_eq!(read_line(&mut client).await, "* OK nginr");
    client.write_all(b"b1 CAPABILITY\r\n").await.unwrap();
    assert_eq!(
        read_line(&mut client).await,
        "* CAPABILITY IDLE QUOTA AUTH=PLAIN STARTTLS LOGINDISABLED"
    );
    assert_eq!(read_line(&mut client).await, "b1 OK");
    client.write_all(b"b2 STARTTLS\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "b2 OK");
    let mut tls_stream = timeout(
        Duration::from_secs(4),
        connector.connect(server_name(), client),
    )
    .await
    .expect("IMAP starttls-only handshake завис")
    .expect("IMAP starttls-only handshake не прошёл");
    tls_stream.write_all(b"b3 CAPABILITY\r\n").await.unwrap();
    assert_eq!(
        read_line(&mut tls_stream).await,
        "* CAPABILITY IDLE QUOTA AUTH=PLAIN",
        "после TLS ни STARTTLS, ни LOGINDISABLED не рекламируются"
    );
    assert_eq!(read_line(&mut tls_stream).await, "b3 OK");
    tls_stream.write_all(b"b4 LOGOUT\r\n").await.unwrap();
    assert_eq!(read_line(&mut tls_stream).await, "b4 OK");
    running.stop().await;
    lab.shutdown().await;
}

#[tokio::test]
async fn imap_capability_implicit_tls_has_custom_caps_without_starttls() {
    let lab = Lab::open("OK").await;
    let server = boot_implicit("imap", lab.auth_addr, "imap_capabilities IDLE QUOTA;\n").await;
    let connector = mail_connector(server.der.clone());
    let tcp = TcpStream::connect(server.running.addr).await.unwrap();
    let mut tls = timeout(
        Duration::from_secs(4),
        connector.connect(server_name(), tcp),
    )
    .await
    .expect("IMAP implicit TLS handshake завис")
    .expect("IMAP implicit TLS handshake не прошёл");
    assert_eq!(read_line(&mut tls).await, "* OK nginr");
    tls.write_all(b"c1 CAPABILITY\r\n").await.unwrap();
    assert_eq!(
        read_line(&mut tls).await,
        "* CAPABILITY IDLE QUOTA AUTH=PLAIN",
        "implicit TLS не рекламирует STARTTLS"
    );
    assert_eq!(read_line(&mut tls).await, "c1 OK");
    tls.write_all(b"c2 LOGOUT\r\n").await.unwrap();
    assert_eq!(read_line(&mut tls).await, "c2 OK");
    server.running.stop().await;
    lab.shutdown().await;
}

// ---------- proxy_ssl: TLS-клиент к backend почтового прокси ----------

struct AuthLab {
    auth_addr: SocketAddr,
    stop: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl AuthLab {
    async fn open(backend: SocketAddr) -> Self {
        let auth = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let auth_addr = auth.local_addr().unwrap();
        let stop = CancellationToken::new();
        let task = spawn_auth(auth, backend, "OK", fresh_seen(), stop.clone());
        Self {
            auth_addr,
            stop,
            task,
        }
    }

    async fn shutdown(self) {
        self.stop.cancel();
        let _ = self.task.await;
    }
}

struct ProxyPki {
    _dir: tempfile::TempDir,
    ca_path: PathBuf,
    other_ca_path: PathBuf,
    client_cert_path: PathBuf,
    client_key_path: PathBuf,
    crl_path: PathBuf,
    ca_der: CertificateDer<'static>,
    server_cert_pem: String,
    server_key_pem: String,
}

impl ProxyPki {
    fn new() -> Self {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params =
            rcgen::CertificateParams::new(vec!["mail-proxy-test-ca.invalid".to_string()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);

        let other_key = rcgen::KeyPair::generate().unwrap();
        let mut other_params =
            rcgen::CertificateParams::new(vec!["other-mail-ca.invalid".to_string()]).unwrap();
        other_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        other_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let other_cert = other_params.self_signed(&other_key).unwrap();

        let server_key = rcgen::KeyPair::generate().unwrap();
        let mut server_params = rcgen::CertificateParams::new(vec![
            "backend.test".to_string(),
            "127.0.0.1".to_string(),
        ])
        .unwrap();
        server_params.serial_number = Some(rcgen::SerialNumber::from(4242u64));
        server_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        server_params.key_usages = vec![
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::KeyEncipherment,
        ];
        let server_cert = server_params.signed_by(&server_key, &issuer).unwrap();

        let client_key = rcgen::KeyPair::generate().unwrap();
        let mut client_params =
            rcgen::CertificateParams::new(vec!["mail-client.invalid".to_string()]).unwrap();
        client_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        client_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        let client_cert = client_params.signed_by(&client_key, &issuer).unwrap();

        let crl = rcgen::CertificateRevocationListParams {
            this_update: rcgen::date_time_ymd(2025, 1, 1),
            next_update: rcgen::date_time_ymd(2035, 1, 1),
            crl_number: rcgen::SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: vec![rcgen::RevokedCertParams {
                serial_number: rcgen::SerialNumber::from(4242u64),
                revocation_time: rcgen::date_time_ymd(2025, 1, 1),
                reason_code: Some(rcgen::RevocationReason::KeyCompromise),
                invalidity_date: None,
            }],
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        }
        .signed_by(&issuer)
        .unwrap();

        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("ca.pem");
        let other_ca_path = dir.path().join("other-ca.pem");
        let client_cert_path = dir.path().join("client.pem");
        let client_key_path = dir.path().join("client.key");
        let crl_path = dir.path().join("revoked.pem");
        std::fs::write(&ca_path, ca_cert.pem()).unwrap();
        std::fs::write(&other_ca_path, other_cert.pem()).unwrap();
        std::fs::write(&client_cert_path, client_cert.pem()).unwrap();
        std::fs::write(&client_key_path, client_key.serialize_pem()).unwrap();
        std::fs::write(&crl_path, crl.pem().unwrap()).unwrap();
        Self {
            _dir: dir,
            ca_path,
            other_ca_path,
            client_cert_path,
            client_key_path,
            crl_path,
            ca_der: CertificateDer::from(ca_cert.der().to_vec()),
            server_cert_pem: server_cert.pem(),
            server_key_pem: server_key.serialize_pem(),
        }
    }

    fn server_config(
        &self,
        versions: &[&'static rustls::SupportedProtocolVersion],
        require_client: bool,
    ) -> Arc<rustls::ServerConfig> {
        use rustls::pki_types::pem::PemObject;
        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(self.server_cert_pem.as_bytes())
                .collect::<Result<_, _>>()
                .unwrap();
        let key = PrivateKeyDer::from_pem_slice(self.server_key_pem.as_bytes()).unwrap();
        let provider = crate::tls::ring_provider();
        let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(versions)
            .unwrap();
        let builder = if require_client {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(self.ca_der.clone()).unwrap();
            let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                provider,
            )
            .build()
            .unwrap();
            builder.with_client_cert_verifier(verifier)
        } else {
            builder.with_no_client_auth()
        };
        Arc::new(builder.with_single_cert(certs, key).unwrap())
    }
}

#[derive(Clone, Default)]
struct WireLog {
    /// Сырые байты, прочитанные сервером из сокета (до расшифровки TLS).
    read: Arc<Mutex<Vec<u8>>>,
}

impl WireLog {
    fn read_bytes(&self) -> Vec<u8> {
        self.read
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }
}

/// Записывает всё, что mail-прокси отправил в TCP-сокет до TLS-расшифровки.
/// Нужен, чтобы проверить отсутствие plaintext prelude при ошибке рукопожатия.
struct RecordingStream {
    inner: TcpStream,
    log: WireLog,
}

impl RecordingStream {
    fn new(inner: TcpStream, log: WireLog) -> Self {
        Self { inner, log }
    }
}

impl AsyncRead for RecordingStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &result {
            let newly = buf.filled()[before..].to_vec();
            if !newly.is_empty() {
                self.log
                    .read
                    .lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .extend_from_slice(&newly);
            }
        }
        result
    }
}

impl AsyncWrite for RecordingStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Clone, Debug)]
struct MailTlsSeen {
    sni: Option<String>,
    handshake: String,
    version: &'static str,
    cipher: String,
    client_cert: bool,
    lines: Vec<String>,
}

/// TLS backend почтового прокси. После рукопожатия читает prelude (число
/// строк зависит от протокола), отвечает `READY`, затем на `PING` — `PONG`.
struct MailTlsMock {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<MailTlsSeen>>>,
    wires: Arc<Mutex<Vec<WireLog>>>,
    attempts: Arc<AtomicU32>,
    failures: Arc<AtomicU32>,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl MailTlsMock {
    async fn start(config: Arc<rustls::ServerConfig>, protocol: Protocol) -> Self {
        Self::start_inner(config, protocol, false).await
    }

    async fn start_inner(
        config: Arc<rustls::ServerConfig>,
        protocol: Protocol,
        expect_proxy_header: bool,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(config);
        let seen: Arc<Mutex<Vec<MailTlsSeen>>> = Arc::new(Mutex::new(Vec::new()));
        let wires: Arc<Mutex<Vec<WireLog>>> = Arc::new(Mutex::new(Vec::new()));
        let attempts = Arc::new(AtomicU32::new(0));
        let failures = Arc::new(AtomicU32::new(0));
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let seen_loop = Arc::clone(&seen);
        let wires_loop = Arc::clone(&wires);
        let opened = Arc::clone(&attempts);
        let failed = Arc::clone(&failures);
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = stop.cancelled() => break,
                    result = listener.accept() => result,
                };
                let Ok((socket, _)) = accepted else {
                    break;
                };
                opened.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                let seen = Arc::clone(&seen_loop);
                let wires = Arc::clone(&wires_loop);
                let failed = Arc::clone(&failed);
                tokio::spawn(async move {
                    let wire = WireLog::default();
                    wires
                        .lock()
                        .unwrap_or_else(|err| err.into_inner())
                        .push(wire.clone());
                    let recording = RecordingStream::new(socket, wire);
                    let accepted =
                        match timeout(Duration::from_secs(5), acceptor.accept(recording)).await {
                            Ok(Ok(tls)) => tls,
                            _ => {
                                failed.fetch_add(1, Ordering::SeqCst);
                                return;
                            }
                        };
                    let mut tls = accepted;
                    let (sni, handshake, version, cipher, client_cert) = {
                        let connection = tls.get_ref().1;
                        (
                            connection.server_name().map(str::to_string),
                            format!("{:?}", connection.handshake_kind()),
                            crate::tls::version_name(connection.protocol_version()),
                            connection
                                .negotiated_cipher_suite()
                                .map(|suite| format!("{:?}", suite.suite()))
                                .unwrap_or_default(),
                            connection
                                .peer_certificates()
                                .is_some_and(|certs| !certs.is_empty()),
                        )
                    };
                    let idx = {
                        let mut list = seen.lock().unwrap_or_else(|err| err.into_inner());
                        list.push(MailTlsSeen {
                            sni,
                            handshake,
                            version,
                            cipher,
                            client_cert,
                            lines: Vec::new(),
                        });
                        list.len() - 1
                    };
                    let record = |line: &str| {
                        seen.lock().unwrap_or_else(|err| err.into_inner())[idx]
                            .lines
                            .push(line.to_string());
                    };
                    // M7: backend сначала приветствует, затем nginr ведёт
                    // nginx-style диалог; записываем все полученные строки.
                    let mut pending: Vec<String> = Vec::new();
                    if expect_proxy_header {
                        let line = read_line(&mut tls).await;
                        if line.is_empty() {
                            return;
                        }
                        record(&line);
                    }
                    match protocol {
                        Protocol::Smtp => {
                            if tls.write_all(b"220 mock ESMTP\r\n").await.is_err() {
                                return;
                            }
                            let line = read_line(&mut tls).await;
                            if line.is_empty() {
                                return;
                            }
                            record(&line);
                            if tls.write_all(b"250 mock\r\n").await.is_err() {
                                return;
                            }
                            let line = read_line(&mut tls).await;
                            if line.is_empty() {
                                return;
                            }
                            record(&line);
                            if line.to_ascii_uppercase().starts_with("XCLIENT") {
                                if tls.write_all(b"250 mock\r\n").await.is_err() {
                                    return;
                                }
                                let line = read_line(&mut tls).await;
                                if line.is_empty() {
                                    return;
                                }
                                record(&line);
                                if tls.write_all(b"250 mock\r\n").await.is_err() {
                                    return;
                                }
                            } else {
                                pending.push(line);
                            }
                        }
                        Protocol::Pop3 => {
                            if tls.write_all(b"+OK mock\r\n").await.is_err() {
                                return;
                            }
                            for _ in 0..2 {
                                let line = read_line(&mut tls).await;
                                if line.is_empty() {
                                    return;
                                }
                                record(&line);
                                if tls.write_all(b"+OK\r\n").await.is_err() {
                                    return;
                                }
                            }
                        }
                        Protocol::Imap => {
                            if tls.write_all(b"* OK mock\r\n").await.is_err() {
                                return;
                            }
                            let first = read_line(&mut tls).await;
                            if first.is_empty() {
                                return;
                            }
                            record(&first);
                            let tag = first.split(' ').next().unwrap_or("a1").to_string();
                            if tls.write_all(b"+ \r\n").await.is_err() {
                                return;
                            }
                            let second = read_line(&mut tls).await;
                            if second.is_empty() {
                                return;
                            }
                            record(&second);
                            if tls.write_all(b"+ \r\n").await.is_err() {
                                return;
                            }
                            let third = read_line(&mut tls).await;
                            if third.is_empty() {
                                return;
                            }
                            record(&third);
                            if tls
                                .write_all(format!("{tag} OK\r\n").as_bytes())
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                    }
                    if tls.write_all(b"READY\r\n").await.is_err() {
                        return;
                    }
                    loop {
                        let line = if pending.is_empty() {
                            let fresh = read_line(&mut tls).await;
                            if fresh.is_empty() {
                                break;
                            }
                            record(&fresh);
                            fresh
                        } else {
                            pending.remove(0)
                        };
                        let reply = if line.contains("PING") {
                            "PONG\r\n".to_string()
                        } else {
                            format!("ACK {line}\r\n")
                        };
                        if tls.write_all(reply.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                    let _ = tls.shutdown().await;
                });
            }
        });
        Self {
            addr,
            seen,
            wires,
            attempts,
            failures,
            shutdown,
            task,
        }
    }

    fn seen(&self) -> Vec<MailTlsSeen> {
        self.seen
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    fn wires(&self) -> Vec<WireLog> {
        self.wires
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    fn attempts(&self) -> u32 {
        self.attempts.load(Ordering::SeqCst)
    }

    fn failures(&self) -> u32 {
        self.failures.load(Ordering::SeqCst)
    }

    async fn stop(self) {
        self.shutdown.cancel();
        let _ = self.task.await;
    }
}

async fn wait_for(condition: impl Fn() -> bool) {
    for _ in 0..300 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(condition(), "условие не выполнилось за 3 секунды");
}

fn protocol_name(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Imap => "imap",
        Protocol::Pop3 => "pop3",
        Protocol::Smtp => "smtp",
    }
}

async fn smtp_auth_exchange<S>(io: &mut S)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    io.write_all(b"AUTH LOGIN\r\n").await.unwrap();
    assert!(
        read_line(io).await.starts_with("334"),
        "нет запроса имени SMTP"
    );
    let user = crate::access::base64_encode(b"alice");
    io.write_all(format!("{user}\r\n").as_bytes())
        .await
        .unwrap();
    assert!(
        read_line(io).await.starts_with("334"),
        "нет запроса пароля SMTP"
    );
    let pass = crate::access::base64_encode(pass_sample().as_bytes());
    io.write_all(format!("{pass}\r\n").as_bytes())
        .await
        .unwrap();
    // M7: nginx синтезирует 235 сам после успешного backend-диалога.
    assert_eq!(read_line(io).await, "235 2.0.0 OK");
    assert_eq!(read_line(io).await, "READY");
}

/// Полный клиентский login для уже установленного соединения (от приветствия
/// протокола до ответа backend `READY` после успешного proxy_ssl handshake).
async fn login_via<S>(io: &mut S, protocol: Protocol)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let pass = pass_sample();
    match protocol {
        Protocol::Imap => {
            assert_eq!(read_line(io).await, "* OK nginr");
            io.write_all(format!("a1 LOGIN alice {pass}\r\n").as_bytes())
                .await
                .unwrap();
            assert_eq!(read_line(io).await, "a1 OK");
            assert_eq!(read_line(io).await, "READY");
        }
        Protocol::Pop3 => {
            assert_eq!(read_line(io).await, "+OK nginr");
            io.write_all(b"USER alice\r\n").await.unwrap();
            assert_eq!(read_line(io).await, "+OK");
            io.write_all(format!("PASS {pass}\r\n").as_bytes())
                .await
                .unwrap();
            assert_eq!(read_line(io).await, "+OK");
            assert_eq!(read_line(io).await, "READY");
        }
        Protocol::Smtp => {
            assert_eq!(read_line(io).await, "220 nginr");
            io.write_all(b"EHLO client\r\n").await.unwrap();
            let reply = read_smtp_reply(io).await;
            assert!(
                reply.last().is_some_and(|line| line.starts_with("250 ")),
                "EHLO не закончился: {reply:?}"
            );
            smtp_auth_exchange(io).await;
        }
    }
}

fn assert_prelude_secret(seen: &MailTlsSeen, protocol: Protocol) {
    let joined = seen.lines.join("\n");
    match protocol {
        Protocol::Smtp => {
            // M7: backend получает EHLO/XCLIENT (LOGIN=alice) и replay
            // клиентского HELO/EHLO; пароль при proxy_smtp_auth off в backend
            // не уходит, а 235 клиенту синтезируется.
            assert_eq!(seen.lines.first().map(String::as_str), Some("EHLO nginr"));
            assert!(
                seen.lines
                    .iter()
                    .any(|line| line.starts_with("XCLIENT ADDR=")),
                "backend не получил XCLIENT поверх TLS: {joined}"
            );
            assert!(
                login_marker(joined.as_bytes()),
                "backend не получил login поверх TLS: {joined}"
            );
            assert!(
                !joined.contains(pass_sample())
                    && !seen.lines.iter().any(|line| {
                        crate::access::base64_decode(line)
                            .is_some_and(|bytes| bytes.as_slice() == pass_sample().as_bytes())
                    }),
                "пароль не должен уходить в TLS backend при proxy_smtp_auth off: {joined}"
            );
        }
        _ => {
            assert!(
                login_marker(joined.as_bytes()),
                "backend не получил login поверх TLS: {joined}"
            );
            assert!(
                joined.contains(pass_sample()),
                "пароль не дошёл до TLS backend: {joined}"
            );
        }
    }
}

fn assert_tls_only_wire(raw: &[u8]) {
    assert!(
        raw.len() >= 5,
        "mail-прокси ничего не отправил в backend: {} байт",
        raw.len()
    );
    assert_eq!(
        raw[0],
        0x16,
        "первый байт провода не TLS ClientHello: {:?}",
        &raw[..raw.len().min(16)]
    );
    for needle in [
        b"alice".as_slice(),
        pass_sample().as_bytes(),
        b"LOGIN",
        b"USER ",
        b"AUTH ",
        b"PASS ",
    ] {
        assert!(
            !raw.windows(needle.len()).any(|window| window == needle),
            "в сыром сокете backend найден plaintext {:?}",
            String::from_utf8_lossy(needle)
        );
    }
}

fn proxy_ssl_extra(pki: &ProxyPki, extra: &str) -> String {
    format!(
        "proxy_ssl on;\nproxy_ssl_trusted_certificate \"{}\";\nproxy_ssl_name backend.test;\n{extra}",
        slash(&pki.ca_path)
    )
}

async fn assert_imap_rejected(mock: &MailTlsMock, running: &Running) {
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    assert_eq!(read_line(&mut client).await, "* OK nginr");
    client
        .write_all(format!("a1 LOGIN alice {}\r\n", pass_sample()).as_bytes())
        .await
        .unwrap();
    let reply = read_line(&mut client).await;
    assert!(
        reply == "a1 NO" || reply == "* BAD internal server error" || reply.is_empty(),
        "ошибка proxy_ssl должна завершаться отказом login или закрытием, а не успехом: {reply:?}"
    );
    wait_for(|| mock.failures() >= 1).await;
    assert!(
        mock.seen().is_empty(),
        "TLS-сессия не должна была открыться"
    );
    let wires = mock.wires();
    assert_eq!(
        wires.len(),
        1,
        "mail-прокси должен был подключиться один раз"
    );
    assert_tls_only_wire(&wires[0].read_bytes());
    let mut buf = [0u8; 8];
    let tail = timeout(Duration::from_secs(2), client.read(&mut buf)).await;
    assert!(
        matches!(tail, Ok(Ok(0)) | Ok(Err(_))),
        "после ошибки proxy_ssl клиентское соединение должно закрыться: {tail:?}"
    );
}

fn mail_proxy_diag(top: &str, server: &str) -> String {
    format!(
        "events {{ worker_connections 8; }}\n\
         mail {{\n\
           auth_http http://127.0.0.1:9/auth;\n\
           {top}\n\
           server {{\n\
             listen 127.0.0.1:9;\n\
             protocol imap;\n\
             {server}\n\
           }}\n\
         }}\n"
    )
}

#[test]
fn mail_proxy_ssl_is_off_by_default_and_profile_is_inert_when_off() {
    let config = load_ok(&mail_proxy_diag("", ""));
    assert!(config.mail.doors[0].session.proxy_tls.is_none());
    assert!(config.warnings.is_empty());

    // Без `proxy_ssl on` профиль не строится: даже несуществующий файл
    // trusted CA не читается, как и в stream-версии.
    let config = load_ok(&mail_proxy_diag(
        "proxy_ssl_trusted_certificate no-such-ca.pem;",
        "proxy_ssl_certificate no-such-cert.pem; proxy_ssl_certificate_key no-such-key.pem;",
    ));
    assert!(config.mail.doors[0].session.proxy_tls.is_none());
    let config = load_ok(&mail_proxy_diag("proxy_ssl off;", ""));
    assert!(config.mail.doors[0].session.proxy_tls.is_none());
}

#[test]
fn mail_proxy_ssl_inherits_from_mail_and_overrides_in_server() {
    let pki = ProxyPki::new();
    let text = format!(
        "events {{ worker_connections 8; }}\n\
         mail {{\n\
           auth_http http://127.0.0.1:9/auth;\n\
           proxy_ssl on;\n\
           proxy_ssl_trusted_certificate \"{}\";\n\
           proxy_ssl_name inherited.test;\n\
           proxy_ssl_server_name on;\n\
           proxy_ssl_protocols TLSv1.2;\n\
           server {{ listen 127.0.0.1:9; protocol imap; }}\n\
           server {{ listen 127.0.0.1:10; protocol smtp; proxy_ssl off; }}\n\
           server {{ listen 127.0.0.1:11; protocol pop3;\n\
             proxy_ssl_name override.test;\n\
             proxy_ssl_server_name off;\n\
             proxy_ssl_session_reuse off;\n\
           }}\n\
         }}\n",
        slash(&pki.ca_path)
    );
    let config = load_ok(&text);
    let inherited = config.mail.doors[0].session.proxy_tls.as_ref().unwrap();
    assert_eq!(inherited.name.as_deref(), Some("inherited.test"));
    assert!(inherited.verify);
    assert!(inherited.config.enable_sni);
    assert!(!inherited.mtls);

    assert!(config.mail.doors[1].session.proxy_tls.is_none());

    let overridden = config.mail.doors[2].session.proxy_tls.as_ref().unwrap();
    assert_eq!(overridden.name.as_deref(), Some("override.test"));
    assert!(overridden.verify);
    assert!(!overridden.config.enable_sni);
    assert!(!overridden.mtls);
}

#[test]
fn mail_proxy_ssl_defaults_are_verify_on_sni_off_and_verify_off_warns() {
    let secure = load_ok(&mail_proxy_diag("proxy_ssl on;", ""));
    let profile = secure.mail.doors[0].session.proxy_tls.as_ref().unwrap();
    assert!(profile.verify, "безопасный default nginr — verify on");
    assert_eq!(profile.name, None);
    assert!(!profile.config.enable_sni, "SNI default off");
    assert!(!profile.mtls);
    assert!(secure.warnings.is_empty(), "{:?}", secure.warnings);

    let insecure = load_ok(&mail_proxy_diag(
        "proxy_ssl on;\nproxy_ssl_verify off;\nproxy_ssl_server_name on;",
        "",
    ));
    let profile = insecure.mail.doors[0].session.proxy_tls.as_ref().unwrap();
    assert!(!profile.verify);
    assert!(profile.config.enable_sni);
    assert!(
        insecure
            .warnings
            .iter()
            .any(|warning| warning.contains("proxy_ssl_verify off")),
        "{:?}",
        insecure.warnings
    );
    // Предупреждение о явном небезопасном off не зависит от proxy_ssl on.
    let flagged = load_ok(&mail_proxy_diag("proxy_ssl_verify off;", ""));
    assert!(flagged.mail.doors[0].session.proxy_tls.is_none());
    assert!(
        flagged
            .warnings
            .iter()
            .any(|warning| warning.contains("proxy_ssl_verify off")),
        "{:?}",
        flagged.warnings
    );
}

#[test]
fn mail_proxy_ssl_rejects_bad_values_duplicates_and_unsupported() {
    let cases = [
        ("proxy_ssl maybe;", "proxy_ssl"),
        ("proxy_ssl;", "нужен один аргумент"),
        ("proxy_ssl_verify maybe;", "proxy_ssl_verify"),
        ("proxy_ssl_server_name maybe;", "proxy_ssl_server_name"),
        ("proxy_ssl_session_reuse maybe;", "proxy_ssl_session_reuse"),
        ("proxy_ssl_name \"bad:443\";", "proxy_ssl_name"),
        ("proxy_ssl_name $host;", "proxy_ssl_name"),
        ("proxy_ssl_name \"\";", "proxy_ssl_name"),
        ("proxy_ssl_protocols TLSv1.1;", "proxy_ssl_protocols"),
        ("proxy_ssl_protocols TLSv1.4;", "proxy_ssl_protocols"),
        ("proxy_ssl_protocols;", "proxy_ssl_protocols"),
        ("proxy_ssl_ciphers DEFAULT;", "proxy_ssl_ciphers"),
        ("proxy_ssl_ciphers HIGH;", "proxy_ssl_ciphers"),
        ("proxy_ssl on; proxy_ssl on;", "proxy_ssl повторяется"),
        (
            "proxy_ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256;\n\
             proxy_ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;",
            "proxy_ssl_ciphers повторяется",
        ),
        (
            "proxy_ssl_verify_depth 2;",
            "proxy_ssl_verify_depth: есть в nginx, у нас пока нет",
        ),
        (
            "proxy_ssl_password_file pass.txt;",
            "proxy_ssl_password_file: есть в nginx, у нас пока нет",
        ),
        (
            "proxy_ssl_conf_command Options x;",
            "proxy_ssl_conf_command: есть в nginx, у нас пока нет",
        ),
        (
            "proxy_ssl_certificate_cache max=1;",
            "proxy_ssl_certificate_cache: есть в nginx, у нас пока нет",
        ),
        (
            "proxy_ssl_key_log keys.log;",
            "proxy_ssl_key_log: есть в nginx, у нас пока нет",
        ),
        (
            "proxy_ssl_alpn smtp;",
            "proxy_ssl_alpn: есть в nginx, у нас пока нет",
        ),
        (
            "proxy_ssl_trusted_certificate $file;",
            "proxy_ssl_trusted_certificate",
        ),
    ];
    for (server, expected) in cases {
        let err = load_err(&mail_proxy_diag("", server));
        assert!(err.contains(expected), "{server} -> {err}");
    }

    let pki = ProxyPki::new();
    let cert = slash(&pki.client_cert_path);
    let key = slash(&pki.client_key_path);
    let ca = slash(&pki.ca_path);
    let cases = [
        (
            format!("proxy_ssl on; proxy_ssl_certificate \"{cert}\";"),
            "proxy_ssl_certificate и proxy_ssl_certificate_key",
        ),
        (
            format!("proxy_ssl on; proxy_ssl_certificate_key \"{key}\";"),
            "proxy_ssl_certificate и proxy_ssl_certificate_key",
        ),
        (
            format!(
                "proxy_ssl on; proxy_ssl_verify off; proxy_ssl_trusted_certificate \"{ca}\";"
            ),
            "proxy_ssl_trusted_certificate несовместим с proxy_ssl_verify off",
        ),
        (
            format!(
                "proxy_ssl on; proxy_ssl_verify off; proxy_ssl_name backend.test; proxy_ssl_crl \"{}\";",
                slash(&pki.crl_path)
            ),
            "proxy_ssl_crl несовместим с proxy_ssl_verify off",
        ),
        (
            "proxy_ssl on; proxy_ssl_name backend.test;\n\
             proxy_ssl_trusted_certificate no-such-ca.pem;"
                .to_string(),
            "proxy_ssl_trusted_certificate",
        ),
        (
            format!(
                "proxy_ssl on; proxy_ssl_name backend.test; proxy_ssl_certificate \"{}\";\n\
                 proxy_ssl_certificate_key \"{key}\";",
                slash(&pki.other_ca_path)
            ),
            "proxy_ssl_certificate/proxy_ssl_certificate_key",
        ),
    ];
    for (top, expected) in cases {
        let err = load_err(&mail_proxy_diag(&top, ""));
        assert!(err.contains(expected), "{top} -> {err}");
    }

    // Предупреждение о DHE-наборе, который ring не исполняет, как в stream.
    let warn = load_ok(&mail_proxy_diag(
        "proxy_ssl on;\n\
         proxy_ssl_ciphers DHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256;",
        "",
    ));
    assert!(
        warn.warnings
            .iter()
            .any(|warning| warning.contains("DHE-RSA-AES128-GCM-SHA256")),
        "{:?}",
        warn.warnings
    );
}

#[tokio::test]
async fn mail_proxy_ssl_wraps_smtp_pop3_imap_backend_and_forwards_tunnel() {
    let pki = ProxyPki::new();
    let server_config = pki.server_config(&[&TLS12, &TLS13], false);
    for protocol in [Protocol::Smtp, Protocol::Pop3, Protocol::Imap] {
        let mock = MailTlsMock::start(server_config.clone(), protocol).await;
        let auth = AuthLab::open(mock.addr).await;
        let extra = proxy_ssl_extra(&pki, "proxy_ssl_server_name on;\n");
        let running =
            Running::boot(&mail_conf(protocol_name(protocol), auth.auth_addr, &extra)).await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        login_via(&mut client, protocol).await;
        client.write_all(b"PING\r\n").await.unwrap();
        assert_eq!(read_line(&mut client).await, "PONG");

        let seen = mock.seen();
        assert_eq!(seen.len(), 1, "{protocol:?}");
        assert_eq!(seen[0].sni.as_deref(), Some("backend.test"));
        assert_prelude_secret(&seen[0], protocol);
        assert!(!seen[0].client_cert);
        assert!(seen[0].lines.iter().any(|line| line == "PING"), "{seen:?}");
        assert_eq!(mock.failures(), 0);

        running.stop().await;
        auth.shutdown().await;
        mock.stop().await;
    }
}

#[tokio::test]
async fn mail_proxy_ssl_default_name_uses_auth_server_address() {
    let pki = ProxyPki::new();
    let mock =
        MailTlsMock::start(pki.server_config(&[&TLS12, &TLS13], false), Protocol::Imap).await;
    let auth = AuthLab::open(mock.addr).await;
    let extra = format!(
        "proxy_ssl on;\nproxy_ssl_trusted_certificate \"{}\";\n",
        slash(&pki.ca_path)
    );
    let running = Running::boot(&mail_conf("imap", auth.auth_addr, &extra)).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    login_via(&mut client, Protocol::Imap).await;

    let seen = mock.seen();
    assert_eq!(seen.len(), 1);
    assert_prelude_secret(&seen[0], Protocol::Imap);
    assert_eq!(seen[0].sni, None, "SNI по умолчанию off");

    running.stop().await;
    auth.shutdown().await;
    mock.stop().await;
}

#[tokio::test]
async fn mail_proxy_ssl_sends_sni_only_when_server_name_is_on() {
    let pki = ProxyPki::new();
    let server_config = pki.server_config(&[&TLS12, &TLS13], false);
    for (flag, expected) in [("off", None), ("on", Some("backend.test"))] {
        let mock = MailTlsMock::start(server_config.clone(), Protocol::Imap).await;
        let auth = AuthLab::open(mock.addr).await;
        let extra = format!(
            "proxy_ssl on;\nproxy_ssl_trusted_certificate \"{}\";\n\
             proxy_ssl_name backend.test;\nproxy_ssl_server_name {flag};\n",
            slash(&pki.ca_path)
        );
        let running = Running::boot(&mail_conf("imap", auth.auth_addr, &extra)).await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        login_via(&mut client, Protocol::Imap).await;
        let seen = mock.seen();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].sni.as_deref(), expected, "server_name {flag}");
        assert_prelude_secret(&seen[0], Protocol::Imap);

        running.stop().await;
        auth.shutdown().await;
        mock.stop().await;
    }
}

#[tokio::test]
async fn mail_proxy_ssl_verify_rejects_wrong_ca_and_name_without_plaintext() {
    let pki = ProxyPki::new();
    let server_config = pki.server_config(&[&TLS12, &TLS13], false);
    let cases = [
        (slash(&pki.other_ca_path), "backend.test"),
        (slash(&pki.ca_path), "wrong.test"),
    ];
    for (ca, name) in cases {
        let mock = MailTlsMock::start(server_config.clone(), Protocol::Imap).await;
        let auth = AuthLab::open(mock.addr).await;
        let extra = format!(
            "proxy_ssl on;\nproxy_ssl_trusted_certificate \"{ca}\";\nproxy_ssl_name {name};\n"
        );
        let running = Running::boot(&mail_conf("imap", auth.auth_addr, &extra)).await;
        assert_imap_rejected(&mock, &running).await;
        assert_eq!(mock.attempts(), 1, "CA {ca}, name {name}");

        running.stop().await;
        auth.shutdown().await;
        mock.stop().await;
    }
}

#[tokio::test]
async fn mail_proxy_ssl_verify_off_accepts_wrong_name_and_warns() {
    let pki = ProxyPki::new();
    let mock =
        MailTlsMock::start(pki.server_config(&[&TLS12, &TLS13], false), Protocol::Imap).await;
    let auth = AuthLab::open(mock.addr).await;
    let extra = "proxy_ssl on;\nproxy_ssl_verify off;\n\
                 proxy_ssl_name wrong.test;\nproxy_ssl_server_name on;\n";
    let text = mail_conf("imap", auth.auth_addr, extra);
    let config = load_ok(&text);
    assert!(
        config
            .warnings
            .iter()
            .any(|warning| warning.contains("proxy_ssl_verify off")),
        "{:?}",
        config.warnings
    );
    let running = Running::boot(&text).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    login_via(&mut client, Protocol::Imap).await;
    let seen = mock.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].sni.as_deref(), Some("wrong.test"));
    assert_prelude_secret(&seen[0], Protocol::Imap);

    running.stop().await;
    auth.shutdown().await;
    mock.stop().await;
}

#[tokio::test]
async fn mail_proxy_ssl_mtls_requires_and_presents_client_certificate() {
    let pki = ProxyPki::new();
    let server_config = pki.server_config(&[&TLS12, &TLS13], true);

    let mock = MailTlsMock::start(server_config.clone(), Protocol::Imap).await;
    let auth = AuthLab::open(mock.addr).await;
    let running = Running::boot(&mail_conf(
        "imap",
        auth.auth_addr,
        &proxy_ssl_extra(&pki, ""),
    ))
    .await;
    assert_imap_rejected(&mock, &running).await;
    running.stop().await;
    auth.shutdown().await;
    mock.stop().await;

    let mock = MailTlsMock::start(server_config, Protocol::Imap).await;
    let auth = AuthLab::open(mock.addr).await;
    let extra = format!(
        "proxy_ssl_certificate \"{}\";\nproxy_ssl_certificate_key \"{}\";\n",
        slash(&pki.client_cert_path),
        slash(&pki.client_key_path)
    );
    let running = Running::boot(&mail_conf(
        "imap",
        auth.auth_addr,
        &proxy_ssl_extra(&pki, &extra),
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    login_via(&mut client, Protocol::Imap).await;
    let seen = mock.seen();
    assert_eq!(seen.len(), 1);
    assert!(
        seen[0].client_cert,
        "backend не увидел клиентский сертификат"
    );
    assert_prelude_secret(&seen[0], Protocol::Imap);

    running.stop().await;
    auth.shutdown().await;
    mock.stop().await;
}

#[tokio::test]
async fn mail_proxy_ssl_session_reuse_is_on_by_default_and_can_be_disabled() {
    let pki = ProxyPki::new();
    let server_config = pki.server_config(&[&TLS12, &TLS13], false);

    let mock = MailTlsMock::start(server_config.clone(), Protocol::Imap).await;
    let auth = AuthLab::open(mock.addr).await;
    let running = Running::boot(&mail_conf(
        "imap",
        auth.auth_addr,
        &proxy_ssl_extra(&pki, ""),
    ))
    .await;
    for _ in 0..2 {
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        login_via(&mut client, Protocol::Imap).await;
        client.write_all(b"PING\r\n").await.unwrap();
        assert_eq!(read_line(&mut client).await, "PONG");
    }
    let seen = mock.seen();
    assert_eq!(seen.len(), 2);
    assert!(seen[0].handshake.contains("Full"), "{seen:?}");
    assert!(
        seen[1].handshake.contains("Resumed"),
        "TLS session resumption is on by default: {seen:?}"
    );
    running.stop().await;
    auth.shutdown().await;
    mock.stop().await;

    let mock = MailTlsMock::start(server_config, Protocol::Imap).await;
    let auth = AuthLab::open(mock.addr).await;
    let extra = "proxy_ssl_session_reuse off;\n";
    let running = Running::boot(&mail_conf(
        "imap",
        auth.auth_addr,
        &proxy_ssl_extra(&pki, extra),
    ))
    .await;
    for _ in 0..2 {
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        login_via(&mut client, Protocol::Imap).await;
        client.write_all(b"PING\r\n").await.unwrap();
        assert_eq!(read_line(&mut client).await, "PONG");
    }
    let seen = mock.seen();
    assert_eq!(seen.len(), 2);
    assert!(seen[0].handshake.contains("Full"), "{seen:?}");
    assert!(
        seen[1].handshake.contains("Full") && !seen[1].handshake.contains("Resumed"),
        "proxy_ssl_session_reuse off must disable TLS resumption: {seen:?}"
    );
    running.stop().await;
    auth.shutdown().await;
    mock.stop().await;
}

#[tokio::test]
async fn mail_proxy_ssl_crl_rejects_revoked_server_certificate() {
    let pki = ProxyPki::new();
    let mock =
        MailTlsMock::start(pki.server_config(&[&TLS12, &TLS13], false), Protocol::Imap).await;
    let auth = AuthLab::open(mock.addr).await;
    let extra = format!("proxy_ssl_crl \"{}\";\n", slash(&pki.crl_path));
    let running = Running::boot(&mail_conf(
        "imap",
        auth.auth_addr,
        &proxy_ssl_extra(&pki, &extra),
    ))
    .await;
    assert_imap_rejected(&mock, &running).await;
    running.stop().await;
    auth.shutdown().await;
    mock.stop().await;
}

#[tokio::test]
async fn mail_proxy_ssl_enforces_tls12_ciphers_and_protocol_versions() {
    let pki = ProxyPki::new();
    let both = pki.server_config(&[&TLS12, &TLS13], false);

    let mock = MailTlsMock::start(both, Protocol::Imap).await;
    let auth = AuthLab::open(mock.addr).await;
    let extra = "proxy_ssl_protocols TLSv1.2;\n\
                 proxy_ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256;\n";
    let running = Running::boot(&mail_conf(
        "imap",
        auth.auth_addr,
        &proxy_ssl_extra(&pki, extra),
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    login_via(&mut client, Protocol::Imap).await;
    let seen = mock.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].version, "TLSv1.2");
    assert!(
        seen[0]
            .cipher
            .contains("ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"),
        "{}",
        seen[0].cipher
    );
    assert_prelude_secret(&seen[0], Protocol::Imap);
    running.stop().await;
    auth.shutdown().await;
    mock.stop().await;

    // Сервер только TLS1.3, клиент разрешает только TLS1.2 — handshake обязан упасть.
    let mock = MailTlsMock::start(pki.server_config(&[&TLS13], false), Protocol::Imap).await;
    let auth = AuthLab::open(mock.addr).await;
    let running = Running::boot(&mail_conf(
        "imap",
        auth.auth_addr,
        &proxy_ssl_extra(&pki, "proxy_ssl_protocols TLSv1.2;\n"),
    ))
    .await;
    assert_imap_rejected(&mock, &running).await;
    running.stop().await;
    auth.shutdown().await;
    mock.stop().await;

    // Сертификат ECDSA, а allowlist оставляет только RSA-набор TLS1.2 — общих
    // наборов нет, fallback на другой cipher не происходит.
    let mock = MailTlsMock::start(pki.server_config(&[&TLS12], false), Protocol::Imap).await;
    let auth = AuthLab::open(mock.addr).await;
    let extra = "proxy_ssl_protocols TLSv1.2;\n\
                 proxy_ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;\n";
    let running = Running::boot(&mail_conf(
        "imap",
        auth.auth_addr,
        &proxy_ssl_extra(&pki, extra),
    ))
    .await;
    assert_imap_rejected(&mock, &running).await;
    running.stop().await;
    auth.shutdown().await;
    mock.stop().await;
}

#[tokio::test]
async fn mail_implicit_tls_client_with_proxy_ssl_backend() {
    let pki = ProxyPki::new();
    let mock =
        MailTlsMock::start(pki.server_config(&[&TLS12, &TLS13], false), Protocol::Imap).await;
    let auth = AuthLab::open(mock.addr).await;
    let extra = proxy_ssl_extra(&pki, "");
    let implicit = boot_implicit("imap", auth.auth_addr, &extra).await;
    let connector = mail_connector(implicit.der.clone());
    let tcp = TcpStream::connect(implicit.running.addr).await.unwrap();
    let mut tls = timeout(
        Duration::from_secs(4),
        connector.connect(server_name(), tcp),
    )
    .await
    .expect("IMAP implicit TLS handshake завис")
    .expect("IMAP implicit TLS handshake не прошёл");
    login_via(&mut tls, Protocol::Imap).await;
    let seen = mock.seen();
    assert_eq!(seen.len(), 1);
    assert_prelude_secret(&seen[0], Protocol::Imap);

    implicit.running.stop().await;
    auth.shutdown().await;
    mock.stop().await;
}

#[tokio::test]
async fn mail_starttls_client_with_proxy_ssl_backend() {
    let pki = ProxyPki::new();
    let mock =
        MailTlsMock::start(pki.server_config(&[&TLS12, &TLS13], false), Protocol::Smtp).await;
    let auth = AuthLab::open(mock.addr).await;
    let issued = issue_cert();
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, &issued.cert_pem).unwrap();
    std::fs::write(&key, &issued.key_pem).unwrap();
    let extra = format!(
        "starttls on;\n{}\n{}",
        tls_directives(&cert, &key),
        proxy_ssl_extra(&pki, "")
    );
    let running = Running::boot(&mail_conf("smtp", auth.auth_addr, &extra)).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    assert_eq!(read_line(&mut client).await, "220 nginr");
    client.write_all(b"EHLO client\r\n").await.unwrap();
    let reply = read_smtp_reply(&mut client).await;
    assert!(
        reply.iter().any(|line| line.contains("STARTTLS")),
        "{reply:?}"
    );
    client.write_all(b"STARTTLS\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "220 nginr");
    let connector = mail_connector(issued.der.clone());
    let mut tls = timeout(
        Duration::from_secs(4),
        connector.connect(server_name(), client),
    )
    .await
    .expect("SMTP STARTTLS handshake завис")
    .expect("SMTP STARTTLS handshake не прошёл");
    tls.write_all(b"EHLO client\r\n").await.unwrap();
    let _ = read_smtp_reply(&mut tls).await;
    smtp_auth_exchange(&mut tls).await;
    let seen = mock.seen();
    assert_eq!(seen.len(), 1);
    assert_prelude_secret(&seen[0], Protocol::Smtp);

    running.stop().await;
    auth.shutdown().await;
    mock.stop().await;
}

// ---------- auth_http_header / auth_http_pass_client_cert ----------

fn protocol_from_name(name: &str) -> Protocol {
    match name {
        "imap" => Protocol::Imap,
        "pop3" => Protocol::Pop3,
        "smtp" => Protocol::Smtp,
        other => panic!("неизвестный протокол {other}"),
    }
}

fn auth_header_pairs(session: &Session) -> Vec<(&str, &str)> {
    session
        .auth_http_headers
        .iter()
        .map(|header| (header.name.as_str(), header.value.as_str()))
        .collect()
}

#[test]
fn mail_auth_http_header_defaults_inherit_replace_and_append() {
    let default = load_ok(
        "events { worker_connections 8; } mail { server { listen 127.0.0.1:9; protocol imap; auth_http http://127.0.0.1:9/a; } }\n",
    );
    let session = &default.mail.doors[0].session;
    assert!(session.auth_http_headers.is_empty());
    assert!(
        !session.auth_http_pass_client_cert,
        "auth_http_pass_client_cert по умолчанию off"
    );

    let text = "events { worker_connections 32; }\n\
        mail {\n\
          auth_http http://127.0.0.1:9/auth;\n\
          auth_http_header X-Inherited one;\n\
          auth_http_header X-Multi first;\n\
          auth_http_header X-Empty \"\";\n\
          auth_http_header X-Literal $remote_addr;\n\
          auth_http_pass_client_cert on;\n\
          server { listen 127.0.0.1:10; protocol imap; }\n\
          server { listen 127.0.0.1:11; protocol imap;\n\
            auth_http_header X-Local two;\n\
            auth_http_header X-Multi second;\n\
            auth_http_header X-Spaces \"value with spaces\";\n\
            auth_http_pass_client_cert off;\n\
          }\n\
          server { listen 127.0.0.1:12; protocol imap;\n\
            auth_http_header X-Server only;\n\
          }\n\
        }\n";
    let config = load_ok(text);

    let inherited = &config.mail.doors[0].session;
    assert_eq!(
        auth_header_pairs(inherited),
        vec![
            ("X-Inherited", "one"),
            ("X-Multi", "first"),
            ("X-Empty", ""),
            ("X-Literal", "$remote_addr"),
        ]
    );
    assert!(inherited.auth_http_pass_client_cert);

    let replaced = &config.mail.doors[1].session;
    assert_eq!(
        auth_header_pairs(replaced),
        vec![
            ("X-Local", "two"),
            ("X-Multi", "second"),
            ("X-Spaces", "value with spaces"),
        ],
        "первый auth_http_header в server заменяет унаследованный список"
    );
    assert!(!replaced.auth_http_pass_client_cert);

    let server_only = &config.mail.doors[2].session;
    assert_eq!(auth_header_pairs(server_only), vec![("X-Server", "only")]);
    assert!(
        server_only.auth_http_pass_client_cert,
        "флаг наследуется из mail"
    );
}

#[test]
fn mail_auth_http_header_and_pass_cert_reject_invalid_duplicates_and_contexts() {
    let prefix = "events { worker_connections 8; } mail { auth_http http://127.0.0.1:9/a; server { listen 127.0.0.1:9; protocol imap; ";
    let invalid = [
        ("auth_http_header;", "auth_http_header"),
        ("auth_http_header X-Only;", "auth_http_header"),
        ("auth_http_header X-Test one two;", "auth_http_header"),
        ("auth_http_header \"X Test\" one;", "auth_http_header: имя"),
        ("auth_http_header \"X:Bad\" one;", "auth_http_header: имя"),
        ("auth_http_header \"\" one;", "auth_http_header: имя"),
        (
            "auth_http_header X-Test \"a\\r\\nX-Evil: 1\";",
            "auth_http_header: управляющий символ",
        ),
        (
            "auth_http_header X-Test \"a\\rb\";",
            "auth_http_header: управляющий символ",
        ),
        (
            "auth_http_header X-Test \"a\\nb\";",
            "auth_http_header: управляющий символ",
        ),
        (
            "auth_http_header X-Test \"a\\tb\";",
            "auth_http_header: управляющий символ",
        ),
        ("auth_http_pass_client_cert;", "нужен один аргумент"),
        (
            "auth_http_pass_client_cert maybe;",
            "auth_http_pass_client_cert",
        ),
        (
            "auth_http_pass_client_cert on; auth_http_pass_client_cert off;",
            "auth_http_pass_client_cert повторяется",
        ),
    ];
    for (body, expected) in invalid {
        let error = load_err(&format!("{prefix}{body} }} }}\n"));
        assert!(error.contains(expected), "{body} -> {error}");
        assert!(
            !error.contains("есть в nginx, у нас пока нет"),
            "{body} -> {error}"
        );
    }

    for text in [
        "events { worker_connections 8; auth_http_header X-A b; }",
        "events { worker_connections 8; } http { auth_http_header X-A b; }",
        "events { worker_connections 8; } stream { auth_http_header X-A b; }",
        "events { worker_connections 8; } http { auth_http_pass_client_cert on; }",
    ] {
        let error = load_err(&format!("{text}\n"));
        assert!(error.contains("auth_http"), "{text} -> {error}");
        assert!(
            !error.contains("есть в nginx, у нас пока нет"),
            "{text} -> {error}"
        );
    }
}

#[test]
fn mail_auth_http_escape_matches_nginx_mail_auth_bitmap() {
    let pem = b"-----BEGIN CERTIFICATE-----\nAQ==\n-----END CERTIFICATE-----\n";
    assert_eq!(
        super::auth::escape_mail_auth(pem),
        "-----BEGIN%20CERTIFICATE-----%0AAQ==%0A-----END%20CERTIFICATE-----%0A"
    );
    // Как NGX_ESCAPE_MAIL_AUTH (= memcached): '%' -> %25, '+' и '/' остаются,
    // байты >= 0x80 кодируются, DEL таблицей не кодируется.
    assert_eq!(
        super::auth::escape_mail_auth(b"%+/ \r\n\x7f\x80"),
        "%25+/%20%0D%0A\x7f%80"
    );
    assert_eq!(
        String::from_utf8(super::tls::certificate_pem(b"abc")).unwrap(),
        "-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n"
    );
    // OpenSSL PEM_write_bio_X509 заворачивает base64 по 64 символа.
    let long = vec![0u8; 48];
    let pem = String::from_utf8(super::tls::certificate_pem(&long)).unwrap();
    let body: Vec<&str> = pem
        .lines()
        .skip(1)
        .take_while(|line| !line.starts_with("-----END"))
        .collect();
    assert_eq!(body.len(), 1, "48 байт DER -> одна строка base64");
    assert_eq!(body[0].len(), 64);
    let medium = String::from_utf8(super::tls::certificate_pem(&[0u8; 100])).unwrap();
    let lengths: Vec<usize> = medium
        .lines()
        .skip(1)
        .take_while(|line| !line.starts_with("-----END"))
        .map(str::len)
        .collect();
    assert_eq!(lengths, vec![64, 64, 8]);
}

#[tokio::test]
async fn mail_auth_http_custom_headers_are_appended_literally_for_all_protocols() {
    for protocol in ["imap", "pop3", "smtp"] {
        let lab = Lab::open("OK").await;
        let extra = "auth_http_header X-Auth-Key \"secret_string\";\n\
                     auth_http_header X-Multi first;\n\
                     auth_http_header X-Multi second;\n\
                     auth_http_header X-Literal \"$remote_addr $host\";\n\
                     auth_http_header Auth-User impostor;\n";
        let running = Running::boot(&mail_conf(protocol, lab.auth_addr, extra)).await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        login_via(&mut client, protocol_from_name(protocol)).await;

        let raw = lab.seen.text(&lab.seen.raw_request);
        assert_eq!(
            header_of(&raw, "X-Auth-Key"),
            Some("secret_string"),
            "{protocol}: {raw}"
        );
        assert_eq!(
            header_values(&raw, "X-Multi"),
            vec!["first", "second"],
            "{protocol}: повторы должны идти в порядке объявления"
        );
        assert_eq!(
            header_values(&raw, "X-Literal"),
            vec!["$remote_addr $host"],
            "{protocol}: в mail auth_http_header переменные не раскрываются"
        );
        assert!(header_values(&raw, "Auth-SSL-Cert").is_empty());

        // Существующие встроенные заголовки не изменились.
        assert!(raw.starts_with("GET /auth HTTP/1.1\r\n"), "{raw}");
        assert_eq!(header_of(&raw, "Auth-Method"), Some("plain"));
        assert_eq!(header_of(&raw, "Auth-User"), Some("alice"));
        assert_eq!(
            header_values(&raw, "Auth-User"),
            vec!["alice", "impostor"],
            "{protocol}: встроенный Auth-User остаётся первым, свой — только дописан"
        );
        assert_eq!(header_of(&raw, "Auth-Pass"), Some(pass_sample()));
        assert_eq!(header_of(&raw, "Auth-Protocol"), Some(protocol));
        assert_eq!(header_of(&raw, "Auth-Login-Attempt"), Some("1"));
        assert_eq!(header_of(&raw, "Client-IP"), Some("127.0.0.1"));
        assert_eq!(header_of(&raw, "Connection"), Some("close"));

        // Пользовательские заголовки дописаны после встроенных, последним.
        let custom_at = raw.find("X-Auth-Key: secret_string\r\n").unwrap();
        assert!(
            custom_at > raw.find("Connection: close\r\n").unwrap(),
            "{protocol}: пользовательский заголовок не в конце: {raw}"
        );
        assert_eq!(raw.matches("\r\n\r\n").count(), 1, "{protocol}: {raw}");
        assert!(raw.ends_with("\r\n\r\n"), "{protocol}: {raw}");
        assert_eq!(
            raw.lines()
                .filter(|line| line.starts_with("X-Multi:"))
                .count(),
            2,
            "{protocol}: инъекции/дублей строк быть не должно"
        );
        running.stop().await;
        lab.shutdown().await;
    }
}

#[tokio::test]
async fn mail_auth_http_pass_client_cert_sends_escaped_leaf_pem_for_all_protocols() {
    for protocol in ["imap", "pop3", "smtp"] {
        let lab = Lab::open("OK").await;
        let material = mtls_material();
        // rcgen (`pem` crate) отдаёт CRLF, а OpenSSL/PEM_write_bio_X509 — LF.
        let expected_pem = material.client_cert_pem.replace("\r\n", "\n");
        let expected = super::tls::certificate_pem(material.client_cert.as_ref());
        assert_eq!(
            String::from_utf8(expected.clone()).unwrap(),
            expected_pem,
            "PEM должен совпадать с OpenSSL (LF, 64 символа)"
        );
        assert!(!expected_pem.contains('\r'));
        let extra = format!(
            "{}\nssl_client_certificate \"{}\";\nssl_verify_client on;\nauth_http_pass_client_cert on;\nauth_http_header X-Auth-Key \"secret\";\n",
            tls_directives(&material.cert_path, &material.key_path),
            slash(&material.ca_path)
        );
        let running = Running::boot(&mail_conf_listen(
            protocol,
            lab.auth_addr,
            "listen 127.0.0.1:0 ssl;",
            &extra,
        ))
        .await;
        let connector = mail_connector_with(
            material.server_der.clone(),
            Some((vec![material.client_cert.clone()], material.client_key)),
            &[&TLS12, &TLS13],
        );
        let tcp = TcpStream::connect(running.addr).await.unwrap();
        let mut tls = timeout(
            Duration::from_secs(4),
            connector.connect(server_name(), tcp),
        )
        .await
        .unwrap_or_else(|_| panic!("{protocol}: mTLS handshake завис"))
        .unwrap_or_else(|_| panic!("{protocol}: mTLS handshake не прошёл"));
        // login_via проверяет только штатные ответы клиенту (READY): ни
        // Auth-SSL-Cert, ни PEM в них не попадают.
        login_via(&mut tls, protocol_from_name(protocol)).await;

        let raw = lab.seen.text(&lab.seen.raw_request);
        let certs = header_values(&raw, "Auth-SSL-Cert");
        assert_eq!(certs.len(), 1, "{protocol}: {raw}");
        let expected_escaped = super::auth::escape_mail_auth(&expected);
        assert_eq!(
            certs[0], expected_escaped,
            "{protocol}: Auth-SSL-Cert не равен nginx-экранированию PEM"
        );
        let decoded = percent_decode(certs[0]);
        assert_eq!(
            decoded, expected,
            "{protocol}: Auth-SSL-Cert не декодируется в PEM листа"
        );
        assert_eq!(String::from_utf8(decoded).unwrap(), expected_pem);
        assert!(certs[0].contains("%0A"), "{protocol}: {raw}");
        assert!(!certs[0].contains('\r'), "{protocol}: сырой CR в значении");
        assert!(!certs[0].contains('\n'), "{protocol}: сырой LF в значении");

        assert_eq!(header_of(&raw, "Auth-User"), Some("alice"));
        assert_eq!(header_of(&raw, "Auth-Pass"), Some(pass_sample()));
        assert_eq!(header_of(&raw, "Auth-Protocol"), Some(protocol));
        let cert_at = raw.find("Auth-SSL-Cert: ").unwrap();
        let connection_at = raw.find("Connection: close\r\n").unwrap();
        let custom_at = raw.find("X-Auth-Key: secret\r\n").unwrap();
        assert!(
            cert_at < custom_at && connection_at < custom_at,
            "{protocol}: Auth-SSL-Cert и пользовательские заголовки в конце: {raw}"
        );
        assert_eq!(header_of(&raw, "X-Auth-Key"), Some("secret"));
        assert!(raw.ends_with("\r\n\r\n"));
        running.stop().await;
        lab.shutdown().await;
    }
}

#[tokio::test]
async fn mail_auth_http_pass_client_cert_omits_header_when_off_or_absent() {
    // off (default): доверенный клиентский сертификат проверен, но не передан.
    {
        let lab = Lab::open("OK").await;
        let material = mtls_material();
        let extra = format!(
            "{}\nssl_client_certificate \"{}\";\nssl_verify_client on;\n",
            tls_directives(&material.cert_path, &material.key_path),
            slash(&material.ca_path)
        );
        let running = Running::boot(&mail_conf_listen(
            "imap",
            lab.auth_addr,
            "listen 127.0.0.1:0 ssl;",
            &extra,
        ))
        .await;
        let connector = mail_connector_with(
            material.server_der.clone(),
            Some((vec![material.client_cert.clone()], material.client_key)),
            &[&TLS12, &TLS13],
        );
        let tcp = TcpStream::connect(running.addr).await.unwrap();
        let mut tls = timeout(
            Duration::from_secs(4),
            connector.connect(server_name(), tcp),
        )
        .await
        .expect("mTLS handshake завис")
        .expect("mTLS handshake не прошёл");
        login_via(&mut tls, Protocol::Imap).await;
        let raw = lab.seen.text(&lab.seen.raw_request);
        assert!(
            header_values(&raw, "Auth-SSL-Cert").is_empty(),
            "off не должен передавать сертификат: {raw}"
        );
        assert!(!raw.contains("CERTIFICATE"), "{raw}");
        running.stop().await;
        lab.shutdown().await;
    }

    // on + optional без клиентского сертификата: заголовка нет.
    for protocol in ["imap", "pop3", "smtp"] {
        let lab = Lab::open("OK").await;
        let material = mtls_material();
        let extra = format!(
            "{}\nssl_client_certificate \"{}\";\nssl_verify_client optional;\nauth_http_pass_client_cert on;\nauth_http_header X-Auth-Key \"secret\";\n",
            tls_directives(&material.cert_path, &material.key_path),
            slash(&material.ca_path)
        );
        let running = Running::boot(&mail_conf_listen(
            protocol,
            lab.auth_addr,
            "listen 127.0.0.1:0 ssl;",
            &extra,
        ))
        .await;
        let connector = mail_connector(material.server_der.clone());
        let tcp = TcpStream::connect(running.addr).await.unwrap();
        let mut tls = timeout(
            Duration::from_secs(4),
            connector.connect(server_name(), tcp),
        )
        .await
        .unwrap_or_else(|_| panic!("{protocol}: optional handshake завис"))
        .unwrap_or_else(|_| panic!("{protocol}: optional handshake не прошёл"));
        login_via(&mut tls, protocol_from_name(protocol)).await;
        let raw = lab.seen.text(&lab.seen.raw_request);
        assert!(
            header_values(&raw, "Auth-SSL-Cert").is_empty(),
            "{protocol}: без сертификата заголовка быть не должно: {raw}"
        );
        assert_eq!(header_of(&raw, "X-Auth-Key"), Some("secret"), "{protocol}");
        running.stop().await;
        lab.shutdown().await;
    }

    // on на plaintext-соединении: TLS не было — сертификата нет.
    {
        let lab = Lab::open("OK").await;
        let running = Running::boot(&mail_conf(
            "imap",
            lab.auth_addr,
            "auth_http_pass_client_cert on;\n",
        ))
        .await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        login_via(&mut client, Protocol::Imap).await;
        let raw = lab.seen.text(&lab.seen.raw_request);
        assert!(header_values(&raw, "Auth-SSL-Cert").is_empty(), "{raw}");
        running.stop().await;
        lab.shutdown().await;
    }
}

#[tokio::test]
async fn mail_auth_http_pass_client_cert_works_after_starttls_handshake() {
    let lab = Lab::open("OK").await;
    let material = mtls_material();
    let expected_pem = material.client_cert_pem.replace("\r\n", "\n");
    let extra = format!(
        "starttls on;\n{}\nssl_client_certificate \"{}\";\nssl_verify_client on;\nauth_http_pass_client_cert on;\n",
        tls_directives(&material.cert_path, &material.key_path),
        slash(&material.ca_path)
    );
    let running = Running::boot(&mail_conf("imap", lab.auth_addr, &extra)).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    assert_eq!(read_line(&mut client).await, "* OK nginr");
    client.write_all(b"a1 STARTTLS\r\n").await.unwrap();
    assert!(
        read_line(&mut client).await.starts_with("a1 OK"),
        "STARTTLS не принят"
    );
    let connector = mail_connector_with(
        material.server_der.clone(),
        Some((vec![material.client_cert.clone()], material.client_key)),
        &[&TLS12, &TLS13],
    );
    let mut tls = timeout(
        Duration::from_secs(4),
        connector.connect(server_name(), client),
    )
    .await
    .expect("STARTTLS handshake завис")
    .expect("STARTTLS handshake не прошёл");
    let pass = pass_sample();
    tls.write_all(format!("a2 LOGIN alice {pass}\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(read_line(&mut tls).await, "a2 OK");
    assert_eq!(read_line(&mut tls).await, "READY");
    let raw = lab.seen.text(&lab.seen.raw_request);
    let cert = header_of(&raw, "Auth-SSL-Cert").expect("после STARTTLS нет Auth-SSL-Cert");
    assert_eq!(percent_decode(cert), expected_pem.into_bytes());
    running.stop().await;
    lab.shutdown().await;
}

// ---------- mail `resolver` / `resolver_timeout` and auth_http hostnames ----------

fn mail_auth_url_conf(protocol: &str, url: &str, extra: &str) -> String {
    format!(
        "events {{ worker_connections 64; }}\n\
         mail {{\n\
           server {{\n\
             listen 127.0.0.1:0;\n\
             protocol {protocol};\n\
             timeout 5s;\n\
             proxy_timeout 5s;\n\
             auth_http_timeout 5s;\n\
             auth_http {url};\n\
             {extra}\n\
           }}\n\
         }}\n"
    )
}

#[test]
fn mail_resolver_defaults_inherit_override_off_and_options() {
    let text = "events { worker_connections 32; }\n\
        mail {\n\
          resolver 127.0.0.1:5301 valid=11s ipv6=off;\n\
          resolver_timeout 4s;\n\
          auth_http http://localhost.:8080/auth;\n\
          server { listen 127.0.0.1:10; protocol imap; }\n\
          server { listen 127.0.0.1:11; protocol imap; }\n\
          server { listen 127.0.0.1:12; protocol imap; resolver_timeout 2s; }\n\
          server { listen 127.0.0.1:13; protocol imap; resolver 127.0.0.2:5302; }\n\
          server { listen 127.0.0.1:14; protocol imap; resolver off; }\n\
        }\n";
    let config = load_ok(text);
    let doors = &config.mail.doors;
    let first = &doors[0].session;
    let second = &doors[1].session;
    let timeout_only = &doors[2].session;
    let replaced = &doors[3].session;
    let disabled = &doors[4].session;

    let base = first
        .auth
        .resolver
        .as_ref()
        .expect("mail-level resolver is inherited");
    assert!(
        Arc::ptr_eq(base, second.auth.resolver.as_ref().unwrap()),
        "servers without local resolver/resolver_timeout share the parent instance and cache"
    );
    assert_eq!(
        base.config().nameservers,
        vec!["127.0.0.1:5301".parse::<SocketAddr>().unwrap()]
    );
    assert_eq!(base.config().timeout, Duration::from_secs(4));
    assert_eq!(base.config().valid, Some(Duration::from_secs(11)));
    assert!(base.config().ipv4);
    assert!(!base.config().ipv6);
    assert_eq!(first.auth.name.as_deref(), Some("localhost."));
    assert!(
        first.auth.static_addrs.is_empty(),
        "with a resolver the hostname is not resolved by the OS at config load"
    );
    assert_eq!(first.auth.host, "localhost.:8080");
    assert_eq!(first.auth.port, 8080);

    let longer = timeout_only.auth.resolver.as_ref().unwrap();
    assert!(!Arc::ptr_eq(base, longer));
    assert_eq!(longer.config().nameservers, base.config().nameservers);
    assert_eq!(longer.config().timeout, Duration::from_secs(2));
    assert_eq!(longer.config().valid, Some(Duration::from_secs(11)));
    assert!(!longer.config().ipv6);
    assert!(timeout_only.auth.static_addrs.is_empty());

    let own = replaced.auth.resolver.as_ref().unwrap();
    assert!(!Arc::ptr_eq(base, own));
    assert_eq!(
        own.config().nameservers,
        vec!["127.0.0.2:5302".parse::<SocketAddr>().unwrap()]
    );
    assert_eq!(
        own.config().timeout,
        Duration::from_secs(4),
        "resolver replaces its whole option set but resolver_timeout is inherited separately"
    );
    assert_eq!(own.config().valid, None);
    assert!(own.config().ipv4 && own.config().ipv6);
    assert!(replaced.auth.static_addrs.is_empty());

    assert!(disabled.auth.resolver.is_none(), "`resolver off` resets it");
    assert_eq!(disabled.auth.name.as_deref(), Some("localhost."));
    assert!(
        !disabled.auth.static_addrs.is_empty(),
        "without an effective resolver the legacy startup OS resolution is kept"
    );
    assert!(disabled
        .auth
        .static_addrs
        .iter()
        .all(|addr| addr.port() == 8080));
}

#[test]
fn mail_resolver_rejects_invalid_duplicates_and_wrong_contexts() {
    let invalid = [
        ("resolver;", "resolver"),
        ("resolver 300.1.1.1;", "resolver"),
        ("resolver valid=30s;", "resolver"),
        ("resolver 127.0.0.1 valid=nope;", "resolver"),
        ("resolver 127.0.0.1 valid=1s valid=2s;", "resolver"),
        ("resolver 127.0.0.1 ipv6=maybe;", "resolver"),
        ("resolver 127.0.0.1 ipv4=off ipv6=off;", "resolver"),
        ("resolver 127.0.0.1 status_zone=zone;", "status_zone"),
        ("resolver 127.0.0.1 foo=bar;", "resolver"),
        ("resolver off 127.0.0.1;", "resolver"),
        ("resolver 127.0.0.1; resolver 127.0.0.2;", "resolver"),
        ("resolver_timeout 0;", "resolver_timeout"),
        ("resolver_timeout 0ms;", "resolver_timeout"),
        ("resolver_timeout bogus;", "resolver_timeout"),
        ("resolver_timeout;", "один аргумент"),
        ("resolver_timeout 1s 2s;", "один аргумент"),
        (
            "resolver_timeout 1s; resolver_timeout 2s;",
            "resolver_timeout",
        ),
    ];
    for (body, expected) in invalid {
        let at_mail = format!(
            "events {{ worker_connections 8; }} mail {{ auth_http http://127.0.0.1:9/a; {body} server {{ listen 127.0.0.1:9; protocol imap; }} }}\n"
        );
        let error = load_err(&at_mail);
        assert!(error.contains(expected), "mail {body} -> {error}");
        if expected == "status_zone" {
            assert!(
                error.contains("есть в nginx, у нас пока нет"),
                "mail {body} -> {error}"
            );
        } else {
            assert!(
                !error.contains("есть в nginx, у нас пока нет"),
                "mail {body} -> {error}"
            );
        }

        let at_server = format!(
            "events {{ worker_connections 8; }} mail {{ auth_http http://127.0.0.1:9/a; server {{ listen 127.0.0.1:9; protocol imap; {body} }} }}\n"
        );
        let error = load_err(&at_server);
        assert!(error.contains(expected), "server {body} -> {error}");
        if expected == "status_zone" {
            assert!(
                error.contains("есть в nginx, у нас пока нет"),
                "server {body} -> {error}"
            );
        } else {
            assert!(
                !error.contains("есть в nginx, у нас пока нет"),
                "server {body} -> {error}"
            );
        }
    }

    for text in [
        "events { worker_connections 8; resolver 127.0.0.1; }",
        "events { worker_connections 8; resolver_timeout 1s; }",
        "events { worker_connections 8; } stream { resolver 127.0.0.1; }",
        "events { worker_connections 8; } stream { resolver_timeout 1s; }",
    ] {
        let error = load_err(&format!("{text}\n"));
        assert!(error.contains("resolver"), "{text} -> {error}");
    }

    // The http contexts keep accepting the same directives.
    load_ok(
        "events { worker_connections 8; } http { resolver 127.0.0.1; resolver_timeout 1s; server { listen 127.0.0.1:0; location / { proxy_pass http://127.0.0.1:9; } } }\n",
    );
}

#[test]
fn mail_auth_http_hostname_resolution_depends_on_effective_resolver() {
    let dynamic = load_ok(
        "events { worker_connections 8; } mail { resolver 127.0.0.1:5353; auth_http http://auth.test:8080/auth; server { listen 127.0.0.1:9; protocol imap; } }\n",
    );
    let session = &dynamic.mail.doors[0].session;
    let resolver = session.auth.resolver.as_ref().unwrap();
    assert_eq!(
        resolver.config().nameservers,
        vec!["127.0.0.1:5353".parse::<SocketAddr>().unwrap()]
    );
    assert_eq!(session.auth.name.as_deref(), Some("auth.test"));
    assert_eq!(session.auth.host, "auth.test:8080");
    assert_eq!(session.auth.port, 8080);
    assert!(
        session.auth.static_addrs.is_empty(),
        "a hostname with a resolver must not be resolved by the OS at config load"
    );
    assert_eq!(session.auth_path, "/auth");

    let literal = load_ok(
        "events { worker_connections 8; } mail { resolver 127.0.0.1:5353 ipv6=off; auth_http http://127.0.0.1:8080/auth; server { listen 127.0.0.1:9; protocol imap; } }\n",
    );
    let literal = &literal.mail.doors[0].session;
    assert_eq!(literal.auth.name, None);
    assert_eq!(
        literal.auth.static_addrs,
        vec!["127.0.0.1:8080".parse::<SocketAddr>().unwrap()]
    );
    assert!(literal.auth.resolver.is_some());

    let legacy = load_ok(
        "events { worker_connections 8; } mail { auth_http http://localhost:8080/auth; server { listen 127.0.0.1:9; protocol imap; } }\n",
    );
    let legacy = &legacy.mail.doors[0].session;
    assert_eq!(legacy.auth.name, None);
    assert_eq!(
        legacy.auth.static_addrs,
        vec!["127.0.0.1:8080".parse::<SocketAddr>().unwrap()]
    );

    let error = load_err(
        "events { worker_connections 8; } mail { auth_http http://auth.invalid:8080/auth; server { listen 127.0.0.1:9; protocol imap; } }\n",
    );
    assert!(error.contains("auth_http"), "{error}");
    assert!(
        error.contains("разрешить") || error.contains("разрешается"),
        "{error}"
    );

    for authority in [
        "-bad.test:80",
        "bad..test:80",
        "[::1]",
        "[::1]:0",
        "auth.test:0",
        "a:b:80",
    ] {
        let error = load_err(&format!(
            "events {{ worker_connections 8; }} mail {{ resolver 127.0.0.1; auth_http http://{authority}/auth; server {{ listen 127.0.0.1:9; protocol imap; }} }}\n"
        ));
        assert!(error.contains("auth_http"), "{authority} -> {error}");
    }
}

struct FakeMailDnsState {
    a: Vec<std::net::Ipv4Addr>,
    ttl: u32,
    delay: Duration,
    nxdomain: bool,
    drop_reply: bool,
    queries: u32,
    qtypes: Vec<u16>,
}

/// Minimal UDP DNS server for auth_http hostname tests: A records from mutable
/// state, empty NOERROR for other types, optional NXDOMAIN/delay/drop-reply.
struct FakeMailDns {
    addr: SocketAddr,
    state: Arc<Mutex<FakeMailDnsState>>,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl FakeMailDns {
    async fn start(a: &[&str], ttl: u32) -> Self {
        let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = socket.local_addr().unwrap();
        let state = Arc::new(Mutex::new(FakeMailDnsState {
            a: a.iter()
                .map(|text| text.parse::<std::net::Ipv4Addr>().unwrap())
                .collect(),
            ttl,
            delay: Duration::ZERO,
            nxdomain: false,
            drop_reply: false,
            queries: 0,
            qtypes: Vec::new(),
        }));
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let task_state = Arc::clone(&state);
        let task = tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            loop {
                let received = tokio::select! {
                    () = stop.cancelled() => break,
                    result = socket.recv_from(&mut buffer) => result,
                };
                let Ok((len, peer)) = received else {
                    break;
                };
                let (reply, delay, drop_reply) = {
                    let mut inner = task_state.lock().unwrap_or_else(|err| err.into_inner());
                    inner.queries += 1;
                    if let Some(qtype) = mail_dns_question(&buffer[..len]).map(|(_, qtype)| qtype) {
                        inner.qtypes.push(qtype);
                    }
                    let reply = mail_dns_response(&buffer[..len], &inner);
                    (reply, inner.delay, inner.drop_reply)
                };
                let socket = Arc::clone(&socket);
                tokio::spawn(async move {
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    if drop_reply {
                        return;
                    }
                    if let Some(reply) = reply {
                        let _ = socket.send_to(&reply, peer).await;
                    }
                });
            }
        });
        Self {
            addr,
            state,
            shutdown,
            task,
        }
    }

    fn set_a(&self, a: &[&str]) {
        let mut inner = self.state.lock().unwrap_or_else(|err| err.into_inner());
        inner.a = a
            .iter()
            .map(|text| text.parse::<std::net::Ipv4Addr>().unwrap())
            .collect();
    }

    fn set_delay(&self, delay: Duration) {
        self.state
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .delay = delay;
    }

    fn set_nxdomain(&self, value: bool) {
        self.state
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .nxdomain = value;
    }

    fn set_drop(&self, value: bool) {
        self.state
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .drop_reply = value;
    }

    fn queries(&self) -> u32 {
        self.state
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .queries
    }

    fn qtypes(&self) -> Vec<u16> {
        self.state
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .qtypes
            .clone()
    }

    async fn stop(self) {
        self.shutdown.cancel();
        let _ = self.task.await;
    }
}

fn mail_dns_question(packet: &[u8]) -> Option<(usize, u16)> {
    if packet.len() < 12 {
        return None;
    }
    let mut pos = 12usize;
    loop {
        let len = usize::from(*packet.get(pos)?);
        if len == 0 {
            pos += 1;
            break;
        }
        if len & 0xC0 == 0xC0 {
            pos += 2;
            break;
        }
        pos += 1 + len;
    }
    let qtype = u16::from_be_bytes([*packet.get(pos)?, *packet.get(pos + 1)?]);
    Some((pos + 4, qtype))
}

fn mail_dns_response(packet: &[u8], state: &FakeMailDnsState) -> Option<Vec<u8>> {
    let (question_end, qtype) = mail_dns_question(packet)?;
    let mut response = Vec::with_capacity(96);
    response.extend_from_slice(&packet[..2]);
    let flags: u16 = if state.nxdomain { 0x8183 } else { 0x8180 };
    response.extend_from_slice(&flags.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    let answers: &[std::net::Ipv4Addr] = if state.nxdomain || qtype != 1 {
        &[]
    } else {
        &state.a
    };
    response.extend_from_slice(&u16::try_from(answers.len()).ok()?.to_be_bytes());
    response.extend_from_slice(&0u16.to_be_bytes());
    response.extend_from_slice(&0u16.to_be_bytes());
    response.extend_from_slice(packet.get(12..question_end)?);
    for ip in answers {
        response.push(0xC0);
        response.push(0x0C);
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&state.ttl.to_be_bytes());
        response.extend_from_slice(&4u16.to_be_bytes());
        response.extend_from_slice(&ip.octets());
    }
    Some(response)
}

/// Auth HTTP mock bound to an explicit listener; counts every accepted
/// connection and answers 200/OK with the shared backend address.
fn spawn_counted_auth(
    listener: TcpListener,
    backend: SocketAddr,
    hits: Arc<AtomicU32>,
    stop: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    let body = format!(
        "HTTP/1.1 200 OK\r\nAuth-Status: OK\r\nAuth-Server: {}\r\nAuth-Port: {}\r\nConnection: close\r\n\r\n",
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
            hits.fetch_add(1, Ordering::SeqCst);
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
            let _ = socket.write_all(&body).await;
        }
    })
}

/// One ephemeral port bound on both 127.0.0.1 and 127.0.0.2.
async fn bind_mail_loopback_pair() -> (TcpListener, TcpListener) {
    for _ in 0..100 {
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        if let Ok(second) = TcpListener::bind(("127.0.0.2", port)).await {
            return (first, second);
        }
    }
    panic!("could not bind one port on both 127.0.0.1 and 127.0.0.2");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mail_auth_http_hostname_resolver_follows_ttl_and_switches_loopback_server() {
    let (first_listener, second_listener) = bind_mail_loopback_pair().await;
    let auth_port = first_listener.local_addr().unwrap().port();
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend.local_addr().unwrap();
    let stop = CancellationToken::new();
    let backend_task = spawn_backend(
        backend,
        Arc::new(AtomicU32::new(0)),
        Arc::new(AtomicBool::new(false)),
        stop.clone(),
        Arc::new(Mutex::new("imap".to_string())),
    );
    let first_hits = Arc::new(AtomicU32::new(0));
    let second_hits = Arc::new(AtomicU32::new(0));
    let first_task = spawn_counted_auth(
        first_listener,
        backend_addr,
        Arc::clone(&first_hits),
        stop.clone(),
    );
    let second_task = spawn_counted_auth(
        second_listener,
        backend_addr,
        Arc::clone(&second_hits),
        stop.clone(),
    );
    let dns = FakeMailDns::start(&["127.0.0.1"], 1).await;
    let extra = format!(
        "resolver 127.0.0.1:{} ipv6=off;\nresolver_timeout 2s;\n",
        dns.addr.port()
    );
    let url = format!("http://auth.test:{auth_port}/auth");
    let running = Running::boot(&mail_auth_url_conf("imap", &url, &extra)).await;

    let mut client = TcpStream::connect(running.addr).await.unwrap();
    login_via(&mut client, Protocol::Imap).await;
    drop(client);
    assert_eq!(first_hits.load(Ordering::SeqCst), 1);
    assert_eq!(second_hits.load(Ordering::SeqCst), 0);
    let first_queries = dns.queries();
    assert_eq!(first_queries, 1, "one A query for the first login");
    assert!(dns.qtypes().iter().all(|qtype| *qtype == 1));

    // The record's TTL is 1s: after it expires the same hostname must be
    // looked up again and now reach the server on 127.0.0.2.
    dns.set_a(&["127.0.0.2"]);
    tokio::time::sleep(Duration::from_millis(1300)).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    login_via(&mut client, Protocol::Imap).await;
    drop(client);
    assert_eq!(first_hits.load(Ordering::SeqCst), 1);
    assert_eq!(second_hits.load(Ordering::SeqCst), 1);
    assert!(
        dns.queries() > first_queries,
        "the expired positive entry is resolved again"
    );

    running.stop().await;
    stop.cancel();
    let _ = first_task.await;
    let _ = second_task.await;
    let _ = backend_task.await;
    dns.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mail_auth_http_hostname_resolver_rotates_and_falls_back_across_addresses() {
    // Both addresses alive: consecutive auth attempts rotate the starting
    // address and therefore reach both auth servers.
    let (first_listener, second_listener) = bind_mail_loopback_pair().await;
    let auth_port = first_listener.local_addr().unwrap().port();
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend.local_addr().unwrap();
    let stop = CancellationToken::new();
    let backend_task = spawn_backend(
        backend,
        Arc::new(AtomicU32::new(0)),
        Arc::new(AtomicBool::new(false)),
        stop.clone(),
        Arc::new(Mutex::new("imap".to_string())),
    );
    let first_hits = Arc::new(AtomicU32::new(0));
    let second_hits = Arc::new(AtomicU32::new(0));
    let first_task = spawn_counted_auth(
        first_listener,
        backend_addr,
        Arc::clone(&first_hits),
        stop.clone(),
    );
    let second_task = spawn_counted_auth(
        second_listener,
        backend_addr,
        Arc::clone(&second_hits),
        stop.clone(),
    );
    let dns = FakeMailDns::start(&["127.0.0.1", "127.0.0.2"], 30).await;
    let extra = format!(
        "resolver 127.0.0.1:{} ipv6=off;\nresolver_timeout 2s;\n",
        dns.addr.port()
    );
    let url = format!("http://auth.test:{auth_port}/auth");
    let running = Running::boot(&mail_auth_url_conf("imap", &url, &extra)).await;

    for _ in 0..4 {
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        login_via(&mut client, Protocol::Imap).await;
        drop(client);
    }
    assert_eq!(first_hits.load(Ordering::SeqCst), 2);
    assert_eq!(second_hits.load(Ordering::SeqCst), 2);
    assert_eq!(dns.queries(), 1, "the TTL=30s entry is reused");

    running.stop().await;
    stop.cancel();
    let _ = first_task.await;
    let _ = second_task.await;
    let _ = backend_task.await;
    dns.stop().await;

    // First resolved address is dead: the auth attempt must try 127.0.0.2
    // before giving up.
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead.local_addr().unwrap().port();
    let live_listener = match TcpListener::bind(("127.0.0.2", dead_port)).await {
        Ok(listener) => listener,
        Err(_) => panic!("port {dead_port} on 127.0.0.2 is not available"),
    };
    drop(dead);
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend.local_addr().unwrap();
    let stop = CancellationToken::new();
    let backend_task = spawn_backend(
        backend,
        Arc::new(AtomicU32::new(0)),
        Arc::new(AtomicBool::new(false)),
        stop.clone(),
        Arc::new(Mutex::new("imap".to_string())),
    );
    let live_hits = Arc::new(AtomicU32::new(0));
    let live_task = spawn_counted_auth(
        live_listener,
        backend_addr,
        Arc::clone(&live_hits),
        stop.clone(),
    );
    let dns = FakeMailDns::start(&["127.0.0.1", "127.0.0.2"], 30).await;
    let extra = format!(
        "resolver 127.0.0.1:{} ipv6=off;\nresolver_timeout 2s;\n",
        dns.addr.port()
    );
    let url = format!("http://auth-fallback.test:{dead_port}/auth");
    let running = Running::boot(&mail_auth_url_conf("imap", &url, &extra)).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    login_via(&mut client, Protocol::Imap).await;
    drop(client);
    assert_eq!(
        live_hits.load(Ordering::SeqCst),
        1,
        "connection refused on 127.0.0.1 must fall back to 127.0.0.2"
    );

    running.stop().await;
    stop.cancel();
    let _ = live_task.await;
    let _ = backend_task.await;
    dns.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mail_auth_http_dns_nxdomain_fails_login_and_negative_cache_expires() {
    let lab = Lab::open("OK").await;
    let auth_port = lab.auth_addr.port();
    let dns = FakeMailDns::start(&["127.0.0.1"], 1).await;
    dns.set_nxdomain(true);
    let extra = format!(
        "resolver 127.0.0.1:{} valid=1s ipv6=off;\nresolver_timeout 2s;\n",
        dns.addr.port()
    );
    let url = format!("http://auth-nx.test:{auth_port}/auth");
    let running = Running::boot(&mail_auth_url_conf("imap", &url, &extra)).await;

    let mut client = TcpStream::connect(running.addr).await.unwrap();
    assert_eq!(read_line(&mut client).await, "* OK nginr");
    client
        .write_all(format!("a1 LOGIN alice {}\r\n", pass_sample()).as_bytes())
        .await
        .unwrap();
    let denied = timeout(Duration::from_secs(3), read_line(&mut client))
        .await
        .expect("NXDOMAIN must fail the auth attempt instead of hanging");
    assert!(
        denied.starts_with("a1 NO"),
        "expected auth denial: {denied}"
    );
    assert_eq!(lab.seen.hits.load(Ordering::SeqCst), 0);
    let after_failure = dns.queries();
    assert_eq!(after_failure, 1);
    drop(client);

    // The NXDOMAIN entry is negatively cached (valid=1s): fixing the zone
    // must not immediately cause another query or a successful login.
    dns.set_nxdomain(false);
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    assert_eq!(read_line(&mut client).await, "* OK nginr");
    client
        .write_all(format!("a1 LOGIN alice {}\r\n", pass_sample()).as_bytes())
        .await
        .unwrap();
    let denied = timeout(Duration::from_secs(3), read_line(&mut client))
        .await
        .expect("negative cache must answer without a new DNS query");
    assert!(
        denied.starts_with("a1 NO"),
        "expected cached denial: {denied}"
    );
    assert_eq!(dns.queries(), after_failure, "negative cache is hit");
    drop(client);

    tokio::time::sleep(Duration::from_millis(1300)).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    login_via(&mut client, Protocol::Imap).await;
    drop(client);
    assert_eq!(lab.seen.hits.load(Ordering::SeqCst), 1);
    assert!(
        dns.queries() > after_failure,
        "expired negative entry re-queries"
    );

    running.stop().await;
    lab.shutdown().await;
    dns.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mail_auth_http_resolver_timeout_fails_login_without_hanging() {
    let lab = Lab::open("OK").await;
    let dns = FakeMailDns::start(&["127.0.0.1"], 30).await;
    dns.set_drop(true);
    let extra = format!(
        "resolver 127.0.0.1:{} ipv6=off;\nresolver_timeout 200ms;\n",
        dns.addr.port()
    );
    let url = format!("http://auth-timeout.test:{}/auth", lab.auth_addr.port());
    let running = Running::boot(&mail_auth_url_conf("imap", &url, &extra)).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    assert_eq!(read_line(&mut client).await, "* OK nginr");
    let started = std::time::Instant::now();
    client
        .write_all(format!("a1 LOGIN alice {}\r\n", pass_sample()).as_bytes())
        .await
        .unwrap();
    let denied = timeout(Duration::from_secs(3), read_line(&mut client))
        .await
        .expect("resolver_timeout must bound the auth failure");
    assert!(
        denied.starts_with("a1 NO"),
        "expected auth denial: {denied}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "login hung for {:?}",
        started.elapsed()
    );
    assert_eq!(lab.seen.hits.load(Ordering::SeqCst), 0);
    drop(client);

    running.stop().await;
    lab.shutdown().await;
    dns.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mail_auth_http_resolver_singleflights_concurrent_logins() {
    let lab = Lab::open("OK").await;
    let auth_port = lab.auth_addr.port();
    let dns = FakeMailDns::start(&["127.0.0.1"], 30).await;
    dns.set_delay(Duration::from_millis(300));
    let extra = format!(
        "resolver 127.0.0.1:{} ipv6=off;\nresolver_timeout 2s;\n",
        dns.addr.port()
    );
    let url = format!("http://auth-singleflight.test:{auth_port}/auth");
    let running = Running::boot(&mail_auth_url_conf("imap", &url, &extra)).await;
    let first = tokio::spawn(async move {
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        login_via(&mut client, Protocol::Imap).await;
    });
    let second = tokio::spawn(async move {
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        login_via(&mut client, Protocol::Imap).await;
    });
    timeout(Duration::from_secs(4), first)
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(4), second)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(lab.seen.hits.load(Ordering::SeqCst), 2);
    assert_eq!(dns.queries(), 1, "both logins share one in-flight A query");
    assert!(dns.qtypes().iter().all(|qtype| *qtype == 1));
    running.stop().await;
    lab.shutdown().await;
    dns.stop().await;
}

#[tokio::test]
async fn mail_auth_http_literal_ip_ignores_configured_resolver() {
    let lab = Lab::open("OK").await;
    let dns = FakeMailDns::start(&["127.0.0.2"], 30).await;
    let extra = format!(
        "resolver 127.0.0.1:{} ipv6=off;\nresolver_timeout 1s;\n",
        dns.addr.port()
    );
    let running = Running::boot(&mail_conf("imap", lab.auth_addr, &extra)).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    login_via(&mut client, Protocol::Imap).await;
    drop(client);
    assert!(lab.seen.reached.load(Ordering::SeqCst));
    assert_eq!(dns.queries(), 0, "a literal auth IP must not query DNS");
    running.stop().await;
    lab.shutdown().await;
    dns.stop().await;
}

#[tokio::test]
async fn mail_auth_http_hostname_without_resolver_uses_startup_os_resolution() {
    let lab = Lab::open("OK").await;
    let url = format!("http://localhost.:{}/auth", lab.auth_addr.port());
    let running = Running::boot(&mail_auth_url_conf("imap", &url, "")).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    login_via(&mut client, Protocol::Imap).await;
    drop(client);
    assert!(lab.seen.reached.load(Ordering::SeqCst));
    assert_eq!(lab.seen.hits.load(Ordering::SeqCst), 1);
    running.stop().await;
    lab.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mail_auth_http_hostname_resolver_works_for_smtp_pop3_and_imap() {
    for (name, protocol) in [
        ("imap", Protocol::Imap),
        ("pop3", Protocol::Pop3),
        ("smtp", Protocol::Smtp),
    ] {
        let lab = Lab::open("OK").await;
        let auth_port = lab.auth_addr.port();
        let dns = FakeMailDns::start(&["127.0.0.1"], 30).await;
        let extra = format!(
            "resolver 127.0.0.1:{} ipv6=off;\nresolver_timeout 2s;\n",
            dns.addr.port()
        );
        let url = format!("http://auth-{name}.test:{auth_port}/auth");
        let running = Running::boot(&mail_auth_url_conf(name, &url, &extra)).await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        login_via(&mut client, protocol).await;
        drop(client);
        assert!(
            lab.seen.reached.load(Ordering::SeqCst),
            "{name}: auth did not reach backend"
        );
        assert_eq!(lab.seen.hits.load(Ordering::SeqCst), 1, "{name}");
        let raw = lab.seen.text(&lab.seen.raw_request);
        assert_eq!(
            header_of(&raw, "Host"),
            Some(format!("auth-{name}.test:{auth_port}").as_str()),
            "{name}: Host header keeps the URL hostname and port"
        );
        assert_eq!(header_of(&raw, "Auth-Protocol"), Some(name), "{name}");
        running.stop().await;
        lab.shutdown().await;
        dns.stop().await;
    }
}

fn proxy_v1_header(kind: &str, src: &str, dst: &str, sport: u16, dport: u16) -> String {
    format!("PROXY {kind} {src} {dst} {sport} {dport}\r\n")
}

fn proxy_v2_header(src: IpAddr, dst: IpAddr, sport: u16, dport: u16) -> Vec<u8> {
    let (family, payload) = match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let mut payload = Vec::with_capacity(12);
            payload.extend_from_slice(&src.octets());
            payload.extend_from_slice(&dst.octets());
            payload.extend_from_slice(&sport.to_be_bytes());
            payload.extend_from_slice(&dport.to_be_bytes());
            (0x11, payload)
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let mut payload = Vec::with_capacity(36);
            payload.extend_from_slice(&src.octets());
            payload.extend_from_slice(&dst.octets());
            payload.extend_from_slice(&sport.to_be_bytes());
            payload.extend_from_slice(&dport.to_be_bytes());
            (0x21, payload)
        }
        _ => panic!("PROXY v2 source/destination family mismatch"),
    };
    let mut out = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
    out.push(0x21); // version 2, command PROXY
    out.push(family);
    out.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
    out.extend_from_slice(&payload);
    out
}

fn proxy_v2_local() -> Vec<u8> {
    let mut out = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
    out.push(0x20); // version 2, command LOCAL
    out.push(0x00);
    out.extend_from_slice(&0u16.to_be_bytes());
    out
}

fn mail_proxy_conf(protocol: &str, auth: SocketAddr, trusted: &str, timeout_value: &str) -> String {
    format!(
        "events {{ worker_connections 32; }}\nmail {{\nauth_http http://{auth}/auth;\nserver {{\nlisten 127.0.0.1:0 proxy_protocol;\nprotocol {protocol};\ntimeout {timeout_value};\nproxy_timeout 5s;\nauth_http_timeout 5s;\n{trusted}\n}}\n}}\n"
    )
}

async fn probe_raw(addr: SocketAddr, data: &[u8], half_close: bool) -> Vec<u8> {
    let mut client = TcpStream::connect(addr).await.unwrap();
    if !data.is_empty() {
        client.write_all(data).await.unwrap();
    }
    if half_close {
        client.shutdown().await.unwrap();
    }
    let mut buf = vec![0u8; 256];
    let n = timeout(Duration::from_secs(3), client.read(&mut buf))
        .await
        .expect("сервер не закрыл соединение с непринятым PROXY-заголовком")
        .unwrap_or(0);
    buf.truncate(n);
    buf
}

/// Тестовый клиент: первый TLS-write уходит в TCP одним вызовом вместе с
/// PROXY-заголовком, поэтому ClientHello гарантированно попадает в «хвост»
/// после заголовка (а не отдельной последующей записью).
struct ProxyFirst<IO> {
    prefix: Vec<u8>,
    inner: IO,
}

impl<IO: AsyncRead + Unpin> AsyncRead for ProxyFirst<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for ProxyFirst<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if this.prefix.is_empty() {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        let prefix_len = this.prefix.len();
        let mut joined = Vec::with_capacity(prefix_len + buf.len());
        joined.extend_from_slice(&this.prefix);
        joined.extend_from_slice(buf);
        match Pin::new(&mut this.inner).poll_write(cx, &joined) {
            Poll::Ready(Ok(n)) if n >= prefix_len => {
                this.prefix.clear();
                Poll::Ready(Ok((n - prefix_len).min(buf.len())))
            }
            Poll::Ready(Ok(n)) => {
                this.prefix.drain(..n);
                Poll::Ready(Ok(0))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[test]
fn mail_listen_accepts_ssl_and_proxy_protocol_in_any_order() {
    let issued = issue_cert();
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, &issued.cert_pem).unwrap();
    std::fs::write(&key, &issued.key_pem).unwrap();
    let tls = tls_directives(&cert, &key);
    let text = format!(
        "events {{ worker_connections 8; }}\nmail {{\n auth_http http://127.0.0.1:9/a;\n {tls}\n server {{\n listen 127.0.0.1:9 ssl proxy_protocol;\n listen 127.0.0.1:10 proxy_protocol ssl;\n listen 127.0.0.1:11 proxy_protocol;\n protocol imap;\n }}\n}}\n"
    );
    let config = load_ok(&text);
    let doors = &config.mail.doors;
    assert_eq!(doors.len(), 3);
    assert!(doors[0].implicit_tls && doors[0].proxy_protocol);
    assert!(doors[1].implicit_tls && doors[1].proxy_protocol);
    assert!(!doors[2].implicit_tls && doors[2].proxy_protocol);
}

#[test]
fn mail_proxy_protocol_listen_flag_rejects_duplicates_and_duplicate_addresses() {
    for (listen, expected) in [
        (
            "listen 127.0.0.1:9 proxy_protocol proxy_protocol;",
            "proxy_protocol повторяется",
        ),
        (
            "listen 127.0.0.1:9 proxy_protocol ssl ssl;",
            "ssl повторяется",
        ),
        (
            "listen 127.0.0.1:9 ssl proxy_protocol proxy_protocol;",
            "proxy_protocol повторяется",
        ),
        (
            "listen 127.0.0.1:9 proxy_protocol unix:;",
            "параметр unix: не принимается",
        ),
    ] {
        let text = format!(
            "events {{ worker_connections 8; }} mail {{ server {{ {listen} protocol imap; auth_http http://127.0.0.1:9/a; }} }}\n"
        );
        let err = load_err(&text);
        assert!(err.contains(expected), "{listen} -> {err}");
    }
    let same_server = "events { worker_connections 8; } mail { server { listen 127.0.0.1:9; listen 127.0.0.1:9 proxy_protocol; protocol imap; auth_http http://127.0.0.1:9/a; } }\n";
    let err = load_err(same_server);
    assert!(err.contains("listen повторяется"), "{err}");
}

#[test]
fn mail_set_real_ip_from_defaults_inherits_replaces_and_appends() {
    let config_text = |top: &str, server: &str| {
        format!(
            "events {{ worker_connections 8; }} mail {{ {top} server {{ listen 127.0.0.1:9; protocol imap; auth_http http://127.0.0.1:9/a; {server} }} }}\n"
        )
    };
    let empty = load_ok(&config_text("", ""));
    assert!(empty.mail.doors[0].session.real_ip_from.is_empty());

    let inherited = load_ok(&config_text(
        "set_real_ip_from 10.0.0.0/8; set_real_ip_from 2001:db8::1;",
        "",
    ));
    assert_eq!(
        inherited.mail.doors[0].session.real_ip_from,
        vec![
            crate::access::parse_net("10.0.0.0/8").unwrap(),
            crate::access::parse_net("2001:db8::1").unwrap(),
        ]
    );

    let replaced = load_ok(&config_text(
        "set_real_ip_from 10.0.0.0/8; set_real_ip_from 10.1.0.0/16;",
        "set_real_ip_from 192.0.2.10; set_real_ip_from 198.51.100.0/24;",
    ));
    assert_eq!(
        replaced.mail.doors[0].session.real_ip_from,
        vec![
            crate::access::parse_net("192.0.2.10").unwrap(),
            crate::access::parse_net("198.51.100.0/24").unwrap(),
        ]
    );

    let two_servers = "events { worker_connections 8; } mail { set_real_ip_from 10.0.0.0/8; server { listen 127.0.0.1:9; protocol imap; auth_http http://127.0.0.1:9/a; } server { listen 127.0.0.1:10; protocol pop3; auth_http http://127.0.0.1:9/a; set_real_ip_from 192.0.2.1; } }\n";
    let config = load_ok(two_servers);
    assert_eq!(
        config.mail.doors[0].session.real_ip_from,
        vec![crate::access::parse_net("10.0.0.0/8").unwrap()]
    );
    assert_eq!(
        config.mail.doors[1].session.real_ip_from,
        vec![crate::access::parse_net("192.0.2.1").unwrap()]
    );
}

#[test]
fn mail_set_real_ip_from_rejects_bad_arguments_and_header_directives() {
    let text_for = |directive: &str| {
        format!(
            "events {{ worker_connections 8; }} mail {{ server {{ listen 127.0.0.1:9; protocol imap; auth_http http://127.0.0.1:9/a; {directive} }} }}\n"
        )
    };
    for directive in [
        "set_real_ip_from;",
        "set_real_ip_from 10.0.0.0/8 10.1.0.0/16;",
        "set_real_ip_from example.com;",
        "set_real_ip_from unix:/tmp/trusted.sock;",
        "set_real_ip_from 10.0.0.0/33;",
        "set_real_ip_from $remote_addr;",
    ] {
        let err = load_err(&text_for(directive));
        assert!(
            err.contains("нужен один аргумент") || err.contains("set_real_ip_from"),
            "{directive} -> {err}"
        );
    }
    for directive in [
        "real_ip_header proxy_protocol;",
        "real_ip_header X-Real-IP;",
        "real_ip_header X-Forwarded-For;",
        "real_ip_recursive on;",
        "real_ip_recursive off;",
    ] {
        let err = load_err(&text_for(directive));
        assert!(!err.is_empty(), "{directive} accepted in mail");
        assert!(err.contains("real_ip_"), "{directive} -> {err}");
    }
    let top = "events { worker_connections 8; } mail { set_real_ip_from 10.0.0.0/33; server { listen 127.0.0.1:9; protocol imap; auth_http http://127.0.0.1:9/a; } }\n";
    let err = load_err(top);
    assert!(err.contains("set_real_ip_from"), "{err}");
}

#[tokio::test]
async fn mail_proxy_protocol_v1_imap_tail_is_replayed_and_effective_peer_is_reported() {
    let lab = Lab::open("OK").await;
    let running = Running::boot(&mail_proxy_conf(
        "imap",
        lab.auth_addr,
        "set_real_ip_from 127.0.0.1;",
        "5s",
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let header = proxy_v1_header("TCP4", "203.0.113.9", "198.51.100.5", 12345, 143);
    let pass = pass_sample();
    // Заголовок и первая команда в одной записи: хвост после PROXY не должен
    // потеряться до приветствия/разбора команды.
    let wire = format!("{header}a1 LOGIN alice {pass}\r\n");
    client.write_all(wire.as_bytes()).await.unwrap();
    assert_eq!(read_line(&mut client).await, "* OK nginr");
    assert_eq!(read_line(&mut client).await, "a1 OK");
    assert_eq!(read_line(&mut client).await, "READY");

    assert!(lab.seen.reached.load(Ordering::SeqCst), "LOGIN не дошёл");
    assert!(lab.seen.pass_ok.load(Ordering::SeqCst));
    assert_eq!(lab.seen.text(&lab.seen.method), "plain");
    assert_eq!(lab.seen.text(&lab.seen.user), "alice");
    assert_eq!(lab.seen.text(&lab.seen.protocol), "imap");
    assert_eq!(lab.seen.text(&lab.seen.client_ip), "203.0.113.9");
    let raw = lab.seen.text(&lab.seen.raw_request);
    let expected = "Client-IP: 203.0.113.9\r\nClient-Host: nginr\r\nProxy-Protocol-Addr: 203.0.113.9\r\nProxy-Protocol-Port: 12345\r\nProxy-Protocol-Server-Addr: 198.51.100.5\r\nProxy-Protocol-Server-Port: 143\r\n";
    assert!(raw.contains(expected), "{raw}");
    running.stop().await;
    lab.shutdown().await;
}

#[tokio::test]
async fn mail_proxy_protocol_v1_tcp6_and_v2_ipv4_ipv6_set_effective_peer() {
    struct Case {
        protocol: &'static str,
        header: Vec<u8>,
        src: &'static str,
        sport: &'static str,
        dst: &'static str,
        dport: &'static str,
    }
    let cases = [
        Case {
            protocol: "pop3",
            header: proxy_v1_header("TCP6", "2001:db8::9", "2001:db8::1", 23456, 110).into_bytes(),
            src: "2001:db8::9",
            sport: "23456",
            dst: "2001:db8::1",
            dport: "110",
        },
        Case {
            protocol: "smtp",
            header: proxy_v2_header(
                "198.51.100.7".parse().unwrap(),
                "192.0.2.33".parse().unwrap(),
                4444,
                25,
            ),
            src: "198.51.100.7",
            sport: "4444",
            dst: "192.0.2.33",
            dport: "25",
        },
        Case {
            protocol: "imap",
            header: proxy_v2_header(
                "2001:db8::7".parse().unwrap(),
                "2001:db8::1".parse().unwrap(),
                2222,
                993,
            ),
            src: "2001:db8::7",
            sport: "2222",
            dst: "2001:db8::1",
            dport: "993",
        },
    ];
    for case in cases {
        let lab = Lab::open("OK").await;
        let running = Running::boot(&mail_proxy_conf(
            case.protocol,
            lab.auth_addr,
            "set_real_ip_from 127.0.0.1;",
            "5s",
        ))
        .await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        client.write_all(&case.header).await.unwrap();
        login_via(&mut client, protocol_from_name(case.protocol)).await;
        assert!(
            lab.seen.reached.load(Ordering::SeqCst),
            "{}: login did not reach backend",
            case.protocol
        );
        assert_eq!(
            lab.seen.text(&lab.seen.client_ip),
            case.src,
            "{}: effective Client-IP",
            case.protocol
        );
        let raw = lab.seen.text(&lab.seen.raw_request);
        for (name, value) in [
            ("Proxy-Protocol-Addr", case.src),
            ("Proxy-Protocol-Port", case.sport),
            ("Proxy-Protocol-Server-Addr", case.dst),
            ("Proxy-Protocol-Server-Port", case.dport),
        ] {
            assert_eq!(
                header_of(&raw, name),
                Some(value),
                "{}: {name}",
                case.protocol
            );
        }
        running.stop().await;
        lab.shutdown().await;
    }
}

#[tokio::test]
async fn mail_proxy_protocol_untrusted_peer_keeps_socket_address_and_unknown_has_no_fields() {
    let lab = Lab::open("OK").await;
    let untrusted = Running::boot(&mail_proxy_conf(
        "imap",
        lab.auth_addr,
        "set_real_ip_from 10.0.0.0/8;",
        "5s",
    ))
    .await;
    let mut client = TcpStream::connect(untrusted.addr).await.unwrap();
    client
        .write_all(proxy_v1_header("TCP4", "203.0.113.9", "198.51.100.5", 12345, 143).as_bytes())
        .await
        .unwrap();
    login_via(&mut client, Protocol::Imap).await;
    assert_eq!(lab.seen.text(&lab.seen.client_ip), "127.0.0.1");
    let raw = lab.seen.text(&lab.seen.raw_request);
    assert_eq!(header_of(&raw, "Client-IP"), Some("127.0.0.1"));
    assert_eq!(header_of(&raw, "Proxy-Protocol-Addr"), Some("203.0.113.9"));
    assert_eq!(header_of(&raw, "Proxy-Protocol-Port"), Some("12345"));
    assert_eq!(
        header_of(&raw, "Proxy-Protocol-Server-Addr"),
        Some("198.51.100.5")
    );
    assert_eq!(header_of(&raw, "Proxy-Protocol-Server-Port"), Some("143"));
    untrusted.stop().await;

    let trusted = Running::boot(&mail_proxy_conf(
        "imap",
        lab.auth_addr,
        "set_real_ip_from 127.0.0.1;",
        "5s",
    ))
    .await;
    for header in [b"PROXY UNKNOWN\r\n".to_vec(), proxy_v2_local()] {
        let mut client = TcpStream::connect(trusted.addr).await.unwrap();
        client.write_all(&header).await.unwrap();
        login_via(&mut client, Protocol::Imap).await;
        assert_eq!(lab.seen.text(&lab.seen.client_ip), "127.0.0.1");
        let raw = lab.seen.text(&lab.seen.raw_request);
        assert!(
            !raw.contains("Proxy-Protocol-"),
            "missing address block must not emit Proxy-Protocol-*: {raw}"
        );
    }
    trusted.stop().await;
    lab.shutdown().await;
}

#[tokio::test]
async fn mail_proxy_protocol_bad_missing_truncated_oversize_timeout_close_without_greeting() {
    let lab = Lab::open("OK").await;
    let running = Running::boot(&mail_proxy_conf("smtp", lab.auth_addr, "", "1s")).await;
    let mut oversize = b"PROXY ".to_vec();
    oversize.extend_from_slice(&[b'A'; 200]);
    let cases: [(&[u8], bool); 5] = [
        (b"EHLO client\r\n", false),
        (b"PROXY TCP4 999.1.1.1 192.0.2.1 1 2\r\n", false),
        (b"PROXY TCP4 203.0.113.9 192.0.2.1 1234", true),
        (&oversize, false),
        (b"\r\n\r\n\0\r\nQUITX", false),
    ];
    for (data, half_close) in cases {
        let got = probe_raw(running.addr, data, half_close).await;
        assert!(
            got.is_empty(),
            "bad PROXY input got bytes instead of silent close: {:?}",
            String::from_utf8_lossy(&got)
        );
    }
    let timed_out = probe_raw(running.addr, b"", false).await;
    assert!(timed_out.is_empty(), "timeout sent a greeting");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(lab.seen.hits.load(Ordering::SeqCst), 0, "backend contacted");
    assert_eq!(
        lab.seen.text(&lab.seen.raw_request),
        "",
        "auth_http contacted"
    );
    running.stop().await;
    lab.shutdown().await;
}

#[tokio::test]
async fn mail_proxy_protocol_ssl_is_read_before_coalesced_client_hello() {
    let lab = Lab::open("OK").await;
    let issued = issue_cert();
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, &issued.cert_pem).unwrap();
    std::fs::write(&key, &issued.key_pem).unwrap();
    let extra = format!(
        "{}set_real_ip_from 127.0.0.0/8;\n",
        tls_directives(&cert, &key)
    );
    let text = mail_conf_listen(
        "imap",
        lab.auth_addr,
        "listen 127.0.0.1:0 ssl proxy_protocol;",
        &extra,
    );
    let running = Running::boot(&text).await;
    let connector = mail_connector(issued.der.clone());
    let stream = TcpStream::connect(running.addr).await.unwrap();
    let header = proxy_v1_header("TCP4", "203.0.113.9", "192.0.2.1", 12345, 993);
    let mut tls = connector
        .connect(
            server_name(),
            ProxyFirst {
                prefix: header.into_bytes(),
                inner: stream,
            },
        )
        .await
        .expect("TLS handshake after PROXY protocol failed");
    login_via(&mut tls, Protocol::Imap).await;
    assert!(lab.seen.reached.load(Ordering::SeqCst), "LOGIN не дошёл");
    assert_eq!(lab.seen.text(&lab.seen.client_ip), "203.0.113.9");
    let raw = lab.seen.text(&lab.seen.raw_request);
    assert_eq!(header_of(&raw, "Proxy-Protocol-Addr"), Some("203.0.113.9"));
    assert_eq!(header_of(&raw, "Proxy-Protocol-Port"), Some("12345"));
    assert_eq!(
        header_of(&raw, "Proxy-Protocol-Server-Addr"),
        Some("192.0.2.1")
    );
    assert_eq!(header_of(&raw, "Proxy-Protocol-Server-Port"), Some("993"));
    running.stop().await;
    lab.shutdown().await;
}

// ---------- M3a: *_auth bitmasks, advertisement, Auth-Method/escaping ----------

#[test]
fn mail_auth_masks_defaults_inherit_override_and_validate_tokens() {
    let config = |top: &str, smtp: &str, pop3: &str, imap: &str| {
        format!(
            "events {{ worker_connections 8; }}\nmail {{\n{top}\n\
             server {{ listen 127.0.0.1:9; protocol smtp; auth_http http://127.0.0.1:9/a; {smtp} }}\n\
             server {{ listen 127.0.0.1:10; protocol pop3; auth_http http://127.0.0.1:9/b; {pop3} }}\n\
             server {{ listen 127.0.0.1:11; protocol imap; auth_http http://127.0.0.1:9/c; {imap} }}\n}}\n"
        )
    };
    let defaults = load_ok(&config("", "", "", ""));
    assert_eq!(
        defaults.mail.doors[0].session.smtp_auth,
        MAIL_AUTH_PLAIN | MAIL_AUTH_LOGIN
    );
    assert_eq!(defaults.mail.doors[1].session.pop3_auth, MAIL_AUTH_PLAIN);
    assert_eq!(defaults.mail.doors[2].session.imap_auth, MAIL_AUTH_PLAIN);

    let inherited = load_ok(&config(
        "smtp_auth PLAIN cram-md5; pop3_auth plain cram-md5; imap_auth external;",
        "",
        "",
        "",
    ));
    assert_eq!(
        inherited.mail.doors[0].session.smtp_auth,
        MAIL_AUTH_PLAIN | MAIL_AUTH_CRAM_MD5
    );
    assert_eq!(
        inherited.mail.doors[1].session.pop3_auth,
        MAIL_AUTH_PLAIN | MAIL_AUTH_CRAM_MD5
    );
    assert_eq!(
        inherited.mail.doors[2].session.imap_auth,
        MAIL_AUTH_EXTERNAL
    );

    let overridden = load_ok(&config(
        "smtp_auth plain cram-md5; pop3_auth plain cram-md5; imap_auth login;",
        "smtp_auth EXTERNAL; smtp_auth external;",
        "pop3_auth APOP; pop3_auth external;",
        "imap_auth plain; imap_auth CRAM-MD5 external;",
    ));
    assert_eq!(
        overridden.mail.doors[0].session.smtp_auth, MAIL_AUTH_EXTERNAL,
        "первая директива server заменяет inherited, повторы дописываются"
    );
    assert_eq!(
        overridden.mail.doors[1].session.pop3_auth,
        MAIL_AUTH_APOP | MAIL_AUTH_EXTERNAL
    );
    assert_eq!(
        overridden.mail.doors[2].session.imap_auth,
        MAIL_AUTH_PLAIN | MAIL_AUTH_CRAM_MD5 | MAIL_AUTH_EXTERNAL
    );

    let duplicates = load_ok(&config(
        "",
        "smtp_auth plain plain; smtp_auth PLAIN;",
        "pop3_auth apop APOP;",
        "imap_auth login login;",
    ));
    assert_eq!(duplicates.mail.doors[0].session.smtp_auth, MAIL_AUTH_PLAIN);
    assert_eq!(duplicates.mail.doors[1].session.pop3_auth, MAIL_AUTH_APOP);
    assert_eq!(duplicates.mail.doors[2].session.imap_auth, MAIL_AUTH_LOGIN);

    for (smtp, pop3, imap) in [
        ("smtp_auth;", "", ""),
        ("pop3_auth;", "", ""),
        ("imap_auth;", "", ""),
        ("smtp_auth bogus;", "", ""),
        ("smtp_auth apop;", "", ""),
        ("", "pop3_auth login;", ""),
        ("", "pop3_auth none;", ""),
        ("", "", "imap_auth apop;"),
        ("", "", "imap_auth none;"),
    ] {
        let err = load_err(&config("", smtp, pop3, imap));
        assert!(
            !err.is_empty(),
            "accepted invalid auth config: {smtp} {pop3} {imap}"
        );
        assert!(
            err.contains("auth") || err.contains("механизм"),
            "unexpected error: {err}"
        );
    }
}

#[tokio::test]
async fn smtp_auth_mask_controls_ehlo_and_none_hides_auth() {
    let lab = Lab::open("OK").await;
    for (directive, expected) in [
        (
            "smtp_auth plain login cram-md5 external;",
            "250 AUTH PLAIN LOGIN CRAM-MD5 EXTERNAL",
        ),
        ("smtp_auth cram-md5 external;", "250 AUTH CRAM-MD5 EXTERNAL"),
        ("smtp_auth none;", "250 nginr"),
        (
            "smtp_auth plain; smtp_auth external;",
            "250 AUTH PLAIN EXTERNAL",
        ),
    ] {
        let running = Running::boot(&mail_conf("smtp", lab.auth_addr, directive)).await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        assert_eq!(read_line(&mut client).await, "220 nginr");
        client.write_all(b"EHLO client\r\n").await.unwrap();
        let reply = read_smtp_reply(&mut client).await;
        assert_eq!(
            reply.last().map(String::as_str),
            Some(expected),
            "{directive}: {reply:?}"
        );
        let expected_lines = if expected == "250 nginr" { 1 } else { 2 };
        assert_eq!(reply.len(), expected_lines, "{directive}: {reply:?}");
        running.stop().await;
    }
    lab.shutdown().await;
}

#[tokio::test]
async fn pop3_auth_mask_controls_sasl_and_apop_is_not_sasl() {
    let lab = Lab::open("OK").await;
    for (directive, sasl) in [
        ("pop3_auth apop;", "SASL"),
        (
            "pop3_auth apop cram-md5 external;",
            "SASL CRAM-MD5 EXTERNAL",
        ),
        ("pop3_auth plain apop;", "SASL PLAIN LOGIN"),
    ] {
        let running = Running::boot(&mail_conf("pop3", lab.auth_addr, directive)).await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        let greeting = read_line(&mut client).await;
        if directive.contains("apop") || directive.contains("cram-md5") {
            assert!(
                greeting.starts_with("+OK nginr <") && greeting.ends_with(">"),
                "{directive}: greeting без salt: {greeting}"
            );
        } else {
            assert_eq!(greeting, "+OK nginr", "{directive}");
        }
        client.write_all(b"CAPA\r\n").await.unwrap();
        let reply = read_dot_reply(&mut client).await;
        assert_eq!(
            reply,
            vec![
                "+OK Capability list follows",
                "TOP",
                "USER",
                "UIDL",
                sasl,
                "."
            ],
            "{directive}"
        );
        running.stop().await;
    }
    lab.shutdown().await;
}

#[tokio::test]
async fn imap_auth_mask_controls_auth_capabilities_before_starttls() {
    let lab = Lab::open("OK").await;
    for (directive, expected) in [
        (
            "imap_auth login cram-md5 external;",
            "* CAPABILITY IMAP4 IMAP4rev1 UIDPLUS AUTH=LOGIN AUTH=CRAM-MD5 AUTH=EXTERNAL",
        ),
        (
            "imap_auth external; starttls on;",
            "* CAPABILITY IMAP4 IMAP4rev1 UIDPLUS AUTH=EXTERNAL STARTTLS",
        ),
        (
            "imap_auth plain login cram-md5 external;",
            "* CAPABILITY IMAP4 IMAP4rev1 UIDPLUS AUTH=PLAIN AUTH=LOGIN AUTH=CRAM-MD5 AUTH=EXTERNAL",
        ),
    ] {
        let extra = format!("{directive}\n");
        // starttls on требует сертификат: для него используем полный extra ниже.
        if directive.contains("starttls") {
            let issued = issue_cert();
            let dir = tempfile::tempdir().unwrap();
            let cert = dir.path().join("cert.pem");
            let key = dir.path().join("key.pem");
            std::fs::write(&cert, &issued.cert_pem).unwrap();
            std::fs::write(&key, &issued.key_pem).unwrap();
            let extra = format!("{directive}\n{}", tls_directives(&cert, &key));
            let running = Running::boot(&mail_conf("imap", lab.auth_addr, &extra)).await;
            let mut client = TcpStream::connect(running.addr).await.unwrap();
            assert_eq!(read_line(&mut client).await, "* OK nginr");
            client.write_all(b"a1 CAPABILITY\r\n").await.unwrap();
            assert_eq!(read_line(&mut client).await, expected);
            assert_eq!(read_line(&mut client).await, "a1 OK");
            running.stop().await;
        } else {
            let running = Running::boot(&mail_conf("imap", lab.auth_addr, &extra)).await;
            let mut client = TcpStream::connect(running.addr).await.unwrap();
            assert_eq!(read_line(&mut client).await, "* OK nginr");
            client.write_all(b"a1 CAPABILITY\r\n").await.unwrap();
            assert_eq!(read_line(&mut client).await, expected);
            assert_eq!(read_line(&mut client).await, "a1 OK");
            running.stop().await;
        }
    }
    lab.shutdown().await;
}

#[test]
fn mail_auth_method_names_and_request_escaping_match_nginx() {
    assert_eq!(AuthMethod::Plain.as_str(), "plain");
    assert_eq!(AuthMethod::Apop.as_str(), "apop");
    assert_eq!(AuthMethod::CramMd5.as_str(), "cram-md5");
    assert_eq!(AuthMethod::External.as_str(), "external");
    assert_eq!(AuthMethod::None.as_str(), "none");
    assert_eq!(
        mail_auth_names(
            MAIL_AUTH_PLAIN
                | MAIL_AUTH_LOGIN
                | MAIL_AUTH_CRAM_MD5
                | MAIL_AUTH_APOP
                | MAIL_AUTH_EXTERNAL
                | MAIL_AUTH_NONE
        ),
        vec!["PLAIN", "LOGIN", "CRAM-MD5", "EXTERNAL"]
    );
    let config = load_ok(
        "events { worker_connections 8; } mail { server { listen 127.0.0.1:9; protocol imap; auth_http http://127.0.0.1:9/a; } }\n",
    );
    let session = &config.mail.doors[0].session;
    let attempt = Attempt {
        method: AuthMethod::Plain,
        user: "a b%c".into(),
        pass: "p+a s%".into(),
        salt: None,
        login: "a b%c".into(),
        passwd: Some("p+a s%".into()),
        protocol: "imap",
        client_cert_pem: None,
        local_addr: None,
        smtp_helo: None,
        smtp_esmtp: false,
        smtp_from: None,
        smtp_to: None,
        tag: None,
    };
    let request = auth_request(session, "203.0.113.9:12345".parse().unwrap(), &attempt).unwrap();
    let text = String::from_utf8(request).unwrap();
    assert!(text.contains("\r\nAuth-Method: plain\r\n"), "{text}");
    assert!(text.contains("\r\nAuth-User: a%20b%25c\r\n"), "{text}");
    assert!(text.contains("\r\nAuth-Pass: p+a%20s%25\r\n"), "{text}");
    assert!(
        !text.contains("a b%c") && !text.contains("p+a s%"),
        "{text}"
    );
}

#[test]
fn auth_request_client_host_uses_safe_server_name() {
    let config = load_ok(
        "events { worker_connections 8; } mail { server { listen 127.0.0.1:9; protocol smtp; server_name mail.example; auth_http http://127.0.0.1:9/a; } }\n",
    );
    let session = &config.mail.doors[0].session;
    let attempt = Attempt::plain("u".into(), "p".into(), "smtp", None, None);
    let request = auth_request(session, "203.0.113.9:12345".parse().unwrap(), &attempt).unwrap();
    let text = String::from_utf8(request).unwrap();
    assert!(text.contains("Client-Host: mail.example\r\n"), "{text}");
    assert!(text.contains("Client-IP:"), "{text}");
}

#[test]
fn auth_request_client_host_falls_back_when_server_name_is_unsafe() {
    let mut config = load_ok(
        "events { worker_connections 8; } mail { server { listen 127.0.0.1:9; protocol smtp; auth_http http://127.0.0.1:9/a; } }\n",
    );
    let door = config.mail.doors.remove(0);
    let mut session = Arc::try_unwrap(door.session).expect("session arc is unique");
    session.server_name = Some("bad\nname".into());
    let attempt = Attempt::plain("u".into(), "p".into(), "smtp", None, None);
    let request = auth_request(&session, "203.0.113.9:12345".parse().unwrap(), &attempt);
    let request = request.expect("unsafe server_name still yields a request");
    let text = String::from_utf8(request).unwrap();
    assert!(text.contains("Client-Host: nginr\r\n"), "{text}");
}

#[test]
fn auth_request_client_host_keeps_a_space_in_server_name() {
    let mut config = load_ok(
        "events { worker_connections 8; } mail { server { listen 127.0.0.1:9; protocol smtp; auth_http http://127.0.0.1:9/a; } }\n",
    );
    let door = config.mail.doors.remove(0);
    let mut session = Arc::try_unwrap(door.session).expect("session arc is unique");
    session.server_name = Some("bad name".into());
    let attempt = Attempt::plain("u".into(), "p".into(), "smtp", None, None);
    let request = auth_request(&session, "203.0.113.9:12345".parse().unwrap(), &attempt).unwrap();
    let text = String::from_utf8(request).unwrap();
    assert!(text.contains("Client-Host: bad name\r\n"), "{text}");
}

#[tokio::test]
async fn mail_auth_http_overrides_effective_credentials_and_sends_salt() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let auth_addr = listener.local_addr().unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let requests_loop = Arc::clone(&requests);
    let task = tokio::spawn(async move {
        for index in 0..2 {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut byte = [0u8; 1];
            while !buf.ends_with(b"\r\n\r\n") && buf.len() < 8192 {
                match timeout(Duration::from_secs(2), socket.read(&mut byte)).await {
                    Ok(Ok(1)) => buf.push(byte[0]),
                    _ => break,
                }
            }
            requests_loop
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(String::from_utf8_lossy(&buf).into_owned());
            let response = if index == 0 {
                "HTTP/1.1 200 OK\r\nAuth-Status: OK\r\nAuth-Server: 127.0.0.1\r\nAuth-Port: 2525\r\nAuth-User: ignored-user\r\nAuth-User: backend-user\r\nAuth-Pass: ignored-pass\r\nAuth-Pass: backend-pass\r\nConnection: close\r\n\r\n"
            } else {
                "HTTP/1.1 200 OK\r\nAuth-Status: OK\r\nAuth-Server: 127.0.0.1\r\nAuth-Port: 2525\r\nConnection: close\r\n\r\n"
            };
            socket.write_all(response.as_bytes()).await.unwrap();
        }
    });
    let config = load_ok(&format!(
        "events {{ worker_connections 8; }} mail {{ auth_http http://{auth_addr}/auth; server {{ listen 127.0.0.1:9; protocol smtp; }} }}\n"
    ));
    let session = &config.mail.doors[0].session;
    let shutdown = CancellationToken::new();
    let plain = Attempt::plain("client".into(), "clientpass".into(), "smtp", None, None);
    let first = auth_exchange(
        session,
        "127.0.0.1:12345".parse().unwrap(),
        &plain,
        &shutdown,
    )
    .await;
    assert_eq!(first.error_kind, None);
    assert_eq!(first.backend, Some("127.0.0.1:2525".parse().unwrap()));
    assert_eq!(first.login.as_deref(), Some("backend-user"));
    assert_eq!(first.passwd.as_deref(), Some("backend-pass"));

    let cram = Attempt {
        method: AuthMethod::CramMd5,
        user: "client".into(),
        pass: "clientpass".into(),
        salt: Some("c2FsdA==".into()),
        login: "client".into(),
        passwd: None,
        protocol: "smtp",
        client_cert_pem: None,
        local_addr: None,
        smtp_helo: None,
        smtp_esmtp: false,
        smtp_from: None,
        smtp_to: None,
        tag: None,
    };
    let second = auth_exchange(
        session,
        "127.0.0.1:12345".parse().unwrap(),
        &cram,
        &shutdown,
    )
    .await;
    assert_eq!(second.error_kind, None);
    assert_eq!(second.backend, Some("127.0.0.1:2525".parse().unwrap()));
    assert_eq!(
        second.login.as_deref(),
        Some("client"),
        "без Auth-User остаётся исходный effective login"
    );
    assert_eq!(
        second.passwd, None,
        "без Auth-Pass неplain-метод не получает digest/пароль как effective passwd"
    );
    timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap();
    let captured = requests
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    assert_eq!(captured.len(), 2);
    assert!(
        captured[0].contains("\r\nAuth-Method: plain\r\n")
            && !captured[0].contains("Auth-Salt:")
            && captured[0].contains("\r\nAuth-User: client\r\n")
            && captured[0].contains("\r\nAuth-Pass: clientpass\r\n"),
        "{}",
        captured[0]
    );
    assert!(
        captured[1].contains("\r\nAuth-Method: cram-md5\r\n")
            && captured[1].contains("\r\nAuth-Salt: c2FsdA==\r\n")
            && captured[1].contains("\r\nAuth-User: client\r\n"),
        "{}",
        captured[1]
    );
}

fn unix_bind_session() -> Arc<Session> {
    Arc::new(Session {
        protocol: Protocol::Imap,
        auth: AuthEndpoint::literal("auth.local".into(), 9, "127.0.0.1".parse().unwrap()),
        auth_path: "/auth".into(),
        auth_timeout: Duration::from_secs(2),
        command_timeout: Duration::from_secs(2),
        proxy_timeout: Duration::from_millis(500),
        greeting_delay: Duration::ZERO,
        max_errors: 3,
        starttls: StartTls::Off,
        tls: None,
        tls_setup: None,
        client_auth: false,
        proxy_tls: None,
        proxy_protocol_out: false,
        xclient: true,
        proxy_smtp_auth: false,
        proxy_pass_error_message: false,
        server_name: None,
        capabilities: Vec::new(),
        smtp_auth: MAIL_AUTH_PLAIN | MAIL_AUTH_LOGIN,
        pop3_auth: MAIL_AUTH_PLAIN,
        imap_auth: MAIL_AUTH_PLAIN,
        auth_http_headers: Vec::new(),
        auth_http_pass_client_cert: false,
        real_ip_from: Vec::new(),
    })
}

fn unix_bind_runtime(path: PathBuf) -> Runtime {
    Runtime {
        doors: vec![Door {
            listen: MailListen::Unix(path),
            session: unix_bind_session(),
            implicit_tls: false,
            proxy_protocol: false,
        }],
    }
}

#[cfg(not(unix))]
#[tokio::test]
async fn mail_unix_listen_is_unsupported_off_unix() {
    let err = match bind_doors(&unix_bind_runtime(PathBuf::from("/tmp/nginr-mail.sock"))).await {
        Ok(_) => panic!("unix bind must fail off unix"),
        Err(err) => err,
    };
    match err {
        BindFail::Unix { path, source } => {
            assert_eq!(path, "/tmp/nginr-mail.sock");
            assert_eq!(source.kind(), std::io::ErrorKind::Unsupported);
            assert_eq!(source.to_string(), "unix");
        }
        BindFail::Inet { addr, source } => {
            panic!("ожидали Unix bind fail, получили Inet {addr}: {source}")
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn mail_unix_listen_binds_reuses_and_serves_greeting() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mail.sock");
    std::fs::write(&path, b"stale").unwrap();
    let runtime = unix_bind_runtime(path.clone());
    let bound = match bind_doors(&runtime).await {
        Ok(bound) => bound,
        Err(BindFail::Unix { path, source }) => panic!("unix bind {path}: {source}"),
        Err(BindFail::Inet { addr, source }) => panic!("inet bind {addr}: {source}"),
    };
    assert_eq!(bound.len(), 1);
    assert!(bound[0].inet_addr().is_none());

    let reused = match bind_doors_reusing(&runtime, &bound).await {
        Ok(reused) => reused,
        Err(BindFail::Unix { path, source }) => panic!("unix reuse {path}: {source}"),
        Err(BindFail::Inet { addr, source }) => panic!("inet reuse {addr}: {source}"),
    };
    assert_eq!(reused.len(), 1);
    assert!(reused[0].inet_addr().is_none());

    let shutdown = CancellationToken::new();
    let stop = shutdown.clone();
    let serve = tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                () = stop.cancelled() => break,
                result = accept_conn(&reused) => result,
            };
            let Ok((_, incoming)) = accepted else {
                break;
            };
            let child = stop.child_token();
            let active = Arc::new(AtomicUsize::new(0));
            tokio::spawn(async move {
                drive(incoming, child, active).await;
            });
        }
    });

    let mut client = tokio::net::UnixStream::connect(&path).await.unwrap();
    assert_eq!(read_line(&mut client).await, "* OK nginr");
    drop(client);
    shutdown.cancel();
    let _ = serve.await;
}
