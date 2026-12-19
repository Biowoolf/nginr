//! P2-04 M7: backend-диалог nginx-style.
//!
//! Покрывает: `xclient` / `proxy_smtp_auth` (конфиг, default, наследование,
//! duplicate), SMTP backend (greeting → EHLO → XCLIENT → replay HELO/EHLO →
//! AUTH PLAIN → 235 клиенту / `smtp_auth none` с MAIL FROM/RCPT TO и
//! Auth-SMTP-*), POP3 `USER/PASS` reauth, IMAP LOGIN-литералы, эффективные
//! Auth-User/Auth-Pass override, fail-closed без Auth-Pass, а также
//! валидацию недоверенных значений. Тесты самодостаточны: собственные
//! mock auth_http/backend, не зависят от helpers `tests.rs`.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;

use super::*;
use tokio::net::TcpStream;

fn pass_sample() -> &'static str {
    "s3cret-mail"
}

fn m7_load(text: &str) -> Result<crate::config::Config, String> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    crate::config::load(&path).map_err(|err| err.to_string())
}

fn m7_ok(text: &str) -> crate::config::Config {
    m7_load(text).unwrap_or_else(|err| panic!("конфиг отвергнут: {err}"))
}

fn m7_err(text: &str) -> String {
    match m7_load(text) {
        Ok(_) => String::new(),
        Err(err) => err,
    }
}

fn m7_conf(protocol: &str, auth: SocketAddr, extra: &str) -> String {
    format!(
        "events {{ worker_connections 32; }}\nmail {{\nauth_http http://{auth}/auth;\nserver {{\nlisten 127.0.0.1:0;\nprotocol {protocol};\ntimeout 3s;\nproxy_timeout 3s;\nauth_http_timeout 3s;\n{extra}}}\n}}\n"
    )
}

struct Running7 {
    addr: SocketAddr,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl Running7 {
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

async fn m7_read_line<S>(io: &mut S) -> String
where
    S: AsyncRead + Unpin,
{
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    let end = std::time::Instant::now() + Duration::from_secs(3);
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

async fn m7_read_line_result<S>(io: &mut S) -> Option<String>
where
    S: AsyncRead + Unpin,
{
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match timeout(Duration::from_secs(3), io.read(&mut byte)).await {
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

async fn m7_ehlo<S>(io: &mut S, client: &str)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    io.write_all(format!("EHLO {client}\r\n").as_bytes())
        .await
        .unwrap();
    loop {
        let line = m7_read_line(io).await;
        if line.starts_with("250 ") || line.is_empty() {
            break;
        }
    }
}

async fn m7_helo<S>(io: &mut S, client: &str) -> String
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    io.write_all(format!("HELO {client}\r\n").as_bytes())
        .await
        .unwrap();
    m7_read_line(io).await
}

fn m7_b64(bytes: &[u8]) -> String {
    imap_b64_encode(bytes)
}

fn m7_header<'a>(text: &'a str, name: &str) -> Option<&'a str> {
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

#[derive(Clone)]
struct Seen7 {
    /// Запросы auth_http в порядке получения.
    requests: Arc<Mutex<Vec<String>>>,
    /// Всё, что backend получил после собственного приветствия.
    backend: Arc<Mutex<Vec<u8>>>,
    backend_hits: Arc<AtomicU32>,
}

struct Lab7 {
    auth_addr: SocketAddr,
    seen: Seen7,
    stop: CancellationToken,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Lab7 {
    /// `protocol` — "smtp" / "pop3" / "imap"; `auth_extra` — дополнительные
    /// заголовки ответа auth_http (каждый с CRLF), например
    /// `"Auth-User: backend-user\r\nAuth-Pass: backend-pass\r\n"`.
    async fn start(protocol: &'static str, auth_extra: &str) -> Self {
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let auth = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let auth_addr = auth.local_addr().unwrap();
        let seen = Seen7 {
            requests: Arc::new(Mutex::new(Vec::new())),
            backend: Arc::new(Mutex::new(Vec::new())),
            backend_hits: Arc::new(AtomicU32::new(0)),
        };
        let stop = CancellationToken::new();

        let seen_backend = seen.clone();
        let stop_backend = stop.clone();
        let backend_task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = stop_backend.cancelled() => break,
                    result = backend.accept() => result,
                };
                let Ok((mut socket, _)) = accepted else {
                    break;
                };
                seen_backend.backend_hits.fetch_add(1, Ordering::SeqCst);
                m7_backend_session(&mut socket, protocol, &seen_backend.backend).await;
            }
        });

        let body = format!(
            "HTTP/1.1 200 OK\r\nAuth-Status: OK\r\nAuth-Server: {}\r\nAuth-Port: {}\r\n{auth_extra}Connection: close\r\n\r\n",
            backend_addr.ip(),
            backend_addr.port()
        )
        .into_bytes();
        let seen_auth = seen.clone();
        let stop_auth = stop.clone();
        let auth_task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = stop_auth.cancelled() => break,
                    result = auth.accept() => result,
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
                    seen_auth
                        .requests
                        .lock()
                        .unwrap_or_else(|err| err.into_inner())
                        .push(text.to_string());
                }
                let _ = socket.write_all(&body).await;
            }
        });

        Self {
            auth_addr,
            seen,
            stop,
            tasks: vec![auth_task, backend_task],
        }
    }

    fn requests(&self) -> Vec<String> {
        self.seen
            .requests
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    fn backend(&self) -> String {
        String::from_utf8_lossy(
            &self
                .seen
                .backend
                .lock()
                .unwrap_or_else(|err| err.into_inner()),
        )
        .into_owned()
    }

    fn backend_hits(&self) -> u32 {
        self.seen.backend_hits.load(Ordering::SeqCst)
    }

    async fn stop(self) {
        self.stop.cancel();
        for task in self.tasks {
            let _ = task.await;
        }
    }
}

/// M7-совместимый mock backend: приветствие, затем nginx-style диалог.
/// SMTP: EHLO(250, многострочный) / XCLIENT(250) / replay EHLO|HELO(250) /
/// AUTH PLAIN(235) / MAIL(250) / RCPT(250 2.1.5 Ok) / PING → PONG.
/// POP3: +OK / USER +OK / PASS +OK. IMAP: * OK / + / + / <tag> OK.
async fn m7_backend_session(socket: &mut TcpStream, protocol: &str, seen: &Arc<Mutex<Vec<u8>>>) {
    match protocol {
        "smtp" => {
            let _ = socket.write_all(b"220 mock ESMTP\r\n").await;
            let mut first = true;
            loop {
                let Some(line) = m7_read_line_result(socket).await else {
                    break;
                };
                {
                    let mut guard = seen.lock().unwrap_or_else(|err| err.into_inner());
                    guard.extend_from_slice(line.as_bytes());
                    guard.extend_from_slice(b"\r\n");
                }
                let upper = line.to_ascii_uppercase();
                if upper.starts_with("PING") {
                    let _ = socket.write_all(b"PONG\r\n").await;
                } else if first {
                    first = false;
                    let _ = socket.write_all(b"250-mock\r\n250 PIPELINING\r\n").await;
                } else if upper.starts_with("XCLIENT")
                    || upper.starts_with("EHLO")
                    || upper.starts_with("HELO")
                {
                    let _ = socket.write_all(b"250 mock\r\n").await;
                } else if upper.starts_with("AUTH PLAIN") {
                    let _ = socket.write_all(b"235 2.0.0 OK\r\n").await;
                } else if upper.starts_with("MAIL ") {
                    let _ = socket.write_all(b"250 2.1.0 Ok\r\n").await;
                } else if upper.starts_with("RCPT ") {
                    let _ = socket.write_all(b"250 2.1.5 Ok\r\n").await;
                }
            }
        }
        "pop3" => {
            let _ = socket.write_all(b"+OK mock ready\r\n").await;
            let mut lines = 0u32;
            loop {
                let Some(line) = m7_read_line_result(socket).await else {
                    break;
                };
                {
                    let mut guard = seen.lock().unwrap_or_else(|err| err.into_inner());
                    guard.extend_from_slice(line.as_bytes());
                    guard.extend_from_slice(b"\r\n");
                }
                let upper = line.to_ascii_uppercase();
                if upper.starts_with("USER ") || upper.starts_with("PASS ") {
                    let _ = socket.write_all(b"+OK\r\n").await;
                    lines += 1;
                    if lines == 2 {
                        // Успешный POP3 reauth: дальше туннель.
                        let _ = socket.write_all(b"READY\r\n").await;
                    }
                } else if upper.starts_with("PING") {
                    let _ = socket.write_all(b"PONG\r\n").await;
                }
            }
        }
        _ => {
            let _ = socket.write_all(b"* OK mock IMAP4rev1 ready\r\n").await;
            let mut tag = String::from("a1");
            let mut stage = 0u32;
            loop {
                let Some(line) = m7_read_line_result(socket).await else {
                    break;
                };
                {
                    let mut guard = seen.lock().unwrap_or_else(|err| err.into_inner());
                    guard.extend_from_slice(line.as_bytes());
                    guard.extend_from_slice(b"\r\n");
                }
                if line.to_ascii_uppercase().starts_with("PING") {
                    let _ = socket.write_all(b"PONG\r\n").await;
                    continue;
                }
                match stage {
                    0 => {
                        tag = line.split(' ').next().unwrap_or("a1").to_string();
                        let _ = socket.write_all(b"+ \r\n").await;
                        stage = 1;
                    }
                    1 => {
                        let _ = socket.write_all(b"+ \r\n").await;
                        stage = 2;
                    }
                    2 => {
                        let _ = socket.write_all(format!("{tag} OK\r\n").as_bytes()).await;
                        let _ = socket.write_all(b"READY\r\n").await;
                        stage = 3;
                    }
                    _ => {}
                }
            }
        }
    }
}

async fn m7_connect(running: &Running7, protocol: &str) -> TcpStream {
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let greeting = m7_read_line(&mut client).await;
    match protocol {
        "smtp" => assert!(greeting.starts_with("220 "), "SMTP greeting: {greeting:?}"),
        "pop3" => assert!(greeting.starts_with("+OK"), "POP3 greeting: {greeting:?}"),
        _ => assert_eq!(greeting, "* OK nginr"),
    }
    client
}

// ---------------------------------------------------------------------------
// Конфиг.
// ---------------------------------------------------------------------------

#[test]
fn xclient_and_proxy_smtp_auth_config_defaults_inherit_override_and_validate() {
    let config = |top: &str, first: &str, second: &str| {
        format!(
            "events {{ worker_connections 8; }}\nmail {{\n{top}\n\
             server {{ listen 127.0.0.1:9; protocol smtp; auth_http http://127.0.0.1:9/a; {first} }}\n\
             server {{ listen 127.0.0.1:10; protocol imap; auth_http http://127.0.0.1:9/b; {second} }}\n}}\n"
        )
    };

    let default = m7_ok(&config("", "", ""));
    for door in &default.mail.doors {
        assert!(door.session.xclient, "xclient по умолчанию on");
        assert!(
            !door.session.proxy_smtp_auth,
            "proxy_smtp_auth по умолчанию off"
        );
    }

    let inherited = m7_ok(&config("xclient off;\nproxy_smtp_auth on;", "", ""));
    for door in &inherited.mail.doors {
        assert!(!door.session.xclient);
        assert!(door.session.proxy_smtp_auth);
    }

    let overridden = m7_ok(&config(
        "xclient off;\nproxy_smtp_auth on;",
        "xclient on;\nproxy_smtp_auth off;",
        "",
    ));
    assert!(overridden.mail.doors[0].session.xclient);
    assert!(!overridden.mail.doors[0].session.proxy_smtp_auth);
    assert!(!overridden.mail.doors[1].session.xclient);
    assert!(overridden.mail.doors[1].session.proxy_smtp_auth);

    for (top, server) in [
        ("xclient;", ""),
        ("xclient on off;", ""),
        ("xclient yes;", ""),
        ("xclient 1;", ""),
        ("proxy_smtp_auth;", ""),
        ("proxy_smtp_auth on off;", ""),
        ("proxy_smtp_auth default;", ""),
        ("", "xclient on off;"),
        ("", "proxy_smtp_auth 1;"),
    ] {
        let err = m7_err(&config(top, server, ""));
        assert!(
            !err.is_empty(),
            "accepted invalid directive: {top:?} {server:?}"
        );
        assert!(
            err.contains("xclient")
                || err.contains("proxy_smtp_auth")
                || err.contains("on|off")
                || err.contains("аргумент"),
            "unexpected error: {err}"
        );
    }
    for duplicate in [
        "xclient on; xclient off;",
        "proxy_smtp_auth on; proxy_smtp_auth off;",
    ] {
        let err = m7_err(&config("", duplicate, ""));
        assert!(!err.is_empty(), "accepted duplicate: {duplicate}");
        assert!(err.contains("повторяется"), "{duplicate} -> {err}");
    }

    // Директивы действуют только в mail/server.
    for text in [
        "events { worker_connections 8; } http { server { listen 127.0.0.1:9; xclient on; root t; } }",
        "events { worker_connections 8; } http { server { listen 127.0.0.1:9; proxy_smtp_auth on; root t; } }",
    ] {
        assert!(!m7_err(text).is_empty(), "accepted outside mail: {text}");
    }
}

// ---------------------------------------------------------------------------
// SMTP backend: greeting → EHLO → XCLIENT → replay → 235 клиенту.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn smtp_default_xclient_dialogue_and_client_235() {
    let lab = Lab7::start("smtp", "").await;
    let running = Running7::boot(&m7_conf("smtp", lab.auth_addr, "")).await;
    let mut client = m7_connect(&running, "smtp").await;
    m7_ehlo(&mut client, "client-host").await;
    let plain = [b"\0alice\0".as_slice(), pass_sample().as_bytes()].concat();
    client
        .write_all(format!("AUTH PLAIN {}\r\n", m7_b64(&plain)).as_bytes())
        .await
        .unwrap();
    assert_eq!(m7_read_line(&mut client).await, "235 2.0.0 OK");
    // Туннель: backend после диалога отвечает на PING.
    client.write_all(b"PING\r\n").await.unwrap();
    assert_eq!(m7_read_line(&mut client).await, "PONG");

    let backend = lab.backend();
    let expected = "EHLO nginr\r\nXCLIENT ADDR=127.0.0.1 LOGIN=alice NAME=[UNAVAILABLE]\r\nEHLO client-host\r\n";
    assert!(
        backend.starts_with(expected),
        "backend transcript: {backend:?}"
    );
    assert!(
        !backend.contains("AUTH PLAIN") && !backend.contains("AUTH LOGIN"),
        "клиентский AUTH не должен пересылаться в backend: {backend:?}"
    );
    let requests = lab.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(m7_header(&requests[0], "Auth-Method"), Some("plain"));
    assert_eq!(m7_header(&requests[0], "Auth-User"), Some("alice"));
    assert_eq!(m7_header(&requests[0], "Auth-Protocol"), Some("smtp"));

    drop(client);
    running.stop().await;
    lab.stop().await;
}

#[tokio::test]
async fn smtp_xclient_off_uses_only_polite_ehlo_with_server_name() {
    let lab = Lab7::start("smtp", "").await;
    let running = Running7::boot(&m7_conf(
        "smtp",
        lab.auth_addr,
        "xclient off;\nserver_name mail.example.test;\n",
    ))
    .await;
    let mut client = m7_connect(&running, "smtp").await;
    m7_ehlo(&mut client, "client-host").await;
    let plain = [b"\0alice\0".as_slice(), pass_sample().as_bytes()].concat();
    client
        .write_all(format!("AUTH PLAIN {}\r\n", m7_b64(&plain)).as_bytes())
        .await
        .unwrap();
    assert_eq!(m7_read_line(&mut client).await, "235 2.0.0 OK");
    client.write_all(b"PING\r\n").await.unwrap();
    assert_eq!(m7_read_line(&mut client).await, "PONG");

    let backend = lab.backend();
    assert!(
        backend.starts_with("EHLO mail.example.test\r\n"),
        "backend transcript: {backend:?}"
    );
    assert!(
        !backend.contains("XCLIENT"),
        "xclient off не должен слать XCLIENT: {backend:?}"
    );
    assert!(
        !backend.contains("client-host"),
        "без XCLIENT клиентский HELO/EHLO не переигрывается: {backend:?}"
    );

    drop(client);
    running.stop().await;
    lab.stop().await;
}

#[tokio::test]
async fn smtp_xclient_off_with_client_helo_sends_helo_to_backend() {
    let lab = Lab7::start("smtp", "").await;
    let running = Running7::boot(&m7_conf(
        "smtp",
        lab.auth_addr,
        "xclient off;\nserver_name mail.example.test;\n",
    ))
    .await;
    let mut client = m7_connect(&running, "smtp").await;
    assert_eq!(
        m7_helo(&mut client, "client-host").await,
        "250 mail.example.test"
    );
    let plain = [b"\0alice\0".as_slice(), pass_sample().as_bytes()].concat();
    client
        .write_all(format!("AUTH PLAIN {}\r\n", m7_b64(&plain)).as_bytes())
        .await
        .unwrap();
    assert_eq!(m7_read_line(&mut client).await, "235 2.0.0 OK");
    client.write_all(b"PING\r\n").await.unwrap();
    assert_eq!(m7_read_line(&mut client).await, "PONG");

    let backend = lab.backend();
    assert!(
        backend.starts_with("HELO mail.example.test\r\n"),
        "xclient off + клиентский HELO: первый backend-командой должен быть HELO: {backend:?}"
    );
    assert!(
        !backend.contains("EHLO"),
        "xclient off + HELO не должен слать EHLO в backend: {backend:?}"
    );
    assert!(
        !backend.contains("XCLIENT"),
        "xclient off не должен слать XCLIENT: {backend:?}"
    );
    assert!(
        !backend.contains("client-host"),
        "без XCLIENT клиентский HELO не переигрывается: {backend:?}"
    );

    drop(client);
    running.stop().await;
    lab.stop().await;
}

#[tokio::test]
async fn smtp_xclient_on_with_client_helo_sends_ehlo_then_replays_helo() {
    let lab = Lab7::start("smtp", "").await;
    let running = Running7::boot(&m7_conf("smtp", lab.auth_addr, "xclient on;\n")).await;
    let mut client = m7_connect(&running, "smtp").await;
    assert_eq!(m7_helo(&mut client, "client-host").await, "250 nginr");
    let plain = [b"\0alice\0".as_slice(), pass_sample().as_bytes()].concat();
    client
        .write_all(format!("AUTH PLAIN {}\r\n", m7_b64(&plain)).as_bytes())
        .await
        .unwrap();
    assert_eq!(m7_read_line(&mut client).await, "235 2.0.0 OK");
    client.write_all(b"PING\r\n").await.unwrap();
    assert_eq!(m7_read_line(&mut client).await, "PONG");

    let backend = lab.backend();
    let expected = "EHLO nginr\r\nXCLIENT ADDR=127.0.0.1 LOGIN=alice NAME=[UNAVAILABLE]\r\nHELO client-host\r\n";
    assert!(
        backend.starts_with(expected),
        "xclient on + клиентский HELO: первый backend EHLO, replay HELO: {backend:?}"
    );
    assert!(
        !backend.contains("EHLO client-host"),
        "replay HELO не должен превращаться в EHLO: {backend:?}"
    );

    drop(client);
    running.stop().await;
    lab.stop().await;
}

#[tokio::test]
async fn smtp_proxy_smtp_auth_sends_plain_and_omits_xclient_login() {
    let lab = Lab7::start("smtp", "").await;
    let running = Running7::boot(&m7_conf(
        "smtp",
        lab.auth_addr,
        "xclient on;\nproxy_smtp_auth on;\n",
    ))
    .await;
    let mut client = m7_connect(&running, "smtp").await;
    m7_ehlo(&mut client, "client-host").await;
    let plain = [b"\0alice\0".as_slice(), pass_sample().as_bytes()].concat();
    client
        .write_all(format!("AUTH PLAIN {}\r\n", m7_b64(&plain)).as_bytes())
        .await
        .unwrap();
    assert_eq!(m7_read_line(&mut client).await, "235 2.0.0 OK");
    client.write_all(b"PING\r\n").await.unwrap();
    assert_eq!(m7_read_line(&mut client).await, "PONG");

    let backend = lab.backend();
    let expected_prefix =
        "EHLO nginr\r\nXCLIENT ADDR=127.0.0.1 NAME=[UNAVAILABLE]\r\nEHLO client-host\r\nAUTH PLAIN ";
    assert!(
        backend.starts_with(expected_prefix),
        "backend transcript: {backend:?}"
    );
    let encoded = backend[expected_prefix.len()..]
        .split("\r\n")
        .next()
        .unwrap();
    let decoded = crate::access::base64_decode(encoded).expect("AUTH PLAIN base64");
    assert_eq!(
        decoded,
        [b"\0alice\0".as_slice(), pass_sample().as_bytes()].concat(),
        "AUTH PLAIN payload = NUL login NUL passwd"
    );
    assert!(
        !backend.contains("LOGIN="),
        "LOGIN= опущен при proxy_smtp_auth on: {backend:?}"
    );

    drop(client);
    running.stop().await;
    lab.stop().await;
}

#[tokio::test]
async fn smtp_proxy_smtp_auth_uses_override_credentials() {
    let lab = Lab7::start(
        "smtp",
        "Auth-User: backend-user\r\nAuth-Pass: backend-secret\r\n",
    )
    .await;
    let running = Running7::boot(&m7_conf("smtp", lab.auth_addr, "proxy_smtp_auth on;\n")).await;
    let mut client = m7_connect(&running, "smtp").await;
    m7_ehlo(&mut client, "client-host").await;
    let plain = [b"\0alice\0".as_slice(), pass_sample().as_bytes()].concat();
    client
        .write_all(format!("AUTH PLAIN {}\r\n", m7_b64(&plain)).as_bytes())
        .await
        .unwrap();
    assert_eq!(m7_read_line(&mut client).await, "235 2.0.0 OK");
    client.write_all(b"PING\r\n").await.unwrap();
    assert_eq!(m7_read_line(&mut client).await, "PONG");

    let backend = lab.backend();
    assert!(backend.contains("XCLIENT ADDR=127.0.0.1 NAME=[UNAVAILABLE]\r\n"));
    let prefix = "AUTH PLAIN ";
    let at = backend
        .find(prefix)
        .unwrap_or_else(|| panic!("нет AUTH PLAIN: {backend:?}"));
    let encoded = backend[at + prefix.len()..].split("\r\n").next().unwrap();
    assert_eq!(
        crate::access::base64_decode(encoded).unwrap(),
        b"\0backend-user\0backend-secret".to_vec(),
        "backend reauth идёт эффективными login/passwd из auth_http"
    );

    drop(client);
    running.stop().await;
    lab.stop().await;
}

#[tokio::test]
async fn smtp_proxy_smtp_auth_without_password_is_internal_error() {
    let lab = Lab7::start("smtp", "").await;
    let running = Running7::boot(&m7_conf(
        "smtp",
        lab.auth_addr,
        "proxy_smtp_auth on;\nsmtp_auth cram-md5;\n",
    ))
    .await;
    let mut client = m7_connect(&running, "smtp").await;
    m7_ehlo(&mut client, "client-host").await;
    client.write_all(b"AUTH CRAM-MD5\r\n").await.unwrap();
    let challenge = m7_read_line(&mut client).await;
    assert!(challenge.starts_with("334 "), "{challenge:?}");
    let response = m7_b64(format!("alice {}", "0".repeat(32)).as_bytes());
    client
        .write_all(format!("{response}\r\n").as_bytes())
        .await
        .unwrap();
    // auth_http OK без Auth-Pass: digest не может стать паролем.
    // SMTP как nginx: сначала connect, greeting, EHLO/XCLIENT; отказ
    // перед AUTH PLAIN, без отправки digest.
    assert_eq!(
        m7_read_line(&mut client).await,
        "451 4.3.2 Internal server error"
    );
    assert!(
        lab.backend_hits() >= 1,
        "SMTP без пароля сначала подключается к backend"
    );
    let backend = lab.backend();
    assert!(
        !backend.contains("AUTH PLAIN"),
        "без пароля AUTH PLAIN не отправляется: {backend:?}"
    );
    assert!(
        !backend.contains(&"0".repeat(32)),
        "digest не должен попасть в backend: {backend:?}"
    );

    drop(client);
    running.stop().await;
    lab.stop().await;
}

#[tokio::test]
async fn smtp_xclient_rejects_unsafe_login_from_auth_http() {
    let lab = Lab7::start("smtp", "Auth-User: bad login\r\n").await;
    let running = Running7::boot(&m7_conf("smtp", lab.auth_addr, "xclient on;\n")).await;
    let mut client = m7_connect(&running, "smtp").await;
    m7_ehlo(&mut client, "client-host").await;
    let plain = [b"\0alice\0".as_slice(), pass_sample().as_bytes()].concat();
    client
        .write_all(format!("AUTH PLAIN {}\r\n", m7_b64(&plain)).as_bytes())
        .await
        .unwrap();
    assert_eq!(
        m7_read_line(&mut client).await,
        "451 4.3.2 Internal server error"
    );
    let backend = lab.backend();
    assert!(
        !backend.contains("LOGIN=bad") && !backend.contains("bad login"),
        "небезопасный login не вставляется в XCLIENT: {backend:?}"
    );

    drop(client);
    running.stop().await;
    lab.stop().await;
}

#[tokio::test]
async fn smtp_backend_bad_greeting_is_internal_error_without_leaking_text() {
    // Backend отвечает на подключение 554 вместо 220.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = listener.local_addr().unwrap();
    let stop = CancellationToken::new();
    let stop_task = stop.clone();
    let task = tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                () = stop_task.cancelled() => break,
                result = listener.accept() => result,
            };
            let Ok((mut socket, _)) = accepted else {
                break;
            };
            let _ = socket
                .write_all(b"554 5.7.1 go away, secret-backend-text\r\n")
                .await;
            let mut sink = [0u8; 64];
            let _ = timeout(Duration::from_millis(500), socket.read(&mut sink)).await;
        }
    });
    let auth = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let auth_addr = auth.local_addr().unwrap();
    let stop_auth = stop.clone();
    let auth_task = tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                () = stop_auth.cancelled() => break,
                result = auth.accept() => result,
            };
            let Ok((mut socket, _)) = accepted else {
                break;
            };
            let mut buf = [0u8; 4096];
            let _ = timeout(Duration::from_secs(1), socket.read(&mut buf)).await;
            let body = format!(
                "HTTP/1.1 200 OK\r\nAuth-Status: OK\r\nAuth-Server: {}\r\nAuth-Port: {}\r\nConnection: close\r\n\r\n",
                backend_addr.ip(),
                backend_addr.port()
            );
            let _ = socket.write_all(body.as_bytes()).await;
        }
    });

    let running = Running7::boot(&m7_conf("smtp", auth_addr, "")).await;
    let mut client = m7_connect(&running, "smtp").await;
    m7_ehlo(&mut client, "client-host").await;
    let plain = [b"\0alice\0".as_slice(), pass_sample().as_bytes()].concat();
    client
        .write_all(format!("AUTH PLAIN {}\r\n", m7_b64(&plain)).as_bytes())
        .await
        .unwrap();
    let reply = m7_read_line(&mut client).await;
    assert_eq!(reply, "451 4.3.2 Internal server error");
    assert!(!reply.contains("secret-backend-text"));

    drop(client);
    running.stop().await;
    stop.cancel();
    let _ = task.await;
    let _ = auth_task.await;
}

// ---------------------------------------------------------------------------
// proxy_pass_error_message: backend error reply → клиенту при on; при off —
// прежний protocol internal error. Сырой ответ backend (4xx/5xx greeting,
// EHLO, XCLIENT, AUTH PLAIN, MAIL FROM, POP3 USER/PASS, IMAP LOGIN) уходит
// клиенту как есть, после чего соединение закрывается (nginx s->quit=1).
// ---------------------------------------------------------------------------

#[test]
fn proxy_pass_error_message_config_defaults_inherit_override_and_validate() {
    let config = |top: &str, first: &str, second: &str| {
        format!(
            "events {{ worker_connections 8; }}\nmail {{\n{top}\n\
             server {{ listen 127.0.0.1:9; protocol smtp; auth_http http://127.0.0.1:9/a; {first} }}\n\
             server {{ listen 127.0.0.1:10; protocol imap; auth_http http://127.0.0.1:9/b; {second} }}\n}}\n"
        )
    };
    let default = m7_ok(&config("", "", ""));
    for door in &default.mail.doors {
        assert!(
            !door.session.proxy_pass_error_message,
            "proxy_pass_error_message по умолчанию off"
        );
    }
    let inherited = m7_ok(&config("proxy_pass_error_message on;", "", ""));
    for door in &inherited.mail.doors {
        assert!(door.session.proxy_pass_error_message);
    }
    let overridden = m7_ok(&config(
        "proxy_pass_error_message on;",
        "proxy_pass_error_message off;",
        "",
    ));
    assert!(!overridden.mail.doors[0].session.proxy_pass_error_message);
    assert!(overridden.mail.doors[1].session.proxy_pass_error_message);
    let enabled = m7_ok(&config("", "proxy_pass_error_message on;", ""));
    assert!(enabled.mail.doors[0].session.proxy_pass_error_message);
    assert!(!enabled.mail.doors[1].session.proxy_pass_error_message);

    for directive in [
        "proxy_pass_error_message;",
        "proxy_pass_error_message on off;",
        "proxy_pass_error_message yes;",
        "proxy_pass_error_message 1;",
    ] {
        let err = m7_err(&config("", directive, ""));
        assert!(!err.is_empty(), "accepted invalid directive: {directive}");
        assert!(
            err.contains("proxy_pass_error_message")
                || err.contains("on или off")
                || err.contains("аргумент"),
            "{directive} -> {err}"
        );
    }
    let duplicate = "proxy_pass_error_message on; proxy_pass_error_message off;";
    let err = m7_err(&config("", duplicate, ""));
    assert!(!err.is_empty(), "accepted duplicate: {duplicate}");
    assert!(
        err.contains("proxy_pass_error_message") || err.contains("повторяется"),
        "{duplicate} -> {err}"
    );
    let top = m7_err(&config(duplicate, "", ""));
    assert!(!top.is_empty(), "accepted duplicate at mail level: {top}");
    // Только mail main/server.
    for text in [
        "events { worker_connections 8; } http { server { listen 127.0.0.1:9; proxy_pass_error_message on; root t; } }",
        "events { worker_connections 8; } stream { server { listen 127.0.0.1:9; proxy_pass_error_message on; } }",
    ] {
        assert!(!m7_err(text).is_empty(), "accepted outside mail: {text}");
    }
}

struct ErrorLab7 {
    auth_addr: SocketAddr,
    stop: CancellationToken,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl ErrorLab7 {
    /// auth_http отвечает OK, backend отвечает ошибкой по сценарию `script`.
    async fn start(script: &'static str) -> Self {
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let auth = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let auth_addr = auth.local_addr().unwrap();
        let stop = CancellationToken::new();
        let stop_backend = stop.clone();
        let backend_task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = stop_backend.cancelled() => break,
                    result = backend.accept() => result,
                };
                let Ok((mut socket, _)) = accepted else {
                    break;
                };
                error_backend_session(&mut socket, script).await;
            }
        });
        let body = format!(
            "HTTP/1.1 200 OK\r\nAuth-Status: OK\r\nAuth-Server: {}\r\nAuth-Port: {}\r\nConnection: close\r\n\r\n",
            backend_addr.ip(),
            backend_addr.port()
        )
        .into_bytes();
        let stop_auth = stop.clone();
        let auth_task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = stop_auth.cancelled() => break,
                    result = auth.accept() => result,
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
                let _ = socket.write_all(&body).await;
            }
        });
        Self {
            auth_addr,
            stop,
            tasks: vec![auth_task, backend_task],
        }
    }

    async fn stop(self) {
        self.stop.cancel();
        for task in self.tasks {
            let _ = task.await;
        }
    }
}

/// Backend-сценарии с ошибочным ответом. Каждый сценарий отвечает на реальную
/// последовательность команд nginr и затем отдаёт один error-ответ.
async fn error_backend_session(socket: &mut TcpStream, script: &str) {
    match script {
        "smtp_greeting" => {
            let _ = socket
                .write_all(b"421 4.7.0 backend greeting refused (smtp-greeting-text)\r\n")
                .await;
        }
        "smtp_ehlo" => {
            let _ = socket.write_all(b"220 backend ESMTP\r\n").await;
            if m7_read_line_result(socket).await.is_some() {
                let _ = socket
                    .write_all(b"501 5.5.1 backend ehlo rejected (smtp-ehlo-text)\r\n")
                    .await;
            }
        }
        "smtp_xclient" => {
            let _ = socket.write_all(b"220 backend ESMTP\r\n").await;
            if m7_read_line_result(socket).await.is_none() {
                return;
            }
            let _ = socket.write_all(b"250 backend\r\n").await;
            if m7_read_line_result(socket).await.is_some() {
                let _ = socket
                    .write_all(b"550 5.7.1 backend xclient denied (smtp-xclient-text)\r\n")
                    .await;
            }
        }
        "smtp_auth_plain" | "smtp_mail_from" => {
            let _ = socket.write_all(b"220 backend ESMTP\r\n").await;
            // EHLO server_name
            if m7_read_line_result(socket).await.is_none() {
                return;
            }
            let _ = socket.write_all(b"250 backend\r\n").await;
            // XCLIENT
            if m7_read_line_result(socket).await.is_none() {
                return;
            }
            let _ = socket.write_all(b"250 backend\r\n").await;
            // replay клиентского EHLO
            if m7_read_line_result(socket).await.is_none() {
                return;
            }
            let _ = socket.write_all(b"250 backend\r\n").await;
            // AUTH PLAIN или MAIL FROM
            if m7_read_line_result(socket).await.is_none() {
                return;
            }
            if script == "smtp_auth_plain" {
                let _ = socket
                    .write_all(b"535 5.7.8 backend auth failed (smtp-auth-text)\r\n")
                    .await;
            } else {
                let _ = socket
                    .write_all(b"550 5.7.1 backend sender rejected (smtp-mail-text)\r\n")
                    .await;
            }
        }
        "pop3_greeting" => {
            let _ = socket
                .write_all(b"-ERR backend greeting denied (pop3-greeting-text)\r\n")
                .await;
        }
        "pop3_user" => {
            let _ = socket.write_all(b"+OK backend\r\n").await;
            if m7_read_line_result(socket).await.is_some() {
                let _ = socket
                    .write_all(b"-ERR backend user rejected (pop3-user-text)\r\n")
                    .await;
            }
        }
        "pop3_pass" => {
            let _ = socket.write_all(b"+OK backend\r\n").await;
            if m7_read_line_result(socket).await.is_none() {
                return;
            }
            let _ = socket.write_all(b"+OK\r\n").await;
            if m7_read_line_result(socket).await.is_some() {
                let _ = socket
                    .write_all(b"-ERR backend auth failed (pop3-pass-text)\r\n")
                    .await;
            }
        }
        "imap_greeting" => {
            let _ = socket
                .write_all(b"* BYE backend imap greeting refused (imap-greeting-text)\r\n")
                .await;
        }
        "imap_login" => {
            let _ = socket.write_all(b"* OK backend IMAP ready\r\n").await;
            let Some(line) = m7_read_line_result(socket).await else {
                return;
            };
            let tag = line.split(' ').next().unwrap_or("a1").to_string();
            let _ = socket
                .write_all(
                    format!("{tag} NO backend login rejected (imap-login-text)\r\n").as_bytes(),
                )
                .await;
        }
        "imap_pass" => {
            let _ = socket.write_all(b"* OK backend IMAP ready\r\n").await;
            let Some(line) = m7_read_line_result(socket).await else {
                return;
            };
            let tag = line.split(' ').next().unwrap_or("a1").to_string();
            let _ = socket.write_all(b"+ \r\n").await;
            if m7_read_line_result(socket).await.is_none() {
                return;
            }
            let _ = socket.write_all(b"+ \r\n").await;
            if m7_read_line_result(socket).await.is_none() {
                return;
            }
            let _ = socket
                .write_all(format!("{tag} NO backend auth failed (imap-pass-text)\r\n").as_bytes())
                .await;
        }
        _ => return,
    }
    error_backend_drain(socket).await;
}

/// Даём nginr дочитать ошибку/закрыть соединение; backend больше ничего не шлёт.
async fn error_backend_drain(socket: &mut TcpStream) {
    let mut sink = [0u8; 256];
    let _ = timeout(Duration::from_millis(300), socket.read(&mut sink)).await;
}

async fn m7_smtp_auth_result(addr: SocketAddr, mode: &str) -> String {
    let mut client = TcpStream::connect(addr).await.unwrap();
    assert_eq!(m7_read_line(&mut client).await, "220 nginr");
    m7_ehlo(&mut client, "client").await;
    match mode {
        "MAIL" => {
            client
                .write_all(b"MAIL FROM:<alice@example.test>\r\n")
                .await
                .unwrap();
            assert_eq!(m7_read_line(&mut client).await, "250 2.0.0 OK");
            client
                .write_all(b"RCPT TO:<bob@example.test>\r\n")
                .await
                .unwrap();
        }
        _ => {
            let plain = [b"\0alice\0".as_slice(), pass_sample().as_bytes()].concat();
            client
                .write_all(format!("AUTH PLAIN {}\r\n", m7_b64(&plain)).as_bytes())
                .await
                .unwrap();
        }
    }
    m7_read_line(&mut client).await
}

async fn m7_pop3_login_result(addr: SocketAddr) -> String {
    let mut client = TcpStream::connect(addr).await.unwrap();
    assert_eq!(m7_read_line(&mut client).await, "+OK nginr");
    client.write_all(b"USER alice\r\n").await.unwrap();
    assert_eq!(m7_read_line(&mut client).await, "+OK");
    client
        .write_all(format!("PASS {}\r\n", pass_sample()).as_bytes())
        .await
        .unwrap();
    m7_read_line(&mut client).await
}

async fn m7_imap_login_result(addr: SocketAddr) -> String {
    let mut client = TcpStream::connect(addr).await.unwrap();
    assert_eq!(m7_read_line(&mut client).await, "* OK nginr");
    client
        .write_all(format!("a1 LOGIN alice {}\r\n", pass_sample()).as_bytes())
        .await
        .unwrap();
    m7_read_line(&mut client).await
}

#[tokio::test]
async fn smtp_proxy_pass_error_message_on_relays_backend_reply_off_keeps_internal() {
    for (script, extra, mode, expected) in [
        (
            "smtp_greeting",
            "",
            "AUTH",
            "421 4.7.0 backend greeting refused (smtp-greeting-text)",
        ),
        (
            "smtp_ehlo",
            "",
            "AUTH",
            "501 5.5.1 backend ehlo rejected (smtp-ehlo-text)",
        ),
        (
            "smtp_xclient",
            "",
            "AUTH",
            "550 5.7.1 backend xclient denied (smtp-xclient-text)",
        ),
        (
            "smtp_auth_plain",
            "proxy_smtp_auth on;\n",
            "AUTH",
            "535 5.7.8 backend auth failed (smtp-auth-text)",
        ),
        (
            "smtp_mail_from",
            "smtp_auth none;\n",
            "MAIL",
            "550 5.7.1 backend sender rejected (smtp-mail-text)",
        ),
    ] {
        let lab = ErrorLab7::start(script).await;
        let on_extra = format!("proxy_pass_error_message on;\n{extra}");
        let on = Running7::boot(&m7_conf("smtp", lab.auth_addr, &on_extra)).await;
        assert_eq!(
            m7_smtp_auth_result(on.addr, mode).await,
            expected,
            "{script}: on должен передать сырой ответ backend"
        );
        on.stop().await;

        let off = Running7::boot(&m7_conf("smtp", lab.auth_addr, extra)).await;
        assert_eq!(
            m7_smtp_auth_result(off.addr, mode).await,
            "451 4.3.2 Internal server error",
            "{script}: off сохраняет protocol internal error"
        );
        off.stop().await;
        lab.stop().await;
    }
}

#[tokio::test]
async fn pop3_proxy_pass_error_message_on_relays_backend_reply_off_keeps_internal() {
    for (script, expected) in [
        (
            "pop3_greeting",
            "-ERR backend greeting denied (pop3-greeting-text)",
        ),
        ("pop3_user", "-ERR backend user rejected (pop3-user-text)"),
        ("pop3_pass", "-ERR backend auth failed (pop3-pass-text)"),
    ] {
        let lab = ErrorLab7::start(script).await;
        let on = Running7::boot(&m7_conf(
            "pop3",
            lab.auth_addr,
            "proxy_pass_error_message on;\n",
        ))
        .await;
        assert_eq!(
            m7_pop3_login_result(on.addr).await,
            expected,
            "{script}: on должен передать сырой ответ backend"
        );
        on.stop().await;

        let off = Running7::boot(&m7_conf("pop3", lab.auth_addr, "")).await;
        assert_eq!(
            m7_pop3_login_result(off.addr).await,
            "-ERR internal server error",
            "{script}: off сохраняет protocol internal error"
        );
        off.stop().await;
        lab.stop().await;
    }
}

#[tokio::test]
async fn imap_proxy_pass_error_message_on_relays_backend_reply_off_keeps_internal() {
    for (script, expected) in [
        (
            "imap_greeting",
            "* BYE backend imap greeting refused (imap-greeting-text)",
        ),
        (
            "imap_login",
            "a1 NO backend login rejected (imap-login-text)",
        ),
        ("imap_pass", "a1 NO backend auth failed (imap-pass-text)"),
    ] {
        let lab = ErrorLab7::start(script).await;
        let on = Running7::boot(&m7_conf(
            "imap",
            lab.auth_addr,
            "proxy_pass_error_message on;\n",
        ))
        .await;
        assert_eq!(
            m7_imap_login_result(on.addr).await,
            expected,
            "{script}: on должен передать сырой ответ backend"
        );
        on.stop().await;

        let off = Running7::boot(&m7_conf("imap", lab.auth_addr, "")).await;
        assert_eq!(
            m7_imap_login_result(off.addr).await,
            "* BAD internal server error",
            "{script}: off сохраняет protocol internal error"
        );
        off.stop().await;
        lab.stop().await;
    }
}

// ---------------------------------------------------------------------------
// SMTP none: MAIL FROM/RCPT TO без AUTH, Auth-SMTP-*.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn smtp_none_mail_rcpt_authorizes_with_auth_smtp_headers() {
    let lab = Lab7::start("smtp", "").await;
    let running = Running7::boot(&m7_conf("smtp", lab.auth_addr, "smtp_auth none;\n")).await;
    let mut client = m7_connect(&running, "smtp").await;
    m7_ehlo(&mut client, "client-host").await;
    client
        .write_all(b"MAIL FROM:<alice@example.test> SIZE=100\r\n")
        .await
        .unwrap();
    assert_eq!(m7_read_line(&mut client).await, "250 2.0.0 OK");
    // Повторный MAIL FROM — bad sequence.
    client
        .write_all(b"MAIL FROM:<other@example.test>\r\n")
        .await
        .unwrap();
    assert_eq!(
        m7_read_line(&mut client).await,
        "503 5.5.1 Bad sequence of commands"
    );
    client
        .write_all(b"RCPT TO:<bob@example.test>\r\n")
        .await
        .unwrap();
    // Ответ backend на RCPT TO (любой) пересылается клиенту.
    assert_eq!(m7_read_line(&mut client).await, "250 2.1.5 Ok");
    client.write_all(b"PING\r\n").await.unwrap();
    assert_eq!(m7_read_line(&mut client).await, "PONG");

    let requests = lab.requests();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(m7_header(request, "Auth-Method"), Some("none"));
    assert_eq!(m7_header(request, "Auth-User"), Some(""));
    assert_eq!(m7_header(request, "Auth-Pass"), Some(""));
    assert_eq!(m7_header(request, "Auth-Protocol"), Some("smtp"));
    assert_eq!(m7_header(request, "Auth-SMTP-Helo"), Some("client-host"));
    assert_eq!(
        m7_header(request, "Auth-SMTP-From"),
        Some("MAIL FROM:<alice@example.test> SIZE=100")
    );
    assert_eq!(
        m7_header(request, "Auth-SMTP-To"),
        Some("RCPT TO:<bob@example.test>")
    );

    let backend = lab.backend();
    let expected = "EHLO nginr\r\nXCLIENT ADDR=127.0.0.1 NAME=[UNAVAILABLE]\r\nEHLO client-host\r\nMAIL FROM:<alice@example.test> SIZE=100\r\nRCPT TO:<bob@example.test>\r\nPING\r\n";
    assert_eq!(backend, expected);
    assert!(
        !backend.contains("LOGIN="),
        "none: LOGIN опущен: {backend:?}"
    );
    assert!(!backend.contains("AUTH PLAIN"));

    drop(client);
    running.stop().await;
    lab.stop().await;
}

#[tokio::test]
async fn smtp_mail_without_none_is_authentication_required() {
    let lab = Lab7::start("smtp", "").await;
    let running = Running7::boot(&m7_conf("smtp", lab.auth_addr, "")).await;
    let mut client = m7_connect(&running, "smtp").await;
    m7_ehlo(&mut client, "client-host").await;
    client
        .write_all(b"MAIL FROM:<alice@example.test>\r\n")
        .await
        .unwrap();
    assert_eq!(
        m7_read_line(&mut client).await,
        "530 5.7.1 Authentication required"
    );
    client
        .write_all(b"RCPT TO:<bob@example.test>\r\n")
        .await
        .unwrap();
    assert_eq!(
        m7_read_line(&mut client).await,
        "503 5.5.1 Bad sequence of commands"
    );
    assert_eq!(lab.backend_hits(), 0);
    assert!(lab.requests().is_empty(), "auth_http не должен вызываться");

    drop(client);
    running.stop().await;
    lab.stop().await;
}

#[tokio::test]
async fn smtp_none_rejects_control_characters_in_mail_from() {
    let lab = Lab7::start("smtp", "").await;
    let running = Running7::boot(&m7_conf("smtp", lab.auth_addr, "smtp_auth none;\n")).await;
    let mut client = m7_connect(&running, "smtp").await;
    m7_ehlo(&mut client, "client-host").await;
    client
        .write_all(b"MAIL FROM:<alice@example.test>\x00SIZE=1\r\n")
        .await
        .unwrap();
    assert_eq!(
        m7_read_line(&mut client).await,
        "501 5.5.4 Invalid argument"
    );
    // Заголовок Auth-SMTP-From не должен появиться с управляющими символами:
    // сервер отклонил строку до auth_http.
    assert!(lab.requests().is_empty());
    assert_eq!(lab.backend_hits(), 0);

    drop(client);
    running.stop().await;
    lab.stop().await;
}

// ---------------------------------------------------------------------------
// POP3 / IMAP backend reauth.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pop3_backend_reauth_uses_effective_override_credentials() {
    let lab = Lab7::start(
        "pop3",
        "Auth-User: backend-user\r\nAuth-Pass: backend-secret\r\n",
    )
    .await;
    let running = Running7::boot(&m7_conf("pop3", lab.auth_addr, "")).await;
    let mut client = m7_connect(&running, "pop3").await;
    client.write_all(b"USER alice\r\n").await.unwrap();
    assert_eq!(m7_read_line(&mut client).await, "+OK");
    client
        .write_all(format!("PASS {}\r\n", pass_sample()).as_bytes())
        .await
        .unwrap();
    assert_eq!(m7_read_line(&mut client).await, "+OK");
    assert_eq!(m7_read_line(&mut client).await, "READY");
    client.write_all(b"PING\r\n").await.unwrap();
    assert_eq!(m7_read_line(&mut client).await, "PONG");

    assert_eq!(
        lab.backend(),
        "USER backend-user\r\nPASS backend-secret\r\nPING\r\n",
        "POP3 reauth идёт эффективными creds"
    );
    let request = &lab.requests()[0];
    assert_eq!(m7_header(request, "Auth-User"), Some("alice"));
    assert_eq!(m7_header(request, "Auth-Pass"), Some(pass_sample()));

    drop(client);
    running.stop().await;
    lab.stop().await;
}

#[tokio::test]
async fn pop3_cram_without_auth_pass_is_internal_error_not_digest_password() {
    let lab = Lab7::start("pop3", "").await;
    let running = Running7::boot(&m7_conf("pop3", lab.auth_addr, "pop3_auth cram-md5;\n")).await;
    let mut client = m7_connect(&running, "pop3").await;
    let digest = "0123456789abcdef0123456789abcdef";
    client.write_all(b"AUTH CRAM-MD5\r\n").await.unwrap();
    let challenge = m7_read_line(&mut client).await;
    assert!(challenge.starts_with("+ "), "{challenge:?}");
    client
        .write_all(format!("{}\r\n", m7_b64(format!("alice {digest}").as_bytes())).as_bytes())
        .await
        .unwrap();
    assert_eq!(
        m7_read_line(&mut client).await,
        "-ERR internal server error"
    );
    assert_eq!(lab.backend_hits(), 0, "digest не отправляется как пароль");
    assert!(lab.requests().len() == 1);

    drop(client);
    running.stop().await;
    lab.stop().await;
}

#[tokio::test]
async fn imap_backend_reauth_literals_and_tag_with_override() {
    let lab = Lab7::start(
        "imap",
        "Auth-User: backend-user\r\nAuth-Pass: backend-secret\r\n",
    )
    .await;
    let running = Running7::boot(&m7_conf("imap", lab.auth_addr, "")).await;
    let mut client = m7_connect(&running, "imap").await;
    client
        .write_all(format!("b7 LOGIN alice {}\r\n", pass_sample()).as_bytes())
        .await
        .unwrap();
    assert_eq!(m7_read_line(&mut client).await, "b7 OK");
    assert_eq!(m7_read_line(&mut client).await, "READY");
    client.write_all(b"PING\r\n").await.unwrap();
    assert_eq!(m7_read_line(&mut client).await, "PONG");

    let expected = format!(
        "b7 LOGIN {{{}}}\r\nbackend-user {{{}}}\r\nbackend-secret\r\nPING\r\n",
        "backend-user".len(),
        "backend-secret".len()
    );
    assert_eq!(
        lab.backend(),
        expected,
        "IMAP reauth: литералы с тегом клиента"
    );
    drop(client);

    // AUTHENTICATE PLAIN с тем же override: тег ответа — тег клиента.
    let mut second = m7_connect(&running, "imap").await;
    let initial = m7_b64(b"\0alice\0s3cret-mail");
    second
        .write_all(format!("A9 AUTHENTICATE PLAIN {initial}\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(m7_read_line(&mut second).await, "A9 OK");
    assert_eq!(m7_read_line(&mut second).await, "READY");
    let backend = lab.backend();
    assert!(
        backend.contains("A9 LOGIN {12}\r\nbackend-user {14}\r\nbackend-secret\r\n"),
        "AUTHENTICATE PLAIN reauth с тегом A9: {backend:?}"
    );

    drop(second);
    running.stop().await;
    lab.stop().await;
}

#[tokio::test]
async fn imap_cram_without_auth_pass_is_internal_error() {
    let lab = Lab7::start("imap", "").await;
    let running = Running7::boot(&m7_conf("imap", lab.auth_addr, "imap_auth cram-md5;\n")).await;
    let mut client = m7_connect(&running, "imap").await;
    client
        .write_all(b"c1 AUTHENTICATE CRAM-MD5\r\n")
        .await
        .unwrap();
    let challenge = m7_read_line(&mut client).await;
    assert!(challenge.starts_with("+ "), "{challenge:?}");
    let response = m7_b64(format!("alice {}", "a".repeat(32)).as_bytes());
    client
        .write_all(format!("{response}\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(
        m7_read_line(&mut client).await,
        "* BAD internal server error"
    );
    assert_eq!(lab.backend_hits(), 0);
    assert_eq!(lab.requests().len(), 1);

    drop(client);
    running.stop().await;
    lab.stop().await;
}

#[tokio::test]
async fn backend_command_uses_server_greeting_line_protocol() {
    // POP3 greeting не +OK → внутренняя ошибка без передачи чужого текста.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = listener.local_addr().unwrap();
    let stop = CancellationToken::new();
    let stop_task = stop.clone();
    let task = tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                () = stop_task.cancelled() => break,
                result = listener.accept() => result,
            };
            let Ok((mut socket, _)) = accepted else {
                break;
            };
            let _ = socket.write_all(b"-ERR backend-secret-text\r\n").await;
            let mut sink = [0u8; 64];
            let _ = timeout(Duration::from_millis(500), socket.read(&mut sink)).await;
        }
    });
    let auth = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let auth_addr = auth.local_addr().unwrap();
    let stop_auth = stop.clone();
    let auth_task = tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                () = stop_auth.cancelled() => break,
                result = auth.accept() => result,
            };
            let Ok((mut socket, _)) = accepted else {
                break;
            };
            let mut buf = [0u8; 4096];
            let _ = timeout(Duration::from_secs(1), socket.read(&mut buf)).await;
            let body = format!(
                "HTTP/1.1 200 OK\r\nAuth-Status: OK\r\nAuth-Server: {}\r\nAuth-Port: {}\r\nConnection: close\r\n\r\n",
                backend_addr.ip(),
                backend_addr.port()
            );
            let _ = socket.write_all(body.as_bytes()).await;
        }
    });

    let running = Running7::boot(&m7_conf("pop3", auth_addr, "")).await;
    let mut client = m7_connect(&running, "pop3").await;
    client.write_all(b"USER alice\r\n").await.unwrap();
    assert_eq!(m7_read_line(&mut client).await, "+OK");
    client
        .write_all(format!("PASS {}\r\n", pass_sample()).as_bytes())
        .await
        .unwrap();
    let reply = m7_read_line(&mut client).await;
    assert_eq!(reply, "-ERR internal server error");
    assert!(!reply.contains("backend-secret-text"));

    drop(client);
    running.stop().await;
    stop.cancel();
    let _ = task.await;
    let _ = auth_task.await;
}

#[tokio::test]
async fn smtp_backend_timeouts_are_bounded() {
    // Backend принимает TCP, но не шлёт приветствие: nginr обязан
    // завершить backend-этап по command/proxy timeout и ответить 451.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = listener.local_addr().unwrap();
    let stop = CancellationToken::new();
    let stop_task = stop.clone();
    let task = tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                () = stop_task.cancelled() => break,
                result = listener.accept() => result,
            };
            let Ok((socket, _)) = accepted else {
                break;
            };
            // Держим сокет открытым, ничего не отправляя.
            tokio::select! {
                () = stop_task.cancelled() => { drop(socket); break; }
                _ = tokio::time::sleep(Duration::from_secs(5)) => { drop(socket); }
            }
        }
    });
    let auth = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let auth_addr = auth.local_addr().unwrap();
    let stop_auth = stop.clone();
    let auth_task = tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                () = stop_auth.cancelled() => break,
                result = auth.accept() => result,
            };
            let Ok((mut socket, _)) = accepted else {
                break;
            };
            let mut buf = [0u8; 4096];
            let _ = timeout(Duration::from_secs(1), socket.read(&mut buf)).await;
            let body = format!(
                "HTTP/1.1 200 OK\r\nAuth-Status: OK\r\nAuth-Server: {}\r\nAuth-Port: {}\r\nConnection: close\r\n\r\n",
                backend_addr.ip(),
                backend_addr.port()
            );
            let _ = socket.write_all(body.as_bytes()).await;
        }
    });
    let text = m7_conf("smtp", auth_addr, "").replace(
        "timeout 3s;\nproxy_timeout 3s;",
        "timeout 1s;\nproxy_timeout 1s;",
    );
    let running = Running7::boot(&text).await;
    let mut client = m7_connect(&running, "smtp").await;
    m7_ehlo(&mut client, "client-host").await;
    let plain = [b"\0alice\0".as_slice(), pass_sample().as_bytes()].concat();
    client
        .write_all(format!("AUTH PLAIN {}\r\n", m7_b64(&plain)).as_bytes())
        .await
        .unwrap();
    let reply = timeout(Duration::from_secs(3), m7_read_line_result(&mut client))
        .await
        .expect("backend greeting timeout не сработал");
    assert_eq!(reply.as_deref(), Some("451 4.3.2 Internal server error"));

    drop(client);
    running.stop().await;
    stop.cancel();
    let _ = task.await;
    let _ = auth_task.await;
}
