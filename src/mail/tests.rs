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
#[tokio::test]
async fn trace_mail_session_children_are_safe() {
    let lab = Lab::open("OK").await;
    let session = Arc::new(Session {
        protocol: Protocol::Imap,
        auth_addr: lab.auth_addr,
        auth_host: "auth.local".into(),
        auth_path: "/auth".into(),
        auth_timeout: Duration::from_secs(2),
        command_timeout: Duration::from_secs(2),
        proxy_timeout: Duration::from_millis(500),
        max_errors: 3,
        starttls: StartTls::Off,
        tls: None,
        server_name: None,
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
        assert_eq!(read_line(&mut socket).await, "READY");
    });
    let (socket, peer) = listener.accept().await.unwrap();
    let incoming = Incoming {
        socket,
        peer,
        session,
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
