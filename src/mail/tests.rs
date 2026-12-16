use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32};
use std::sync::Mutex;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::version::{TLS12, TLS13};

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
    assert!(ssl.contains("не поддерживается"), "{ssl}");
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
        client_auth: false,
        server_name: None,
        capabilities: Vec::new(),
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
        implicit_tls: false,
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
            "unix: ещё не принимается",
        ),
        (
            "listen 127.0.0.1:9 ssl proxy_protocol;",
            "proxy_protocol не принимается",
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
        assert!(err.contains("не поддерживается"), "{directive} -> {err}");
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
        last, "250 AUTH LOGIN PLAIN",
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
    assert_eq!(read_line(&mut tls).await, "READY");
    assert!(lab.seen.reached.load(Ordering::SeqCst), "AUTH не дошёл");
    assert_auth(&lab.seen, "login", "smtp");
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
        assert!(!err.contains("ещё не принимается"), "{err}");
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
            "250-AUTH LOGIN PLAIN",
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
            "250 AUTH LOGIN PLAIN",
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
        vec!["250-mail.example.test", "250-DSN", "250 AUTH LOGIN PLAIN",],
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
        vec!["250-nginr", "250 AUTH LOGIN PLAIN"]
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
        vec!["250-nginr", "250-PIPELINING", "250 AUTH LOGIN PLAIN"],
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
        vec!["+OK Capability list follows", "TOP", "USER", "UIDL", "."]
    );
    client.write_all(b"CAPA extra\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "-ERR");
    client.write_all(b"USER alice\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "+OK");
    client.write_all(b"CAPA\r\n").await.unwrap();
    assert_eq!(
        read_dot_reply(&mut client).await,
        vec!["+OK Capability list follows", "TOP", "USER", "UIDL", "."]
    );
    let pass = pass_sample();
    client
        .write_all(format!("PASS {pass}\r\n").as_bytes())
        .await
        .unwrap();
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
        vec!["+OK Capability list follows", "LAST", "EXPIRE NEVER", "."],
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
            "STLS",
            "."
        ]
    );
    client.write_all(b"USER alice\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "+OK");
    client.write_all(b"CAPA\r\n").await.unwrap();
    assert_eq!(
        read_dot_reply(&mut client).await,
        vec!["+OK Capability list follows", "TOP", "USER", "UIDL", "."],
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
        vec!["+OK Capability list follows", "TOP", "USER", "UIDL", "."],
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
        vec!["+OK Capability list follows", "TOP", "UIDL", "STLS", "."],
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
        vec!["+OK Capability list follows", "TOP", "USER", "UIDL", "."],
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
        vec!["+OK Capability list follows", "LAST", "EXPIRE NEVER", "."],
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
        "* CAPABILITY IMAP4 IMAP4rev1 UIDPLUS"
    );
    assert_eq!(read_line(&mut client).await, "a1 OK");
    client.write_all(b"a2 capability\r\n").await.unwrap();
    assert_eq!(
        read_line(&mut client).await,
        "* CAPABILITY IMAP4 IMAP4rev1 UIDPLUS"
    );
    assert_eq!(read_line(&mut client).await, "a2 OK");
    client.write_all(b"a3 CAPABILITY extra\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "a3 BAD");
    let pass = pass_sample();
    client
        .write_all(format!("a4 LOGIN alice {pass}\r\n").as_bytes())
        .await
        .unwrap();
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
        "* CAPABILITY IDLE LITERAL+ QUOTA"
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
        "* CAPABILITY IDLE QUOTA STARTTLS"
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
    assert_eq!(read_line(&mut tls_stream).await, "* CAPABILITY IDLE QUOTA");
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
        "* CAPABILITY IDLE QUOTA STARTTLS LOGINDISABLED"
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
        "* CAPABILITY IDLE QUOTA",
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
        "* CAPABILITY IDLE QUOTA",
        "implicit TLS не рекламирует STARTTLS"
    );
    assert_eq!(read_line(&mut tls).await, "c1 OK");
    tls.write_all(b"c2 LOGOUT\r\n").await.unwrap();
    assert_eq!(read_line(&mut tls).await, "c2 OK");
    server.running.stop().await;
    lab.shutdown().await;
}
