use std::convert::Infallible;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;

use hyper::body::Incoming;
use hyper::server::conn::http1 as server_http;
use hyper::service::service_fn;
use hyper::{Response, StatusCode};
use ring::rand::SecureRandom;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::CertificateDer;
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

use super::*;

#[test]
fn renews_inside_thirty_days() {
    let now = 1_700_000_000;
    assert!(due(now + 29 * 24 * 60 * 60, now));
    assert!(!due(now + 31 * 24 * 60 * 60, now));
}

#[test]
fn foreign_token_is_not_the_key() {
    let board = ChallengeBoard::new();
    board.insert("real-token", "real-token.thumb".into());
    assert!(challenge(&board, &Method::GET, "/.well-known/acme-challenge/other").is_none());
    assert_eq!(
        challenge(
            &board,
            &Method::GET,
            "/.well-known/acme-challenge/real-token"
        )
        .as_deref(),
        Some("real-token.thumb")
    );
    board.remove("real-token");
    assert!(challenge(
        &board,
        &Method::GET,
        "/.well-known/acme-challenge/real-token"
    )
    .is_none());
}

#[tokio::test]
async fn missing_terms_and_dns_challenge_do_not_start() {
    let terms = sample_config("http://127.0.0.1:9/directory", "state", false, "http-01");
    let err = load_text(&terms).unwrap_err().to_string();
    assert!(err.contains("accept_terms_of_service"), "{err}");
    let dns = sample_config("http://127.0.0.1:9/directory", "state", true, "dns");
    load_text(&dns).unwrap();
    let dns01 = sample_config("http://127.0.0.1:9/directory", "state", true, "dns-01");
    load_text(&dns01).unwrap();
    let tls_alpn = sample_config("http://127.0.0.1:9/directory", "state", true, "tls-alpn-01");
    load_text(&tls_alpn).unwrap();
    let tls_alpn_short = sample_config("http://127.0.0.1:9/directory", "state", true, "tls-alpn");
    load_text(&tls_alpn_short).unwrap();
    let http = sample_config("http://example.test/directory", "state", true, "http-01");
    let err = load_text(&http).unwrap_err().to_string();
    assert!(err.contains("https"), "{err}");
}

#[test]
fn tls_alpn_challenge_is_accepted() {
    let tls_alpn = sample_config("http://127.0.0.1:9/directory", "state", true, "tls-alpn-01");
    load_text(&tls_alpn).unwrap();
    let tls_alpn_short = sample_config("http://127.0.0.1:9/directory", "state", true, "tls-alpn");
    load_text(&tls_alpn_short).unwrap();
    let dns = sample_config("http://127.0.0.1:9/directory", "state", true, "dns");
    load_text(&dns).unwrap();
    let only_ssl = "events { worker_connections 64; }
http {
acme_issuer test {
    uri https://ca.example/directory;
    state_path state;
    accept_terms_of_service;
    challenge tls-alpn-01;
}
server {
    listen 127.0.0.1:9 ssl;
    server_name localhost;
    acme_certificate test;
    root public;
    index index.html;
}
}
";
    load_text(only_ssl).unwrap();
}

#[tokio::test]
async fn issues_and_reuses_the_account() {
    let ca = FakeCa::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let running = boot_server(&ca, dir.path()).await;
    ca.set_plain(running.addrs[0].port());
    let (body, _) = wait_https(&ca, running.addrs[1]).await;
    assert_eq!(body, "файл\n");
    assert_eq!(ca.accounts(), 1);
    let foreign = plain_get(
        running.addrs[0],
        "/.well-known/acme-challenge/not-a-real-token",
    )
    .await;
    assert_eq!(foreign.0, 404);
    assert_eq!(foreign.1, "не найдено\n");
    let page = plain_get(running.addrs[0], "/").await;
    assert_eq!(page.1, "файл\n");
    running.stop().await;
    let running = boot_server(&ca, dir.path()).await;
    ca.set_plain(running.addrs[0].port());
    let (body, _) = wait_https(&ca, running.addrs[1]).await;
    assert_eq!(body, "файл\n");
    assert_eq!(ca.accounts(), 1);
    running.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn private_keys_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let ca = FakeCa::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let running = boot_server(&ca, dir.path()).await;
    ca.set_plain(running.addrs[0].port());
    let (body, _) = wait_https(&ca, running.addrs[1]).await;
    assert_eq!(body, "файл\n");
    running.stop().await;

    for path in [
        dir.path().join("state/account.pem"),
        dir.path().join("state/localhost/key.pem"),
    ] {
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{}", path.display());
    }
}

#[tokio::test]
async fn replaces_a_certificate_inside_thirty_days() {
    let ca = FakeCa::start(true).await;
    let dir = tempfile::tempdir().unwrap();
    let running = boot_server(&ca, dir.path()).await;
    ca.set_plain(running.addrs[0].port());
    let now = unix_now();
    let (body, not_after) = wait_long(&ca, running.addrs[1], now).await;
    assert_eq!(body, "файл\n");
    assert!(not_after > now + 40 * 24 * 60 * 60, "{not_after}");
    assert_eq!(ca.accounts(), 1);
    assert_eq!(ca.orders(), 2);
    running.stop().await;
}

#[tokio::test]
async fn issues_with_tls_alpn_without_plain_listen() {
    let ca = FakeCa::start_tls_alpn().await;
    let dir = tempfile::tempdir().unwrap();
    let running = boot_tls_alpn_server(&ca, dir.path()).await;
    ca.set_tls(running.addrs[0]);
    let (body, _) = wait_https(&ca, running.addrs[0]).await;
    assert_eq!(body, "файл\n");
    assert_eq!(ca.accounts(), 1);
    running.stop().await;
}

#[tokio::test]
async fn issues_with_dns_01_without_plain_listen() {
    let ca = FakeCa::start_dns_01().await;
    let dir = tempfile::tempdir().unwrap();
    let dns_port = free_udp_port().await;
    ca.set_dns(dns_port);
    let running = boot_dns_server(&ca, dir.path(), dns_port).await;
    let (body, _) = wait_https(&ca, running.addrs[0]).await;
    assert_eq!(body, "файл\n");
    assert_eq!(ca.accounts(), 1);
    running.stop().await;
}

#[test]
fn dns_01_accepts_wildcard_and_http_01_rejects_it() {
    let dns = "events { worker_connections 64; }
http {
acme_issuer test {
    uri http://127.0.0.1:9/directory;
    state_path state;
    accept_terms_of_service;
    challenge dns-01;
}
acme_dns_port 127.0.0.1:5353;
acme_dns_ttl 1;
server {
    listen 127.0.0.1:9 ssl;
    server_name localhost;
    acme_certificate test *.example.com;
    root public;
    index index.html;
}
}
";
    load_text(dns).unwrap();
    let http = dns.replace("challenge dns-01;", "challenge http-01;");
    let err = load_text(&http).unwrap_err().to_string();
    assert!(err.contains("имя"), "{err}");
}

#[test]
fn dns_txt_matches_acme_key_authorization() {
    let key_auth = "token.thumbprint";
    let digest = ring::digest::digest(&ring::digest::SHA256, key_auth.as_bytes());
    assert_eq!(
        txt_value(key_auth),
        crate::extra::base64url(digest.as_ref())
    );
    assert_eq!(
        challenge_name("*.Example.COM"),
        "_acme-challenge.example.com"
    );
    let board = ChallengeBoard::new();
    board.dns_insert("_acme-challenge.example.com", "one".into());
    board.dns_insert("_acme-challenge.example.com", "two".into());
    board.dns_remove("_acme-challenge.example.com", "one");
    assert_eq!(
        board.dns_get("_acme-challenge.example.com"),
        vec!["two".to_string()]
    );
}

#[test]
fn acme_dns_port_and_ttl_reject_bad_values() {
    let text = "events { worker_connections 64; }
http {
acme_dns_port 0;
acme_issuer test {
    uri http://127.0.0.1:9/directory;
    state_path state;
    accept_terms_of_service;
    challenge dns-01;
}
server {
    listen 127.0.0.1:9 ssl;
    server_name localhost;
    acme_certificate test;
    root public;
    index index.html;
}
}
";
    let err = load_text(text).unwrap_err().to_string();
    assert!(err.contains("acme_dns_port"), "{err}");
    let ttl = text.replace("acme_dns_port 0;", "acme_dns_ttl 2147483648;");
    let err = load_text(&ttl).unwrap_err().to_string();
    assert!(err.contains("acme_dns_ttl"), "{err}");
}

#[test]
fn tls_alpn_certificate_carries_critical_identifier() {
    let key_auth = "token.thumbprint";
    let certified = challenge_certificate("localhost", key_auth).unwrap();
    let der = certified.cert.first().unwrap().as_ref();
    assert_challenge_certificate(der, "localhost", key_auth);
}

fn sample_config(uri: &str, state: &str, terms: bool, challenge: &str) -> String {
    let terms = if terms {
        "accept_terms_of_service;"
    } else {
        ""
    };
    format!(
        "events {{ worker_connections 64; }}
http {{
acme_issuer test {{
    uri {uri};
    state_path {state};
    {terms}
    challenge {challenge};
}}
server {{
    listen 127.0.0.1:9 ssl;
    server_name localhost;
    acme_certificate test;
    root public;
    index index.html;
}}
server {{
    listen 127.0.0.1:80;
    server_name localhost;
    root public;
    index index.html;
}}
}}
"
    )
}

fn load_text(text: &str) -> Result<crate::config::Config, crate::config::ConfigError> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    crate::config::load(&path)
}

struct Running {
    addrs: Vec<SocketAddr>,
    slots: Arc<CertSlots>,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl Running {
    async fn stop(self) {
        self.shutdown.cancel();
        self.task.await.unwrap();
    }
}

async fn free_udp_port() -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.local_addr().unwrap().port()
}

async fn boot_dns_server(ca: &FakeCa, dir: &Path, dns_port: u16) -> Running {
    let public = dir.join("public");
    std::fs::create_dir_all(&public).unwrap();
    std::fs::write(public.join("index.html"), "файл\n").unwrap();
    let state = dir.join("state");
    let text = format!(
        "events {{ worker_connections 64; }}
http {{
acme_issuer test {{
    uri {};
    state_path \"{}\";
    accept_terms_of_service;
    challenge dns-01;
}}
acme_dns_port 127.0.0.1:{dns_port};
server {{
    listen 127.0.0.1:0 ssl;
    server_name localhost;
    acme_certificate test;
    root \"{}\";
    index index.html;
}}
}}
",
        ca.directory,
        conf_path(&state),
        conf_path(&public),
    );
    let path = dir.join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = crate::config::load(&path).unwrap();
    let slots = Arc::clone(&config.tls.as_ref().unwrap().slots);
    let server = crate::server::Server::bind(config).await.unwrap();
    let addrs = server.local_addrs();
    let shutdown = CancellationToken::new();
    let token = shutdown.clone();
    let task = tokio::spawn(async move {
        server.serve(token).await.unwrap();
    });
    Running {
        addrs,
        slots,
        shutdown,
        task,
    }
}

async fn boot_tls_alpn_server(ca: &FakeCa, dir: &Path) -> Running {
    let public = dir.join("public");
    std::fs::create_dir_all(&public).unwrap();
    std::fs::write(public.join("index.html"), "файл\n").unwrap();
    let state = dir.join("state");
    let text = format!(
        "events {{ worker_connections 64; }}
http {{
acme_issuer test {{
    uri {};
    state_path \"{}\";
    accept_terms_of_service;
    challenge tls-alpn-01;
}}
server {{
    listen 127.0.0.1:0 ssl;
    server_name localhost;
    acme_certificate test;
    root \"{}\";
    index index.html;
}}
}}
",
        ca.directory,
        conf_path(&state),
        conf_path(&public),
    );
    let path = dir.join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = crate::config::load(&path).unwrap();
    let slots = Arc::clone(&config.tls.as_ref().unwrap().slots);
    let server = crate::server::Server::bind(config).await.unwrap();
    let addrs = server.local_addrs();
    let shutdown = CancellationToken::new();
    let token = shutdown.clone();
    let task = tokio::spawn(async move {
        server.serve(token).await.unwrap();
    });
    Running {
        addrs,
        slots,
        shutdown,
        task,
    }
}

async fn boot_server(ca: &FakeCa, dir: &Path) -> Running {
    boot_server_ssl(ca, dir, "").await
}

async fn boot_server_ssl(ca: &FakeCa, dir: &Path, ssl_extra: &str) -> Running {
    let public = dir.join("public");
    std::fs::create_dir_all(&public).unwrap();
    std::fs::write(public.join("index.html"), "файл\n").unwrap();
    let state = dir.join("state");
    let text = format!(
        "events {{ worker_connections 64; }}
http {{
acme_issuer test {{
    uri {};
    state_path \"{}\";
    accept_terms_of_service;
    challenge http-01;
}}
server {{
    listen 127.0.0.1:0;
    server_name localhost;
    root \"{}\";
    index index.html;
}}
server {{
    listen 127.0.0.2:0 ssl default_server;
    server_name localhost;
    acme_certificate test;
    {ssl_extra}
    root \"{}\";
    index index.html;
}}
}}
",
        ca.directory,
        conf_path(&state),
        conf_path(&public),
        conf_path(&public),
    );
    let path = dir.join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = crate::config::load(&path).unwrap();
    let slots = tls_slots(&config);
    let server = crate::server::Server::bind(config).await.unwrap();
    let addrs = server.local_addrs();
    let shutdown = CancellationToken::new();
    let token = shutdown.clone();
    let task = tokio::spawn(async move {
        server.serve(token).await.unwrap();
    });
    Running {
        addrs,
        slots,
        shutdown,
        task,
    }
}

fn tls_slots(config: &crate::config::Config) -> Arc<CertSlots> {
    if let Some(tls) = &config.tls {
        return Arc::clone(&tls.slots);
    }
    let tls = config
        .others
        .iter()
        .find_map(|endpoint| endpoint.tls.as_ref())
        .expect("нет TLS");
    Arc::clone(&tls.slots)
}

fn conf_path(path: &Path) -> String {
    path.display().to_string().replace('\\', "/")
}

async fn wait_https(ca: &FakeCa, addr: SocketAddr) -> (String, i64) {
    let deadline = std::time::Instant::now() + Duration::from_secs(8);
    let mut last = String::from("нет сертификата");
    while std::time::Instant::now() < deadline {
        match https_get(&ca.ca_der, addr).await {
            Ok(value) => return value,
            Err(err) => last = err,
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{last}");
}

async fn wait_long(ca: &FakeCa, addr: SocketAddr, now: i64) -> (String, i64) {
    let deadline = std::time::Instant::now() + Duration::from_secs(8);
    let mut last = String::from("сертификат не сменился");
    while std::time::Instant::now() < deadline {
        match https_get(&ca.ca_der, addr).await {
            Ok((body, not_after)) if not_after > now + 40 * 24 * 60 * 60 => {
                return (body, not_after)
            }
            Ok((_, not_after)) => last = format!("короткий {not_after}"),
            Err(err) => last = err,
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{last}; заказы {}", ca.orders());
}

async fn https_get(ca_der: &[u8], addr: SocketAddr) -> Result<(String, i64), String> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_der.to_vec()))
        .map_err(|_| "корень".to_string())?;
    let versions: &[&SupportedProtocolVersion] =
        &[&rustls::version::TLS12, &rustls::version::TLS13];
    let config = ClientConfig::builder_with_provider(tls::ring_provider())
        .with_protocol_versions(versions)
        .map_err(|_| "tls".to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let tcp = TcpStream::connect(addr)
        .await
        .map_err(|err| err.to_string())?;
    let name = ServerName::try_from("localhost").map_err(|_| "имя".to_string())?;
    let stream = connector
        .connect(name, tcp)
        .await
        .map_err(|err| err.to_string())?;
    let der = stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .ok_or("нет сертификата")?
        .as_ref()
        .to_vec();
    let not_after = not_after_unix(&der)?;
    let io = TokioIo::new(stream);
    let (mut sender, connection) = http1::Builder::new()
        .handshake(io)
        .await
        .map_err(|err| err.to_string())?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = Request::builder()
        .uri("/")
        .header(header::HOST, "localhost")
        .body(Full::new(Bytes::new()))
        .map_err(|err| err.to_string())?;
    let response = sender
        .send_request(request)
        .await
        .map_err(|err| err.to_string())?;
    let bytes = response
        .into_body()
        .collect()
        .await
        .map_err(|err| err.to_string())?
        .to_bytes();
    let body = String::from_utf8(bytes.to_vec()).map_err(|_| "тело".to_string())?;
    Ok((body, not_after))
}

async fn plain_get(addr: SocketAddr, path: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf);
    let status = text
        .split_whitespace()
        .nth(1)
        .unwrap_or("0")
        .parse()
        .unwrap_or(0);
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

struct FakeCa {
    directory: String,
    ca_der: Vec<u8>,
    plain: Arc<AtomicU16>,
    tls: Arc<Mutex<Option<SocketAddr>>>,
    dns: Arc<AtomicU16>,
    accounts: Arc<AtomicU32>,
    orders: Arc<AtomicU32>,
    task: tokio::task::JoinHandle<()>,
}

impl FakeCa {
    async fn start(short_first: bool) -> Self {
        Self::start_with(short_first, false, false, None).await
    }

    async fn start_tls_alpn() -> Self {
        Self::start_with(false, true, false, None).await
    }

    async fn start_dns_01() -> Self {
        Self::start_with(false, false, true, None).await
    }

    async fn start_with_ocsp(ocsp_url: String) -> Self {
        Self::start_with(false, false, false, Some(ocsp_url)).await
    }

    async fn start_with(
        short_first: bool,
        tls_alpn: bool,
        dns01: bool,
        ocsp_url: Option<String>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let directory = format!("http://127.0.0.1:{port}/directory");
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = rcgen::CertificateParams::new(vec!["Test CA".to_string()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        ca_params.distinguished_name = rcgen::DistinguishedName::new();
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Test CA");
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_der = ca_cert.der().as_ref().to_vec();
        let plain = Arc::new(AtomicU16::new(0));
        let tls = Arc::new(Mutex::new(None));
        let dns = Arc::new(AtomicU16::new(0));
        let accounts = Arc::new(AtomicU32::new(0));
        let orders = Arc::new(AtomicU32::new(0));
        let state = Arc::new(CaState {
            base: format!("http://127.0.0.1:{port}"),
            short_first,
            tls_alpn,
            dns01,
            ocsp_url,
            ca_params,
            ca_key,
            ca_pem: ca_cert.pem(),
            nonce: Mutex::new(String::new()),
            accounts: Mutex::new(HashMap::new()),
            orders: Mutex::new(HashMap::new()),
            account_count: Arc::clone(&accounts),
            order_count: Arc::clone(&orders),
            plain: Arc::clone(&plain),
            tls: Arc::clone(&tls),
            dns: Arc::clone(&dns),
        });
        let task = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    let io = TokioIo::new(socket);
                    let service = service_fn(move |request| {
                        let state = Arc::clone(&state);
                        async move { Ok::<_, Infallible>(handle_ca(request, state).await) }
                    });
                    let _ = server_http::Builder::new()
                        .serve_connection(io, service)
                        .await;
                });
            }
        });
        Self {
            directory,
            ca_der,
            plain,
            tls,
            dns,
            accounts,
            orders,
            task,
        }
    }

    fn set_plain(&self, port: u16) {
        self.plain.store(port, Ordering::Relaxed);
    }

    fn set_tls(&self, addr: SocketAddr) {
        *self.tls.lock().unwrap_or_else(|err| err.into_inner()) = Some(addr);
    }

    fn set_dns(&self, port: u16) {
        self.dns.store(port, Ordering::Relaxed);
    }

    fn accounts(&self) -> u32 {
        self.accounts.load(Ordering::Relaxed)
    }

    fn orders(&self) -> u32 {
        self.orders.load(Ordering::Relaxed)
    }
}

impl Drop for FakeCa {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct CaState {
    base: String,
    short_first: bool,
    tls_alpn: bool,
    dns01: bool,
    ocsp_url: Option<String>,
    ca_params: rcgen::CertificateParams,
    ca_key: rcgen::KeyPair,
    ca_pem: String,
    nonce: Mutex<String>,
    accounts: Mutex<HashMap<String, CaAccount>>,
    orders: Mutex<HashMap<String, CaOrder>>,
    account_count: Arc<AtomicU32>,
    order_count: Arc<AtomicU32>,
    plain: Arc<AtomicU16>,
    tls: Arc<Mutex<Option<SocketAddr>>>,
    dns: Arc<AtomicU16>,
}

struct CaAccount {
    url: String,
    x: String,
    y: String,
}

struct CaOrder {
    token: String,
    thumb: String,
    names: Vec<String>,
    status: String,
    cert_pem: Option<String>,
}

async fn handle_ca(request: Request<Incoming>, state: Arc<CaState>) -> Response<Full<Bytes>> {
    let path = request.uri().path().to_string();
    let method = request.method().clone();
    let body = request
        .into_body()
        .collect()
        .await
        .map(|collected| collected.to_bytes().to_vec())
        .unwrap_or_default();
    let nonce = next_nonce(&state);
    if path == "/directory" && method == Method::GET {
        let value = json!({
            "newNonce": format!("{}/new-nonce", state.base),
            "newAccount": format!("{}/new-account", state.base),
            "newOrder": format!("{}/new-order", state.base),
        });
        return ca_json(&state, StatusCode::OK, None, value.to_string());
    }
    if path == "/new-nonce" {
        return ca_json(&state, StatusCode::NO_CONTENT, None, String::new());
    }
    let opened = match open_jws(&body) {
        Ok(opened) => opened,
        Err(_) => return ca_problem(&state, "urn:ietf:params:acme:error:malformed"),
    };
    if opened.protected.get("nonce").and_then(Value::as_str) != Some(nonce.as_str())
        && !nonce.is_empty()
    {
        return ca_problem(&state, "urn:ietf:params:acme:error:badNonce");
    }
    let protected_url = opened
        .protected
        .get("url")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !protected_url.ends_with(&path) {
        return ca_problem(&state, "urn:ietf:params:acme:error:malformed");
    }
    let (x, y) = if let Some(jwk) = opened.protected.get("jwk") {
        let x = jwk
            .get("x")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let y = jwk
            .get("y")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        (x, y)
    } else if let Some(kid) = opened.protected.get("kid").and_then(Value::as_str) {
        let accounts = state.accounts.lock().unwrap_or_else(|err| err.into_inner());
        let Some(account) = accounts.values().find(|account| account.url == kid) else {
            return ca_problem(&state, "urn:ietf:params:acme:error:accountDoesNotExist");
        };
        (account.x.clone(), account.y.clone())
    } else {
        return ca_problem(&state, "urn:ietf:params:acme:error:malformed");
    };
    if verify_es256(&x, &y, &opened).is_err() {
        return ca_problem(&state, "urn:ietf:params:acme:error:malformed");
    }
    if path == "/new-account" && method == Method::POST {
        return new_account(&state, &x, &y);
    }
    if path == "/new-order" && method == Method::POST {
        return new_order(&state, &opened.payload, &x, &y);
    }
    if let Some(id) = path.strip_prefix("/authz/") {
        if method != Method::POST {
            return ca_problem(&state, "urn:ietf:params:acme:error:malformed");
        }
        return authz_json(&state, id);
    }
    if let Some(id) = path.strip_prefix("/chall/") {
        if method != Method::POST {
            return ca_problem(&state, "urn:ietf:params:acme:error:malformed");
        }
        return accept_challenge(&state, id).await;
    }
    if let Some(id) = path.strip_prefix("/order/") {
        if method != Method::POST {
            return ca_problem(&state, "urn:ietf:params:acme:error:malformed");
        }
        return order_json(&state, id);
    }
    if let Some(id) = path.strip_prefix("/finalize/") {
        if method != Method::POST {
            return ca_problem(&state, "urn:ietf:params:acme:error:malformed");
        }
        return finalize_order(&state, id, &opened.payload);
    }
    if let Some(id) = path.strip_prefix("/cert/") {
        let orders = state.orders.lock().unwrap_or_else(|err| err.into_inner());
        let Some(order) = orders.get(id) else {
            return ca_problem(&state, "urn:ietf:params:acme:error:malformed");
        };
        let Some(pem) = order.cert_pem.clone() else {
            return ca_problem(&state, "urn:ietf:params:acme:error:orderNotReady");
        };
        return ca_text(
            &state,
            StatusCode::OK,
            "application/pem-certificate-chain",
            pem,
        );
    }
    ca_problem(&state, "urn:ietf:params:acme:error:malformed")
}

fn new_account(state: &CaState, x: &str, y: &str) -> Response<Full<Bytes>> {
    let thumb = jwk_thumbprint(x, y);
    let mut accounts = state.accounts.lock().unwrap_or_else(|err| err.into_inner());
    if let Some(account) = accounts.get(&thumb) {
        return ca_json(
            state,
            StatusCode::OK,
            Some(account.url.clone()),
            r#"{"status":"valid"}"#.into(),
        );
    }
    let id = state.account_count.fetch_add(1, Ordering::Relaxed) + 1;
    let url = format!("{}/acct/{id}", state.base);
    accounts.insert(
        thumb,
        CaAccount {
            url: url.clone(),
            x: x.to_string(),
            y: y.to_string(),
        },
    );
    ca_json(
        state,
        StatusCode::CREATED,
        Some(url),
        r#"{"status":"valid"}"#.into(),
    )
}

fn new_order(state: &CaState, payload: &[u8], x: &str, y: &str) -> Response<Full<Bytes>> {
    let thumb = jwk_thumbprint(x, y);
    let accounts = state.accounts.lock().unwrap_or_else(|err| err.into_inner());
    if !accounts.contains_key(&thumb) {
        return ca_problem(state, "urn:ietf:params:acme:error:accountDoesNotExist");
    }
    drop(accounts);
    let value: Value = serde_json::from_slice(payload).unwrap_or(Value::Null);
    let names: Vec<String> = value
        .get("identifiers")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    item.get("value")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .collect()
        })
        .unwrap_or_default();
    let id = state.order_count.fetch_add(1, Ordering::Relaxed) + 1;
    let id = id.to_string();
    let token = random_b64(16);
    state
        .orders
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .insert(
            id.clone(),
            CaOrder {
                token,
                thumb,
                names,
                status: "pending".into(),
                cert_pem: None,
            },
        );
    let body = json!({
        "status": "pending",
        "authorizations": [format!("{}/authz/{id}", state.base)],
        "finalize": format!("{}/finalize/{id}", state.base),
        "url": format!("{}/order/{id}", state.base),
    });
    ca_json(
        state,
        StatusCode::CREATED,
        Some(format!("{}/order/{id}", state.base)),
        body.to_string(),
    )
}

fn authz_json(state: &CaState, id: &str) -> Response<Full<Bytes>> {
    let orders = state.orders.lock().unwrap_or_else(|err| err.into_inner());
    let Some(order) = orders.get(id) else {
        return ca_problem(state, "urn:ietf:params:acme:error:malformed");
    };
    let name = order.names.first().cloned().unwrap_or_default();
    let status = if order.status == "pending" {
        "pending"
    } else {
        "valid"
    };
    let challenge_type = if state.dns01 {
        "dns-01"
    } else if state.tls_alpn {
        "tls-alpn-01"
    } else {
        "http-01"
    };
    let body = json!({
        "status": status,
        "identifier": {"type": "dns", "value": name},
        "challenges": [{
            "type": challenge_type,
            "url": format!("{}/chall/{id}", state.base),
            "token": order.token,
            "status": status,
        }],
    });
    ca_json(state, StatusCode::OK, None, body.to_string())
}

async fn accept_challenge(state: &Arc<CaState>, id: &str) -> Response<Full<Bytes>> {
    let (token, thumb, name) = {
        let orders = state.orders.lock().unwrap_or_else(|err| err.into_inner());
        let Some(order) = orders.get(id) else {
            return ca_problem(state, "urn:ietf:params:acme:error:malformed");
        };
        (
            order.token.clone(),
            order.thumb.clone(),
            order
                .names
                .first()
                .cloned()
                .unwrap_or_else(|| "localhost".into()),
        )
    };
    let expected = format!("{token}.{thumb}");
    let mut seen = false;
    for _ in 0..30 {
        if state.dns01 {
            let port = state.dns.load(Ordering::Relaxed);
            if port != 0 && fetch_dns_txt(port, &name, &expected).await.is_ok() {
                seen = true;
                break;
            }
        } else if state.tls_alpn {
            let addr = *state.tls.lock().unwrap_or_else(|err| err.into_inner());
            if let Some(addr) = addr {
                if fetch_tls_alpn(addr, &name, &expected).await.is_ok() {
                    seen = true;
                    break;
                }
            }
        } else {
            let port = state.plain.load(Ordering::Relaxed);
            if port != 0 {
                if let Ok(body) = fetch_challenge(port, &token, &name).await {
                    if body == expected {
                        seen = true;
                        break;
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !seen {
        return ca_problem(state, "urn:ietf:params:acme:error:unauthorized");
    }
    if let Some(order) = state
        .orders
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .get_mut(id)
    {
        order.status = "ready".into();
    }
    authz_json(state, id)
}

async fn fetch_dns_txt(port: u16, name: &str, key_auth: &str) -> Result<(), ()> {
    let socket = UdpSocket::bind("127.0.0.1:0").await.map_err(|_| ())?;
    let qname = challenge_name(name);
    let mut query = vec![
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for label in qname.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&16u16.to_be_bytes());
    query.extend_from_slice(&1u16.to_be_bytes());
    socket
        .send_to(&query, SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .map_err(|_| ())?;
    let mut buf = [0u8; 512];
    let (len, _) = tokio::time::timeout(Duration::from_millis(200), socket.recv_from(&mut buf))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
    let reply = &buf[..len];
    if reply.len() < 12 || reply[0] != 0x12 || reply[1] != 0x34 {
        return Err(());
    }
    let ancount = u16::from_be_bytes([reply[6], reply[7]]);
    if ancount == 0 {
        return Err(());
    }
    let expected = txt_value(key_auth);
    if reply
        .windows(expected.len())
        .any(|window| window == expected.as_bytes())
    {
        Ok(())
    } else {
        Err(())
    }
}

async fn fetch_tls_alpn(addr: SocketAddr, name: &str, key_auth: &str) -> Result<(), ()> {
    let versions: &[&SupportedProtocolVersion] =
        &[&rustls::version::TLS12, &rustls::version::TLS13];
    let mut config = ClientConfig::builder_with_provider(tls::ring_provider())
        .with_protocol_versions(versions)
        .map_err(|_| ())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"acme-tls/1".to_vec()];
    let connector = TlsConnector::from(Arc::new(config));
    let tcp = TcpStream::connect(addr).await.map_err(|_| ())?;
    let server_name = ServerName::try_from(name.to_string()).map_err(|_| ())?;
    let stream = connector.connect(server_name, tcp).await.map_err(|_| ())?;
    if stream.get_ref().1.alpn_protocol() != Some(b"acme-tls/1") {
        return Err(());
    }
    let der = stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .ok_or(())?
        .as_ref()
        .to_vec();
    challenge_certificate_ok(&der, name, key_auth)
}

fn challenge_certificate_ok(der: &[u8], name: &str, key_auth: &str) -> Result<(), ()> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).map_err(|_| ())?;
    let san = cert.subject_alternative_name().map_err(|_| ())?.ok_or(())?;
    let dns: Vec<String> = san
        .value
        .general_names
        .iter()
        .filter_map(|item| match item {
            x509_parser::extensions::GeneralName::DNSName(value) => Some((*value).to_string()),
            _ => None,
        })
        .collect();
    if dns != [name.to_string()] {
        return Err(());
    }
    let oid =
        x509_parser::oid_registry::Oid::from(&[1, 3, 6, 1, 5, 5, 7, 1, 31]).map_err(|_| ())?;
    let extension = cert
        .extensions()
        .iter()
        .find(|item| item.oid == oid)
        .ok_or(())?;
    if !extension.critical {
        return Err(());
    }
    let digest = ring::digest::digest(&ring::digest::SHA256, key_auth.as_bytes());
    let mut expected = vec![0x04, 0x20];
    expected.extend_from_slice(digest.as_ref());
    if extension.value != expected.as_slice() {
        return Err(());
    }
    Ok(())
}

fn assert_challenge_certificate(der: &[u8], name: &str, key_auth: &str) {
    challenge_certificate_ok(der, name, key_auth).expect("challenge certificate");
}

#[derive(Debug)]
struct AcceptAny;

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        tls::ring_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

async fn fetch_challenge(port: u16, token: &str, host: &str) -> Result<String, ()> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|_| ())?;
    let request = format!(
        "GET /.well-known/acme-challenge/{token} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.map_err(|_| ())?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.map_err(|_| ())?;
    let text = String::from_utf8_lossy(&buf).to_string();
    if !text.starts_with("HTTP/1.1 200") && !text.starts_with("HTTP/1.0 200") {
        return Err(());
    }
    Ok(text
        .split("\r\n\r\n")
        .nth(1)
        .unwrap_or("")
        .trim()
        .to_string())
}

fn order_json(state: &CaState, id: &str) -> Response<Full<Bytes>> {
    let orders = state.orders.lock().unwrap_or_else(|err| err.into_inner());
    let Some(order) = orders.get(id) else {
        return ca_problem(state, "urn:ietf:params:acme:error:malformed");
    };
    let mut body = json!({
        "status": order.status,
        "url": format!("{}/order/{id}", state.base),
        "finalize": format!("{}/finalize/{id}", state.base),
    });
    if order.cert_pem.is_some() {
        body["certificate"] = json!(format!("{}/cert/{id}", state.base));
        body["status"] = json!("valid");
    }
    ca_json(state, StatusCode::OK, None, body.to_string())
}

fn finalize_order(state: &CaState, id: &str, payload: &[u8]) -> Response<Full<Bytes>> {
    let value: Value = serde_json::from_slice(payload).unwrap_or(Value::Null);
    let csr_b64 = value.get("csr").and_then(Value::as_str).unwrap_or("");
    let csr_der = b64url_decode(csr_b64).unwrap_or_default();
    let csr = rustls::pki_types::CertificateSigningRequestDer::from(csr_der);
    let mut parsed = match rcgen::CertificateSigningRequestParams::from_der(&csr) {
        Ok(parsed) => parsed,
        Err(_) => return ca_problem(state, "urn:ietf:params:acme:error:badCSR"),
    };
    let now = unix_now();
    let issued = state.order_count.load(Ordering::Relaxed);
    let short = state.short_first && issued <= 1;
    let when = if short {
        now + 10 * 24 * 60 * 60
    } else {
        now + 90 * 24 * 60 * 60
    };
    parsed.params.not_before = time::OffsetDateTime::from_unix_timestamp(now - 3600).unwrap();
    parsed.params.not_after = time::OffsetDateTime::from_unix_timestamp(when).unwrap();
    if let Some(url) = &state.ocsp_url {
        parsed
            .params
            .custom_extensions
            .push(aia_ocsp_extension(url));
    }
    let issuer = rcgen::Issuer::from_params(&state.ca_params, &state.ca_key);
    let cert = match parsed.signed_by(&issuer) {
        Ok(cert) => cert,
        Err(_) => return ca_problem(state, "urn:ietf:params:acme:error:badCSR"),
    };
    let pem = format!("{}{}", cert.pem(), state.ca_pem);
    if let Some(order) = state
        .orders
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .get_mut(id)
    {
        order.status = "valid".into();
        order.cert_pem = Some(pem);
    }
    order_json(state, id)
}

struct Opened {
    protected: Value,
    protected_b64: String,
    payload_b64: String,
    payload: Vec<u8>,
    signature: Vec<u8>,
}

fn open_jws(body: &[u8]) -> Result<Opened, ()> {
    let value: Value = serde_json::from_slice(body).map_err(|_| ())?;
    let protected_b64 = value
        .get("protected")
        .and_then(Value::as_str)
        .ok_or(())?
        .to_string();
    let payload_b64 = value
        .get("payload")
        .and_then(Value::as_str)
        .ok_or(())?
        .to_string();
    let signature = b64url_decode(value.get("signature").and_then(Value::as_str).ok_or(())?)?;
    let protected = serde_json::from_slice(&b64url_decode(&protected_b64)?).map_err(|_| ())?;
    let payload = b64url_decode(&payload_b64)?;
    Ok(Opened {
        protected,
        protected_b64,
        payload_b64,
        payload,
        signature,
    })
}

fn verify_es256(x: &str, y: &str, opened: &Opened) -> Result<(), ()> {
    let x = b64url_decode(x)?;
    let y = b64url_decode(y)?;
    if x.len() != 32 || y.len() != 32 {
        return Err(());
    }
    let mut public = vec![0x04];
    public.extend(x);
    public.extend(y);
    let key =
        ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, public);
    let message = format!("{}.{}", opened.protected_b64, opened.payload_b64);
    key.verify(message.as_bytes(), &opened.signature)
        .map_err(|_| ())
}

fn next_nonce(state: &CaState) -> String {
    let mut nonce = state.nonce.lock().unwrap_or_else(|err| err.into_inner());
    let current = nonce.clone();
    *nonce = random_b64(16);
    current
}

fn random_b64(size: usize) -> String {
    let mut bytes = vec![0u8; size];
    let rng = SystemRandom::new();
    rng.fill(&mut bytes).expect("rng");
    b64url(&bytes)
}

fn ca_problem(state: &CaState, kind: &str) -> Response<Full<Bytes>> {
    ca_json(
        state,
        StatusCode::BAD_REQUEST,
        None,
        json!({"type": kind}).to_string(),
    )
}

fn ca_json(
    state: &CaState,
    status: StatusCode,
    location: Option<String>,
    body: String,
) -> Response<Full<Bytes>> {
    ca_text(state, status, "application/json", body).tap_location(location)
}

fn ca_text(
    state: &CaState,
    status: StatusCode,
    content_type: &str,
    body: String,
) -> Response<Full<Bytes>> {
    let nonce = state
        .nonce
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_str(content_type)
            .unwrap_or(header::HeaderValue::from_static("application/json")),
    );
    if let Ok(value) = header::HeaderValue::from_str(&nonce) {
        response.headers_mut().insert("replay-nonce", value);
    }
    response
}

trait TapLocation {
    fn tap_location(self, location: Option<String>) -> Self;
}

impl TapLocation for Response<Full<Bytes>> {
    fn tap_location(mut self, location: Option<String>) -> Self {
        if let Some(location) = location {
            if let Ok(value) = header::HeaderValue::from_str(&location) {
                self.headers_mut().insert(header::LOCATION, value);
            }
        }
        self
    }
}

#[tokio::test]
async fn trace_order_http_hierarchy_is_safe() {
    let state = tempfile::tempdir().unwrap();
    let setup = crate::tls::build_waiting(true, true, None, false).unwrap();
    let job = Job {
        directory: "not-a-url?token=ACME-CANARY-TOKEN".into(),
        state: Some(state.path().to_path_buf()),
        memory: std::sync::Arc::new(std::sync::Mutex::new(crate::acme::AcmeMemory::default())),
        contact: None,
        account_key: None,
        challenge: ChallengeKind::Http01,
        names: vec!["trace.example".into()],
        slots: setup.slots,
        default_server: true,
        stapling: None,
        stapling_enabled: false,
        stapling_verify: false,
        stapling_responder: None,
    };
    let board = ChallengeBoard::new();
    let stop = CancellationToken::new();
    let (mut root, capture) = crate::trace::build_test_root("acme.renew", 0, None, true, 0, 64);
    root.set_bool("background", true);
    set_domains(&mut root, &job.names);
    let root_span_id = root.context().span_id;
    let context = root.context();
    let result = crate::trace::in_context(context, ensure(&job, &board, &stop)).await;
    let message = result
        .as_ref()
        .expect_err("невалидный directory должен упасть");
    assert!(!message.contains("ACME-CANARY"));
    finish_acme_result(root, &result);

    let batches = capture.lock().unwrap_or_else(|err| err.into_inner());
    let spans = &batches[0].spans;
    let renew = spans
        .iter()
        .find(|span| span.name == "acme.renew")
        .expect("нет acme.renew");
    let order = spans
        .iter()
        .find(|span| span.name == "acme.order")
        .expect("нет acme.order");
    let http = spans
        .iter()
        .find(|span| span.name == "acme.http")
        .expect("нет acme.http");
    assert_eq!(renew.span_id, root_span_id);
    assert_eq!(order.parent_span_id, Some(root_span_id));
    assert_eq!(http.parent_span_id, Some(order.span_id));
    assert_eq!(renew.outcome, "error");
    assert_eq!(order.outcome, "error");
    assert_eq!(http.outcome, "error");
    for span in spans {
        for attribute in &span.attributes {
            let rendered = format!("{:?}", attribute.value);
            assert!(!rendered.contains("ACME-CANARY"), "{attribute:?}");
            assert!(!rendered.contains("not-a-url"), "{attribute:?}");
        }
    }
    assert!(order.attributes.iter().any(|attribute| {
        attribute.key == "error.kind"
            && attribute.value == crate::trace::AttributeValue::Str("protocol".into())
    }));
    assert!(http.attributes.iter().any(|attribute| {
        attribute.key == "http.request.method"
            && attribute.value == crate::trace::AttributeValue::Str("GET".into())
    }));
    assert!(http.attributes.iter().any(|attribute| {
        attribute.key == "acme.phase"
            && attribute.value == crate::trace::AttributeValue::Str("directory".into())
    }));
}

fn aia_ocsp_extension(url: &str) -> rcgen::CustomExtension {
    let method = [0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01];
    let uri = der_tlv(0x86, url.as_bytes());
    let mut access = Vec::new();
    access.extend_from_slice(&method);
    access.extend_from_slice(&uri);
    let access = der_tlv(0x30, &access);
    let aia = der_tlv(0x30, &access);
    rcgen::CustomExtension::from_oid_content(&[1, 3, 6, 1, 5, 5, 7, 1, 1], aia)
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if content.len() < 128 {
        out.push(content.len() as u8);
    } else {
        out.push(0x81);
        out.push(content.len() as u8);
    }
    out.extend_from_slice(content);
    out
}

struct OcspResponder {
    port: u16,
    hits: Arc<AtomicUsize>,
    saw_ocsp: Arc<AtomicBool>,
    body: Arc<std::sync::Mutex<Vec<u8>>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl OcspResponder {
    fn spawn(body: Vec<u8>) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let saw_ocsp = Arc::new(AtomicBool::new(false));
        let body = Arc::new(std::sync::Mutex::new(body));
        let stop = Arc::new(AtomicBool::new(false));
        let hits_t = Arc::clone(&hits);
        let saw_t = Arc::clone(&saw_ocsp);
        let body_t = Arc::clone(&body);
        let stop_t = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            while !stop_t.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = Vec::new();
                        let mut tmp = [0u8; 512];
                        loop {
                            match std::io::Read::read(&mut stream, &mut tmp) {
                                Ok(0) => break,
                                Ok(n) => {
                                    buf.extend_from_slice(&tmp[..n]);
                                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        let text = String::from_utf8_lossy(&buf).to_ascii_lowercase();
                        if text.contains("content-type: application/ocsp-request")
                            && text.starts_with("post ")
                        {
                            saw_t.store(true, Ordering::SeqCst);
                        }
                        hits_t.fetch_add(1, Ordering::SeqCst);
                        let body = body_t.lock().unwrap_or_else(|err| err.into_inner()).clone();
                        let mut response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/ocsp-response\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .into_bytes();
                        response.extend_from_slice(&body);
                        let _ = std::io::Write::write_all(&mut stream, &response);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            port,
            hits,
            saw_ocsp,
            body,
            stop,
            thread: Some(thread),
        }
    }

    fn set_body(&self, body: Vec<u8>) {
        *self.body.lock().unwrap_or_else(|err| err.into_inner()) = body;
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/ocsp", self.port)
    }
}

impl Drop for OcspResponder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

async fn wait_https_for(ca: &FakeCa, addr: SocketAddr, secs: u64) -> (String, i64) {
    let deadline = std::time::Instant::now() + Duration::from_secs(secs);
    let mut last = String::from("нет сертификата");
    while std::time::Instant::now() < deadline {
        match https_get(&ca.ca_der, addr).await {
            Ok(value) => return value,
            Err(err) => last = err,
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{last}");
}

#[tokio::test]
async fn acme_ssl_stapling_on_fetches_http_ocsp_and_installs_staple() {
    let staple = b"acme-ocsp-staple-bytes".to_vec();
    let responder = OcspResponder::spawn(staple.clone());
    let ca = FakeCa::start_with_ocsp(responder.url()).await;
    let dir = tempfile::tempdir().unwrap();
    let running = boot_server_ssl(&ca, dir.path(), "ssl_stapling on;").await;
    ca.set_plain(running.addrs[0].port());
    let (body, _) = wait_https(&ca, running.addrs[1]).await;
    assert_eq!(body, "файл\n");
    assert!(responder.hits.load(Ordering::SeqCst) >= 1);
    assert!(responder.saw_ocsp.load(Ordering::SeqCst));
    assert_eq!(running.slots.fallback_ocsp(), Some(staple));
    running.stop().await;
}

#[tokio::test]
async fn acme_ssl_stapling_off_does_not_contact_responder() {
    let responder = OcspResponder::spawn(b"unused".to_vec());
    let ca = FakeCa::start_with_ocsp(responder.url()).await;
    let dir = tempfile::tempdir().unwrap();
    let running = boot_server_ssl(&ca, dir.path(), "ssl_stapling off;").await;
    ca.set_plain(running.addrs[0].port());
    let (body, _) = wait_https(&ca, running.addrs[1]).await;
    assert_eq!(body, "файл\n");
    assert_eq!(responder.hits.load(Ordering::SeqCst), 0);
    assert_eq!(running.slots.fallback_ocsp(), None);
    running.stop().await;
}

#[tokio::test]
async fn acme_ssl_stapling_file_wins_over_network() {
    let responder = OcspResponder::spawn(b"network-staple".to_vec());
    let ca = FakeCa::start_with_ocsp(responder.url()).await;
    let dir = tempfile::tempdir().unwrap();
    let staple_path = dir.path().join("staple.der");
    std::fs::write(&staple_path, [1u8, 2, 3, 4]).unwrap();
    let extra = format!(
        "ssl_stapling on; ssl_stapling_file \"{}\";",
        conf_path(&staple_path)
    );
    let running = boot_server_ssl(&ca, dir.path(), &extra).await;
    ca.set_plain(running.addrs[0].port());
    let (body, _) = wait_https(&ca, running.addrs[1]).await;
    assert_eq!(body, "файл\n");
    assert_eq!(responder.hits.load(Ordering::SeqCst), 0);
    assert_eq!(running.slots.fallback_ocsp(), Some(vec![1, 2, 3, 4]));
    running.stop().await;
}

#[tokio::test]
async fn acme_ssl_stapling_verify_on_rejects_garbage_and_still_serves() {
    let responder = OcspResponder::spawn(b"not-a-valid-ocsp-response".to_vec());
    let ca = FakeCa::start_with_ocsp(responder.url()).await;
    let dir = tempfile::tempdir().unwrap();
    let running =
        boot_server_ssl(&ca, dir.path(), "ssl_stapling on; ssl_stapling_verify on;").await;
    ca.set_plain(running.addrs[0].port());
    let (body, _) = wait_https(&ca, running.addrs[1]).await;
    assert_eq!(body, "файл\n");
    assert!(responder.hits.load(Ordering::SeqCst) >= 1);
    assert_eq!(running.slots.fallback_ocsp(), None);
    running.stop().await;
}

#[tokio::test]
async fn acme_ssl_stapling_closed_responder_still_installs_cert() {
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let ca = FakeCa::start_with_ocsp(format!("http://127.0.0.1:{port}/ocsp")).await;
    let dir = tempfile::tempdir().unwrap();
    let running = boot_server_ssl(&ca, dir.path(), "ssl_stapling on;").await;
    ca.set_plain(running.addrs[0].port());
    let (body, _) = wait_https_for(&ca, running.addrs[1], 20).await;
    assert_eq!(body, "файл\n");
    assert_eq!(running.slots.fallback_ocsp(), None);
    running.stop().await;
}

#[tokio::test]
async fn acme_ssl_stapling_refresh_replaces_network_staple() {
    let first = b"acme-ocsp-staple-a".to_vec();
    let second = b"acme-ocsp-staple-b".to_vec();
    let responder = OcspResponder::spawn(first.clone());
    let ca = FakeCa::start_with_ocsp(responder.url()).await;
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir_all(&public).unwrap();
    std::fs::write(public.join("index.html"), "файл\n").unwrap();
    let state = dir.path().join("state");
    let text = format!(
        "events {{ worker_connections 64; }}
http {{
acme_issuer test {{
    uri {};
    state_path \"{}\";
    accept_terms_of_service;
    challenge http-01;
}}
server {{
    listen 127.0.0.1:0;
    server_name localhost;
    root \"{}\";
    index index.html;
}}
server {{
    listen 127.0.0.2:0 ssl default_server;
    server_name localhost;
    acme_certificate test;
    ssl_stapling on;
    root \"{}\";
    index index.html;
}}
}}
",
        ca.directory,
        conf_path(&state),
        conf_path(&public),
        conf_path(&public),
    );
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = crate::config::load(&path).unwrap();
    let job = config.acme[0].clone();
    let slots = tls_slots(&config);
    let server = crate::server::Server::bind(config).await.unwrap();
    let addrs = server.local_addrs();
    let shutdown = CancellationToken::new();
    let token = shutdown.clone();
    let task = tokio::spawn(async move {
        server.serve(token).await.unwrap();
    });
    let running = Running {
        addrs,
        slots: Arc::clone(&slots),
        shutdown,
        task,
    };
    ca.set_plain(running.addrs[0].port());
    let (body, _) = wait_https(&ca, running.addrs[1]).await;
    assert_eq!(body, "файл\n");
    assert_eq!(running.slots.fallback_ocsp(), Some(first));
    responder.set_body(second.clone());
    refresh_staple(&job);
    assert_eq!(running.slots.fallback_ocsp(), Some(second));
    running.stop().await;
}
