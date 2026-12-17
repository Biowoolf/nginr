//! P2-04 M6: SMTP `AUTH CRAM-MD5` и `AUTH EXTERNAL`.
//!
//! Runtime-тесты самодостаточны: собственные минимальные mock'и auth_http и
//! backend (private helpers из `tests.rs` сюда не импортируются), полный путь
//! через `Server::bind`/`serve`, реальные TCP-клиенты. Проверяются:
//! challenge/salt/HMAC-MD5, Auth-Method/Auth-Salt/Auth-User/Auth-Pass в
//! auth_http, маска `smtp_auth`, EXTERNAL initial/без initial, отмена `*`,
//! закрытие, TooLong и nginx-коды ошибок AUTH.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::*;

const PASS: &str = "s3cret-mail";

fn mail_conf(auth: SocketAddr, extra: &str) -> String {
    format!(
        "events {{ worker_connections 32; }}\nmail {{\nauth_http http://{auth}/auth;\nserver {{\nlisten 127.0.0.1:0;\nprotocol smtp;\ntimeout 5s;\nproxy_timeout 5s;\nauth_http_timeout 5s;\nmax_errors 10;\n{extra}}}\n}}\n"
    )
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

#[derive(Clone)]
enum AuthCheck {
    /// Любой запрос получает `Auth-Status: OK`.
    Accept,
    /// OK только если Auth-Pass == HMAC-MD5(password, Auth-Salt) в lowercase
    /// hex и Auth-Method == cram-md5 (проверка на стороне auth_http, как в
    /// реальном бекенде; nginx сам digest не пересчитывает).
    CramPassword(String),
}

struct Mock {
    auth_addr: SocketAddr,
    requests: Arc<Mutex<Vec<String>>>,
    backend_received: Arc<Mutex<Vec<Vec<u8>>>>,
    auth_hits: Arc<AtomicU32>,
    backend_hits: Arc<AtomicU32>,
    ok: Arc<AtomicBool>,
    stop: CancellationToken,
    auth_task: tokio::task::JoinHandle<()>,
    backend_task: tokio::task::JoinHandle<()>,
}

impl Mock {
    async fn start(check: AuthCheck) -> Self {
        let auth_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let auth_addr = auth_listener.local_addr().unwrap();
        let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend_listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let backend_received = Arc::new(Mutex::new(Vec::new()));
        let auth_hits = Arc::new(AtomicU32::new(0));
        let backend_hits = Arc::new(AtomicU32::new(0));
        let ok = Arc::new(AtomicBool::new(false));
        let stop = CancellationToken::new();
        let auth_task = spawn_auth(
            auth_listener,
            backend_addr,
            check,
            Arc::clone(&requests),
            Arc::clone(&auth_hits),
            Arc::clone(&ok),
            stop.clone(),
        );
        let backend_task = spawn_backend(
            backend_listener,
            Arc::clone(&backend_received),
            Arc::clone(&backend_hits),
            stop.clone(),
        );
        Self {
            auth_addr,
            requests,
            backend_received,
            auth_hits,
            backend_hits,
            ok,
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

    fn requests(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    fn backend_received(&self) -> Vec<Vec<u8>> {
        self.backend_received
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    fn hits(&self) -> u32 {
        self.auth_hits.load(Ordering::SeqCst)
    }

    fn backend_hits(&self) -> u32 {
        self.backend_hits.load(Ordering::SeqCst)
    }

    fn ok(&self) -> bool {
        self.ok.load(Ordering::SeqCst)
    }
}

fn spawn_auth(
    listener: TcpListener,
    backend: SocketAddr,
    check: AuthCheck,
    requests: Arc<Mutex<Vec<String>>>,
    hits: Arc<AtomicU32>,
    ok: Arc<AtomicBool>,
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
            let text = String::from_utf8_lossy(&buf).into_owned();
            requests
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(text.clone());
            let approved = match &check {
                AuthCheck::Accept => true,
                AuthCheck::CramPassword(password) => {
                    let method = header_of(&text, "Auth-Method");
                    let salt = header_of(&text, "Auth-Salt");
                    let digest = header_of(&text, "Auth-Pass");
                    match (method, salt, digest) {
                        (Some("cram-md5"), Some(salt), Some(digest)) => {
                            !salt.is_empty() && digest == cram_md5_hex(password, salt).as_str()
                        }
                        _ => false,
                    }
                }
            };
            ok.store(approved, Ordering::SeqCst);
            let status = if approved { "OK" } else { "ERR" };
            let body = format!(
                "HTTP/1.1 200 OK\r\nAuth-Status: {status}\r\nAuth-Server: {}\r\nAuth-Port: {}\r\nConnection: close\r\n\r\n",
                backend.ip(),
                backend.port()
            );
            let _ = socket.write_all(body.as_bytes()).await;
        }
    })
}

fn spawn_backend(
    listener: TcpListener,
    received: Arc<Mutex<Vec<Vec<u8>>>>,
    hits: Arc<AtomicU32>,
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
            // M7: SMTP backend приветствует первым; nginr шлёт
            // EHLO <server_name>, XCLIENT и replay клиентского EHLO.
            let mut transcript: Vec<u8> = Vec::new();
            let _ = socket.write_all(b"220 mock ESMTP\r\n").await;
            for _ in 0..3 {
                let Some(line) = m6_backend_line(&mut socket).await else {
                    break;
                };
                transcript.extend_from_slice(line.as_bytes());
                transcript.extend_from_slice(b"\r\n");
                let _ = socket.write_all(b"250 mock\r\n").await;
            }
            if !transcript.is_empty() {
                received
                    .lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(transcript);
            }
            let _ = socket.write_all(b"READY\r\n").await;
            let mut sink = [0u8; 256];
            tokio::select! {
                () = stop.cancelled() => {},
                _ = timeout(Duration::from_secs(2), socket.read(&mut sink)) => {},
            }
        }
    })
}

async fn m6_backend_line(socket: &mut TcpStream) -> Option<String> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match timeout(Duration::from_secs(2), socket.read(&mut byte)).await {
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

async fn read_line<S>(io: &mut S) -> String
where
    S: tokio::io::AsyncRead + Unpin,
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

async fn expect_eof(io: &mut TcpStream) {
    let mut buf = [0u8; 64];
    let read = timeout(Duration::from_secs(3), io.read(&mut buf)).await;
    match read {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        Ok(Ok(n)) => panic!("ожидался EOF, пришло {n} байт: {:?}", &buf[..n]),
        Err(_) => panic!("ожидался EOF, но чтение зависло"),
    }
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

fn b64(text: &str) -> String {
    crate::access::base64_encode(text.as_bytes())
}

/// Подключение + приветствие + EHLO (читаем все строки до финальной `250 `).
async fn smtp_connect(addr: SocketAddr) -> TcpStream {
    let mut client = TcpStream::connect(addr).await.unwrap();
    assert_eq!(read_line(&mut client).await, "220 nginr");
    client.write_all(b"EHLO client\r\n").await.unwrap();
    loop {
        let line = read_line(&mut client).await;
        assert!(line.starts_with("250"), "EHLO: {line:?}");
        if line.starts_with("250 ") || line == "250" {
            break;
        }
    }
    client
}

/// Читает `334 <b64>` и возвращает декодированный salt (без CRLF).
async fn read_challenge_salt(client: &mut TcpStream, expect_prefix: &str) -> String {
    let line = read_line(client).await;
    let encoded = line
        .strip_prefix(expect_prefix)
        .unwrap_or_else(|| panic!("ожидался {expect_prefix:?}, пришло {line:?}"));
    let bytes = crate::access::base64_decode(encoded)
        .unwrap_or_else(|| panic!("challenge не base64: {encoded:?}"));
    String::from_utf8(bytes).unwrap()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[test]
fn hmac_md5_matches_rfc_2202_vectors() {
    // RFC 2202, тесты 1, 2, 3, 4, 5, 6, 7.
    let hex = |bytes: [u8; 16]| -> String {
        let mut out = String::with_capacity(32);
        for byte in bytes {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    };
    assert_eq!(
        hex(hmac_md5(&[0x0b; 16], b"Hi There")),
        "9294727a3638bb1c13f48ef8158bfc9d"
    );
    assert_eq!(
        hex(hmac_md5(b"Jefe", b"what do ya want for nothing?")),
        "750c783e6ab0b503eaa86e310a5db738"
    );
    assert_eq!(
        hex(hmac_md5(&[0xaa; 16], &[0xdd; 50])),
        "56be34521d144c88dbb8c733f0e8b3f6"
    );
    let key4: Vec<u8> = (1u8..=25).collect();
    assert_eq!(
        hex(hmac_md5(&key4, &[0xcd; 50])),
        "697eaf0aca3a3aea3a75164746ffaa79"
    );
    assert_eq!(
        hex(hmac_md5(&[0x0c; 16], b"Test With Truncation")),
        "56461ef2342edc00f9bab995690efd4c"
    );
    // Ключ длиннее блока (64 байта) сначала хешируется.
    assert_eq!(
        hex(hmac_md5(
            &[0xaa; 80],
            b"Test Using Larger Than Block-Size Key - Hash Key First"
        )),
        "6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd"
    );
    assert_eq!(
        hex(hmac_md5(
            &[0xaa; 80],
            b"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data"
        )),
        "6f630fad67cda0ee1fb1f562db3aa53e"
    );
}

#[test]
fn cram_md5_hex_is_lowercase_32_hex() {
    let digest = cram_md5_hex(PASS, "<abc.123@nginr>");
    assert_eq!(digest.len(), 32);
    assert!(digest
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
    assert_eq!(
        digest,
        cram_md5_hex(PASS, "<abc.123@nginr>"),
        "детерминированный digest для одного salt"
    );
    assert_ne!(
        digest,
        cram_md5_hex(PASS, "<abc.124@nginr>"),
        "salt входит в HMAC"
    );
    assert_ne!(
        digest,
        cram_md5_hex("other-password", "<abc.123@nginr>"),
        "пароль входит в HMAC"
    );
}

#[tokio::test]
async fn smtp_auth_cram_md5_challenge_digest_and_auth_http_contract() {
    let mock = Mock::start(AuthCheck::CramPassword(PASS.into())).await;
    let running = Running::boot(&mail_conf(mock.auth_addr, "smtp_auth cram-md5;")).await;
    let mut client = smtp_connect(running.addr).await;

    client.write_all(b"AUTH CRAM-MD5\r\n").await.unwrap();
    let challenge_line = read_line(&mut client).await;
    let encoded = challenge_line
        .strip_prefix("334 ")
        .unwrap_or_else(|| panic!("ожидался 334 challenge: {challenge_line:?}"));
    assert!(!encoded.trim().is_empty());
    let salt_bytes = crate::access::base64_decode(encoded).expect("challenge не base64");
    let salt = String::from_utf8(salt_bytes).unwrap();
    assert!(
        salt.starts_with('<') && salt.ends_with('>'),
        "salt: {salt:?}"
    );
    assert!(salt.contains('@'), "salt: {salt:?}");
    assert!(!salt.contains('\r') && !salt.contains('\n'), "CRLF в salt");
    assert_eq!(encoded, crate::access::base64_encode(salt.as_bytes()));
    assert!(
        encoded.bytes().all(|byte| byte.is_ascii_graphic()),
        "base64 challenge без переводов строк"
    );

    let digest = cram_md5_hex(PASS, &salt);
    assert_eq!(digest.len(), 32);
    let response = b64(&format!("alice {digest}"));
    client
        .write_all(format!("{response}\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(read_line(&mut client).await, "235 2.0.0 OK");
    assert_eq!(read_line(&mut client).await, "READY");

    assert!(mock.ok(), "auth_http не подтвердил HMAC-MD5 digest");
    assert_eq!(mock.hits(), 1);
    let requests = mock.requests();
    let request = &requests[0];
    assert_eq!(header_of(request, "Auth-Method"), Some("cram-md5"));
    assert_eq!(header_of(request, "Auth-User"), Some("alice"));
    assert_eq!(header_of(request, "Auth-Pass"), Some(digest.as_str()));
    assert_eq!(header_of(request, "Auth-Salt"), Some(salt.as_str()));
    assert_eq!(header_of(request, "Auth-Protocol"), Some("smtp"));
    assert_eq!(header_of(request, "Auth-Login-Attempt"), Some("1"));
    assert!(
        !request.contains(&format!("{response}\r\n")),
        "сырой base64-ответ клиента не должен попадать в auth_http"
    );
    let received = mock.backend_received();
    assert!(
        received
            .iter()
            .any(|chunk| contains(chunk, b"XCLIENT ADDR=")),
        "M7: backend должен получить EHLO/XCLIENT, а не клиентский AUTH: {received:?}"
    );
    assert!(
        !received
            .iter()
            .any(|chunk| contains(chunk, b"AUTH CRAM-MD5")),
        "клиентский AUTH CRAM-MD5 не пересылается в backend: {received:?}"
    );

    drop(client);
    running.stop().await;
    mock.shutdown().await;
}

#[tokio::test]
async fn smtp_auth_cram_md5_wrong_digest_is_rejected_by_auth_http() {
    let mock = Mock::start(AuthCheck::CramPassword(PASS.into())).await;
    let running = Running::boot(&mail_conf(mock.auth_addr, "smtp_auth cram-md5;")).await;
    let mut client = smtp_connect(running.addr).await;

    client.write_all(b"AUTH CRAM-MD5\r\n").await.unwrap();
    let salt = read_challenge_salt(&mut client, "334 ").await;
    // Формат верный (32 hex), но digest не совпадает с HMAC(password, salt).
    let wrong = "0".repeat(32);
    assert_ne!(wrong, cram_md5_hex(PASS, &salt));
    let response = b64(&format!("alice {wrong}"));
    client
        .write_all(format!("{response}\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(read_line(&mut client).await, "535 nginr");

    assert!(!mock.ok(), "auth_http должен был отклонить неверный digest");
    assert_eq!(mock.hits(), 1);
    assert_eq!(mock.backend_hits(), 0, "backend не должен открываться");
    let requests = mock.requests();
    let request = &requests[0];
    assert_eq!(header_of(request, "Auth-Method"), Some("cram-md5"));
    assert_eq!(header_of(request, "Auth-User"), Some("alice"));
    assert_eq!(header_of(request, "Auth-Pass"), Some(wrong.as_str()));
    assert_eq!(header_of(request, "Auth-Salt"), Some(salt.as_str()));

    drop(client);
    running.stop().await;
    mock.shutdown().await;
}

#[tokio::test]
async fn smtp_auth_cram_md5_malformed_responses_are_invalid_commands() {
    let mock = Mock::start(AuthCheck::Accept).await;
    let running = Running::boot(&mail_conf(mock.auth_addr, "smtp_auth cram-md5;")).await;
    let mut client = smtp_connect(running.addr).await;

    // initial-response запрещён (ровно один аргумент).
    client
        .write_all(format!("AUTH CRAM-MD5 {}\r\n", b64("alice")).as_bytes())
        .await
        .unwrap();
    assert_eq!(read_line(&mut client).await, "500 5.5.1 Invalid command");

    // 31 символ digest.
    client.write_all(b"AUTH CRAM-MD5\r\n").await.unwrap();
    let challenge_line = read_line(&mut client).await;
    assert!(challenge_line.starts_with("334 "), "{challenge_line:?}");
    client
        .write_all(format!("{}\r\n", b64(&format!("alice {}", "a".repeat(31)))).as_bytes())
        .await
        .unwrap();
    assert_eq!(read_line(&mut client).await, "500 5.5.1 Invalid command");

    // 32 символа, но не hex.
    client.write_all(b"AUTH CRAM-MD5\r\n").await.unwrap();
    assert_eq!(
        read_line(&mut client).await,
        challenge_line,
        "повторный CRAM-MD5 получает тот же challenge (один salt на соединение)"
    );
    client
        .write_all(format!("{}\r\n", b64(&format!("alice {}", "z".repeat(32)))).as_bytes())
        .await
        .unwrap();
    assert_eq!(read_line(&mut client).await, "500 5.5.1 Invalid command");

    // Не base64.
    client.write_all(b"AUTH CRAM-MD5\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, challenge_line);
    client.write_all(b"***\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "500 5.5.1 Invalid command");

    // Нет пробела-разделителя.
    client.write_all(b"AUTH CRAM-MD5\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, challenge_line);
    client
        .write_all(format!("{}\r\n", b64(&"a".repeat(32))).as_bytes())
        .await
        .unwrap();
    assert_eq!(read_line(&mut client).await, "500 5.5.1 Invalid command");

    // После ошибок state сброшен, соединение живо.
    client.write_all(b"NOOP\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "250 nginr");
    assert_eq!(
        mock.hits(),
        0,
        "невалидный CRAM не должен доходить до auth_http"
    );
    assert_eq!(mock.backend_hits(), 0);

    drop(client);
    running.stop().await;
    mock.shutdown().await;
}

// ---------------------------------------------------------------------------
// M7 follow-up: SMTP CRAM-MD5 salt один на соединение и переживает STARTTLS
// (невалидный CRAM → STARTTLS → CRAM с тем же challenge).
// ---------------------------------------------------------------------------

struct M6Issued {
    cert_pem: String,
    key_pem: String,
    der: Vec<u8>,
}

fn m6_issue_cert() -> M6Issued {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::KeyEncipherment,
    ];
    let cert = params.self_signed(&key).unwrap();
    M6Issued {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        der: cert.der().to_vec(),
    }
}

fn m6_tls_connector(der: Vec<u8>) -> tokio_rustls::TlsConnector {
    use rustls::pki_types::CertificateDer;
    use rustls::version::{TLS12, TLS13};
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(der)).unwrap();
    let builder = rustls::ClientConfig::builder_with_provider(crate::tls::ring_provider())
        .with_protocol_versions(&[&TLS12, &TLS13])
        .unwrap()
        .with_root_certificates(roots);
    tokio_rustls::TlsConnector::from(Arc::new(builder.with_no_client_auth()))
}

#[tokio::test]
async fn smtp_cram_salt_survives_starttls_after_invalid_attempt() {
    let mock = Mock::start(AuthCheck::Accept).await;
    let issued = m6_issue_cert();
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, &issued.cert_pem).unwrap();
    std::fs::write(&key, &issued.key_pem).unwrap();
    let extra = format!(
        "smtp_auth cram-md5;\nstarttls on;\nssl_certificate \"{}\";\nssl_certificate_key \"{}\";\n",
        cert.display().to_string().replace('\\', "/"),
        key.display().to_string().replace('\\', "/"),
    );
    let running = Running::boot(&mail_conf(mock.auth_addr, &extra)).await;
    let mut client = smtp_connect(running.addr).await;

    client.write_all(b"AUTH CRAM-MD5\r\n").await.unwrap();
    let first = read_line(&mut client).await;
    let encoded = first
        .strip_prefix("334 ")
        .unwrap_or_else(|| panic!("ожидался 334 challenge: {first:?}"))
        .to_string();
    let raw_salt =
        String::from_utf8(crate::access::base64_decode(&encoded).expect("challenge b64")).unwrap();
    assert!(raw_salt.starts_with('<') && raw_salt.ends_with('>'));

    // Невалидный ответ: AUTH отклонён, соединение и salt живут.
    client.write_all(b"***\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "500 5.5.1 Invalid command");
    assert_eq!(mock.hits(), 0, "невалидный CRAM не доходит до auth_http");

    client.write_all(b"STARTTLS\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "220 nginr");
    let connector = m6_tls_connector(issued.der);
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut tls = timeout(Duration::from_secs(4), connector.connect(name, client))
        .await
        .expect("SMTP STARTTLS handshake завис")
        .expect("SMTP STARTTLS handshake не прошёл");

    // После upgrade SMTP-состояние начинается заново: нужен EHLO.
    tls.write_all(b"EHLO client\r\n").await.unwrap();
    loop {
        let line = read_line(&mut tls).await;
        assert!(line.starts_with("250"), "EHLO: {line:?}");
        if line.starts_with("250 ") || line == "250" {
            break;
        }
    }
    tls.write_all(b"AUTH CRAM-MD5\r\n").await.unwrap();
    let again = read_line(&mut tls).await;
    assert_eq!(
        again, first,
        "SMTP salt после STARTTLS должен совпадать с salt до upgrade"
    );
    assert_eq!(
        String::from_utf8(
            crate::access::base64_decode(again.strip_prefix("334 ").expect("334"))
                .expect("challenge b64")
        )
        .unwrap(),
        raw_salt
    );

    let digest = cram_md5_hex(PASS, &raw_salt);
    let response = b64(&format!("alice {digest}"));
    tls.write_all(format!("{response}\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(read_line(&mut tls).await, "235 2.0.0 OK");
    assert_eq!(read_line(&mut tls).await, "READY");

    let requests = mock.requests();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(header_of(request, "Auth-Method"), Some("cram-md5"));
    assert_eq!(header_of(request, "Auth-User"), Some("alice"));
    assert_eq!(
        header_of(request, "Auth-Salt"),
        Some(raw_salt.as_str()),
        "Auth-Salt — тот же raw salt, что был до STARTTLS"
    );
    assert_eq!(header_of(request, "Auth-Pass"), Some(digest.as_str()));
    drop(tls);

    // Новое соединение получает новый salt.
    let mut other = smtp_connect(running.addr).await;
    other.write_all(b"AUTH CRAM-MD5\r\n").await.unwrap();
    let third = read_line(&mut other).await;
    assert!(third.starts_with("334 "), "{third:?}");
    assert_ne!(third, first, "новое соединение должно получить новый salt");
    drop(other);

    running.stop().await;
    mock.shutdown().await;
}

#[tokio::test]
async fn smtp_auth_cram_md5_requires_mask_bit() {
    for extra in [
        "smtp_auth plain login;",
        "smtp_auth external;",
        "smtp_auth none;",
    ] {
        let mock = Mock::start(AuthCheck::Accept).await;
        let running = Running::boot(&mail_conf(mock.auth_addr, extra)).await;
        let mut client = smtp_connect(running.addr).await;
        client.write_all(b"AUTH CRAM-MD5\r\n").await.unwrap();
        assert_eq!(
            read_line(&mut client).await,
            "500 5.5.1 Invalid command",
            "без бита cram-md5 ({extra}) не должно быть challenge"
        );
        drop(client);
        assert_eq!(mock.hits(), 0, "{extra}: auth_http не должен вызываться");
        assert_eq!(mock.backend_hits(), 0);
        running.stop().await;
        mock.shutdown().await;
    }
}

#[tokio::test]
async fn smtp_auth_external_initial_response_and_challenge() {
    let mock = Mock::start(AuthCheck::Accept).await;
    let running = Running::boot(&mail_conf(mock.auth_addr, "smtp_auth external;")).await;

    // initial-response: AUTH EXTERNAL <base64(authzid)> без 334.
    let mut client = smtp_connect(running.addr).await;
    client
        .write_all(format!("AUTH EXTERNAL {}\r\n", b64("alice")).as_bytes())
        .await
        .unwrap();
    assert_eq!(read_line(&mut client).await, "235 2.0.0 OK");
    assert_eq!(read_line(&mut client).await, "READY");
    drop(client);

    // Без initial: 334 VXNlcm5hbWU6, затем base64(authzid).
    let mut client = smtp_connect(running.addr).await;
    client.write_all(b"AUTH EXTERNAL\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "334 VXNlcm5hbWU6");
    client
        .write_all(format!("{}\r\n", b64("alice@example.test")).as_bytes())
        .await
        .unwrap();
    assert_eq!(read_line(&mut client).await, "235 2.0.0 OK");
    assert_eq!(read_line(&mut client).await, "READY");

    let requests = mock.requests();
    assert_eq!(requests.len(), 2);
    for (index, user) in ["alice", "alice@example.test"].into_iter().enumerate() {
        let request = &requests[index];
        assert_eq!(header_of(request, "Auth-Method"), Some("external"));
        assert_eq!(header_of(request, "Auth-User"), Some(user));
        assert_eq!(
            header_of(request, "Auth-Pass"),
            Some(""),
            "EXTERNAL: Auth-Pass пуст"
        );
        assert_eq!(
            header_of(request, "Auth-Salt"),
            None,
            "EXTERNAL: Auth-Salt не шлётся"
        );
        assert_eq!(header_of(request, "Auth-Protocol"), Some("smtp"));
        assert_eq!(header_of(request, "Auth-Login-Attempt"), Some("1"));
    }
    assert_eq!(mock.backend_hits(), 2);

    drop(client);
    running.stop().await;
    mock.shutdown().await;
}

#[tokio::test]
async fn smtp_auth_external_requires_mask_bit_and_valid_base64() {
    let mock = Mock::start(AuthCheck::Accept).await;

    // Без бита external (default plain login): 500, без 334 и auth_http.
    let running = Running::boot(&mail_conf(mock.auth_addr, "")).await;
    let mut client = smtp_connect(running.addr).await;
    client
        .write_all(format!("AUTH EXTERNAL {}\r\n", b64("alice")).as_bytes())
        .await
        .unwrap();
    assert_eq!(read_line(&mut client).await, "500 5.5.1 Invalid command");
    drop(client);
    running.stop().await;
    assert_eq!(mock.hits(), 0);
    assert_eq!(mock.backend_hits(), 0);

    // Бит включён, но base64 невалиден — 500 и соединение живо.
    let running = Running::boot(&mail_conf(mock.auth_addr, "smtp_auth external;")).await;
    let mut client = smtp_connect(running.addr).await;
    client
        .write_all(b"AUTH EXTERNAL not-base64!!\r\n")
        .await
        .unwrap();
    assert_eq!(read_line(&mut client).await, "500 5.5.1 Invalid command");
    client.write_all(b"AUTH EXTERNAL\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "334 VXNlcm5hbWU6");
    client.write_all(b"%%%\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "500 5.5.1 Invalid command");
    client.write_all(b"NOOP\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "250 nginr");
    drop(client);
    assert_eq!(
        mock.hits(),
        0,
        "невалидный EXTERNAL не доходит до auth_http"
    );
    assert_eq!(mock.backend_hits(), 0);
    running.stop().await;

    mock.shutdown().await;
}

#[tokio::test]
async fn smtp_auth_plain_and_login_are_accepted_regardless_of_mask_bits() {
    let mock = Mock::start(AuthCheck::Accept).await;
    // Маска без plain/login: nginx всё равно принимает AUTH PLAIN/LOGIN,
    // биты управляют только рекламой (M6-контракт, как ngx_mail_smtp_handler.c:681-700).
    let running = Running::boot(&mail_conf(mock.auth_addr, "smtp_auth none;")).await;

    // AUTH PLAIN с initial-response.
    let mut client = smtp_connect(running.addr).await;
    let plain = b64(&format!("\0alice\0{PASS}"));
    client
        .write_all(format!("AUTH PLAIN {plain}\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(read_line(&mut client).await, "235 2.0.0 OK");
    assert_eq!(read_line(&mut client).await, "READY");
    drop(client);

    // AUTH LOGIN без initial.
    let mut client = smtp_connect(running.addr).await;
    client.write_all(b"AUTH LOGIN\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "334 VXNlcm5hbWU6");
    client
        .write_all(format!("{}\r\n", b64("alice")).as_bytes())
        .await
        .unwrap();
    assert_eq!(read_line(&mut client).await, "334 UGFzc3dvcmQ6");
    client
        .write_all(format!("{}\r\n", b64(PASS)).as_bytes())
        .await
        .unwrap();
    assert_eq!(read_line(&mut client).await, "235 2.0.0 OK");
    assert_eq!(read_line(&mut client).await, "READY");

    let requests = mock.requests();
    assert_eq!(requests.len(), 2);
    for request in &requests {
        assert_eq!(
            header_of(request, "Auth-Method"),
            Some("plain"),
            "LOGIN и PLAIN оба дают Auth-Method: plain"
        );
        assert_eq!(header_of(request, "Auth-User"), Some("alice"));
        assert_eq!(header_of(request, "Auth-Pass"), Some(PASS));
    }
    assert_eq!(mock.backend_hits(), 2);

    drop(client);
    running.stop().await;
    mock.shutdown().await;
}

#[tokio::test]
async fn smtp_auth_parse_errors_use_nginx_codes() {
    let mock = Mock::start(AuthCheck::Accept).await;
    let running = Running::boot(&mail_conf(mock.auth_addr, "smtp_auth cram-md5 external;")).await;
    let mut client = smtp_connect(running.addr).await;

    // AUTH без механизма — 501 Invalid argument (ngx_mail_smtp_handler.c:669-673).
    client.write_all(b"AUTH\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "501 5.5.4 Invalid argument");

    // Неизвестный/выключенный механизм — 500 Invalid command (как nginx,
    // вместо старого 504 nginr).
    for line in [
        "AUTH BOGUS",
        "AUTH PLAIN a b c",
        "AUTH LOGIN a b",
        "AUTH CRAM-MD5 a",
        "AUTH EXTERNAL a b",
    ] {
        client
            .write_all(format!("{line}\r\n").as_bytes())
            .await
            .unwrap();
        assert_eq!(
            read_line(&mut client).await,
            "500 5.5.1 Invalid command",
            "команда: {line}"
        );
    }

    client.write_all(b"NOOP\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "250 nginr");
    assert_eq!(mock.hits(), 0);
    assert_eq!(mock.backend_hits(), 0);

    drop(client);
    running.stop().await;
    mock.shutdown().await;
}

#[tokio::test]
async fn smtp_auth_cancel_keeps_session_and_never_reaches_auth_http() {
    let mock = Mock::start(AuthCheck::Accept).await;
    let running = Running::boot(&mail_conf(mock.auth_addr, "smtp_auth cram-md5 external;")).await;
    let mut client = smtp_connect(running.addr).await;

    // CRAM-MD5: 334 challenge, затем `*` — отмена, 501, без auth_http.
    client.write_all(b"AUTH CRAM-MD5\r\n").await.unwrap();
    assert!(read_line(&mut client).await.starts_with("334 "));
    client.write_all(b"*\r\n").await.unwrap();
    assert_eq!(
        read_line(&mut client).await,
        "501 5.7.0 Authentication cancelled"
    );
    client.write_all(b"NOOP\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "250 nginr");

    // EXTERNAL: 334 username, затем `*`.
    client.write_all(b"AUTH EXTERNAL\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "334 VXNlcm5hbWU6");
    client.write_all(b"*\r\n").await.unwrap();
    assert_eq!(
        read_line(&mut client).await,
        "501 5.7.0 Authentication cancelled"
    );
    client.write_all(b"NOOP\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "250 nginr");

    // PLAIN (без initial): 334 пустой challenge, затем `*`.
    client.write_all(b"AUTH PLAIN\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "334");
    client.write_all(b"*\r\n").await.unwrap();
    assert_eq!(
        read_line(&mut client).await,
        "501 5.7.0 Authentication cancelled"
    );
    client.write_all(b"NOOP\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "250 nginr");

    // LOGIN: 334 username, затем `*`.
    client.write_all(b"AUTH LOGIN\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "334 VXNlcm5hbWU6");
    client.write_all(b"*\r\n").await.unwrap();
    assert_eq!(
        read_line(&mut client).await,
        "501 5.7.0 Authentication cancelled"
    );
    client.write_all(b"NOOP\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "250 nginr");

    assert_eq!(mock.hits(), 0, "отмена не должна доходить до auth_http");
    assert_eq!(mock.backend_hits(), 0);

    // После отмен сессия полностью работоспособна.
    client
        .write_all(format!("AUTH EXTERNAL {}\r\n", b64("alice")).as_bytes())
        .await
        .unwrap();
    assert_eq!(read_line(&mut client).await, "235 2.0.0 OK");
    assert_eq!(read_line(&mut client).await, "READY");
    assert_eq!(mock.hits(), 1);
    assert_eq!(mock.backend_hits(), 1);

    drop(client);
    running.stop().await;
    mock.shutdown().await;
}

#[tokio::test]
async fn smtp_auth_continuation_client_close_does_not_reach_auth_http() {
    let mock = Mock::start(AuthCheck::Accept).await;
    let running = Running::boot(&mail_conf(mock.auth_addr, "smtp_auth cram-md5 external;")).await;

    // Обрыв клиента после challenge CRAM-MD5.
    let mut client = smtp_connect(running.addr).await;
    client.write_all(b"AUTH CRAM-MD5\r\n").await.unwrap();
    assert!(read_line(&mut client).await.starts_with("334 "));
    drop(client);

    // Обрыв клиента после 334 username у EXTERNAL.
    let mut client = smtp_connect(running.addr).await;
    client.write_all(b"AUTH EXTERNAL\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "334 VXNlcm5hbWU6");
    drop(client);

    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        mock.hits(),
        0,
        "закрытие на продолжении AUTH не шлёт auth_http"
    );
    assert_eq!(mock.backend_hits(), 0);

    running.stop().await;
    mock.shutdown().await;
}

#[tokio::test]
async fn smtp_auth_continuation_too_long_closes_without_auth_http() {
    let mock = Mock::start(AuthCheck::Accept).await;
    let running = Running::boot(&mail_conf(mock.auth_addr, "smtp_auth cram-md5;")).await;
    let mut client = smtp_connect(running.addr).await;

    client.write_all(b"AUTH CRAM-MD5\r\n").await.unwrap();
    assert!(read_line(&mut client).await.starts_with("334 "));
    // > MAX_COMMAND (8 КиБ) без CRLF: read_command возвращает TooLong.
    let mut oversized = vec![b'A'; 9000];
    oversized.extend_from_slice(b"\r\n");
    client.write_all(&oversized).await.unwrap();
    expect_eof(&mut client).await;

    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(mock.hits(), 0);
    assert_eq!(mock.backend_hits(), 0);

    drop(client);
    running.stop().await;
    mock.shutdown().await;
}
