//! P2-04 M4: POP3 `AUTH ...`, `APOP` и salt в greeting.
//!
//! Тесты самодостаточны (helpers из `tests.rs` приватны для соседнего
//! модуля): поднимают настоящий mail-server из конфига, локальный
//! auth_http-сервер и backend-приёмник, затем говорят с POP3 по TCP.

use std::sync::atomic::AtomicU32;
use std::sync::Mutex;

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::version::{TLS12, TLS13};

use super::*;

const CRAM_DIGEST: &str = "0123456789abcdef0123456789abcdef";
const APOP_DIGEST: &str = "AbCdEf0123456789AbCdEf0123456789";

#[derive(Clone)]
struct M4Seen {
    requests: Arc<Mutex<Vec<String>>>,
    backend: Arc<Mutex<Vec<String>>>,
    auth_connections: Arc<AtomicU32>,
}

impl M4Seen {
    fn request(&self, index: usize) -> String {
        self.requests
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .get(index)
            .cloned()
            .unwrap_or_default()
    }

    fn backend(&self, index: usize) -> String {
        self.backend
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .get(index)
            .cloned()
            .unwrap_or_default()
    }
}

struct M4Lab {
    auth_addr: SocketAddr,
    seen: M4Seen,
    stop: CancellationToken,
    auth_task: tokio::task::JoinHandle<()>,
    backend_task: tokio::task::JoinHandle<()>,
}

impl M4Lab {
    async fn open() -> Self {
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let auth = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let auth_addr = auth.local_addr().unwrap();
        let seen = M4Seen {
            requests: Arc::new(Mutex::new(Vec::new())),
            backend: Arc::new(Mutex::new(Vec::new())),
            auth_connections: Arc::new(AtomicU32::new(0)),
        };
        let stop = CancellationToken::new();

        let seen_backend = Arc::clone(&seen.backend);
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
                // M7: POP3 backend приветствует первым; nginr шлёт
                // USER <effective login>, PASS <effective passwd>, +OK.
                let _ = socket.write_all(b"+OK backend\r\n").await;
                let mut received = String::new();
                for _ in 0..2 {
                    let Some(line) = m4_backend_line(&mut socket).await else {
                        break;
                    };
                    received.push_str(&line);
                    received.push_str("\r\n");
                    let _ = socket.write_all(b"+OK\r\n").await;
                }
                if !received.is_empty() {
                    seen_backend
                        .lock()
                        .unwrap_or_else(|err| err.into_inner())
                        .push(received);
                }
                let _ = socket.write_all(b"READY\r\n").await;
                let mut buf = vec![0u8; 4096];
                let _ = timeout(Duration::from_secs(1), socket.read(&mut buf)).await;
            }
        });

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
                seen_auth.auth_connections.fetch_add(1, Ordering::SeqCst);
                let mut buf = Vec::new();
                let mut byte = [0u8; 1];
                while buf.len() < 64 * 1024 {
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
                let body = format!(
                    "HTTP/1.1 200 OK\r\nAuth-Status: OK\r\nAuth-Server: {}\r\nAuth-Port: {}\r\nConnection: close\r\n\r\n",
                    backend_addr.ip(),
                    backend_addr.port()
                );
                let _ = socket.write_all(body.as_bytes()).await;
            }
        });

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

async fn m4_backend_line(socket: &mut TcpStream) -> Option<String> {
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

struct M4Running {
    addr: SocketAddr,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl M4Running {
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

fn m4_mail_conf(auth: SocketAddr, extra: &str) -> String {
    format!(
        "events {{ worker_connections 32; }}\nmail {{\nauth_http http://{auth}/auth;\nserver {{\nlisten 127.0.0.1:0;\nprotocol pop3;\ntimeout 5s;\nproxy_timeout 5s;\nauth_http_timeout 5s;\n{extra}}}\n}}\n"
    )
}

async fn m4_read_line<S>(io: &mut S) -> String
where
    S: AsyncRead + Unpin,
{
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    let end = std::time::Instant::now() + Duration::from_secs(4);
    while std::time::Instant::now() < end && buf.len() < 4096 {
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

async fn m4_read_dot_reply<S>(io: &mut S) -> Vec<String>
where
    S: AsyncRead + Unpin,
{
    let mut lines = Vec::new();
    for _ in 0..128 {
        let line = m4_read_line(io).await;
        let done = line == "." || line.starts_with("-ERR") || line.is_empty();
        lines.push(line);
        if done {
            break;
        }
    }
    lines
}

fn m4_header<'a>(text: &'a str, name: &str) -> Option<&'a str> {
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

fn m4_b64(text: &str) -> String {
    crate::access::base64_encode(text.as_bytes())
}

/// Достаёт salt из `+OK nginr <random.time@server_name>` и проверяет формат
/// nginx: `<random.time@server_name>` без CRLF внутри значения.
fn greeting_salt(greeting: &str) -> String {
    let salt = greeting
        .strip_prefix("+OK nginr ")
        .unwrap_or_else(|| panic!("в greeting нет salt: {greeting:?}"));
    assert!(salt.starts_with('<') && salt.ends_with('>'), "{greeting:?}");
    assert_eq!(salt.matches('@').count(), 1, "{greeting:?}");
    let inner = &salt[1..salt.len() - 1];
    let (random_time, server_name) = inner.split_once('@').unwrap();
    let (random, time) = random_time.split_once('.').unwrap();
    random.parse::<u32>().unwrap();
    time.parse::<u64>().unwrap();
    assert_eq!(
        server_name, "",
        "server_name по умолчанию пуст, как в nginx"
    );
    assert!(header_safe(salt));
    salt.to_string()
}

async fn connect(running: &M4Running) -> (TcpStream, String) {
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let greeting = m4_read_line(&mut client).await;
    (client, greeting)
}

// ---------------------------------------------------------------------------
// Greeting / salt
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pop3_greeting_salt_only_with_apop_or_cram_md5() {
    let lab = M4Lab::open().await;
    for (directive, salted) in [
        ("", false),
        ("pop3_auth plain;", false),
        ("pop3_auth external;", false),
        ("pop3_auth apop;", true),
        ("pop3_auth cram-md5;", true),
        ("pop3_auth plain apop cram-md5 external;", true),
    ] {
        let running = M4Running::boot(&m4_mail_conf(lab.auth_addr, directive)).await;
        let (client, greeting) = connect(&running).await;
        if salted {
            greeting_salt(&greeting);
        } else {
            assert_eq!(greeting, "+OK nginr", "{directive:?}");
        }
        drop(client);
        running.stop().await;
    }
    lab.shutdown().await;
}

#[tokio::test]
async fn pop3_salt_differs_between_connections() {
    let lab = M4Lab::open().await;
    let running = M4Running::boot(&m4_mail_conf(lab.auth_addr, "pop3_auth apop;")).await;
    let (first, greeting_a) = connect(&running).await;
    let (second, greeting_b) = connect(&running).await;
    let salt_a = greeting_salt(&greeting_a);
    let salt_b = greeting_salt(&greeting_b);
    assert_ne!(
        salt_a, salt_b,
        "salt должен генерироваться на каждое соединение"
    );
    drop((first, second));
    running.stop().await;
    lab.shutdown().await;
}

// ---------------------------------------------------------------------------
// AUTH без аргументов
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pop3_auth_without_arguments_lists_enabled_sasl_names() {
    let lab = M4Lab::open().await;
    for (directive, expected) in [
        ("", vec!["PLAIN", "LOGIN"]),
        ("pop3_auth apop;", vec![]),
        ("pop3_auth plain apop;", vec!["PLAIN", "LOGIN"]),
        ("pop3_auth cram-md5;", vec!["CRAM-MD5"]),
        (
            "pop3_auth apop cram-md5 external;",
            vec!["CRAM-MD5", "EXTERNAL"],
        ),
        (
            "pop3_auth plain apop cram-md5 external;",
            vec!["PLAIN", "LOGIN", "CRAM-MD5", "EXTERNAL"],
        ),
    ] {
        let running = M4Running::boot(&m4_mail_conf(lab.auth_addr, directive)).await;
        let (mut client, _) = connect(&running).await;
        client.write_all(b"AUTH\r\n").await.unwrap();
        let mut want = vec!["+OK methods supported:".to_string()];
        want.extend(expected.iter().map(|name| name.to_string()));
        want.push(".".to_string());
        assert_eq!(m4_read_dot_reply(&mut client).await, want, "{directive:?}");
        drop(client);
        running.stop().await;
    }
    lab.shutdown().await;
}

// ---------------------------------------------------------------------------
// AUTH PLAIN / LOGIN
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pop3_auth_plain_prompted_and_initial_reaches_auth_http() {
    let lab = M4Lab::open().await;
    // `plain` в маске выключен, но AUTH PLAIN всё равно принимается (nginx 1.27.0).
    let running = M4Running::boot(&m4_mail_conf(lab.auth_addr, "pop3_auth external;")).await;

    let (mut client, greeting) = connect(&running).await;
    assert_eq!(greeting, "+OK nginr");
    client.write_all(b"AUTH PLAIN\r\n").await.unwrap();
    assert_eq!(m4_read_line(&mut client).await, "+ ");
    client
        .write_all(format!("{}\r\n", m4_b64("\0alice\0s3cret-mail")).as_bytes())
        .await
        .unwrap();
    assert_eq!(m4_read_line(&mut client).await, "+OK");
    assert_eq!(m4_read_line(&mut client).await, "READY");
    let request = lab.seen.request(0);
    assert_eq!(m4_header(&request, "Auth-Method"), Some("plain"));
    assert_eq!(m4_header(&request, "Auth-User"), Some("alice"));
    assert_eq!(m4_header(&request, "Auth-Pass"), Some("s3cret-mail"));
    assert_eq!(m4_header(&request, "Auth-Protocol"), Some("pop3"));
    assert_eq!(m4_header(&request, "Auth-Salt"), None);
    assert_eq!(m4_header(&request, "Auth-Login-Attempt"), Some("1"));
    assert_eq!(lab.seen.backend(0), "USER alice\r\nPASS s3cret-mail\r\n");
    drop(client);

    let (mut client, _) = connect(&running).await;
    client
        .write_all(format!("AUTH PLAIN {}\r\n", m4_b64("\0alice\0s3cret-mail")).as_bytes())
        .await
        .unwrap();
    assert_eq!(m4_read_line(&mut client).await, "+OK");
    assert_eq!(m4_read_line(&mut client).await, "READY");
    let request = lab.seen.request(1);
    assert_eq!(m4_header(&request, "Auth-Method"), Some("plain"));
    assert_eq!(m4_header(&request, "Auth-User"), Some("alice"));
    assert_eq!(m4_header(&request, "Auth-Pass"), Some("s3cret-mail"));
    assert_eq!(m4_header(&request, "Auth-Salt"), None);
    drop(client);

    running.stop().await;
    lab.shutdown().await;
}

#[tokio::test]
async fn pop3_auth_login_prompted_and_initial_without_plain_bit() {
    let lab = M4Lab::open().await;
    // `login` для POP3 не токен и бита нет; LOGIN обязан работать, как в nginx.
    let running = M4Running::boot(&m4_mail_conf(lab.auth_addr, "pop3_auth apop;")).await;

    let (mut client, greeting) = connect(&running).await;
    greeting_salt(&greeting); // apop => greeting с salt, но LOGIN от него не зависит
    client.write_all(b"AUTH LOGIN\r\n").await.unwrap();
    assert_eq!(m4_read_line(&mut client).await, "+ VXNlcm5hbWU6");
    client
        .write_all(format!("{}\r\n", m4_b64("alice")).as_bytes())
        .await
        .unwrap();
    assert_eq!(m4_read_line(&mut client).await, "+ UGFzc3dvcmQ6");
    client
        .write_all(format!("{}\r\n", m4_b64("s3cret-mail")).as_bytes())
        .await
        .unwrap();
    assert_eq!(m4_read_line(&mut client).await, "+OK");
    assert_eq!(m4_read_line(&mut client).await, "READY");
    let request = lab.seen.request(0);
    assert_eq!(m4_header(&request, "Auth-Method"), Some("plain"));
    assert_eq!(m4_header(&request, "Auth-User"), Some("alice"));
    assert_eq!(m4_header(&request, "Auth-Pass"), Some("s3cret-mail"));
    assert_eq!(m4_header(&request, "Auth-Salt"), None);
    assert_eq!(lab.seen.backend(0), "USER alice\r\nPASS s3cret-mail\r\n");
    drop(client);

    let (mut client, _) = connect(&running).await;
    client
        .write_all(format!("AUTH LOGIN {}\r\n", m4_b64("alice")).as_bytes())
        .await
        .unwrap();
    assert_eq!(m4_read_line(&mut client).await, "+ UGFzc3dvcmQ6");
    client
        .write_all(format!("{}\r\n", m4_b64("s3cret-mail")).as_bytes())
        .await
        .unwrap();
    assert_eq!(m4_read_line(&mut client).await, "+OK");
    assert_eq!(m4_read_line(&mut client).await, "READY");
    let request = lab.seen.request(1);
    assert_eq!(m4_header(&request, "Auth-Method"), Some("plain"));
    assert_eq!(m4_header(&request, "Auth-User"), Some("alice"));
    assert_eq!(m4_header(&request, "Auth-Pass"), Some("s3cret-mail"));
    drop(client);

    running.stop().await;
    lab.shutdown().await;
}

#[tokio::test]
async fn pop3_auth_invalid_base64_is_protocol_error_not_disconnect() {
    let lab = M4Lab::open().await;
    let running = M4Running::boot(&m4_mail_conf(lab.auth_addr, "")).await;
    let (mut client, _) = connect(&running).await;
    client.write_all(b"AUTH LOGIN !!!\r\n").await.unwrap();
    assert_eq!(m4_read_line(&mut client).await, "-ERR invalid command");
    // max_errors не исчерпан: соединение живо, следующая команда обслуживается.
    client.write_all(b"NOOP\r\n").await.unwrap();
    assert_eq!(m4_read_line(&mut client).await, "+OK");
    client.write_all(b"AUTH UNKNOWN\r\n").await.unwrap();
    assert_eq!(m4_read_line(&mut client).await, "-ERR invalid command");
    client.write_all(b"AUTH PLAIN a b\r\n").await.unwrap();
    assert_eq!(m4_read_line(&mut client).await, "-ERR invalid command");
    client.write_all(b"QUIT\r\n").await.unwrap();
    assert_eq!(m4_read_line(&mut client).await, "+OK");
    assert_eq!(lab.seen.auth_connections.load(Ordering::SeqCst), 0);
    running.stop().await;
    lab.shutdown().await;
}

// ---------------------------------------------------------------------------
// AUTH CRAM-MD5
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pop3_auth_cram_md5_challenge_salt_and_auth_http() {
    let lab = M4Lab::open().await;
    let running = M4Running::boot(&m4_mail_conf(lab.auth_addr, "pop3_auth cram-md5;")).await;
    let (mut client, greeting) = connect(&running).await;
    let salt = greeting_salt(&greeting);

    client.write_all(b"AUTH CRAM-MD5\r\n").await.unwrap();
    let challenge = m4_read_line(&mut client).await;
    let encoded = challenge
        .strip_prefix("+ ")
        .unwrap_or_else(|| panic!("ожидался challenge: {challenge:?}"));
    assert!(!encoded.contains('\r') && !encoded.contains('\n'));
    let decoded = crate::access::base64_decode(encoded).unwrap();
    assert_eq!(
        String::from_utf8(decoded).unwrap(),
        salt,
        "challenge — base64 того же salt из greeting, без CRLF"
    );

    client
        .write_all(format!("{}\r\n", m4_b64(&format!("alice {CRAM_DIGEST}"))).as_bytes())
        .await
        .unwrap();
    // M7: без Auth-Pass в ответе auth_http digest не уходит в backend —
    // внутренняя ошибка, backend не открывается.
    assert_eq!(
        m4_read_line(&mut client).await,
        "-ERR internal server error"
    );
    assert_eq!(lab.seen.backend(0), "");
    let request = lab.seen.request(0);
    assert_eq!(m4_header(&request, "Auth-Method"), Some("cram-md5"));
    assert_eq!(m4_header(&request, "Auth-User"), Some("alice"));
    assert_eq!(m4_header(&request, "Auth-Pass"), Some(CRAM_DIGEST));
    assert_eq!(m4_header(&request, "Auth-Salt"), Some(salt.as_str()));
    assert_eq!(m4_header(&request, "Auth-Protocol"), Some("pop3"));
    assert_eq!(m4_header(&request, "Auth-Login-Attempt"), Some("1"));
    drop(client);
    running.stop().await;
    lab.shutdown().await;
}

#[tokio::test]
async fn pop3_auth_cram_md5_rejects_non_32_hex_digest() {
    let lab = M4Lab::open().await;
    let running = M4Running::boot(&m4_mail_conf(lab.auth_addr, "pop3_auth cram-md5;")).await;
    for response in [
        format!("alice {}", "0".repeat(31)),
        format!("alice {}", "0".repeat(33)),
        format!("alice {}", "z".repeat(32)),
        "alice".to_string(),
        format!("alice {CRAM_DIGEST} extra"),
    ] {
        let (mut client, _) = connect(&running).await;
        client.write_all(b"AUTH CRAM-MD5\r\n").await.unwrap();
        assert!(m4_read_line(&mut client).await.starts_with("+ "));
        client
            .write_all(format!("{}\r\n", m4_b64(&response)).as_bytes())
            .await
            .unwrap();
        assert_eq!(
            m4_read_line(&mut client).await,
            "-ERR invalid command",
            "{response:?}"
        );
        // Ошибка механизма не рвёт соединение до max_errors.
        client.write_all(b"QUIT\r\n").await.unwrap();
        assert_eq!(m4_read_line(&mut client).await, "+OK");
        drop(client);
    }
    // Ни одна некорректная попытка не дошла до auth_http/backend.
    assert_eq!(lab.seen.auth_connections.load(Ordering::SeqCst), 0);
    running.stop().await;
    lab.shutdown().await;
}

#[tokio::test]
async fn pop3_auth_cram_md5_requires_bit_and_no_initial_argument() {
    let lab = M4Lab::open().await;
    // Без бита cram-md5: greeting без salt, команда — invalid command.
    let running = M4Running::boot(&m4_mail_conf(lab.auth_addr, "")).await;
    let (mut client, greeting) = connect(&running).await;
    assert_eq!(greeting, "+OK nginr");
    client.write_all(b"AUTH CRAM-MD5\r\n").await.unwrap();
    assert_eq!(m4_read_line(&mut client).await, "-ERR invalid command");
    client.write_all(b"QUIT\r\n").await.unwrap();
    assert_eq!(m4_read_line(&mut client).await, "+OK");
    drop(client);
    running.stop().await;

    // С битом, но со стартовым аргументом: nginx принимает CRAM-MD5 ровно с
    // одним словом, поэтому `AUTH CRAM-MD5 <initial>` — invalid command.
    let running = M4Running::boot(&m4_mail_conf(lab.auth_addr, "pop3_auth cram-md5;")).await;
    let (mut client, greeting) = connect(&running).await;
    greeting_salt(&greeting);
    client
        .write_all(format!("AUTH CRAM-MD5 {}\r\n", m4_b64("alice")).as_bytes())
        .await
        .unwrap();
    assert_eq!(m4_read_line(&mut client).await, "-ERR invalid command");
    client.write_all(b"QUIT\r\n").await.unwrap();
    assert_eq!(m4_read_line(&mut client).await, "+OK");
    drop(client);
    assert_eq!(lab.seen.auth_connections.load(Ordering::SeqCst), 0);
    running.stop().await;
    lab.shutdown().await;
}

// ---------------------------------------------------------------------------
// AUTH EXTERNAL
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pop3_auth_external_prompted_and_initial_reaches_auth_http() {
    let lab = M4Lab::open().await;
    let running = M4Running::boot(&m4_mail_conf(lab.auth_addr, "pop3_auth external;")).await;

    let (mut client, greeting) = connect(&running).await;
    // external не включает salt в greeting (как nginx: только apop|cram-md5).
    assert_eq!(greeting, "+OK nginr");
    client.write_all(b"AUTH EXTERNAL\r\n").await.unwrap();
    assert_eq!(m4_read_line(&mut client).await, "+ VXNlcm5hbWU6");
    client
        .write_all(format!("{}\r\n", m4_b64("alice")).as_bytes())
        .await
        .unwrap();
    assert_eq!(
        m4_read_line(&mut client).await,
        "-ERR internal server error"
    );
    assert_eq!(lab.seen.backend(0), "");
    let request = lab.seen.request(0);
    assert_eq!(m4_header(&request, "Auth-Method"), Some("external"));
    assert_eq!(m4_header(&request, "Auth-User"), Some("alice"));
    assert_eq!(m4_header(&request, "Auth-Pass"), Some(""));
    assert_eq!(m4_header(&request, "Auth-Protocol"), Some("pop3"));
    assert_eq!(m4_header(&request, "Auth-Salt"), None);
    drop(client);

    let (mut client, _) = connect(&running).await;
    client
        .write_all(format!("AUTH EXTERNAL {}\r\n", m4_b64("alice")).as_bytes())
        .await
        .unwrap();
    assert_eq!(
        m4_read_line(&mut client).await,
        "-ERR internal server error"
    );
    let request = lab.seen.request(1);
    assert_eq!(m4_header(&request, "Auth-Method"), Some("external"));
    assert_eq!(m4_header(&request, "Auth-User"), Some("alice"));
    assert_eq!(m4_header(&request, "Auth-Pass"), Some(""));
    assert_eq!(m4_header(&request, "Auth-Salt"), None);
    drop(client);

    running.stop().await;
    lab.shutdown().await;
}

#[tokio::test]
async fn pop3_auth_external_requires_bit() {
    let lab = M4Lab::open().await;
    let running = M4Running::boot(&m4_mail_conf(lab.auth_addr, "pop3_auth plain;")).await;
    let (mut client, _) = connect(&running).await;
    client.write_all(b"AUTH EXTERNAL\r\n").await.unwrap();
    assert_eq!(m4_read_line(&mut client).await, "-ERR invalid command");
    client.write_all(b"QUIT\r\n").await.unwrap();
    assert_eq!(m4_read_line(&mut client).await, "+OK");
    drop(client);
    assert_eq!(lab.seen.auth_connections.load(Ordering::SeqCst), 0);
    running.stop().await;
    lab.shutdown().await;
}

// ---------------------------------------------------------------------------
// APOP
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pop3_apop_uses_greeting_salt_and_digest_as_is() {
    let lab = M4Lab::open().await;
    let running = M4Running::boot(&m4_mail_conf(lab.auth_addr, "pop3_auth apop;")).await;
    let (mut client, greeting) = connect(&running).await;
    let salt = greeting_salt(&greeting);

    client
        .write_all(format!("APOP alice {APOP_DIGEST}\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(
        m4_read_line(&mut client).await,
        "-ERR internal server error"
    );
    assert_eq!(lab.seen.backend(0), "");
    let request = lab.seen.request(0);
    assert_eq!(m4_header(&request, "Auth-Method"), Some("apop"));
    assert_eq!(m4_header(&request, "Auth-User"), Some("alice"));
    // Digest не пересчитывается и не нормализуется: ровно клиентская строка.
    assert_eq!(m4_header(&request, "Auth-Pass"), Some(APOP_DIGEST));
    assert_eq!(m4_header(&request, "Auth-Salt"), Some(salt.as_str()));
    assert_eq!(m4_header(&request, "Auth-Protocol"), Some("pop3"));
    assert_eq!(m4_header(&request, "Auth-Login-Attempt"), Some("1"));
    drop(client);
    running.stop().await;
    lab.shutdown().await;
}

#[tokio::test]
async fn pop3_apop_requires_bit_and_exactly_two_arguments() {
    let lab = M4Lab::open().await;
    let running = M4Running::boot(&m4_mail_conf(lab.auth_addr, "")).await;
    let (mut client, greeting) = connect(&running).await;
    assert_eq!(greeting, "+OK nginr");
    client
        .write_all(format!("APOP alice {APOP_DIGEST}\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(m4_read_line(&mut client).await, "-ERR invalid command");
    client.write_all(b"QUIT\r\n").await.unwrap();
    assert_eq!(m4_read_line(&mut client).await, "+OK");
    drop(client);
    running.stop().await;

    let running = M4Running::boot(&m4_mail_conf(lab.auth_addr, "pop3_auth apop;")).await;
    for command in [
        "APOP".to_string(),
        "APOP alice".to_string(),
        format!("APOP alice {APOP_DIGEST} extra"),
    ] {
        let (mut client, greeting) = connect(&running).await;
        greeting_salt(&greeting);
        client
            .write_all(format!("{command}\r\n").as_bytes())
            .await
            .unwrap();
        assert_eq!(
            m4_read_line(&mut client).await,
            "-ERR invalid command",
            "{command:?}"
        );
        client.write_all(b"QUIT\r\n").await.unwrap();
        assert_eq!(m4_read_line(&mut client).await, "+OK");
        drop(client);
    }
    assert_eq!(lab.seen.auth_connections.load(Ordering::SeqCst), 0);
    running.stop().await;
    lab.shutdown().await;
}

// ---------------------------------------------------------------------------
// Один salt на соединение: greeting == challenge == Auth-Salt; APOP после
// неудачной CRAM-попытки использует тот же salt.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pop3_one_salt_per_connection_across_cram_apop() {
    let lab = M4Lab::open().await;
    let running = M4Running::boot(&m4_mail_conf(lab.auth_addr, "pop3_auth apop cram-md5;")).await;
    let (mut client, greeting) = connect(&running).await;
    let salt = greeting_salt(&greeting);

    client.write_all(b"AUTH CRAM-MD5\r\n").await.unwrap();
    let challenge = m4_read_line(&mut client).await;
    let decoded = crate::access::base64_decode(challenge.strip_prefix("+ ").unwrap()).unwrap();
    assert_eq!(String::from_utf8(decoded).unwrap(), salt);
    // Неудачная попытка (digest неверной длины) не генерирует новый salt.
    client
        .write_all(format!("{}\r\n", m4_b64("alice short")).as_bytes())
        .await
        .unwrap();
    assert_eq!(m4_read_line(&mut client).await, "-ERR invalid command");

    client
        .write_all(format!("APOP alice {APOP_DIGEST}\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(
        m4_read_line(&mut client).await,
        "-ERR internal server error"
    );
    let request = lab.seen.request(0);
    assert_eq!(m4_header(&request, "Auth-Method"), Some("apop"));
    assert_eq!(m4_header(&request, "Auth-User"), Some("alice"));
    assert_eq!(m4_header(&request, "Auth-Pass"), Some(APOP_DIGEST));
    assert_eq!(m4_header(&request, "Auth-Salt"), Some(salt.as_str()));
    drop(client);
    running.stop().await;
    lab.shutdown().await;
}

// ---------------------------------------------------------------------------
// USER/PASS остаются доступны при apop/cram/external (prelude не тронут).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pop3_user_pass_still_available_with_apop_and_cram_md5() {
    let lab = M4Lab::open().await;
    let running = M4Running::boot(&m4_mail_conf(lab.auth_addr, "pop3_auth apop cram-md5;")).await;
    let (mut client, greeting) = connect(&running).await;
    greeting_salt(&greeting);
    client.write_all(b"USER alice\r\n").await.unwrap();
    assert_eq!(m4_read_line(&mut client).await, "+OK");
    client.write_all(b"PASS s3cret-mail\r\n").await.unwrap();
    assert_eq!(m4_read_line(&mut client).await, "+OK");
    assert_eq!(m4_read_line(&mut client).await, "READY");
    let request = lab.seen.request(0);
    assert_eq!(m4_header(&request, "Auth-Method"), Some("plain"));
    assert_eq!(m4_header(&request, "Auth-User"), Some("alice"));
    assert_eq!(m4_header(&request, "Auth-Pass"), Some("s3cret-mail"));
    assert_eq!(m4_header(&request, "Auth-Salt"), None);
    assert_eq!(lab.seen.backend(0), "USER alice\r\nPASS s3cret-mail\r\n");
    drop(client);
    running.stop().await;
    lab.shutdown().await;
}

// ---------------------------------------------------------------------------
// STARTTLS: greeting до TLS и challenge после TLS используют один salt.
// ---------------------------------------------------------------------------

struct M4Issued {
    cert_pem: String,
    key_pem: String,
    der: CertificateDer<'static>,
}

fn m4_issue_cert() -> M4Issued {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::KeyEncipherment,
    ];
    let cert = params.self_signed(&key).unwrap();
    M4Issued {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        der: CertificateDer::from(cert.der().to_vec()),
    }
}

fn m4_tls_connector(der: CertificateDer<'static>) -> tokio_rustls::TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der).unwrap();
    let builder = rustls::ClientConfig::builder_with_provider(crate::tls::ring_provider())
        .with_protocol_versions(&[&TLS12, &TLS13])
        .unwrap()
        .with_root_certificates(roots);
    tokio_rustls::TlsConnector::from(Arc::new(builder.with_no_client_auth()))
}

fn m4_server_name() -> ServerName<'static> {
    ServerName::try_from("localhost").unwrap()
}

#[tokio::test]
async fn pop3_salt_survives_starttls_and_auth_works_after_upgrade() {
    let lab = M4Lab::open().await;
    let issued = m4_issue_cert();
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, &issued.cert_pem).unwrap();
    std::fs::write(&key, &issued.key_pem).unwrap();
    let extra = format!(
        "pop3_auth cram-md5;\nstarttls only;\nssl_certificate \"{}\";\nssl_certificate_key \"{}\";\n",
        cert.display().to_string().replace('\\', "/"),
        key.display().to_string().replace('\\', "/"),
    );
    let running = M4Running::boot(&m4_mail_conf(lab.auth_addr, &extra)).await;

    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let greeting = m4_read_line(&mut client).await;
    let salt = greeting_salt(&greeting);

    // starttls only: до TLS AUTH/APOP запрещены (как nginx).
    client.write_all(b"AUTH CRAM-MD5\r\n").await.unwrap();
    assert_eq!(m4_read_line(&mut client).await, "-ERR invalid command");
    client.write_all(b"STLS\r\n").await.unwrap();
    assert_eq!(m4_read_line(&mut client).await, "+OK");

    let connector = m4_tls_connector(issued.der.clone());
    let mut tls = timeout(
        Duration::from_secs(4),
        connector.connect(m4_server_name(), client),
    )
    .await
    .expect("POP3 STLS handshake завис")
    .expect("POP3 STLS handshake не прошёл");

    // После upgrade приветствие не повторяется, но salt — тот же, что в нём.
    tls.write_all(b"AUTH CRAM-MD5\r\n").await.unwrap();
    let challenge = m4_read_line(&mut tls).await;
    let encoded = challenge
        .strip_prefix("+ ")
        .unwrap_or_else(|| panic!("ожидался challenge после STLS: {challenge:?}"));
    let decoded = crate::access::base64_decode(encoded).unwrap();
    assert_eq!(
        String::from_utf8(decoded).unwrap(),
        salt,
        "salt после STARTTLS должен совпадать с salt из greeting"
    );
    tls.write_all(format!("{}\r\n", m4_b64(&format!("alice {CRAM_DIGEST}"))).as_bytes())
        .await
        .unwrap();
    assert_eq!(m4_read_line(&mut tls).await, "-ERR internal server error");
    let request = lab.seen.request(0);
    assert_eq!(m4_header(&request, "Auth-Method"), Some("cram-md5"));
    assert_eq!(m4_header(&request, "Auth-User"), Some("alice"));
    assert_eq!(m4_header(&request, "Auth-Pass"), Some(CRAM_DIGEST));
    assert_eq!(m4_header(&request, "Auth-Salt"), Some(salt.as_str()));
    drop(tls);
    running.stop().await;
    lab.shutdown().await;
}
