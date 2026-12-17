//! P2-04 M5: IMAP AUTHENTICATE (PLAIN / LOGIN / CRAM-MD5 / EXTERNAL).
//!
//! Тесты самодостаточны: минимальные копии lab-хелперов из tests.rs
//! (mock auth_http, mock backend, Running5, read_line). Подключаются lead'ом
//! как `#[cfg(test)] mod tests_m5;` в src/mail/mod.rs. Ни один тест здесь не
//! запускался автором (это зона lead'а).

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use super::*;
use tokio::net::TcpStream;

// ---------------------------------------------------------------------------
// Минимальные helpers.
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
struct Seen5 {
    requests: Arc<Mutex<Vec<String>>>,
    backend: Arc<Mutex<Vec<u8>>>,
    hits: Arc<AtomicU32>,
}

struct Harness5 {
    auth_addr: SocketAddr,
    seen: Seen5,
    stop: CancellationToken,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Harness5 {
    async fn open() -> Self {
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let auth = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let auth_addr = auth.local_addr().unwrap();
        let seen = Seen5::default();
        let stop = CancellationToken::new();

        let stop_backend = stop.clone();
        let seen_backend = seen.clone();
        let backend_task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = stop_backend.cancelled() => break,
                    result = backend.accept() => result,
                };
                let Ok((mut socket, _)) = accepted else {
                    break;
                };
                // M7: IMAP backend сначала здоровается, затем nginr шлёт
                // `<tag> LOGIN {len}` литералами; фиксируем весь диалог и
                // последующий туннель в seen.backend.
                let _ = socket.write_all(b"* OK mock\r\n").await;
                let mut received = String::new();
                let Some(first) = m5_backend_line(&mut socket).await else {
                    continue;
                };
                let tag = first.split(' ').next().unwrap_or("a1").to_string();
                received.push_str(&first);
                received.push_str("\r\n");
                let _ = socket.write_all(b"+ \r\n").await;
                let Some(second) = m5_backend_line(&mut socket).await else {
                    continue;
                };
                received.push_str(&second);
                received.push_str("\r\n");
                let _ = socket.write_all(b"+ \r\n").await;
                let Some(third) = m5_backend_line(&mut socket).await else {
                    continue;
                };
                received.push_str(&third);
                received.push_str("\r\n");
                let _ = socket.write_all(format!("{tag} OK\r\n").as_bytes()).await;
                seen_backend
                    .backend
                    .lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .extend_from_slice(received.as_bytes());
                let _ = socket.write_all(b"READY\r\n").await;
                let mut buf = [0u8; 4096];
                let deadline = tokio::time::Instant::now() + Duration::from_millis(400);
                loop {
                    match timeout_at(deadline, socket.read(&mut buf)).await {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                        Ok(Ok(n)) => {
                            let mut guard = seen_backend
                                .backend
                                .lock()
                                .unwrap_or_else(|err| err.into_inner());
                            guard.extend_from_slice(&buf[..n]);
                        }
                    }
                }
            }
        });

        let body = format!(
            "HTTP/1.1 200 OK\r\nAuth-Status: OK\r\nAuth-Server: {}\r\nAuth-Port: {}\r\nConnection: close\r\n\r\n",
            backend_addr.ip(),
            backend_addr.port()
        )
        .into_bytes();
        let stop_auth = stop.clone();
        let seen_auth = seen.clone();
        let auth_task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = stop_auth.cancelled() => break,
                    result = auth.accept() => result,
                };
                let Ok((mut socket, _)) = accepted else {
                    break;
                };
                seen_auth.hits.fetch_add(1, Ordering::SeqCst);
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

    fn backend(&self) -> Vec<u8> {
        self.seen
            .backend
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    fn hits(&self) -> u32 {
        self.seen.hits.load(Ordering::SeqCst)
    }

    async fn stop(self) {
        self.stop.cancel();
        for task in self.tasks {
            let _ = task.await;
        }
    }
}

async fn m5_backend_line(socket: &mut TcpStream) -> Option<String> {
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

struct Running5 {
    addr: SocketAddr,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl Running5 {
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

async fn wait_for(condition: impl Fn() -> bool) {
    for _ in 0..300 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(condition(), "условие не выполнилось за 3 секунды");
}

async fn imap_connect(running: &Running5) -> TcpStream {
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    assert_eq!(read_line(&mut client).await, "* OK nginr");
    client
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

/// HMAC-MD5 (RFC 2104) только для тестов: боевой сервер digest не считает и
/// не проверяет — он передаёт его в Auth-Pass, а проверяет auth_http/backend.
fn md5_bytes(data: &[u8]) -> [u8; 16] {
    use md5::{Digest, Md5};
    let mut hasher = Md5::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest);
    out
}

fn hmac_md5_hex(key: &[u8], data: &[u8]) -> String {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..16].copy_from_slice(&md5_bytes(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for index in 0..64 {
        ipad[index] = block[index] ^ 0x36;
        opad[index] = block[index] ^ 0x5c;
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(data);
    let inner = md5_bytes(&inner);
    let mut outer = Vec::with_capacity(64 + 16);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner);
    md5_bytes(&outer)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

// ---------------------------------------------------------------------------
// Чистые helpers: base64 / PLAIN / CRAM-разбор / HMAC.
// ---------------------------------------------------------------------------

#[test]
fn imap_b64_is_strict_about_alphabet_and_padding_shape() {
    assert_eq!(imap_b64("QQ=="), Some(vec![b'A']));
    assert_eq!(imap_b64("QUJD"), Some(b"ABC".to_vec()));
    // Недостающее выравнивание допускается общим base64_decode.
    assert_eq!(imap_b64("QQ"), Some(vec![b'A']));
    for bad in [
        "", "A", "!!!", "QQ===", "QQ=A", "=QQ=", "QQ==\r\n", "QQ ==", "Q Q==", "QQ\x00", "QQ+/",
    ] {
        // "QQ+/" — валидный алфавит (просто проверяем, что он не путается с
        // мусором): ожидание для него ниже отдельное.
        if bad == "QQ+/" {
            assert!(imap_b64(bad).is_some());
        } else {
            assert!(imap_b64(bad).is_none(), "должно быть отклонено: {bad:?}");
        }
    }
    // SASL initial-response: "=" — намеренно пустой ответ, не base64-паддинг.
    assert_eq!(imap_initial_response("="), Some(Vec::new()));
    assert_eq!(imap_initial_response("QQ=="), Some(vec![b'A']));
    assert_eq!(imap_initial_response(""), None);
    assert_eq!(imap_initial_response("*"), None);
}

#[test]
fn imap_b64_encode_matches_standard_alphabet_and_padding() {
    assert_eq!(imap_b64_encode(b""), "");
    assert_eq!(imap_b64_encode(b"f"), "Zg==");
    assert_eq!(imap_b64_encode(b"fo"), "Zm8=");
    assert_eq!(imap_b64_encode(b"foo"), "Zm9v");
    assert_eq!(imap_b64_encode(b"foobar"), "Zm9vYmFy");
    assert_eq!(imap_b64_encode(&[0, 0, 0]), "AAAA");
    assert_eq!(imap_b64_encode(b"\0alice\0pass"), "AGFsaWNlAHBhc3M=");
    // no CRLF ever
    let long = imap_b64_encode(&[0xfb; 120]);
    assert_eq!(long.len(), 160);
    assert!(!long.contains('\r') && !long.contains('\n'));
}

#[test]
fn imap_plain_payload_requires_nul_separated_printable_credentials() {
    assert_eq!(
        imap_plain_payload(b"\0alice\0pass"),
        Some(("alice".into(), "pass".into()))
    );
    // Двух частей достаточно (authcid NUL passwd).
    assert_eq!(
        imap_plain_payload(b"alice\0pass"),
        Some(("alice".into(), "pass".into()))
    );
    // authzid игнорируется, берутся вторая и третья части.
    assert_eq!(
        imap_plain_payload(b"admin\0alice\0pass"),
        Some(("alice".into(), "pass".into()))
    );
    assert_eq!(
        imap_plain_payload(b"\0\0pass"),
        Some((String::new(), "pass".into()))
    );
    assert!(imap_plain_payload(b"").is_none());
    assert!(imap_plain_payload(b"alice").is_none());
    assert!(imap_plain_payload(b"a\0b\0c\0d").is_none());
    assert!(imap_plain_payload(b"\0ali\nce\0pass").is_none());
    assert!(imap_plain_payload(b"\0alice\0pa\x00ss").is_none());
    assert!(imap_plain_payload(b"\0ali\x7fce\0pass").is_none());
    assert!(imap_plain_payload(b"\0\xff\0pass").is_none());
    assert!(imap_plain_payload(b"\0alice\0p\x1fss").is_none());
}

#[test]
fn imap_cram_response_requires_exactly_32_hex_digest() {
    let hex = "b913a602c7eda7a495b4e6e7334d3890";
    assert_eq!(
        imap_cram_response(format!("alice {hex}").as_bytes()),
        Some(("alice".into(), hex.into()))
    );
    let upper = "B913A602C7EDA7A495B4E6E7334D3890";
    // Регистр не нормализуется: digest уходит в Auth-Pass как есть.
    assert_eq!(
        imap_cram_response(format!("alice {upper}").as_bytes()),
        Some(("alice".into(), upper.into()))
    );
    // Разделитель — первый пробел, поэтому имя с пробелом не проходит
    // (как nginx/POP3/SMTP); пустое имя, как и в nginx, не отвергается здесь.
    assert!(imap_cram_response(format!("al ice {hex}").as_bytes()).is_none());
    assert_eq!(
        imap_cram_response(format!(" {hex}").as_bytes()),
        Some((String::new(), hex.into()))
    );
    let too_short = &hex[..31];
    let mut too_long = hex.to_string();
    too_long.push('0');
    assert!(imap_cram_response(format!("alice {too_short}").as_bytes()).is_none());
    assert!(imap_cram_response(format!("alice {too_long}").as_bytes()).is_none());
    assert!(imap_cram_response(format!("alice {}", "g".repeat(32)).as_bytes()).is_none());
    assert!(imap_cram_response(hex.as_bytes()).is_none());
    assert!(imap_cram_response(format!("alice  {hex}").as_bytes()).is_none());
    assert!(imap_cram_response(format!("ali\nce {hex}").as_bytes()).is_none());
    assert!(imap_cram_response(format!("alice {hex}\r\n").as_bytes()).is_none());
    assert!(imap_cram_response(b"alice \xff").is_none());
}

#[test]
fn hmac_md5_matches_rfc_2202_and_rfc_2195_vectors() {
    assert_eq!(
        hmac_md5_hex(&[0x0b; 16], b"Hi There"),
        "9294727a3638bb1c13f48ef8158bfc9d"
    );
    assert_eq!(
        hmac_md5_hex(b"Jefe", b"what do ya want for nothing?"),
        "750c783e6ab0b503eaa86e310a5db738"
    );
    assert_eq!(
        hmac_md5_hex(
            b"tanstaaftanstaaf",
            b"<1896.697170952@postoffice.reston.mci.net>"
        ),
        "b913a602c7eda7a495b4e6e7334d3890"
    );
    // Ключ длиннее блока (64 байта) хешируется.
    assert_eq!(
        hmac_md5_hex(
            &[0xaa; 80],
            b"Test Using Larger Than Block-Size Key - Hash Key First"
        ),
        "6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd"
    );
}

// ---------------------------------------------------------------------------
// Runtime: конфигурация, механизмы, auth_http-поля, backend-туннель.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn imap_auth_plain_initial_continuation_and_mask_independence() {
    let h = Harness5::open().await;
    // Бит только login: PLAIN не рекламируется, но команда обязана работать;
    // LOGIN-команда/механизм тоже не гейтятся битом.
    let r = Running5::boot(&mail_conf("imap", h.auth_addr, "imap_auth login;\n")).await;
    let mut client = imap_connect(&r).await;
    client.write_all(b"a1 CAPABILITY\r\n").await.unwrap();
    assert_eq!(
        read_line(&mut client).await,
        "* CAPABILITY IMAP4 IMAP4rev1 UIDPLUS AUTH=LOGIN"
    );
    assert_eq!(read_line(&mut client).await, "a1 OK");

    let initial = imap_b64_encode(b"\0alice\0s3cret-mail");
    client
        .write_all(format!("a2 AUTHENTICATE PLAIN {initial}\r\n").as_bytes())
        .await
        .unwrap();
    // Финальный tagged OK backend буферизован и отправлен перед туннелем.
    assert_eq!(read_line(&mut client).await, "a2 OK");
    assert_eq!(read_line(&mut client).await, "READY");
    wait_for(|| h.requests().len() == 1).await;
    let first = h.requests()[0].clone();
    assert_eq!(header_of(&first, "Auth-Method"), Some("plain"));
    assert_eq!(header_of(&first, "Auth-User"), Some("alice"));
    assert_eq!(header_of(&first, "Auth-Pass"), Some("s3cret-mail"));
    assert!(header_of(&first, "Auth-Salt").is_none());
    assert_eq!(header_of(&first, "Auth-Protocol"), Some("imap"));
    assert_eq!(header_of(&first, "Auth-Login-Attempt"), Some("1"));

    // Continuation без initial: "+ " и декодированный ответ.
    let mut client2 = imap_connect(&r).await;
    client2
        .write_all(b"B1 authenticate plain\r\n")
        .await
        .unwrap();
    assert_eq!(read_line(&mut client2).await, "+ ");
    client2
        .write_all(format!("{initial}\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(read_line(&mut client2).await, "B1 OK");
    assert_eq!(read_line(&mut client2).await, "READY");
    wait_for(|| h.requests().len() == 2).await;
    let second = h.requests()[1].clone();
    assert_eq!(header_of(&second, "Auth-Method"), Some("plain"));
    assert_eq!(header_of(&second, "Auth-User"), Some("alice"));
    assert_eq!(header_of(&second, "Auth-Pass"), Some("s3cret-mail"));

    // PLAIN/LOGIN prelude — IMAP literal LOGIN с исходным тегом клиента.
    wait_for(|| {
        let backend = h.backend();
        let text = String::from_utf8_lossy(&backend);
        text.contains("a2 LOGIN {5}\r\nalice {11}\r\ns3cret-mail\r\n")
            && text.contains("B1 LOGIN {5}\r\nalice {11}\r\ns3cret-mail\r\n")
    })
    .await;

    r.stop().await;
    h.stop().await;
}

#[tokio::test]
async fn imap_auth_login_prompts_initial_username_and_escaped_password() {
    let h = Harness5::open().await;
    // Бит только cram-md5: LOGIN всё равно доступен (quirk nginx), method plain.
    let r = Running5::boot(&mail_conf("imap", h.auth_addr, "imap_auth cram-md5;\n")).await;
    let mut client = imap_connect(&r).await;
    // Невалидный base64 user при initial-response — сразу BAD, без челленджа.
    client
        .write_all(b"x0 AUTHENTICATE LOGIN !!!\r\n")
        .await
        .unwrap();
    assert_eq!(read_line(&mut client).await, "x0 BAD");

    client
        .write_all(b"x1 AUTHENTICATE LOGIN\r\n")
        .await
        .unwrap();
    assert_eq!(read_line(&mut client).await, "+ VXNlcm5hbWU6");
    client
        .write_all(format!("{}\r\n", imap_b64_encode(b"bob")).as_bytes())
        .await
        .unwrap();
    assert_eq!(read_line(&mut client).await, "+ UGFzc3dvcmQ6");
    client
        .write_all(format!("{}\r\n", imap_b64_encode(b"pw with space")).as_bytes())
        .await
        .unwrap();
    assert_eq!(read_line(&mut client).await, "x1 OK");
    assert_eq!(read_line(&mut client).await, "READY");
    wait_for(|| h.requests().len() == 1).await;
    let first = h.requests()[0].clone();
    assert_eq!(header_of(&first, "Auth-Method"), Some("plain"));
    assert_eq!(header_of(&first, "Auth-User"), Some("bob"));
    // Auth-Pass экранируется escape_mail_auth: пробел -> %20.
    let pass = header_of(&first, "Auth-Pass").expect("Auth-Pass");
    assert_eq!(percent_decode(pass), b"pw with space".to_vec());
    assert!(pass.contains("%20"));
    assert!(header_of(&first, "Auth-Salt").is_none());

    // Initial-response с именем пользователя: сразу запрос пароля.
    let mut client2 = imap_connect(&r).await;
    client2
        .write_all(format!("X2 authenticate login {}\r\n", imap_b64_encode(b"alice")).as_bytes())
        .await
        .unwrap();
    assert_eq!(read_line(&mut client2).await, "+ UGFzc3dvcmQ6");
    client2
        .write_all(format!("{}\r\n", imap_b64_encode(b"s3cret-mail")).as_bytes())
        .await
        .unwrap();
    assert_eq!(read_line(&mut client2).await, "X2 OK");
    assert_eq!(read_line(&mut client2).await, "READY");
    wait_for(|| h.requests().len() == 2).await;
    let second = h.requests()[1].clone();
    assert_eq!(header_of(&second, "Auth-Method"), Some("plain"));
    assert_eq!(header_of(&second, "Auth-User"), Some("alice"));
    assert_eq!(header_of(&second, "Auth-Pass"), Some("s3cret-mail"));

    r.stop().await;
    h.stop().await;
}

#[tokio::test]
async fn imap_auth_cram_md5_challenge_hmac_digest_salt_and_retry() {
    let h = Harness5::open().await;
    let r = Running5::boot(&mail_conf("imap", h.auth_addr, "imap_auth cram-md5;\n")).await;
    let mut client = imap_connect(&r).await;

    // initial-response для CRAM-MD5 запрещён — BAD, auth_http не трогаем.
    client
        .write_all(b"c0 AUTHENTICATE CRAM-MD5 AAAA\r\n")
        .await
        .unwrap();
    assert_eq!(read_line(&mut client).await, "c0 BAD");

    client
        .write_all(b"c1 AUTHENTICATE CRAM-MD5\r\n")
        .await
        .unwrap();
    let challenge_line = read_line(&mut client).await;
    let challenge = challenge_line
        .strip_prefix("+ ")
        .unwrap_or_else(|| panic!("ожидался challenge, получено {challenge_line:?}"));
    // Клиенту уходит base64(raw salt), а `s->salt`/Attempt.salt/Auth-Salt —
    // сырой challenge `<random.time@server_name>` без CRLF (как в nginx).
    let raw_salt = imap_b64(challenge).expect("challenge — строгий base64");
    let salt = String::from_utf8(raw_salt).expect("salt — ASCII");
    assert!(salt.starts_with('<') && salt.ends_with('>'));
    assert!(salt.contains('.') && salt.contains('@'));
    assert!(header_safe(&salt));
    assert_eq!(imap_b64_encode(salt.as_bytes()), challenge);

    // Мусорный ответ — tagged BAD, обмен завершается, соединение живёт.
    client.write_all(b"!!!\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "c1 BAD");
    // Salt один на соединение: повторная попытка получает тот же challenge.
    client
        .write_all(b"c2 AUTHENTICATE CRAM-MD5\r\n")
        .await
        .unwrap();
    assert_eq!(read_line(&mut client).await, challenge_line);
    // Digest не 32 hex — BAD.
    client
        .write_all(format!("{}\r\n", imap_b64_encode(b"alice deadbeef")).as_bytes())
        .await
        .unwrap();
    assert_eq!(read_line(&mut client).await, "c2 BAD");
    // Третий раз тот же challenge; теперь корректный HMAC-MD5 пароля.
    client
        .write_all(b"c3 AUTHENTICATE CRAM-MD5\r\n")
        .await
        .unwrap();
    assert_eq!(read_line(&mut client).await, challenge_line);
    let digest = hmac_md5_hex(b"s3cret-mail", salt.as_bytes());
    assert_eq!(digest.len(), 32);
    assert!(digest.bytes().all(|byte| byte.is_ascii_hexdigit()));
    let response = imap_b64_encode(format!("alice {digest}").as_bytes());
    client
        .write_all(format!("{response}\r\n").as_bytes())
        .await
        .unwrap();
    // M7: для CRAM-MD5 без Auth-Pass в ответе auth_http backend-reauth
    // невозможен — внутренняя ошибка, digest в backend не уходит.
    assert_eq!(read_line(&mut client).await, "* BAD internal server error");

    wait_for(|| h.requests().len() == 1).await;
    let req = h.requests()[0].clone();
    assert_eq!(header_of(&req, "Auth-Method"), Some("cram-md5"));
    assert_eq!(header_of(&req, "Auth-User"), Some("alice"));
    // В Auth-Pass уходит 32-hex digest клиента, а не пароль.
    assert_eq!(header_of(&req, "Auth-Pass"), Some(digest.as_str()));
    // Auth-Salt — RAW salt (без CRLF), а не base64(challenge).
    assert_eq!(header_of(&req, "Auth-Salt"), Some(salt.as_str()));
    assert_eq!(header_of(&req, "Auth-Protocol"), Some("imap"));
    // Для CRAM-MD5 backend-reauth — M7: prelude пустой, digest в backend не
    // попадает как «пароль».
    assert!(!String::from_utf8_lossy(&h.backend()).contains(&digest));

    // Новое соединение — новый salt (генерируется лениво на соединение).
    let mut client2 = imap_connect(&r).await;
    client2
        .write_all(b"d1 AUTHENTICATE CRAM-MD5\r\n")
        .await
        .unwrap();
    let other_line = read_line(&mut client2).await;
    assert!(other_line.starts_with("+ "));
    assert_ne!(other_line, challenge_line);
    client2.write_all(b"*\r\n").await.unwrap();
    assert_eq!(read_line(&mut client2).await, "d1 BAD");
    assert_eq!(h.hits(), 1, "аборт не должен обращаться к auth_http");

    r.stop().await;
    h.stop().await;
}

#[tokio::test]
async fn imap_auth_external_prompt_and_mask_gate() {
    let h = Harness5::open().await;
    let r = Running5::boot(&mail_conf("imap", h.auth_addr, "imap_auth external;\n")).await;
    let mut client = imap_connect(&r).await;

    // Без initial — приглашение имени, затем READY в backend.
    client
        .write_all(b"e1 AUTHENTICATE EXTERNAL\r\n")
        .await
        .unwrap();
    assert_eq!(read_line(&mut client).await, "+ VXNlcm5hbWU6");
    client
        .write_all(format!("{}\r\n", imap_b64_encode(b"cert-user")).as_bytes())
        .await
        .unwrap();
    assert_eq!(read_line(&mut client).await, "* BAD internal server error");
    wait_for(|| h.requests().len() == 1).await;
    let first = h.requests()[0].clone();
    assert_eq!(header_of(&first, "Auth-Method"), Some("external"));
    assert_eq!(header_of(&first, "Auth-User"), Some("cert-user"));
    assert_eq!(header_of(&first, "Auth-Pass"), Some(""));
    assert!(header_of(&first, "Auth-Salt").is_none());

    // Initial-response authzid.
    let mut client2 = imap_connect(&r).await;
    client2
        .write_all(
            format!(
                "e2 AUTHENTICATE EXTERNAL {}\r\n",
                imap_b64_encode(b"cert-user")
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    assert_eq!(read_line(&mut client2).await, "* BAD internal server error");
    wait_for(|| h.requests().len() == 2).await;
    let second = h.requests()[1].clone();
    assert_eq!(header_of(&second, "Auth-Method"), Some("external"));
    assert_eq!(header_of(&second, "Auth-User"), Some("cert-user"));
    assert_eq!(header_of(&second, "Auth-Pass"), Some(""));
    assert!(header_of(&second, "Auth-Salt").is_none());

    r.stop().await;
    h.stop().await;

    // Без битов external/cram-md5 эти механизмы не принимаются (tagged BAD,
    // как nginx для выключенного механизма), соединение остаётся живым,
    // auth_http не вызывается.
    let h2 = Harness5::open().await;
    let r2 = Running5::boot(&mail_conf("imap", h2.auth_addr, "imap_auth plain login;\n")).await;
    let mut client3 = imap_connect(&r2).await;
    client3
        .write_all(b"e3 AUTHENTICATE EXTERNAL\r\n")
        .await
        .unwrap();
    assert_eq!(read_line(&mut client3).await, "e3 BAD");
    client3
        .write_all(b"e4 AUTHENTICATE CRAM-MD5\r\n")
        .await
        .unwrap();
    assert_eq!(read_line(&mut client3).await, "e4 BAD");
    client3.write_all(b"e5 NOOP\r\n").await.unwrap();
    assert_eq!(read_line(&mut client3).await, "e5 OK");
    assert_eq!(h2.hits(), 0);

    r2.stop().await;
    h2.stop().await;
}

#[tokio::test]
async fn imap_auth_rejects_malformed_abort_and_unknown_mechanisms() {
    let h = Harness5::open().await;
    // Дефолтный max_errors=5 закрыл бы соединение раньше конца серии BAD/NO.
    let r = Running5::boot(&mail_conf("imap", h.auth_addr, "max_errors 50;\n")).await;
    let mut client = imap_connect(&r).await;
    for (command, reply) in [
        ("n1 AUTHENTICATE", "n1 BAD"),
        ("n2 AUTHENTICATE PLAIN !!!", "n2 BAD"),
        ("n3 AUTHENTICATE PLAIN AAAA extra", "n3 BAD"),
        ("n4 AUTHENTICATE PLAIN =", "n4 BAD"),
        ("n5 AUTHENTICATE BOGUS", "n5 BAD"),
        ("n6 AUTHENTICATE CRAM-MD5", "n6 BAD"),
        ("n7 AUTHENTICATE EXTERNAL", "n7 BAD"),
    ] {
        client
            .write_all(format!("{command}\r\n").as_bytes())
            .await
            .unwrap();
        assert_eq!(read_line(&mut client).await, reply, "команда {command}");
    }
    client.write_all(b"n8 NOOP\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "n8 OK");
    assert_eq!(h.hits(), 0, "ошибочные команды не должны звать auth_http");

    // `*` в continuation: tagged BAD с тегом исходной команды, затем обычная
    // команда снова работает. Аборт на обоих шагах LOGIN тоже.
    let mut client2 = imap_connect(&r).await;
    client2
        .write_all(b"a1 AUTHENTICATE PLAIN\r\n")
        .await
        .unwrap();
    assert_eq!(read_line(&mut client2).await, "+ ");
    client2.write_all(b"*\r\n").await.unwrap();
    assert_eq!(read_line(&mut client2).await, "a1 BAD");
    client2.write_all(b"a2 NOOP\r\n").await.unwrap();
    assert_eq!(read_line(&mut client2).await, "a2 OK");

    client2
        .write_all(b"a3 AUTHENTICATE LOGIN\r\n")
        .await
        .unwrap();
    assert_eq!(read_line(&mut client2).await, "+ VXNlcm5hbWU6");
    client2.write_all(b"*\r\n").await.unwrap();
    assert_eq!(read_line(&mut client2).await, "a3 BAD");
    // Аборт на шаге пароля.
    client2
        .write_all(b"a4 AUTHENTICATE LOGIN\r\n")
        .await
        .unwrap();
    assert_eq!(read_line(&mut client2).await, "+ VXNlcm5hbWU6");
    client2
        .write_all(format!("{}\r\n", imap_b64_encode(b"alice")).as_bytes())
        .await
        .unwrap();
    assert_eq!(read_line(&mut client2).await, "+ UGFzc3dvcmQ6");
    client2.write_all(b"*\r\n").await.unwrap();
    assert_eq!(read_line(&mut client2).await, "a4 BAD");
    // EXTERNAL с initial-response: "=" — пустой authzid (допустим), но при
    // дефолтной маске external выключен -> BAD.
    client2
        .write_all(b"a5 AUTHENTICATE EXTERNAL =\r\n")
        .await
        .unwrap();
    assert_eq!(read_line(&mut client2).await, "a5 BAD");
    client2.write_all(b"a6 NOOP\r\n").await.unwrap();
    assert_eq!(read_line(&mut client2).await, "a6 OK");
    assert_eq!(h.hits(), 0);

    r.stop().await;
    h.stop().await;
}

// ---------------------------------------------------------------------------
// M7 follow-up: salt/challenge один на соединение и переживает STARTTLS.
// ---------------------------------------------------------------------------

struct M5Issued {
    cert_pem: String,
    key_pem: String,
    der: Vec<u8>,
}

fn m5_issue_cert() -> M5Issued {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::KeyEncipherment,
    ];
    let cert = params.self_signed(&key).unwrap();
    M5Issued {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        der: cert.der().to_vec(),
    }
}

fn m5_tls_connector(der: Vec<u8>) -> tokio_rustls::TlsConnector {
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
async fn imap_cram_salt_survives_starttls_and_new_connection_gets_new_salt() {
    let h = Harness5::open().await;
    let issued = m5_issue_cert();
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, &issued.cert_pem).unwrap();
    std::fs::write(&key, &issued.key_pem).unwrap();
    let extra = format!(
        "imap_auth cram-md5;\nstarttls on;\nssl_certificate \"{}\";\nssl_certificate_key \"{}\";\n",
        cert.display().to_string().replace('\\', "/"),
        key.display().to_string().replace('\\', "/"),
    );
    let r = Running5::boot(&mail_conf("imap", h.auth_addr, &extra)).await;
    let mut client = imap_connect(&r).await;

    // Challenge до STARTTLS.
    client
        .write_all(b"c1 AUTHENTICATE CRAM-MD5\r\n")
        .await
        .unwrap();
    let first = read_line(&mut client).await;
    let encoded = first
        .strip_prefix("+ ")
        .unwrap_or_else(|| panic!("ожидался challenge: {first:?}"))
        .to_string();
    let raw_salt = String::from_utf8(imap_b64(&encoded).expect("salt — strict base64")).unwrap();
    // Неудачная попытка не меняет salt соединения.
    client.write_all(b"!!!\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "c1 BAD");

    client.write_all(b"c2 STARTTLS\r\n").await.unwrap();
    assert_eq!(read_line(&mut client).await, "c2 OK");
    let connector = m5_tls_connector(issued.der);
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut tls = timeout(Duration::from_secs(4), connector.connect(name, client))
        .await
        .expect("IMAP STARTTLS handshake завис")
        .expect("IMAP STARTTLS handshake не прошёл");

    // M7 follow-up: после upgrade тот же challenge (salt — один на соединение).
    tls.write_all(b"c3 AUTHENTICATE CRAM-MD5\r\n")
        .await
        .unwrap();
    assert_eq!(
        read_line(&mut tls).await,
        first,
        "IMAP salt после STARTTLS должен совпадать с salt до upgrade"
    );
    let digest = hmac_md5_hex(b"s3cret-mail", raw_salt.as_bytes());
    let response = imap_b64_encode(format!("alice {digest}").as_bytes());
    tls.write_all(format!("{response}\r\n").as_bytes())
        .await
        .unwrap();
    // Harness5 не присылает Auth-Pass: M7 fail-closed внутренняя ошибка.
    assert_eq!(read_line(&mut tls).await, "* BAD internal server error");
    wait_for(|| h.requests().len() == 1).await;
    let request = h.requests()[0].clone();
    assert_eq!(header_of(&request, "Auth-Method"), Some("cram-md5"));
    assert_eq!(header_of(&request, "Auth-User"), Some("alice"));
    assert_eq!(
        header_of(&request, "Auth-Salt"),
        Some(raw_salt.as_str()),
        "Auth-Salt — тот же raw salt, что был до STARTTLS"
    );
    assert_eq!(header_of(&request, "Auth-Pass"), Some(digest.as_str()));
    drop(tls);

    // Новое соединение получает новый salt.
    let mut other = imap_connect(&r).await;
    other
        .write_all(b"d1 AUTHENTICATE CRAM-MD5\r\n")
        .await
        .unwrap();
    let second = read_line(&mut other).await;
    assert!(second.starts_with("+ "), "{second:?}");
    assert_ne!(second, first, "новое соединение должно получить новый salt");
    other.write_all(b"*\r\n").await.unwrap();
    assert_eq!(read_line(&mut other).await, "d1 BAD");
    assert_eq!(
        h.requests().len(),
        1,
        "аборт не должен обращаться к auth_http"
    );

    r.stop().await;
    h.stop().await;
}
