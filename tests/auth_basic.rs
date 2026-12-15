//! HTTP Basic end-to-end для всех поддерживаемых форматов хешей:
//! `{SHA}`, `{SSHA}`, APR1, bcrypt (`$2a$`, `$2b$`, `$2y$`).

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use nginr::{load, Server};

struct Live {
    _dir: tempfile::TempDir,
    addr: SocketAddr,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl Live {
    async fn boot(text: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nginx.conf");
        std::fs::write(&path, text).unwrap();
        let config = load(&path).unwrap();
        let server = Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let token = shutdown.clone();
        let task = tokio::spawn(async move {
            server.serve(token).await.unwrap();
        });
        Self {
            _dir: dir,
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

fn slash(path: &std::path::Path) -> String {
    path.display().to_string().replace('\\', "/")
}

fn base64(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let first = u32::from(chunk[0]);
        let second = chunk.get(1).copied().map(u32::from).unwrap_or(0);
        let third = chunk.get(2).copied().map(u32::from).unwrap_or(0);
        let packed = (first << 16) | (second << 8) | third;
        out.push(ALPHABET[((packed >> 18) & 0x3f) as usize] as char);
        out.push(ALPHABET[((packed >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[((packed >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(packed & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

async fn get(addr: SocketAddr, authorization: Option<&str>) -> String {
    let mut client = TcpStream::connect(addr).await.unwrap();
    client.set_nodelay(true).unwrap();
    let header = authorization
        .map(|value| format!("Authorization: Basic {value}\r\n"))
        .unwrap_or_default();
    let request = format!("GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n{header}\r\n");
    client.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    timeout(Duration::from_secs(20), client.read_to_end(&mut response))
        .await
        .expect("таймаут HTTP Basic")
        .unwrap();
    String::from_utf8_lossy(&response).into_owned()
}

#[tokio::test]
async fn http_basic_accepts_every_hash_format_and_rejects_bad_passwords() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.html"), "OK").unwrap();
    let users = root.path().join("users");
    // Один пароль для всех пользователей; первая строка — комментарий,
    // пустые строки и CRLF тоже должны разбираться файловым парсером.
    let contents = concat!(
        "# alice and friends\n",
        "\n",
        "alice:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\r\n",
        "bob:{SSHA}yI6cZwQadOA1e+/f+T+H3eCQQhRzYWx0\n",
        "carol:$apr1$salt$Xxd1irWT9ycqoYxGFn4cb.\n",
        "dave:$2a$04$vxBN3WuUSxRJIlEEBgUH8OwzVLPFPehwntoBQZPVPjCJ15GS2Iez.\n",
        "erin:$2b$04$bg/u.WLXiP3Ges.APPpSu.3591ppTi4PWp1i9o2Z.es3tjCL/kdK6\n",
        "frank:$2y$04$bg/u.WLXiP3Ges.APPpSu.3591ppTi4PWp1i9o2Z.es3tjCL/kdK6\n",
    );
    std::fs::write(&users, contents).unwrap();
    let live = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0; root \"{}\"; auth_basic \"site\"; auth_basic_user_file \"{}\"; }} }}",
        slash(root.path()),
        slash(&users)
    ))
    .await;

    let names = ["alice", "bob", "carol", "dave", "erin", "frank"];
    for name in names {
        let good = base64(format!("{name}:password").as_bytes());
        let response = get(live.addr, Some(&good)).await;
        assert!(
            response.starts_with("HTTP/1.1 200"),
            "{name} с верным паролем: {}",
            response.lines().next().unwrap_or("")
        );
        assert!(response.ends_with("OK"), "{name}: {response}");

        let bad = base64(format!("{name}:passwore").as_bytes());
        let response = get(live.addr, Some(&bad)).await;
        assert!(
            response.starts_with("HTTP/1.1 401"),
            "{name} с неверным паролем: {}",
            response.lines().next().unwrap_or("")
        );
        assert!(
            response
                .to_ascii_lowercase()
                .contains("www-authenticate: basic realm=\"site\""),
            "{name}: {response}"
        );
        let response = get(live.addr, None).await;
        assert!(response.starts_with("HTTP/1.1 401"), "{name} без заголовка");
    }

    // Нет такого пользователя — 401, даже если пароль подходит к другим.
    let unknown = base64(b"mallory:password");
    let response = get(live.addr, Some(&unknown)).await;
    assert!(response.starts_with("HTTP/1.1 401"), "{response}");
    // Пользователь есть, но схема {PLAIN} не принимается файловым парсером;
    // это проверяется в unit-тестах, здесь — только отказ по неверной паре.
    let wrong_user = base64(b"alice:password:extra");
    let response = get(live.addr, Some(&wrong_user)).await;
    assert!(response.starts_with("HTTP/1.1 401"), "{response}");

    live.stop().await;
}

#[tokio::test]
async fn file_with_plaintext_or_unknown_scheme_fails_config_without_leaking_secret() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.html"), "OK").unwrap();
    let users = root.path().join("users");
    let secret = "s3cret-PlaintextMarker";
    std::fs::write(&users, format!("alice:{secret}\n")).unwrap();
    let conf = root.path().join("nginx.conf");
    std::fs::write(
        &conf,
        format!(
            "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0; root \"{}\"; auth_basic \"site\"; auth_basic_user_file \"{}\"; }} }}",
            slash(root.path()),
            slash(&users)
        ),
    )
    .unwrap();
    let error = match load(&conf) {
        Ok(_) => panic!("открытый пароль не должен приниматься"),
        Err(error) => error.to_string(),
    };
    assert!(!error.contains(secret), "{error}");

    std::fs::write(&users, "alice:{PLAIN}s3cret-PlaintextMarker\n").unwrap();
    let error = match load(&conf) {
        Ok(_) => panic!("{{PLAIN}} не должен приниматься"),
        Err(error) => error.to_string(),
    };
    assert!(!error.contains("s3cret-PlaintextMarker"), "{error}");
    assert!(!error.contains("PLAIN"), "{error}");
}
