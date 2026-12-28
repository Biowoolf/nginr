use super::*;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use crate::config::{
    Config, Endpoint, FileBase, Files, Location, LocationKind, Reply, Site, TryItem,
};

fn config(max_connections: u32, read_timeout: Duration, shutdown_timeout: Duration) -> Config {
    Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        max_connections,
        worker_processes: 1,
        max_header_bytes: 8192,
        max_body_bytes: 1024,
        max_response_body_bytes: 1024,
        header_timeout: read_timeout,
        body_timeout: read_timeout,
        write_timeout: Duration::from_secs(60),
        shutdown_timeout,
        sites: Vec::new(),
        tls: None,
        others: Vec::new(),
        challenges: crate::acme::ChallengeBoard::new(),
        acme: Vec::new(),
        zones: Arc::new(crate::access::Zones::default()),
        http_vars: Arc::new(crate::vars::HttpVars::default()),
        http2: crate::config::Http2::default(),
        http3: crate::config::Http3::default(),
        proxy_protocol: false,
        listen_backlog: None,
        listen_ipv6only: None,
        listen_reuseport: false,
        listen_rcvbuf: None,
        listen_sndbuf: None,
        listen_so_keepalive: None,
        pid_file: None,
        serve_http: true,
        stream: crate::stream::Runtime::default(),
        mail: crate::mail::Runtime::default(),
        warnings: Vec::new(),
        error_log: None,
    }
}

async fn wait_until(mut pred: impl FnMut() -> bool) {
    let start = Instant::now();
    while !pred() {
        if start.elapsed() > Duration::from_secs(2) {
            panic!("условие не наступило");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn idle_connection_closes_on_read_timeout() {
    let server = Server::bind(config(4, Duration::from_secs(1), Duration::from_secs(2)))
        .await
        .unwrap();
    let addr = server.local_addr();
    let shutdown = CancellationToken::new();
    let serve_shutdown = shutdown.clone();
    let serve = tokio::spawn(async move { server.serve(serve_shutdown).await.unwrap() });

    let mut client = TcpStream::connect(addr).await.unwrap();
    let started = Instant::now();
    let mut buf = [0u8; 1];
    let read = client.read(&mut buf).await;
    let elapsed = started.elapsed();
    match read {
        Ok(0) => {}
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
            ) => {}
        other => panic!("ожидалось закрытие, получено {other:?}"),
    }
    assert!(elapsed >= Duration::from_secs(1), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");

    shutdown.cancel();
    serve.await.unwrap();
}

#[tokio::test]
async fn shutdown_closes_open_connection_within_timeout() {
    let server = Server::bind(config(4, Duration::from_secs(60), Duration::from_secs(2)))
        .await
        .unwrap();
    let addr = server.local_addr();
    let shutdown = CancellationToken::new();
    let serve_shutdown = shutdown.clone();
    let serve = tokio::spawn(async move { server.serve(serve_shutdown).await.unwrap() });

    let mut client = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let started = Instant::now();
    shutdown.cancel();
    let mut buf = [0u8; 1];
    let _ = client.read(&mut buf).await;
    assert!(started.elapsed() < Duration::from_secs(2));
    serve.await.unwrap();
}

#[tokio::test]
async fn does_not_accept_past_connection_cap() {
    let server = Arc::new(
        Server::bind(config(1, Duration::from_secs(60), Duration::from_secs(2)))
            .await
            .unwrap(),
    );
    let addr = server.local_addr();
    let shutdown = CancellationToken::new();
    let running = Arc::clone(&server);
    let serve_shutdown = shutdown.clone();
    let serve = tokio::spawn(async move { running.serve(serve_shutdown).await.unwrap() });

    let first = TcpStream::connect(addr).await.unwrap();
    wait_until(|| server.active() == 1).await;
    let _second = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(server.active(), 1);

    drop(first);
    wait_until(|| server.active() == 1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(server.active(), 1);

    shutdown.cancel();
    serve.await.unwrap();
}

#[tokio::test]
async fn worker_processes_multiplies_connection_cap() {
    let mut cfg = config(1, Duration::from_secs(60), Duration::from_secs(2));
    cfg.worker_processes = 2;
    let server = Arc::new(Server::bind(cfg).await.unwrap());
    let addr = server.local_addr();
    let shutdown = CancellationToken::new();
    let running = Arc::clone(&server);
    let serve_shutdown = shutdown.clone();
    let serve = tokio::spawn(async move { running.serve(serve_shutdown).await.unwrap() });

    let first = TcpStream::connect(addr).await.unwrap();
    let second = TcpStream::connect(addr).await.unwrap();
    wait_until(|| server.active() == 2).await;
    let _third = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(server.active(), 2);

    drop(first);
    drop(second);
    shutdown.cancel();
    serve.await.unwrap();
}

fn files_at(path: &std::path::Path, alias: bool) -> Files {
    Files {
        base: if alias {
            FileBase::Alias(path.to_path_buf())
        } else {
            FileBase::Root(path.to_path_buf())
        },
        index: vec!["index.html".to_string()],
        try_files: vec![TryItem::Uri, TryItem::UriDir, TryItem::Status(404)],
        error_page: BTreeMap::from([(404, "/404.html".to_string())]),
    }
}

struct Fixture {
    _root: tempfile::TempDir,
    jail: std::path::PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let jail = root.path().join("jail");
        std::fs::create_dir_all(&jail).unwrap();
        std::fs::write(jail.join("index.html"), "INSIDE").unwrap();
        std::fs::write(jail.join("hello.txt"), "FILE").unwrap();
        std::fs::write(jail.join("404.html"), "ERRPAGE").unwrap();
        std::fs::write(root.path().join("secret.txt"), "SECRET").unwrap();
        Self { _root: root, jail }
    }
}

async fn exchange(addr: std::net::SocketAddr, request: &[u8]) -> String {
    let mut client = TcpStream::connect(addr).await.unwrap();
    client.write_all(request).await.unwrap();
    let read = timeout(
        Duration::from_secs(2),
        crate::http::read_response(&mut client),
    )
    .await;
    match read {
        Ok(Ok(buf)) => String::from_utf8_lossy(&buf).into_owned(),
        Ok(Err(_)) => String::new(),
        Err(_) => panic!("ответ не пришёл"),
    }
}

async fn with_files<F>(alias: bool, body_limit: u64, header_limit: u64, test: F)
where
    F: AsyncFnOnce(std::net::SocketAddr),
{
    let site = Fixture::new();
    let mut cfg = config(4, Duration::from_secs(2), Duration::from_secs(2));
    cfg.max_body_bytes = body_limit;
    cfg.max_response_body_bytes = body_limit;
    cfg.max_header_bytes = header_limit;
    cfg.sites = vec![Site {
        names: Vec::new(),
        default: true,
        extra: crate::extra::Extra::default(),
        redirect: None,
        reply: Arc::new(Reply::default()),
        locations: vec![Location {
            kind: LocationKind::Prefix {
                path: "/".to_string(),
                skip_regex: false,
            },
            files: Some(files_at(&site.jail, alias)),
            proxy: None,
            grpc: None,
            app: None,
            reply: Arc::new(Reply::default()),
            access: crate::access::Access::default(),
            script: Vec::new(),
            rewrite_log: false,
            extra: crate::extra::Extra::default(),
        }],
        access: crate::access::Access::default(),
        script: Vec::new(),
        rewrite_log: false,
    }];
    let server = Server::bind(cfg).await.unwrap();
    let addr = server.local_addr();
    let shutdown = CancellationToken::new();
    let serve_shutdown = shutdown.clone();
    let serve = tokio::spawn(async move { server.serve(serve_shutdown).await.unwrap() });
    test(addr).await;
    shutdown.cancel();
    serve.await.unwrap();
}

#[tokio::test]
async fn serves_file_and_configured_missing_page() {
    with_files(false, 1024, 8192, async |addr| {
        let index = exchange(addr, b"GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
        assert!(index.contains("200"), "{index}");
        assert!(index.contains("INSIDE"), "{index}");
        let file = exchange(addr, b"GET /hello.txt HTTP/1.1\r\nHost: t\r\n\r\n").await;
        assert!(file.contains("200"), "{file}");
        assert!(file.contains("FILE"), "{file}");
        let missing = exchange(addr, b"GET /nope HTTP/1.1\r\nHost: t\r\n\r\n").await;
        assert!(missing.contains("404"), "{missing}");
        assert!(missing.contains("ERRPAGE"), "{missing}");
        assert!(!missing.contains("SECRET"), "{missing}");
    })
    .await;
}

#[tokio::test]
async fn traversal_does_not_leave_root_or_alias() {
    for alias in [false, true] {
        with_files(alias, 1024, 8192, async |addr| {
            for path in [
                "/../secret.txt",
                "/%2e%2e/secret.txt",
                "/%2E%2E/secret.txt",
                "/%2e%2e%5Csecret.txt",
            ] {
                let request = format!("GET {path} HTTP/1.1\r\nHost: t\r\n\r\n");
                let response = exchange(addr, request.as_bytes()).await;
                assert!(!response.contains("SECRET"), "{path} -> {response}");
                assert!(!response.contains(" 200 "), "{path} -> {response}");
            }
        })
        .await;
    }
}

#[tokio::test]
async fn oversized_header_is_cut_before_the_body() {
    with_files(false, 1024, 1024, async |addr| {
        let mut request = b"GET / HTTP/1.1\r\nHost: t\r\nX-Pad: ".to_vec();
        request.extend(std::iter::repeat_n(b'a', 1200));
        request.extend(b"\r\n\r\nSECRET-BODY");
        let response = exchange(addr, &request).await;
        assert!(!response.contains("INSIDE"), "{response}");
        assert!(!response.contains("SECRET"), "{response}");
    })
    .await;
}

#[tokio::test]
async fn oversized_content_length_is_rejected_without_the_body() {
    with_files(false, 1, 8192, async |addr| {
        let response = exchange(
            addr,
            b"POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 100\r\n\r\n",
        )
        .await;
        assert!(response.contains("413"), "{response}");
        assert!(!response.contains("INSIDE"), "{response}");
    })
    .await;
}

fn plain_files(path: &std::path::Path) -> Files {
    Files {
        base: FileBase::Alias(path.to_path_buf()),
        index: vec!["index.html".to_string()],
        try_files: vec![TryItem::Uri, TryItem::UriDir, TryItem::Status(404)],
        error_page: BTreeMap::new(),
    }
}

fn prefix_location(path: &str, dir: &std::path::Path, skip_regex: bool) -> Location {
    Location {
        kind: LocationKind::Prefix {
            path: path.to_string(),
            skip_regex,
        },
        files: Some(plain_files(dir)),
        proxy: None,
        grpc: None,
        app: None,
        reply: Arc::new(Reply::default()),
        access: crate::access::Access::default(),
        script: Vec::new(),
        rewrite_log: false,
        extra: crate::extra::Extra::default(),
    }
}

#[tokio::test]
async fn request_hits_specific_location_and_default_server() {
    let root = tempfile::tempdir().unwrap();
    let def = root.path().join("def");
    let app = root.path().join("app");
    let assets = root.path().join("assets");
    let safe = root.path().join("safe");
    let exact = root.path().join("exact");
    let regex_dir = root.path().join("regex");
    for dir in [&def, &app, &assets, &safe, &exact, &regex_dir] {
        std::fs::create_dir(dir).unwrap();
    }
    std::fs::write(def.join("index.html"), "DEFAULT").unwrap();
    std::fs::write(app.join("index.html"), "APP").unwrap();
    std::fs::write(assets.join("page.html"), "ASSET").unwrap();
    std::fs::write(safe.join("a.txt"), "SAFE").unwrap();
    std::fs::write(exact.join("index.html"), "EXACT").unwrap();
    std::fs::write(regex_dir.join("note.txt"), "REGEX").unwrap();
    std::fs::write(root.path().join("secret.txt"), "SECRET").unwrap();

    let mut cfg = config(4, Duration::from_secs(2), Duration::from_secs(2));
    cfg.sites = vec![
        Site {
            names: vec!["default.test".to_string()],
            default: true,
            extra: crate::extra::Extra::default(),
            redirect: None,
            reply: Arc::new(Reply::default()),
            access: crate::access::Access::default(),
            script: Vec::new(),
            rewrite_log: false,
            locations: vec![
                prefix_location("/", &def, false),
                prefix_location("/assets", &assets, false),
                prefix_location("/safe", &safe, true),
                Location {
                    kind: LocationKind::Exact("/exact.txt".to_string()),
                    files: Some(plain_files(&exact)),
                    proxy: None,
                    grpc: None,
                    app: None,
                    reply: Arc::new(Reply::default()),
                    access: crate::access::Access::default(),
                    script: Vec::new(),
                    rewrite_log: false,
                    extra: crate::extra::Extra::default(),
                },
                Location {
                    kind: LocationKind::Regex {
                        ignore_case: false,
                        compiled: regex::Regex::new(r"\.txt$").unwrap(),
                    },
                    files: Some(Files {
                        base: FileBase::Root(regex_dir),
                        index: vec!["index.html".to_string()],
                        try_files: vec![TryItem::Uri, TryItem::UriDir, TryItem::Status(404)],
                        error_page: BTreeMap::new(),
                    }),
                    proxy: None,
                    grpc: None,
                    app: None,
                    reply: Arc::new(Reply::default()),
                    access: crate::access::Access::default(),
                    script: Vec::new(),
                    rewrite_log: false,
                    extra: crate::extra::Extra::default(),
                },
            ],
        },
        Site {
            names: vec!["app.test".to_string()],
            default: false,
            extra: crate::extra::Extra::default(),
            redirect: None,
            reply: Arc::new(Reply::default()),
            access: crate::access::Access::default(),
            script: Vec::new(),
            rewrite_log: false,
            locations: vec![prefix_location("/", &app, false)],
        },
    ];
    let server = Server::bind(cfg).await.unwrap();
    let addr = server.local_addr();
    let shutdown = CancellationToken::new();
    let serve_shutdown = shutdown.clone();
    let serve = tokio::spawn(async move { server.serve(serve_shutdown).await.unwrap() });

    let cases = [
        ("Host: other.test\r\n", "GET / HTTP/1.1\r\n", "DEFAULT"),
        ("Host: App.Test\r\n", "GET / HTTP/1.1\r\n", "APP"),
        (
            "Host: default.test\r\n",
            "GET /assets/page.html HTTP/1.1\r\n",
            "ASSET",
        ),
        (
            "Host: default.test\r\n",
            "GET /note.txt HTTP/1.1\r\n",
            "REGEX",
        ),
        (
            "Host: default.test\r\n",
            "GET /exact.txt HTTP/1.1\r\n",
            "EXACT",
        ),
        (
            "Host: default.test\r\n",
            "GET /safe/a.txt HTTP/1.1\r\n",
            "SAFE",
        ),
    ];
    for (host, request, body) in cases {
        let bytes = format!("{request}{host}\r\n");
        let response = exchange(addr, bytes.as_bytes()).await;
        assert!(response.contains(body), "{request} {host} -> {response}");
    }
    let escaped = exchange(
        addr,
        b"GET /assets/%2e%2e/secret.txt HTTP/1.1\r\nHost: default.test\r\n\r\n",
    )
    .await;
    assert!(!escaped.contains("SECRET"), "{escaped}");

    shutdown.cancel();
    serve.await.unwrap();
}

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
        let config = crate::config::load(&path).unwrap();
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

async fn raw(addr: SocketAddr, request: &[u8]) -> Vec<u8> {
    let mut client = TcpStream::connect(addr).await.unwrap();
    client.set_nodelay(true).unwrap();
    client.write_all(request).await.unwrap();
    timeout(
        Duration::from_secs(8),
        crate::http::read_response(&mut client),
    )
    .await
    .expect("таймаут")
    .unwrap_or_default()
}

fn split_message(message: &[u8]) -> (String, Vec<u8>) {
    let pos = message
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .unwrap();
    let head = String::from_utf8_lossy(&message[..pos]).to_ascii_lowercase();
    (head, message[pos + 4..].to_vec())
}

fn inflate_gzip(bytes: &[u8]) -> Vec<u8> {
    use std::io::Read;
    let mut decoder = flate2::read::GzDecoder::new(bytes);
    let mut out = Vec::new();
    decoder.read_to_end(&mut out).unwrap();
    out
}

#[tokio::test]
async fn gzip_skips_short_body_and_compresses_long_one() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("small.txt"), "short").unwrap();
    let big = "a".repeat(400);
    std::fs::write(root.path().join("big.txt"), &big).unwrap();
    let live = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ gzip on; gzip_min_length 100; gzip_types text/plain; gzip_vary on; gzip_disable Bad; server {{ listen 127.0.0.1:0; root {}; location / {{}} }} }}",
        slash(root.path())
    ))
    .await;
    let small = raw(
        live.addr,
        b"GET /small.txt HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\n\r\n",
    )
    .await;
    let (small_head, small_body) = split_message(&small);
    assert!(small_head.contains("200"), "{small_head}");
    assert!(!small_head.contains("content-encoding"), "{small_head}");
    assert_eq!(small_body, b"short");

    let plain = raw(live.addr, b"GET /big.txt HTTP/1.1\r\nHost: t\r\n\r\n").await;
    let (plain_head, plain_body) = split_message(&plain);
    assert!(!plain_head.contains("content-encoding"), "{plain_head}");
    assert!(plain_head.contains("vary:"), "{plain_head}");
    assert_eq!(plain_body, big.as_bytes());

    let started = Instant::now();
    let zipped = raw(
        live.addr,
        b"GET /big.txt HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\n\r\n",
    )
    .await;
    assert!(started.elapsed() < Duration::from_secs(2));
    let (zip_head, zip_body) = split_message(&zipped);
    assert!(zip_head.contains("content-encoding: gzip"), "{zip_head}");
    assert!(zip_head.contains("vary:"), "{zip_head}");
    assert_eq!(inflate_gzip(&zip_body), big.as_bytes());

    let old = raw(
        live.addr,
        b"GET /big.txt HTTP/1.0\r\nHost: t\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
    )
    .await;
    let (old_head, old_body) = split_message(&old);
    assert!(!old_head.contains("content-encoding"), "{old_head}");
    assert_eq!(old_body, big.as_bytes());

    let blocked = raw(
        live.addr,
        b"GET /big.txt HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\nUser-Agent: BadBot\r\n\r\n",
    )
    .await;
    let (blocked_head, blocked_body) = split_message(&blocked);
    assert!(!blocked_head.contains("content-encoding"), "{blocked_head}");
    assert_eq!(blocked_body, big.as_bytes());

    let mut client = TcpStream::connect(live.addr).await.unwrap();
    client
        .write_all(b"HEAD /big.txt HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    let end = loop {
        let n = timeout(Duration::from_secs(2), client.read(&mut tmp))
            .await
            .unwrap()
            .unwrap();
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|part| part == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
    assert!(head.contains("content-encoding: gzip"), "{head}");
    let extra = timeout(Duration::from_millis(200), client.read(&mut tmp)).await;
    let more = match extra {
        Ok(Ok(n)) => n,
        _ => 0,
    };
    assert_eq!(buf.len() - end + more, 0, "{head}");
    live.stop().await;
}

#[tokio::test]
async fn gzip_static_serves_sibling_and_keeps_dotdot_out() {
    let root = tempfile::tempdir().unwrap();
    let jail = root.path().join("jail");
    let always = root.path().join("always");
    std::fs::create_dir(&jail).unwrap();
    std::fs::create_dir(&always).unwrap();
    std::fs::write(jail.join("page.html"), b"PLAIN").unwrap();
    std::fs::write(always.join("page.html"), b"PLAIN").unwrap();
    let gz = {
        use std::io::Write;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(1));
        encoder.write_all(b"PLAIN").unwrap();
        encoder.finish().unwrap()
    };
    std::fs::write(jail.join("page.html.gz"), &gz).unwrap();
    std::fs::write(always.join("page.html.gz"), &gz).unwrap();
    std::fs::write(root.path().join("secret.txt"), b"SECRET").unwrap();
    let live = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0; location /static/ {{ alias {}; gzip_static on; }} location /always/ {{ alias {}; gzip_static always; }} }} }}",
        slash(&jail),
        slash(&always)
    ))
    .await;
    let encoded = raw(
        live.addr,
        b"GET /static/page.html HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\n\r\n",
    )
    .await;
    let (head, body) = split_message(&encoded);
    assert!(head.contains("200"), "{head}");
    assert!(head.contains("content-encoding: gzip"), "{head}");
    assert!(head.contains("text/html"), "{head}");
    assert_eq!(body, gz);
    let plain = raw(
        live.addr,
        b"GET /static/page.html HTTP/1.1\r\nHost: t\r\n\r\n",
    )
    .await;
    let (plain_head, plain_body) = split_message(&plain);
    assert!(!plain_head.contains("content-encoding"), "{plain_head}");
    assert_eq!(plain_body, b"PLAIN");
    let forced = raw(
        live.addr,
        b"GET /always/page.html HTTP/1.1\r\nHost: t\r\n\r\n",
    )
    .await;
    let (forced_head, forced_body) = split_message(&forced);
    assert!(
        forced_head.contains("content-encoding: gzip"),
        "{forced_head}"
    );
    assert_eq!(forced_body, gz);
    for path in ["/static/../secret.txt", "/static/%2e%2e/secret.txt"] {
        let response = raw(
            live.addr,
            format!("GET {path} HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\n\r\n").as_bytes(),
        )
        .await;
        let text = String::from_utf8_lossy(&response);
        assert!(!text.contains("SECRET"), "{path} -> {text}");
        assert!(!text.contains(" 200 "), "{path} -> {text}");
    }
    live.stop().await;
}

#[tokio::test]
async fn gzip_static_sendfile_serves_compressed_bytes() {
    let root = tempfile::tempdir().unwrap();
    let plain = b"GZIP-STATIC-SENDFILE-BODY-0123456789";
    let gz = {
        use std::io::Write;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(1));
        encoder.write_all(plain).unwrap();
        encoder.finish().unwrap()
    };
    std::fs::write(root.path().join("page.txt"), plain).unwrap();
    std::fs::write(root.path().join("page.txt.gz"), &gz).unwrap();
    let live = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ sendfile on; server {{ listen 127.0.0.1:0; root {}; gzip_static on; }} }}",
        slash(root.path())
    ))
    .await;
    let encoded = raw(
        live.addr,
        b"GET /page.txt HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
    )
    .await;
    let (head, body) = split_message(&encoded);
    assert!(head.contains("200"), "{head}");
    assert!(head.contains("content-encoding: gzip"), "{head}");
    assert!(
        head.contains(&format!("content-length: {}", gz.len())),
        "{head}"
    );
    assert_eq!(body, gz);
    live.stop().await;
}

#[tokio::test]
async fn range_outside_file_is_416_and_one_range_is_206() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("off")).unwrap();
    std::fs::write(root.path().join("data.txt"), b"0123456789").unwrap();
    std::fs::write(root.path().join("off").join("data.txt"), b"0123456789").unwrap();
    let live = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0; root {}; max_ranges 1; location / {{}} location /off {{ max_ranges 0; }} }} }}",
        slash(root.path())
    ))
    .await;
    let missing = raw(
        live.addr,
        b"GET /data.txt HTTP/1.1\r\nHost: t\r\nRange: bytes=10-20\r\n\r\n",
    )
    .await;
    let (head, _) = split_message(&missing);
    assert!(head.contains("416"), "{head}");
    assert!(head.contains("content-range: bytes */10"), "{head}");
    let slice = raw(
        live.addr,
        b"GET /data.txt HTTP/1.1\r\nHost: t\r\nRange: bytes=2-5\r\n\r\n",
    )
    .await;
    let (slice_head, slice_body) = split_message(&slice);
    assert!(slice_head.contains("206"), "{slice_head}");
    assert_eq!(slice_body, b"2345");
    let tail = raw(
        live.addr,
        b"GET /data.txt HTTP/1.1\r\nHost: t\r\nRange: bytes=8-\r\n\r\n",
    )
    .await;
    assert_eq!(split_message(&tail).1, b"89");
    let suffix = raw(
        live.addr,
        b"GET /data.txt HTTP/1.1\r\nHost: t\r\nRange: bytes=-3\r\n\r\n",
    )
    .await;
    assert_eq!(split_message(&suffix).1, b"789");
    let many = raw(
        live.addr,
        b"GET /data.txt HTTP/1.1\r\nHost: t\r\nRange: bytes=0-1,2-3\r\n\r\n",
    )
    .await;
    let (many_head, many_body) = split_message(&many);
    assert!(many_head.contains("200"), "{many_head}");
    assert_eq!(many_body, b"0123456789");
    let off = raw(
        live.addr,
        b"GET /off/data.txt HTTP/1.1\r\nHost: t\r\nRange: bytes=0-1\r\n\r\n",
    )
    .await;
    let (off_head, off_body) = split_message(&off);
    assert!(off_head.contains("200"), "{off_head}");
    assert_eq!(off_body, b"0123456789");
    live.stop().await;
}

#[tokio::test]
async fn send_timeout_cuts_a_slow_client() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("blob.bin");
    let size = 8 * 1024 * 1024;
    std::fs::File::create(&file).unwrap().set_len(size).unwrap();
    let live = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ send_timeout 1s; server {{ listen 127.0.0.1:0; root {}; location / {{}} }} }}",
        slash(root.path())
    ))
    .await;
    let mut client = TcpStream::connect(live.addr).await.unwrap();
    client.set_nodelay(true).unwrap();
    let started = Instant::now();
    client
        .write_all(b"GET /blob.bin HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut tmp = [0u8; 1024];
    let mut got = 0usize;
    loop {
        let n = timeout(Duration::from_secs(2), client.read(&mut tmp))
            .await
            .unwrap()
            .unwrap_or(0);
        if n == 0 {
            break;
        }
        got += n;
        if tmp[..n].windows(4).any(|part| part == b"\r\n\r\n") || got > 2048 {
            break;
        }
    }
    assert!(got > 0, "ответ не начался");
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let mut ended = false;
    loop {
        match timeout(Duration::from_millis(400), client.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {
                ended = true;
                break;
            }
            Ok(Ok(n)) => got += n,
            Err(_) => break,
        }
        if got >= size as usize {
            break;
        }
    }
    assert!(ended, "соединение не оборвалось, получено {got}");
    assert!(got < size as usize, "файл ушёл целиком, получено {got}");
    assert!(
        started.elapsed() >= Duration::from_millis(1000),
        "{:?}",
        started.elapsed()
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    live.stop().await;
}

#[tokio::test]
async fn limit_rate_delays_a_few_kilobytes() {
    let root = tempfile::tempdir().unwrap();
    let payload = vec![b'x'; 4096];
    std::fs::write(root.path().join("slow.bin"), &payload).unwrap();
    std::fs::write(root.path().join("fast.bin"), &payload).unwrap();
    let live = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0; root {}; location /slow.bin {{ limit_rate 2k; }} location /fast.bin {{ limit_rate 2k; limit_rate_after 4k; }} }} }}",
        slash(root.path())
    ))
    .await;
    let started = Instant::now();
    let slow = raw(live.addr, b"GET /slow.bin HTTP/1.1\r\nHost: t\r\n\r\n").await;
    let slow_elapsed = started.elapsed();
    let (slow_head, slow_body) = split_message(&slow);
    assert!(slow_head.contains("200"), "{slow_head}");
    assert_eq!(slow_body, payload);
    assert!(
        slow_elapsed >= Duration::from_millis(1700),
        "{slow_elapsed:?}"
    );
    assert!(slow_elapsed < Duration::from_secs(6), "{slow_elapsed:?}");
    let started = Instant::now();
    let fast = raw(live.addr, b"GET /fast.bin HTTP/1.1\r\nHost: t\r\n\r\n").await;
    let fast_elapsed = started.elapsed();
    assert_eq!(split_message(&fast).1, payload);
    assert!(
        fast_elapsed < Duration::from_millis(800),
        "{fast_elapsed:?}"
    );
    live.stop().await;
}

#[tokio::test]
async fn keepalive_serves_two_requests_and_honors_close() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.html"), "HOME").unwrap();
    let live = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ keepalive_requests 2; keepalive_timeout 2s; server {{ listen 127.0.0.1:0; root {}; location / {{}} location /bye {{ keepalive_timeout 0; }} }} }}",
        slash(root.path())
    ))
    .await;
    let mut socket = TcpStream::connect(live.addr).await.unwrap();
    socket
        .write_all(b"GET / HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .unwrap();
    let first = timeout(
        Duration::from_secs(2),
        crate::http::read_response(&mut socket),
    )
    .await
    .unwrap()
    .unwrap();
    let first_text = String::from_utf8_lossy(&first).to_ascii_lowercase();
    assert!(first_text.contains("200"), "{first_text}");
    assert!(first_text.contains("home"), "{first_text}");
    assert!(!first_text.contains("connection: close"), "{first_text}");
    socket
        .write_all(b"GET / HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .unwrap();
    let second = timeout(
        Duration::from_secs(2),
        crate::http::read_response(&mut socket),
    )
    .await
    .unwrap()
    .unwrap();
    let second_text = String::from_utf8_lossy(&second).to_ascii_lowercase();
    assert!(second_text.contains("200"), "{second_text}");
    assert!(second_text.contains("home"), "{second_text}");
    assert!(second_text.contains("connection: close"), "{second_text}");

    let mut closing = TcpStream::connect(live.addr).await.unwrap();
    closing
        .write_all(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let closed = timeout(
        Duration::from_secs(2),
        crate::http::read_response(&mut closing),
    )
    .await
    .unwrap()
    .unwrap();
    let closed_text = String::from_utf8_lossy(&closed).to_ascii_lowercase();
    assert!(closed_text.contains("connection: close"), "{closed_text}");
    let mut tmp = [0u8; 8];
    let again = timeout(Duration::from_secs(1), closing.read(&mut tmp)).await;
    assert!(
        matches!(again, Ok(Ok(0)) | Ok(Err(_)) | Err(_)),
        "{again:?}"
    );

    let bye = raw(live.addr, b"GET /bye/ HTTP/1.1\r\nHost: t\r\n\r\n").await;
    let bye_text = String::from_utf8_lossy(&bye).to_ascii_lowercase();
    assert!(bye_text.contains("connection: close"), "{bye_text}");
    live.stop().await;
}

#[tokio::test]
async fn add_header_replaces_inherits_and_respects_always() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("keep")).unwrap();
    std::fs::write(root.path().join("index.html"), "HOME").unwrap();
    std::fs::write(root.path().join("keep").join("a.txt"), "K").unwrap();
    let live = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ add_header X-Http from-http; server {{ listen 127.0.0.1:0; root {}; add_header X-Srv from-srv; location / {{ add_header X-Loc from-loc; }} location /keep/ {{ add_header_inherit merge; add_header X-Loc from-loc; }} location /err/ {{ add_header X-Err from-err always; }} }} }}",
        slash(root.path())
    ))
    .await;
    let ok = raw(live.addr, b"GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
    let ok_text = String::from_utf8_lossy(&ok).to_ascii_lowercase();
    assert!(ok_text.contains("200"), "{ok_text}");
    assert!(ok_text.contains("x-loc: from-loc"), "{ok_text}");
    assert!(!ok_text.contains("x-srv:"), "{ok_text}");
    assert!(!ok_text.contains("from-http"), "{ok_text}");
    let missing = raw(live.addr, b"GET /missing HTTP/1.1\r\nHost: t\r\n\r\n").await;
    let missing_text = String::from_utf8_lossy(&missing).to_ascii_lowercase();
    assert!(missing_text.contains("404"), "{missing_text}");
    assert!(!missing_text.contains("x-loc:"), "{missing_text}");
    let merged = raw(live.addr, b"GET /keep/a.txt HTTP/1.1\r\nHost: t\r\n\r\n").await;
    let merged_text = String::from_utf8_lossy(&merged).to_ascii_lowercase();
    assert!(merged_text.contains("x-loc: from-loc"), "{merged_text}");
    assert!(merged_text.contains("x-srv: from-srv"), "{merged_text}");
    assert!(!merged_text.contains("from-http"), "{merged_text}");
    let err = raw(live.addr, b"GET /err/nope HTTP/1.1\r\nHost: t\r\n\r\n").await;
    let err_text = String::from_utf8_lossy(&err).to_ascii_lowercase();
    assert!(err_text.contains("404"), "{err_text}");
    assert!(err_text.contains("x-err: from-err"), "{err_text}");
    live.stop().await;
}

async fn raw_until_close(addr: SocketAddr, request: &[u8]) -> Vec<u8> {
    let mut client = TcpStream::connect(addr).await.unwrap();
    client.write_all(request).await.unwrap();
    let mut raw = Vec::new();
    timeout(Duration::from_secs(3), client.read_to_end(&mut raw))
        .await
        .unwrap()
        .unwrap();
    raw
}

#[tokio::test]
async fn add_trailer_is_sent_after_the_chunked_body() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.html"), "HOME").unwrap();
    let live = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0; root {}; location / {{ add_trailer X-End from-loc; }} }} }}",
        slash(root.path())
    ))
    .await;
    let ok = raw_until_close(
        live.addr,
        b"GET / HTTP/1.1\r\nHost: t\r\nTE: trailers\r\nConnection: close\r\n\r\n",
    )
    .await;
    let ok_text = String::from_utf8_lossy(&ok).to_ascii_lowercase();
    assert!(ok_text.contains("200"), "{ok_text}");
    assert!(ok_text.contains("transfer-encoding: chunked"), "{ok_text}");
    assert!(!ok_text.contains("content-length:"), "{ok_text}");
    assert!(ok_text.contains("x-end: from-loc"), "{ok_text}");
    let missing = raw_until_close(
        live.addr,
        b"GET /missing HTTP/1.1\r\nHost: t\r\nTE: trailers\r\nConnection: close\r\n\r\n",
    )
    .await;
    let missing_text = String::from_utf8_lossy(&missing).to_ascii_lowercase();
    assert!(missing_text.contains("404"), "{missing_text}");
    assert!(!missing_text.contains("x-end:"), "{missing_text}");
    live.stop().await;
}

#[tokio::test]
async fn proxy_pass_trailers_off_drops_upstream_trailers_and_on_keeps_them() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Up\r\nConnection: close\r\n\r\n4\r\nbody\r\n0\r\nX-Up: from-up\r\n\r\n",
                    )
                    .await;
            });
        }
    });
    let off = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0; location / {{ proxy_pass http://127.0.0.1:{port}; proxy_http_version 1.1; }} }} }}"
    ))
    .await;
    let dropped = raw_until_close(
        off.addr,
        b"GET / HTTP/1.1\r\nHost: t\r\nTE: trailers\r\nConnection: close\r\n\r\n",
    )
    .await;
    let dropped_text = String::from_utf8_lossy(&dropped).to_ascii_lowercase();
    assert!(dropped_text.contains("200"), "{dropped_text}");
    assert!(dropped_text.contains("body"), "{dropped_text}");
    assert!(!dropped_text.contains("x-up:"), "{dropped_text}");
    off.stop().await;

    let on = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0; location / {{ proxy_pass http://127.0.0.1:{port}; proxy_http_version 1.1; proxy_pass_trailers on; }} }} }}"
    ))
    .await;
    let kept = raw_until_close(
        on.addr,
        b"GET / HTTP/1.1\r\nHost: t\r\nTE: trailers\r\nConnection: close\r\n\r\n",
    )
    .await;
    let kept_text = String::from_utf8_lossy(&kept).to_ascii_lowercase();
    assert!(kept_text.contains("200"), "{kept_text}");
    assert!(kept_text.contains("x-up: from-up"), "{kept_text}");
    on.stop().await;
}

#[tokio::test]
async fn add_trailer_survives_limit_rate_and_add_after_body() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("tail.html"), "TAIL").unwrap();
    std::fs::create_dir(root.path().join("rate")).unwrap();
    std::fs::write(root.path().join("rate").join("index.html"), "HOME").unwrap();
    std::fs::create_dir(root.path().join("add")).unwrap();
    std::fs::write(root.path().join("add").join("index.html"), "HOME").unwrap();
    let live = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0; root {}; location /rate/ {{ add_trailer X-End from-loc; limit_rate 1m; }} location /add/ {{ add_trailer X-End from-loc; add_after_body /tail.html; }} }} }}",
        slash(root.path())
    ))
    .await;
    let rate = raw_until_close(
        live.addr,
        b"GET /rate/ HTTP/1.1\r\nHost: t\r\nTE: trailers\r\nConnection: close\r\n\r\n",
    )
    .await;
    let rate_text = String::from_utf8_lossy(&rate).to_ascii_lowercase();
    assert!(rate_text.contains("x-end: from-loc"), "{rate_text}");
    let added = raw_until_close(
        live.addr,
        b"GET /add/ HTTP/1.1\r\nHost: t\r\nTE: trailers\r\nConnection: close\r\n\r\n",
    )
    .await;
    let added_text = String::from_utf8_lossy(&added).to_ascii_lowercase();
    assert!(
        added_text.contains("hometail") || added_text.contains("home"),
        "{added_text}"
    );
    assert!(added_text.contains("x-end: from-loc"), "{added_text}");
    live.stop().await;
}

#[tokio::test]
async fn proxy_slice_and_limit_rate_follow_proxy_pass_trailers() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                if req.contains("range:") {
                    let start = req
                        .split("range: bytes=")
                        .nth(1)
                        .and_then(|rest| rest.split('-').next())
                        .and_then(|value| value.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    let body = b"body";
                    let end = (start + 2).min(body.len());
                    let slice = &body[start..end];
                    let last = end.saturating_sub(1);
                    let mut response = format!(
                        "HTTP/1.1 206 Partial Content\r\nTransfer-Encoding: chunked\r\nTrailer: X-Up\r\nContent-Range: bytes {start}-{last}/4\r\nConnection: close\r\n\r\n{:x}\r\n",
                        slice.len()
                    )
                    .into_bytes();
                    response.extend_from_slice(slice);
                    response.extend_from_slice(b"\r\n0\r\nX-Up: from-up\r\n\r\n");
                    let _ = socket.write_all(&response).await;
                } else {
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Up\r\nConnection: close\r\n\r\n4\r\nbody\r\n0\r\nX-Up: from-up\r\n\r\n",
                        )
                        .await;
                }
            });
        }
    });
    let off = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0; location / {{ slice 16; proxy_pass http://127.0.0.1:{port}; proxy_http_version 1.1; }} }} }}"
    ))
    .await;
    let dropped = raw_until_close(
        off.addr,
        b"GET / HTTP/1.1\r\nHost: t\r\nTE: trailers\r\nConnection: close\r\n\r\n",
    )
    .await;
    let dropped_text = String::from_utf8_lossy(&dropped).to_ascii_lowercase();
    assert!(dropped_text.contains("body"), "{dropped_text}");
    assert!(!dropped_text.contains("x-up:"), "{dropped_text}");
    off.stop().await;

    let on = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0; location / {{ slice 2; limit_rate 1m; proxy_pass http://127.0.0.1:{port}; proxy_http_version 1.1; proxy_pass_trailers on; }} }} }}"
    ))
    .await;
    let kept = raw_until_close(
        on.addr,
        b"GET / HTTP/1.1\r\nHost: t\r\nTE: trailers\r\nConnection: close\r\n\r\n",
    )
    .await;
    let kept_text = String::from_utf8_lossy(&kept).to_ascii_lowercase();
    assert!(kept_text.contains("x-up: from-up"), "{kept_text}");
    on.stop().await;
}

#[tokio::test]
async fn add_header_inherit_merge_order_and_duplicates_on_h1_and_h2() {
    let root = tempfile::tempdir().unwrap();
    for name in ["", "merge", "off", "offown", "on"] {
        let dir = if name.is_empty() {
            root.path().to_path_buf()
        } else {
            root.path().join(name)
        };
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("index.html"), "HOME").unwrap();
    }
    let config = |h2: &str| {
        format!(
            "events {{ worker_connections 16; }} http {{ add_header X-Http from-http; server {{ listen 127.0.0.1:0{h2}; root {}; add_header X-Srv from-srv; add_header X-Dup from-srv; location / {{ add_header X-Loc from-loc; }} location /merge/ {{ add_header_inherit merge; add_header X-Loc from-loc; add_header X-Loc2 from-loc2; add_header X-Dup from-loc; }} location /off/ {{ add_header_inherit off; }} location /offown/ {{ add_header_inherit off; add_header X-Own own; }} location /on/ {{ add_header_inherit on; }} }} }}",
            slash(root.path())
        )
    };

    let h1 = Live::boot(&config("")).await;
    let merged = raw(h1.addr, b"GET /merge/ HTTP/1.1\r\nHost: t\r\n\r\n").await;
    let (head, body) = split_message(&merged);
    assert_eq!(body, b"HOME");
    assert!(!head.contains("x-http:"), "{head}");
    let loc = head.find("x-loc: from-loc").expect(&head);
    let loc2 = head.find("x-loc2: from-loc2").expect(&head);
    let dup_loc = head.find("x-dup: from-loc").expect(&head);
    let srv = head.find("x-srv: from-srv").expect(&head);
    let dup_srv = head.find("x-dup: from-srv").expect(&head);
    // Разные имена идут в порядке merge: собственные location, затем server.
    // HeaderMap группирует значения одинаковых имён у первого вхождения, но
    // их порядок внутри имени — сначала location, затем server.
    assert!(loc < loc2 && loc2 < srv, "{head}");
    assert!(dup_loc < dup_srv, "{head}");
    assert_eq!(head.matches("x-dup:").count(), 2, "{head}");
    let off = raw(h1.addr, b"GET /off/ HTTP/1.1\r\nHost: t\r\n\r\n").await;
    let (head, body) = split_message(&off);
    assert_eq!(body, b"HOME");
    assert!(!head.contains("x-srv:"), "{head}");
    assert!(!head.contains("x-dup:"), "{head}");
    assert!(!head.contains("x-loc:"), "{head}");
    let offown = raw(h1.addr, b"GET /offown/ HTTP/1.1\r\nHost: t\r\n\r\n").await;
    let (head, _) = split_message(&offown);
    assert!(head.contains("x-own: own"), "{head}");
    assert!(!head.contains("x-srv:"), "{head}");
    let on = raw(h1.addr, b"GET /on/ HTTP/1.1\r\nHost: t\r\n\r\n").await;
    let (head, _) = split_message(&on);
    assert!(head.contains("x-srv: from-srv"), "{head}");
    assert!(head.contains("x-dup: from-srv"), "{head}");
    assert!(!head.contains("x-http:"), "{head}");
    h1.stop().await;

    let h2 = Live::boot(&config(" http2")).await;
    let tcp = TcpStream::connect(h2.addr).await.unwrap();
    let (mut client, conn) = h2::client::handshake(tcp).await.unwrap();
    let driver = tokio::spawn(conn);
    let request = hyper::Request::builder().uri("/merge/").body(()).unwrap();
    let (response, _send) = client.send_request(request, true).unwrap();
    let response = timeout(Duration::from_secs(3), response)
        .await
        .expect("h2 timeout")
        .unwrap();
    assert_eq!(response.status(), hyper::StatusCode::OK);
    assert!(!response.headers().contains_key("x-http"));
    assert_eq!(
        response.headers().get("x-loc").unwrap().to_str().unwrap(),
        "from-loc"
    );
    assert_eq!(
        response.headers().get("x-srv").unwrap().to_str().unwrap(),
        "from-srv"
    );
    let dup: Vec<&str> = response
        .headers()
        .get_all("x-dup")
        .iter()
        .map(|value| value.to_str().unwrap())
        .collect();
    assert_eq!(dup, vec!["from-loc", "from-srv"]);
    let mut body = response.into_body();
    let mut data = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        data.extend_from_slice(&chunk);
        let _ = body.flow_control().release_capacity(chunk.len());
    }
    assert_eq!(data, b"HOME");
    drop(body);
    drop(client);
    driver.abort();
    let _ = driver.await;
    h2.stop().await;
}

#[tokio::test]
async fn gzip_proxied_any_compresses_and_off_does_not() {
    let body = "p".repeat(80);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let payload = body.clone();
    tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut buf = [0u8; 2048];
            let _ = timeout(Duration::from_secs(2), socket.read(&mut buf)).await;
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            let _ = socket.write_all(header.as_bytes()).await;
            let _ = socket.write_all(payload.as_bytes()).await;
        }
    });
    let off = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ gzip on; gzip_min_length 20; gzip_proxied off; proxy_connect_timeout 2s; proxy_read_timeout 2s; proxy_send_timeout 2s; server {{ listen 127.0.0.1:0; location / {{ proxy_pass http://{upstream}; }} }} }}"
    ))
    .await;
    let plain = raw(
        off.addr,
        b"GET / HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\n\r\n",
    )
    .await;
    let (plain_head, plain_body) = split_message(&plain);
    assert!(plain_head.contains("200"), "{plain_head}");
    assert!(!plain_head.contains("content-encoding"), "{plain_head}");
    assert_eq!(plain_body, body.as_bytes());
    off.stop().await;
    let on = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ gzip on; gzip_min_length 20; gzip_proxied any; proxy_connect_timeout 2s; proxy_read_timeout 2s; proxy_send_timeout 2s; server {{ listen 127.0.0.1:0; location / {{ proxy_pass http://{upstream}; }} }} }}"
    ))
    .await;
    let zipped = raw(
        on.addr,
        b"GET / HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\n\r\n",
    )
    .await;
    let (zip_head, zip_body) = split_message(&zipped);
    assert!(zip_head.contains("content-encoding: gzip"), "{zip_head}");
    assert_eq!(inflate_gzip(&zip_body), body.as_bytes());
    on.stop().await;
}

fn ask(path: &str, extra: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n{extra}\r\n").into_bytes()
}

fn rooted(root: &std::path::Path, inside: &str) -> String {
    let root = slash(root);
    format!(
        "events {{ worker_connections 32; }} http {{ server {{ listen 127.0.0.1:0; root {root}; {inside} }} }}"
    )
}

#[tokio::test]
async fn untrusted_peer_cannot_spoof_and_trusted_peer_can() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.html"), "OK").unwrap();
    let blocked = Live::boot(&rooted(
        root.path(),
        "set_real_ip_from 10.0.0.0/8; real_ip_header X-Forwarded-For; allow 1.2.3.4; deny all; location / {}",
    ))
    .await;
    let spoof = raw(blocked.addr, &ask("/", "X-Forwarded-For: 1.2.3.4\r\n")).await;
    let (head, _) = split_message(&spoof);
    assert!(head.contains("403"), "{head}");
    blocked.stop().await;

    let trusted = Live::boot(&rooted(
        root.path(),
        "set_real_ip_from 127.0.0.1; real_ip_header X-Forwarded-For; allow 1.2.3.4; deny all; location / {}",
    ))
    .await;
    let ok = raw(trusted.addr, &ask("/", "X-Forwarded-For: 1.2.3.4\r\n")).await;
    let (head, body) = split_message(&ok);
    assert!(head.contains("200"), "{head}");
    assert_eq!(body, b"OK");
    let ignored = raw(trusted.addr, &ask("/", "X-Forwarded-For: 9.9.9.9\r\n")).await;
    let (head, _) = split_message(&ignored);
    assert!(head.contains("403"), "{head}");
    let bad = raw(trusted.addr, &ask("/", "X-Forwarded-For: 1.2.3.4/32\r\n")).await;
    assert!(
        split_message(&bad).0.contains("403"),
        "битый заголовок не подменяет адрес"
    );
    trusted.stop().await;

    let recursive = Live::boot(&rooted(
        root.path(),
        "set_real_ip_from 127.0.0.1; set_real_ip_from 10.0.0.0/8; real_ip_header X-Forwarded-For; real_ip_recursive on; allow 1.2.3.4; deny all; location / {}",
    ))
    .await;
    let walked = raw(
        recursive.addr,
        &ask("/", "X-Forwarded-For: 1.2.3.4, 10.1.1.1\r\n"),
    )
    .await;
    assert!(
        split_message(&walked).0.contains("200"),
        "{}",
        split_message(&walked).0
    );
    recursive.stop().await;
    let rightmost = Live::boot(&rooted(
        root.path(),
        "set_real_ip_from 127.0.0.1; real_ip_header X-Forwarded-For; allow 10.1.1.1; deny all; location / {}",
    ))
    .await;
    let edge = raw(
        rightmost.addr,
        &ask("/", "X-Forwarded-For: 1.2.3.4, 10.1.1.1\r\n"),
    )
    .await;
    assert!(split_message(&edge).0.contains("200"), "правый адрес");
    rightmost.stop().await;
}

#[tokio::test]
async fn limit_req_keys_follow_trusted_forwarded_addresses() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.html"), "OK").unwrap();
    let live = Live::boot(&format!(
        "events {{ worker_connections 32; }} http {{ limit_req_zone $binary_remote_addr zone=one:1m rate=1r/s; server {{ listen 127.0.0.1:0; root {}; set_real_ip_from 127.0.0.1; real_ip_header X-Forwarded-For; location / {{ limit_req zone=one burst=0 nodelay; }} }} }}",
        slash(root.path())
    ))
    .await;
    let first = raw(live.addr, &ask("/", "X-Forwarded-For: 1.2.3.4\r\n")).await;
    let (head, _) = split_message(&first);
    assert!(head.contains("200"), "{head}");
    let again = raw(live.addr, &ask("/", "X-Forwarded-For: 1.2.3.4\r\n")).await;
    let (head, _) = split_message(&again);
    assert!(head.contains("503"), "{head}");
    let other = raw(live.addr, &ask("/", "X-Forwarded-For: 5.6.7.8\r\n")).await;
    let (head, _) = split_message(&other);
    assert!(head.contains("200"), "{head}");
    live.stop().await;
}

#[tokio::test]
async fn allow_deny_matches_first_rule_and_does_not_read_the_body() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.html"), "OK").unwrap();
    let live = Live::boot(&rooted(
        root.path(),
        "set_real_ip_from 127.0.0.1; real_ip_header X-Real-IP; location / { deny 2001:db8::2; allow 2001:db8::/32; allow 10.1.2.4; deny 10.1.2.3; allow 10.0.0.0/8; }",
    ))
    .await;
    let v6 = raw(live.addr, &ask("/", "X-Real-IP: 2001:db8::1\r\n")).await;
    assert!(
        split_message(&v6).0.contains("200"),
        "{}",
        split_message(&v6).0
    );
    let denied_v6 = raw(live.addr, &ask("/", "X-Real-IP: 2001:db8::2\r\n")).await;
    assert!(split_message(&denied_v6).0.contains("403"));
    let cidr = raw(live.addr, &ask("/", "X-Real-IP: 10.2.0.1\r\n")).await;
    assert!(split_message(&cidr).0.contains("200"));
    let first = raw(live.addr, &ask("/", "X-Real-IP: 10.1.2.3\r\n")).await;
    assert!(split_message(&first).0.contains("403"));
    let peer = raw(live.addr, &ask("/", "")).await;
    assert!(
        split_message(&peer).0.contains("200"),
        "нет совпадения — пускаем"
    );
    live.stop().await;

    let closed = Live::boot(&rooted(root.path(), "location / { deny all; }")).await;
    let mut client = TcpStream::connect(closed.addr).await.unwrap();
    client
        .write_all(
            b"POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let response = timeout(
        Duration::from_secs(2),
        crate::http::read_response(&mut client),
    )
    .await
    .expect("403 без чтения тела")
    .unwrap();
    let text = String::from_utf8_lossy(&response);
    assert!(text.contains("403"), "{text}");
    assert!(text.contains("запрещено"), "{text}");
    closed.stop().await;
}

#[tokio::test]
async fn basic_and_satisfy_and_auth_request() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.html"), "OK").unwrap();
    std::fs::create_dir(root.path().join("any")).unwrap();
    std::fs::write(root.path().join("any").join("index.html"), "ANY").unwrap();
    std::fs::create_dir(root.path().join("all")).unwrap();
    std::fs::write(root.path().join("all").join("index.html"), "ALL").unwrap();
    let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, b"password");
    let file = root.path().join("users");
    std::fs::write(
        &file,
        format!(
            "alice:{{SHA}}{}\n",
            crate::access::base64_encode(digest.as_ref())
        ),
    )
    .unwrap();
    let users = slash(&file);
    let token = crate::access::base64_encode(b"alice:password");
    let bad = crate::access::base64_encode(b"alice:nope");
    let live = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0; root {}; auth_basic \"site\"; auth_basic_user_file \"{users}\"; location / {{}} location /any {{ satisfy any; deny all; }} location /all {{ satisfy all; deny all; }} }} }}",
        slash(root.path())
    ))
    .await;
    let missing = raw(live.addr, &ask("/", "")).await;
    let (head, _) = split_message(&missing);
    assert!(head.contains("401"), "{head}");
    assert!(
        head.contains("www-authenticate: basic realm=\"site\""),
        "{head}"
    );
    let wrong = raw(
        live.addr,
        &ask("/", &format!("Authorization: Basic {bad}\r\n")),
    )
    .await;
    assert!(split_message(&wrong).0.contains("401"));
    let right = raw(
        live.addr,
        &ask("/", &format!("Authorization: Basic {token}\r\n")),
    )
    .await;
    assert!(
        split_message(&right).0.contains("200"),
        "{}",
        split_message(&right).0
    );
    let any = raw(
        live.addr,
        &ask("/any", &format!("Authorization: Basic {token}\r\n")),
    )
    .await;
    assert!(split_message(&any).0.contains("200"), "satisfy any");
    let all = raw(
        live.addr,
        &ask("/all", &format!("Authorization: Basic {token}\r\n")),
    )
    .await;
    assert!(split_message(&all).0.contains("403"), "satisfy all");
    let huge = format!(
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\nAuthorization: Basic {}\r\n\r\n",
        "A".repeat(3000)
    );
    let huge = raw(live.addr, huge.as_bytes()).await;
    assert!(split_message(&huge).0.contains("401"));
    live.stop().await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let record = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let record = Arc::clone(&record);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                let end = loop {
                    let n = socket.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|part| part == b"\r\n\r\n") {
                        break pos;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..end]).to_string();
                record
                    .lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head.clone());
                let status = if head.to_ascii_lowercase().contains("x-want: 403") {
                    403
                } else if head.to_ascii_lowercase().contains("x-want: 404") {
                    404
                } else {
                    200
                };
                let _ = socket
                    .write_all(
                        format!(
                            "HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });
    let authed = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ proxy_connect_timeout 2s; proxy_read_timeout 2s; proxy_send_timeout 2s; server {{ listen 127.0.0.1:0; root {}; location / {{ auth_request /auth; }} location /auth {{ proxy_pass http://{upstream}; }} location = /check {{ alias {}; auth_request /nope; }} location /once {{ auth_request /check; }} location /nope {{ deny all; }} }} }}",
        slash(root.path()),
        slash(root.path())
    ))
    .await;
    let allowed = raw(authed.addr, &ask("/", "")).await;
    assert!(
        split_message(&allowed).0.contains("200"),
        "{}",
        split_message(&allowed).0
    );
    assert_eq!(split_message(&allowed).1, b"OK");
    let forbidden = raw(authed.addr, &ask("/", "X-Want: 403\r\n")).await;
    assert!(split_message(&forbidden).0.contains("403"));
    let other = raw(authed.addr, &ask("/", "X-Want: 404\r\n")).await;
    assert!(
        split_message(&other).0.contains("500"),
        "{}",
        split_message(&other).0
    );
    let nested = raw(authed.addr, &ask("/check", "")).await;
    assert!(split_message(&nested).0.contains("403"), "прямой подзапрос");
    let once = raw(authed.addr, &ask("/once", "")).await;
    let once_head = split_message(&once).0;
    assert!(
        !once_head.contains("403"),
        "один прыжок, не рекурсия: {once_head}"
    );
    assert!(once_head.contains("404"), "{once_head}");
    let posted =
        "POST / HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Length: 11\r\n\r\nSECRET-BODY"
            .to_string();
    let posted = raw(authed.addr, posted.as_bytes()).await;
    assert!(
        split_message(&posted).0.contains("405"),
        "{}",
        split_message(&posted).0
    );
    let hits = seen.lock().unwrap_or_else(|err| err.into_inner()).clone();
    assert!(hits.iter().any(|hit| hit.starts_with("GET ")), "{hits:?}");
    assert!(
        hits.iter().all(|hit| !hit.contains("SECRET-BODY")),
        "{hits:?}"
    );
    authed.stop().await;
}

#[tokio::test]
async fn limit_conn_releases_after_the_response_and_dry_run_allows() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let arrived = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let got = Arc::clone(&arrived);
    let go = Arc::clone(&release);
    tokio::spawn(async move {
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        let mut buf = [0u8; 1024];
        let _ = timeout(Duration::from_secs(2), socket.read(&mut buf)).await;
        got.notify_one();
        go.notified().await;
        let _ = socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await;
    });
    let live = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ limit_conn_zone $binary_remote_addr zone=c:1m; proxy_connect_timeout 2s; proxy_read_timeout 3s; proxy_send_timeout 2s; server {{ listen 127.0.0.1:0; location / {{ limit_conn c 1; limit_conn_status 429; proxy_pass http://{upstream}; }} }} }}"
    ))
    .await;
    let addr = live.addr;
    let first = tokio::spawn(async move { raw(addr, &ask("/", "")).await });
    timeout(Duration::from_secs(2), arrived.notified())
        .await
        .expect("первый запрос не дошёл");
    let second = raw(live.addr, &ask("/", "")).await;
    assert!(
        split_message(&second).0.contains("429"),
        "{}",
        split_message(&second).0
    );
    release.notify_one();
    let first = timeout(Duration::from_secs(3), first)
        .await
        .unwrap()
        .unwrap();
    assert!(
        split_message(&first).0.contains("200"),
        "{}",
        split_message(&first).0
    );
    let third = raw(live.addr, &ask("/", "")).await;
    assert!(
        !split_message(&third).0.contains("429"),
        "слот освободился: {}",
        split_message(&third).0
    );
    live.stop().await;
}

#[tokio::test]
async fn limit_req_delays_and_still_rejects_beyond_burst() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.html"), "OK").unwrap();
    let live = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ limit_req_zone $remote_addr zone=slow:1m rate=1r/s; server {{ listen 127.0.0.1:0; root {}; location / {{ limit_req zone=slow burst=1; }} }} }}",
        slash(root.path())
    ))
    .await;
    let first = raw(live.addr, &ask("/", "")).await;
    assert!(split_message(&first).0.contains("200"));
    let started = Instant::now();
    let second = raw(live.addr, &ask("/", "")).await;
    let waited = started.elapsed();
    assert!(
        split_message(&second).0.contains("200"),
        "{}",
        split_message(&second).0
    );
    assert!(waited >= Duration::from_millis(700), "{waited:?}");
    assert!(waited < Duration::from_secs(3), "{waited:?}");
    live.stop().await;

    // При burst=0 второй запрос отвергается сразу, без паузы: rate=1r/m
    // не превращается в ожидание минуты. (Длинные паузы >1s без капа
    // проверяются unit-тестом charge_req.)
    let fast = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ limit_req_zone $remote_addr zone=minute:1m rate=1r/m; server {{ listen 127.0.0.1:0; root {}; location / {{ limit_req zone=minute burst=0; }} }} }}",
        slash(root.path())
    ))
    .await;
    let _ = raw(fast.addr, &ask("/", "")).await;
    let started = Instant::now();
    let rejected = raw(fast.addr, &ask("/", "")).await;
    assert!(
        split_message(&rejected).0.contains("503"),
        "{}",
        split_message(&rejected).0
    );
    assert!(
        started.elapsed() < Duration::from_millis(900),
        "не спим минуту"
    );
    fast.stop().await;
}

#[tokio::test]
async fn limit_conn_dry_run_lets_both_requests_through() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let release = Arc::new(tokio::sync::Notify::new());
    let arrived = Arc::new(AtomicUsize::new(0));
    let go = Arc::clone(&release);
    let count = Arc::clone(&arrived);
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let go = Arc::clone(&go);
            let count = Arc::clone(&count);
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = timeout(Duration::from_secs(2), socket.read(&mut buf)).await;
                count.fetch_add(1, Ordering::SeqCst);
                go.notified().await;
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    let live = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ limit_conn_zone $binary_remote_addr zone=c:1m; proxy_connect_timeout 2s; proxy_read_timeout 3s; proxy_send_timeout 2s; server {{ listen 127.0.0.1:0; limit_conn_dry_run on; location / {{ limit_conn c 1; proxy_pass http://{upstream}; }} }} }}"
    ))
    .await;
    let addr = live.addr;
    let first = tokio::spawn(async move { raw(addr, &ask("/", "")).await });
    let addr = live.addr;
    let second = tokio::spawn(async move { raw(addr, &ask("/", "")).await });
    let started = Instant::now();
    while arrived.load(Ordering::SeqCst) < 2 {
        if started.elapsed() > Duration::from_secs(2) {
            panic!("второй запрос не прошёл при dry_run");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    release.notify_waiters();
    let first = timeout(Duration::from_secs(3), first)
        .await
        .unwrap()
        .unwrap();
    let second = timeout(Duration::from_secs(3), second)
        .await
        .unwrap()
        .unwrap();
    assert!(
        split_message(&first).0.contains("200"),
        "{}",
        split_message(&first).0
    );
    assert!(
        split_message(&second).0.contains("200"),
        "{}",
        split_message(&second).0
    );
    live.stop().await;
}

#[tokio::test]
async fn limit_req_combined_template_key_and_empty_key_skip() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.html"), "OK").unwrap();
    std::fs::write(root.path().join("combo"), "OK").unwrap();
    std::fs::write(root.path().join("optional"), "OK").unwrap();
    let live = Live::boot(&format!(
        "events {{ worker_connections 32; }} http {{ limit_req_zone $http_x_key:$arg_shard zone=combo:1m rate=1r/s; limit_req_zone $http_x_optional zone=optional:1m rate=1r/s; server {{ listen 127.0.0.1:0; root {}; location /combo {{ limit_req zone=combo burst=0 nodelay; }} location /optional {{ limit_req zone=optional burst=0 nodelay; }} }} }}",
        slash(root.path())
    ))
    .await;

    // Ключ зоны — составной шаблон из заголовка и query-аргумента.
    let first = raw(live.addr, &ask("/combo?shard=1", "X-Key: alpha\r\n")).await;
    assert!(split_message(&first).0.contains("200"));
    let repeated = raw(live.addr, &ask("/combo?shard=1", "X-Key: alpha\r\n")).await;
    assert!(
        split_message(&repeated).0.contains("503"),
        "{}",
        split_message(&repeated).0
    );
    let other_header = raw(live.addr, &ask("/combo?shard=1", "X-Key: beta\r\n")).await;
    assert!(
        split_message(&other_header).0.contains("200"),
        "{}",
        split_message(&other_header).0
    );
    let other_arg = raw(live.addr, &ask("/combo?shard=2", "X-Key: alpha\r\n")).await;
    assert!(
        split_message(&other_arg).0.contains("200"),
        "{}",
        split_message(&other_arg).0
    );
    let no_header = raw(live.addr, &ask("/combo?shard=1", "")).await;
    assert!(
        split_message(&no_header).0.contains("200"),
        "{}",
        split_message(&no_header).0
    );
    let no_header_again = raw(live.addr, &ask("/combo?shard=1", "")).await;
    assert!(
        split_message(&no_header_again).0.contains("503"),
        "{}",
        split_message(&no_header_again).0
    );

    // Пустой ключ целиком (незаданный заголовок) — зона пропускается.
    for _ in 0..3 {
        let skipped = raw(live.addr, &ask("/optional", "")).await;
        assert!(
            split_message(&skipped).0.contains("200"),
            "пустой ключ не должен накапливаться: {}",
            split_message(&skipped).0
        );
    }
    let keyed = raw(live.addr, &ask("/optional", "X-Optional: yes\r\n")).await;
    assert!(split_message(&keyed).0.contains("200"));
    let keyed_again = raw(live.addr, &ask("/optional", "X-Optional: yes\r\n")).await;
    assert!(
        split_message(&keyed_again).0.contains("503"),
        "непустой ключ должен считаться: {}",
        split_message(&keyed_again).0
    );
    live.stop().await;
}

#[tokio::test]
async fn limit_req_text_and_binary_keys_follow_realip() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.html"), "OK").unwrap();
    std::fs::write(root.path().join("text"), "OK").unwrap();
    std::fs::write(root.path().join("binary"), "OK").unwrap();
    let live = Live::boot(&format!(
        "events {{ worker_connections 32; }} http {{ limit_req_zone $remote_addr zone=text:1m rate=1r/s; limit_req_zone $binary_remote_addr zone=binary:1m rate=1r/s; server {{ listen 127.0.0.1:0; root {}; set_real_ip_from 127.0.0.1; real_ip_header X-Real-IP; location /text {{ limit_req zone=text burst=0 nodelay; }} location /binary {{ limit_req zone=binary burst=0 nodelay; }} }} }}",
        slash(root.path())
    ))
    .await;
    for path in ["/text", "/binary"] {
        let first = raw(live.addr, &ask(path, "X-Real-IP: 1.2.3.4\r\n")).await;
        assert!(
            split_message(&first).0.contains("200"),
            "{path}: {}",
            split_message(&first).0
        );
        let repeated = raw(live.addr, &ask(path, "X-Real-IP: 1.2.3.4\r\n")).await;
        assert!(
            split_message(&repeated).0.contains("503"),
            "{path} должен считать effective realip: {}",
            split_message(&repeated).0
        );
        let other = raw(live.addr, &ask(path, "X-Real-IP: 5.6.7.8\r\n")).await;
        assert!(
            split_message(&other).0.contains("200"),
            "{path}: {}",
            split_message(&other).0
        );
        let other_again = raw(live.addr, &ask(path, "X-Real-IP: 5.6.7.8\r\n")).await;
        assert!(
            split_message(&other_again).0.contains("503"),
            "{path}: {}",
            split_message(&other_again).0
        );
    }
    live.stop().await;
}

#[tokio::test]
async fn limit_req_template_key_sees_rewrite_set_and_unset_value() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.html"), "OK").unwrap();
    std::fs::write(root.path().join("target"), "OK").unwrap();
    let live = Live::boot(&format!(
        "events {{ worker_connections 32; }} http {{ limit_req_zone $key zone=rw:1m rate=1r/s; server {{ listen 127.0.0.1:0; root {}; location /go {{ set $key $arg_k; rewrite ^/go$ /target last; }} location /target {{ limit_req zone=rw burst=0 nodelay; }} }} }}",
        slash(root.path())
    ))
    .await;
    let alpha = raw(live.addr, &ask("/go?k=alpha", "")).await;
    assert!(
        split_message(&alpha).0.contains("200"),
        "{}",
        split_message(&alpha).0
    );
    let alpha_again = raw(live.addr, &ask("/go?k=alpha", "")).await;
    assert!(
        split_message(&alpha_again).0.contains("503"),
        "ключ, присвоенный rewrite-фазой, должен участвовать: {}",
        split_message(&alpha_again).0
    );
    let beta = raw(live.addr, &ask("/go?k=beta", "")).await;
    assert!(
        split_message(&beta).0.contains("200"),
        "{}",
        split_message(&beta).0
    );
    // Прямой заход в /target не выполняет set, ключ пуст — запросы идут.
    for _ in 0..2 {
        let unset = raw(live.addr, &ask("/target", "")).await;
        assert!(
            split_message(&unset).0.contains("200"),
            "{}",
            split_message(&unset).0
        );
    }
    live.stop().await;
}

#[tokio::test]
async fn limit_req_delay_threshold_delays_only_excess_above_delay() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.html"), "OK").unwrap();
    let live = Live::boot(&format!(
        "events {{ worker_connections 32; }} http {{ limit_req_zone $remote_addr zone=r:1m rate=1r/s; server {{ listen 127.0.0.1:0; root {}; location / {{ limit_req zone=r burst=2 delay=1; }} }} }}",
        slash(root.path())
    ))
    .await;
    let first = raw(live.addr, &ask("/", "")).await;
    assert!(split_message(&first).0.contains("200"));
    let second = raw(live.addr, &ask("/", "")).await;
    assert!(split_message(&second).0.contains("200"));

    // rate=1r/s: burst=2, delay=1 — третий запрос (excess=2) ждёт около
    // (2-1)/1 = 1s. Нижняя граница с большим запасом на планировщик.
    let started = Instant::now();
    let third = raw(live.addr, &ask("/", "")).await;
    let waited = started.elapsed();
    assert!(
        split_message(&third).0.contains("200"),
        "{}",
        split_message(&third).0
    );
    assert!(
        waited >= Duration::from_millis(200),
        "третий запрос должен быть задержан: {waited:?}"
    );
    assert!(waited < Duration::from_secs(3), "{waited:?}");
    live.stop().await;
}

#[tokio::test]
async fn limit_req_allows_delays_longer_than_one_second() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.html"), "OK").unwrap();
    let live = Live::boot(&format!(
        "events {{ worker_connections 32; }} http {{ limit_req_zone $remote_addr zone=r:1m rate=1r/s; server {{ listen 127.0.0.1:0; root {}; location / {{ limit_req zone=r burst=2; }} }} }}",
        slash(root.path())
    ))
    .await;
    // Три одновременных запроса при burst=2: первый создаёт слот, второй
    // ждёт ~1s (excess=1), третий ~2s (excess=2). Старый искусственный
    // потолок 1s отверг бы третий; nginx-ведро обязано его задержать.
    let addr = live.addr;
    let started = Instant::now();
    let handles: Vec<_> = (0..3)
        .map(|_| tokio::spawn(async move { raw(addr, &ask("/", "")).await }))
        .collect();
    let mut longest = Duration::ZERO;
    for handle in handles {
        let response = handle.await.unwrap();
        let head = split_message(&response).0;
        assert!(head.contains("200"), "{head}");
        assert!(!head.contains("503"), "{head}");
    }
    longest = longest.max(started.elapsed());
    assert!(
        longest >= Duration::from_millis(1500),
        "третий запрос должен ждать около 2s без капа: {longest:?}"
    );
    assert!(longest < Duration::from_secs(4), "{longest:?}");
    live.stop().await;
}

fn keep_trace_callsites_enabled() {
    struct AlwaysOn;
    impl tracing::Subscriber for AlwaysOn {
        fn register_callsite(
            &self,
            _metadata: &'static tracing::Metadata<'static>,
        ) -> tracing::subscriber::Interest {
            tracing::subscriber::Interest::always()
        }
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            false
        }
        fn new_span(&self, _attributes: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
        fn event(&self, _event: &tracing::Event<'_>) {}
        fn enter(&self, _span: &tracing::span::Id) {}
        fn exit(&self, _span: &tracing::span::Id) {}
    }
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = tracing::subscriber::set_global_default(AlwaysOn);
    });
    tracing::callsite::rebuild_interest_cache();
}

#[tokio::test]
async fn limit_req_dry_run_allows_counts_and_logs_once() {
    #[derive(Clone, Default)]
    struct Logs(Arc<Mutex<Vec<String>>>);
    struct Message(String);
    impl tracing::field::Visit for Message {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                self.0 = format!("{value:?}");
            }
        }
    }
    impl tracing::Subscriber for Logs {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _attributes: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            if event.metadata().target() != "nginr::access" {
                return;
            }
            let mut message = Message(String::new());
            event.record(&mut message);
            self.0
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(message.0);
        }
        fn enter(&self, _span: &tracing::span::Id) {}
        fn exit(&self, _span: &tracing::span::Id) {}
    }
    keep_trace_callsites_enabled();
    let logs = Logs::default();
    let _guard = tracing::subscriber::set_default(logs.clone());
    tracing::callsite::rebuild_interest_cache();
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.html"), "OK").unwrap();
    let live = Live::boot(&format!(
        "events {{ worker_connections 32; }} http {{ limit_req_zone $remote_addr zone=requests:1m rate=1r/s; limit_req_dry_run on; server {{ listen 127.0.0.1:0; root {}; limit_req_status 429; location / {{ limit_req zone=requests burst=0 nodelay; }} }} }}",
        slash(root.path())
    ))
    .await;
    for index in 0..4 {
        let response = raw(live.addr, &ask("/", "")).await;
        let head = split_message(&response).0;
        assert!(head.contains("200"), "dry run #{index}: {head}");
        assert!(!head.contains("429"), "dry run #{index}: {head}");
    }
    let events = logs.0.lock().unwrap().clone();
    assert_eq!(events.len(), 3, "три превышения burst=0: {events:?}");
    for event in &events {
        assert!(event.contains("(dry run)"), "{event}");
        assert!(event.contains("requests"), "{event}");
    }
    live.stop().await;

    // Контроль: без dry_run второй запрос реально отклоняется.
    let strict = Live::boot(&format!(
        "events {{ worker_connections 32; }} http {{ limit_req_zone $remote_addr zone=requests:1m rate=1r/s; server {{ listen 127.0.0.1:0; root {}; limit_req_status 429; location / {{ limit_req zone=requests burst=0 nodelay; }} }} }}",
        slash(root.path())
    ))
    .await;
    let first = raw(strict.addr, &ask("/", "")).await;
    assert!(split_message(&first).0.contains("200"));
    let second = raw(strict.addr, &ask("/", "")).await;
    assert!(
        split_message(&second).0.contains("429"),
        "{}",
        split_message(&second).0
    );
    strict.stop().await;
}

async fn h2_body(addr: SocketAddr, path: &str) -> Result<Vec<u8>, String> {
    let tcp = TcpStream::connect(addr)
        .await
        .map_err(|err| err.to_string())?;
    let (mut client, conn) = h2::client::handshake(tcp)
        .await
        .map_err(|err| err.to_string())?;
    tokio::spawn(conn);
    let request = hyper::Request::builder()
        .uri(path)
        .body(())
        .map_err(|err| err.to_string())?;
    let (response, _send) = client
        .send_request(request, true)
        .map_err(|err| err.to_string())?;
    let response = timeout(Duration::from_secs(3), response)
        .await
        .map_err(|_| "таймаут".to_string())?
        .map_err(|err| err.to_string())?;
    if response.status() != hyper::StatusCode::OK {
        return Err(format!("статус {}", response.status()));
    }
    let mut body = response.into_body();
    let mut data = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(|err| err.to_string())?;
        let len = chunk.len();
        data.extend_from_slice(&chunk);
        let _ = body.flow_control().release_capacity(len);
    }
    Ok(data)
}

#[tokio::test]
async fn http2_limits_streams_rejects_large_headers_and_rapid_reset() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    std::fs::write(public.join("index.html"), "H2FILE").unwrap();
    std::fs::write(public.join("slow.bin"), vec![b'x'; 64]).unwrap();
    let root = slash(&public);
    let streams = Live::boot(&format!(
        "http {{ http2_max_concurrent_streams 2; server {{ listen 127.0.0.1:0 http2; root \"{root}\"; limit_rate 1; }} }}"
    ))
    .await;
    let tcp = TcpStream::connect(streams.addr).await.unwrap();
    let (mut client, conn) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(conn);
    let mut waiting = Vec::new();
    let mut held = Vec::new();
    for _ in 0..4 {
        let request = hyper::Request::builder().uri("/slow.bin").body(()).unwrap();
        match client.send_request(request, true) {
            Ok((response, send)) => {
                waiting.push(response);
                held.push(send);
            }
            Err(_) => break,
        }
    }
    let mut ready = 0u32;
    let mut bodies = Vec::new();
    let deadline = Instant::now() + Duration::from_millis(500);
    for response in waiting {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        if let Ok(Ok(response)) = timeout(left, response).await {
            if response.status() == hyper::StatusCode::OK {
                ready += 1;
                bodies.push(response.into_body());
            }
        }
    }
    assert!((1..=2).contains(&ready), "одновременно ответов {ready}");
    drop(bodies);
    drop(held);
    drop(client);
    streams.stop().await;

    let headers = Live::boot(&format!(
        "http {{ http2_max_header_size 1k; server {{ listen 127.0.0.1:0 http2; root \"{root}\"; }} }}"
    ))
    .await;
    let plain = exchange(
        headers.addr,
        b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(plain.contains("H2FILE"), "{plain}");
    let tcp = TcpStream::connect(headers.addr).await.unwrap();
    let (mut client, conn) = h2::client::handshake(tcp).await.unwrap();
    let driver = tokio::spawn(conn);
    let request = hyper::Request::builder()
        .method("POST")
        .uri("/")
        .header("x-pad", "a".repeat(2000))
        .body(())
        .unwrap();
    if let Ok((response, send)) = client.send_request(request, false) {
        let outcome = timeout(Duration::from_secs(2), response).await;
        match outcome {
            Ok(Ok(response)) => {
                assert_ne!(response.status(), hyper::StatusCode::OK);
            }
            Ok(Err(_)) => {}
            Err(_) => panic!("большой заголовок не отвергнут"),
        }
        drop(send);
    }
    let _ = timeout(Duration::from_secs(2), driver).await;
    let again = h2_body(headers.addr, "/").await.unwrap();
    assert_eq!(again, b"H2FILE");
    headers.stop().await;

    let reset = Live::boot(&format!(
        "http {{ server {{ listen 127.0.0.1:0 http2; root \"{root}\"; }} }}"
    ))
    .await;
    let tcp = TcpStream::connect(reset.addr).await.unwrap();
    let (client, conn) = h2::client::handshake(tcp).await.unwrap();
    let driver = tokio::spawn(conn);
    let mut client = Some(client);
    let mut sent = 0u32;
    while sent < 200 {
        let Some(current) = client.take() else {
            break;
        };
        let mut ready = match timeout(Duration::from_millis(200), current.ready()).await {
            Ok(Ok(ready)) => ready,
            _ => break,
        };
        let request = hyper::Request::builder().uri("/").body(()).unwrap();
        let Ok((_response, mut send)) = ready.send_request(request, false) else {
            break;
        };
        send.send_reset(h2::Reason::CANCEL);
        sent += 1;
        client = Some(ready);
    }
    drop(client);
    assert!(sent > 15, "ушло только {sent}");
    let ended = timeout(Duration::from_secs(3), driver).await;
    assert!(ended.is_ok(), "нет GOAWAY, отправлено {sent}");
    let after = h2_body(reset.addr, "/").await.unwrap();
    assert_eq!(after, b"H2FILE");
    reset.stop().await;
}

struct Issued {
    cert_pem: String,
    key_pem: String,
    der: rustls::pki_types::CertificateDer<'static>,
}

fn issue() -> Issued {
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    Issued {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        der: rustls::pki_types::CertificateDer::from(cert.der().to_vec()),
    }
}

fn write_pair(dir: &std::path::Path, issued: &Issued) -> (String, String) {
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    std::fs::write(&cert, &issued.cert_pem).unwrap();
    std::fs::write(&key, &issued.key_pem).unwrap();
    (slash(&cert), slash(&key))
}

type ClientIdentity = (
    Vec<rustls::pki_types::CertificateDer<'static>>,
    rustls::pki_types::PrivateKeyDer<'static>,
);

fn h3_client(
    der: rustls::pki_types::CertificateDer<'static>,
    identity: Option<ClientIdentity>,
) -> quinn::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der).unwrap();
    let builder = rustls::ClientConfig::builder_with_provider(crate::tls::ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots);
    let mut tls = match identity {
        Some((certs, key)) => builder.with_client_auth_cert(certs, key).unwrap(),
        None => builder.with_no_client_auth(),
    };
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    quinn::ClientConfig::new(Arc::new(crypto))
}

fn client_authority() -> (rcgen::CertificateParams, rcgen::KeyPair) {
    let mut params = rcgen::CertificateParams::new(vec!["ca.example".to_string()]).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let key = rcgen::KeyPair::generate().unwrap();
    (params, key)
}

fn issue_client(name: &str, ca: &(rcgen::CertificateParams, rcgen::KeyPair)) -> ClientIdentity {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let issuer = rcgen::Issuer::from_params(&ca.0, &ca.1);
    let cert = params.signed_by(&key, &issuer).unwrap();
    (
        vec![rustls::pki_types::CertificateDer::from(cert.der().to_vec())],
        rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
            key.serialize_der(),
        )),
    )
}

async fn h3_get(
    addr: SocketAddr,
    der: rustls::pki_types::CertificateDer<'static>,
    path: &str,
) -> Result<(u16, Vec<u8>), String> {
    h3_get_with_identity(addr, der, None, path).await
}

async fn h3_get_with_identity(
    addr: SocketAddr,
    der: rustls::pki_types::CertificateDer<'static>,
    identity: Option<ClientIdentity>,
    path: &str,
) -> Result<(u16, Vec<u8>), String> {
    let mut endpoint =
        quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).map_err(|err| err.to_string())?;
    endpoint.set_default_client_config(h3_client(der, identity));
    let connecting = endpoint
        .connect(addr, "localhost")
        .map_err(|err| err.to_string())?;
    let connection = timeout(Duration::from_secs(3), connecting)
        .await
        .map_err(|_| "таймаут quic".to_string())?
        .map_err(|err| err.to_string())?;
    let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(connection))
        .await
        .map_err(|err| format!("{err:?}"))?;
    tokio::spawn(async move {
        let _ = futures_util::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let request = hyper::Request::get(format!("https://localhost{path}"))
        .body(())
        .map_err(|err| err.to_string())?;
    let mut stream = timeout(Duration::from_secs(3), send.send_request(request))
        .await
        .map_err(|_| "таймаут запроса".to_string())?
        .map_err(|err| format!("{err:?}"))?;
    stream.finish().await.map_err(|err| format!("{err:?}"))?;
    let response = timeout(Duration::from_secs(3), stream.recv_response())
        .await
        .map_err(|_| "таймаут ответа".to_string())?
        .map_err(|err| format!("{err:?}"))?;
    let status = response.status().as_u16();
    let mut body = Vec::new();
    loop {
        let next = timeout(Duration::from_secs(3), stream.recv_data())
            .await
            .map_err(|_| "таймаут тела".to_string())?
            .map_err(|err| format!("{err:?}"))?;
        let Some(mut chunk) = next else {
            break;
        };
        use bytes::Buf;
        while chunk.has_remaining() {
            let bytes = chunk.copy_to_bytes(chunk.remaining());
            body.extend_from_slice(&bytes);
        }
    }
    Ok((status, body))
}

async fn tls_text(
    addr: SocketAddr,
    der: rustls::pki_types::CertificateDer<'static>,
    alpn: &[u8],
    request: &[u8],
) -> String {
    tls_text_with_identity(addr, der, None, alpn, request)
        .await
        .unwrap()
}

async fn tls_text_with_identity(
    addr: SocketAddr,
    der: rustls::pki_types::CertificateDer<'static>,
    identity: Option<ClientIdentity>,
    alpn: &[u8],
    request: &[u8],
) -> Result<String, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der).unwrap();
    let builder = rustls::ClientConfig::builder_with_provider(crate::tls::ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots);
    let mut tls = match identity {
        Some((certs, key)) => builder
            .with_client_auth_cert(certs, key)
            .map_err(|err| err.to_string())?,
        None => builder.with_no_client_auth(),
    };
    tls.alpn_protocols = vec![alpn.to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls));
    let tcp = TcpStream::connect(addr)
        .await
        .map_err(|err| err.to_string())?;
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut stream = timeout(Duration::from_secs(3), connector.connect(name, tcp))
        .await
        .map_err(|_| "таймаут tls".to_string())?
        .map_err(|err| err.to_string())?;
    stream
        .write_all(request)
        .await
        .map_err(|err| err.to_string())?;
    let buf = timeout(
        Duration::from_secs(3),
        crate::http::read_response(&mut stream),
    )
    .await
    .map_err(|_| "таймаут ответа".to_string())?
    .map_err(|err| err.to_string())?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

#[tokio::test]
async fn http3_grpc_forwards_body_and_trailers() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut connection = h2::server::handshake(socket).await.unwrap();
        let Some(Ok((request, mut respond))) = connection.accept().await else {
            return;
        };
        let (_parts, mut body) = request.into_parts();
        while let Some(chunk) = body.data().await {
            let Ok(chunk) = chunk else { break };
            let _ = body.flow_control().release_capacity(chunk.len());
        }
        let response = hyper::Response::builder()
            .status(200)
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let mut send = respond.send_response(response, false).unwrap();
        send.send_data(bytes::Bytes::from_static(b"pong"), false)
            .unwrap();
        let mut trailers = hyper::HeaderMap::new();
        trailers.insert("grpc-status", "0".parse().unwrap());
        send.send_trailers(trailers).unwrap();
        while connection.accept().await.is_some() {}
    });

    let dir = tempfile::tempdir().unwrap();
    let issued = issue();
    let (cert, key) = write_pair(dir.path(), &issued);
    let live = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0 quic ssl http2; http3 on; ssl_certificate \"{cert}\"; ssl_certificate_key \"{key}\"; location / {{ grpc_pass grpc://127.0.0.1:{port}; }} }} }}"
    ))
    .await;

    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(h3_client(issued.der.clone(), None));
    let connection = timeout(
        Duration::from_secs(3),
        endpoint.connect(live.addr, "localhost").unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(connection))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = futures_util::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let request = hyper::Request::post("https://localhost/demo.Svc/Call")
        .header("content-type", "application/grpc")
        .body(())
        .unwrap();
    let mut stream = timeout(Duration::from_secs(3), send.send_request(request))
        .await
        .unwrap()
        .unwrap();
    stream
        .send_data(bytes::Bytes::from_static(b"ping"))
        .await
        .unwrap();
    stream.finish().await.unwrap();
    let response = timeout(Duration::from_secs(3), stream.recv_response())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let mut body = Vec::new();
    loop {
        let next = timeout(Duration::from_secs(3), stream.recv_data())
            .await
            .unwrap()
            .unwrap();
        let Some(mut chunk) = next else {
            break;
        };
        use bytes::Buf;
        while chunk.has_remaining() {
            body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
    }
    let trailers = timeout(Duration::from_secs(3), stream.recv_trailers())
        .await
        .unwrap()
        .unwrap()
        .expect("grpc-status trailer");
    assert_eq!(body, b"pong");
    assert_eq!(
        trailers
            .get("grpc-status")
            .and_then(|value| value.to_str().ok()),
        Some("0")
    );
    live.stop().await;
}

#[tokio::test]
async fn http3_fastcgi_forwards_buffered_body() {
    fn fcgi_record(kind: u8, content: &[u8]) -> Vec<u8> {
        let pad = (8 - (content.len() % 8)) % 8;
        let mut out = vec![1, kind, 0, 1];
        out.extend_from_slice(&(content.len() as u16).to_be_bytes());
        out.push(pad as u8);
        out.push(0);
        out.extend_from_slice(content);
        out.resize(out.len() + pad, 0);
        out
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut raw = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let n = socket.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&tmp[..n]);
            if raw
                .windows(8)
                .any(|window| window == [1, 5, 0, 1, 0, 0, 0, 0])
            {
                break;
            }
        }
        let page =
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\n\r\nfast-body";
        let mut reply = fcgi_record(6, page.as_bytes());
        reply.extend(fcgi_record(3, &[0, 0, 0, 0, 0, 0, 0, 0]));
        socket.write_all(&reply).await.unwrap();
    });

    let dir = tempfile::tempdir().unwrap();
    let issued = issue();
    let (cert, key) = write_pair(dir.path(), &issued);
    let live = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0 quic ssl http2; http3 on; ssl_certificate \"{cert}\"; ssl_certificate_key \"{key}\"; location / {{ fastcgi_pass 127.0.0.1:{port}; }} }} }}"
    ))
    .await;
    let (status, body) = h3_get(live.addr, issued.der.clone(), "/app").await.unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, b"fast-body");
    live.stop().await;
}

#[tokio::test]
async fn http3_connect_tunnels_to_the_configured_upstream() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 64];
        let n = socket.read(&mut buf).await.unwrap();
        socket.write_all(&buf[..n]).await.unwrap();
        let _ = socket.shutdown().await;
    });

    let dir = tempfile::tempdir().unwrap();
    let issued = issue();
    let (cert, key) = write_pair(dir.path(), &issued);
    let live = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0 quic ssl http2; http3 on; ssl_certificate \"{cert}\"; ssl_certificate_key \"{key}\"; location / {{ proxy_pass http://127.0.0.1:{port}; }} }} }}"
    ))
    .await;

    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(h3_client(issued.der.clone(), None));
    let connection = timeout(
        Duration::from_secs(3),
        endpoint.connect(live.addr, "localhost").unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(connection))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = futures_util::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let request = hyper::Request::builder()
        .method(hyper::Method::CONNECT)
        .uri("https://localhost")
        .body(())
        .unwrap();
    let mut stream = timeout(Duration::from_secs(3), send.send_request(request))
        .await
        .unwrap()
        .unwrap();
    stream
        .send_data(bytes::Bytes::from_static(b"ping"))
        .await
        .unwrap();
    stream.finish().await.unwrap();
    let response = timeout(Duration::from_secs(3), stream.recv_response())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    assert!(response.headers().get("content-length").is_none());
    let mut body = Vec::new();
    loop {
        let next = timeout(Duration::from_secs(3), stream.recv_data())
            .await
            .unwrap()
            .unwrap();
        let Some(mut chunk) = next else {
            break;
        };
        use bytes::Buf;
        while chunk.has_remaining() {
            body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
    }
    assert_eq!(body, b"ping");
    live.stop().await;
}

#[tokio::test]
async fn http3_serves_file_and_tcp_keeps_working() {
    let dir = tempfile::tempdir().unwrap();
    let issued = issue();
    let (cert, key) = write_pair(dir.path(), &issued);
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    std::fs::write(public.join("hello.txt"), "H3FILE").unwrap();
    let root = slash(&public);
    let live = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0 quic ssl http2; http3 on; ssl_certificate \"{cert}\"; ssl_certificate_key \"{key}\"; root \"{root}\"; }} }}"
    ))
    .await;
    let (status, body) = h3_get(live.addr, issued.der.clone(), "/hello.txt")
        .await
        .unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, b"H3FILE");
    let tcp = tls_text(
        live.addr,
        issued.der.clone(),
        b"http/1.1",
        b"GET /hello.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(tcp.contains("H3FILE"), "{tcp}");
    assert_eq!(
        tcp.to_ascii_lowercase().matches("alt-svc:").count(),
        1,
        "{tcp}"
    );
    assert!(
        tcp.contains(&format!("h3=\":{}\"", live.addr.port())),
        "{tcp}"
    );
    let mut roots = rustls::RootCertStore::empty();
    roots.add(issued.der).unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(crate::tls::ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls));
    let tcp = TcpStream::connect(live.addr).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let stream = connector.connect(name, tcp).await.unwrap();
    let (mut client, conn) = h2::client::handshake(stream).await.unwrap();
    tokio::spawn(conn);
    let request = hyper::Request::builder()
        .uri("/hello.txt")
        .body(())
        .unwrap();
    let (response, _send) = client.send_request(request, true).unwrap();
    let response = timeout(Duration::from_secs(3), response)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), hyper::StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("alt-svc")
            .map(|value| value.as_bytes()),
        Some(format!("h3=\":{}\"", live.addr.port()).as_bytes())
    );
    live.stop().await;
}

#[tokio::test]
async fn http3_send_timeout_cuts_a_slow_reader() {
    let dir = tempfile::tempdir().unwrap();
    let issued = issue();
    let (cert, key) = write_pair(dir.path(), &issued);
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    let size = 1024 * 1024;
    std::fs::File::create(public.join("blob.bin"))
        .unwrap()
        .set_len(size)
        .unwrap();
    let log = dir.path().join("access.log");
    let root = slash(&public);
    let log_text = slash(&log);
    let live = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ log_format h3 '$status|$body_bytes_sent'; server {{ listen 127.0.0.1:0 quic ssl; http3 on; send_timeout 1s; ssl_certificate \"{cert}\"; ssl_certificate_key \"{key}\"; root \"{root}\"; access_log \"{log_text}\" h3; }} }}"
    ))
    .await;
    let mut client = h3_client(issued.der.clone(), None);
    let mut transport = quinn::TransportConfig::default();
    transport
        .stream_receive_window(quinn::VarInt::from_u32(64 * 1024))
        .receive_window(quinn::VarInt::from_u32(256 * 1024));
    client.transport_config(Arc::new(transport));
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(client);
    let connection = timeout(
        Duration::from_secs(3),
        endpoint.connect(live.addr, "localhost").unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(connection))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = futures_util::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let request = hyper::Request::get("https://localhost/blob.bin")
        .body(())
        .unwrap();
    let mut stream = timeout(Duration::from_secs(3), send.send_request(request))
        .await
        .unwrap()
        .unwrap();
    stream.finish().await.unwrap();
    let response = timeout(Duration::from_secs(3), stream.recv_response())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);

    let started = Instant::now();
    let line = loop {
        if let Ok(text) = std::fs::read_to_string(&log) {
            if let Some(line) = text.lines().next() {
                break line.to_string();
            }
        }
        assert!(
            started.elapsed() < Duration::from_secs(6),
            "access_log не записан: задача не освободила ресурсы"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let fields: Vec<&str> = line.split('|').collect();
    assert_eq!(fields.len(), 2, "{line}");
    assert_eq!(fields[0], "200", "{line}");
    let sent: u64 = fields[1].parse().expect("body_bytes_sent");
    assert!(sent > 0, "{line}");
    assert!(sent < size, "тело не оборвано: {sent} из {size}");

    let mut reset = false;
    loop {
        match timeout(Duration::from_secs(3), stream.recv_data()).await {
            Ok(Err(_)) => {
                reset = true;
                break;
            }
            Ok(Ok(Some(mut chunk))) => {
                use bytes::Buf;
                let remaining = chunk.remaining();
                chunk.advance(remaining);
            }
            Ok(Ok(None)) | Err(_) => break,
        }
    }
    assert!(reset, "поток не остановлен после send_timeout");
    live.stop().await;
}

#[tokio::test]
async fn http3_mtls_requires_a_trusted_client_certificate_like_tcp() {
    let dir = tempfile::tempdir().unwrap();
    let issued = issue();
    let (cert, key) = write_pair(dir.path(), &issued);
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    std::fs::write(public.join("hello.txt"), "H3MTLS").unwrap();
    let root = slash(&public);
    let ca = client_authority();
    let ca_cert = ca.0.self_signed(&ca.1).unwrap();
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, ca_cert.pem()).unwrap();
    let ca_arg = slash(&ca_path);
    let trusted = issue_client("trusted.example", &ca);
    let live = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0 quic ssl http2; http3 on; ssl_client_certificate \"{ca_arg}\"; ssl_verify_client on; ssl_certificate \"{cert}\"; ssl_certificate_key \"{key}\"; root \"{root}\"; }} }}"
    ))
    .await;

    let missing = h3_get(live.addr, issued.der.clone(), "/hello.txt").await;
    let missing_error = missing.expect_err("QUIC пустил клиента без сертификата");
    assert!(
        !missing_error.contains("таймаут"),
        "QUIC без сертификата не завершился ошибкой рукопожатия: {missing_error}"
    );

    let stranger_key = rcgen::KeyPair::generate().unwrap();
    let mut stranger_params =
        rcgen::CertificateParams::new(vec!["stranger.example".to_string()]).unwrap();
    stranger_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let stranger_cert = stranger_params.self_signed(&stranger_key).unwrap();
    let stranger = (
        vec![rustls::pki_types::CertificateDer::from(
            stranger_cert.der().to_vec(),
        )],
        rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
            stranger_key.serialize_der(),
        )),
    );
    let untrusted =
        h3_get_with_identity(live.addr, issued.der.clone(), Some(stranger), "/hello.txt").await;
    let untrusted_error = untrusted.expect_err("QUIC пустил чужой клиентский сертификат");
    assert!(
        !untrusted_error.contains("таймаут"),
        "QUIC с чужим сертификатом не завершился ошибкой рукопожатия: {untrusted_error}"
    );

    let (status, body) = h3_get_with_identity(
        live.addr,
        issued.der.clone(),
        Some((trusted.0.clone(), trusted.1.clone_key())),
        "/hello.txt",
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, b"H3MTLS");

    let tcp = tls_text_with_identity(
        live.addr,
        issued.der.clone(),
        Some((trusted.0.clone(), trusted.1.clone_key())),
        b"http/1.1",
        b"GET /hello.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    assert!(tcp.contains("H3MTLS"), "{tcp}");
    let tcp_missing = tls_text_with_identity(
        live.addr,
        issued.der.clone(),
        None,
        b"http/1.1",
        b"GET /hello.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        tcp_missing.is_err(),
        "TCP TLS пустил клиента без сертификата: {tcp_missing:?}"
    );
    live.stop().await;

    let optional = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0 quic ssl http2; http3 on; ssl_client_certificate \"{ca_arg}\"; ssl_verify_client optional; ssl_certificate \"{cert}\"; ssl_certificate_key \"{key}\"; root \"{root}\"; }} }}"
    ))
    .await;
    // optional: без сертификата TCP и HTTP/3 одинаково успешны.
    let (status, body) = h3_get(optional.addr, issued.der.clone(), "/hello.txt")
        .await
        .unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, b"H3MTLS");
    let tcp_none = tls_text_with_identity(
        optional.addr,
        issued.der.clone(),
        None,
        b"http/1.1",
        b"GET /hello.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    assert!(tcp_none.contains("H3MTLS"), "{tcp_none}");
    // optional: доверенный сертификат успешен.
    let (status, body) = h3_get_with_identity(
        optional.addr,
        issued.der.clone(),
        Some((trusted.0.clone(), trusted.1.clone_key())),
        "/hello.txt",
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, b"H3MTLS");
    // optional: предъявленный невалидный сертификат — TLS-ошибка до HTTP.
    let bad_key = rcgen::KeyPair::generate().unwrap();
    let mut bad_params =
        rcgen::CertificateParams::new(vec!["optional-stranger.example".to_string()]).unwrap();
    bad_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let bad_cert = bad_params.self_signed(&bad_key).unwrap();
    let bad_der = rustls::pki_types::CertificateDer::from(bad_cert.der().to_vec());
    let bad_key = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(bad_key.serialize_der()),
    );
    let bad_quic = h3_get_with_identity(
        optional.addr,
        issued.der.clone(),
        Some((vec![bad_der.clone()], bad_key.clone_key())),
        "/hello.txt",
    )
    .await;
    let bad_quic_error = bad_quic.expect_err("HTTP/3 optional принял невалидный сертификат");
    assert!(
        !bad_quic_error.contains("таймаут"),
        "QUIC optional с невалидным сертификатом не завершился ошибкой: {bad_quic_error}"
    );
    let bad_tcp = tls_text_with_identity(
        optional.addr,
        issued.der.clone(),
        Some((vec![bad_der], bad_key)),
        b"http/1.1",
        b"GET /hello.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        bad_tcp.is_err(),
        "TCP TLS optional принял невалидный сертификат: {bad_tcp:?}"
    );
    optional.stop().await;

    let off = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0 quic ssl http2; http3 on; ssl_verify_client off; ssl_certificate \"{cert}\"; ssl_certificate_key \"{key}\"; root \"{root}\"; }} }}"
    ))
    .await;
    let (status, body) = h3_get(off.addr, issued.der, "/hello.txt").await.unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, b"H3MTLS");
    off.stop().await;
}

#[tokio::test]
async fn http3_off_does_not_bind_udp() {
    let dir = tempfile::tempdir().unwrap();
    let issued = issue();
    let (cert, key) = write_pair(dir.path(), &issued);
    let root = slash(dir.path());
    for http3 in ["", "http3 off;"] {
        let live = Live::boot(&format!(
            "events {{ worker_connections 8; }} http {{ server {{ listen 127.0.0.1:0 quic ssl; {http3} ssl_certificate \"{cert}\"; ssl_certificate_key \"{key}\"; root \"{root}\"; }} }}"
        ))
        .await;
        let udp = std::net::UdpSocket::bind(live.addr);
        assert!(udp.is_ok(), "UDP открыт без http3 on: {http3}");
        live.stop().await;
    }
}

#[tokio::test]
async fn http3_streams_above_cap_are_not_all_served() {
    let dir = tempfile::tempdir().unwrap();
    let issued = issue();
    let (cert, key) = write_pair(dir.path(), &issued);
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    std::fs::write(public.join("slow.bin"), vec![b'x'; 64]).unwrap();
    let root = slash(&public);
    let live = Live::boot(&format!(
        "events {{ worker_connections 8; }} http {{ http3_max_concurrent_streams 1; server {{ listen 127.0.0.1:0 quic ssl; http3 on; limit_rate 1; ssl_certificate \"{cert}\"; ssl_certificate_key \"{key}\"; root \"{root}\"; }} }}"
    ))
    .await;
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(h3_client(issued.der, None));
    let connection = endpoint
        .connect(live.addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(connection))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = futures_util::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let mut held = Vec::new();
    for _ in 0..4 {
        let request = hyper::Request::get("https://localhost/slow.bin")
            .body(())
            .unwrap();
        match timeout(Duration::from_millis(300), send.send_request(request)).await {
            Ok(Ok(stream)) => held.push(stream),
            _ => break,
        }
    }
    assert_eq!(held.len(), 1, "одновременно открыто {}", held.len());
    drop(held);
    live.stop().await;
}

#[tokio::test]
async fn quic_handshake_stall_closes_and_process_stays_up() {
    let dir = tempfile::tempdir().unwrap();
    let issued = issue();
    let (cert, key) = write_pair(dir.path(), &issued);
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    std::fs::write(public.join("hello.txt"), "H3FILE").unwrap();
    let root = slash(&public);
    let conf = dir.path().join("nginx.conf");
    std::fs::write(
        &conf,
        format!(
            "events {{ worker_connections 8; }} http {{ server {{ listen 127.0.0.1:0 quic ssl; http3 on; quic_handshake_timeout 1s; ssl_certificate \"{cert}\"; ssl_certificate_key \"{key}\"; root \"{root}\"; }} }}"
        ),
    )
    .unwrap();
    let config = crate::config::load(&conf).unwrap();
    let server = Server::bind(config).await.unwrap();
    let addr = server.local_addr();
    let active = server.share_active();
    let shutdown = CancellationToken::new();
    let token = shutdown.clone();
    let task = tokio::spawn(async move { server.serve(token).await.unwrap() });

    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_nonblocking(true).unwrap();
    let stall = Arc::new(Stall {
        udp,
        sent: Arc::new(AtomicBool::new(false)),
        waker: Mutex::new(None),
    });
    let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        Arc::clone(&stall) as Arc<dyn quinn::AsyncUdpSocket>,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    endpoint.set_default_client_config(h3_client(issued.der.clone(), None));
    let connecting = endpoint.connect(addr, "localhost").unwrap();
    let stalled = tokio::spawn(async move {
        let _endpoint = endpoint;
        let _ = connecting.await;
    });
    let waiting = Instant::now();
    while active.load(Ordering::SeqCst) == 0 {
        if waiting.elapsed() > Duration::from_secs(2) {
            panic!("рукопожатие не принято");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let held = Instant::now();
    while active.load(Ordering::SeqCst) != 0 {
        if held.elapsed() > Duration::from_secs(4) {
            panic!("сессия не закрыта");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        held.elapsed() >= Duration::from_millis(800),
        "закрылось раньше таймаута: {:?}",
        held.elapsed()
    );
    assert!(!task.is_finished(), "процесс завершился");
    let (status, body) = h3_get(addr, issued.der, "/hello.txt").await.unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, b"H3FILE");
    stalled.abort();
    shutdown.cancel();
    task.await.unwrap();
}

#[test]
fn http3_hq_rejected_and_stream_buffer_unknown() {
    let dir = tempfile::tempdir().unwrap();
    let hq = dir.path().join("hq.conf");
    std::fs::write(
        &hq,
        "events { worker_connections 8; } http { server { listen 127.0.0.1:9; root t; http3_hq on; } }",
    )
    .unwrap();
    let err = crate::config::load(&hq).unwrap_err().to_string();
    assert!(err.contains("http3_hq"), "{err}");
    assert!(err.contains("есть в nginx, у нас пока нет"), "{err}");

    let unknown = dir.path().join("buf.conf");
    std::fs::write(
        &unknown,
        "events { worker_connections 8; } http { server { listen 127.0.0.1:9; root t; http3_stream_buffer_size 64k; } }",
    )
    .unwrap();
    let err = crate::config::load(&unknown).unwrap_err().to_string();
    assert!(err.contains("неизвестная директива"), "{err}");
    assert!(err.contains("http3_stream_buffer_size"), "{err}");

    let protocols = dir.path().join("tls.conf");
    std::fs::write(
        &protocols,
        "events { worker_connections 8; } http { server { listen 127.0.0.1:9 quic ssl; ssl_protocols TLSv1.2; ssl_certificate c.pem; ssl_certificate_key k.pem; root t; } }",
    )
    .unwrap();
    let err = crate::config::load(&protocols).unwrap_err().to_string();
    assert!(err.contains("HTTP/3 требует TLSv1.3"), "{err}");
}

struct Stall {
    udp: std::net::UdpSocket,
    sent: Arc<AtomicBool>,
    waker: Mutex<Option<std::task::Waker>>,
}

impl std::fmt::Debug for Stall {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("stall")
    }
}

impl quinn::AsyncUdpSocket for Stall {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(StallPoll {
            sent: Arc::clone(&self.sent),
        })
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> std::io::Result<()> {
        if self.sent.load(Ordering::SeqCst) {
            return Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "stall"));
        }
        self.udp.send_to(transmit.contents, transmit.destination)?;
        self.sent.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut std::task::Context<'_>,
        _bufs: &mut [std::io::IoSliceMut<'_>],
        _meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        *self.waker.lock().unwrap_or_else(|err| err.into_inner()) = Some(cx.waker().clone());
        Poll::Pending
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.udp.local_addr()
    }
}

struct StallPoll {
    sent: Arc<AtomicBool>,
}

impl std::fmt::Debug for StallPoll {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("stall-poll")
    }
}

impl quinn::UdpPoller for StallPoll {
    fn poll_writable(
        self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.sent.load(Ordering::SeqCst) {
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }
}

// ---- HTTP PROXY protocol (EDGE-REALIP-01) ----

fn pp_v1(src: &str, dst: &str, sport: u16, dport: u16) -> Vec<u8> {
    format!("PROXY TCP4 {src} {dst} {sport} {dport}\r\n").into_bytes()
}

fn pp_v1_kind(kind: &str, src: &str, dst: &str, sport: u16, dport: u16) -> Vec<u8> {
    format!("PROXY {kind} {src} {dst} {sport} {dport}\r\n").into_bytes()
}

fn pp_v2(command: u8, family: u8, transport: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
    out.push(0x20 | command);
    out.push((family << 4) | transport);
    out.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn pp_v2_inet(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, tlvs: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&src);
    payload.extend_from_slice(&dst);
    payload.extend_from_slice(&sport.to_be_bytes());
    payload.extend_from_slice(&dport.to_be_bytes());
    payload.extend_from_slice(tlvs);
    pp_v2(1, 1, 1, &payload)
}

fn pp_v2_inet6(src: [u8; 16], dst: [u8; 16], sport: u16, dport: u16, tlvs: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&src);
    payload.extend_from_slice(&dst);
    payload.extend_from_slice(&sport.to_be_bytes());
    payload.extend_from_slice(&dport.to_be_bytes());
    payload.extend_from_slice(tlvs);
    pp_v2(1, 2, 1, &payload)
}

fn with_http(header: &[u8], request: &[u8]) -> Vec<u8> {
    let mut out = header.to_vec();
    out.extend_from_slice(request);
    out
}

#[tokio::test]
async fn proxy_protocol_v1_parses_and_exposes_variables() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.html"), "PP").unwrap();
    let live = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0 proxy_protocol; root {}; add_header X-PP \"$proxy_protocol_addr|$proxy_protocol_port|$proxy_protocol_server_addr|$proxy_protocol_server_port\" always; }} }}",
        slash(root.path())
    ))
    .await;

    let response = raw(
        live.addr,
        &with_http(
            &pp_v1("203.0.113.9", "192.0.2.1", 12345, 8080),
            &ask("/", ""),
        ),
    )
    .await;
    let (head, body) = split_message(&response);
    assert!(head.contains("200"), "{head}");
    assert_eq!(body, b"PP");
    assert!(
        head.contains("x-pp: 203.0.113.9|12345|192.0.2.1|8080"),
        "{head}"
    );

    let response = raw(
        live.addr,
        &with_http(
            &pp_v1_kind("TCP6", "2001:db8::9", "2001:db8::1", 23456, 443),
            &ask("/", ""),
        ),
    )
    .await;
    let (head, body) = split_message(&response);
    assert!(head.contains("200"), "{head}");
    assert_eq!(body, b"PP");
    assert!(
        head.contains("x-pp: 2001:db8::9|23456|2001:db8::1|443"),
        "{head}"
    );

    let response = raw(live.addr, &with_http(b"PROXY UNKNOWN\r\n", &ask("/", ""))).await;
    let (head, body) = split_message(&response);
    assert!(head.contains("200"), "{head}");
    assert_eq!(body, b"PP");
    assert!(head.contains("x-pp: |||"), "{head}");
    live.stop().await;
}

#[tokio::test]
async fn proxy_protocol_v2_parses_ipv4_ipv6_local_unix_tlv() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.html"), "PP").unwrap();
    let live = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0 proxy_protocol; root {}; add_header X-PP \"$proxy_protocol_addr|$proxy_protocol_port|$proxy_protocol_server_addr|$proxy_protocol_server_port\" always; }} }}",
        slash(root.path())
    ))
    .await;

    let v4 = pp_v2_inet(
        [198, 51, 100, 7],
        [192, 0, 2, 33],
        1111,
        80,
        &[0x01, 0x00, 0x03, b'a', b'b', b'c'],
    );
    let response = raw(live.addr, &with_http(&v4, &ask("/", ""))).await;
    let (head, body) = split_message(&response);
    assert!(head.contains("200"), "{head}");
    assert_eq!(body, b"PP");
    assert!(
        head.contains("x-pp: 198.51.100.7|1111|192.0.2.33|80"),
        "{head}"
    );

    let src: [u8; 16] = "2001:db8::7"
        .parse::<std::net::Ipv6Addr>()
        .unwrap()
        .octets();
    let dst: [u8; 16] = "2001:db8::1"
        .parse::<std::net::Ipv6Addr>()
        .unwrap()
        .octets();
    let v6 = pp_v2_inet6(src, dst, 2222, 443, &[]);
    let response = raw(live.addr, &with_http(&v6, &ask("/", ""))).await;
    let (head, body) = split_message(&response);
    assert!(head.contains("200"), "{head}");
    assert_eq!(body, b"PP");
    assert!(
        head.contains("x-pp: 2001:db8::7|2222|2001:db8::1|443"),
        "{head}"
    );

    for header in [
        pp_v2(0, 0, 0, &[]),
        pp_v2(1, 3, 1, &[0u8; 216]),
        pp_v2(1, 0, 0, &[]),
    ] {
        let response = raw(live.addr, &with_http(&header, &ask("/", ""))).await;
        let (head, body) = split_message(&response);
        assert!(head.contains("200"), "{head}");
        assert_eq!(body, b"PP");
        assert!(head.contains("x-pp: |||"), "{head}");
    }
    live.stop().await;
}

#[tokio::test]
async fn proxy_protocol_fragmented_pipelined_and_extra_bytes_belong_to_http() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("a.txt"), "AAA").unwrap();
    std::fs::write(root.path().join("b.txt"), "BBB").unwrap();
    let live = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0 proxy_protocol; root {}; }} }}",
        slash(root.path())
    ))
    .await;

    let mut wire = pp_v1("203.0.113.9", "192.0.2.1", 12345, 8080);
    wire.extend_from_slice(b"GET /a.txt HTTP/1.1\r\nHost: t\r\n\r\nGET /b.txt HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    let mut client = TcpStream::connect(live.addr).await.unwrap();
    client.set_nodelay(true).unwrap();
    for chunk in wire.chunks(5) {
        client.write_all(chunk).await.unwrap();
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let mut received = Vec::new();
    let mut tmp = [0u8; 2048];
    let started = Instant::now();
    loop {
        if obtained_both(&received) || started.elapsed() > Duration::from_secs(5) {
            break;
        }
        match timeout(Duration::from_millis(500), client.read(&mut tmp)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => received.extend_from_slice(&tmp[..n]),
            Ok(Err(_)) => break,
            Err(_) => {}
        }
    }
    let text = String::from_utf8_lossy(&received);
    assert_eq!(text.matches("AAA").count(), 1, "{text}");
    assert_eq!(text.matches("BBB").count(), 1, "{text}");
    assert!(text.contains("200"), "{text}");
    live.stop().await;
}

fn obtained_both(bytes: &[u8]) -> bool {
    let text = String::from_utf8_lossy(bytes);
    text.matches("AAA").count() == 1 && text.matches("BBB").count() == 1
}

#[tokio::test]
async fn proxy_protocol_h2c_keeps_connection_vars() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.html"), "H2PP").unwrap();
    let logs = tempfile::tempdir().unwrap();
    let log_path = logs.path().join("access.log");
    let live = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ log_format pp '$proxy_protocol_addr|$proxy_protocol_port'; server {{ listen 127.0.0.1:0 proxy_protocol http2; root {}; add_header X-PP \"$proxy_protocol_addr|$proxy_protocol_port\" always; access_log \"{}\" pp; }} }}",
        slash(root.path()),
        slash(&log_path)
    ))
    .await;

    let mut tcp = TcpStream::connect(live.addr).await.unwrap();
    tcp.write_all(&pp_v1("203.0.113.9", "192.0.2.1", 12345, 8080))
        .await
        .unwrap();
    let (mut client, conn) = h2::client::handshake(tcp).await.unwrap();
    let driver = tokio::spawn(conn);
    let request = hyper::Request::builder().uri("/").body(()).unwrap();
    let (response, _send) = client.send_request(request, true).unwrap();
    let response = timeout(Duration::from_secs(3), response)
        .await
        .expect("h2 таймаут")
        .unwrap();
    assert_eq!(response.status(), hyper::StatusCode::OK);
    assert_eq!(
        response.headers().get("x-pp").unwrap().to_str().unwrap(),
        "203.0.113.9|12345"
    );
    let mut body = response.into_body();
    let mut data = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        data.extend_from_slice(&chunk);
    }
    assert_eq!(data, b"H2PP");
    let mut logged = false;
    for _ in 0..100 {
        if let Ok(text) = std::fs::read_to_string(&log_path) {
            if text.contains("203.0.113.9|12345") {
                logged = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(logged, "H2 access_log потерял $proxy_protocol_*");
    drop(body);
    drop(client);
    driver.abort();
    let _ = driver.await;
    live.stop().await;
}

async fn assert_closed_without_response(addr: SocketAddr, wire: &[u8]) {
    let mut client = TcpStream::connect(addr).await.unwrap();
    let _ = client.write_all(wire).await;
    let _ = client.shutdown().await;
    let mut buf = [0u8; 64];
    match timeout(Duration::from_secs(2), client.read(&mut buf))
        .await
        .expect("соединение не закрыто")
    {
        Ok(0) => {}
        Err(_) => {}
        Ok(n) => panic!(
            "ожидалось закрытие без ответа, получено {:?}",
            String::from_utf8_lossy(&buf[..n])
        ),
    }
}

#[tokio::test]
async fn proxy_protocol_malformed_truncated_and_missing_header_fail_closed() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.html"), "OK").unwrap();
    let live = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0 proxy_protocol; root {}; }} }}",
        slash(root.path())
    ))
    .await;
    let http = ask("/", "");

    // Обычный HTTP без PROXY-заголовка: никакого fallback-ответа.
    assert_closed_without_response(live.addr, &http).await;

    let mut bad_v2_signature = pp_v2_inet([1, 2, 3, 4], [5, 6, 7, 8], 1, 2, &[]);
    bad_v2_signature[11] = b'X';
    let mut bad_v2_version = pp_v2_inet([1, 2, 3, 4], [5, 6, 7, 8], 1, 2, &[]);
    bad_v2_version[12] = 0x31;
    let mut bad_v2_command = pp_v2_inet([1, 2, 3, 4], [5, 6, 7, 8], 1, 2, &[]);
    bad_v2_command[12] = 0x22;
    let mut oversize = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
    oversize.extend_from_slice(&[0x21, 0x11, 0xff, 0xff]);

    let mut bad_tlv = vec![1, 2, 3, 4, 5, 6, 7, 8];
    bad_tlv.extend_from_slice(&1u16.to_be_bytes());
    bad_tlv.extend_from_slice(&2u16.to_be_bytes());
    bad_tlv.extend_from_slice(&[0x01, 0x00, 0x05, b'x']);
    let mut trailing_tlv = vec![1, 2, 3, 4, 5, 6, 7, 8];
    trailing_tlv.extend_from_slice(&1u16.to_be_bytes());
    trailing_tlv.extend_from_slice(&2u16.to_be_bytes());
    trailing_tlv.extend_from_slice(&[0x00, 0x00]);

    let mut cases: Vec<Vec<u8>> = Vec::new();
    for header in [
        b"PROXY TCP4 1.2.3.4 5.6.7.8 70000 80\r\n".to_vec(),
        b"PROXY TCP4 1.2.3.4 5.6.7.8 abc 80\r\n".to_vec(),
        b"PROXY TCP4 1.2.3.4 5.6.7.8 +80 80\r\n".to_vec(),
        b"PROXY TCP4 1.2.3.4 5.6.7.8 80 80 1\r\n".to_vec(),
        b"PROXY TCP4 ::1 ::1 80 80\r\n".to_vec(),
        b"PROXY TCP6 1.2.3.4 5.6.7.8 80 80\r\n".to_vec(),
        b"PROXY TCP4 1.2.3.4 5.6.7.8 80 80\n".to_vec(),
        b"PROXY TCP5 1.2.3.4 5.6.7.8 80 80\r\n".to_vec(),
        b"PROXY  TCP4 1.2.3.4 5.6.7.8 80 80\r\n".to_vec(),
        b"PROXY\r\n".to_vec(),
        b"PROXYX TCP4 1.2.3.4 5.6.7.8 80 80\r\n".to_vec(),
        {
            let mut long = b"PROXY TCP4 ".to_vec();
            long.resize(crate::server::proxy_protocol::V1_MAX + 1, b'A');
            long
        },
        bad_v2_signature,
        bad_v2_version,
        bad_v2_command,
        oversize,
        pp_v2(1, 1, 1, &[0u8; 8]),
        pp_v2(1, 4, 1, &[0u8; 12]),
        pp_v2(1, 1, 2, &[0u8; 12]),
        pp_v2(1, 1, 1, &bad_tlv),
        pp_v2(1, 1, 1, &trailing_tlv),
        pp_v2(1, 2, 1, &[0u8; 35]),
    ] {
        cases.push(with_http(&header, &http));
    }
    // Обрыв v2: подпись без длины и заголовок с недостающими байтами payload.
    cases.push(b"\r\n\r\n\0\r\nQUIT\n".to_vec());
    let mut short = pp_v2(1, 1, 1, &[0u8; 12]);
    short.truncate(short.len() - 3);
    cases.push(short);
    for wire in cases {
        assert_closed_without_response(live.addr, &wire).await;
    }
    live.stop().await;
}

#[tokio::test]
async fn proxy_protocol_header_timeout_closes_connection() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.html"), "OK").unwrap();
    let live = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ client_header_timeout 1s; server {{ listen 127.0.0.1:0 proxy_protocol; root {}; }} }}",
        slash(root.path())
    ))
    .await;
    for partial in [&b""[..], &b"PROXY TCP4 203.0.113.1"[..]] {
        let mut client = TcpStream::connect(live.addr).await.unwrap();
        client.write_all(partial).await.unwrap();
        let started = Instant::now();
        let mut buf = [0u8; 8];
        match timeout(Duration::from_secs(4), client.read(&mut buf))
            .await
            .expect("соединение не закрыто по таймауту")
        {
            Ok(0) => {}
            Err(_) => {}
            Ok(n) => panic!("получено {n} байт вместо закрытия"),
        }
        assert!(
            started.elapsed() >= Duration::from_millis(700),
            "{:?}",
            started.elapsed()
        );
    }
    live.stop().await;
}

#[tokio::test]
async fn proxy_protocol_realip_trusted_untrusted_and_xff_unchanged() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.html"), "OK").unwrap();

    let trusted = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0 proxy_protocol; root {}; set_real_ip_from 127.0.0.1; real_ip_header proxy_protocol; allow 203.0.113.9; deny all; add_header X-Remote \"$remote_addr|$remote_port|$binary_remote_addr|$proxy_protocol_addr\" always; }} }}",
        slash(root.path())
    ))
    .await;
    let allowed = raw(
        trusted.addr,
        &with_http(
            &pp_v1("203.0.113.9", "192.0.2.1", 12345, 8080),
            &ask("/", ""),
        ),
    )
    .await;
    let (head, body) = split_message(&allowed);
    assert!(head.contains("200"), "{head}");
    assert_eq!(body, b"OK");
    assert!(
        head.contains("x-remote: 203.0.113.9|12345|203.0.113.9|203.0.113.9"),
        "{head}"
    );
    let denied = raw(
        trusted.addr,
        &with_http(
            &pp_v1("198.51.100.1", "192.0.2.1", 12345, 8080),
            &ask("/", ""),
        ),
    )
    .await;
    assert!(split_message(&denied).0.contains("403"));
    trusted.stop().await;

    let untrusted = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0 proxy_protocol; root {}; set_real_ip_from 10.0.0.0/8; real_ip_header proxy_protocol; allow 203.0.113.9; deny all; add_header X-Remote \"$remote_addr|$remote_port|$proxy_protocol_addr\" always; }} }}",
        slash(root.path())
    ))
    .await;
    let response = raw(
        untrusted.addr,
        &with_http(
            &pp_v1("203.0.113.9", "192.0.2.1", 12345, 8080),
            &ask("/", ""),
        ),
    )
    .await;
    let (head, _) = split_message(&response);
    assert!(head.contains("403"), "{head}");
    let line = head
        .lines()
        .find(|line| line.starts_with("x-remote: "))
        .unwrap_or_else(|| panic!("нет X-Remote: {head}"));
    assert!(line.starts_with("x-remote: 127.0.0.1|"), "{line}");
    assert!(line.ends_with("|203.0.113.9"), "{line}");
    assert!(!line.contains("|12345|"), "{line}");
    untrusted.stop().await;

    // Существующий X-Forwarded-For path не изменён: заголовок от доверенного
    // socket peer'а, но не PROXY protocol.
    let xff = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0 proxy_protocol; root {}; set_real_ip_from 127.0.0.1; real_ip_header X-Forwarded-For; allow 198.51.100.7; deny all; add_header X-Remote \"$remote_addr|$proxy_protocol_addr\" always; }} }}",
        slash(root.path())
    ))
    .await;
    let allowed = raw(
        xff.addr,
        &with_http(
            &pp_v1("203.0.113.9", "192.0.2.1", 12345, 8080),
            &ask("/", "X-Forwarded-For: 198.51.100.7\r\n"),
        ),
    )
    .await;
    let (head, body) = split_message(&allowed);
    assert!(head.contains("200"), "{head}");
    assert_eq!(body, b"OK");
    assert!(
        head.contains("x-remote: 198.51.100.7|203.0.113.9"),
        "{head}"
    );
    let denied = raw(
        xff.addr,
        &with_http(
            &pp_v1("203.0.113.9", "192.0.2.1", 12345, 8080),
            &ask("/", "X-Forwarded-For: 198.51.100.8\r\n"),
        ),
    )
    .await;
    assert!(split_message(&denied).0.contains("403"));
    xff.stop().await;

    // real_ip_recursive для proxy_protocol не добавляет цепочки: адрес один.
    let recursive = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0 proxy_protocol; root {}; set_real_ip_from 127.0.0.1; real_ip_header proxy_protocol; real_ip_recursive on; allow 203.0.113.9; deny all; }} }}",
        slash(root.path())
    ))
    .await;
    let response = raw(
        recursive.addr,
        &with_http(
            &pp_v1("203.0.113.9", "192.0.2.1", 12345, 8080),
            &ask("/", ""),
        ),
    )
    .await;
    assert!(split_message(&response).0.contains("200"));
    recursive.stop().await;
}

#[tokio::test]
async fn proxy_protocol_realip_limit_req_uses_effective_address() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.html"), "OK").unwrap();

    let trusted = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ limit_req_zone $binary_remote_addr zone=one:1m rate=1r/s; server {{ listen 127.0.0.1:0 proxy_protocol; root {}; set_real_ip_from 127.0.0.1; real_ip_header proxy_protocol; location / {{ limit_req zone=one burst=0 nodelay; }} }} }}",
        slash(root.path())
    ))
    .await;
    let first = raw(
        trusted.addr,
        &with_http(
            &pp_v1("203.0.113.9", "192.0.2.1", 12345, 8080),
            &ask("/", ""),
        ),
    )
    .await;
    assert!(split_message(&first).0.contains("200"));
    let again = raw(
        trusted.addr,
        &with_http(
            &pp_v1("203.0.113.9", "192.0.2.1", 12345, 8080),
            &ask("/", ""),
        ),
    )
    .await;
    assert!(split_message(&again).0.contains("503"));
    let other = raw(
        trusted.addr,
        &with_http(
            &pp_v1("203.0.113.10", "192.0.2.1", 12345, 8080),
            &ask("/", ""),
        ),
    )
    .await;
    assert!(split_message(&other).0.contains("200"));
    trusted.stop().await;

    // Недоверенный peer: ключ остаётся socket-адресом, PROXY-источник не
    // влияет на limit_req.
    let untrusted = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ limit_req_zone $binary_remote_addr zone=one:1m rate=1r/s; server {{ listen 127.0.0.1:0 proxy_protocol; root {}; set_real_ip_from 10.0.0.0/8; real_ip_header proxy_protocol; location / {{ limit_req zone=one burst=0 nodelay; }} }} }}",
        slash(root.path())
    ))
    .await;
    let first = raw(
        untrusted.addr,
        &with_http(
            &pp_v1("203.0.113.20", "192.0.2.1", 12345, 8080),
            &ask("/", ""),
        ),
    )
    .await;
    assert!(split_message(&first).0.contains("200"));
    let second = raw(
        untrusted.addr,
        &with_http(
            &pp_v1("203.0.113.21", "192.0.2.1", 12345, 8080),
            &ask("/", ""),
        ),
    )
    .await;
    assert!(split_message(&second).0.contains("503"));
    untrusted.stop().await;
}

#[tokio::test]
async fn proxy_protocol_realip_limit_conn_uses_effective_address() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let arrived = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(tokio::sync::Notify::new());
    let count = Arc::clone(&arrived);
    let go = Arc::clone(&release);
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let count = Arc::clone(&count);
            let go = Arc::clone(&go);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = timeout(Duration::from_secs(2), socket.read(&mut buf)).await;
                count.fetch_add(1, Ordering::SeqCst);
                go.notified().await;
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    let live = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ limit_conn_zone $binary_remote_addr zone=c:1m; proxy_connect_timeout 2s; proxy_read_timeout 3s; proxy_send_timeout 2s; server {{ listen 127.0.0.1:0 proxy_protocol; set_real_ip_from 127.0.0.1; real_ip_header proxy_protocol; location / {{ limit_conn c 1; limit_conn_status 429; proxy_pass http://{upstream}; }} }} }}"
    ))
    .await;
    let addr = live.addr;
    let first_wire = with_http(
        &pp_v1("203.0.113.30", "192.0.2.1", 12345, 8080),
        &ask("/", ""),
    );
    let first = tokio::spawn(async move { raw(addr, &first_wire).await });
    timeout(Duration::from_secs(3), async {
        while arrived.load(Ordering::SeqCst) < 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("первый запрос не дошёл до upstream");
    let same_source = raw(
        live.addr,
        &with_http(
            &pp_v1("203.0.113.30", "192.0.2.1", 12345, 8080),
            &ask("/", ""),
        ),
    )
    .await;
    assert!(
        split_message(&same_source).0.contains("429"),
        "{}",
        split_message(&same_source).0
    );
    let other_wire = with_http(
        &pp_v1("203.0.113.31", "192.0.2.1", 12345, 8080),
        &ask("/", ""),
    );
    let other = tokio::spawn(async move { raw(addr, &other_wire).await });
    timeout(Duration::from_secs(3), async {
        while arrived.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("другой эффективный адрес не прошёл limit_conn");
    release.notify_waiters();
    let first = timeout(Duration::from_secs(4), first)
        .await
        .unwrap()
        .unwrap();
    let other = timeout(Duration::from_secs(4), other)
        .await
        .unwrap()
        .unwrap();
    assert!(split_message(&first).0.contains("200"));
    assert!(split_message(&other).0.contains("200"));
    live.stop().await;
}

#[tokio::test]
async fn proxy_protocol_variables_in_access_log_proxy_and_fastcgi() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.html"), "LOG").unwrap();
    let logs = tempfile::tempdir().unwrap();
    let log_path = logs.path().join("access.log");
    let live = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ log_format pp '$proxy_protocol_addr|$proxy_protocol_port|$proxy_protocol_server_addr|$proxy_protocol_server_port'; server {{ listen 127.0.0.1:0 proxy_protocol; root {}; access_log \"{}\" pp; }} }}",
        slash(root.path()),
        slash(&log_path)
    ))
    .await;
    let response = raw(
        live.addr,
        &with_http(
            &pp_v1("203.0.113.9", "192.0.2.1", 12345, 8080),
            &ask("/", ""),
        ),
    )
    .await;
    assert!(split_message(&response).0.contains("200"));
    let mut found = false;
    for _ in 0..100 {
        if let Ok(text) = std::fs::read_to_string(&log_path) {
            if text.contains("203.0.113.9|12345|192.0.2.1|8080") {
                found = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(found, "access_log не содержит $proxy_protocol_*");
    live.stop().await;

    // proxy_set_header получает переменные PROXY protocol.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap = Arc::clone(&captured);
    let task = tokio::spawn(async move {
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        let mut raw = Vec::new();
        let mut tmp = [0u8; 2048];
        loop {
            match timeout(Duration::from_millis(200), socket.read(&mut tmp)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => raw.extend_from_slice(&tmp[..n]),
            }
        }
        *cap.lock().unwrap() = raw;
        let _ = socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nUP")
            .await;
    });
    let proxy = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ proxy_connect_timeout 2s; proxy_read_timeout 5s; proxy_send_timeout 2s; server {{ listen 127.0.0.1:0 proxy_protocol; location / {{ proxy_pass http://{upstream}; proxy_set_header X-PP \"$proxy_protocol_addr:$proxy_protocol_port\"; proxy_set_header X-PSA \"$proxy_protocol_server_addr:$proxy_protocol_server_port\"; }} }} }}"
    ))
    .await;
    let response = raw(
        proxy.addr,
        &with_http(
            &pp_v1("203.0.113.9", "192.0.2.1", 12345, 8080),
            &ask("/", ""),
        ),
    )
    .await;
    let (head, body) = split_message(&response);
    assert!(head.contains("200"), "{head}");
    assert_eq!(body, b"UP");
    task.await.unwrap();
    let seen = String::from_utf8_lossy(&captured.lock().unwrap()).to_ascii_lowercase();
    assert!(seen.contains("x-pp: 203.0.113.9:12345"), "{seen}");
    assert!(seen.contains("x-psa: 192.0.2.1:8080"), "{seen}");
    proxy.stop().await;

    // fastcgi_param получает те же переменные (значения видны в PARAMS).
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fcgi = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap = Arc::clone(&captured);
    let task = tokio::spawn(async move {
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        let mut raw = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            match timeout(Duration::from_millis(200), socket.read(&mut tmp)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => raw.extend_from_slice(&tmp[..n]),
            }
        }
        *cap.lock().unwrap() = raw;
        let page =
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 7\r\n\r\nfcgi-pp";
        let mut out = fcgi_record(6, page);
        out.extend_from_slice(&fcgi_record(3, &[0u8; 8]));
        let _ = socket.write_all(&out).await;
    });
    let app = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ fastcgi_connect_timeout 2s; fastcgi_read_timeout 5s; server {{ listen 127.0.0.1:0 proxy_protocol; location / {{ fastcgi_pass 127.0.0.1:{}; fastcgi_param PP \"$proxy_protocol_addr|$proxy_protocol_port\"; fastcgi_param PSA \"$proxy_protocol_server_addr|$proxy_protocol_server_port\"; }} }} }}",
        fcgi.port()
    ))
    .await;
    let response = raw(
        app.addr,
        &with_http(
            &pp_v1("203.0.113.9", "192.0.2.1", 12345, 8080),
            &ask("/", ""),
        ),
    )
    .await;
    let (head, body) = split_message(&response);
    assert!(head.contains("200"), "{head}");
    assert_eq!(body, b"fcgi-pp");
    task.await.unwrap();
    let raw = captured.lock().unwrap().clone();
    assert!(
        contains_bytes(&raw, b"PP203.0.113.9|12345"),
        "нет PP в FastCGI PARAMS"
    );
    assert!(
        contains_bytes(&raw, b"PSA192.0.2.1|8080"),
        "нет PSA в FastCGI PARAMS"
    );
    app.stop().await;
}

fn fcgi_record(kind: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len() as u16;
    let pad = ((8 - content.len() % 8) % 8) as u8;
    let mut out = vec![1, kind, 0, 1];
    out.extend_from_slice(&len.to_be_bytes());
    out.push(pad);
    out.push(0);
    out.extend_from_slice(content);
    out.resize(out.len() + usize::from(pad), 0);
    out
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|part| part == needle)
}

#[tokio::test]
async fn proxy_protocol_listener_is_independent_from_other_listens() {
    // Отдельный plain listener без proxy_protocol продолжает работать, а
    // listener с proxy_protocol не принимает обычный HTTP.
    let reserved = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let plain_port = reserved.local_addr().unwrap().port();
    drop(reserved);
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.html"), "OK").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    std::fs::write(
        &path,
        format!(
            "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0 proxy_protocol; root {}; }} server {{ listen 127.0.0.1:{plain_port}; root {}; }} }}",
            slash(root.path()),
            slash(root.path())
        ),
    )
    .unwrap();
    let config = crate::config::load(&path).unwrap();
    let server = Server::bind(config).await.unwrap();
    let addrs = server.local_addrs();
    assert_eq!(addrs.len(), 2);
    let proxy_addr = addrs[0];
    let plain_addr = addrs[1];
    let shutdown = CancellationToken::new();
    let token = shutdown.clone();
    let task = tokio::spawn(async move { server.serve(token).await.unwrap() });

    let response = raw(plain_addr, &ask("/", "")).await;
    assert!(split_message(&response).0.contains("200"));
    assert_closed_without_response(proxy_addr, &ask("/", "")).await;
    let response = raw(
        proxy_addr,
        &with_http(
            &pp_v1("203.0.113.9", "192.0.2.1", 12345, 8080),
            &ask("/", ""),
        ),
    )
    .await;
    assert!(split_message(&response).0.contains("200"));

    shutdown.cancel();
    task.await.unwrap();
}

#[tokio::test]
async fn reload_keeps_keepalive_session_and_serves_new_header() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("www");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("index.html"), "HOME").unwrap();
    let path = dir.path().join("nginx.conf");
    let first = format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0; root {}; add_header X-Gen one; }} }}",
        slash(&root)
    );
    std::fs::write(&path, &first).unwrap();
    let config = crate::config::load(&path).unwrap();
    let server = Server::bind(config).await.unwrap();
    let addr = server.local_addr();
    let shutdown = CancellationToken::new();
    let serve_server = server.clone();
    let serve_shutdown = shutdown.clone();
    let task = tokio::spawn(async move { serve_server.serve(serve_shutdown).await.unwrap() });

    let mut client = TcpStream::connect(addr).await.unwrap();
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: keep-alive\r\n\r\n")
        .await
        .unwrap();
    let first_response = timeout(
        Duration::from_secs(3),
        crate::http::read_response(&mut client),
    )
    .await
    .unwrap()
    .unwrap();
    let first_text = String::from_utf8_lossy(&first_response).to_ascii_lowercase();
    assert!(first_text.contains("x-gen: one"), "{first_text}");

    let second = format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0; root {}; add_header X-Gen two; }} }}",
        slash(&root)
    );
    std::fs::write(&path, &second).unwrap();
    server.reload_path(&path).await.unwrap();

    client
        .write_all(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: keep-alive\r\n\r\n")
        .await
        .unwrap();
    let kept = timeout(
        Duration::from_secs(3),
        crate::http::read_response(&mut client),
    )
    .await
    .unwrap()
    .unwrap();
    let kept_text = String::from_utf8_lossy(&kept).to_ascii_lowercase();
    assert!(kept_text.contains("200"), "{kept_text}");

    let fresh = raw(
        addr,
        b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    let fresh_text = String::from_utf8_lossy(&fresh).to_ascii_lowercase();
    assert!(fresh_text.contains("x-gen: two"), "{fresh_text}");

    shutdown.cancel();
    task.await.unwrap();
}

#[tokio::test]
async fn reload_rejects_broken_config_and_keeps_old_door() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("www");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("index.html"), "HOME").unwrap();
    let path = dir.path().join("nginx.conf");
    let first = format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0; root {}; add_header X-Gen one; }} }}",
        slash(&root)
    );
    std::fs::write(&path, &first).unwrap();
    let config = crate::config::load(&path).unwrap();
    let server = Server::bind(config).await.unwrap();
    let addr = server.local_addr();
    let shutdown = CancellationToken::new();
    let serve_server = server.clone();
    let serve_shutdown = shutdown.clone();
    let task = tokio::spawn(async move { serve_server.serve(serve_shutdown).await.unwrap() });

    std::fs::write(
        &path,
        "events { worker_connections 16; } http { server { listen",
    )
    .unwrap();
    let err = server.reload_path(&path).await.unwrap_err();
    let message = err.to_string();
    assert!(message.contains("nginx.conf"), "{message}");
    assert!(message.contains(':'), "{message}");

    std::fs::write(
        &path,
        format!(
            "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0; root {}; http3_hq on; }} }}",
            slash(&root)
        ),
    )
    .unwrap();
    let err = server.reload_path(&path).await.unwrap_err();
    let message = err.to_string();
    assert!(message.contains("http3_hq"), "{message}");
    assert!(
        message.contains("есть в nginx, у нас пока нет"),
        "{message}"
    );
    assert!(message.contains("nginx.conf"), "{message}");

    let response = raw(
        addr,
        b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    let text = String::from_utf8_lossy(&response).to_ascii_lowercase();
    assert!(text.contains("x-gen: one"), "{text}");

    shutdown.cancel();
    task.await.unwrap();
}

#[tokio::test]
async fn reload_queued_tcp_uses_accepting_listener_and_closes_if_removed() {
    let main_root = tempfile::tempdir().unwrap();
    let extra_root = tempfile::tempdir().unwrap();
    std::fs::write(main_root.path().join("index.html"), "MAIN").unwrap();
    std::fs::write(extra_root.path().join("index.html"), "EXTRA").unwrap();
    let first = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let main_port = first.local_addr().unwrap().port();
    let extra_port = second.local_addr().unwrap().port();
    drop(first);
    drop(second);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    let conf = |extra: Option<&str>| {
        let extra_block = match extra {
            Some(header) => format!(
                "server {{ listen 127.0.0.1:{extra_port}; root {}; add_header X-Gen {header}; }} ",
                slash(extra_root.path())
            ),
            None => String::new(),
        };
        format!(
            "events {{ worker_connections 1; }} http {{ server {{ listen 127.0.0.1:{main_port}; root {}; add_header X-Gen main; }} {extra_block}}}",
            slash(main_root.path())
        )
    };
    std::fs::write(&path, conf(Some("old"))).unwrap();
    let config = crate::config::load(&path).unwrap();
    let server = Server::bind(config).await.unwrap();
    let shutdown = CancellationToken::new();
    let serve_server = server.clone();
    let serve_shutdown = shutdown.clone();
    let task = tokio::spawn(async move { serve_server.serve(serve_shutdown).await.unwrap() });
    let main_addr = SocketAddr::from(([127, 0, 0, 1], main_port));
    let extra_addr = SocketAddr::from(([127, 0, 0, 1], extra_port));

    let blocker = TcpStream::connect(main_addr).await.unwrap();
    wait_until(|| server.active() == 1).await;
    let mut queued = TcpStream::connect(extra_addr).await.unwrap();
    queued
        .write_all(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    std::fs::write(&path, conf(Some("new"))).unwrap();
    server.reload_path(&path).await.unwrap();
    drop(blocker);
    let response = timeout(
        Duration::from_secs(3),
        crate::http::read_response(&mut queued),
    )
    .await
    .unwrap()
    .unwrap();
    let text = String::from_utf8_lossy(&response).to_ascii_lowercase();
    assert!(text.contains("x-gen: old"), "{text}");
    assert!(!text.contains("x-gen: new"), "{text}");
    drop(queued);
    wait_until(|| server.active() == 0).await;

    let blocker = TcpStream::connect(main_addr).await.unwrap();
    wait_until(|| server.active() == 1).await;
    let mut queued = TcpStream::connect(extra_addr).await.unwrap();
    queued
        .write_all(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    std::fs::write(&path, conf(None)).unwrap();
    server.reload_path(&path).await.unwrap();
    drop(blocker);
    let mut buf = [0u8; 64];
    match timeout(Duration::from_secs(3), queued.read(&mut buf))
        .await
        .expect("соединение не закрыто")
    {
        Ok(0) | Err(_) => {}
        Ok(n) => panic!(
            "ожидалось закрытие без ответа, получено {:?}",
            String::from_utf8_lossy(&buf[..n])
        ),
    }

    shutdown.cancel();
    task.await.unwrap();
}

#[tokio::test]
async fn reload_keeps_stream_tcp_session_and_serves_new_proxy() {
    let first = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let first_up = first.local_addr().unwrap();
    let second = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second_up = second.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = first.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 16];
                loop {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if socket.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = second.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 16];
                if socket.read(&mut buf).await.is_ok() {
                    let _ = socket.write_all(b"two").await;
                }
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    let first_conf = format!(
        "events {{ worker_connections 16; }} stream {{ server {{ listen 127.0.0.1:0; proxy_pass {first_up}; }} }}"
    );
    std::fs::write(&path, &first_conf).unwrap();
    let config = crate::config::load(&path).unwrap();
    let server = Server::bind(config).await.unwrap();
    let addr = server.local_addr();
    let shutdown = CancellationToken::new();
    let serve_server = server.clone();
    let serve_shutdown = shutdown.clone();
    let task = tokio::spawn(async move { serve_server.serve(serve_shutdown).await.unwrap() });

    let mut client = TcpStream::connect(addr).await.unwrap();
    client.write_all(b"one").await.unwrap();
    let mut buf = [0u8; 8];
    let n = timeout(Duration::from_secs(3), client.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"one");

    let second_conf = format!(
        "events {{ worker_connections 16; }} stream {{ server {{ listen 127.0.0.1:0; proxy_pass {second_up}; }} }}"
    );
    std::fs::write(&path, &second_conf).unwrap();
    server.reload_path(&path).await.unwrap();

    client.write_all(b"stay").await.unwrap();
    let n = timeout(Duration::from_secs(3), client.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"stay");

    let mut fresh = TcpStream::connect(addr).await.unwrap();
    fresh.write_all(b"new").await.unwrap();
    let n = timeout(Duration::from_secs(3), fresh.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"two");

    shutdown.cancel();
    task.await.unwrap();
}

#[tokio::test]
async fn reload_keeps_stream_udp_binding() {
    let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let peers = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&peers);
    tokio::spawn(async move {
        let mut buf = [0u8; 64];
        loop {
            let Ok((n, peer)) = echo.recv_from(&mut buf).await else {
                break;
            };
            seen.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(peer);
            let _ = echo.send_to(&buf[..n], peer).await;
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    let text = format!(
        "events {{ worker_connections 16; }} stream {{ server {{ listen 127.0.0.1:0 udp; proxy_pass {echo_addr}; proxy_requests 0; proxy_timeout 2s; }} }}"
    );
    std::fs::write(&path, &text).unwrap();
    let config = crate::config::load(&path).unwrap();
    let server = Server::bind(config).await.unwrap();
    let addr = server.local_addr();
    let shutdown = CancellationToken::new();
    let serve_server = server.clone();
    let serve_shutdown = shutdown.clone();
    let task = tokio::spawn(async move { serve_server.serve(serve_shutdown).await.unwrap() });

    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(b"one", addr).await.unwrap();
    let mut buf = [0u8; 16];
    timeout(Duration::from_secs(3), client.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();

    server.reload_path(&path).await.unwrap();
    client.send_to(b"two", addr).await.unwrap();
    timeout(Duration::from_secs(3), client.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();

    let seen = peers.lock().unwrap_or_else(|err| err.into_inner()).clone();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert_eq!(seen[0], seen[1], "reload сбросил UDP binding");

    shutdown.cancel();
    task.await.unwrap();
}

#[tokio::test]
async fn reload_serves_new_mail_greeting() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    let first = "events { worker_connections 16; } mail { auth_http http://127.0.0.1:9/auth; server { listen 127.0.0.1:0; protocol smtp; server_name one.local; } }";
    std::fs::write(&path, first).unwrap();
    let config = crate::config::load(&path).unwrap();
    let server = Server::bind(config).await.unwrap();
    let addr = server.local_addr();
    let shutdown = CancellationToken::new();
    let serve_server = server.clone();
    let serve_shutdown = shutdown.clone();
    let task = tokio::spawn(async move { serve_server.serve(serve_shutdown).await.unwrap() });

    let mut client = TcpStream::connect(addr).await.unwrap();
    let mut line = vec![0u8; 64];
    let n = timeout(Duration::from_secs(3), client.read(&mut line))
        .await
        .unwrap()
        .unwrap();
    let greeting = String::from_utf8_lossy(&line[..n]);
    assert!(greeting.starts_with("220 one.local"), "{greeting}");

    let second = "events { worker_connections 16; } mail { auth_http http://127.0.0.1:9/auth; server { listen 127.0.0.1:0; protocol smtp; server_name two.local; } }";
    std::fs::write(&path, second).unwrap();
    server.reload_path(&path).await.unwrap();

    client.write_all(b"NOOP\r\n").await.unwrap();
    let n = timeout(Duration::from_secs(3), client.read(&mut line))
        .await
        .unwrap()
        .unwrap();
    assert!(n > 0);

    let mut fresh = TcpStream::connect(addr).await.unwrap();
    let n = timeout(Duration::from_secs(3), fresh.read(&mut line))
        .await
        .unwrap()
        .unwrap();
    let greeting = String::from_utf8_lossy(&line[..n]);
    assert!(greeting.starts_with("220 two.local"), "{greeting}");

    shutdown.cancel();
    task.await.unwrap();
}

#[tokio::test]
async fn reload_stream_tcp_keeps_tcp_door_when_udp_shares_the_port() {
    let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    let first = format!(
        "events {{ worker_connections 16; }} stream {{ server {{ listen 127.0.0.1:{port} udp; return \"udp-one\"; }} server {{ listen 127.0.0.1:{port}; return \"tcp-one\"; }} }}"
    );
    std::fs::write(&path, &first).unwrap();
    let config = crate::config::load(&path).unwrap();
    let server = Server::bind(config).await.unwrap();
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let shutdown = CancellationToken::new();
    let serve_server = server.clone();
    let serve_shutdown = shutdown.clone();
    let task = tokio::spawn(async move { serve_server.serve(serve_shutdown).await.unwrap() });

    let mut client = TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 16];
    let n = timeout(Duration::from_secs(3), client.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"tcp-one");

    let second = format!(
        "events {{ worker_connections 16; }} stream {{ server {{ listen 127.0.0.1:{port} udp; return \"udp-two\"; }} server {{ listen 127.0.0.1:{port}; return \"tcp-two\"; }} }}"
    );
    std::fs::write(&path, &second).unwrap();
    server.reload_path(&path).await.unwrap();

    let mut fresh = TcpStream::connect(addr).await.unwrap();
    let n = timeout(Duration::from_secs(3), fresh.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"tcp-two");

    shutdown.cancel();
    task.await.unwrap();
}

#[tokio::test]
async fn reload_stops_removed_udp_listen_and_can_bind_it_again() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    let first = "events { worker_connections 16; } stream { server { listen 127.0.0.1:0 udp; return \"udp-one\"; } }";
    std::fs::write(&path, first).unwrap();
    let config = crate::config::load(&path).unwrap();
    let server = Server::bind(config).await.unwrap();
    let addr = server.local_addr();
    let shutdown = CancellationToken::new();
    let serve_server = server.clone();
    let serve_shutdown = shutdown.clone();
    let task = tokio::spawn(async move { serve_server.serve(serve_shutdown).await.unwrap() });

    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(b"ping", addr).await.unwrap();
    let mut buf = [0u8; 16];
    let (n, _) = timeout(Duration::from_secs(3), client.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"udp-one");

    std::fs::write(
        &path,
        "events { worker_connections 16; } stream { server { listen 127.0.0.1:0; return \"tcp\"; } }",
    )
    .unwrap();
    server.reload_path(&path).await.unwrap();
    client.send_to(b"ping", addr).await.unwrap();
    let gone = timeout(Duration::from_millis(300), client.recv_from(&mut buf)).await;
    assert!(gone.is_err(), "снятый UDP listen продолжил отвечать");

    let restored = format!(
        "events {{ worker_connections 16; }} stream {{ server {{ listen 127.0.0.1:{} udp; return \"udp-two\"; }} }}",
        addr.port()
    );
    std::fs::write(&path, restored).unwrap();
    server.reload_path(&path).await.unwrap();
    client.send_to(b"ping", addr).await.unwrap();
    let (n, _) = timeout(Duration::from_secs(3), client.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"udp-two");

    shutdown.cancel();
    task.await.unwrap();
}

#[tokio::test]
async fn reload_http3_can_bind_port_after_udp_listen_removed() {
    let dir = tempfile::tempdir().unwrap();
    let issued = issue();
    let (cert, key) = write_pair(dir.path(), &issued);
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    std::fs::write(public.join("hello.txt"), "H3FILE").unwrap();
    let root = slash(&public);
    let path = dir.path().join("nginx.conf");
    std::fs::write(
        &path,
        "events { worker_connections 16; } stream { server { listen 127.0.0.1:0 udp; return \"udp-one\"; } }",
    )
    .unwrap();
    let config = crate::config::load(&path).unwrap();
    let server = Server::bind(config).await.unwrap();
    let addr = server.local_addr();
    let shutdown = CancellationToken::new();
    let serve_server = server.clone();
    let serve_shutdown = shutdown.clone();
    let task = tokio::spawn(async move { serve_server.serve(serve_shutdown).await.unwrap() });

    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(b"ping", addr).await.unwrap();
    let mut buf = [0u8; 16];
    let (n, _) = timeout(Duration::from_secs(3), client.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"udp-one");

    std::fs::write(
        &path,
        "events { worker_connections 16; } stream { server { listen 127.0.0.1:0; return \"tcp\"; } }",
    )
    .unwrap();
    server.reload_path(&path).await.unwrap();

    let restored = format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:{} quic ssl http2; http3 on; ssl_certificate \"{cert}\"; ssl_certificate_key \"{key}\"; root \"{root}\"; }} }}",
        addr.port()
    );
    std::fs::write(&path, restored).unwrap();
    server.reload_path(&path).await.unwrap();
    let (status, body) = h3_get(addr, issued.der.clone(), "/hello.txt")
        .await
        .unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, b"H3FILE");

    shutdown.cancel();
    task.await.unwrap();
}

#[tokio::test]
async fn reload_http3_binds_after_retired_udp_binding_idles() {
    let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 64];
        loop {
            let Ok((n, peer)) = echo.recv_from(&mut buf).await else {
                break;
            };
            let _ = echo.send_to(&buf[..n], peer).await;
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let issued = issue();
    let (cert, key) = write_pair(dir.path(), &issued);
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    std::fs::write(public.join("hello.txt"), "H3FILE").unwrap();
    let root = slash(&public);
    let path = dir.path().join("nginx.conf");
    let text = format!(
        "events {{ worker_connections 16; }} stream {{ server {{ listen 127.0.0.1:0 udp; proxy_pass {echo_addr}; proxy_requests 0; proxy_timeout 1s; }} }}"
    );
    std::fs::write(&path, &text).unwrap();
    let config = crate::config::load(&path).unwrap();
    let server = Server::bind(config).await.unwrap();
    let addr = server.local_addr();
    let shutdown = CancellationToken::new();
    let serve_server = server.clone();
    let serve_shutdown = shutdown.clone();
    let task = tokio::spawn(async move { serve_server.serve(serve_shutdown).await.unwrap() });

    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(b"one", addr).await.unwrap();
    let mut buf = [0u8; 16];
    timeout(Duration::from_secs(3), client.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();

    std::fs::write(
        &path,
        "events { worker_connections 16; } stream { server { listen 127.0.0.1:0; return \"tcp\"; } }",
    )
    .unwrap();
    server.reload_path(&path).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1200)).await;

    let restored = format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:{} quic ssl http2; http3 on; ssl_certificate \"{cert}\"; ssl_certificate_key \"{key}\"; root \"{root}\"; }} }}",
        addr.port()
    );
    std::fs::write(&path, restored).unwrap();
    server.reload_path(&path).await.unwrap();
    let (status, body) = h3_get(addr, issued.der.clone(), "/hello.txt")
        .await
        .unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, b"H3FILE");

    shutdown.cancel();
    task.await.unwrap();
}

#[tokio::test]
async fn reload_can_turn_http3_off_and_on_again() {
    let dir = tempfile::tempdir().unwrap();
    let issued = issue();
    let (cert, key) = write_pair(dir.path(), &issued);
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    std::fs::write(public.join("hello.txt"), "H3FILE").unwrap();
    let root = slash(&public);
    let path = dir.path().join("nginx.conf");
    let on = format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0 quic ssl http2; http3 on; ssl_certificate \"{cert}\"; ssl_certificate_key \"{key}\"; root \"{root}\"; }} }}"
    );
    std::fs::write(&path, &on).unwrap();
    let config = crate::config::load(&path).unwrap();
    let server = Server::bind(config).await.unwrap();
    let addr = server.local_addr();
    let shutdown = CancellationToken::new();
    let serve_server = server.clone();
    let serve_shutdown = shutdown.clone();
    let task = tokio::spawn(async move { serve_server.serve(serve_shutdown).await.unwrap() });

    let (status, body) = h3_get(addr, issued.der.clone(), "/hello.txt")
        .await
        .unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, b"H3FILE");

    let off = format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0 ssl http2; http3 off; ssl_certificate \"{cert}\"; ssl_certificate_key \"{key}\"; root \"{root}\"; }} }}"
    );
    std::fs::write(&path, off).unwrap();
    server.reload_path(&path).await.unwrap();

    std::fs::write(&path, &on).unwrap();
    server.reload_path(&path).await.unwrap();
    let (status, body) = h3_get(addr, issued.der.clone(), "/hello.txt")
        .await
        .unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, b"H3FILE");

    shutdown.cancel();
    task.await.unwrap();
}

#[tokio::test]
async fn reload_restores_removed_http3_listen() {
    let dir = tempfile::tempdir().unwrap();
    let issued = issue();
    let (cert, key) = write_pair(dir.path(), &issued);
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    std::fs::write(public.join("hello.txt"), "H3FILE").unwrap();
    let root = slash(&public);
    let path = dir.path().join("nginx.conf");
    let on = format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:0 quic ssl http2; http3 on; ssl_certificate \"{cert}\"; ssl_certificate_key \"{key}\"; root \"{root}\"; }} }}"
    );
    std::fs::write(&path, &on).unwrap();
    let config = crate::config::load(&path).unwrap();
    let server = Server::bind(config).await.unwrap();
    let addr = server.local_addr();
    let shutdown = CancellationToken::new();
    let serve_server = server.clone();
    let serve_shutdown = shutdown.clone();
    let task = tokio::spawn(async move { serve_server.serve(serve_shutdown).await.unwrap() });

    let (status, body) = h3_get(addr, issued.der.clone(), "/hello.txt")
        .await
        .unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, b"H3FILE");

    std::fs::write(
        &path,
        "events { worker_connections 16; } stream { server { listen 127.0.0.1:0; return \"tcp\"; } }",
    )
    .unwrap();
    server.reload_path(&path).await.unwrap();

    let restored = format!(
        "events {{ worker_connections 16; }} http {{ server {{ listen 127.0.0.1:{} quic ssl http2; http3 on; ssl_certificate \"{cert}\"; ssl_certificate_key \"{key}\"; root \"{root}\"; }} }}",
        addr.port()
    );
    std::fs::write(&path, restored).unwrap();
    server.reload_path(&path).await.unwrap();
    let (status, body) = h3_get(addr, issued.der.clone(), "/hello.txt")
        .await
        .unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, b"H3FILE");

    shutdown.cancel();
    task.await.unwrap();
}

#[tokio::test]
async fn bind_honours_listen_backlog() {
    let mut cfg = config(4, Duration::from_secs(2), Duration::from_secs(2));
    cfg.listen_backlog = Some(16);
    let server = Server::bind(cfg).await.unwrap();
    let addr = server.local_addr();
    let _client = TcpStream::connect(addr).await.unwrap();
}

#[tokio::test]
async fn bind_others_honours_endpoint_backlog() {
    let mut cfg = config(4, Duration::from_secs(2), Duration::from_secs(2));
    cfg.others.push(Endpoint {
        listen: "127.0.0.1:0".parse().unwrap(),
        sites: Vec::new(),
        tls: None,
        http2: crate::config::Http2::default(),
        http3: crate::config::Http3::default(),
        proxy_protocol: false,
        backlog: Some(8),
        ipv6only: None,
        reuseport: false,
        rcvbuf: None,
        sndbuf: None,
        so_keepalive: None,
    });
    let server = Server::bind(cfg).await.unwrap();
    let addrs = server.local_addrs();
    assert_eq!(addrs.len(), 2);
    let _client = TcpStream::connect(addrs[1]).await.unwrap();
}

#[tokio::test]
async fn bind_ipv6only_on_localhost_if_available() {
    let probe = tokio::net::TcpListener::bind("[::1]:0").await;
    let Ok(probe) = probe else {
        return;
    };
    drop(probe);
    let mut cfg = config(4, Duration::from_secs(2), Duration::from_secs(2));
    cfg.listen = "[::1]:0".parse().unwrap();
    cfg.listen_ipv6only = Some(true);
    cfg.listen_backlog = Some(32);
    let server = Server::bind(cfg).await.unwrap();
    let addr = server.local_addr();
    assert!(addr.is_ipv6(), "{addr}");
    let _client = TcpStream::connect(addr).await.unwrap();
}

#[tokio::test]
async fn http1_connection_moves_reading_writing_waiting() {
    let server = Server::bind(config(4, Duration::from_secs(5), Duration::from_secs(2)))
        .await
        .unwrap();
    let live = Arc::clone(&server.live);
    let addr = server.local_addr();
    let shutdown = CancellationToken::new();
    let serve_shutdown = shutdown.clone();
    let serve = tokio::spawn(async move { server.serve(serve_shutdown).await.unwrap() });

    let mut client = TcpStream::connect(addr).await.unwrap();
    wait_until(|| live.reading.load(Ordering::SeqCst) >= 1).await;
    assert_eq!(live.active.load(Ordering::SeqCst), 1);

    client
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let _ = timeout(
        Duration::from_secs(2),
        crate::http::read_response(&mut client),
    )
    .await
    .unwrap()
    .unwrap();
    wait_until(|| live.waiting.load(Ordering::SeqCst) >= 1).await;
    assert_eq!(live.reading.load(Ordering::SeqCst), 0);
    assert_eq!(live.writing.load(Ordering::SeqCst), 0);

    drop(client);
    wait_until(|| {
        live.reading.load(Ordering::SeqCst) == 0
            && live.writing.load(Ordering::SeqCst) == 0
            && live.waiting.load(Ordering::SeqCst) == 0
            && live.active.load(Ordering::SeqCst) == 0
    })
    .await;

    shutdown.cancel();
    serve.await.unwrap();
}

#[tokio::test]
async fn sendfile_http1_serves_the_same_bytes_and_https_h2_h3_still_read() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    std::fs::write(public.join("hello.txt"), "SENDFILE-BODY").unwrap();
    let root = slash(&public);
    let live = Live::boot(&format!(
        "events {{ worker_connections 8; }} http {{ sendfile on; sendfile_max_chunk 4; server {{ listen 127.0.0.1:0; root \"{root}\"; }} }}"
    ))
    .await;
    let plain = String::from_utf8_lossy(
        &raw(
            live.addr,
            b"GET /hello.txt HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await,
    )
    .into_owned();
    assert!(plain.contains("200"), "{plain}");
    assert!(
        plain.to_ascii_lowercase().contains("content-length: 13"),
        "{plain}"
    );
    assert!(plain.contains("SENDFILE-BODY"), "{plain}");
    live.stop().await;

    let h2 = Live::boot(&format!(
        "events {{ worker_connections 8; }} http {{ sendfile on; server {{ listen 127.0.0.1:0 http2; root \"{root}\"; }} }}"
    ))
    .await;
    let body = h2_body(h2.addr, "/hello.txt").await.unwrap();
    assert_eq!(body, b"SENDFILE-BODY");
    h2.stop().await;

    let issued = issue();
    let (cert, key) = write_pair(dir.path(), &issued);
    let tls = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ sendfile on; server {{ listen 127.0.0.1:0 ssl; ssl_certificate \"{cert}\"; ssl_certificate_key \"{key}\"; root \"{root}\"; }} }}"
    ))
    .await;
    let https = tls_text(
        tls.addr,
        issued.der.clone(),
        b"http/1.1",
        b"GET /hello.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(https.contains("SENDFILE-BODY"), "{https}");
    tls.stop().await;

    let h3 = Live::boot(&format!(
        "events {{ worker_connections 16; }} http {{ sendfile on; server {{ listen 127.0.0.1:0 quic ssl; http3 on; ssl_certificate \"{cert}\"; ssl_certificate_key \"{key}\"; root \"{root}\"; }} }}"
    ))
    .await;
    let (status, body) = h3_get(h3.addr, issued.der.clone(), "/hello.txt")
        .await
        .unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, b"SENDFILE-BODY");
    h3.stop().await;
}

#[tokio::test]
async fn sendfile_http1_body_starting_with_http_prefix_is_written_as_body() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    let content = "HTTP/1.1 body-bytes-after-response-headers";
    std::fs::write(public.join("body.txt"), content).unwrap();
    let root = slash(&public);
    let live = Live::boot(&format!(
        "events {{ worker_connections 8; }} http {{ sendfile on; sendfile_max_chunk 4; server {{ listen 127.0.0.1:0; root \"{root}\"; }} }}"
    ))
    .await;
    let plain = String::from_utf8_lossy(
        &raw(
            live.addr,
            b"GET /body.txt HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await,
    )
    .into_owned();
    assert!(plain.starts_with("HTTP/1.1 200"), "{plain}");
    assert!(plain.ends_with(content), "{plain}");
    live.stop().await;
}

#[tokio::test]
async fn local_addrs_lists_http_and_stream_together() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    std::fs::write(
        &path,
        "events { worker_connections 16; } http { server { listen 127.0.0.1:0; return 200 \"ok\"; } } stream { server { listen 127.0.0.1:0; return \"tcp\"; } }",
    )
    .unwrap();
    let config = crate::config::load(&path).unwrap();
    let server = Server::bind(config).await.unwrap();
    let addrs = server.local_addrs();
    assert_eq!(addrs.len(), 2, "{addrs:?}");
    assert_ne!(addrs[0], addrs[1]);
}

#[tokio::test]
async fn shutdown_under_concurrent_requests_finishes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    std::fs::write(
        &path,
        "events { worker_connections 64; } http { server { listen 127.0.0.1:0; root \".\"; location / { return 200 \"ok\"; } } }",
    )
    .unwrap();
    let config = crate::config::load(&path).unwrap();
    let server = Server::bind(config).await.unwrap();
    let addr = server.local_addr();
    let shutdown = CancellationToken::new();
    let token = shutdown.clone();
    let serve = tokio::spawn(async move { server.serve(token).await.unwrap() });
    let mut tasks = Vec::new();
    for _ in 0..16 {
        tasks.push(tokio::spawn(async move {
            let mut client = TcpStream::connect(addr).await.unwrap();
            let _ = client
                .write_all(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
                .await;
            let mut buf = Vec::new();
            let _ = client.read_to_end(&mut buf).await;
        }));
    }
    tokio::time::sleep(Duration::from_millis(30)).await;
    let started = Instant::now();
    shutdown.cancel();
    timeout(Duration::from_secs(5), serve)
        .await
        .expect("остановка уложилась в срок")
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(5));
    for task in tasks {
        let _ = task.await;
    }
}
