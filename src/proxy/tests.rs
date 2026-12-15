use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use super::*;

struct Mock {
    addr: SocketAddr,
    hits: Arc<Mutex<Vec<String>>>,
    accepts: Arc<AtomicU32>,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl Mock {
    async fn serve(response: &'static [u8], keep: bool) -> Self {
        Self::run(move |mut socket, hits| {
                let response = response.to_vec();
                async move {
                    loop {
                        let Some((head, body)) = read_message(&mut socket).await else {
                            break;
                        };
                        let text = format!("{head}\n{}", String::from_utf8_lossy(&body));
                        hits.lock().unwrap_or_else(|err| err.into_inner()).push(text);
                        if head.to_ascii_lowercase().contains("upgrade:") {
                            let _ = socket
                                .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
                                .await;
                            let mut ping = [0u8; 4];
                            if socket.read_exact(&mut ping).await.is_ok() {
                                let _ = socket.write_all(b"pong").await;
                            }
                            break;
                        }
                        if socket.write_all(&response).await.is_err() || !keep {
                            break;
                        }
                    }
                }
            })
            .await
    }

    async fn reset() -> Self {
        Self::run(|mut socket, hits| async move {
            if let Some((head, _)) = read_message(&mut socket).await {
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
            }
        })
        .await
    }

    async fn hold(gate: Arc<tokio::sync::Notify>) -> Self {
        Self::run(move |mut socket, hits| {
            let gate = Arc::clone(&gate);
            async move {
                if let Some((head, _)) = read_message(&mut socket).await {
                    hits.lock()
                        .unwrap_or_else(|err| err.into_inner())
                        .push(head);
                }
                gate.notified().await;
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nheld",
                    )
                    .await;
            }
        })
        .await
    }

    async fn stall() -> Self {
        Self::run(|_socket, _hits| async move {
            sleep(Duration::from_secs(30)).await;
        })
        .await
    }

    async fn later(delay: Duration) -> Self {
        Self::run(move |mut socket, hits| async move {
            if let Some((head, _)) = read_message(&mut socket).await {
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
            }
            sleep(delay).await;
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nslow")
                .await;
        })
        .await
    }

    async fn run<F, Fut>(handle: F) -> Self
    where
        F: Fn(TcpStream, Arc<Mutex<Vec<String>>>) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(Mutex::new(Vec::new()));
        let accepts = Arc::new(AtomicU32::new(0));
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let seen = Arc::clone(&hits);
        let opened = Arc::clone(&accepts);
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = stop.cancelled() => break,
                    result = listener.accept() => result,
                };
                let Ok((socket, _)) = accepted else { break };
                opened.fetch_add(1, Ordering::SeqCst);
                let hits = Arc::clone(&seen);
                tokio::spawn(handle(socket, hits));
            }
        });
        Self {
            addr,
            hits,
            accepts,
            shutdown,
            task,
        }
    }

    async fn stop(self) {
        self.shutdown.cancel();
        let _ = self.task.await;
    }
}

struct Running {
    addr: SocketAddr,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl Running {
    async fn boot(text: &str) -> Self {
        Self::boot_watched(text).await.0
    }

    /// То же, что `boot`, но возвращает клон `Proxy` (его `Arc<ProxyStats>`
    /// разделён с сервером) и клон `Config` для снимка метрик.
    async fn boot_watched(text: &str) -> (Self, Proxy, crate::config::Config) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nginx.conf");
        std::fs::write(&path, text).unwrap();
        let config = crate::config::load(&path).unwrap();
        let proxy = config.sites[0].locations[0].proxy.clone().unwrap();
        let metrics_config = config.clone();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let token = shutdown.clone();
        let task = tokio::spawn(async move {
            server.serve(token).await.unwrap();
        });
        (
            Self {
                addr,
                shutdown,
                task,
            },
            proxy,
            metrics_config,
        )
    }

    async fn stop(self) {
        self.shutdown.cancel();
        self.task.await.unwrap();
    }
}

fn conf(http_extra: &str, location: &str) -> String {
    format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\n{http_extra}\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\n{location}\n}}\n}}\n}}\n"
        )
}

async fn ask(addr: SocketAddr, request: &str) -> String {
    let mut socket = TcpStream::connect(addr).await.unwrap();
    socket.write_all(request.as_bytes()).await.unwrap();
    let buf = timeout(
        Duration::from_secs(5),
        crate::http::read_response(&mut socket),
    )
    .await
    .unwrap_or_else(|_| Ok(Vec::new()))
    .unwrap_or_default();
    String::from_utf8_lossy(&buf).into_owned()
}

async fn read_message(socket: &mut TcpStream) -> Option<(String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let end = loop {
        let n = socket.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|part| part == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
    };
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let mut body = buf[end + 4..].to_vec();
    let need = head
        .lines()
        .find_map(|line| {
            let rest = line
                .strip_prefix("Content-Length:")
                .or_else(|| line.strip_prefix("content-length:"))?;
            rest.trim().parse::<usize>().ok()
        })
        .unwrap_or(0);
    while body.len() < need {
        let n = socket.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(need);
    Some((head, body))
}

#[tokio::test]
async fn upstream_break_is_bad_gateway() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let running = Running::boot(&conf("", &format!("proxy_pass http://127.0.0.1:{port};"))).await;
    let response = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
    assert!(
        response.contains("502") || response.contains("504"),
        "{response}"
    );
    assert!(response.contains("шлюза"), "{response}");
    running.stop().await;
}

#[tokio::test]
async fn upstream_without_keepalive_closes_after_the_response() {
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nprox";
    let mock = Mock::serve(response, true).await;
    let running = Running::boot(&conf(
        "",
        &format!("proxy_pass http://127.0.0.1:{};", mock.addr.port()),
    ))
    .await;
    let first = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(first.contains("prox"), "{first}");
    let second = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(second.contains("prox"), "{second}");
    assert_eq!(mock.accepts.load(Ordering::SeqCst), 2);
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxies_request_and_strips_hop_headers() {
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close, X-Hop\r\nX-Hop: hidden\r\nKeep-Alive: timeout=5\r\nX-Show: visible\r\n\r\nok";
    let mock = Mock::serve(response, false).await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_set_header X-Real $remote_addr;\nproxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let body = ask(
            running.addr,
            "GET /api HTTP/1.1\r\nHost: t\r\nConnection: close, X-Drop\r\nX-Drop: secret\r\nKeep-Alive: timeout=9\r\nX-Keep: yes\r\n\r\n",
        )
        .await;
    let lower = body.to_ascii_lowercase();
    assert!(lower.contains("200"), "{body}");
    assert!(body.contains("ok"), "{body}");
    assert!(lower.contains("x-show"), "{body}");
    assert!(lower.contains("visible"), "{body}");
    assert!(!lower.contains("x-hop"), "{body}");
    assert!(!lower.contains("hidden"), "{body}");
    assert!(!lower.contains("timeout=5"), "{body}");
    let seen = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    let head = seen
        .first()
        .expect("апстрим не видел запрос")
        .to_ascii_lowercase();
    assert!(head.contains("get /api"), "{head}");
    assert!(head.contains("x-keep"), "{head}");
    assert!(head.contains("x-real"), "{head}");
    assert!(head.contains("127.0.0.1"), "{head}");
    assert!(!head.contains("x-drop"), "{head}");
    assert!(!head.contains("secret"), "{head}");
    assert!(!head.contains("timeout=9"), "{head}");
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn oversized_body_is_not_sent_upstream() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        false,
    )
    .await;
    let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nclient_max_body_size 4;\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
    let response = ask(
        running.addr,
        "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 100\r\n\r\n",
    )
    .await;
    assert!(response.contains("413"), "{response}");
    assert_eq!(mock.accepts.load(Ordering::SeqCst), 0);
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn get_retries_and_post_does_not() {
    let live = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        false,
    )
    .await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed = listener.local_addr().unwrap();
    drop(listener);
    let upstream = format!("upstream u {{ server {closed}; server {}; }}", live.addr);
    let running = Running::boot(&conf(&upstream, "proxy_pass http://u;")).await;
    let post = ask(
        running.addr,
        "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n",
    )
    .await;
    assert!(post.contains("502") || post.contains("504"), "{post}");
    assert!(
        live.hits
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .is_empty(),
        "POST ушёл на второй сервер"
    );
    let get = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
    assert!(get.contains("200"), "{get}");
    assert_eq!(
        live.hits
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .len(),
        1
    );
    running.stop().await;
    live.stop().await;
}

#[tokio::test]
async fn weights_and_failure_pause() {
    let heavy = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nA",
        false,
    )
    .await;
    let light = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nB",
        false,
    )
    .await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {} weight=2; server {} weight=1; }}",
            heavy.addr, light.addr
        ),
        "proxy_pass http://u;",
    ))
    .await;
    for _ in 0..3 {
        let response = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
        assert!(response.contains("200"), "{response}");
    }
    assert_eq!(heavy.accepts.load(Ordering::SeqCst), 2);
    assert_eq!(light.accepts.load(Ordering::SeqCst), 1);
    running.stop().await;

    let bad = Mock::reset().await;
    let good = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        false,
    )
    .await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {} max_fails=1 fail_timeout=60s; server {}; }}",
            bad.addr, good.addr
        ),
        "proxy_pass http://u;",
    ))
    .await;
    let first = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
    assert!(first.contains("200"), "{first}");
    let second = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
    assert!(second.contains("200"), "{second}");
    assert_eq!(
        bad.accepts.load(Ordering::SeqCst),
        1,
        "упавший сервер взят снова"
    );
    assert_eq!(good.accepts.load(Ordering::SeqCst), 2);
    running.stop().await;
    heavy.stop().await;
    light.stop().await;
    bad.stop().await;
    good.stop().await;
}

#[tokio::test]
async fn keepalive_reuses_the_upstream_connection() {
    let mock = Mock::serve(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", true).await;
    let running = Running::boot(&conf(
        &format!("upstream u {{ server {}; keepalive 2; }}", mock.addr),
        "proxy_http_version 1.1;\nproxy_pass http://u;",
    ))
    .await;
    for _ in 0..2 {
        let response = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
        assert!(response.contains("200"), "{response}");
        assert!(response.contains("ok"), "{response}");
    }
    assert_eq!(mock.accepts.load(Ordering::SeqCst), 1);
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn websocket_bytes_pass_through() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        false,
    )
    .await;
    let running = Running::boot(&conf(
            "",
            &format!(
                "proxy_http_version 1.1;\nproxy_set_header Upgrade $http_upgrade;\nproxy_set_header Connection upgrade;\nproxy_pass http://{};",
                mock.addr
            ),
        ))
        .await;
    let mut socket = TcpStream::connect(running.addr).await.unwrap();
    socket
        .write_all(
            b"GET /chat HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        )
        .await
        .unwrap();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 256];
    let end = timeout(Duration::from_secs(2), async {
        loop {
            let n = socket.read(&mut tmp).await.unwrap();
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|part| part == b"\r\n\r\n") {
                break;
            }
        }
    })
    .await;
    assert!(end.is_ok(), "{}", String::from_utf8_lossy(&buf));
    let text = String::from_utf8_lossy(&buf);
    assert!(text.contains("101"), "{text}");
    socket.write_all(b"ping").await.unwrap();
    let mut pong = [0u8; 4];
    timeout(Duration::from_secs(2), socket.read_exact(&mut pong))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&pong, b"pong");
    running.stop().await;
    mock.stop().await;
}

#[test]
fn https_proxy_pass_loads_with_verify_on_and_variables_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    std::fs::write(
            &path,
            "events { worker_connections 8; } http { server { listen 127.0.0.1:9; location / { proxy_pass https://127.0.0.1:1; } } }\n",
        )
        .unwrap();
    let config = crate::config::load(&path).unwrap();
    let proxy = config.sites[0].locations[0].proxy.as_ref().unwrap();
    let tls = proxy.tls.as_ref().expect("https profile");
    assert!(tls.verify, "verify on by default");
    assert_eq!(tls.name_label, "127.0.0.1");
    assert!(!tls.config.enable_sni, "SNI off by default");
    assert_eq!(tls.config.alpn_protocols, vec![b"http/1.1".to_vec()]);
    std::fs::write(
            &path,
            "events { worker_connections 8; } http { server { listen 127.0.0.1:9; location / { proxy_pass http://$host; } } }\n",
        )
        .unwrap();
    let err = crate::config::load(&path).unwrap_err();
    assert!(err.to_string().contains("переменные"), "{err}");
}

const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

fn upstream(method: &str, left: SocketAddr, right: SocketAddr) -> String {
    format!("upstream u {{\n{method}\nserver {left};\nserver {right};\n}}")
}

async fn repeat(addr: SocketAddr, times: usize) {
    for _ in 0..times {
        let response = ask(addr, "GET /stick HTTP/1.1\r\nHost: t\r\n\r\n").await;
        assert!(response.contains("200"), "{response}");
    }
}

#[tokio::test]
async fn hash_stays_on_one_peer() {
    let left = Mock::serve(OK, false).await;
    let right = Mock::serve(OK, false).await;
    let running = Running::boot(&conf(
        &upstream("hash $request_uri consistent;", left.addr, right.addr),
        "proxy_pass http://u;",
    ))
    .await;
    repeat(running.addr, 8).await;
    let counts = [
        left.accepts.load(Ordering::SeqCst),
        right.accepts.load(Ordering::SeqCst),
    ];
    assert!(
        counts == [8, 0] || counts == [0, 8],
        "запросы к одному пути разошлись: {counts:?}"
    );
    running.stop().await;
    left.stop().await;
    right.stop().await;
}

#[tokio::test]
async fn ip_hash_stays_on_one_peer() {
    let left = Mock::serve(OK, false).await;
    let right = Mock::serve(OK, false).await;
    let running = Running::boot(&conf(
        &upstream("ip_hash;", left.addr, right.addr),
        "proxy_pass http://u;",
    ))
    .await;
    repeat(running.addr, 6).await;
    let counts = [
        left.accepts.load(Ordering::SeqCst),
        right.accepts.load(Ordering::SeqCst),
    ];
    assert!(
        counts == [6, 0] || counts == [0, 6],
        "один клиент ушёл на оба сервера: {counts:?}"
    );
    running.stop().await;
    left.stop().await;
    right.stop().await;
}

#[test]
fn ip_hash_uses_the_network_prefix() {
    let a = ip_hash("10.0.0.1".parse().unwrap());
    let same = ip_hash("10.0.0.9".parse().unwrap());
    let other = ip_hash("10.1.0.1".parse().unwrap());
    assert_eq!(a, same);
    assert_ne!(a, other);
}

#[tokio::test]
async fn least_conn_skips_the_busy_peer() {
    let gate = Arc::new(tokio::sync::Notify::new());
    let busy = Mock::hold(Arc::clone(&gate)).await;
    let free = Mock::serve(OK, false).await;
    let running = Running::boot(&conf(
        &upstream("least_conn;", busy.addr, free.addr),
        "proxy_pass http://u;",
    ))
    .await;
    let first = tokio::spawn(ask(running.addr, "GET /a HTTP/1.1\r\nHost: t\r\n\r\n"));
    for _ in 0..100 {
        if busy.accepts.load(Ordering::SeqCst) >= 1 {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(busy.accepts.load(Ordering::SeqCst), 1);
    let second = ask(running.addr, "GET /b HTTP/1.1\r\nHost: t\r\n\r\n").await;
    assert!(second.contains("200"), "{second}");
    assert_eq!(free.accepts.load(Ordering::SeqCst), 1, "{second}");
    assert_eq!(busy.accepts.load(Ordering::SeqCst), 1);
    gate.notify_one();
    let first = first.await.unwrap();
    assert!(first.contains("held"), "{first}");
    running.stop().await;
    busy.stop().await;
    free.stop().await;
}

#[tokio::test]
async fn random_reaches_both_peers() {
    let left = Mock::serve(OK, false).await;
    let right = Mock::serve(OK, false).await;
    let running = Running::boot(&conf(
        &upstream("random;", left.addr, right.addr),
        "proxy_pass http://u;",
    ))
    .await;
    repeat(running.addr, 40).await;
    assert!(left.accepts.load(Ordering::SeqCst) > 0);
    assert!(right.accepts.load(Ordering::SeqCst) > 0);
    running.stop().await;
    left.stop().await;
    right.stop().await;
}

#[tokio::test]
async fn least_time_prefers_the_fast_peer() {
    let slow = Mock::later(Duration::from_millis(200)).await;
    let fast = Mock::serve(OK, false).await;
    let running = Running::boot(&conf(
        &upstream("least_time header;", slow.addr, fast.addr),
        "proxy_pass http://u;",
    ))
    .await;
    for _ in 0..5 {
        let response = ask(running.addr, "GET /t HTTP/1.1\r\nHost: t\r\n\r\n").await;
        assert!(response.contains("200"), "{response}");
    }
    assert_eq!(slow.accepts.load(Ordering::SeqCst), 1);
    assert!(fast.accepts.load(Ordering::SeqCst) > slow.accepts.load(Ordering::SeqCst));
    running.stop().await;
    slow.stop().await;
    fast.stop().await;
}

#[tokio::test]
async fn sticky_cookie_returns_to_its_peer() {
    let left = Mock::serve(OK, false).await;
    let right = Mock::serve(OK, false).await;
    let block = format!(
            "upstream u {{\nserver {} route=a;\nserver {} route=b;\nsticky cookie node path=/ httponly;\n}}",
            left.addr, right.addr
        );
    let running = Running::boot(&conf(&block, "proxy_pass http://u;")).await;
    let first = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
    let lower = first.to_ascii_lowercase();
    assert!(lower.contains("200"), "{first}");
    assert!(lower.contains("set-cookie:"), "{first}");
    assert!(lower.contains("node=a"), "{first}");
    assert!(lower.contains("httponly"), "{first}");
    assert!(lower.contains("path=/"), "{first}");
    assert_eq!(left.accepts.load(Ordering::SeqCst), 1);
    assert_eq!(right.accepts.load(Ordering::SeqCst), 0);
    let to_b = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nCookie: node=b\r\n\r\n",
    )
    .await;
    assert!(to_b.contains("200"), "{to_b}");
    assert_eq!(right.accepts.load(Ordering::SeqCst), 1);
    let to_a = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nCookie: node=a\r\n\r\n",
    )
    .await;
    assert!(to_a.contains("200"), "{to_a}");
    assert_eq!(left.accepts.load(Ordering::SeqCst), 2);
    running.stop().await;
    left.stop().await;
    right.stop().await;
}

#[test]
fn rejects_unknown_balancer_and_a_second_method() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    let cases = [
        (
            "upstream u { server 127.0.0.1:1; hash $host; }",
            "ещё не принимается",
        ),
        (
            "upstream u { server 127.0.0.1:1; hash $uri; ip_hash; }",
            "один способ",
        ),
        (
            "upstream u { server 127.0.0.1:1; sticky learn name=x; }",
            "ещё не принимаются",
        ),
        (
            "upstream u { server 127.0.0.1:1; sticky route $route; }",
            "ещё не принимаются",
        ),
    ];
    for (extra, needle) in cases {
        let text = format!(
                "events {{ worker_connections 8; }} http {{ {extra} server {{ listen 127.0.0.1:9; location / {{ proxy_pass http://u; }} }} }}\n"
            );
        std::fs::write(&path, text).unwrap();
        let err = crate::config::load(&path).unwrap_err();
        assert!(err.to_string().contains(needle), "{extra} -> {err}");
    }
}

fn get_close(path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
}

fn cache_root(name: &str) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(name);
    let text = path.display().to_string().replace('\\', "/");
    (dir, text)
}

fn files_under(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else {
                out.push(path);
            }
        }
    }
    walk(dir, &mut out);
    out
}

fn assert_hash_files(cache: &std::path::Path) {
    let files = files_under(cache);
    assert!(!files.is_empty(), "кэш пуст");
    for path in files {
        let name = path
            .file_name()
            .and_then(|item| item.to_str())
            .unwrap_or("");
        assert!(
            name.len() == 64 && name.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "{name}"
        );
        assert!(path.starts_with(cache), "{}", path.display());
    }
}

#[tokio::test]
async fn stage10_cache_hits_and_stays_inside_hash_files() {
    let (dir, cache) = cache_root("cache");
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody",
        false,
    )
    .await;
    let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:1m max_size=1m;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
    let first = ask(running.addr, &get_close("/item")).await;
    let second = ask(running.addr, &get_close("/item")).await;
    assert!(first.contains("200") && first.contains("body"), "{first}");
    assert!(second.contains("body"), "{second}");
    let hits = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .len();
    assert_eq!(hits, 1);
    assert_hash_files(&dir.path().join("cache"));
    let outside = ask(running.addr, &get_close("/../../outside")).await;
    assert!(outside.contains("200"), "{outside}");
    let encoded = ask(running.addr, &get_close("/foo/%2e%2e/%2e%2e/secret")).await;
    assert!(encoded.contains("200"), "{encoded}");
    for path in files_under(dir.path()) {
        assert!(
            path.starts_with(dir.path().join("cache")),
            "файл вне кэша: {}",
            path.display()
        );
        let name = path
            .file_name()
            .and_then(|item| item.to_str())
            .unwrap_or("");
        assert!(
            name.len() == 64 && name.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "{name}"
        );
        assert!(!name.contains(".."), "{name}");
    }
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn stage10_max_size_drops_older_entry() {
    let (dir, cache) = cache_root("cache");
    let body = "x".repeat(2000);
    let response =
        format!("HTTP/1.1 200 OK\r\nContent-Length: 2000\r\nConnection: close\r\n\r\n{body}");
    let bytes = response.into_bytes();
    let mock = Mock::run(move |mut socket, hits| {
        let bytes = bytes.clone();
        async move {
            if let Some((head, _)) = read_message(&mut socket).await {
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
                let _ = socket.write_all(&bytes).await;
            }
        }
    })
    .await;
    let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:1 max_size=3000;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
    let _ = ask(running.addr, &get_close("/a")).await;
    let _ = ask(running.addr, &get_close("/b")).await;
    let files = files_under(&dir.path().join("cache"));
    let total: u64 = files
        .iter()
        .map(|path| std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0))
        .sum();
    assert!(total <= 3000, "кэш вырос до {total}");
    assert_hash_files(&dir.path().join("cache"));
    let _ = ask(running.addr, &get_close("/a")).await;
    let hits = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .len();
    assert_eq!(hits, 3, "старая запись должна была уйти");
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn stage10_mirror_does_not_wait() {
    let gate = Arc::new(tokio::sync::Notify::new());
    let main = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nMAIN",
        false,
    )
    .await;
    let mirror = Mock::hold(Arc::clone(&gate)).await;
    let third = Mock::stall().await;
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        port
    };
    let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nmirror /copy;\nproxy_pass http://{};\n}}\nlocation /copy {{\nmirror /again;\nmirror_request_body on;\nproxy_pass http://{};\n}}\nlocation /again {{\nproxy_pass http://{};\n}}\nlocation /down {{\nproxy_pass http://127.0.0.1:{closed};\n}}\n}}\n}}\n",
            main.addr, mirror.addr, third.addr
        ))
        .await;
    let started = std::time::Instant::now();
    let response = ask(running.addr, &get_close("/page")).await;
    let elapsed = started.elapsed();
    assert!(
        response.contains("200") && response.contains("MAIN"),
        "{response}"
    );
    assert!(
        elapsed < Duration::from_millis(800),
        "клиент ждал зеркало: {elapsed:?}"
    );
    let saw = timeout(Duration::from_millis(800), async {
        loop {
            if !mirror
                .hits
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .is_empty()
            {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(saw.is_ok(), "зеркало не получило запрос");
    assert!(
        third.accepts.load(Ordering::SeqCst) == 0,
        "зеркало зеркала выполнилось"
    );
    gate.notify_waiters();
    let down = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nmirror /down;\nproxy_pass http://{};\n}}\nlocation /down {{\nproxy_pass http://127.0.0.1:{closed};\n}}\n}}\n}}\n",
            main.addr
        ))
        .await;
    let started = std::time::Instant::now();
    let response = ask(down.addr, &get_close("/page")).await;
    assert!(response.contains("MAIN"), "{response}");
    assert!(started.elapsed() < Duration::from_millis(800));
    let stall = Mock::stall().await;
    let held = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nmirror /slow;\nproxy_pass http://{};\n}}\nlocation /slow {{\nproxy_pass http://{};\n}}\n}}\n}}\n",
            main.addr, stall.addr
        ))
        .await;
    let started = std::time::Instant::now();
    let response = ask(held.addr, &get_close("/page")).await;
    assert!(
        response.contains("200") && response.contains("MAIN"),
        "{response}"
    );
    assert!(started.elapsed() < Duration::from_millis(800));
    let accepted = timeout(Duration::from_millis(800), async {
        loop {
            if stall.accepts.load(Ordering::SeqCst) >= 1 {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(accepted.is_ok(), "молчащее зеркало не приняло соединение");
    running.stop().await;
    down.stop().await;
    held.stop().await;
    main.stop().await;
    mirror.stop().await;
    third.stop().await;
    stall.stop().await;
}

#[tokio::test]
async fn stage10_mirror_can_drop_the_body() {
    let main = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nMAIN",
        false,
    )
    .await;
    let mirror = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        false,
    )
    .await;
    let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nmirror /copy;\nmirror_request_body off;\nproxy_pass http://{};\n}}\nlocation /copy {{\nproxy_pass http://{};\n}}\n}}\n}}\n",
            main.addr, mirror.addr
        ))
        .await;
    let response = ask(
        running.addr,
        "POST /page HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc",
    )
    .await;
    assert!(response.contains("MAIN"), "{response}");
    let saw = timeout(Duration::from_millis(800), async {
        loop {
            let ready = !main
                .hits
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .is_empty()
                && !mirror
                    .hits
                    .lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .is_empty();
            if ready {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(saw.is_ok());
    let main_hit = main
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    let mirror_hit = mirror
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    assert!(main_hit[0].contains("abc"), "{}", main_hit[0]);
    assert!(!mirror_hit[0].contains("abc"), "{}", mirror_hit[0]);
    running.stop().await;
    main.stop().await;
    mirror.stop().await;
}

#[tokio::test]
async fn stage10_slice_streams_ranges_in_order() {
    let release = Arc::new(tokio::sync::watch::channel(false));
    let body = b"abcdefghij".to_vec();
    let watch = release.0.clone();
    let mock = Mock::run(move |mut socket, hits| {
            let body = body.clone();
            let mut watch = watch.subscribe();
            async move {
                let Some((head, _)) = read_message(&mut socket).await else {
                    return;
                };
                hits.lock().unwrap_or_else(|err| err.into_inner()).push(head.clone());
                let start = head
                    .lines()
                    .find_map(|line| {
                        let lower = line.to_ascii_lowercase();
                        let rest = lower.strip_prefix("range:")?;
                        let rest = rest.trim().strip_prefix("bytes=")?;
                        rest.split('-').next()?.parse::<usize>().ok()
                    })
                    .unwrap_or(0);
                if start != 0 {
                    while !*watch.borrow() {
                        if watch.changed().await.is_err() {
                            return;
                        }
                    }
                }
                let end = (start + 4).min(body.len());
                let slice = &body[start..end];
                let total = body.len();
                let last = end - 1;
                let response = format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {start}-{last}/{total}\r\nConnection: close\r\n\r\n",
                    slice.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.write_all(slice).await;
            }
        })
        .await;
    let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nslice 4;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
    let mut socket = TcpStream::connect(running.addr).await.unwrap();
    socket
        .write_all(get_close("/file").as_bytes())
        .await
        .unwrap();
    let mut got = Vec::new();
    let partial = timeout(Duration::from_millis(800), async {
        let mut tmp = [0u8; 256];
        loop {
            let n = socket.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&tmp[..n]);
            if got.windows(4).any(|part| part == b"abcd") {
                break;
            }
        }
    })
    .await;
    assert!(
        partial.is_ok(),
        "первый срез не пришёл до остальных: {}",
        String::from_utf8_lossy(&got)
    );
    assert!(got.windows(4).any(|part| part == b"abcd"));
    let _ = release.0.send(true);
    let rest = timeout(Duration::from_secs(2), async {
        let mut tmp = [0u8; 256];
        loop {
            if got.windows(10).any(|part| part == b"abcdefghij") {
                break;
            }
            let n = socket.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&tmp[..n]);
        }
    })
    .await;
    assert!(rest.is_ok(), "{}", String::from_utf8_lossy(&got));
    assert!(
        got.windows(10).any(|part| part == b"abcdefghij"),
        "{}",
        String::from_utf8_lossy(&got)
    );
    let hits = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    let ranges: Vec<String> = hits
        .iter()
        .filter_map(|head| {
            head.lines().find_map(|line| {
                let lower = line.to_ascii_lowercase();
                lower
                    .strip_prefix("range:")
                    .map(|rest| rest.trim().to_string())
            })
        })
        .collect();
    assert!(ranges.len() > 1, "{ranges:?}");
    assert!(ranges.iter().any(|item| item == "bytes=0-3"), "{ranges:?}");
    assert!(ranges.iter().any(|item| item == "bytes=4-7"), "{ranges:?}");
    assert!(ranges.iter().any(|item| item == "bytes=8-9"), "{ranges:?}");
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn stage10_slice_passes_full_200_once() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nabcdefghij",
        false,
    )
    .await;
    let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nslice 4;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
    let response = ask(running.addr, &get_close("/file")).await;
    assert!(response.contains("abcdefghij"), "{response}");
    let hits = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .len();
    assert_eq!(hits, 1);
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn stage10_skips_uncacheable_and_serves_head_from_get() {
    let mock = Mock::run(|mut socket, hits| async move {
            let Some((head, _)) = read_message(&mut socket).await else {
                return;
            };
            hits.lock().unwrap_or_else(|err| err.into_inner()).push(head.clone());
            let response: &[u8] = if head.starts_with("GET /cookie") {
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nSet-Cookie: a=b\r\nConnection: close\r\n\r\nok"
            } else if head.starts_with("GET /nostore") {
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nCache-Control: no-store\r\nConnection: close\r\n\r\nns"
            } else if head.starts_with("GET /priv") {
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nCache-Control: private\r\nConnection: close\r\n\r\npr"
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody"
            };
            let _ = socket.write_all(response).await;
        })
        .await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:1m;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
    let _ = ask(running.addr, &get_close("/item")).await;
    let head = ask(
        running.addr,
        "HEAD /item HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(head.contains("200"), "{head}");
    assert!(!head.contains("body"), "{head}");
    let _ = ask(running.addr, &get_close("/cookie")).await;
    let _ = ask(running.addr, &get_close("/cookie")).await;
    let _ = ask(running.addr, &get_close("/nostore")).await;
    let _ = ask(running.addr, &get_close("/nostore")).await;
    let _ = ask(running.addr, &get_close("/priv")).await;
    let _ = ask(running.addr, &get_close("/priv")).await;
    let _ = ask(
        running.addr,
        "GET /auth HTTP/1.1\r\nHost: t\r\nAuthorization: secret\r\nConnection: close\r\n\r\n",
    )
    .await;
    let _ = ask(
        running.addr,
        "GET /auth HTTP/1.1\r\nHost: t\r\nAuthorization: secret\r\nConnection: close\r\n\r\n",
    )
    .await;
    let hits = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    let count = |prefix: &str| hits.iter().filter(|item| item.starts_with(prefix)).count();
    assert_eq!(count("GET /item"), 1);
    assert_eq!(count("HEAD /item"), 0);
    assert_eq!(count("GET /cookie"), 2);
    assert_eq!(count("GET /nostore"), 2);
    assert_eq!(count("GET /priv"), 2);
    assert_eq!(count("GET /auth"), 2);
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_revalidate_without_validators_stays_plain() {
    let calls = Arc::new(AtomicU32::new(0));
    let mock_calls = Arc::clone(&calls);
    let mock = Mock::run(move |mut socket, hits| {
        let calls = Arc::clone(&mock_calls);
        async move {
            let Some((head, _)) = read_message(&mut socket).await else {
                return;
            };
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
            let body = format!("plain-{n}");
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(response.as_bytes()).await;
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_valid 200 1s;\n\
             proxy_cache_key $uri;\n\
             proxy_cache_revalidate on;\n\
             add_header X-Cache-Status $upstream_cache_status always;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let first = ask(running.addr, &get_close("/plain")).await;
    assert!(first.ends_with("plain-1"), "{first}");
    sleep(Duration::from_millis(1100)).await;
    let second = ask(running.addr, &get_close("/plain")).await;
    assert_eq!(response_status(&second), 200, "{second}");
    assert!(second.ends_with("plain-2"), "{second}");
    assert_eq!(
        response_header_values(&second, "x-cache-status"),
        vec!["EXPIRED"],
        "{second}"
    );
    let seen = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    assert_eq!(seen.len(), 2, "{seen:?}");
    let second_head = seen[1].to_ascii_lowercase();
    assert!(
        !second_head.contains("if-none-match") && !second_head.contains("if-modified-since"),
        "без валидаторов запрос должен быть обычным: {second_head}"
    );
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

fn response_status(response: &str) -> u16 {
    response
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0)
}

#[tokio::test]
async fn cache_use_stale_http_statuses_and_off_disable() {
    let status = Arc::new(AtomicU16::new(200));
    let calls = Arc::new(AtomicU32::new(0));
    let mock_status = Arc::clone(&status);
    let mock_calls = Arc::clone(&calls);
    let mock = Mock::run(move |mut socket, hits| {
        let status = Arc::clone(&mock_status);
        let calls = Arc::clone(&mock_calls);
        async move {
            let Some((head, _)) = read_message(&mut socket).await else {
                return;
            };
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            let n = calls.fetch_add(1, Ordering::SeqCst);
            let code = status.load(Ordering::SeqCst);
            let response = if n == 0 {
                "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbase".to_string()
            } else if code == 200 {
                "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnew!".to_string()
            } else {
                format!(
                    "HTTP/1.1 {code} Status\r\nContent-Length: 3\r\nConnection: close\r\n\r\nerr"
                )
            };
            let _ = socket.write_all(response.as_bytes()).await;
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&format!(
        "events {{ worker_connections 64; }}\n\
         http {{\n\
         proxy_cache_path {cache} keys_zone=one:1m inactive=30s;\n\
         proxy_cache_use_stale http_500;\n\
         server {{\n\
         listen 127.0.0.1:0;\n\
         location /match {{\n\
         proxy_cache one; proxy_cache_valid 200 1s; proxy_cache_key $uri;\n\
         proxy_cache_use_stale http_500 http_502 http_503 http_504 http_403 http_404 http_429;\n\
         add_header X-Cache-Status $upstream_cache_status always;\n\
         proxy_pass http://{mock};\n\
         }}\n\
         location /mismatch {{\n\
         proxy_cache one; proxy_cache_valid 200 1s; proxy_cache_key $uri;\n\
         proxy_cache_use_stale http_404;\n\
         add_header X-Cache-Status $upstream_cache_status always;\n\
         proxy_pass http://{mock};\n\
         }}\n\
         location /off {{\n\
         proxy_cache one; proxy_cache_valid 200 1s; proxy_cache_key $uri;\n\
         proxy_cache_use_stale off;\n\
         add_header X-Cache-Status $upstream_cache_status always;\n\
         proxy_pass http://{mock};\n\
         }}\n\
         location /erronly {{\n\
         proxy_cache one; proxy_cache_valid 200 1s; proxy_cache_key $uri;\n\
         proxy_cache_use_stale error;\n\
         add_header X-Cache-Status $upstream_cache_status always;\n\
         proxy_pass http://{mock};\n\
         }}\n\
         }}\n\
         }}\n",
        mock = mock.addr
    ))
    .await;
    let base = ask(running.addr, &get_close("/match")).await;
    assert_eq!(response_status(&base), 200, "{base}");
    assert!(base.ends_with("base"), "{base}");
    let mismatch_warm = ask(running.addr, &get_close("/mismatch")).await;
    assert_eq!(response_status(&mismatch_warm), 200, "{mismatch_warm}");
    let off_warm = ask(running.addr, &get_close("/off")).await;
    assert_eq!(response_status(&off_warm), 200, "{off_warm}");
    let err_warm = ask(running.addr, &get_close("/erronly")).await;
    assert_eq!(response_status(&err_warm), 200, "{err_warm}");
    sleep(Duration::from_millis(1100)).await;

    status.store(500, Ordering::SeqCst);
    let matched = ask(running.addr, &get_close("/match")).await;
    assert_eq!(response_status(&matched), 200, "{matched}");
    assert!(
        matched.ends_with("base"),
        "http_500 должен дать stale: {matched}"
    );
    assert_eq!(
        response_header_values(&matched, "x-cache-status"),
        vec!["STALE"],
        "{matched}"
    );
    let mismatched = ask(running.addr, &get_close("/mismatch")).await;
    assert_eq!(
        response_status(&mismatched),
        500,
        "http_404 не должен матчить 500: {mismatched}"
    );
    assert!(!mismatched.ends_with("new!"), "{mismatched}");
    let off = ask(running.addr, &get_close("/off")).await;
    assert_eq!(
        response_status(&off),
        500,
        "off снял унаследованный http_500: {off}"
    );
    let erronly = ask(running.addr, &get_close("/erronly")).await;
    assert_eq!(
        response_status(&erronly),
        500,
        "error не включает http-статусы: {erronly}"
    );
    assert!(
        !response_header_values(&erronly, "x-cache-status")
            .iter()
            .any(|value| value == "STALE"),
        "error без http_500 не должен отдавать stale: {erronly}"
    );

    status.store(404, Ordering::SeqCst);
    let matched_404 = ask(running.addr, &get_close("/mismatch")).await;
    assert_eq!(response_status(&matched_404), 200, "{matched_404}");
    assert!(matched_404.ends_with("new!"), "{matched_404}");
    assert_eq!(
        response_header_values(&matched_404, "x-cache-status"),
        vec!["STALE"],
        "{matched_404}"
    );
    status.store(418, Ordering::SeqCst);
    let unmatched_418 = ask(running.addr, &get_close("/match")).await;
    assert_eq!(response_status(&unmatched_418), 418, "{unmatched_418}");

    // Все перечисленные http_* статусы. Каждый раз запись остаётся stale
    // (успешный stale не продлевает свежесть), поэтому код можно менять.
    status.store(200, Ordering::SeqCst);
    let _ = ask(running.addr, &get_close("/match?codes=1")).await;
    sleep(Duration::from_millis(1100)).await;
    for code in [502u16, 503, 504, 403, 404, 429, 500] {
        status.store(code, Ordering::SeqCst);
        let response = ask(running.addr, &get_close("/match?codes=1")).await;
        assert_eq!(
            response_status(&response),
            200,
            "http_{code} => stale: {response}"
        );
        assert!(response.ends_with("new!"), "{response}");
        assert_eq!(
            response_header_values(&response, "x-cache-status"),
            vec!["STALE"],
            "{response}"
        );
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        4 + 4 + 2 + 1 + 7,
        "все запросы, включая ошибки/статусы, дошли до апстрима"
    );
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

/// Upstream с задержкой: каждый принятый запрос получает тело `v1`, `v2`, …
/// и атомарно увеличивает счётчик. Задержка достаточна, чтобы остальные
/// одновременные запросы успели встать в ожидание `proxy_cache_lock`.
async fn lock_delayed_mock(delay: Duration) -> (Mock, Arc<AtomicU32>) {
    let counter = Arc::new(AtomicU32::new(0));
    let seen = Arc::clone(&counter);
    let mock = Mock::run(move |mut socket, hits| {
        let seen = Arc::clone(&seen);
        async move {
            let Some((head, _)) = read_message(&mut socket).await else {
                return;
            };
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            let n = seen.fetch_add(1, Ordering::SeqCst) + 1;
            sleep(delay).await;
            let body = format!("v{n}");
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = socket.write_all(response.as_bytes()).await;
        }
    })
    .await;
    (mock, counter)
}

async fn lock_wait_count(counter: &AtomicU32, want: u32) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if counter.load(Ordering::SeqCst) >= want {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "upstream так и не получил {want} запрос(ов)"
        );
        sleep(Duration::from_millis(5)).await;
    }
}

fn lock_response_body(response: &str) -> String {
    response.split("\r\n\r\n").nth(1).unwrap_or("").to_string()
}

/// Прямой вызов proxy-слоя (без TCP клиента): нужен, чтобы детерминированно
/// отменить future владельца/ожидающего lock.
async fn direct_get_all(proxy: &Proxy, kind: &LocationKind, key: &str) -> (u16, Bytes) {
    let response = forward_empty(
        Method::GET,
        key,
        direct_headers(None),
        kind,
        proxy,
        direct_ctx(Some(key)),
        key,
    )
    .await;
    let status = response.status().as_u16();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("тело ответа")
        .to_bytes();
    (status, body)
}

#[test]
fn cache_lock_parser_inheritance_defaults_and_validation() {
    let config = load_config_text(
        "events { worker_connections 16; }\n\
         http {\n\
         proxy_cache_path c keys_zone=one:1m;\n\
         proxy_cache_lock on;\n\
         proxy_cache_lock_timeout 1500ms;\n\
         proxy_cache_lock_age 2m;\n\
         server { listen 127.0.0.1:0;\n\
         proxy_cache_lock_timeout 250ms;\n\
         location /inherit { proxy_cache one; proxy_pass http://127.0.0.1:9; }\n\
         location /own {\n\
         proxy_cache one;\n\
         proxy_cache_lock off;\n\
         proxy_cache_lock_timeout 0;\n\
         proxy_cache_lock_age 1500ms;\n\
         proxy_pass http://127.0.0.1:9;\n\
         }\n\
         location /zero-age {\n\
         proxy_cache one;\n\
         proxy_cache_lock on;\n\
         proxy_cache_lock_age 0;\n\
         proxy_pass http://127.0.0.1:9;\n\
         }\n\
         }\n\
         }\n",
    )
    .unwrap();
    let inherited = location_proxy(&config, "/inherit");
    assert!(inherited.cache_lock, "on наследуется из http");
    assert_eq!(
        inherited.cache_lock_timeout,
        Duration::from_millis(250),
        "server переопределяет timeout из http"
    );
    assert_eq!(
        inherited.cache_lock_age,
        Duration::from_secs(120),
        "age наследуется из http"
    );
    let own = location_proxy(&config, "/own");
    assert!(!own.cache_lock);
    assert_eq!(own.cache_lock_timeout, Duration::ZERO);
    assert_eq!(own.cache_lock_age, Duration::from_millis(1500));
    let zero_age = location_proxy(&config, "/zero-age");
    assert!(zero_age.cache_lock);
    assert_eq!(zero_age.cache_lock_age, Duration::ZERO);

    // msec-поля nginx принимают и крупные единицы parse_time (h/d), а не
    // только секунды в пределах общих proxy-таймаутов.
    let long = load_config_text(
        "events { worker_connections 16; }\n\
         http { server { listen 127.0.0.1:0;\n\
         location / { proxy_cache_lock on; proxy_cache_lock_timeout 1h;\n\
         proxy_cache_lock_age 1d; proxy_pass http://127.0.0.1:9; } } }\n",
    )
    .unwrap();
    let long_proxy = location_proxy(&long, "/");
    assert_eq!(long_proxy.cache_lock_timeout, Duration::from_secs(3600));
    assert_eq!(long_proxy.cache_lock_age, Duration::from_secs(86_400));

    let defaults = load_config_text(
        "events { worker_connections 16; }\n\
         http { proxy_cache_path c keys_zone=one:1m;\n\
         server { listen 127.0.0.1:0;\n\
         location /d { proxy_cache one; proxy_pass http://127.0.0.1:9; } } }\n",
    )
    .unwrap();
    let default = location_proxy(&defaults, "/d");
    assert!(!default.cache_lock);
    assert_eq!(default.cache_lock_timeout, Duration::from_secs(5));
    assert_eq!(default.cache_lock_age, Duration::from_secs(5));

    // proxy_cache_lock* без proxy_cache — не ошибка (как в nginx).
    let without_cache = load_config_text(
        "events { worker_connections 16; }\n\
         http { server { listen 127.0.0.1:0;\n\
         location / { proxy_cache_lock on; proxy_cache_lock_timeout 1s;\n\
         proxy_cache_lock_age 1s; proxy_pass http://127.0.0.1:9; } } }\n",
    )
    .unwrap();
    let no_cache = location_proxy(&without_cache, "/");
    assert!(no_cache.cache_lock);
    assert!(no_cache.cache.is_none());

    let bad = [
        "proxy_cache_lock;",
        "proxy_cache_lock maybe;",
        "proxy_cache_lock on off;",
        "proxy_cache_lock on;\nproxy_cache_lock off;",
        "proxy_cache_lock_timeout;",
        "proxy_cache_lock_timeout abc;",
        "proxy_cache_lock_timeout -1;",
        "proxy_cache_lock_timeout 1 2;",
        "proxy_cache_lock_timeout 0.5s;",
        "proxy_cache_lock_timeout 2y;",
        "proxy_cache_lock_timeout 1s;\nproxy_cache_lock_timeout 2s;",
        "proxy_cache_lock_age;",
        "proxy_cache_lock_age abc;",
        "proxy_cache_lock_age 1x;",
        "proxy_cache_lock_age 2y;",
        "proxy_cache_lock_age 1s;\nproxy_cache_lock_age 2s;",
    ];
    for directive in bad {
        let text = format!(
            "events {{ worker_connections 16; }}\n\
             http {{ server {{ listen 127.0.0.1:0; location / {{\n\
             {directive}\nproxy_pass http://127.0.0.1:9; }} }} }}\n"
        );
        assert!(
            load_config_text(&text).is_err(),
            "должно быть ошибкой конфига: {directive}"
        );
    }
    // Директивы разрешены только в http/server/location.
    assert!(load_config_text(
        "events { worker_connections 16; proxy_cache_lock on; }\n\
         http { server { listen 127.0.0.1:0; location / { proxy_pass http://127.0.0.1:9; } } }"
    )
    .is_err());
    assert!(load_config_text("proxy_cache_lock on;\nevents { worker_connections 16; }").is_err());
    // На каждом уровне своя проверка дубля: http и location могут задавать
    // одну директиву (наследование/переопределение), дважды в одном — нет.
    assert!(load_config_text(
        "events { worker_connections 16; }\n\
         http { proxy_cache_lock on; server { listen 127.0.0.1:0; location / {\n\
         proxy_cache_lock off; proxy_pass http://127.0.0.1:9; } } }"
    )
    .is_ok());
}

#[test]
fn cache_refresh_parser_inheritance_defaults_and_validation() {
    let config = load_config_text(
        "events { worker_connections 16; }\n\
         http {\n\
         proxy_cache_path c keys_zone=one:1m;\n\
         proxy_cache_revalidate on;\n\
         proxy_cache_background_update on;\n\
         proxy_cache_use_stale error timeout invalid_header updating http_500 http_502 http_503 http_504 http_403 http_404 http_429;\n\
         server {\n\
         listen 127.0.0.1:0;\n\
         proxy_cache_use_stale http_500;\n\
         proxy_cache_revalidate off;\n\
         location /inherit { proxy_cache one; proxy_pass http://127.0.0.1:9; }\n\
         location /own {\n\
         proxy_cache one; proxy_cache_revalidate on; proxy_cache_background_update off;\n\
         proxy_cache_use_stale off; proxy_pass http://127.0.0.1:9;\n\
         }\n\
         location /more {\n\
         proxy_cache one; proxy_cache_use_stale error;\n\
         proxy_cache_use_stale timeout http_429; proxy_pass http://127.0.0.1:9;\n\
         }\n\
         location /offmix {\n\
         proxy_cache one; proxy_cache_use_stale http_500 off; proxy_pass http://127.0.0.1:9;\n\
         }\n\
         location /defaults { proxy_pass http://127.0.0.1:9; }\n\
         }\n\
         }\n",
    )
    .unwrap();
    let inherited = location_proxy(&config, "/inherit");
    assert!(
        !inherited.cache_revalidate,
        "server переопределяет revalidate из http"
    );
    assert!(
        inherited.cache_background_update,
        "background_update наследуется из http"
    );
    assert!(inherited.stale_http_500, "server задаёт http_500");
    assert!(
        !inherited.stale_error,
        "server заменяет набор stale из http"
    );
    assert!(!inherited.stale_timeout);
    assert!(!inherited.stale_invalid_header);
    assert!(!inherited.stale_updating);
    assert!(!inherited.stale_http_404);

    let own = location_proxy(&config, "/own");
    assert!(own.cache_revalidate);
    assert!(!own.cache_background_update);
    for (name, value) in [
        ("error", own.stale_error),
        ("timeout", own.stale_timeout),
        ("invalid_header", own.stale_invalid_header),
        ("updating", own.stale_updating),
        ("http_500", own.stale_http_500),
        ("http_502", own.stale_http_502),
        ("http_503", own.stale_http_503),
        ("http_504", own.stale_http_504),
        ("http_403", own.stale_http_403),
        ("http_404", own.stale_http_404),
        ("http_429", own.stale_http_429),
    ] {
        assert!(!value, "off должен очистить {name}");
    }

    let more = location_proxy(&config, "/more");
    assert!(more.stale_error && more.stale_timeout && more.stale_http_429);
    assert!(!more.stale_http_500);
    assert!(!more.stale_updating);

    let offmix = location_proxy(&config, "/offmix");
    assert!(
        !offmix.stale_http_500 && !offmix.stale_error,
        "off в том же списке очищает весь набор"
    );

    let defaults = load_config_text(
        "events { worker_connections 16; }\n\
         http { proxy_cache_path c keys_zone=one:1m;\n\
         server { listen 127.0.0.1:0;\n\
         location /d { proxy_cache one; proxy_pass http://127.0.0.1:9; } } }\n",
    )
    .unwrap();
    let default = location_proxy(&defaults, "/d");
    assert!(!default.cache_revalidate);
    assert!(!default.cache_background_update);
    assert!(!default.stale_error);
    assert!(!default.stale_timeout);
    assert!(!default.stale_invalid_header);
    assert!(!default.stale_updating);
    assert!(!default.stale_http_500 && !default.stale_http_404 && !default.stale_http_429);

    let without_cache = load_config_text(
        "events { worker_connections 16; }\n\
         http { server { listen 127.0.0.1:0;\n\
         location / { proxy_cache_revalidate on; proxy_cache_background_update on;\n\
         proxy_cache_use_stale updating; proxy_pass http://127.0.0.1:9; } } }\n",
    )
    .unwrap();
    let no_cache = location_proxy(&without_cache, "/");
    assert!(no_cache.cache_revalidate);
    assert!(no_cache.cache_background_update);
    assert!(no_cache.stale_updating);
    assert!(no_cache.cache.is_none());

    let bad = [
        "proxy_cache_revalidate;",
        "proxy_cache_revalidate maybe;",
        "proxy_cache_revalidate on off;",
        "proxy_cache_revalidate on;\nproxy_cache_revalidate off;",
        "proxy_cache_background_update;",
        "proxy_cache_background_update maybe;",
        "proxy_cache_background_update on off;",
        "proxy_cache_background_update on;\nproxy_cache_background_update off;",
        "proxy_cache_use_stale;",
        "proxy_cache_use_stale bogus;",
        "proxy_cache_use_stale error bogus;",
        "proxy_cache_use_stale error off bogus;",
        "proxy_cache_use_stale http_200;",
        "proxy_cache_use_stale busy_lock;",
    ];
    for directive in bad {
        let text = format!(
            "events {{ worker_connections 16; }}\n\
             http {{ server {{ listen 127.0.0.1:0; location / {{\n\
             {directive}\nproxy_pass http://127.0.0.1:9; }} }} }}\n"
        );
        assert!(
            load_config_text(&text).is_err(),
            "должно быть ошибкой конфига: {directive}"
        );
    }
    for directive in [
        "proxy_cache_revalidate on;",
        "proxy_cache_background_update on;",
        "proxy_cache_use_stale updating;",
    ] {
        let text = format!(
            "events {{ worker_connections 16; {directive} }}\n\
             http {{ server {{ listen 127.0.0.1:0; location / {{ proxy_pass http://127.0.0.1:9; }} }} }}\n"
        );
        assert!(
            load_config_text(&text).is_err(),
            "директива разрешена только в http/server/location: {directive}"
        );
    }
}

#[tokio::test]
async fn cache_lock_on_cold_stampede_single_upstream_fill() {
    let (mock, counter) = lock_delayed_mock(Duration::from_millis(200)).await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $uri;\n\
             proxy_cache_lock on;\n\
             add_header X-Cache-Status $upstream_cache_status always;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let mut tasks = Vec::new();
    for _ in 0..10 {
        let addr = running.addr;
        tasks.push(tokio::spawn(async move {
            ask(addr, &get_close("/stampede")).await
        }));
    }
    let mut misses = 0;
    let mut hits = 0;
    for task in tasks {
        let response = task.await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(
            response.ends_with("v1"),
            "все ожидающие должны получить один ответ: {response}"
        );
        match response_header_values(&response, "x-cache-status")
            .first()
            .map(String::as_str)
        {
            Some("MISS") => misses += 1,
            Some("HIT") => hits += 1,
            other => panic!("неожиданный cache status {other:?}: {response}"),
        }
    }
    assert_eq!(
        counter.load(Ordering::SeqCst),
        1,
        "10 одновременных cold GET при proxy_cache_lock on => один upstream-запрос"
    );
    assert_eq!(
        (misses, hits),
        (1, 9),
        "ровно один заполняющий MISS, остальные ждут и получают HIT"
    );
    let after = ask(running.addr, &get_close("/stampede")).await;
    assert!(after.ends_with("v1"), "{after}");
    assert_eq!(
        response_header_values(&after, "x-cache-status"),
        vec!["HIT"],
        "{after}"
    );
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_lock_off_concurrent_cold_requests_all_go_upstream() {
    let (mock, counter) = lock_delayed_mock(Duration::from_millis(200)).await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $uri;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let mut tasks = Vec::new();
    for _ in 0..10 {
        let addr = running.addr;
        tasks.push(tokio::spawn(async move {
            ask(addr, &get_close("/nolock")).await
        }));
    }
    let mut bodies = std::collections::HashSet::new();
    for task in tasks {
        let response = task.await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        bodies.insert(lock_response_body(&response));
    }
    let calls = counter.load(Ordering::SeqCst);
    assert!(
        calls >= 2,
        "с proxy_cache_lock off (default) холодные запросы не сериализуются: {calls}"
    );
    assert!(
        bodies.len() >= 2,
        "должно быть несколько upstream-ответов: {bodies:?}"
    );
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_lock_timeout_follower_goes_upstream_without_caching() {
    let (mock, counter) = lock_delayed_mock(Duration::from_millis(400)).await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $uri;\n\
             proxy_cache_lock on;\n\
             proxy_cache_lock_timeout 80ms;\n\
             proxy_cache_lock_age 5s;\n\
             add_header X-Cache-Status $upstream_cache_status always;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let addr = running.addr;
    let holder = tokio::spawn(async move { ask(addr, &get_close("/timeout")).await });
    lock_wait_count(&counter, 1).await;
    let addr = running.addr;
    let follower = tokio::spawn(async move { ask(addr, &get_close("/timeout")).await });
    let holder_response = holder.await.unwrap();
    let follower_response = follower.await.unwrap();
    assert_eq!(
        counter.load(Ordering::SeqCst),
        2,
        "после proxy_cache_lock_timeout ожидающий сам идёт в upstream, без deadlock"
    );
    assert!(
        holder_response.starts_with("HTTP/1.1 200"),
        "{holder_response}"
    );
    assert!(
        follower_response.starts_with("HTTP/1.1 200"),
        "{follower_response}"
    );
    let holder_body = lock_response_body(&holder_response);
    let follower_body = lock_response_body(&follower_response);
    assert_eq!(holder_body, "v1");
    assert_eq!(
        follower_body, "v2",
        "followers после timeout получает свой ответ"
    );
    assert_eq!(
        response_header_values(&follower_response, "x-cache-status"),
        vec!["MISS"],
        "status таймаутнувшего ожидания остаётся MISS: {follower_response}"
    );
    // Ответ follower-а после timeout не сохраняется (пока lock жив): в кэше
    // остаётся только v1 владельца.
    let after = ask(running.addr, &get_close("/timeout")).await;
    assert!(
        after.ends_with("v1"),
        "ответ после timeout не должен перезаписать кэш: {after}"
    );
    assert_eq!(
        response_header_values(&after, "x-cache-status"),
        vec!["HIT"],
        "{after}"
    );
    assert_eq!(counter.load(Ordering::SeqCst), 2);
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_lock_age_allows_takeover_and_new_holder_caches() {
    let (mock, counter) = lock_delayed_mock(Duration::from_millis(500)).await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $uri;\n\
             proxy_cache_lock on;\n\
             proxy_cache_lock_timeout 5s;\n\
             proxy_cache_lock_age 100ms;\n\
             add_header X-Cache-Status $upstream_cache_status always;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let addr = running.addr;
    let holder = tokio::spawn(async move { ask(addr, &get_close("/age")).await });
    lock_wait_count(&counter, 1).await;
    let addr = running.addr;
    let taker = tokio::spawn(async move { ask(addr, &get_close("/age")).await });
    let holder_response = holder.await.unwrap();
    let taker_response = taker.await.unwrap();
    assert_eq!(
        counter.load(Ordering::SeqCst),
        2,
        "после proxy_cache_lock_age второй запрос забирает заполнение (без ожидания lock_timeout)"
    );
    assert!(
        holder_response.starts_with("HTTP/1.1 200"),
        "{holder_response}"
    );
    assert!(
        taker_response.starts_with("HTTP/1.1 200"),
        "{taker_response}"
    );
    assert_eq!(lock_response_body(&holder_response), "v1");
    assert_eq!(lock_response_body(&taker_response), "v2");
    // Новый владелец caches: его ответ v2 закончил позже v1 и стал записью.
    let after = ask(running.addr, &get_close("/age")).await;
    assert!(
        after.ends_with("v2"),
        "второй владелец после takeover имеет право сохранить ответ: {after}"
    );
    assert_eq!(
        response_header_values(&after, "x-cache-status"),
        vec!["HIT"],
        "{after}"
    );
    assert_eq!(counter.load(Ordering::SeqCst), 2);
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_lock_holder_error_releases_followers() {
    let counter = Arc::new(AtomicU32::new(0));
    let seen = Arc::clone(&counter);
    let mock = Mock::run(move |mut socket, hits| {
        let seen = Arc::clone(&seen);
        async move {
            let Some((head, _)) = read_message(&mut socket).await else {
                return;
            };
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            let n = seen.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 1 {
                // Первый (владелец lock) получает обрыв соединения.
                return;
            }
            let body = format!("v{n}");
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = socket.write_all(response.as_bytes()).await;
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $uri;\n\
             proxy_cache_lock on;\n\
             proxy_cache_lock_timeout 5s;\n\
             add_header X-Cache-Status $upstream_cache_status always;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let addr = running.addr;
    let first = tokio::spawn(async move { ask(addr, &get_close("/error")).await });
    lock_wait_count(&counter, 1).await;
    let addr = running.addr;
    let second = tokio::spawn(async move { ask(addr, &get_close("/error")).await });
    let first = first.await.unwrap();
    let second = second.await.unwrap();
    assert!(
        first.starts_with("HTTP/1.1 502"),
        "владелец с обрывом upstream должен получить 502: {first}"
    );
    assert!(
        second.starts_with("HTTP/1.1 200") && second.ends_with("v2"),
        "ожидающий после ошибки владельца сам становится владельцем: {second}"
    );
    assert_eq!(counter.load(Ordering::SeqCst), 2);
    let after = ask(running.addr, &get_close("/error")).await;
    assert!(after.ends_with("v2"), "{after}");
    assert_eq!(
        response_header_values(&after, "x-cache-status"),
        vec!["HIT"],
        "{after}"
    );
    assert_eq!(counter.load(Ordering::SeqCst), 2);
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_lock_no_cache_holder_releases_without_saving() {
    let (mock, counter) = lock_delayed_mock(Duration::from_millis(200)).await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $uri;\n\
             proxy_cache_lock on;\n\
             proxy_no_cache $arg_nocache;\n\
             add_header X-Cache-Status $upstream_cache_status always;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let addr = running.addr;
    let holder = tokio::spawn(async move { ask(addr, &get_close("/nocache?nocache=1")).await });
    lock_wait_count(&counter, 1).await;
    let addr = running.addr;
    let follower = tokio::spawn(async move { ask(addr, &get_close("/nocache")).await });
    let holder_response = holder.await.unwrap();
    let follower_response = follower.await.unwrap();
    assert!(
        holder_response.starts_with("HTTP/1.1 200"),
        "{holder_response}"
    );
    assert_eq!(lock_response_body(&holder_response), "v1");
    assert_eq!(
        lock_response_body(&follower_response),
        "v2",
        "no_cache-владелец не сохраняет ответ; ожидающий идёт в upstream: {follower_response}"
    );
    assert_eq!(counter.load(Ordering::SeqCst), 2);
    let after = ask(running.addr, &get_close("/nocache")).await;
    assert!(after.ends_with("v2"), "{after}");
    assert_eq!(
        response_header_values(&after, "x-cache-status"),
        vec!["HIT"],
        "{after}"
    );
    assert_eq!(counter.load(Ordering::SeqCst), 2);
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_lock_keys_are_independent_and_bypass_skips_the_lock() {
    let counter = Arc::new(AtomicU32::new(0));
    let gate = Arc::new(tokio::sync::Notify::new());
    let seen = Arc::clone(&counter);
    let held = Arc::clone(&gate);
    let mock = Mock::run(move |mut socket, hits| {
        let seen = Arc::clone(&seen);
        let held = Arc::clone(&held);
        async move {
            let Some((head, _)) = read_message(&mut socket).await else {
                return;
            };
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            let n = seen.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 1 {
                held.notified().await;
            }
            let body = format!("v{n}");
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = socket.write_all(response.as_bytes()).await;
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $uri;\n\
             proxy_cache_bypass $arg_bypass;\n\
             proxy_cache_lock on;\n\
             proxy_cache_lock_timeout 5s;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let addr = running.addr;
    let holder = tokio::spawn(async move { ask(addr, &get_close("/held")).await });
    lock_wait_count(&counter, 1).await;

    // Другой ключ независим: не ждёт lock ключа /held, который удерживается
    // gate-ом (если бы ждал — timeout 1s сработал бы раньше lock_timeout 5s).
    let other = timeout(Duration::from_secs(1), ask(addr, &get_close("/other")))
        .await
        .expect("другой ключ не должен ждать чужой proxy_cache_lock");
    assert!(
        other.starts_with("HTTP/1.1 200") && other.ends_with("v2"),
        "{other}"
    );

    // Bypass не ждёт lock (и не становится владельцем), но сохраняет ответ.
    let bypass = timeout(
        Duration::from_secs(1),
        ask(addr, &get_close("/held?bypass=1")),
    )
    .await
    .expect("bypass не должен ждать proxy_cache_lock");
    assert!(
        bypass.starts_with("HTTP/1.1 200") && bypass.ends_with("v3"),
        "{bypass}"
    );
    assert_eq!(
        counter.load(Ordering::SeqCst),
        3,
        "владелец всё ещё на gate, а /other и bypass уже сходили в upstream"
    );

    gate.notify_one();
    let held_response = holder.await.unwrap();
    assert!(held_response.starts_with("HTTP/1.1 200"), "{held_response}");
    assert!(
        held_response.ends_with("v1"),
        "владелец, наконец, получает свой ответ: {held_response}"
    );
    let after = ask(running.addr, &get_close("/held")).await;
    assert!(
        after.ends_with("v1"),
        "финальная запись — ответ владельца: {after}"
    );
    assert_eq!(counter.load(Ordering::SeqCst), 3);
    let other_again = ask(running.addr, &get_close("/other")).await;
    assert!(other_again.ends_with("v2"), "{other_again}");
    assert_eq!(counter.load(Ordering::SeqCst), 3);
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_lock_min_uses_below_threshold_does_not_wait() {
    let (mock, counter) = lock_delayed_mock(Duration::from_millis(200)).await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $uri;\n\
             proxy_cache_min_uses 2;\n\
             proxy_cache_lock on;\n\
             add_header X-Cache-Status $upstream_cache_status always;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let mut tasks = Vec::new();
    for _ in 0..10 {
        let addr = running.addr;
        tasks.push(tokio::spawn(
            async move { ask(addr, &get_close("/min")).await },
        ));
    }
    let mut misses = 0;
    let mut hits = 0;
    let mut bodies: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for task in tasks {
        let response = task.await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        *bodies.entry(lock_response_body(&response)).or_default() += 1;
        match response_header_values(&response, "x-cache-status")
            .first()
            .map(String::as_str)
        {
            Some("MISS") => misses += 1,
            Some("HIT") => hits += 1,
            other => panic!("неожиданный cache status {other:?}: {response}"),
        }
    }
    assert_eq!(
        counter.load(Ordering::SeqCst),
        2,
        "ниже min_uses запрос не ждёт lock и не кэшируется; выше — один заполняющий"
    );
    assert_eq!(
        (misses, hits),
        (2, 8),
        "два MISS (до порога и владелец), восемь HIT"
    );
    assert_eq!(bodies.len(), 2, "{bodies:?}");
    let mut counts: Vec<usize> = bodies.values().copied().collect();
    counts.sort_unstable();
    assert_eq!(
        counts,
        vec![1, 9],
        "один несохранённый ответ ниже min_uses: {bodies:?}"
    );
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_lock_cancelled_holder_releases_and_cancelled_follower_does_not_disturb() {
    let (mock, counter) = lock_delayed_mock(Duration::from_millis(250)).await;
    let (dir, cache) = cache_root("cache");
    let (proxy, kind) = direct_proxy(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $uri;\n\
             proxy_cache_lock on;\n\
             proxy_cache_lock_timeout 5s;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ));

    // 1. Отмена ожидающего не мешает владельцу: он один идёт в upstream,
    // сохраняет запись, а отменённый ожидающий не попадает в upstream.
    let holder_proxy = proxy.clone();
    let holder_kind = kind.clone();
    let holder = tokio::spawn(async move {
        direct_get_all(&holder_proxy, &holder_kind, "/cancel-follower").await
    });
    lock_wait_count(&counter, 1).await;
    let follower_proxy = proxy.clone();
    let follower_kind = kind.clone();
    let follower = tokio::spawn(async move {
        let response = forward_empty(
            Method::GET,
            "/cancel-follower",
            direct_headers(None),
            &follower_kind,
            &follower_proxy,
            direct_ctx(Some("/cancel-follower")),
            "/cancel-follower",
        )
        .await;
        let _ = response.into_body().collect().await;
    });
    sleep(Duration::from_millis(40)).await;
    follower.abort();
    assert!(follower.await.is_err());
    let (status, body) = holder.await.unwrap();
    assert_eq!(status, 200);
    assert_eq!(&body[..], b"v1");
    assert_eq!(
        counter.load(Ordering::SeqCst),
        1,
        "отменённый ожидающий не должен сам уходить в upstream"
    );
    let (status, body) = direct_get_all(&proxy, &kind, "/cancel-follower").await;
    assert_eq!(status, 200);
    assert_eq!(
        &body[..],
        b"v1",
        "владелец сохранил запись, несмотря на отмену follower-а"
    );
    assert_eq!(counter.load(Ordering::SeqCst), 1);

    // 2. Отмена владельца до получения заголовков освобождает lock: следующий
    // запрос сам идёт в upstream и заполняет кэш.
    let holder_proxy = proxy.clone();
    let holder_kind = kind.clone();
    let holder =
        tokio::spawn(
            async move { direct_get_all(&holder_proxy, &holder_kind, "/cancel-holder").await },
        );
    lock_wait_count(&counter, 2).await;
    holder.abort();
    assert!(holder.await.is_err());
    let (status, body) = direct_get_all(&proxy, &kind, "/cancel-holder").await;
    assert_eq!(
        status, 200,
        "после отмены владельца ожидающий не должен висеть до timeout"
    );
    assert_eq!(&body[..], b"v3");
    let (status, body) = direct_get_all(&proxy, &kind, "/cancel-holder").await;
    assert_eq!(status, 200);
    assert_eq!(&body[..], b"v3", "новый владелец заполнил кэш");
    assert_eq!(counter.load(Ordering::SeqCst), 3);

    let _ = dir;
    mock.stop().await;
}

#[tokio::test]
async fn cache_lock_aborted_http_client_releases_holder_lock() {
    let counter = Arc::new(AtomicU32::new(0));
    let gate = Arc::new(tokio::sync::Notify::new());
    let seen = Arc::clone(&counter);
    let held = Arc::clone(&gate);
    let mock = Mock::run(move |mut socket, hits| {
        let seen = Arc::clone(&seen);
        let held = Arc::clone(&held);
        async move {
            let Some((head, _)) = read_message(&mut socket).await else {
                return;
            };
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            let n = seen.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 1 {
                // Владелец lock висит у upstream, пока клиент не оборвётся.
                held.notified().await;
            }
            let body = format!("v{n}");
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = socket.write_all(response.as_bytes()).await;
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $uri;\n\
             proxy_cache_lock on;\n\
             proxy_cache_lock_timeout 5s;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(get_close("/http-abort").as_bytes())
        .await
        .unwrap();
    lock_wait_count(&counter, 1).await;
    sleep(Duration::from_millis(30)).await;
    // Клиент обрывает соединение до получения заголовков ответа.
    drop(client);
    let second = timeout(
        Duration::from_secs(1),
        ask(running.addr, &get_close("/http-abort")),
    )
    .await
    .expect("обрыв HTTP-клиента-владельца должен освободить proxy_cache_lock");
    assert!(
        second.starts_with("HTTP/1.1 200") && second.ends_with("v2"),
        "{second}"
    );
    gate.notify_one();
    let after = ask(running.addr, &get_close("/http-abort")).await;
    assert!(after.ends_with("v2"), "{after}");
    assert_eq!(counter.load(Ordering::SeqCst), 2);
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn stage10_stale_error_and_inactive() {
    let (dir, cache) = cache_root("cache");
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nstal",
        false,
    )
    .await;
    let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 1s;\nproxy_read_timeout 1s;\nproxy_send_timeout 1s;\nproxy_cache_path {cache} keys_zone=one:1m inactive=30s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_cache_valid 200 1s;\nproxy_cache_use_stale error;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
    let first = ask(running.addr, &get_close("/old")).await;
    assert!(first.contains("stal"), "{first}");
    sleep(Duration::from_millis(1100)).await;
    let hits = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .len();
    assert_eq!(hits, 1);
    let closed = mock.addr;
    running.stop().await;
    mock.stop().await;
    let reset = TcpListener::bind(closed).await.unwrap();
    let reset_task = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = reset.accept().await else {
                break;
            };
            drop(socket);
        }
    });
    let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 1s;\nproxy_read_timeout 1s;\nproxy_send_timeout 1s;\nproxy_cache_path {cache} keys_zone=one:1m inactive=30s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_cache_valid 200 1s;\nproxy_cache_use_stale error;\nproxy_pass http://{closed};\n}}\n}}\n}}\n"
        ))
        .await;
    let second = ask(running.addr, &get_close("/old")).await;
    assert!(second.contains("stal"), "{second}");
    running.stop().await;
    reset_task.abort();

    let calls = Arc::new(AtomicU32::new(0));
    let seen = Arc::clone(&calls);
    let slow = Mock::run(move |mut socket, hits| {
        let seen = Arc::clone(&seen);
        async move {
            if let Some((head, _)) = read_message(&mut socket).await {
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
            }
            if seen.fetch_add(1, Ordering::SeqCst) > 0 {
                sleep(Duration::from_secs(5)).await;
            }
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nlate")
                .await;
        }
    })
    .await;
    let (_slow_dir, slow_cache) = cache_root("slow");
    let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 1s;\nproxy_read_timeout 1s;\nproxy_send_timeout 1s;\nproxy_cache_path {slow_cache} keys_zone=one:1m inactive=30s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_cache_valid 200 1s;\nproxy_cache_use_stale timeout;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            slow.addr
        ))
        .await;
    let warmed = ask(running.addr, &get_close("/old")).await;
    assert!(warmed.contains("late"), "{warmed}");
    sleep(Duration::from_millis(1100)).await;
    let started = std::time::Instant::now();
    let stale = ask(running.addr, &get_close("/old")).await;
    assert!(stale.contains("late"), "{stale}");
    assert!(started.elapsed() < Duration::from_millis(2500));
    running.stop().await;
    slow.stop().await;

    let (_dir2, cache2) = cache_root("cache");
    let again = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ngone",
        false,
    )
    .await;
    let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 1s;\nproxy_read_timeout 1s;\nproxy_send_timeout 1s;\nproxy_cache_path {cache2} keys_zone=one:1m inactive=1s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            again.addr
        ))
        .await;
    let _ = ask(running.addr, &get_close("/fresh")).await;
    sleep(Duration::from_millis(1100)).await;
    let _ = ask(running.addr, &get_close("/fresh")).await;
    let hits = again
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .len();
    assert_eq!(hits, 2, "inactive не удалил запись");
    running.stop().await;
    again.stop().await;
    let _ = dir;
}

fn conf_timeouts(connect: &str, read: &str, send: &str, location: &str) -> String {
    format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout {connect};\nproxy_read_timeout {read};\nproxy_send_timeout {send};\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\n{location}\n}}\n}}\n}}\n"
        )
}

/// Заголовки пришли, но апстрим отдал 10 из 100 байт тела и замолчал.
/// Таймер чтения тела обязан оборвать ответ и закрыть соединение с апстримом.
#[tokio::test]
async fn stalled_response_body_is_cut_by_read_timeout() {
    let closed = Arc::new(AtomicU32::new(0));
    let marker = Arc::clone(&closed);
    let mock = Mock::run(move |mut socket, hits| {
        let marker = Arc::clone(&marker);
        async move {
            if let Some((head, _)) = read_message(&mut socket).await {
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
            }
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n0123456789")
                .await;
            let mut tmp = [0u8; 64];
            if let Ok(Ok(0)) = timeout(Duration::from_secs(6), socket.read(&mut tmp)).await {
                marker.fetch_add(1, Ordering::SeqCst);
            }
        }
    })
    .await;
    let running = Running::boot(&conf("", &format!("proxy_pass http://{};", mock.addr))).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let started = Instant::now();
    client
        .write_all(b"GET /slow HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = timeout(Duration::from_secs(4), client.read(&mut tmp))
            .await
            .expect("заголовки ответа не пришли")
            .unwrap();
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&tmp[..n]);
        if raw.windows(4).any(|part| part == b"\r\n\r\n") {
            break;
        }
    }
    let head = String::from_utf8_lossy(&raw).into_owned();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let mut cut = false;
    loop {
        match timeout(Duration::from_secs(6), client.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {
                cut = true;
                break;
            }
            Ok(Ok(_)) => continue,
            Err(_) => break,
        }
    }
    let elapsed = started.elapsed();
    assert!(
        cut,
        "ответ на медленном теле не оборван за 6с после старта (read_timeout=2s)"
    );
    assert!(
        elapsed < Duration::from_millis(4500),
        "обрыв слишком поздно: {elapsed:?}"
    );
    for _ in 0..100 {
        if closed.load(Ordering::SeqCst) > 0 {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert!(
        closed.load(Ordering::SeqCst) > 0,
        "соединение с апстримом не закрыто после таймаута чтения тела"
    );
    running.stop().await;
    mock.stop().await;
}

/// Апстрим принял запрос и молчит до заголовков: 504, а не ожидание до конца окна.
#[tokio::test]
async fn stalled_response_headers_become_gateway_timeout() {
    // Держим сокет живым: читаем запрос и молчим дольше proxy_read_timeout.
    // (Mock::stall не читает сокет, и его параметр закрывается сразу.)
    let mock = Mock::run(|mut socket, _hits| async move {
        let mut tmp = [0u8; 1024];
        let _ = socket.read(&mut tmp).await;
        sleep(Duration::from_secs(30)).await;
    })
    .await;
    let running = Running::boot(&conf("", &format!("proxy_pass http://{};", mock.addr))).await;
    let started = Instant::now();
    let response = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    let elapsed = started.elapsed();
    assert!(response.contains("504"), "{elapsed:?} {response}");
    assert!(elapsed < Duration::from_millis(4500), "{elapsed:?}");
    running.stop().await;
    mock.stop().await;
}

/// Клиент шлёт заголовки и 1 байт из 10 и замолкает: срабатывает proxy_send_timeout.
#[tokio::test]
async fn stalled_request_body_hits_send_timeout() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        false,
    )
    .await;
    let running = Running::boot(&conf_timeouts(
        "2s",
        "4s",
        "1s",
        &format!("proxy_pass http://{};", mock.addr),
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(b"POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 10\r\n\r\nx")
        .await
        .unwrap();
    let started = Instant::now();
    let mut raw = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = timeout(Duration::from_secs(5), client.read(&mut tmp))
            .await
            .expect("ответа на медленное тело запроса нет")
            .unwrap();
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&tmp[..n]);
        if raw.windows(4).any(|part| part == b"\r\n\r\n") {
            break;
        }
    }
    let elapsed = started.elapsed();
    let text = String::from_utf8_lossy(&raw).into_owned();
    assert!(text.contains("504"), "{text}");
    assert!(
        elapsed < Duration::from_millis(2500),
        "таймаут тела запроса сработал поздно: {elapsed:?}"
    );
    running.stop().await;
    mock.stop().await;
}

/// Клиент бросил соединение посреди большого ответа: прокси обязан закрыть
/// соединение с апстримом, а не вычитывать его тело в никуда.
#[tokio::test]
async fn client_abort_mid_body_closes_the_upstream_connection() {
    let failed = Arc::new(AtomicU32::new(0));
    let marker = Arc::clone(&failed);
    let mock = Mock::run(move |mut socket, hits| {
        let marker = Arc::clone(&marker);
        async move {
            if let Some((head, _)) = read_message(&mut socket).await {
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
            }
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\n\r\n")
                .await;
            let chunk = vec![b'x'; 8192];
            for _ in 0..128 {
                if socket.write_all(&chunk).await.is_err() {
                    marker.fetch_add(1, Ordering::SeqCst);
                    return;
                }
                sleep(Duration::from_millis(2)).await;
            }
        }
    })
    .await;
    let running = Running::boot(&conf("", &format!("proxy_pass http://{};", mock.addr))).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(b"GET /big HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .unwrap();
    let mut tmp = [0u8; 256];
    let n = timeout(Duration::from_secs(3), client.read(&mut tmp))
        .await
        .unwrap()
        .unwrap();
    assert!(n > 0, "заголовки ответа не пришли");
    drop(client);
    for _ in 0..150 {
        if failed.load(Ordering::SeqCst) > 0 {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert!(
        failed.load(Ordering::SeqCst) > 0,
        "апстрим дописал 1 МиБ в соединение, которое прокси не закрыл после обрыва клиента"
    );
    running.stop().await;
    mock.stop().await;
}

/// Апстрим отдал тело и сделал shutdown записи (FIN), а клиент читает медленно.
/// Ответ должен дойти целиком, а соединение с апстримом — закрыться.
#[tokio::test]
async fn upstream_half_close_with_slow_client_completes() {
    const BIG: usize = 65536;
    let closed = Arc::new(AtomicU32::new(0));
    let marker = Arc::clone(&closed);
    let mock = Mock::run(move |mut socket, hits| {
        let marker = Arc::clone(&marker);
        async move {
            if let Some((head, _)) = read_message(&mut socket).await {
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
            }
            let mut out = Vec::with_capacity(BIG + 80);
            out.extend_from_slice(
                b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nConnection: keep-alive\r\n\r\n",
            );
            out.resize(out.len() + BIG, b'y');
            let _ = socket.write_all(&out).await;
            let _ = socket.shutdown().await;
            let mut tmp = [0u8; 64];
            if let Ok(Ok(0)) = timeout(Duration::from_secs(5), socket.read(&mut tmp)).await {
                marker.fetch_add(1, Ordering::SeqCst);
            }
        }
    })
    .await;
    let running = Running::boot(&conf("", &format!("proxy_pass http://{};", mock.addr))).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(b"GET /big HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    let mut tmp = [0u8; 1024];
    let head_end = loop {
        let n = timeout(Duration::from_secs(4), client.read(&mut tmp))
            .await
            .expect("заголовки ответа не пришли")
            .unwrap();
        assert!(n > 0, "обрыв до заголовков");
        raw.extend_from_slice(&tmp[..n]);
        if let Some(pos) = raw.windows(4).position(|part| part == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&raw[..head_end - 4]).into_owned();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let mut body = raw[head_end..].to_vec();
    while body.len() < BIG {
        let n = timeout(Duration::from_secs(4), client.read(&mut tmp))
            .await
            .expect("тело ответа не дошло при медленном чтении")
            .unwrap();
        assert!(n > 0, "обрыв тела на {} байтах", body.len());
        body.extend_from_slice(&tmp[..n]);
        sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(body.len(), BIG);
    assert!(body.iter().all(|byte| *byte == b'y'));
    for _ in 0..150 {
        if closed.load(Ordering::SeqCst) > 0 {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert!(
        closed.load(Ordering::SeqCst) > 0,
        "после половины закрытия апстрима прокси не закрыл свою сторону"
    );
    running.stop().await;
    mock.stop().await;
}

/// Ответ без тела (Content-Length: 0) при keepalive обязан вернуть соединение в пул.
#[tokio::test]
async fn keepalive_reuses_the_upstream_connection_after_empty_body() {
    let mock = Mock::serve(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", true).await;
    let running = Running::boot(&conf(
        &format!("upstream u {{ server {}; keepalive 2; }}", mock.addr),
        "proxy_http_version 1.1;\nproxy_pass http://u;",
    ))
    .await;
    for _ in 0..3 {
        let response = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
        assert!(response.contains("200"), "{response}");
    }
    assert_eq!(
        mock.accepts.load(Ordering::SeqCst),
        1,
        "соединение после ответа без тела не вернулось в пул"
    );
    running.stop().await;
    mock.stop().await;
}

/// HEAD: в ответе Content-Length: 100, но тела нет. hyper такое тело не опрашивает.
#[tokio::test]
async fn keepalive_reuses_the_upstream_connection_after_head() {
    let mock = Mock::run(|mut socket, hits| async move {
        loop {
            let Some((head, _)) = read_message(&mut socket).await else {
                break;
            };
            let head_only = head.starts_with("HEAD ");
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            let response: &[u8] = if head_only {
                b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n"
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
            };
            if socket.write_all(response).await.is_err() {
                break;
            }
        }
    })
    .await;
    let running = Running::boot(&conf(
        &format!("upstream u {{ server {}; keepalive 2; }}", mock.addr),
        "proxy_http_version 1.1;\nproxy_pass http://u;",
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(b"HEAD / HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    let mut tmp = [0u8; 512];
    loop {
        let n = timeout(Duration::from_secs(3), client.read(&mut tmp))
            .await
            .expect("HEAD: нет заголовков ответа")
            .unwrap();
        assert!(n > 0, "HEAD: обрыв до заголовков");
        raw.extend_from_slice(&tmp[..n]);
        if raw.windows(4).any(|part| part == b"\r\n\r\n") {
            break;
        }
    }
    let head = String::from_utf8_lossy(&raw).into_owned();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    drop(client);
    let response = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
    assert!(
        response.contains("200") && response.contains("ok"),
        "{response}"
    );
    assert_eq!(
        mock.accepts.load(Ordering::SeqCst),
        1,
        "соединение после HEAD не вернулось в пул"
    );
    running.stop().await;
    mock.stop().await;
}

/// Chunked-ответ с трейлерами: после кадра трейлеров соединение должно вернуться в пул.
#[tokio::test]
async fn keepalive_reuses_the_upstream_connection_after_chunked_trailers() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nX-End: yes\r\n\r\n",
        true,
    )
    .await;
    let running = Running::boot(&conf(
        &format!("upstream u {{ server {}; keepalive 2; }}", mock.addr),
        "proxy_http_version 1.1;\nproxy_pass http://u;",
    ))
    .await;
    for _ in 0..3 {
        let response = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
        assert!(
            response.contains("200") && response.contains("ok"),
            "{response}"
        );
    }
    assert_eq!(
        mock.accepts.load(Ordering::SeqCst),
        1,
        "соединение после chunked-ответа с трейлерами не вернулось в пул"
    );
    running.stop().await;
    mock.stop().await;
}

/// Таймаут тела при keepalive: соединение с апстримом не должно вернуться в пул.
#[tokio::test]
async fn keepalive_body_timeout_is_not_returned_to_the_pool() {
    let mock = Mock::run(|mut socket, hits| async move {
        let Some((head, _)) = read_message(&mut socket).await else {
            return;
        };
        let slow = head.starts_with("GET /slow");
        hits.lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(head);
        if slow {
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n0123456789")
                .await;
            let mut tmp = [0u8; 16];
            let _ = timeout(Duration::from_secs(8), socket.read(&mut tmp)).await;
        } else {
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
            let mut tmp = [0u8; 16];
            let _ = timeout(Duration::from_secs(2), socket.read(&mut tmp)).await;
        }
    })
    .await;
    let running = Running::boot(&conf(
        &format!("upstream u {{ server {}; keepalive 2; }}", mock.addr),
        "proxy_http_version 1.1;\nproxy_pass http://u;",
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(b"GET /slow HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = timeout(Duration::from_secs(4), client.read(&mut tmp))
            .await
            .expect("заголовки ответа не пришли")
            .unwrap();
        assert!(n > 0, "обрыв до заголовков");
        raw.extend_from_slice(&tmp[..n]);
        if raw.windows(4).any(|part| part == b"\r\n\r\n") {
            break;
        }
    }
    assert!(String::from_utf8_lossy(&raw).starts_with("HTTP/1.1 200"));
    let mut cut = false;
    loop {
        match timeout(Duration::from_secs(6), client.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {
                cut = true;
                break;
            }
            Ok(Ok(_)) => continue,
            Err(_) => break,
        }
    }
    assert!(cut, "медленное тело не оборвано по таймауту");
    drop(client);
    let response = ask(running.addr, "GET /ok HTTP/1.1\r\nHost: t\r\n\r\n").await;
    assert!(
        response.contains("200") && response.contains("ok"),
        "после таймаута тела здоровый запрос не прошёл: {response}"
    );
    assert_eq!(
        mock.accepts.load(Ordering::SeqCst),
        2,
        "таймаутнутое соединение вернулось в пул"
    );
    running.stop().await;
    mock.stop().await;
}

/// Все worker_connections заняты запросами, зависшими на теле ответа.
/// Каждый должен быть оборван proxy_read_timeout, а слоты — освободиться.
#[tokio::test]
async fn concurrent_body_timeouts_release_connection_slots() {
    let mock = Mock::run(|mut socket, hits| async move {
        let Some((head, _)) = read_message(&mut socket).await else {
            return;
        };
        let slow = head.starts_with("GET /slow");
        hits.lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(head);
        if slow {
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n0123456789")
                .await;
            let mut tmp = [0u8; 16];
            let _ = timeout(Duration::from_secs(6), socket.read(&mut tmp)).await;
        } else {
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    })
    .await;
    let running = Running::boot(&conf("", &format!("proxy_pass http://{};", mock.addr))).await;
    let mut clients = Vec::new();
    for _ in 0..64 {
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        client
            .write_all(b"GET /slow HTTP/1.1\r\nHost: t\r\n\r\n")
            .await
            .unwrap();
        clients.push(client);
    }
    for (index, mut client) in clients.into_iter().enumerate() {
        let mut tmp = [0u8; 512];
        let mut cut = false;
        loop {
            match timeout(Duration::from_secs(6), client.read(&mut tmp)).await {
                Ok(Ok(0)) | Ok(Err(_)) => {
                    cut = true;
                    break;
                }
                Ok(Ok(_)) => continue,
                Err(_) => break,
            }
        }
        assert!(cut, "клиент {index} не дождался обрыва после таймаута");
    }
    sleep(Duration::from_millis(200)).await;
    let response = ask(
        running.addr,
        "GET /ok HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
            response.contains("200") && response.contains("ok"),
            "после 64 таймаутов тела сервер не принимает новые соединения (слоты не освободились): {response}"
        );
    running.stop().await;
    mock.stop().await;
}

fn cached_payload_with(status: u16, fresh_until: u64, body: &[u8]) -> Vec<u8> {
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    if let Ok(value) = HeaderValue::from_str(&body.len().to_string()) {
        headers.insert(header::CONTENT_LENGTH, value);
    }
    encode_entry(status, fresh_until, &headers, body).unwrap()
}

fn cached_payload(body: &[u8]) -> Vec<u8> {
    cached_payload_with(200, u64::MAX, body)
}

fn found_bytes(found: &Found) -> &[u8] {
    match &found.body {
        FoundBody::Bytes(bytes) => bytes,
        FoundBody::File(_) => panic!("ожидались буферизованные байты"),
    }
}

fn large_body(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|index| (index % 251) as u8 ^ seed).collect()
}

async fn boot_with_cache(text: &str) -> (Running, Arc<CacheZone>) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = crate::config::load(&path).unwrap();
    let zone = config
        .sites
        .iter()
        .flat_map(|site| site.locations.iter())
        .find_map(|location| {
            location
                .proxy
                .as_ref()
                .and_then(|proxy| proxy.cache.clone())
        })
        .expect("cache zone не найден в конфиге");
    let server = crate::server::Server::bind(config).await.unwrap();
    let addr = server.local_addr();
    let shutdown = CancellationToken::new();
    let token = shutdown.clone();
    let task = tokio::spawn(async move {
        server.serve(token).await.unwrap();
    });
    (
        Running {
            addr,
            shutdown,
            task,
        },
        zone,
    )
}

async fn stream_store_direct(zone: &Arc<CacheZone>, key: &str, body: Bytes, chunk: usize) {
    let hash = cache_hash(key);
    let path = zone.file_path(&hash).unwrap();
    let parent = path.parent().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&body.len().to_string()).unwrap(),
    );
    let header = encode_header(200, u64::MAX, &headers).unwrap();
    let total_size = header.len() as u64 + body.len() as u64;
    let serial = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{hash}.{}.{serial}.tmp", std::process::id()));
    let (tx, rx) = tokio::sync::mpsc::channel(STREAM_WRITE_QUEUE);
    let finalize = Arc::new(AtomicBool::new(false));
    let handle = tokio::spawn(run_stream_store(
        StreamSetup {
            zone: Arc::clone(zone),
            path,
            tmp,
            header,
            total_size,
            expected: Some(body.len() as u64),
            content_length_offset: None,
            ttl_ms: u64::MAX,
        },
        rx,
        Arc::clone(&finalize),
    ));
    let mut offset = 0;
    while offset < body.len() {
        let end = (offset + chunk).min(body.len());
        tx.send(body.slice(offset..end)).await.unwrap();
        offset = end;
    }
    finalize.store(true, Ordering::Release);
    drop(tx);
    handle.await.unwrap();
}

async fn stream_store_direct_unknown(zone: &Arc<CacheZone>, key: &str, body: Bytes, chunk: usize) {
    let hash = cache_hash(key);
    let path = zone.file_path(&hash).unwrap();
    let parent = path.parent().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_static("00000000000000000000"),
    );
    let header = encode_header(200, u64::MAX, &headers).unwrap();
    let content_length_offset = content_length_value_offset(&header).unwrap();
    let total_size = header.len() as u64;
    let serial = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{hash}.{}.{serial}.tmp", std::process::id()));
    let (tx, rx) = tokio::sync::mpsc::channel(STREAM_WRITE_QUEUE);
    let finalize = Arc::new(AtomicBool::new(false));
    let handle = tokio::spawn(run_stream_store(
        StreamSetup {
            zone: Arc::clone(zone),
            path,
            tmp,
            header,
            total_size,
            expected: None,
            content_length_offset: Some(content_length_offset),
            ttl_ms: u64::MAX,
        },
        rx,
        Arc::clone(&finalize),
    ));
    let mut offset = 0;
    while offset < body.len() {
        let end = (offset + chunk).min(body.len());
        if tx.send(body.slice(offset..end)).await.is_err() {
            break;
        }
        offset = end;
    }
    finalize.store(true, Ordering::Release);
    drop(tx);
    handle.await.unwrap();
}

async fn disk_entry_body(zone: &Arc<CacheZone>, key: &str) -> Vec<u8> {
    let path = zone.file_path(&cache_hash(key)).unwrap();
    let file = tokio::fs::File::open(&path).await.unwrap();
    let file_len = file.metadata().await.unwrap().len();
    let mut reader = BufReader::new(file);
    let header = read_entry_header(&mut reader).await.expect("cache header");
    let body_len = (file_len - header.body_offset) as usize;
    assert_eq!(
        declared_content_length(&header.headers),
        Some(Some(body_len as u64))
    );
    let mut body = vec![0u8; body_len];
    reader.read_exact(&mut body).await.unwrap();
    body
}

async fn disk_entry_body_from_file(cache_dir: &std::path::Path) -> Vec<u8> {
    let files = files_under(cache_dir);
    assert_eq!(files.len(), 1);
    let file = tokio::fs::File::open(&files[0]).await.unwrap();
    let file_len = file.metadata().await.unwrap().len();
    let mut reader = BufReader::new(file);
    let header = read_entry_header(&mut reader).await.expect("cache header");
    let body_len = (file_len - header.body_offset) as usize;
    assert_eq!(
        declared_content_length(&header.headers),
        Some(Some(body_len as u64))
    );
    let mut body = vec![0u8; body_len];
    reader.read_exact(&mut body).await.unwrap();
    body
}

fn chunked_response(body: &[u8], chunk: usize) -> Vec<u8> {
    let mut out =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    for part in body.chunks(chunk) {
        out.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
        out.extend_from_slice(part);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

#[tokio::test]
async fn cache_zone_async_store_lookup_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = CacheZone::open(
        "one".to_string(),
        1024 * 1024,
        root.clone(),
        Some(1024 * 1024),
        None,
        vec![2, 2],
    );
    let payload = cached_payload(b"roundtrip");
    zone.store("the-key", &payload).await;
    let found = zone.lookup("the-key", true).await.expect("cache hit");
    assert!(found.fresh);
    assert_eq!(found.status, 200);
    assert!(matches!(found.body, FoundBody::Bytes(_)));
    assert_eq!(found_bytes(&found), b"roundtrip");
    assert!(zone.lookup("missing", true).await.is_none());
    let path = zone.file_path(&cache_hash("the-key")).unwrap();
    assert!(path.starts_with(&root));
    assert!(tokio::fs::metadata(&path).await.is_ok());
    assert_hash_files(&root);
    let state = lock(&zone.state);
    assert_eq!(state.pending, 0);
    assert_eq!(state.entries.len(), 1);
    assert_eq!(state.total, payload.len() as u64);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_cache_store_and_lookup_never_expose_partial_entries() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let max = 64 * 1024;
    let zone = CacheZone::open(
        "one".to_string(),
        1024 * 1024,
        root.clone(),
        Some(max),
        None,
        vec![1, 2],
    );
    let payloads: Vec<Vec<u8>> = (0..4)
        .map(|index| {
            let body = vec![b'a' + index as u8; 2048 + index * 64];
            cached_payload(&body)
        })
        .collect();
    let mut tasks = Vec::new();
    for _round in 0..12 {
        for payload in &payloads {
            let zone = Arc::clone(&zone);
            let payload = payload.clone();
            tasks.push(tokio::spawn(async move {
                zone.store("shared", &payload).await;
            }));
        }
        let zone = Arc::clone(&zone);
        tasks.push(tokio::spawn(async move {
            for _ in 0..24 {
                if let Some(found) = zone.lookup("shared", true).await {
                    let body = found_bytes(&found);
                    let len = body.len();
                    assert!(
                        matches!(len, 2048 | 2112 | 2176 | 2240),
                        "частичное тело: {len}"
                    );
                    let first = body[0];
                    assert!(
                        body.iter().all(|byte| *byte == first),
                        "смешанное тело: {len} байт"
                    );
                }
                tokio::task::yield_now().await;
            }
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    let found = zone
        .lookup("shared", true)
        .await
        .expect("запись должна остаться");
    assert!(matches!(
        found_bytes(&found).len(),
        2048 | 2112 | 2176 | 2240
    ));
    let files = files_under(&root);
    assert_hash_files(&root);
    let on_disk: u64 = files
        .iter()
        .map(|path| std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0))
        .sum();
    let state = lock(&zone.state);
    assert_eq!(state.pending, 0);
    assert_eq!(state.entries.len(), files.len());
    // При параллельной записи одного ключа rename и commit разных store
    // могут перемежаться: индекс отражает последний commit, а файл —
    // последний rename. Оба значения обязаны быть одним из записанных
    // полных entry, а не частичной записью.
    assert!(payloads
        .iter()
        .any(|payload| payload.len() as u64 == on_disk));
    assert!(payloads
        .iter()
        .any(|payload| payload.len() as u64 == state.total));
    assert!(state.total <= max);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_cache_stores_respect_max_size() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let max = 4096;
    let zone = CacheZone::open(
        "one".to_string(),
        1024 * 1024,
        root.clone(),
        Some(max),
        None,
        vec![1, 1],
    );
    let mut tasks = Vec::new();
    for index in 0..32usize {
        let zone = Arc::clone(&zone);
        tasks.push(tokio::spawn(async move {
            let body = vec![b'x'; 600 + index % 5 * 20];
            let payload = cached_payload(&body);
            zone.store(&format!("key-{index}"), &payload).await;
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    let files = files_under(&root);
    assert_hash_files(&root);
    let on_disk: u64 = files
        .iter()
        .map(|path| std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0))
        .sum();
    assert!(on_disk <= max, "кэш вырос до {on_disk}");
    let state = lock(&zone.state);
    assert_eq!(state.pending, 0);
    assert_eq!(state.entries.len(), files.len());
    assert_eq!(state.total, on_disk);
    assert!(state.total <= max);
}

#[tokio::test]
async fn cache_zone_scans_existing_files_before_eviction() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = CacheZone::open(
        "one".to_string(),
        1024 * 1024,
        root.clone(),
        Some(3000),
        None,
        vec![2],
    );
    let old = cached_payload(&vec![b'o'; 2200]);
    let old_path = zone.file_path(&cache_hash("old")).unwrap();
    tokio::fs::create_dir_all(old_path.parent().unwrap())
        .await
        .unwrap();
    tokio::fs::write(&old_path, &old).await.unwrap();
    let new = cached_payload(&vec![b'n'; 2200]);
    zone.store("new", &new).await;
    assert!(zone.lookup("old", true).await.is_none());
    assert!(zone.lookup("new", true).await.is_some());
    assert!(!old_path.exists());
    assert_hash_files(&root);
    let state = lock(&zone.state);
    assert_eq!(state.pending, 0);
    assert_eq!(state.entries.len(), 1);
    assert_eq!(state.total, new.len() as u64);
}

#[tokio::test]
async fn cache_hits_stream_large_bodies_and_keep_small_buffered() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = CacheZone::open(
        "one".to_string(),
        CACHE_STREAM_THRESHOLD,
        root,
        Some(8 * 1024 * 1024),
        None,
        vec![2],
    );
    let small: &[u8] = b"small-body";
    zone.store("small", &cached_payload(small)).await;
    let found = zone.lookup("small", true).await.expect("small hit");
    assert!(matches!(found.body, FoundBody::Bytes(_)));
    assert_eq!(found.body_len, small.len() as u64);
    let response = response_from_cache(found, &Method::GET);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_LENGTH)
            .unwrap()
            .to_str()
            .unwrap(),
        small.len().to_string()
    );
    let got = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&got[..], small);

    let threshold = vec![b'b'; CACHE_STREAM_THRESHOLD as usize];
    zone.store("at-threshold", &cached_payload(&threshold))
        .await;
    let found = zone
        .lookup("at-threshold", true)
        .await
        .expect("threshold hit");
    assert!(matches!(found.body, FoundBody::Bytes(_)));
    let got = response_from_cache(found, &Method::GET)
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(&got[..], &threshold[..]);

    let body = large_body(CACHE_STREAM_THRESHOLD as usize * 4 + 123, 7);
    let payload = cached_payload(&body);
    zone.store("large", &payload).await;
    let found = zone.lookup("large", true).await.expect("large hit");
    assert_eq!(found.body_len, body.len() as u64);
    assert!(
        matches!(found.body, FoundBody::File(_)),
        "большое тело должно идти потоком"
    );
    let response = response_from_cache(found, &Method::GET);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_LENGTH)
            .unwrap()
            .to_str()
            .unwrap(),
        body.len().to_string()
    );
    let got = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(got.len(), body.len());
    assert_eq!(&got[..], &body[..]);

    let over = large_body(CACHE_STREAM_THRESHOLD as usize + 1, 11);
    zone.store("over", &cached_payload(&over)).await;
    let found = zone.lookup("over", true).await.expect("over threshold hit");
    assert!(matches!(found.body, FoundBody::File(_)));
    let got = response_from_cache(found, &Method::GET)
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(&got[..], &over[..]);
}

#[tokio::test]
async fn cache_large_head_returns_empty_body_without_streaming() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = CacheZone::open(
        "one".to_string(),
        CACHE_STREAM_THRESHOLD,
        root,
        Some(4 * 1024 * 1024),
        None,
        vec![1],
    );
    let body = large_body(300 * 1024, 3);
    zone.store("large", &cached_payload(&body)).await;

    let head = zone.lookup("large", false).await.expect("head hit");
    assert_eq!(head.body_len, body.len() as u64);
    match &head.body {
        FoundBody::Bytes(bytes) => assert!(bytes.is_empty()),
        FoundBody::File(_) => panic!("HEAD не должен открывать поток тела"),
    }
    let response = response_from_cache(head, &Method::HEAD);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_LENGTH)
            .unwrap()
            .to_str()
            .unwrap(),
        body.len().to_string()
    );
    let got = response.into_body().collect().await.unwrap().to_bytes();
    assert!(got.is_empty());

    let found = zone.lookup("large", true).await.expect("get hit");
    assert!(matches!(found.body, FoundBody::File(_)));
    let response = response_from_cache(found, &Method::HEAD);
    let length = response
        .headers()
        .get(header::CONTENT_LENGTH)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let got = response.into_body().collect().await.unwrap().to_bytes();
    assert!(got.is_empty());
    assert_eq!(length, body.len().to_string());
}

#[tokio::test]
async fn cache_large_stream_survives_delete_and_replace_after_lookup() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = CacheZone::open(
        "one".to_string(),
        CACHE_STREAM_THRESHOLD,
        root,
        Some(8 * 1024 * 1024),
        None,
        vec![1],
    );
    let body = large_body(384 * 1024 + 7, 5);
    zone.store("large", &cached_payload(&body)).await;
    let found = zone.lookup("large", true).await.expect("large hit");
    assert!(matches!(found.body, FoundBody::File(_)));
    let path = zone.file_path(&cache_hash("large")).unwrap();
    let _ = tokio::fs::remove_file(&path).await;
    let got = response_from_cache(found, &Method::GET)
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(&got[..], &body[..]);

    zone.store("large", &cached_payload(&body)).await;
    let found = zone.lookup("large", true).await.expect("second hit");
    let replacement = large_body(300 * 1024, 9);
    zone.store("large", &cached_payload(&replacement)).await;
    let got = response_from_cache(found, &Method::GET)
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(
        &got[..],
        &body[..],
        "открытый поток не должен смешиваться с новой записью"
    );
}

#[tokio::test]
async fn truncated_cache_entry_is_rejected_and_short_stream_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = CacheZone::open(
        "one".to_string(),
        CACHE_STREAM_THRESHOLD,
        root,
        Some(4 * 1024 * 1024),
        None,
        vec![1],
    );
    let body = large_body(200 * 1024, 2);
    let payload = cached_payload(&body);
    zone.store("large", &payload).await;
    let path = zone.file_path(&cache_hash("large")).unwrap();
    let file = tokio::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .await
        .unwrap();
    file.set_len(payload.len() as u64 - 1000).await.unwrap();
    drop(file);
    assert!(
        zone.lookup("large", true).await.is_none(),
        "усечённая запись не должна отдаваться"
    );

    let short_path = dir.path().join("short");
    tokio::fs::write(&short_path, b"short").await.unwrap();
    let short_file = tokio::fs::File::open(&short_path).await.unwrap();
    let short_body = CacheFileBody::new(BufReader::new(short_file), 10);
    let err = match short_body.collect().await {
        Ok(_) => panic!("усечённый поток не должен завершиться успешно"),
        Err(err) => err,
    };
    assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_large_cache_hits_stream_complete_bodies() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = CacheZone::open(
        "one".to_string(),
        CACHE_STREAM_THRESHOLD,
        root,
        Some(8 * 1024 * 1024),
        None,
        vec![2, 2],
    );
    let expected = Arc::new(large_body(512 * 1024 + 17, 13));
    let payload = cached_payload(&expected);
    zone.store("large", &payload).await;
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let zone = Arc::clone(&zone);
        let expected = Arc::clone(&expected);
        tasks.push(tokio::spawn(async move {
            for _ in 0..3 {
                let found = zone.lookup("large", true).await.expect("large hit");
                assert!(matches!(found.body, FoundBody::File(_)));
                let response = response_from_cache(found, &Method::GET);
                let length = response
                    .headers()
                    .get(header::CONTENT_LENGTH)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_string();
                assert_eq!(length, expected.len().to_string());
                let got = response.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(got.len(), expected.len());
                assert_eq!(&got[..], expected.as_slice());
            }
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
}

#[tokio::test]
async fn stage10_large_cache_hit_streams_end_to_end() {
    let size = 256 * 1024 + 37;
    let body: Vec<u8> = (0..size).map(|index| b'a' + (index % 26) as u8).collect();
    let mut response =
        format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n")
            .into_bytes();
    response.extend_from_slice(&body);
    let mock = Mock::run(move |mut socket, hits| {
        let response = response.clone();
        async move {
            if let Some((head, _)) = read_message(&mut socket).await {
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
                let _ = socket.write_all(&response).await;
            }
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:64k max_size=2m;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
    for _ in 0..2 {
        let response = ask(running.addr, &get_close("/big")).await;
        let split = response.find("\r\n\r\n").expect("нет заголовков ответа");
        let head = &response[..split];
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert!(
            head.to_ascii_lowercase()
                .contains(&format!("content-length: {size}")),
            "{head}"
        );
        assert_eq!(response.len() - split - 4, size);
        assert_eq!(&response.as_bytes()[split + 4..], body.as_slice());
    }
    let hits = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .len();
    assert_eq!(hits, 1, "второй запрос должен был обслужить кэш");
    running.stop().await;
    mock.stop().await;
    let _ = dir;
}

#[tokio::test]
async fn hot_tier_serves_after_disk_file_removed() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = CacheZone::open(
        "one".to_string(),
        64 * 1024,
        root,
        Some(1024 * 1024),
        None,
        vec![1],
    );
    let body = large_body(8 * 1024, 21);
    zone.store("hot", &cached_payload(&body)).await;
    let stats = zone.stats();
    assert_eq!(stats.hot_entries, 1);
    assert_eq!(stats.hot_bytes, body.len() as u64);
    assert_eq!(stats.hot_inserted, 1);
    let path = zone.file_path(&cache_hash("hot")).unwrap();
    tokio::fs::remove_file(&path).await.unwrap();

    let before = zone.stats();
    let found = zone
        .lookup("hot", true)
        .await
        .expect("hot hit после удаления файла");
    assert_eq!(found_bytes(&found), body.as_slice());
    assert_eq!(found.status, 200);
    assert_eq!(
        found
            .headers
            .get(header::CONTENT_LENGTH)
            .unwrap()
            .to_str()
            .unwrap(),
        body.len().to_string()
    );
    let after = zone.stats();
    assert_eq!(after.hot_hits, before.hot_hits + 1);
    assert_eq!(after.disk_hits, before.disk_hits);
    let got = response_from_cache(found, &Method::GET)
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(&got[..], body.as_slice());
    assert!(!path.exists());
    let _ = zone.lookup("hot", true).await.expect("hot hit повторно");
    assert_eq!(zone.stats().hot_hits, before.hot_hits + 2);
}

#[tokio::test]
async fn metrics_snapshot_reports_real_cache_stats() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let text = format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_cache_path {} keys_zone=one:1m;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{ proxy_cache one; proxy_pass http://127.0.0.1:1; }}\n}}\n}}\n",
            root.display()
        );
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = crate::config::load(&path).unwrap();
    let zone = config.sites[0].locations[0]
        .proxy
        .as_ref()
        .unwrap()
        .cache
        .clone()
        .unwrap();
    let store_before =
        crate::metrics::histogram_snapshot(crate::metrics::HistogramKind::CacheStore);
    let lookup_before =
        crate::metrics::histogram_snapshot(crate::metrics::HistogramKind::CacheLookup);
    let body = large_body(8 * 1024, 21);
    zone.store("hot", &cached_payload(&body)).await;
    let found = zone.lookup("hot", true).await.expect("hot hit");
    assert_eq!(found_bytes(&found), body.as_slice());
    let store_after = crate::metrics::histogram_snapshot(crate::metrics::HistogramKind::CacheStore);
    let lookup_after =
        crate::metrics::histogram_snapshot(crate::metrics::HistogramKind::CacheLookup);
    assert!(
        store_after.count > store_before.count,
        "store: before={store_before:?}, after={store_after:?}"
    );
    assert!(
        lookup_after.count > lookup_before.count,
        "lookup: before={lookup_before:?}, after={lookup_after:?}"
    );
    let stats = zone.stats();
    assert_eq!(stats.hot_inserted, 1);
    assert_eq!(stats.hot_hits, 1);
    assert_eq!(stats.hot_entries, 1);
    assert_eq!(stats.hot_bytes, body.len() as u64);

    let live = crate::extra::Live::new();
    let json: serde_json::Value =
        serde_json::from_str(&crate::metrics::snapshot_json(&live, &config)).unwrap();
    let caches = json["caches"].as_array().unwrap();
    assert_eq!(caches.len(), 1, "{json}");
    assert_eq!(caches[0]["name"], "one", "{json}");
    let reported = &caches[0]["stats"];
    for (field, expected) in [
        ("hot_hits", stats.hot_hits),
        ("disk_hits", stats.disk_hits),
        ("hot_inserted", stats.hot_inserted),
        ("hot_evicted", stats.hot_evicted),
        ("hot_replaced", stats.hot_replaced),
        ("hot_expired", stats.hot_expired),
        ("hot_bytes", stats.hot_bytes),
        ("hot_entries", stats.hot_entries),
        ("hot_budget", stats.hot_budget),
        ("hot_max_entry", stats.hot_max_entry),
    ] {
        assert_eq!(reported[field].as_u64(), Some(expected), "{field}: {json}");
    }
}

#[tokio::test]
async fn cold_disk_hit_warms_hot_tier() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = CacheZone::open(
        "one".to_string(),
        256 * 1024,
        root,
        Some(2 * 1024 * 1024),
        None,
        vec![1, 1],
    );
    let body = large_body(CACHE_STREAM_THRESHOLD as usize + 4096, 33);
    let payload = cached_payload(&body);
    let path = zone.file_path(&cache_hash("cold")).unwrap();
    tokio::fs::create_dir_all(path.parent().unwrap())
        .await
        .unwrap();
    tokio::fs::write(&path, &payload).await.unwrap();
    assert_eq!(zone.stats().hot_entries, 0);

    let first = zone.lookup("cold", true).await.expect("cold disk hit");
    assert!(
        matches!(first.body, FoundBody::Bytes(_)),
        "прогрев >64 КиБ читает тело в Bytes"
    );
    assert_eq!(found_bytes(&first), body.as_slice());
    let stats = zone.stats();
    assert_eq!(stats.disk_hits, 1);
    assert_eq!(stats.hot_hits, 0);
    assert_eq!(stats.hot_inserted, 1);
    assert_eq!(stats.hot_entries, 1);
    assert_eq!(stats.hot_bytes, body.len() as u64);

    tokio::fs::remove_file(&path).await.unwrap();
    let second = zone.lookup("cold", true).await.expect("warm hot hit");
    assert_eq!(found_bytes(&second), body.as_slice());
    let stats = zone.stats();
    assert_eq!(stats.disk_hits, 1);
    assert_eq!(stats.hot_hits, 1);
}

#[tokio::test]
async fn hot_tier_lru_eviction_keeps_disk_and_access_protects() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let body_len = 1000usize;
    let zone = CacheZone::open(
        "one".to_string(),
        (2 * body_len) as u64,
        root,
        Some(1024 * 1024),
        None,
        vec![1],
    );
    let body_a = large_body(body_len, 1);
    let body_b = large_body(body_len, 2);
    let body_c = large_body(body_len, 3);
    zone.store("a", &cached_payload(&body_a)).await;
    zone.store("b", &cached_payload(&body_b)).await;
    assert_eq!(zone.stats().hot_entries, 2);
    assert_eq!(zone.stats().hot_bytes, (2 * body_len) as u64);

    // Обращение к "a" делает её новее "b": следующая вставка вытеснит "b".
    let hit_a = zone.lookup("a", true).await.expect("a hot hit");
    assert_eq!(found_bytes(&hit_a), body_a.as_slice());
    assert_eq!(zone.stats().hot_hits, 1);

    zone.store("c", &cached_payload(&body_c)).await;
    let stats = zone.stats();
    assert_eq!(stats.hot_entries, 2);
    assert_eq!(stats.hot_bytes, (2 * body_len) as u64);
    assert_eq!(stats.hot_evicted, 1);
    assert_eq!(stats.hot_inserted, 3);
    let path_b = zone.file_path(&cache_hash("b")).unwrap();
    assert!(
        tokio::fs::metadata(&path_b).await.is_ok(),
        "hot eviction не удаляет файл с диска"
    );

    let hit_a = zone.lookup("a", true).await.expect("a осталась в RAM");
    assert_eq!(found_bytes(&hit_a), body_a.as_slice());
    assert_eq!(zone.stats().hot_hits, 2);
    assert_eq!(zone.stats().disk_hits, 0);

    let found_b = zone
        .lookup("b", true)
        .await
        .expect("b поднимается с диска после hot eviction");
    assert_eq!(found_bytes(&found_b), body_b.as_slice());
    let stats = zone.stats();
    assert_eq!(stats.hot_hits, 2);
    assert_eq!(stats.disk_hits, 1);
    assert_eq!(stats.hot_inserted, 4);
    assert_eq!(stats.hot_evicted, 2);
    assert_eq!(stats.hot_entries, 2);
    assert_eq!(stats.hot_bytes, (2 * body_len) as u64);
    let found_b_again = zone.lookup("b", true).await.expect("b теперь hot");
    assert_eq!(found_bytes(&found_b_again), body_b.as_slice());
    assert_eq!(zone.stats().hot_hits, 3);
    assert_eq!(zone.stats().disk_hits, 1);
}

#[tokio::test]
async fn hot_tier_skips_entries_over_budget_or_entry_limit() {
    let dir = tempfile::tempdir().unwrap();
    let budget_zone = CacheZone::open(
        "one".to_string(),
        64 * 1024,
        dir.path().join("budget"),
        Some(4 * 1024 * 1024),
        None,
        vec![1],
    );
    let body = large_body(256 * 1024, 7);
    budget_zone.store("big", &cached_payload(&body)).await;
    let stats = budget_zone.stats();
    assert_eq!(stats.hot_entries, 0);
    assert_eq!(stats.hot_inserted, 0);
    assert_eq!(stats.hot_bytes, 0);
    let found = budget_zone.lookup("big", true).await.expect("disk hit");
    assert!(matches!(found.body, FoundBody::File(_)));
    let got = response_from_cache(found, &Method::GET)
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(&got[..], body.as_slice());
    let stats = budget_zone.stats();
    assert_eq!(stats.disk_hits, 1);
    assert_eq!(stats.hot_entries, 0);

    let cap_zone = CacheZone::open(
        "two".to_string(),
        4 * 1024 * 1024,
        dir.path().join("cap"),
        Some(4 * 1024 * 1024),
        None,
        vec![1],
    );
    assert_eq!(cap_zone.stats().hot_max_entry, CACHE_HOT_MAX_ENTRY);
    let huge = large_body(CACHE_HOT_MAX_ENTRY as usize + 1, 9);
    cap_zone.store("huge", &cached_payload(&huge)).await;
    let stats = cap_zone.stats();
    assert_eq!(stats.hot_entries, 0);
    assert_eq!(stats.hot_inserted, 0);
    assert_eq!(stats.hot_max_entry, CACHE_HOT_MAX_ENTRY);
    let found = cap_zone.lookup("huge", true).await.expect("disk hit huge");
    assert!(matches!(found.body, FoundBody::File(_)));
    let got = response_from_cache(found, &Method::GET)
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(&got[..], huge.as_slice());
    let stats = cap_zone.stats();
    assert_eq!(stats.disk_hits, 1);
    assert_eq!(stats.hot_entries, 0);
}

#[tokio::test]
async fn hot_tier_overwrite_replaces_body_and_freshness() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = CacheZone::open(
        "one".to_string(),
        64 * 1024,
        root.clone(),
        Some(1024 * 1024),
        None,
        vec![1],
    );
    let old_body: &[u8] = b"old-hot-body";
    zone.store("same", &cached_payload_with(200, u64::MAX, old_body))
        .await;
    let found = zone.lookup("same", true).await.expect("old hot hit");
    assert_eq!(found_bytes(&found), old_body);
    assert!(found.fresh);
    let before = zone.stats();
    assert_eq!(before.hot_entries, 1);

    let new_body: &[u8] = b"new-hot-body-with-another-length";
    zone.store("same", &cached_payload_with(200, 0, new_body))
        .await;
    let after = zone.stats();
    assert_eq!(after.hot_entries, 1);
    assert_eq!(after.hot_bytes, new_body.len() as u64);
    assert_eq!(after.hot_replaced, 1);
    assert_eq!(after.hot_inserted, before.hot_inserted + 1);
    let found = zone.lookup("same", true).await.expect("new hot hit");
    assert_eq!(found_bytes(&found), new_body);
    assert!(!found.fresh, "новый TTL должен заменить старый");
    assert_eq!(zone.stats().hot_hits, before.hot_hits + 1);

    let disk_zone = CacheZone::open(
        "one".to_string(),
        64 * 1024,
        root,
        Some(1024 * 1024),
        None,
        vec![1],
    );
    let from_disk = disk_zone
        .lookup("same", true)
        .await
        .expect("new body on disk");
    assert_eq!(found_bytes(&from_disk), new_body);
    assert!(!from_disk.fresh);
    assert_eq!(disk_zone.stats().disk_hits, 1);
    assert_eq!(disk_zone.stats().hot_inserted, 1);
}

#[tokio::test]
async fn hot_tier_head_returns_empty_body_with_status_and_length() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = CacheZone::open(
        "one".to_string(),
        1024 * 1024,
        root,
        Some(4 * 1024 * 1024),
        None,
        vec![1],
    );
    let body = large_body(128 * 1024, 15);
    zone.store("head", &cached_payload(&body)).await;
    let before = zone.stats();
    assert_eq!(before.hot_entries, 1);
    assert_eq!(before.hot_bytes, body.len() as u64);

    let found = zone.lookup("head", false).await.expect("hot head hit");
    assert_eq!(found.body_len, body.len() as u64);
    match &found.body {
        FoundBody::Bytes(bytes) => assert!(bytes.is_empty()),
        FoundBody::File(_) => panic!("HEAD не должен открывать поток"),
    }
    let response = response_from_cache(found, &Method::HEAD);
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_LENGTH)
            .unwrap()
            .to_str()
            .unwrap(),
        body.len().to_string()
    );
    let got = response.into_body().collect().await.unwrap().to_bytes();
    assert!(got.is_empty());
    let after = zone.stats();
    assert_eq!(after.hot_hits, before.hot_hits + 1);
    assert_eq!(after.disk_hits, 0);
    assert_eq!(after.hot_bytes, before.hot_bytes);
    assert_eq!(after.hot_entries, 1);
}

fn assert_hot_accounting(zone: &CacheZone, budget: u64) {
    let state = lock(&zone.state);
    let sum = state.hot.values().map(|entry| entry.body_len).sum::<u64>();
    assert_eq!(state.hot_bytes, sum, "hot_bytes не равен сумме body_len");
    assert!(
        state.hot_bytes <= budget,
        "hot_bytes {} больше бюджета {budget}",
        state.hot_bytes
    );
}

#[tokio::test]
async fn hot_tier_boundaries_and_header_overhead_count_only_payload() {
    let dir = tempfile::tempdir().unwrap();
    let budget = 4 * 1024 * 1024;
    let zone = CacheZone::open(
        "one".to_string(),
        budget,
        dir.path().join("cache"),
        Some(16 * 1024 * 1024),
        None,
        vec![1],
    );
    let cases = [
        ("b64", 64 * 1024usize, 1u8),
        ("b64p1", 64 * 1024 + 1, 2),
        ("b1m", 1024 * 1024, 3),
        ("b1mp1", 1024 * 1024 + 1, 4),
    ];
    let mut bodies = Vec::new();
    for (key, len, seed) in cases {
        let body = large_body(len, seed);
        zone.store(key, &cached_payload(&body)).await;
        bodies.push((key, body));
    }
    let expected_hot = (64 * 1024 + (64 * 1024 + 1) + 1024 * 1024) as u64;
    let stats = zone.stats();
    assert_eq!(stats.hot_entries, 3);
    assert_eq!(stats.hot_inserted, 3);
    assert_eq!(stats.hot_bytes, expected_hot);
    assert_hot_accounting(&zone, budget);

    for (key, body) in &bodies {
        let found = zone.lookup(key, true).await.expect("lookup boundary");
        if body.len() == 1024 * 1024 + 1 {
            assert_eq!(found.source, FoundSource::Disk, "{key}");
            let got = response_from_cache(found, &Method::GET)
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes();
            assert_eq!(got.as_ref(), body.as_slice(), "{key}");
        } else {
            assert_eq!(found.source, FoundSource::Hot, "{key}");
            assert!(matches!(found.body, FoundBody::Bytes(_)), "{key}");
            assert_eq!(found_bytes(&found), body.as_slice(), "{key}");
            assert_eq!(found.body_len, body.len() as u64, "{key}");
        }
    }
    let stats = zone.stats();
    assert_eq!(stats.hot_hits, 3);
    assert_eq!(stats.disk_hits, 1);
    assert_eq!(stats.hot_entries, 3);
    assert_eq!(stats.hot_bytes, expected_hot);

    let header_body = large_body(4096, 77);
    let padding = "h".repeat(32 * 1024);
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    headers.insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&header_body.len().to_string()).unwrap(),
    );
    headers.insert(
        header::HeaderName::from_static("x-padding"),
        HeaderValue::from_str(&padding).unwrap(),
    );
    let encoded = encode_entry(200, u64::MAX, &headers, &header_body).unwrap();
    assert!(encoded.len() >= header_body.len() + padding.len());
    zone.store("header-heavy", &encoded).await;
    let weighted = expected_hot + header_body.len() as u64;
    let stats = zone.stats();
    assert_eq!(stats.hot_entries, 4);
    assert_eq!(
        stats.hot_bytes, weighted,
        "HeaderMap и заголовки entry не входят в hot_bytes"
    );
    assert_hot_accounting(&zone, budget);
    let found = zone
        .lookup("header-heavy", true)
        .await
        .expect("hot entry с большим заголовком");
    assert_eq!(found.source, FoundSource::Hot);
    assert_eq!(
        found.headers.get("x-padding").unwrap().as_bytes().len(),
        padding.len()
    );
    assert_eq!(found_bytes(&found), header_body.as_slice());
    assert_eq!(zone.stats().hot_bytes, weighted);
}

#[tokio::test]
async fn hot_tier_one_mib_budget_evicts_lru_and_keeps_disk() {
    let dir = tempfile::tempdir().unwrap();
    let budget = 1024 * 1024;
    let zone = CacheZone::open(
        "one".to_string(),
        budget,
        dir.path().join("one"),
        Some(8 * 1024 * 1024),
        None,
        vec![1],
    );
    let a = large_body(budget as usize, 1);
    let b = large_body(budget as usize, 2);
    let c = large_body(budget as usize, 3);
    zone.store("a", &cached_payload(&a)).await;
    assert_eq!(zone.stats().hot_bytes, budget);
    zone.store("b", &cached_payload(&b)).await;
    let stats = zone.stats();
    assert_eq!(stats.hot_entries, 1);
    assert_eq!(stats.hot_bytes, budget);
    assert_eq!(stats.hot_inserted, 2);
    assert_eq!(stats.hot_evicted, 1);
    assert_hot_accounting(&zone, budget);

    let b_hit = zone.lookup("b", true).await.expect("b остался в hot");
    assert_eq!(b_hit.source, FoundSource::Hot);
    assert_eq!(found_bytes(&b_hit), b.as_slice());
    let a_disk = zone.lookup("a", true).await.expect("a есть на диске");
    assert_eq!(a_disk.source, FoundSource::Disk);
    assert_eq!(found_bytes(&a_disk), a.as_slice());
    let stats = zone.stats();
    assert_eq!(stats.disk_hits, 1);
    assert_eq!(stats.hot_entries, 1);
    assert_eq!(stats.hot_bytes, budget);
    assert_eq!(stats.hot_inserted, 3);
    assert_eq!(stats.hot_evicted, 2);
    assert_hot_accounting(&zone, budget);
    let a_hot = zone.lookup("a", true).await.expect("a прогрет из диска");
    assert_eq!(a_hot.source, FoundSource::Hot);
    assert_eq!(found_bytes(&a_hot), a.as_slice());
    assert_eq!(zone.stats().hot_hits, 2);

    // Два 1-МиБ entry помещаются в 2-МиБ бюджет; обращение защищает
    // запись от вытеснения, а третий entry вытесняет LRU-жертву.
    let lru_budget = 2 * budget;
    let lru = CacheZone::open(
        "lru".to_string(),
        lru_budget,
        dir.path().join("lru"),
        Some(8 * 1024 * 1024),
        None,
        vec![1],
    );
    lru.store("a", &cached_payload(&a)).await;
    lru.store("b", &cached_payload(&b)).await;
    let hit = lru.lookup("a", true).await.expect("a защищена обращением");
    assert_eq!(hit.source, FoundSource::Hot);
    lru.store("c", &cached_payload(&c)).await;
    let stats = lru.stats();
    assert_eq!(stats.hot_entries, 2);
    assert_eq!(stats.hot_bytes, lru_budget);
    assert_eq!(stats.hot_inserted, 3);
    assert_eq!(stats.hot_evicted, 1);
    assert_hot_accounting(&lru, lru_budget);
    let a_hit = lru.lookup("a", true).await.expect("a не вытеснена");
    assert_eq!(a_hit.source, FoundSource::Hot);
    assert_eq!(found_bytes(&a_hit), a.as_slice());
    let c_hit = lru.lookup("c", true).await.expect("c в hot");
    assert_eq!(c_hit.source, FoundSource::Hot);
    assert_eq!(found_bytes(&c_hit), c.as_slice());
    let b_disk = lru.lookup("b", true).await.expect("b вытеснена на диск");
    assert_eq!(b_disk.source, FoundSource::Disk);
    assert_eq!(found_bytes(&b_disk), b.as_slice());
    assert_eq!(lru.stats().hot_hits, 3);
    assert_eq!(lru.stats().disk_hits, 1);
    assert_hot_accounting(&lru, lru_budget);
}

#[tokio::test]
async fn hot_tier_inactive_expiry_then_disk_hit_or_removal() {
    let dir = tempfile::tempdir().unwrap();
    let zone = CacheZone::open(
        "one".to_string(),
        1024 * 1024,
        dir.path().join("cache"),
        Some(8 * 1024 * 1024),
        Some(Duration::from_millis(400)),
        vec![1],
    );
    let expired_body = large_body(4096, 5);
    let touched_body = large_body(4096, 6);
    zone.store("expired", &cached_payload(&expired_body)).await;
    zone.store("touched", &cached_payload(&touched_body)).await;
    assert_eq!(zone.stats().hot_entries, 2);
    assert_eq!(
        zone.stats().hot_bytes,
        (expired_body.len() + touched_body.len()) as u64
    );
    assert_hot_accounting(&zone, 1024 * 1024);

    tokio::time::sleep(Duration::from_millis(250)).await;
    let touched_path = zone.file_path(&cache_hash("touched")).unwrap();
    touch(&touched_path).await.unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    let expired_path = zone.file_path(&cache_hash("expired")).unwrap();

    assert!(
        zone.lookup("expired", true).await.is_none(),
        "истёкшая hot-запись и её диск не должны отдаваться"
    );
    let stats = zone.stats();
    assert_eq!(stats.hot_expired, 1);
    assert_eq!(stats.hot_entries, 1);
    assert_eq!(stats.hot_bytes, touched_body.len() as u64);
    assert_eq!(stats.disk_hits, 0);
    assert!(
        !expired_path.exists(),
        "истёкший disk entry должен быть удалён"
    );
    assert_hot_accounting(&zone, 1024 * 1024);

    let from_disk = zone
        .lookup("touched", true)
        .await
        .expect("после hot-expiry должен быть disk-hit");
    assert_eq!(from_disk.source, FoundSource::Disk);
    assert_eq!(found_bytes(&from_disk), touched_body.as_slice());
    let stats = zone.stats();
    assert_eq!(stats.hot_expired, 2);
    assert_eq!(stats.disk_hits, 1);
    assert_eq!(stats.hot_entries, 1);
    assert_eq!(stats.hot_bytes, touched_body.len() as u64);
    assert_hot_accounting(&zone, 1024 * 1024);

    tokio::fs::remove_file(&touched_path).await.unwrap();
    let hot_again = zone
        .lookup("touched", true)
        .await
        .expect("disk-hit снова прогрел hot");
    assert_eq!(hot_again.source, FoundSource::Hot);
    assert_eq!(found_bytes(&hot_again), touched_body.as_slice());
    let stats = zone.stats();
    assert_eq!(stats.hot_expired, 2);
    assert_eq!(stats.disk_hits, 1);
    assert_eq!(stats.hot_hits, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hot_tier_concurrent_budget_pressure_keeps_accounting() {
    let dir = tempfile::tempdir().unwrap();
    let budget = 256 * 1024u64;
    let zone = CacheZone::open(
        "one".to_string(),
        budget,
        dir.path().join("cache"),
        Some(4 * 1024 * 1024),
        None,
        vec![1, 1],
    );
    let body_len = 128 * 1024usize;
    let bodies: Vec<Vec<u8>> = (0..4)
        .map(|index| large_body(body_len, 40 + index as u8))
        .collect();
    assert_eq!(
        (bodies.iter().map(Vec::len).sum::<usize>()) as u64,
        2 * budget
    );
    for (index, body) in bodies.iter().enumerate() {
        zone.store(&format!("k{index}"), &cached_payload(body))
            .await;
    }
    assert_eq!(zone.stats().hot_bytes, budget);
    assert_hot_accounting(&zone, budget);

    let mut tasks = Vec::new();
    for reader in 0..4 {
        let zone = Arc::clone(&zone);
        let bodies = bodies.clone();
        tasks.push(tokio::spawn(async move {
            for round in 0..8 {
                for offset in 0..4 {
                    let index = (reader + round + offset) % 4;
                    let key = format!("k{index}");
                    // Во время rename/commit конкурентного store ключ может
                    // отсутствовать; если lookup вернул запись, она обязана
                    // быть целой и принадлежать своему ключу.
                    if let Some(found) = zone.lookup(&key, true).await {
                        assert_eq!(found_bytes(&found), bodies[index].as_slice(), "{key}");
                    }
                    assert_hot_accounting(&zone, 256 * 1024);
                }
            }
        }));
    }
    for writer in 0..2 {
        let zone = Arc::clone(&zone);
        let bodies = bodies.clone();
        tasks.push(tokio::spawn(async move {
            for _ in 0..6 {
                for index in (writer..4).step_by(2) {
                    let key = format!("k{index}");
                    zone.store(&key, &cached_payload(&bodies[index])).await;
                    assert_hot_accounting(&zone, 256 * 1024);
                }
            }
        }));
    }
    tokio::time::timeout(Duration::from_secs(10), async {
        for task in tasks {
            task.await.unwrap();
        }
    })
    .await
    .expect("hot-tier stress завис");

    for (index, body) in bodies.iter().enumerate() {
        let key = format!("k{index}");
        let found = zone.lookup(&key, true).await.expect("финальный lookup");
        assert_eq!(found_bytes(&found), body.as_slice(), "{key}");
    }
    let stats = zone.stats();
    assert_eq!(stats.hot_budget, budget);
    assert!(stats.hot_bytes <= budget);
    assert_eq!(stats.hot_bytes, 2 * body_len as u64);
    assert_eq!(stats.hot_entries, 2);
    assert_hot_accounting(&zone, budget);
    assert_eq!(lock(&zone.state).pending, 0);
}

#[tokio::test]
async fn streaming_store_large_miss_commits_complete_entry_without_hot() {
    let size = 2 * 1024 * 1024 + 123;
    let body: Vec<u8> = (0..size).map(|index| b'a' + (index % 26) as u8).collect();
    let mut response =
        format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n")
            .into_bytes();
    response.extend_from_slice(&body);
    let mock = Mock::run(move |mut socket, hits| {
        let response = response.clone();
        async move {
            if let Some((head, _)) = read_message(&mut socket).await {
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
                let _ = socket.write_all(&response).await;
            }
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let (running, zone) = boot_with_cache(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:2m max_size=4m;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
    for _ in 0..2 {
        let response = ask(running.addr, &get_close("/large")).await;
        let split = response.find("\r\n\r\n").expect("нет заголовков ответа");
        let head = &response[..split];
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert!(
            head.to_ascii_lowercase()
                .contains(&format!("content-length: {size}")),
            "{head}"
        );
        assert_eq!(response.len() - split - 4, size);
        assert_eq!(&response.as_bytes()[split + 4..], body.as_slice());
    }
    let hits = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .len();
    assert_eq!(hits, 1, "второй запрос должен был обслужить кэш");
    let stats = zone.stats();
    assert_eq!(stats.disk_hits, 1);
    assert_eq!(stats.hot_hits, 0);
    assert_eq!(stats.hot_entries, 0);
    assert_eq!(stats.hot_inserted, 0);
    assert_eq!(stats.hot_bytes, 0);
    let (path, total) = {
        let state = lock(&zone.state);
        assert_eq!(state.pending, 0);
        assert_eq!(state.entries.len(), 1);
        (state.entries.keys().next().unwrap().clone(), state.total)
    };
    let cache_dir = dir.path().join("cache");
    let files = files_under(&cache_dir);
    assert_eq!(files.len(), 1);
    assert_hash_files(&cache_dir);
    let meta = tokio::fs::metadata(&path).await.unwrap();
    assert_eq!(total, meta.len());
    assert!(total > size as u64);
    let file = tokio::fs::File::open(&path).await.unwrap();
    let file_len = file.metadata().await.unwrap().len();
    let mut reader = BufReader::new(file);
    let entry = read_entry_header(&mut reader).await.expect("entry header");
    assert_eq!(file_len - entry.body_offset, size as u64);
    assert_eq!(
        declared_content_length(&entry.headers),
        Some(Some(size as u64))
    );
    let mut cached = vec![0u8; size];
    reader.read_exact(&mut cached).await.unwrap();
    assert_eq!(cached, body);
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn streaming_store_client_abort_cleans_tmp_and_reservation() {
    let size = 2 * 1024 * 1024;
    let header = format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n")
        .into_bytes();
    let mock = Mock::run(move |mut socket, hits| {
        let header = header.clone();
        async move {
            if let Some((head, _)) = read_message(&mut socket).await {
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
                if socket.write_all(&header).await.is_err() {
                    return;
                }
                let chunk = vec![b'z'; 16 * 1024];
                let mut sent = 0;
                while sent < size {
                    let take = (size - sent).min(chunk.len());
                    if socket.write_all(&chunk[..take]).await.is_err() {
                        break;
                    }
                    sent += take;
                    sleep(Duration::from_millis(1)).await;
                }
            }
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let (running, zone) = boot_with_cache(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:2m max_size=4m;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(get_close("/abort").as_bytes())
        .await
        .unwrap();
    let mut head = Vec::new();
    let mut tmp = [0u8; 1024];
    timeout(Duration::from_secs(3), async {
        loop {
            if head.windows(4).any(|part| part == b"\r\n\r\n") {
                break;
            }
            let n = client.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            head.extend_from_slice(&tmp[..n]);
        }
    })
    .await
    .expect("заголовки ответа не пришли");
    assert!(
        String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&head)
    );
    let cache_dir = dir.path().join("cache");
    let started = timeout(Duration::from_secs(3), async {
        loop {
            let pending = lock(&zone.state).pending;
            let has_tmp = files_under(&cache_dir).iter().any(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.ends_with(".tmp"))
            });
            if pending > 0 || has_tmp {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(started.is_ok(), "потоковая запись не началась");
    drop(client);
    let cleaned = timeout(Duration::from_secs(5), async {
        loop {
            let clean = {
                let state = lock(&zone.state);
                state.pending == 0 && state.total == 0 && state.entries.is_empty()
            };
            if clean && files_under(&cache_dir).is_empty() {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        cleaned.is_ok(),
        "tmp/pending не очищены после обрыва клиента"
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn streaming_store_truncated_upstream_does_not_commit() {
    let size = 2 * 1024 * 1024;
    let partial = vec![b'q'; 128 * 1024];
    let header = format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n")
        .into_bytes();
    let mock = Mock::run(move |mut socket, hits| {
        let header = header.clone();
        let partial = partial.clone();
        async move {
            if let Some((head, _)) = read_message(&mut socket).await {
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
                let _ = socket.write_all(&header).await;
                let _ = socket.write_all(&partial).await;
            }
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let (running, zone) = boot_with_cache(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:2m max_size=4m;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
    let response = ask(running.addr, &get_close("/truncated")).await;
    assert!(
        response.contains("200"),
        "{}",
        &response[..response.len().min(200)]
    );
    let cache_dir = dir.path().join("cache");
    let cleaned = timeout(Duration::from_secs(5), async {
        loop {
            let clean = {
                let state = lock(&zone.state);
                state.pending == 0 && state.total == 0 && state.entries.is_empty()
            };
            if clean && files_under(&cache_dir).is_empty() {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(cleaned.is_ok(), "усечённый upstream оставил tmp или учёт");
    let hits = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .len();
    assert_eq!(hits, 1);
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn streaming_store_over_max_size_is_not_cached() {
    let size = 4096;
    let body: Vec<u8> = (0..size).map(|index| b'a' + (index % 26) as u8).collect();
    let mut response =
        format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n")
            .into_bytes();
    response.extend_from_slice(&body);
    let mock = Mock::run(move |mut socket, hits| {
        let response = response.clone();
        async move {
            if let Some((head, _)) = read_message(&mut socket).await {
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
                let _ = socket.write_all(&response).await;
            }
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let (running, zone) = boot_with_cache(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:1 max_size=3000;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
    for _ in 0..2 {
        let response = ask(running.addr, &get_close("/over")).await;
        let split = response.find("\r\n\r\n").expect("нет заголовков ответа");
        assert!(response[..split].starts_with("HTTP/1.1 200"));
        assert_eq!(&response.as_bytes()[split + 4..], body.as_slice());
    }
    let hits = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .len();
    assert_eq!(hits, 2, "ответ больше max_size не должен кэшироваться");
    assert_eq!(zone.stats().hot_entries, 0);
    {
        let state = lock(&zone.state);
        assert_eq!(state.pending, 0);
        assert_eq!(state.total, 0);
        assert!(state.entries.is_empty());
    }
    assert!(files_under(&dir.path().join("cache")).is_empty());
    running.stop().await;
    mock.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn streaming_store_concurrent_same_key_never_corrupts_entry() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = CacheZone::open(
        "one".to_string(),
        2 * 1024 * 1024,
        root.clone(),
        Some(16 * 1024 * 1024),
        None,
        vec![1],
    );
    let size = CACHE_HOT_MAX_ENTRY as usize + 4096;
    let variants: Vec<Bytes> = (0..4)
        .map(|seed| Bytes::from(large_body(size, seed)))
        .collect();
    let mut tasks = Vec::new();
    for _round in 0..2 {
        for body in &variants {
            let zone = Arc::clone(&zone);
            let body = body.clone();
            tasks.push(tokio::spawn(async move {
                stream_store_direct(&zone, "shared", body, 64 * 1024).await;
            }));
        }
    }
    for task in tasks {
        task.await.unwrap();
    }
    assert_eq!(zone.stats().hot_entries, 0);
    let bytes = disk_entry_body(&zone, "shared").await;
    assert_eq!(bytes.len(), size);
    assert!(
        variants.iter().any(|body| &body[..] == bytes.as_slice()),
        "частичная или смешанная запись"
    );
    {
        let state = lock(&zone.state);
        assert_eq!(state.pending, 0);
        assert_eq!(state.entries.len(), 1);
        assert_eq!(
            state.total,
            state.entries.values().map(|file| file.len).sum::<u64>()
        );
    }
    assert_hash_files(&root);
    let found = zone.lookup("shared", true).await.expect("streaming hit");
    assert!(matches!(found.body, FoundBody::File(_)));
    let got = response_from_cache(found, &Method::GET)
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert!(variants.iter().any(|body| body[..] == got[..]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn streaming_store_concurrent_different_keys_respect_max_size() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let max = 4 * 1024 * 1024;
    let zone = CacheZone::open(
        "one".to_string(),
        2 * 1024 * 1024,
        root.clone(),
        Some(max),
        None,
        vec![1, 1],
    );
    let size = CACHE_HOT_MAX_ENTRY as usize + 4096;
    let entries: Vec<(String, Bytes)> = (0..6u8)
        .map(|seed| {
            (
                format!("key-{seed}"),
                Bytes::from(large_body(size, 80 + seed)),
            )
        })
        .collect();
    let mut tasks = Vec::new();
    for (key, body) in &entries {
        let zone = Arc::clone(&zone);
        let key = key.clone();
        let body = body.clone();
        tasks.push(tokio::spawn(async move {
            stream_store_direct(&zone, &key, body, 64 * 1024).await;
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    let files = files_under(&root);
    assert_hash_files(&root);
    let on_disk: u64 = files
        .iter()
        .map(|path| std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0))
        .sum();
    assert!(on_disk <= max, "кэш вырос до {on_disk}");
    {
        let state = lock(&zone.state);
        assert_eq!(state.pending, 0);
        assert_eq!(state.entries.len(), files.len());
        assert_eq!(state.total, on_disk);
        assert!(state.total <= max);
    }
    assert_eq!(zone.stats().hot_entries, 0);
    for (key, body) in &entries {
        let path = zone.file_path(&cache_hash(key)).unwrap();
        if tokio::fs::metadata(&path).await.is_ok() {
            let got = disk_entry_body(&zone, key).await;
            assert_eq!(got.len(), size);
            assert_eq!(got.as_slice(), &body[..]);
        }
    }
}

#[tokio::test]
async fn streaming_chunked_large_miss_caches_with_rewritten_content_length() {
    let size = 2 * 1024 * 1024 + 123;
    let body: Vec<u8> = (0..size).map(|index| b'a' + (index % 26) as u8).collect();
    let response = chunked_response(&body, 16 * 1024);
    let mock = Mock::run(move |mut socket, hits| {
        let response = response.clone();
        async move {
            if let Some((head, _)) = read_message(&mut socket).await {
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
                let _ = socket.write_all(&response).await;
            }
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let (running, zone) = boot_with_cache(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:2m max_size=4m;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
    for pass in 0..2 {
        let response = ask(running.addr, &get_close("/chunked")).await;
        let split = response.find("\r\n\r\n").expect("нет заголовков ответа");
        let head = &response[..split];
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        if pass == 1 {
            assert!(
                head.to_ascii_lowercase()
                    .contains(&format!("content-length: {size}")),
                "{head}"
            );
        }
        assert_eq!(response.len() - split - 4, size);
        assert_eq!(&response.as_bytes()[split + 4..], body.as_slice());
    }
    let hits = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .len();
    assert_eq!(hits, 1, "второй запрос должен был обслужить кэш");
    let stats = zone.stats();
    assert_eq!(stats.disk_hits, 1);
    assert_eq!(stats.hot_hits, 0);
    assert_eq!(stats.hot_entries, 0);
    assert_eq!(stats.hot_inserted, 0);
    assert_eq!(stats.hot_bytes, 0);
    let (path, total) = {
        let state = lock(&zone.state);
        assert_eq!(state.pending, 0);
        assert_eq!(state.entries.len(), 1);
        (state.entries.keys().next().unwrap().clone(), state.total)
    };
    let cache_dir = dir.path().join("cache");
    let files = files_under(&cache_dir);
    assert_eq!(files.len(), 1);
    assert_hash_files(&cache_dir);
    let meta = tokio::fs::metadata(&path).await.unwrap();
    assert_eq!(total, meta.len());
    let file = tokio::fs::File::open(&path).await.unwrap();
    let file_len = file.metadata().await.unwrap().len();
    let mut reader = BufReader::new(file);
    let entry = read_entry_header(&mut reader).await.expect("entry header");
    assert_eq!(file_len - entry.body_offset, size as u64);
    assert_eq!(
        declared_content_length(&entry.headers),
        Some(Some(size as u64))
    );
    let mut cached = vec![0u8; size];
    reader.read_exact(&mut cached).await.unwrap();
    assert_eq!(cached, body);
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn streaming_chunked_small_is_cached_on_disk_then_warms_hot() {
    let size = 4096;
    let body: Vec<u8> = (0..size).map(|index| b'a' + (index % 26) as u8).collect();
    let response = chunked_response(&body, 512);
    let mock = Mock::run(move |mut socket, hits| {
        let response = response.clone();
        async move {
            if let Some((head, _)) = read_message(&mut socket).await {
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
                let _ = socket.write_all(&response).await;
            }
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let (running, zone) = boot_with_cache(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:1m max_size=1m;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
    for pass in 0..3 {
        let response = ask(running.addr, &get_close("/small-chunked")).await;
        let split = response.find("\r\n\r\n").expect("нет заголовков ответа");
        assert!(response[..split].starts_with("HTTP/1.1 200"));
        if pass > 0 {
            assert!(
                response[..split]
                    .to_ascii_lowercase()
                    .contains(&format!("content-length: {size}")),
                "{}",
                &response[..split]
            );
        }
        assert_eq!(&response.as_bytes()[split + 4..], body.as_slice());
    }
    let hits = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .len();
    assert_eq!(hits, 1);
    let stats = zone.stats();
    assert_eq!(stats.disk_hits, 1);
    assert_eq!(stats.hot_hits, 1);
    assert_eq!(stats.hot_inserted, 1);
    assert_eq!(stats.hot_entries, 1);
    assert_eq!(stats.hot_bytes, size as u64);
    assert_eq!(
        disk_entry_body_from_file(&dir.path().join("cache")).await,
        body
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn streaming_chunked_truncated_upstream_does_not_commit() {
    let partial = vec![b'q'; 128 * 1024];
    let mut response =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    response.extend_from_slice(format!("{:x}\r\n", partial.len()).as_bytes());
    response.extend_from_slice(&partial);
    response.extend_from_slice(b"\r\n");
    let mock = Mock::run(move |mut socket, hits| {
        let response = response.clone();
        async move {
            if let Some((head, _)) = read_message(&mut socket).await {
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
                let _ = socket.write_all(&response).await;
            }
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let (running, zone) = boot_with_cache(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:2m max_size=4m;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
    let _ = ask(running.addr, &get_close("/chunked-truncated")).await;
    let cache_dir = dir.path().join("cache");
    let cleaned = timeout(Duration::from_secs(5), async {
        loop {
            let clean = {
                let state = lock(&zone.state);
                state.pending == 0 && state.total == 0 && state.entries.is_empty()
            };
            if clean && files_under(&cache_dir).is_empty() {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        cleaned.is_ok(),
        "усечённый chunked upstream оставил tmp или учёт"
    );
    let hits = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .len();
    assert_eq!(hits, 1);
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn streaming_chunked_client_abort_cleans_tmp_and_reservation() {
    let header =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    let mock = Mock::run(move |mut socket, hits| {
        let header = header.clone();
        async move {
            if let Some((head, _)) = read_message(&mut socket).await {
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
                if socket.write_all(&header).await.is_err() {
                    return;
                }
                let chunk = vec![b'z'; 16 * 1024];
                let total = 2 * 1024 * 1024;
                let mut sent = 0;
                while sent < total {
                    let take = (total - sent).min(chunk.len());
                    let prefix = format!("{:x}\r\n", take);
                    if socket.write_all(prefix.as_bytes()).await.is_err()
                        || socket.write_all(&chunk[..take]).await.is_err()
                        || socket.write_all(b"\r\n").await.is_err()
                    {
                        break;
                    }
                    sent += take;
                    sleep(Duration::from_millis(1)).await;
                }
                let _ = socket.write_all(b"0\r\n\r\n").await;
            }
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let (running, zone) = boot_with_cache(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:2m max_size=4m;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(get_close("/chunked-abort").as_bytes())
        .await
        .unwrap();
    let mut head = Vec::new();
    let mut tmp = [0u8; 1024];
    timeout(Duration::from_secs(3), async {
        loop {
            if head.windows(4).any(|part| part == b"\r\n\r\n") {
                break;
            }
            let n = client.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            head.extend_from_slice(&tmp[..n]);
        }
    })
    .await
    .expect("заголовки ответа не пришли");
    assert!(
        String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&head)
    );
    let cache_dir = dir.path().join("cache");
    let started = timeout(Duration::from_secs(3), async {
        loop {
            let pending = lock(&zone.state).pending;
            let has_tmp = files_under(&cache_dir).iter().any(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.ends_with(".tmp"))
            });
            if pending > 0 || has_tmp {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(started.is_ok(), "потоковая chunked-запись не началась");
    drop(client);
    let cleaned = timeout(Duration::from_secs(5), async {
        loop {
            let clean = {
                let state = lock(&zone.state);
                state.pending == 0 && state.total == 0 && state.entries.is_empty()
            };
            if clean && files_under(&cache_dir).is_empty() {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        cleaned.is_ok(),
        "tmp/pending не очищены после обрыва chunked-клиента"
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn streaming_chunked_over_max_size_passes_through_without_cache() {
    let size = 64 * 1024;
    let body: Vec<u8> = (0..size).map(|index| b'a' + (index % 26) as u8).collect();
    let response = chunked_response(&body, 16 * 1024);
    let mock = Mock::run(move |mut socket, hits| {
        let response = response.clone();
        async move {
            if let Some((head, _)) = read_message(&mut socket).await {
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
                let _ = socket.write_all(&response).await;
            }
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let (running, zone) = boot_with_cache(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:2m max_size=3000;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
    let cache_dir = dir.path().join("cache");
    for _ in 0..2 {
        let response = ask(running.addr, &get_close("/chunked-over")).await;
        let split = response.find("\r\n\r\n").expect("нет заголовков ответа");
        assert!(response[..split].starts_with("HTTP/1.1 200"));
        assert_eq!(&response.as_bytes()[split + 4..], body.as_slice());
        let cleaned = timeout(Duration::from_secs(5), async {
            loop {
                let clean = {
                    let state = lock(&zone.state);
                    state.pending == 0 && state.total == 0 && state.entries.is_empty()
                };
                if clean && files_under(&cache_dir).is_empty() {
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(cleaned.is_ok(), "chunked > max_size оставил tmp или учёт");
    }
    let hits = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .len();
    assert_eq!(hits, 2, "chunked больше max_size не должен кэшироваться");
    assert_eq!(zone.stats().hot_entries, 0);
    running.stop().await;
    mock.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn streaming_chunked_concurrent_same_key_never_corrupts_entry() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = CacheZone::open(
        "one".to_string(),
        2 * 1024 * 1024,
        root.clone(),
        Some(16 * 1024 * 1024),
        None,
        vec![1],
    );
    let size = CACHE_HOT_MAX_ENTRY as usize + 4096;
    let variants: Vec<Bytes> = (0..4)
        .map(|seed| Bytes::from(large_body(size, seed)))
        .collect();
    let mut tasks = Vec::new();
    for _round in 0..2 {
        for body in &variants {
            let zone = Arc::clone(&zone);
            let body = body.clone();
            tasks.push(tokio::spawn(async move {
                stream_store_direct_unknown(&zone, "shared", body, 64 * 1024).await;
            }));
        }
    }
    for task in tasks {
        task.await.unwrap();
    }
    assert_eq!(zone.stats().hot_entries, 0);
    let bytes = disk_entry_body(&zone, "shared").await;
    assert_eq!(bytes.len(), size);
    assert!(
        variants.iter().any(|body| &body[..] == bytes.as_slice()),
        "частичная или смешанная chunked-запись"
    );
    {
        let state = lock(&zone.state);
        assert_eq!(state.pending, 0);
        assert_eq!(state.entries.len(), 1);
        assert_eq!(
            state.total,
            state.entries.values().map(|file| file.len).sum::<u64>()
        );
    }
    assert_hash_files(&root);
    let found = zone.lookup("shared", true).await.expect("streaming hit");
    assert!(matches!(found.body, FoundBody::File(_)));
    let got = response_from_cache(found, &Method::GET)
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert!(variants.iter().any(|body| body[..] == got[..]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn streaming_chunked_concurrent_different_keys_respect_max_size() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let max = 4 * 1024 * 1024;
    let zone = CacheZone::open(
        "one".to_string(),
        2 * 1024 * 1024,
        root.clone(),
        Some(max),
        None,
        vec![1, 1],
    );
    let size = CACHE_HOT_MAX_ENTRY as usize + 4096;
    let entries: Vec<(String, Bytes)> = (0..6u8)
        .map(|seed| {
            (
                format!("key-{seed}"),
                Bytes::from(large_body(size, 80 + seed)),
            )
        })
        .collect();
    let mut tasks = Vec::new();
    for (key, body) in &entries {
        let zone = Arc::clone(&zone);
        let key = key.clone();
        let body = body.clone();
        tasks.push(tokio::spawn(async move {
            stream_store_direct_unknown(&zone, &key, body, 64 * 1024).await;
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    let clean_files = timeout(Duration::from_secs(5), async {
        loop {
            let files = files_under(&root);
            let clean = files.iter().all(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| {
                        name.len() == 64 && name.bytes().all(|byte| byte.is_ascii_hexdigit())
                    })
            });
            if clean {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(clean_files.is_ok(), "tmp-файлы не удалены после гонки");
    let files = files_under(&root);
    assert_hash_files(&root);
    let on_disk: u64 = files
        .iter()
        .map(|path| std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0))
        .sum();
    assert!(on_disk <= max, "кэш вырос до {on_disk}");
    {
        let state = lock(&zone.state);
        assert_eq!(state.pending, 0);
        assert_eq!(state.entries.len(), files.len());
        assert_eq!(state.total, on_disk);
        assert!(state.total <= max);
    }
    assert_eq!(zone.stats().hot_entries, 0);
    for (key, body) in &entries {
        let path = zone.file_path(&cache_hash(key)).unwrap();
        if tokio::fs::metadata(&path).await.is_ok() {
            let got = disk_entry_body(&zone, key).await;
            assert_eq!(got.len(), size);
            assert_eq!(got.as_slice(), &body[..]);
        }
    }
}

#[tokio::test]
async fn proxy_phase_stats_record_success_and_reach_metrics_json() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        false,
    )
    .await;
    let (running, proxy, config) =
        Running::boot_watched(&conf("", &format!("proxy_pass http://{};", mock.addr))).await;
    assert_eq!(proxy.progress_stats(), ProxyProgressSnapshot::default());
    let clone = proxy.clone();
    assert_eq!(clone.stats_identity(), proxy.stats_identity());
    let before: serde_json::Value = serde_json::from_str(&crate::metrics::snapshot_json(
        &crate::extra::Live::new(),
        &config,
    ))
    .unwrap();

    for _ in 0..2 {
        let response = ask(
            running.addr,
            "GET /stats HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            response.contains("200") && response.contains("ok"),
            "{response}"
        );
    }
    let stats = proxy.progress_stats();
    assert_eq!(stats, clone.progress_stats(), "клон делит счётчики");
    assert_eq!(stats.requests_total, 2, "{stats:?}");
    assert_eq!(stats.attempts_total, 2, "{stats:?}");
    assert_eq!(stats.retries_total, 0, "{stats:?}");
    assert_eq!(stats.connect_failures, 0, "{stats:?}");
    assert_eq!(stats.connect_timeouts, 0, "{stats:?}");
    assert_eq!(stats.send_failures, 0, "{stats:?}");
    assert_eq!(stats.send_timeouts, 0, "{stats:?}");
    assert_eq!(stats.responses_total, 2, "{stats:?}");
    assert_eq!(stats.connect_count, 2, "{stats:?}");
    assert_eq!(stats.headers_count, 2, "{stats:?}");
    assert!(stats.connect_micros_total > 0, "{stats:?}");
    assert!(stats.headers_micros_total > 0, "{stats:?}");

    let live = crate::extra::Live::new();
    let text = crate::metrics::snapshot_json(&live, &config);
    assert!(!text.contains("127.0.0.1"), "{text}");
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    let proxies = value["proxy_upstreams"].as_array().unwrap();
    assert_eq!(proxies.len(), 1, "{value}");
    let fields = [
        ("requests_total", stats.requests_total),
        ("attempts_total", stats.attempts_total),
        ("retries_total", stats.retries_total),
        ("connect_failures", stats.connect_failures),
        ("connect_timeouts", stats.connect_timeouts),
        ("send_failures", stats.send_failures),
        ("send_timeouts", stats.send_timeouts),
        ("responses_total", stats.responses_total),
        ("connect_micros_total", stats.connect_micros_total),
        ("connect_count", stats.connect_count),
        ("headers_micros_total", stats.headers_micros_total),
        ("headers_count", stats.headers_count),
    ];
    assert_eq!(proxies[0].as_object().unwrap().len(), fields.len());
    for (field, expected) in fields {
        assert_eq!(
            proxies[0][field].as_u64(),
            Some(expected),
            "{field}: {value}"
        );
    }

    // Гистограммы фаз апстрима наполняются теми же реальными запросами.
    let histogram_count = |value: &serde_json::Value, name: &str| {
        value["histograms"][name]["count"].as_u64().unwrap()
    };
    for (name, minimum) in [
        ("proxy_connect_duration_ms", 2),
        ("proxy_headers_duration_ms", 2),
        ("proxy_body_duration_ms", 2),
    ] {
        assert!(
            histogram_count(&value, name) >= histogram_count(&before, name) + minimum,
            "{name}: before={before}, after={value}"
        );
    }
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_phase_stats_record_connect_failure_and_real_retry() {
    let live = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        false,
    )
    .await;
    let (running, proxy, _config) = Running::boot_watched(&conf(
        // Порт 0 на loopback даёт немедленную ошибку connect (не таймаут).
        &format!("upstream u {{ server 127.0.0.1:0; server {}; }}", live.addr),
        "proxy_pass http://u;",
    ))
    .await;
    let response = ask(
        running.addr,
        "GET /retry HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        response.contains("200") && response.contains("ok"),
        "{response}"
    );
    let stats = proxy.progress_stats();
    assert_eq!(stats.requests_total, 1, "{stats:?}");
    assert_eq!(stats.attempts_total, 2, "{stats:?}");
    assert_eq!(stats.retries_total, 1, "{stats:?}");
    assert_eq!(stats.connect_failures, 1, "{stats:?}");
    assert_eq!(stats.connect_timeouts, 0, "{stats:?}");
    assert_eq!(stats.send_failures, 0, "{stats:?}");
    assert_eq!(stats.send_timeouts, 0, "{stats:?}");
    assert_eq!(stats.responses_total, 1, "{stats:?}");
    assert_eq!(stats.connect_count, 2, "{stats:?}");
    assert_eq!(stats.headers_count, 1, "{stats:?}");
    running.stop().await;
    live.stop().await;
}

#[tokio::test]
async fn proxy_phase_stats_record_send_timeout_before_headers() {
    let mock = Mock::run(|mut socket, _hits| async move {
        let mut tmp = [0u8; 1024];
        let _ = socket.read(&mut tmp).await;
        sleep(Duration::from_secs(30)).await;
    })
    .await;
    let (running, proxy, _config) = Running::boot_watched(&conf_timeouts(
        "2s",
        "1s",
        "2s",
        &format!("proxy_pass http://{};", mock.addr),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET /stall HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.contains("504"), "{response}");
    let stats = proxy.progress_stats();
    assert_eq!(stats.requests_total, 1, "{stats:?}");
    assert_eq!(stats.attempts_total, 1, "{stats:?}");
    assert_eq!(stats.retries_total, 0, "{stats:?}");
    assert_eq!(stats.connect_failures, 0, "{stats:?}");
    assert_eq!(stats.connect_timeouts, 0, "{stats:?}");
    assert_eq!(stats.connect_count, 1, "{stats:?}");
    assert_eq!(stats.send_timeouts, 1, "{stats:?}");
    assert_eq!(stats.send_failures, 0, "{stats:?}");
    assert_eq!(stats.responses_total, 0, "{stats:?}");
    assert_eq!(stats.headers_count, 0, "{stats:?}");
    assert_eq!(stats.headers_micros_total, 0, "{stats:?}");
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_phase_stats_record_connect_timeout() {
    // Заполняем backlog и не принимаем соединения: следующий TCP connect
    // к этому адресу висит до proxy_connect_timeout. Ёмкость backlog'а
    // платформозависима (Linux при listen(1) обычно принимает на один
    // установленный connect больше, чем Windows), поэтому заполняем его
    // адаптивно до первого connect, который не завершился за 250 мс.
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(1).unwrap();
    let addr = listener.local_addr().unwrap();
    let mut fillers = Vec::new();
    let mut saturated = false;
    for _ in 0..32 {
        match tokio::time::timeout(Duration::from_millis(250), TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => fillers.push(stream),
            Ok(Err(error)) => panic!("заполнение backlog: {error}"),
            Err(_) => {
                saturated = true;
                break;
            }
        }
    }
    assert!(saturated, "backlog не заполнился за 32 соединения");
    let (running, proxy, _config) = Running::boot_watched(&conf_timeouts(
        "1s",
        "2s",
        "2s",
        &format!("proxy_pass http://{addr};"),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET /timeout HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.contains("504"), "{response}");
    let stats = proxy.progress_stats();
    assert_eq!(stats.requests_total, 1, "{stats:?}");
    assert_eq!(stats.attempts_total, 1, "{stats:?}");
    assert_eq!(stats.retries_total, 0, "{stats:?}");
    assert_eq!(stats.connect_timeouts, 1, "{stats:?}");
    assert_eq!(stats.connect_failures, 0, "{stats:?}");
    assert_eq!(stats.connect_count, 1, "{stats:?}");
    assert_eq!(stats.send_timeouts, 0, "{stats:?}");
    assert_eq!(stats.send_failures, 0, "{stats:?}");
    assert_eq!(stats.responses_total, 0, "{stats:?}");
    assert_eq!(stats.headers_count, 0, "{stats:?}");
    running.stop().await;
    drop(listener);
    drop(fillers);
}

fn trace_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn trace_spans(capture: &trace::Capture) -> Vec<trace::SpanData> {
    lock(capture)
        .iter()
        .flat_map(|batch| batch.spans.iter().cloned())
        .collect()
}

fn trace_str<'a>(span: &'a trace::SpanData, key: &str) -> Option<&'a str> {
    span.attributes.iter().find_map(|attribute| {
        (attribute.key == key).then_some(match &attribute.value {
            trace::AttributeValue::Str(value) => value.as_str(),
            _ => "",
        })
    })
}

fn trace_int(span: &trace::SpanData, key: &str) -> Option<i64> {
    span.attributes.iter().find_map(|attribute| {
        (attribute.key == key).then_some(match &attribute.value {
            trace::AttributeValue::Int(value) => *value,
            _ => i64::MIN,
        })
    })
}

fn trace_bool(span: &trace::SpanData, key: &str) -> Option<bool> {
    span.attributes.iter().find_map(|attribute| {
        (attribute.key == key).then_some(match &attribute.value {
            trace::AttributeValue::Bool(value) => *value,
            _ => false,
        })
    })
}

fn direct_proxy(text: &str) -> (Proxy, LocationKind) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = crate::config::load(&path).unwrap();
    let location = &config.sites[0].locations[0];
    (
        location.proxy.clone().expect("proxy location"),
        location.kind.clone(),
    )
}

fn direct_ctx(cache_key: Option<&str>) -> Ctx {
    Ctx {
        peer: "127.0.0.1:40000".parse().unwrap(),
        max_body: 1024 * 1024,
        max_header: 64 * 1024,
        cache_key: cache_key.map(str::to_string),
        mirror_hop: false,
        slice: 0,
        cache_bypass: false,
        cache_no_cache: false,
        https: false,
        server_name: String::new(),
        server_addr: String::new(),
        server_port: 80,
        request_id: String::new(),
        cache_refresh: false,
    }
}

fn direct_headers(traceparent: Option<&str>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::HOST, HeaderValue::from_static("test.invalid"));
    if let Some(value) = traceparent {
        headers.insert(
            HeaderName::from_static("traceparent"),
            HeaderValue::from_str(value).unwrap(),
        );
    }
    headers
}

#[tokio::test]
async fn trace_cache_lookup_sources_and_sizes() {
    let dir = tempfile::tempdir().unwrap();
    let cache_root = dir.path().join("cache");
    let (mut proxy, _kind) = direct_proxy(&conf(
        &format!(
            "proxy_cache_path {} keys_zone=tracezone:8k;",
            cache_root.display()
        ),
        "proxy_cache tracezone;\nproxy_cache_valid 200 1m;\nproxy_pass http://127.0.0.1:1;",
    ));
    let zone = CacheZone::open(
        "trace-zone".to_string(),
        8 * 1024,
        cache_root,
        Some(1024 * 1024),
        None,
        vec![2, 2],
    );
    proxy.cache = Some(Arc::clone(&zone));

    zone.store("disk", &cached_payload(b"diskbody")).await;
    let disk_path = zone.file_path(&cache_hash("disk")).unwrap();
    {
        let mut state = lock(&zone.state);
        state.remove_hot(&disk_path);
    }
    zone.store("hot", &cached_payload(b"hotbody")).await;
    zone.store("stale", &cached_payload_with(200, 0, b"stalebody"))
        .await;
    let large = large_body(100 * 1024, 9);
    zone.store("large", &cached_payload(&large)).await;

    let (root, capture) = trace::build_test_root("http.request", 101, None, true, 1_000, 64);
    trace::in_context(root.context(), async {
        assert!(lookup_cache(
            &proxy,
            &direct_ctx(Some("secret-cache-key")),
            &Method::GET,
            true
        )
        .await
        .is_none());
        assert!(
            lookup_cache(&proxy, &direct_ctx(Some("missing")), &Method::GET, false)
                .await
                .is_none()
        );
        let disk = lookup_cache(&proxy, &direct_ctx(Some("disk")), &Method::GET, false)
            .await
            .expect("cold disk hit");
        assert_eq!(disk.source, FoundSource::Disk);
        assert_eq!(found_bytes(&disk), b"diskbody");
        let hot = lookup_cache(&proxy, &direct_ctx(Some("hot")), &Method::GET, false)
            .await
            .expect("hot hit");
        assert_eq!(hot.source, FoundSource::Hot);
        let head = lookup_cache(&proxy, &direct_ctx(Some("hot")), &Method::HEAD, false)
            .await
            .expect("HEAD hot hit");
        assert!(found_bytes(&head).is_empty());
        assert_eq!(head.body_len, 7);
        let stale = lookup_cache(&proxy, &direct_ctx(Some("stale")), &Method::GET, false)
            .await
            .expect("stale hit");
        assert!(!stale.fresh);
        let large_found = lookup_cache(&proxy, &direct_ctx(Some("large")), &Method::GET, false)
            .await
            .expect("large disk hit");
        assert!(matches!(large_found.body, FoundBody::File(_)));
    })
    .await;
    root.finish();

    let spans = trace_spans(&capture);
    let lookups: Vec<_> = spans
        .iter()
        .filter(|span| span.name == "cache.lookup")
        .collect();
    let outcomes: Vec<_> = lookups.iter().map(|span| span.outcome).collect();
    assert_eq!(
        outcomes,
        vec!["bypass", "miss", "hit_disk", "hit_hot", "hit_hot", "stale", "hit_disk"]
    );
    let lengths = [
        None,
        None,
        Some(8),
        Some(7),
        Some(7),
        Some(9),
        Some(large.len() as i64),
    ];
    for (span, expected_len) in lookups.iter().zip(lengths) {
        assert_eq!(trace_str(span, "cache_zone"), Some("trace-zone"));
        assert_eq!(trace_int(span, "body_len"), expected_len);
        assert_eq!(span.kind, trace::SpanKind::Internal);
    }
    assert_eq!(trace_bool(lookups[0], "body_len"), None);
    assert!(!format!("{lookups:?}").contains("secret-cache-key"));
}

#[tokio::test]
async fn trace_cache_store_buffered_late_and_across_roots() {
    let dir = tempfile::tempdir().unwrap();
    let cache_root = dir.path().join("cache");
    let mock = Mock::serve(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", false).await;
    let (proxy, kind) = direct_proxy(&conf(
        &format!(
            "proxy_cache_path {} keys_zone=tracezone:8k;",
            cache_root.display()
        ),
        &format!(
            "proxy_cache tracezone;\nproxy_cache_valid 200 1m;\nproxy_pass http://{};",
            mock.addr
        ),
    ));

    let (root, capture) = trace::build_test_root("http.request", 201, None, true, 1_000, 64);
    let root_context = root.context();
    let response = trace::in_context(
        root_context.clone(),
        forward_empty(
            Method::GET,
            "/first?token=SECRET_QUERY_CANARY",
            direct_headers(None),
            &kind,
            &proxy,
            direct_ctx(Some("secret-store-key")),
            "/first",
        ),
    )
    .await;
    root.finish();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"hello");

    let spans = trace_spans(&capture);
    let stores: Vec<_> = spans
        .iter()
        .filter(|span| span.name == "cache.store")
        .collect();
    assert_eq!(stores.len(), 1, "{spans:?}");
    let store = stores[0];
    assert_eq!(store.trace_id, root_context.trace_id);
    assert_eq!(store.parent_span_id, Some(root_context.span_id));
    assert_eq!(store.outcome, "complete");
    assert_eq!(trace_bool(store, "streamed"), Some(false));
    assert_eq!(trace_int(store, "body_len"), Some(5));
    assert_eq!(trace_str(store, "cache_zone"), Some("tracezone"));
    let rendered = format!("{spans:?}");
    for secret in ["SECRET_QUERY_CANARY", "secret-store-key"] {
        assert!(!rendered.contains(secret), "{secret}: {rendered}");
    }
    let attempts: Vec<_> = spans
        .iter()
        .filter(|span| span.name == "upstream.proxy.attempt")
        .collect();
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].outcome, "complete");

    let (root2, capture2) = trace::build_test_root("http.request", 202, None, true, 1_000, 64);
    let root2_context = root2.context();
    let response2 = trace::in_context(
        root2_context.clone(),
        forward_empty(
            Method::GET,
            "/second",
            direct_headers(None),
            &kind,
            &proxy,
            direct_ctx(Some("second-store-key")),
            "/second",
        ),
    )
    .await;
    root2.finish();
    let body2 = response2.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body2[..], b"hello");
    let spans2 = trace_spans(&capture2);
    let store2 = spans2
        .iter()
        .find(|span| span.name == "cache.store")
        .expect("second cache.store");
    assert_eq!(store2.outcome, "complete");
    assert_eq!(store2.trace_id, root2_context.trace_id);
    assert_eq!(store2.parent_span_id, Some(root2_context.span_id));
    assert_ne!(store2.trace_id, store.trace_id);
    mock.stop().await;
}

#[tokio::test]
async fn trace_cache_stream_store_completes_and_reports_streamed() {
    let dir = tempfile::tempdir().unwrap();
    let cache_root = dir.path().join("cache");
    let body = large_body(12_000, 7);
    let mut wire = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    wire.extend_from_slice(&body);
    let wire: &'static [u8] = Box::leak(wire.into_boxed_slice());
    let mock = Mock::serve(wire, false).await;
    let (proxy, kind) = direct_proxy(&conf(
        &format!(
            "proxy_cache_path {} keys_zone=tracezone:8k;",
            cache_root.display()
        ),
        &format!(
            "proxy_cache tracezone;\nproxy_cache_valid 200 1m;\nproxy_pass http://{};",
            mock.addr
        ),
    ));
    let (root, capture) = trace::build_test_root("http.request", 203, None, true, 1_000, 64);
    let root_context = root.context();
    let response = trace::in_context(
        root_context.clone(),
        forward_empty(
            Method::GET,
            "/stream",
            direct_headers(None),
            &kind,
            &proxy,
            direct_ctx(Some("stream-key")),
            "/stream",
        ),
    )
    .await;
    let got = response.into_body().collect().await.unwrap().to_bytes();
    root.finish();
    assert_eq!(got.as_ref(), body.as_slice());
    let spans = trace_spans(&capture);
    let store = spans
        .iter()
        .find(|span| span.name == "cache.store")
        .expect("stream cache.store");
    assert_eq!(store.trace_id, root_context.trace_id);
    assert_eq!(store.parent_span_id, Some(root_context.span_id));
    assert_eq!(store.outcome, "complete");
    assert_eq!(trace_bool(store, "streamed"), Some(true));
    assert_eq!(trace_int(store, "body_len"), Some(body.len() as i64));
    mock.stop().await;
}

#[tokio::test]
async fn trace_cache_store_io_error_and_early_abort() {
    let dir = tempfile::tempdir().unwrap();
    let blocked = dir.path().join("blocked");
    std::fs::write(&blocked, b"not a directory").unwrap();
    let mock = Mock::serve(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", false).await;
    let placeholder_cache = dir.path().join("placeholder-cache");
    let (mut proxy, kind) = direct_proxy(&conf(
        &format!(
            "proxy_cache_path {} keys_zone=tracezone:8k;",
            placeholder_cache.display()
        ),
        &format!(
            "proxy_cache tracezone;\nproxy_cache_valid 200 1m;\nproxy_pass http://{};",
            mock.addr
        ),
    ));
    let bad_zone = CacheZone::open(
        "tracezone".to_string(),
        8 * 1024,
        blocked,
        Some(1024 * 1024),
        None,
        vec![2, 2],
    );
    proxy.cache = Some(Arc::clone(&bad_zone));
    let (root, capture) = trace::build_test_root("http.request", 204, None, true, 1_000, 64);
    let response = trace::in_context(
        root.context(),
        forward_empty(
            Method::GET,
            "/error",
            direct_headers(None),
            &kind,
            &proxy,
            direct_ctx(Some("error-key")),
            "/error",
        ),
    )
    .await;
    let _ = response.into_body().collect().await;
    root.finish();
    let spans = trace_spans(&capture);
    let store = spans
        .iter()
        .find(|span| span.name == "cache.store")
        .expect("error cache.store");
    assert_eq!(store.outcome, "error");
    assert_eq!(trace_str(store, "error.kind"), Some("io"));
    assert_eq!(trace_bool(store, "streamed"), Some(false));
    assert_eq!(trace_int(store, "body_len"), Some(5));

    let cache_root = dir.path().join("abort-cache");
    let (proxy_abort, kind_abort) = direct_proxy(&conf(
        &format!(
            "proxy_cache_path {} keys_zone=tracezone:8k;",
            cache_root.display()
        ),
        &format!(
            "proxy_cache tracezone;\nproxy_cache_valid 200 1m;\nproxy_pass http://{};",
            mock.addr
        ),
    ));
    let (root_abort, capture_abort) =
        trace::build_test_root("http.request", 205, None, true, 1_000, 64);
    let response = trace::in_context(
        root_abort.context(),
        forward_empty(
            Method::GET,
            "/abort",
            direct_headers(None),
            &kind_abort,
            &proxy_abort,
            direct_ctx(Some("abort-key")),
            "/abort",
        ),
    )
    .await;
    root_abort.finish();
    drop(response);
    let spans = trace_spans(&capture_abort);
    let store = spans
        .iter()
        .find(|span| span.name == "cache.store")
        .expect("aborted cache.store");
    assert_eq!(store.outcome, "aborted");
    assert_eq!(trace_bool(store, "streamed"), Some(false));
    assert_eq!(trace_int(store, "body_len"), Some(0));
    let attempt = spans
        .iter()
        .find(|span| span.name == "upstream.proxy.attempt")
        .expect("aborted attempt");
    assert_eq!(attempt.outcome, "aborted");
    let body = spans
        .iter()
        .find(|span| span.name == "upstream.response_body")
        .expect("aborted response_body");
    assert_eq!(body.outcome, "aborted");
    mock.stop().await;
}

#[tokio::test]
async fn trace_upstream_attempt_reuse_hierarchy_and_propagation() {
    let mock = Mock::serve(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", true).await;
    let (proxy, kind) = direct_proxy(&conf(
        &format!("upstream u {{ server {}; keepalive 2; }}", mock.addr),
        "proxy_http_version 1.1;\nproxy_pass http://u;",
    ));
    let old_traceparent = "00-11111111111111111111111111111111-2222222222222222-01";
    let (root, capture) = trace::build_test_root("http.request", 301, None, true, 1_000, 64);
    let root_context = root.context();
    trace::in_context(root_context.clone(), async {
        for path in ["/one", "/two"] {
            let response = forward_empty(
                Method::GET,
                path,
                direct_headers(Some(old_traceparent)),
                &kind,
                &proxy,
                direct_ctx(None),
                path,
            )
            .await;
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(&body[..], b"ok");
        }
    })
    .await;
    root.finish();

    let spans = trace_spans(&capture);
    let mut attempts: Vec<_> = spans
        .iter()
        .filter(|span| span.name == "upstream.proxy.attempt")
        .collect();
    attempts.sort_by_key(|span| span.start_unix_nanos);
    assert_eq!(attempts.len(), 2, "{spans:?}");
    let peer = mock.addr.to_string();
    for (index, attempt) in attempts.iter().enumerate() {
        assert_eq!(attempt.kind, trace::SpanKind::Client);
        assert_eq!(attempt.parent_span_id, Some(root_context.span_id));
        assert_eq!(attempt.trace_id, root_context.trace_id);
        assert_eq!(attempt.outcome, "complete");
        assert_eq!(trace_int(attempt, "attempt"), Some(1));
        assert_eq!(trace_str(attempt, "upstream.peer"), Some(peer.as_str()));
        assert_eq!(trace_bool(attempt, "reused_connection"), Some(index == 1));
        let children: Vec<_> = spans
            .iter()
            .filter(|span| span.parent_span_id == Some(attempt.span_id))
            .collect();
        assert!(children
            .iter()
            .any(|span| span.name == "upstream.send_headers"));
        assert!(children
            .iter()
            .any(|span| span.name == "upstream.response_headers"));
        assert!(children
            .iter()
            .any(|span| span.name == "upstream.response_body"));
        let release = children
            .iter()
            .find(|span| span.name == "upstream.release_connection")
            .expect("release_connection");
        assert_eq!(release.outcome, "reused");
        assert_eq!(
            children
                .iter()
                .filter(|span| span.name == "upstream.connect")
                .count(),
            if index == 0 { 1 } else { 0 }
        );
    }

    let (first, second) = {
        let hits = lock(&mock.hits);
        (hits[0].to_ascii_lowercase(), hits[1].to_ascii_lowercase())
    };
    let expected_first = format!(
        "traceparent: 00-{}-{}-{:02x}",
        trace_hex(&attempts[0].trace_id),
        trace_hex(&attempts[0].span_id),
        attempts[0].trace_flags
    );
    let expected_second = format!(
        "traceparent: 00-{}-{}-{:02x}",
        trace_hex(&attempts[1].trace_id),
        trace_hex(&attempts[1].span_id),
        attempts[1].trace_flags
    );
    assert_eq!(first.matches("traceparent:").count(), 1, "{first}");
    assert!(first.contains(&expected_first), "{first}");
    assert!(!first.contains(old_traceparent), "{first}");
    assert_eq!(second.matches("traceparent:").count(), 1, "{second}");
    assert!(second.contains(&expected_second), "{second}");
    mock.stop().await;
}

#[tokio::test]
async fn trace_upstream_propagates_tracestate_and_baggage() {
    let mock = Mock::serve(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", true).await;
    let (proxy, kind) = direct_proxy(&conf(
        &format!("upstream u {{ server {}; keepalive 2; }}", mock.addr),
        "proxy_http_version 1.1;\nproxy_pass http://u;",
    ));
    let state =
        trace::RemoteState::new(Some("rojo=1, congo=2"), Some("userId=alice%20smith;prop=1"));
    let (root, _capture) =
        trace::build_test_root_remote("http.request", 301, None, state, true, 1_000, 64);
    let root_ctx = root.context();
    trace::in_context(root_ctx, async {
        let mut headers = direct_headers(None);
        headers.insert(
            hyper::header::HeaderName::from_static("traceparent"),
            hyper::header::HeaderValue::from_static(
                "00-11111111111111111111111111111111-2222222222222222-01",
            ),
        );
        headers.insert(
            hyper::header::HeaderName::from_static("tracestate"),
            hyper::header::HeaderValue::from_static("vendor=old"),
        );
        headers.insert(
            hyper::header::HeaderName::from_static("baggage"),
            hyper::header::HeaderValue::from_static("user=old%20value"),
        );
        let response = forward_empty(
            Method::GET,
            "/state",
            headers,
            &kind,
            &proxy,
            direct_ctx(None),
            "/state",
        )
        .await;
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"ok");
    })
    .await;
    root.finish();
    let head = {
        let hits = lock(&mock.hits);
        hits[0].to_ascii_lowercase()
    };
    assert_eq!(head.matches("traceparent:").count(), 1, "{head}");
    assert!(!head.contains("11111111111111111111111111111111"), "{head}");
    assert_eq!(head.matches("tracestate:").count(), 1, "{head}");
    assert!(head.contains("tracestate: rojo=1,congo=2"), "{head}");
    assert!(!head.contains("vendor=old"), "{head}");
    assert_eq!(head.matches("baggage:").count(), 1, "{head}");
    assert!(
        head.contains("baggage: userid=alice%20smith;prop=1"),
        "{head}"
    );
    assert!(!head.contains("user=old%20value"), "{head}");

    // Без входящего состояния пользовательские tracestate/baggage не
    // перезаписываются: при None ничего не инжектируем.
    let (root, _capture) = trace::build_test_root("http.request", 302, None, true, 1_000, 64);
    let root_ctx = root.context();
    trace::in_context(root_ctx, async {
        let mut headers = direct_headers(None);
        headers.insert(
            hyper::header::HeaderName::from_static("tracestate"),
            hyper::header::HeaderValue::from_static("vendor=custom"),
        );
        headers.insert(
            hyper::header::HeaderName::from_static("baggage"),
            hyper::header::HeaderValue::from_static("user=custom"),
        );
        let response = forward_empty(
            Method::GET,
            "/nostate",
            headers,
            &kind,
            &proxy,
            direct_ctx(None),
            "/nostate",
        )
        .await;
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"ok");
    })
    .await;
    root.finish();
    let head = {
        let hits = lock(&mock.hits);
        hits[1].to_ascii_lowercase()
    };
    assert_eq!(head.matches("tracestate:").count(), 1, "{head}");
    assert!(head.contains("tracestate: vendor=custom"), "{head}");
    assert_eq!(head.matches("baggage:").count(), 1, "{head}");
    assert!(head.contains("baggage: user=custom"), "{head}");
    mock.stop().await;
}

#[tokio::test]
async fn trace_disabled_does_not_inject_traceparent() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        false,
    )
    .await;
    let (proxy, kind) = direct_proxy(&conf("", &format!("proxy_pass http://{};", mock.addr)));
    let old = "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01";
    let mut headers = direct_headers(Some(old));
    headers.insert(
        hyper::header::HeaderName::from_static("tracestate"),
        hyper::header::HeaderValue::from_static("vendor=old"),
    );
    headers.insert(
        hyper::header::HeaderName::from_static("baggage"),
        hyper::header::HeaderValue::from_static("user=old%20value"),
    );
    let response = forward_empty(
        Method::GET,
        "/disabled",
        headers,
        &kind,
        &proxy,
        direct_ctx(None),
        "/disabled",
    )
    .await;
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"ok");
    let head = {
        let hits = lock(&mock.hits);
        hits[0].to_ascii_lowercase()
    };
    assert_eq!(head.matches("traceparent:").count(), 1, "{head}");
    assert!(head.contains(&format!("traceparent: {old}")), "{head}");
    assert_eq!(head.matches("tracestate:").count(), 1, "{head}");
    assert!(head.contains("tracestate: vendor=old"), "{head}");
    assert_eq!(head.matches("baggage:").count(), 1, "{head}");
    assert!(head.contains("baggage: user=old%20value"), "{head}");
    mock.stop().await;
}

#[tokio::test]
async fn trace_upstream_body_timeout_reports_error_kind() {
    let mock = Mock::run(|mut socket, hits| async move {
        if let Some((head, _)) = read_message(&mut socket).await {
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
        }
        let _ = socket
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n0123456789",
            )
            .await;
        let mut tmp = [0u8; 1];
        let _ = timeout(Duration::from_secs(2), socket.read(&mut tmp)).await;
    })
    .await;
    let (mut proxy, kind) = direct_proxy(&conf_timeouts(
        "2s",
        "2s",
        "2s",
        &format!("proxy_pass http://{};", mock.addr),
    ));
    proxy.read_timeout = Duration::from_millis(100);
    let (root, capture) = trace::build_test_root("http.request", 302, None, true, 1_000, 64);
    let response = trace::in_context(
        root.context(),
        forward_empty(
            Method::GET,
            "/body-timeout",
            direct_headers(None),
            &kind,
            &proxy,
            direct_ctx(None),
            "/body-timeout",
        ),
    )
    .await;
    assert!(response.into_body().collect().await.is_err());
    root.finish();
    let spans = trace_spans(&capture);
    let attempt = spans
        .iter()
        .find(|span| span.name == "upstream.proxy.attempt")
        .expect("attempt");
    assert_eq!(attempt.outcome, "error");
    assert_eq!(trace_str(attempt, "error.kind"), Some("timeout"));
    let headers = spans
        .iter()
        .find(|span| span.name == "upstream.response_headers")
        .expect("response_headers");
    assert_eq!(headers.outcome, "complete");
    let body = spans
        .iter()
        .find(|span| span.name == "upstream.response_body")
        .expect("response_body");
    assert_eq!(body.outcome, "error");
    assert_eq!(trace_str(body, "error.kind"), Some("timeout"));
    let release = spans
        .iter()
        .find(|span| span.name == "upstream.release_connection")
        .expect("release_connection");
    assert_eq!(release.outcome, "error");
    assert_eq!(trace_str(release, "error.kind"), Some("timeout"));
    mock.stop().await;
}

#[tokio::test]
async fn trace_upstream_ttfb_timeout_reports_send_timeout() {
    let mock = Mock::run(|socket, _hits| async move {
        let _socket = socket;
        sleep(Duration::from_secs(2)).await;
    })
    .await;
    let (mut proxy, kind) = direct_proxy(&conf_timeouts(
        "2s",
        "2s",
        "2s",
        &format!("proxy_pass http://{};", mock.addr),
    ));
    proxy.read_timeout = Duration::from_millis(100);
    let (root, capture) = trace::build_test_root("http.request", 303, None, true, 1_000, 64);
    let response = trace::in_context(
        root.context(),
        forward_empty(
            Method::GET,
            "/ttfb-timeout",
            direct_headers(None),
            &kind,
            &proxy,
            direct_ctx(None),
            "/ttfb-timeout",
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
    root.finish();
    let spans = trace_spans(&capture);
    let attempt = spans
        .iter()
        .find(|span| span.name == "upstream.proxy.attempt")
        .expect("attempt");
    assert_eq!(attempt.outcome, "error");
    assert_eq!(trace_str(attempt, "error.kind"), Some("send_timeout"));
    let headers = spans
        .iter()
        .find(|span| span.name == "upstream.response_headers")
        .expect("response_headers");
    assert_eq!(headers.outcome, "error");
    assert_eq!(trace_str(headers, "error.kind"), Some("send_timeout"));
    assert!(!spans
        .iter()
        .any(|span| span.name == "upstream.response_body"));
    let release = spans
        .iter()
        .find(|span| span.name == "upstream.release_connection")
        .expect("release_connection");
    assert_eq!(release.outcome, "error");
    mock.stop().await;
}

// ---------- P0-06: HTTPS к обычному HTTP/1.1 upstream ----------

struct Pki {
    params: rcgen::CertificateParams,
    key: rcgen::KeyPair,
}

impl Pki {
    fn new() -> Self {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let key = rcgen::KeyPair::generate().unwrap();
        Self { params, key }
    }

    fn pem(&self) -> String {
        self.params.self_signed(&self.key).unwrap().pem()
    }

    /// `client == false` — serverAuth сертификат, `true` — ClientAuth.
    fn issue(&self, names: &[&str], client: bool) -> (String, String) {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(
            names
                .iter()
                .map(|name| name.to_string())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![if client {
            rcgen::ExtendedKeyUsagePurpose::ClientAuth
        } else {
            rcgen::ExtendedKeyUsagePurpose::ServerAuth
        }];
        let issuer = rcgen::Issuer::from_params(&self.params, &self.key);
        let cert = params.signed_by(&key, &issuer).unwrap();
        (cert.pem(), key.serialize_pem())
    }
}

fn conf_path(path: &std::path::Path) -> String {
    path.display().to_string().replace('\\', "/")
}

fn tls_server_config(
    cert_pem: &str,
    key_pem: &str,
    client_ca: Option<&str>,
    alpn: &[&str],
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Arc<rustls::ServerConfig> {
    use rustls::pki_types::pem::PemObject;
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls::pki_types::CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap();
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
    let provider = crate::tls::ring_provider();
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(versions)
        .unwrap();
    let builder = match client_ca {
        Some(pem) => {
            let mut roots = rustls::RootCertStore::empty();
            for cert in rustls::pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()) {
                roots.add(cert.unwrap()).unwrap();
            }
            let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                provider,
            )
            .build()
            .unwrap();
            builder.with_client_cert_verifier(verifier)
        }
        None => builder.with_no_client_auth(),
    };
    let mut config = builder.with_single_cert(certs, key).unwrap();
    config.alpn_protocols = alpn.iter().map(|item| item.as_bytes().to_vec()).collect();
    Arc::new(config)
}

#[derive(Clone, Debug)]
struct TlsSeen {
    sni: Option<String>,
    alpn: Option<String>,
    handshake: String,
    heads: Vec<String>,
}

struct TlsMock {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<TlsSeen>>>,
    accepts: Arc<AtomicU32>,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl TlsMock {
    async fn start(config: Arc<rustls::ServerConfig>, keep: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(config);
        let seen: Arc<Mutex<Vec<TlsSeen>>> = Arc::new(Mutex::new(Vec::new()));
        let accepts = Arc::new(AtomicU32::new(0));
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let seen_loop = Arc::clone(&seen);
        let opened = Arc::clone(&accepts);
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = stop.cancelled() => break,
                    result = listener.accept() => result,
                };
                let Ok((socket, _)) = accepted else { break };
                opened.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                let seen = Arc::clone(&seen_loop);
                tokio::spawn(async move {
                    let Ok(Ok(tls)) =
                        timeout(Duration::from_secs(5), acceptor.accept(socket)).await
                    else {
                        return;
                    };
                    let (sni, alpn, handshake) = {
                        let connection = tls.get_ref().1;
                        (
                            connection.server_name().map(str::to_string),
                            connection
                                .alpn_protocol()
                                .map(|item| String::from_utf8_lossy(item).into_owned()),
                            format!("{:?}", connection.handshake_kind()),
                        )
                    };
                    let idx = {
                        let mut list = seen.lock().unwrap_or_else(|err| err.into_inner());
                        list.push(TlsSeen {
                            sni,
                            alpn,
                            handshake,
                            heads: Vec::new(),
                        });
                        list.len() - 1
                    };
                    let mut stream = tls;
                    loop {
                        let Some((head, _body)) = read_tls_message(&mut stream).await else {
                            break;
                        };
                        {
                            let mut list = seen.lock().unwrap_or_else(|err| err.into_inner());
                            list[idx].heads.push(head);
                        }
                        let response: &[u8] = if keep {
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                        } else {
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                        };
                        if stream.write_all(response).await.is_err() {
                            break;
                        }
                        if !keep {
                            break;
                        }
                    }
                });
            }
        });
        Self {
            addr,
            seen,
            accepts,
            shutdown,
            task,
        }
    }

    fn seen(&self) -> Vec<TlsSeen> {
        self.seen
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    async fn stop(self) {
        self.shutdown.cancel();
        let _ = self.task.await;
    }
}

async fn read_tls_message<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> Option<(String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let end = loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|part| part == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
    };
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let mut body = buf[end + 4..].to_vec();
    let need = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("content-length") {
                value.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    while body.len() < need {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(need);
    Some((head, body))
}

#[tokio::test]
async fn https_upstream_with_trusted_ca_and_verify_on_is_200() {
    use rustls::version::{TLS12, TLS13};
    let pki = Pki::new();
    let (cert, key) = pki.issue(&["localhost", "127.0.0.1"], false);
    let config = tls_server_config(&cert, &key, None, &["h2", "http/1.1"], &[&TLS12, &TLS13]);
    let mock = TlsMock::start(config, false).await;
    let dir = tempfile::tempdir().unwrap();
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, pki.pem()).unwrap();
    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_ssl_trusted_certificate \"{}\";\nproxy_pass https://127.0.0.1:{};",
            conf_path(&ca_path),
            mock.addr.port()
        ),
    ))
    .await;
    let body = ask(
        running.addr,
        "GET /secure HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(body.contains("200") && body.ends_with("ok"), "{body}");
    let body = ask(
        running.addr,
        "POST /submit HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    )
    .await;
    assert!(body.contains("200") && body.ends_with("ok"), "{body}");
    let seen = mock.seen();
    assert_eq!(seen.len(), 2, "{seen:?}");
    for (index, item) in seen.iter().enumerate() {
        assert_eq!(
            item.alpn.as_deref(),
            Some("http/1.1"),
            "ALPN must be http/1.1 only: {seen:?}"
        );
        assert_eq!(item.sni, None, "SNI is off by default");
        assert_eq!(
            item.handshake,
            if index == 0 {
                "Some(Full)"
            } else {
                "Some(Resumed)"
            },
            "TLS session resumption is on by default"
        );
    }
    assert!(seen[0].heads[0].starts_with("GET /secure"), "{seen:?}");
    let second = seen[1].heads[0].to_ascii_lowercase();
    assert!(second.starts_with("post /submit"), "{second}");
    assert!(second.contains("content-length: 5"), "{second}");
    assert!(
        second.contains(&format!("host: 127.0.0.1:{}", mock.addr.port())),
        "{second}"
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn https_upstream_without_trusted_ca_is_502() {
    use rustls::version::{TLS12, TLS13};
    let pki = Pki::new();
    let (cert, key) = pki.issue(&["localhost", "127.0.0.1"], false);
    let config = tls_server_config(&cert, &key, None, &["http/1.1"], &[&TLS12, &TLS13]);
    let mock = TlsMock::start(config, false).await;
    let running = Running::boot(&conf(
        "",
        &format!("proxy_pass https://127.0.0.1:{};", mock.addr.port()),
    ))
    .await;
    let body = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(body.contains("502"), "{body}");
    let seen = mock.seen();
    assert!(
        seen.iter().all(|item| item.heads.is_empty()),
        "untrusted upstream must not receive HTTP: {seen:?}"
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn https_upstream_verify_off_is_200_and_warns() {
    use rustls::version::{TLS12, TLS13};
    let pki = Pki::new();
    let (cert, key) = pki.issue(&["localhost"], false);
    let config = tls_server_config(&cert, &key, None, &["http/1.1"], &[&TLS12, &TLS13]);
    let mock = TlsMock::start(config, false).await;
    let (running, _proxy, loaded) = Running::boot_watched(&conf(
        "",
        &format!(
            "proxy_ssl_verify off;\nproxy_pass https://127.0.0.1:{};",
            mock.addr.port()
        ),
    ))
    .await;
    let body = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(body.contains("200") && body.ends_with("ok"), "{body}");
    assert!(
        loaded
            .warnings
            .iter()
            .any(|warning| warning.contains("proxy_ssl_verify off")),
        "{:?}",
        loaded.warnings
    );
    let seen = mock.seen();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].sni, None);
    assert_eq!(seen[0].alpn.as_deref(), Some("http/1.1"));
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn https_upstream_sni_name_and_host_are_independent() {
    use rustls::version::{TLS12, TLS13};
    let pki = Pki::new();
    // Сертификат только для localhost: подключение по 127.0.0.1 проверяет
    // именно proxy_ssl_name, а не адрес и не Host.
    let (cert, key) = pki.issue(&["localhost"], false);
    let config = tls_server_config(&cert, &key, None, &["http/1.1"], &[&TLS12, &TLS13]);
    let mock = TlsMock::start(config, false).await;
    let dir = tempfile::tempdir().unwrap();
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, pki.pem()).unwrap();
    let base = format!(
            "proxy_ssl_trusted_certificate \"{}\";\nproxy_ssl_name localhost;\nproxy_pass https://127.0.0.1:{};",
            conf_path(&ca_path),
            mock.addr.port()
        );

    let running = Running::boot(&conf(
        "",
        &format!("proxy_ssl_server_name on;\nproxy_set_header Host example.test;\n{base}"),
    ))
    .await;
    let body = ask(
        running.addr,
        "GET /sni-on HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(body.contains("200"), "SNI on: {body}");
    running.stop().await;

    let running = Running::boot(&conf("", &format!("proxy_ssl_server_name off;\n{base}"))).await;
    let body = ask(
        running.addr,
        "GET /sni-off HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(body.contains("200"), "SNI off still verifies name: {body}");
    running.stop().await;

    for flag in ["on", "off"] {
        let running = Running::boot(&conf(
                "",
                &format!(
                    "proxy_ssl_server_name {flag};\nproxy_ssl_trusted_certificate \"{}\";\nproxy_ssl_name wrong.test;\nproxy_pass https://127.0.0.1:{};",
                    conf_path(&ca_path),
                    mock.addr.port()
                ),
            ))
            .await;
        let body = ask(
            running.addr,
            "GET /mismatch HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(body.contains("502"), "name mismatch, SNI {flag}: {body}");
        running.stop().await;
    }

    let seen = mock.seen();
    let successful: Vec<_> = seen
        .iter()
        .filter(|item| !item.heads.is_empty())
        .cloned()
        .collect();
    assert_eq!(successful.len(), 2, "{seen:?}");
    assert_eq!(successful[0].sni.as_deref(), Some("localhost"));
    let first_head = successful[0].heads[0].to_ascii_lowercase();
    assert!(first_head.contains("host: example.test"), "{first_head}");
    assert!(!first_head.contains("host: localhost"), "{first_head}");
    assert_eq!(successful[1].sni, None, "SNI off sends no server_name");
    let second_head = successful[1].heads[0].to_ascii_lowercase();
    assert!(
        second_head.contains(&format!("host: 127.0.0.1:{}", mock.addr.port())),
        "{second_head}"
    );
    mock.stop().await;
}

#[tokio::test]
async fn https_upstream_group_default_tls_name_is_group_name() {
    use rustls::version::{TLS12, TLS13};
    let pki = Pki::new();
    let (cert, key) = pki.issue(&["backend"], false);
    let config = tls_server_config(&cert, &key, None, &["http/1.1"], &[&TLS12, &TLS13]);
    let mock = TlsMock::start(config, false).await;
    let dir = tempfile::tempdir().unwrap();
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, pki.pem()).unwrap();
    let running = Running::boot(&conf(
            &format!("upstream backend {{ server 127.0.0.1:{}; }}", mock.addr.port()),
            &format!(
                "proxy_ssl_server_name on;\nproxy_ssl_trusted_certificate \"{}\";\nproxy_pass https://backend;",
                conf_path(&ca_path)
            ),
        ))
        .await;
    let body = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(body.contains("200"), "{body}");
    let seen = mock.seen();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].sni.as_deref(), Some("backend"));
    let head = seen[0].heads[0].to_ascii_lowercase();
    assert!(head.contains("host: backend"), "{head}");
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn https_upstream_mtls_requires_and_presents_client_certificate() {
    use rustls::version::{TLS12, TLS13};
    let pki = Pki::new();
    let (server_cert, server_key) = pki.issue(&["127.0.0.1"], false);
    let (client_cert, client_key) = pki.issue(&["client.test"], true);
    let ca_pem = pki.pem();
    let config = tls_server_config(
        &server_cert,
        &server_key,
        Some(&ca_pem),
        &["http/1.1"],
        &[&TLS12, &TLS13],
    );
    let mock = TlsMock::start(config, false).await;
    let dir = tempfile::tempdir().unwrap();
    let ca_path = dir.path().join("ca.pem");
    let cert_path = dir.path().join("client.pem");
    let key_path = dir.path().join("client.key");
    std::fs::write(&ca_path, ca_pem).unwrap();
    std::fs::write(&cert_path, client_cert).unwrap();
    std::fs::write(&key_path, client_key).unwrap();

    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_ssl_trusted_certificate \"{}\";\nproxy_pass https://127.0.0.1:{};",
            conf_path(&ca_path),
            mock.addr.port()
        ),
    ))
    .await;
    let body = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(body.contains("502"), "mTLS without client cert: {body}");
    running.stop().await;

    let running = Running::boot(&conf(
            "",
            &format!(
                "proxy_ssl_trusted_certificate \"{}\";\nproxy_ssl_certificate \"{}\";\nproxy_ssl_certificate_key \"{}\";\nproxy_pass https://127.0.0.1:{};",
                conf_path(&ca_path),
                conf_path(&cert_path),
                conf_path(&key_path),
                mock.addr.port()
            ),
        ))
        .await;
    let body = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        body.contains("200") && body.ends_with("ok"),
        "mTLS with pair: {body}"
    );
    running.stop().await;

    let bad = dir.path().join("bad.conf");
    let load = |text: &str| -> String {
        let path = dir.path().join("bad.conf");
        std::fs::write(&path, text).unwrap();
        crate::config::load(&path).unwrap_err().to_string()
    };
    let _ = bad;
    let only_cert = load(&format!(
            "events {{}} http {{ server {{ listen 127.0.0.1:9; location / {{ proxy_pass https://127.0.0.1:1; proxy_ssl_certificate \"{}\"; }} }} }}",
            conf_path(&cert_path)
        ));
    assert!(
        only_cert.contains("proxy_ssl_certificate_key"),
        "{only_cert}"
    );
    let only_key = load(&format!(
            "events {{}} http {{ server {{ listen 127.0.0.1:9; location / {{ proxy_pass https://127.0.0.1:1; proxy_ssl_certificate_key \"{}\"; }} }} }}",
            conf_path(&key_path)
        ));
    assert!(only_key.contains("proxy_ssl_certificate_key"), "{only_key}");
    let stranger_key = dir.path().join("stranger.key");
    std::fs::write(
        &stranger_key,
        rcgen::KeyPair::generate().unwrap().serialize_pem(),
    )
    .unwrap();
    let mismatch = load(&format!(
            "events {{}} http {{ server {{ listen 127.0.0.1:9; location / {{ proxy_pass https://127.0.0.1:1; proxy_ssl_certificate \"{}\"; proxy_ssl_certificate_key \"{}\"; }} }} }}",
            conf_path(&cert_path),
            conf_path(&stranger_key)
        ));
    assert!(mismatch.contains("proxy_ssl_certificate"), "{mismatch}");
    let bogus_key = dir.path().join("bogus.key");
    std::fs::write(&bogus_key, "not a private key").unwrap();
    let bogus = load(&format!(
            "events {{}} http {{ server {{ listen 127.0.0.1:9; location / {{ proxy_pass https://127.0.0.1:1; proxy_ssl_certificate \"{}\"; proxy_ssl_certificate_key \"{}\"; }} }} }}",
            conf_path(&cert_path),
            conf_path(&bogus_key)
        ));
    assert!(bogus.contains("proxy_ssl_certificate_key"), "{bogus}");
    mock.stop().await;
}

#[tokio::test]
async fn https_upstream_protocols_and_alpn_policy_are_enforced() {
    use rustls::version::{TLS12, TLS13};
    let pki = Pki::new();
    let (cert, key) = pki.issue(&["127.0.0.1"], false);
    let dir = tempfile::tempdir().unwrap();
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, pki.pem()).unwrap();
    let trusted = format!("proxy_ssl_trusted_certificate \"{}\";", conf_path(&ca_path));

    let only12 = TlsMock::start(
        tls_server_config(&cert, &key, None, &["http/1.1"], &[&TLS12]),
        false,
    )
    .await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_ssl_protocols TLSv1.3;\n{trusted}\nproxy_pass https://127.0.0.1:{};",
            only12.addr.port()
        ),
    ))
    .await;
    let body = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        body.contains("502"),
        "TLS1.3-only client vs TLS1.2 server: {body}"
    );
    running.stop().await;

    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_ssl_protocols TLSv1.2;\n{trusted}\nproxy_pass https://127.0.0.1:{};",
            only12.addr.port()
        ),
    ))
    .await;
    let body = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        body.contains("200"),
        "TLS1.2 allowed by proxy_ssl_protocols: {body}"
    );
    running.stop().await;
    only12.stop().await;

    // Сервер согласен только на h2 → клиент с ALPN http/1.1 не договаривается.
    let h2_only = TlsMock::start(
        tls_server_config(&cert, &key, None, &["h2"], &[&TLS12, &TLS13]),
        false,
    )
    .await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "{trusted}\nproxy_pass https://127.0.0.1:{};",
            h2_only.addr.port()
        ),
    ))
    .await;
    let body = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        body.contains("502"),
        "h2-only upstream must fail ALPN: {body}"
    );
    running.stop().await;
    h2_only.stop().await;
}

#[tokio::test]
async fn https_upstream_handshake_timeout_is_504() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stalled = listener.local_addr().unwrap();
    let hold = tokio::spawn(async move {
        if let Ok((socket, _)) = listener.accept().await {
            sleep(Duration::from_secs(10)).await;
            drop(socket);
        }
    });
    let running = Running::boot(&conf_timeouts(
        "1s",
        "2s",
        "2s",
        &format!("proxy_pass https://127.0.0.1:{};", stalled.port()),
    ))
    .await;
    let started = Instant::now();
    let body = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(body.contains("504"), "{body}");
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(900), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(4), "{elapsed:?}");
    running.stop().await;
    hold.abort();
}

#[tokio::test]
async fn https_keepalive_pool_reuses_one_profile_and_isolates_other_profile() {
    use rustls::version::{TLS12, TLS13};
    let pki = Pki::new();
    let (cert, key) = pki.issue(&["a.test", "b.test"], false);
    let config = tls_server_config(&cert, &key, None, &["http/1.1"], &[&TLS12, &TLS13]);
    let mock = TlsMock::start(config, true).await;
    let text = format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nupstream backend {{ server 127.0.0.1:{}; keepalive 2; }}\nserver {{\nlisten 127.0.0.1:0;\nlocation /a {{\nproxy_http_version 1.1;\nproxy_ssl_verify off;\nproxy_ssl_server_name on;\nproxy_ssl_name a.test;\nproxy_pass https://backend;\n}}\nlocation /b {{\nproxy_http_version 1.1;\nproxy_ssl_verify off;\nproxy_ssl_server_name on;\nproxy_ssl_name b.test;\nproxy_pass https://backend;\n}}\n}}\n}}\n",
            mock.addr.port()
        );
    let running = Running::boot(&text).await;
    for _ in 0..2 {
        let body = ask(
            running.addr,
            "GET /a HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(body.contains("200"), "{body}");
    }
    assert_eq!(
        mock.accepts.load(Ordering::SeqCst),
        1,
        "same TLS profile must reuse the HTTP/1.1 keepalive connection"
    );
    let seen = mock.seen();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].sni.as_deref(), Some("a.test"));
    assert_eq!(seen[0].heads.len(), 2, "{seen:?}");
    assert!(seen[0].heads.iter().all(|head| head.starts_with("GET /a")));

    let body = ask(
        running.addr,
        "GET /b HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(body.contains("200"), "{body}");
    assert_eq!(
        mock.accepts.load(Ordering::SeqCst),
        2,
        "different TLS profile must not reuse the pooled connection"
    );
    let seen = mock.seen();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert_eq!(seen[1].sni.as_deref(), Some("b.test"));
    assert_eq!(seen[1].heads.len(), 1, "{seen:?}");
    assert!(seen[1].heads[0].starts_with("GET /b"));
    for item in &seen {
        assert_eq!(item.alpn.as_deref(), Some("http/1.1"));
        let head = item.heads[0].to_ascii_lowercase();
        assert!(head.contains("host: backend"), "group name as Host: {head}");
    }
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn https_pool_key_separates_scheme_verify_name_and_mtls_profiles() {
    let pki = Pki::new();
    let (cert, key) = pki.issue(&["localhost"], false);
    let dir = tempfile::tempdir().unwrap();
    let ca_path = dir.path().join("ca.pem");
    let cert_path = dir.path().join("client.pem");
    let key_path = dir.path().join("client.key");
    std::fs::write(&ca_path, pki.pem()).unwrap();
    std::fs::write(&cert_path, cert).unwrap();
    std::fs::write(&key_path, key).unwrap();
    let ca = conf_path(&ca_path);
    let text = format!(
            "events {{}} http {{ upstream backend {{ server 127.0.0.1:8443; }} server {{ listen 127.0.0.1:9; \
             location /plain {{ proxy_pass http://backend; }} \
             location /on {{ proxy_pass https://backend; }} \
             location /off {{ proxy_ssl_verify off; proxy_pass https://backend; }} \
             location /name {{ proxy_ssl_name other.test; proxy_pass https://backend; }} \
             location /mtls {{ proxy_ssl_trusted_certificate \"{ca}\"; proxy_ssl_certificate \"{}\"; proxy_ssl_certificate_key \"{}\"; proxy_pass https://backend; }} \
             location /trusted {{ proxy_ssl_trusted_certificate \"{ca}\"; proxy_pass https://backend; }} \
            }} }}",
            conf_path(&cert_path),
            conf_path(&key_path)
        );
    let conf_path_file = dir.path().join("nginx.conf");
    std::fs::write(&conf_path_file, text).unwrap();
    let config = crate::config::load(&conf_path_file).unwrap();
    let addr: SocketAddr = "127.0.0.1:8443".parse().unwrap();
    let keys: Vec<_> = config.sites[0]
        .locations
        .iter()
        .map(|location| location.proxy.as_ref().unwrap().pool_key(addr))
        .collect();
    assert_eq!(keys.len(), 6);
    assert!(!keys[0].secure && keys[0].profile_id == 0);
    for (left, right, what) in [
        (0usize, 1usize, "plain http != https"),
        (1, 2, "verify on != verify off"),
        (1, 3, "different effective TLS name"),
        (1, 4, "no mTLS != mTLS profile"),
        (1, 5, "webpki roots != custom trusted CA"),
    ] {
        assert_ne!(keys[left], keys[right], "{what}");
    }
    assert!(keys[1].secure && keys[1].verify && !keys[1].mtls);
    assert_eq!(keys[1].server_name, "backend");
    assert!(!keys[2].verify);
    assert_eq!(keys[3].server_name, "other.test");
    assert!(keys[4].mtls && keys[4].verify);
    for left in 0..keys.len() {
        for right in left + 1..keys.len() {
            assert_ne!(keys[left], keys[right], "keys {left} and {right}");
        }
    }
}

#[tokio::test]
async fn https_upstream_session_reuse_off_disables_tls_resumption() {
    use rustls::version::{TLS12, TLS13};
    let pki = Pki::new();
    let (cert, key) = pki.issue(&["127.0.0.1"], false);
    let config = tls_server_config(&cert, &key, None, &["http/1.1"], &[&TLS12, &TLS13]);
    let mock = TlsMock::start(config, false).await;
    let dir = tempfile::tempdir().unwrap();
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, pki.pem()).unwrap();
    let running = Running::boot(&conf(
            "",
            &format!(
                "proxy_ssl_session_reuse off;\nproxy_ssl_trusted_certificate \"{}\";\nproxy_pass https://127.0.0.1:{};",
                conf_path(&ca_path),
                mock.addr.port()
            ),
        ))
        .await;
    for _ in 0..2 {
        let body = ask(
            running.addr,
            "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(body.contains("200"), "{body}");
    }
    let seen = mock.seen();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert_eq!(seen[0].handshake, "Some(Full)");
    assert_eq!(
        seen[1].handshake, "Some(Full)",
        "proxy_ssl_session_reuse off must disable TLS resumption: {seen:?}"
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn plain_http_host_and_proxy_host_use_logical_group_or_direct_name() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        false,
    )
    .await;
    let running = Running::boot(&conf(
        &format!("upstream backend {{ server {}; }}", mock.addr),
        "proxy_pass http://backend;",
    ))
    .await;
    let body = ask(
        running.addr,
        "GET /a HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(body.contains("200"), "{body}");
    let head = mock.hits.lock().unwrap_or_else(|err| err.into_inner())[0].to_ascii_lowercase();
    assert!(
        head.contains("host: backend"),
        "default Host is $proxy_host: {head}"
    );
    running.stop().await;
    mock.stop().await;

    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        false,
    )
    .await;
    let running = Running::boot(&conf(
        &format!("upstream backend {{ server {}; }}", mock.addr),
        "proxy_set_header Host $proxy_host;\nproxy_pass http://backend;",
    ))
    .await;
    let body = ask(
        running.addr,
        "GET /b HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(body.contains("200"), "{body}");
    let head = mock.hits.lock().unwrap_or_else(|err| err.into_inner())[0].to_ascii_lowercase();
    assert!(head.contains("host: backend"), "Host: $proxy_host: {head}");
    running.stop().await;
    mock.stop().await;

    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        false,
    )
    .await;
    let running = Running::boot(&conf(
        "",
        &format!("proxy_pass http://localhost:{};", mock.addr.port()),
    ))
    .await;
    let body = ask(
        running.addr,
        "GET /c HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(body.contains("200"), "{body}");
    let head = mock.hits.lock().unwrap_or_else(|err| err.into_inner())[0].to_ascii_lowercase();
    assert!(
        head.contains(&format!("host: localhost:{}", mock.addr.port())),
        "direct Host keeps logical name: {head}"
    );
    running.stop().await;
    mock.stop().await;
}

fn conf_at(location_path: &str, http_extra: &str, location: &str) -> String {
    format!(
        "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\n{http_extra}\nserver {{\nlisten 127.0.0.1:0;\nlocation {location_path} {{\n{location}\n}}\n}}\n}}\n"
    )
}

/// Локальный апстрим с ответом, который может ссылаться на собственный адрес
/// (порт известен только после bind).
async fn mock_with_response<F>(build: F) -> Mock
where
    F: Fn(SocketAddr) -> String + Send + Sync + 'static,
{
    Mock::run(move |mut socket, hits| {
        let response = build(socket.local_addr().unwrap());
        async move {
            if let Some((head, _)) = read_message(&mut socket).await {
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
            }
            let _ = socket.write_all(response.as_bytes()).await;
        }
    })
    .await
}

fn response_header_values(response: &str, name: &str) -> Vec<String> {
    let head = response.split("\r\n\r\n").next().unwrap_or(response);
    head.split("\r\n")
        .skip(1)
        .filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name)
                .then(|| value.trim().to_string())
        })
        .collect()
}

fn load_config_text(text: &str) -> Result<crate::config::Config, crate::config::ConfigError> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    crate::config::load(&path)
}

fn location_proxy<'a>(config: &'a crate::config::Config, path: &str) -> &'a Proxy {
    let location = config.sites[0]
        .locations
        .iter()
        .find(
            |location| matches!(&location.kind, LocationKind::Prefix { path: p, .. } if p == path),
        )
        .unwrap_or_else(|| panic!("нет location {path}"));
    location.proxy.as_ref().expect("proxy location")
}

#[tokio::test]
async fn proxy_redirect_default_location_and_refresh_rewritten() {
    let mock = mock_with_response(|addr| {
        format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{addr}/two/some/uri/\r\nRefresh: 5; url=http://{addr}/two/next?x=1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
    })
    .await;
    let running = Running::boot(&conf_at(
        "/one/",
        "",
        &format!("proxy_pass http://{}/two/;", mock.addr),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET /one/page HTTP/1.1\r\nHost: frontend\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 302"), "{response}");
    assert_eq!(
        response_header_values(&response, "location"),
        vec!["/one/some/uri/"],
        "{response}"
    );
    assert_eq!(
        response_header_values(&response, "refresh"),
        vec!["5; url=/one/next?x=1"],
        "{response}"
    );
    assert_eq!(
        response_header_values(&response, "content-length"),
        vec!["0"],
        "длина тела не меняется: {response}"
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_redirect_multiple_headers_relative_and_unmatched_untouched() {
    let mock = mock_with_response(|addr| {
        format!(
            "HTTP/1.1 200 OK\r\nLocation: http://{addr}/some/uri/\r\nLocation: /relative\r\nLocation: http://{addr}/other\r\nLocation: http://other.invalid/same\r\nX-Location: http://{addr}/not-a-redirect\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
    })
    .await;
    // proxy_pass без URI: default меняет только scheme+host+"/" на "/".
    let running = Running::boot(&conf("", &format!("proxy_pass http://{};", mock.addr))).await;
    let response = ask(
        running.addr,
        "GET /x HTTP/1.1\r\nHost: frontend\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        response_header_values(&response, "location"),
        vec![
            "/some/uri/",
            "/relative",
            "/other",
            "http://other.invalid/same"
        ],
        "{response}"
    );
    assert_eq!(
        response_header_values(&response, "x-location"),
        vec![format!("http://{}/not-a-redirect", mock.addr)],
        "{response}"
    );
    assert_eq!(
        response_header_values(&response, "content-length"),
        vec!["0"]
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_redirect_off_explicit_rules_variables_and_first_match() {
    for (rules, host, expected) in [
        (
            "proxy_redirect off;",
            "frontend",
            "http://upstream.invalid/a?b=1",
        ),
        (
            "proxy_redirect http://upstream.invalid/ http://first.invalid/;\nproxy_redirect http://upstream.invalid/ http://second.invalid/;",
            "frontend",
            "http://first.invalid/a?b=1",
        ),
        (
            "proxy_redirect http://upstream.invalid/ http://$host/;",
            "Example.Test",
            "http://example.test/a?b=1",
        ),
        (
            "proxy_redirect http://nomatch.invalid/ http://first.invalid/;",
            "frontend",
            "http://upstream.invalid/a?b=1",
        ),
    ] {
        let mock = Mock::serve(
            b"HTTP/1.1 302 Found\r\nLocation: http://upstream.invalid/a?b=1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            false,
        )
        .await;
        let running = Running::boot(&conf(
            "",
            &format!("{rules}\nproxy_pass http://{};", mock.addr),
        ))
        .await;
        let response = ask(
            running.addr,
            &format!("GET /x HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert_eq!(
            response_header_values(&response, "location"),
            vec![expected],
            "правила: {rules}; ответ: {response}"
        );
        running.stop().await;
        mock.stop().await;
    }
}

#[tokio::test]
async fn proxy_redirect_inheritance_override_and_off() {
    let mock = Mock::serve(
        b"HTTP/1.1 302 Found\r\nLocation: http://up.invalid/x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        false,
    )
    .await;
    let port = mock.addr.port();
    let text = format!(
        "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_redirect http://up.invalid/ http://server.invalid/;\nserver {{\nlisten 127.0.0.1:0;\nlocation /inherit/ {{ proxy_pass http://127.0.0.1:{port}; }}\nlocation /override/ {{\nproxy_redirect http://up.invalid/ http://location.invalid/;\nproxy_pass http://127.0.0.1:{port};\n}}\nlocation /off/ {{ proxy_redirect off; proxy_pass http://127.0.0.1:{port}; }}\n}}\n}}\n"
    );
    let running = Running::boot(&text).await;
    for (path, expected) in [
        ("/inherit/x", "http://server.invalid/x"),
        ("/override/x", "http://location.invalid/x"),
        ("/off/x", "http://up.invalid/x"),
    ] {
        let response = ask(
            running.addr,
            &format!("GET {path} HTTP/1.1\r\nHost: frontend\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert_eq!(
            response_header_values(&response, "location"),
            vec![expected],
            "{path}: {response}"
        );
    }
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_redirect_explicit_default_keyword_and_regex_forms() {
    let mock = mock_with_response(|addr| {
        format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{addr}/two/x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
    })
    .await;
    let running = Running::boot(&conf_at(
        "/one/",
        "",
        &format!(
            "proxy_pass http://{}/two/;\nproxy_redirect default;",
            mock.addr
        ),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET /one/x HTTP/1.1\r\nHost: frontend\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        response_header_values(&response, "location"),
        vec!["/one/x"],
        "{response}"
    );
    running.stop().await;
    mock.stop().await;

    for (rule, location, expected) in [
        (
            "proxy_redirect ~^http://up\\.invalid/ /regex/;",
            "http://up.invalid/abc",
            "/regex/",
        ),
        (
            "proxy_redirect ~*^HTTP://UP\\.INVALID/ /caseless/;",
            "http://up.invalid/abc",
            "/caseless/",
        ),
        (
            "proxy_redirect ~^http://up\\.invalid/ /regex/;",
            "http://UP.INVALID/abc",
            "http://UP.INVALID/abc",
        ),
    ] {
        let mock = mock_with_response(move |_| {
            format!(
                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
        })
        .await;
        let running = Running::boot(&conf(
            "",
            &format!("{rule}\nproxy_pass http://{};", mock.addr),
        ))
        .await;
        let response = ask(
            running.addr,
            "GET /x HTTP/1.1\r\nHost: frontend\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(
            response_header_values(&response, "location"),
            vec![expected],
            "правило {rule}: {response}"
        );
        running.stop().await;
        mock.stop().await;
    }
}

#[tokio::test]
async fn proxy_cookie_domain_and_path_preserve_attributes_and_quotes() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=abc; Domain=.upstream.test; Path=/two/page?x=1; Secure; HttpOnly; SameSite=Lax\r\nSet-Cookie: other=1; Path=/two/; Expires=Wed, 21 Oct 2015 07:28:00 GMT\r\nSet-Cookie: quoted=\"b;c\"; Path=/two/x; Domain=UPSTREAM.TEST; Secure\r\nSet-Cookie: untouched=1; Path=/other/; Domain=sub.upstream.test\r\nSet-Cookie: plain=1; Path=/two/\r\nSet-Cookie: unrelated=1; HttpOnly\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        false,
    )
    .await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_pass http://{};\nproxy_cookie_domain .upstream.test .example.test;\nproxy_cookie_path /two/ /one/;",
            mock.addr
        ),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: frontend\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        response_header_values(&response, "set-cookie"),
        vec![
            "sid=abc; Domain=.example.test; Path=/one/page?x=1; Secure; HttpOnly; SameSite=Lax",
            "other=1; Path=/one/; Expires=Wed, 21 Oct 2015 07:28:00 GMT",
            "quoted=\"b;c\"; Path=/one/x; Domain=example.test; Secure",
            "untouched=1; Path=/other/; Domain=sub.upstream.test",
            "plain=1; Path=/one/",
            "unrelated=1; HttpOnly",
        ],
        "{response}"
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_cookie_rules_inherit_override_off_and_first_match() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nSet-Cookie: a=1; Domain=.upstream.test; Path=/two/a/b; Secure\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        false,
    )
    .await;
    let port = mock.addr.port();
    let text = format!(
        "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cookie_domain .upstream.test .example.test;\nproxy_cookie_path /two/ /one/;\nserver {{\nlisten 127.0.0.1:0;\nlocation /inherit/ {{ proxy_pass http://127.0.0.1:{port}; }}\nlocation /override/ {{\nproxy_cookie_domain other.test third.test;\nproxy_cookie_path /two/a/ /first/;\nproxy_cookie_path /two/ /second/;\nproxy_pass http://127.0.0.1:{port};\n}}\nlocation /off/ {{\nproxy_cookie_domain off;\nproxy_cookie_path off;\nproxy_pass http://127.0.0.1:{port};\n}}\n}}\n}}\n"
    );
    let running = Running::boot(&text).await;
    for (path, expected) in [
        (
            "/inherit/x",
            "a=1; Domain=.example.test; Path=/one/a/b; Secure",
        ),
        (
            "/override/x",
            "a=1; Domain=.upstream.test; Path=/first/b; Secure",
        ),
        (
            "/off/x",
            "a=1; Domain=.upstream.test; Path=/two/a/b; Secure",
        ),
    ] {
        let response = ask(
            running.addr,
            &format!("GET {path} HTTP/1.1\r\nHost: frontend\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert_eq!(
            response_header_values(&response, "set-cookie"),
            vec![expected],
            "{path}: {response}"
        );
    }
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_cookie_domain_and_path_regex_replace_whole_value() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nSet-Cookie: a=1; Domain=.upstream.test; Path=/two/x/y\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        false,
    )
    .await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_pass http://{};\nproxy_cookie_domain ~\\.?UPSTREAM\\.TEST$ example.net;\nproxy_cookie_path ~*^/TWO/ /one/;",
            mock.addr
        ),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: frontend\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        response_header_values(&response, "set-cookie"),
        vec!["a=1; Domain=example.net; Path=/one/"],
        "{response}"
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_cookie_flags_add_replace_and_remove() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nSet-Cookie: session=1; Path=/\r\nSet-Cookie: session=2; Secure; HttpOnly; SameSite=Lax; Path=/app\r\nSet-Cookie: SID=3; Secure; HttpOnly; SameSite=Lax; Path=/\r\nSet-Cookie: other=4; Secure\r\nSet-Cookie: session=5; SameSite=None\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        false,
    )
    .await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_pass http://{};\nproxy_cookie_flags session secure httponly samesite=strict;\nproxy_cookie_flags ~^sid nosecure nohttponly nosamesite;",
            mock.addr
        ),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: frontend\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        response_header_values(&response, "set-cookie"),
        vec![
            "session=1; Path=/; Secure; HttpOnly; SameSite=Strict",
            "session=2; Secure; HttpOnly; SameSite=Strict; Path=/app",
            "SID=3; Path=/",
            "other=4; Secure",
            "session=5; SameSite=Strict; Secure; HttpOnly",
        ],
        "{response}"
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_rewrite_headers_work_for_http2_downstream() {
    let mock = mock_with_response(|addr| {
        format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{addr}/two/x\r\nSet-Cookie: sid=1; Path=/two/; Domain=up.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
    })
    .await;
    let text = format!(
        "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nserver {{\nlisten 127.0.0.1:0 http2;\nlocation /one/ {{\nproxy_pass http://{}/two/;\nproxy_cookie_path /two/ /one/;\nproxy_cookie_domain up.test example.test;\n}}\n}}\n}}\n",
        mock.addr
    );
    let running = Running::boot(&text).await;
    let tcp = tokio::net::TcpStream::connect(running.addr).await.unwrap();
    let (mut client, conn) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(conn);
    let request = hyper::Request::builder()
        .method(Method::GET)
        .uri("/one/x")
        .body(())
        .unwrap();
    let (response, _send) = client.send_request(request, true).unwrap();
    let response = tokio::time::timeout(Duration::from_secs(3), response)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        response
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap(),
        "/one/x"
    );
    let cookies: Vec<String> = response
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|value| value.to_str().unwrap().to_string())
        .collect();
    assert_eq!(cookies, vec!["sid=1; Path=/one/; Domain=example.test"]);
    drop(client);
    running.stop().await;
    mock.stop().await;
}

#[test]
fn proxy_rewrite_config_validation_and_inheritance() {
    // Неявный default от proxy_pass с URI и без URI.
    let base = "events { worker_connections 64; }\nhttp {\nupstream backend.test { server 127.0.0.1:9; }\n";
    let config = load_config_text(&format!(
        "{base}server {{ listen 127.0.0.1:0; location /one/ {{ proxy_pass http://backend.test/two/; }} }}\n}}"
    ))
    .unwrap();
    let proxy = location_proxy(&config, "/one/");
    assert_eq!(proxy.redirects.len(), 1);
    match &proxy.redirects[0] {
        RewriteRule::Text {
            pattern,
            replacement,
        } => {
            assert_eq!(pattern.as_static(), Some("http://backend.test/two/"));
            assert_eq!(replacement.as_static(), Some("/one/"));
        }
        other => panic!("ожидалось текстовое правило: {other:?}"),
    }
    let config = load_config_text(&format!(
        "{base}server {{ listen 127.0.0.1:0; location /one/ {{ proxy_pass http://backend.test; }} }}\n}}"
    ))
    .unwrap();
    let proxy = location_proxy(&config, "/one/");
    match &proxy.redirects[0] {
        RewriteRule::Text {
            pattern,
            replacement,
        } => {
            assert_eq!(pattern.as_static(), Some("http://backend.test/"));
            assert_eq!(replacement.as_static(), Some("/"));
        }
        other => panic!("ожидалось текстовое правило: {other:?}"),
    }

    // Наследование, замена на уровне location и off.
    let config = load_config_text(&format!(
        "{base}proxy_redirect http://a/ http://b/;\nproxy_redirect http://c/ http://d/;\nproxy_cookie_domain .a.test .b.test;\nproxy_cookie_path /a/ /b/;\nproxy_cookie_flags sid httponly;\nserver {{ listen 127.0.0.1:0;\nlocation /inherit/ {{ proxy_pass http://backend.test; }}\nlocation /own/ {{ proxy_redirect http://x/ http://y/;\nproxy_cookie_domain off;\nproxy_cookie_path /z/ /w/;\nproxy_cookie_flags off;\nproxy_pass http://backend.test; }}\nlocation /off/ {{ proxy_redirect off; proxy_cookie_domain off; proxy_cookie_path off; proxy_cookie_flags off; proxy_pass http://backend.test; }}\n}} }}"
    ))
    .unwrap();
    let inherit = location_proxy(&config, "/inherit/");
    assert_eq!(inherit.redirects.len(), 2);
    assert_eq!(inherit.cookie_domains.len(), 1);
    assert_eq!(inherit.cookie_paths.len(), 1);
    assert_eq!(inherit.cookie_flags.len(), 1);
    let own = location_proxy(&config, "/own/");
    assert_eq!(own.redirects.len(), 1);
    assert!(own.cookie_domains.is_empty());
    assert_eq!(own.cookie_paths.len(), 1);
    assert!(own.cookie_flags.is_empty());
    let off = location_proxy(&config, "/off/");
    assert!(off.redirects.is_empty());
    assert!(off.cookie_domains.is_empty());
    assert!(off.cookie_paths.is_empty());
    assert!(off.cookie_flags.is_empty());

    // Неизвестные переменные, битые regex, захваты в замене, пустые значения
    // и смешение off с правилами — ошибки конфига.
    let bad = [
        "proxy_redirect http://a/ http://$unknown/;",
        "proxy_redirect ~( /x/;",
        "proxy_redirect ~^http://a/(.*)$ /x/$1;",
        "proxy_redirect http://a/ $host$nope;",
        "proxy_redirect off;\nproxy_redirect http://a/ http://b/;",
        "proxy_redirect foo;",
        "proxy_redirect;",
        "proxy_redirect a b c;",
        "proxy_cookie_domain ~[ x;",
        "proxy_cookie_domain ~( x;",
        "proxy_cookie_domain \"\" x;",
        "proxy_cookie_domain . x;",
        "proxy_cookie_domain a/b c;",
        "proxy_cookie_domain a $nope;",
        "proxy_cookie_domain ~^a(.*)$ $1;",
        "proxy_cookie_domain off;\nproxy_cookie_domain a b;",
        "proxy_cookie_domain nope;",
        "proxy_cookie_path ~[ /x/;",
        "proxy_cookie_path ~*[ /x/;",
        "proxy_cookie_path \"\" /x/;",
        "proxy_cookie_path /a/ $nope;",
        "proxy_cookie_path /a;b/ /x/;",
        "proxy_cookie_path ~^/a/(.*)$ /x/$1;",
        "proxy_cookie_path off;\nproxy_cookie_path /a/ /b/;",
        "proxy_cookie_path nope;",
        "proxy_cookie_flags ~[ httponly;",
        "proxy_cookie_flags \"\" httponly;",
        "proxy_cookie_flags sid bogus;",
        "proxy_cookie_flags sid;",
        "proxy_cookie_flags off;\nproxy_cookie_flags sid httponly;",
        "proxy_cookie_flags sid $nope;",
    ];
    for directive in bad {
        let text = format!(
            "{base}server {{ listen 127.0.0.1:0; location / {{ {directive}\nproxy_pass http://backend.test; }} }}\n}}"
        );
        assert!(
            load_config_text(&text).is_err(),
            "должно быть ошибкой конфига: {directive}"
        );
    }
    // Неизвестная директива в events отвергается как чужая для блока.
    let wrong_block = load_config_text(
        "events { worker_connections 64; proxy_redirect off; }\nhttp { server { listen 127.0.0.1:0; location / { proxy_pass http://127.0.0.1:9; } } }",
    );
    assert!(wrong_block.is_err());
}

#[tokio::test]
async fn proxy_redirect_variables_use_request_scheme_host_and_server_port() {
    let mock = Mock::serve(
        b"HTTP/1.1 302 Found\r\nLocation: http://upstream.invalid/a\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        false,
    )
    .await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_redirect http://upstream.invalid/ $scheme://$host:$server_port/;\nproxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET /x HTTP/1.1\r\nHost: frontend\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        response_header_values(&response, "location"),
        vec![format!("http://frontend:{}/a", running.addr.port())],
        "{response}"
    );
    running.stop().await;
    mock.stop().await;
}

fn hit_count(mock: &Mock) -> usize {
    mock.hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .len()
}

fn hit_heads(mock: &Mock) -> Vec<String> {
    mock.hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone()
}

async fn wait_cached_key(zone: &CacheZone, key: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while zone.lookup(key, false).await.is_none() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "ключ {key} так и не появился в кэше"
        );
        sleep(Duration::from_millis(10)).await;
    }
}

/// Upstream отвечает разным телом на каждый запрос: v1, v2, ... — так видно,
/// отдан ли ответ из кэша или получен заново.
async fn counting_mock() -> (Mock, Arc<AtomicU32>) {
    let counter = Arc::new(AtomicU32::new(0));
    let seen = Arc::clone(&counter);
    let mock = Mock::run(move |mut socket, hits| {
        let seen = Arc::clone(&seen);
        async move {
            let Some((head, _)) = read_message(&mut socket).await else {
                return;
            };
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            let n = seen.fetch_add(1, Ordering::SeqCst) + 1;
            let body = format!("v{n}");
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = socket.write_all(response.as_bytes()).await;
        }
    })
    .await;
    (mock, counter)
}

#[test]
fn cache_policy_parser_inheritance_defaults_and_validation() {
    let config = load_config_text(
        "events { worker_connections 16; }\n\
         http {\n\
         proxy_cache_path c keys_zone=one:1m;\n\
         proxy_cache_bypass $arg_hb;\n\
         proxy_no_cache $arg_hn;\n\
         proxy_cache_min_uses 4;\n\
         proxy_cache_convert_head off;\n\
         proxy_cache_methods POST;\n\
         server { listen 127.0.0.1:0;\n\
         location /inherit { proxy_cache one; proxy_pass http://127.0.0.1:9; }\n\
         location /own {\n\
         proxy_cache one;\n\
         proxy_cache_bypass $cookie_a $arg_b;\n\
         proxy_cache_bypass $http_c;\n\
         proxy_no_cache $arg_z;\n\
         proxy_cache_min_uses 2;\n\
         proxy_cache_convert_head on;\n\
         proxy_cache_methods GET HEAD;\n\
         proxy_pass http://127.0.0.1:9;\n\
         }\n\
         }\n\
         }\n",
    )
    .unwrap();
    let inherit = location_proxy(&config, "/inherit");
    assert_eq!(inherit.cache_bypass.len(), 1, "наследуется весь массив");
    assert_eq!(inherit.cache_no_cache.len(), 1);
    assert_eq!(inherit.cache_min_uses, 4);
    assert!(!inherit.cache_convert_head);
    assert!(inherit.cache_methods.contains(&Method::GET));
    assert!(inherit.cache_methods.contains(&Method::HEAD));
    assert!(inherit.cache_methods.contains(&Method::POST));
    let own = location_proxy(&config, "/own");
    assert_eq!(
        own.cache_bypass.len(),
        3,
        "свой уровень заменяет унаследованный, повторы накапливаются"
    );
    assert_eq!(own.cache_no_cache.len(), 1);
    assert_eq!(own.cache_min_uses, 2);
    assert!(own.cache_convert_head);
    assert!(own.cache_methods.contains(&Method::GET));
    assert!(own.cache_methods.contains(&Method::HEAD));
    assert!(!own.cache_methods.contains(&Method::POST));

    let defaults = load_config_text(
        "events { worker_connections 16; }\n\
         http { proxy_cache_path c keys_zone=one:1m;\n\
         server { listen 127.0.0.1:0;\n\
         location /d { proxy_cache one; proxy_pass http://127.0.0.1:9; } } }\n",
    )
    .unwrap();
    let default = location_proxy(&defaults, "/d");
    assert!(default.cache_bypass.is_empty());
    assert!(default.cache_no_cache.is_empty());
    assert_eq!(default.cache_min_uses, 1);
    assert!(default.cache_convert_head);
    assert!(default.cache_methods.contains(&Method::GET));
    assert!(default.cache_methods.contains(&Method::HEAD));
    assert!(!default.cache_methods.contains(&Method::POST));

    let bad = [
        "proxy_cache_bypass;",
        "proxy_cache_bypass $arg_a $unknown_var;",
        "proxy_no_cache;",
        "proxy_no_cache $arg_a $unknown_var;",
        "proxy_cache_min_uses;",
        "proxy_cache_min_uses -1;",
        "proxy_cache_min_uses abc;",
        "proxy_cache_min_uses 1.5;",
        "proxy_cache_min_uses 1 2;",
        "proxy_cache_min_uses 0x10;",
        "proxy_cache_min_uses 18446744073709551616;",
        "proxy_cache_min_uses $arg_n;",
        "proxy_cache_min_uses 2;\nproxy_cache_min_uses 3;",
        "proxy_cache_convert_head;",
        "proxy_cache_convert_head maybe;",
        "proxy_cache_convert_head on off;",
        "proxy_cache_convert_head on;\nproxy_cache_convert_head off;",
        "proxy_cache_methods;",
        "proxy_cache_methods PUT;",
        "proxy_cache_methods GET BOGUS;",
    ];
    for directive in bad {
        let text = format!(
            "events {{ worker_connections 16; }}\n\
             http {{ server {{ listen 127.0.0.1:0; location / {{\n\
             {directive}\nproxy_pass http://127.0.0.1:9; }} }} }}\n"
        );
        assert!(
            load_config_text(&text).is_err(),
            "должно быть ошибкой конфига: {directive}"
        );
    }
    // Директивы разрешены только в http/server/location.
    assert!(load_config_text(
        "events { worker_connections 16; proxy_cache_bypass $arg_a; }\n\
         http { server { listen 127.0.0.1:0; location / { proxy_pass http://127.0.0.1:9; } } }"
    )
    .is_err());
    assert!(
        load_config_text("proxy_cache_bypass $arg_a;\nevents { worker_connections 16; }").is_err()
    );
}

#[tokio::test]
async fn cache_bypass_arg_cookie_zero_and_save_semantics() {
    let (mock, _counter) = counting_mock().await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $uri;\n\
             proxy_cache_bypass $arg_bypass $cookie_bypass 0;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let first = ask(running.addr, &get_close("/item")).await;
    assert!(first.ends_with("v1"), "{first}");
    let hit = ask(running.addr, &get_close("/item")).await;
    assert!(hit.ends_with("v1"), "{hit}");
    assert_eq!(hit_count(&mock), 1);

    // $arg_bypass=1: ответ не берётся из кэша, но сохраняется (no_cache нет).
    let bypass = ask(running.addr, &get_close("/item?bypass=1")).await;
    assert!(bypass.ends_with("v2"), "{bypass}");
    assert_eq!(hit_count(&mock), 2);
    let after = ask(running.addr, &get_close("/item")).await;
    assert!(
        after.ends_with("v2"),
        "bypass-ответ должен был сохраниться: {after}"
    );
    assert_eq!(hit_count(&mock), 2);

    // $cookie_bypass=1 — тоже условие bypass.
    let cookie = ask(
        running.addr,
        "GET /item HTTP/1.1\r\nHost: t\r\nCookie: bypass=1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(cookie.ends_with("v3"), "{cookie}");
    assert_eq!(hit_count(&mock), 3);
    let after_cookie = ask(running.addr, &get_close("/item")).await;
    assert!(after_cookie.ends_with("v3"), "{after_cookie}");
    assert_eq!(hit_count(&mock), 3);

    // "0" и пустая строка не считаются истинным условием.
    let zero = ask(running.addr, &get_close("/item?bypass=0")).await;
    assert!(zero.ends_with("v3"), "{zero}");
    let empty = ask(running.addr, &get_close("/item?bypass=")).await;
    assert!(empty.ends_with("v3"), "{empty}");
    assert_eq!(hit_count(&mock), 3);

    // Литеральный аргумент "0" в директиве не мешает другим условиям,
    // а "00" — уже не "0" и включает bypass.
    let double_zero = ask(running.addr, &get_close("/item?bypass=00")).await;
    assert!(double_zero.ends_with("v4"), "{double_zero}");
    assert_eq!(hit_count(&mock), 4);
    let after_double = ask(running.addr, &get_close("/item")).await;
    assert!(after_double.ends_with("v4"), "{after_double}");
    assert_eq!(hit_count(&mock), 4);
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_no_cache_prevents_saving_but_not_serving_existing_entry() {
    let (mock, _counter) = counting_mock().await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $uri;\n\
             proxy_cache_bypass $arg_bypass;\n\
             proxy_no_cache $arg_nocache;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let first = ask(running.addr, &get_close("/item")).await;
    assert!(first.ends_with("v1"), "{first}");
    let hit = ask(running.addr, &get_close("/item")).await;
    assert!(hit.ends_with("v1"), "{hit}");
    assert_eq!(hit_count(&mock), 1);

    // bypass + no_cache: свежий ответ upstream, но в кэш не сохраняется;
    // старая запись продолжает отдаваться обычным запросам.
    let fresh = ask(running.addr, &get_close("/item?bypass=1&nocache=1")).await;
    assert!(fresh.ends_with("v2"), "{fresh}");
    assert_eq!(hit_count(&mock), 2);
    let old = ask(running.addr, &get_close("/item")).await;
    assert!(
        old.ends_with("v1"),
        "no_cache-ответ не должен попасть в кэш: {old}"
    );
    assert_eq!(hit_count(&mock), 2);

    // no_cache сам по себе не выключает чтение: существующая запись — HIT.
    let existing = ask(running.addr, &get_close("/item?nocache=1")).await;
    assert!(existing.ends_with("v1"), "{existing}");
    assert_eq!(hit_count(&mock), 2);

    // Холодный ключ с no_cache не сохраняется: каждый раз upstream.
    let cold1 = ask(running.addr, &get_close("/cold?nocache=1")).await;
    assert!(cold1.ends_with("v3"), "{cold1}");
    let cold2 = ask(running.addr, &get_close("/cold?nocache=1")).await;
    assert!(cold2.ends_with("v4"), "{cold2}");
    assert_eq!(hit_count(&mock), 4);
    // nocache=0 — условие ложно, ответ сохраняется.
    let saved = ask(running.addr, &get_close("/cold?nocache=0")).await;
    assert!(saved.ends_with("v5"), "{saved}");
    assert_eq!(hit_count(&mock), 5);
    let cold_hit = ask(running.addr, &get_close("/cold")).await;
    assert!(cold_hit.ends_with("v5"), "{cold_hit}");
    assert_eq!(hit_count(&mock), 5);

    // bypass сохраняет, пока no_cache ложен, и не сохраняет при "00".
    let saved_bypass = ask(running.addr, &get_close("/cold?bypass=1&nocache=0")).await;
    assert!(saved_bypass.ends_with("v6"), "{saved_bypass}");
    assert_eq!(hit_count(&mock), 6);
    let hit_saved = ask(running.addr, &get_close("/cold")).await;
    assert!(hit_saved.ends_with("v6"), "{hit_saved}");
    let no_save = ask(running.addr, &get_close("/cold?bypass=1&nocache=00")).await;
    assert!(no_save.ends_with("v7"), "{no_save}");
    assert_eq!(hit_count(&mock), 7);
    let kept = ask(running.addr, &get_close("/cold")).await;
    assert!(kept.ends_with("v6"), "{kept}");
    assert_eq!(hit_count(&mock), 7);
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_methods_default_excludes_post_but_always_allows_get_head() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody",
        false,
    )
    .await;
    let (dir, cache) = cache_root("cache");
    let (running, zone) = boot_with_cache(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $request_method$uri;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let get = |path: &str| get_close(path);
    let _ = ask(running.addr, &get("/g")).await;
    let _ = ask(running.addr, &get("/g")).await;
    assert_eq!(hit_count(&mock), 1, "GET должен кэшироваться по умолчанию");
    let post = |path: &str| {
        format!("POST {path} HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    };
    let _ = ask(running.addr, &post("/p")).await;
    let _ = ask(running.addr, &post("/p")).await;
    assert_eq!(hit_count(&mock), 3, "POST по умолчанию не кэшируется");
    let head = "HEAD /h HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
    let first_head = ask(running.addr, head).await;
    assert!(!first_head.contains("body"), "{first_head}");
    // HEAD с convert_head on сохраняет GET-ответ в фоне (дренаж тела).
    wait_cached_key(&zone, "HEAD/h").await;
    let second_head = ask(running.addr, head).await;
    assert!(!second_head.contains("body"), "{second_head}");
    assert_eq!(
        hit_count(&mock),
        4,
        "HEAD кэшируется (как GET при convert_head on)"
    );
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_methods_post_opt_in_caches_post_and_still_get_head() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody",
        false,
    )
    .await;
    let (dir, cache) = cache_root("cache");
    let (running, zone) = boot_with_cache(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $request_method$uri;\n\
             proxy_cache_methods POST;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let _ = ask(running.addr, &get_close("/g")).await;
    let _ = ask(running.addr, &get_close("/g")).await;
    assert_eq!(hit_count(&mock), 1, "GET всегда входит в cache_methods");
    let post = "POST /p HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let _ = ask(running.addr, post).await;
    let _ = ask(running.addr, post).await;
    assert_eq!(hit_count(&mock), 2, "POST включён в cache_methods");
    let head = "HEAD /h HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
    let _ = ask(running.addr, head).await;
    wait_cached_key(&zone, "HEAD/h").await;
    let _ = ask(running.addr, head).await;
    assert_eq!(hit_count(&mock), 3, "HEAD всегда входит в cache_methods");
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_convert_head_on_fetches_get_and_populates_cache() {
    let (dir, cache) = cache_root("cache");
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody",
        false,
    )
    .await;
    let config = format!(
        "events {{ worker_connections 32; }}\n\
         http {{\n\
         proxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\n\
         proxy_cache_path {cache} keys_zone=one:1m;\n\
         server {{ listen 127.0.0.1:0;\n\
         location / {{\nproxy_cache one;\nproxy_pass http://{}; }} }} }}\n",
        mock.addr
    );
    let (running, zone) = boot_with_cache(&config).await;
    let head = ask(
        running.addr,
        "HEAD /h HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(
        !head.contains("body"),
        "ответ на HEAD должен быть без тела: {head}"
    );
    let heads = hit_heads(&mock);
    assert_eq!(heads.len(), 1, "{heads:?}");
    assert!(
        heads[0].starts_with("GET /h "),
        "convert_head on должен отправить GET вместо HEAD: {}",
        heads[0]
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while zone.stats().hot_entries == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "HEAD-ответ не сохранился в кэш"
        );
        sleep(Duration::from_millis(10)).await;
    }
    let get = ask(running.addr, &get_close("/h")).await;
    assert!(get.ends_with("body"), "{get}");
    assert_eq!(
        hit_count(&mock),
        1,
        "GET после HEAD должен получить сохранённый ответ"
    );
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_convert_head_off_does_not_convert_or_share_get_key() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody",
        false,
    )
    .await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $request_method$uri;\n\
             proxy_cache_convert_head off;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let head = "HEAD /h HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
    let first = ask(running.addr, head).await;
    assert!(first.starts_with("HTTP/1.1 200"), "{first}");
    assert!(!first.contains("body"), "{first}");
    let heads = hit_heads(&mock);
    assert_eq!(heads.len(), 1, "{heads:?}");
    assert!(
        heads[0].starts_with("HEAD /h "),
        "convert_head off не должен подменять метод: {}",
        heads[0]
    );
    let get = ask(running.addr, &get_close("/h")).await;
    assert!(get.ends_with("body"), "{get}");
    let get2 = ask(running.addr, &get_close("/h")).await;
    assert!(get2.ends_with("body"), "{get2}");
    assert_eq!(
        hit_count(&mock),
        2,
        "GET-запросы должны иметь свой ключ и HIT"
    );
    let after_get_head = ask(running.addr, head).await;
    assert!(!after_get_head.contains("body"), "{after_get_head}");
    assert_eq!(
        hit_count(&mock),
        3,
        "HEAD с ключом $request_method не должен брать GET-запись"
    );
    assert!(hit_heads(&mock)[2].starts_with("HEAD /h "));
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_min_uses_counts_per_key_and_no_cache_requests_still_count() {
    let (mock, _counter) = counting_mock().await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $uri;\n\
             proxy_cache_min_uses 2;\n\
             proxy_no_cache $arg_nocache;\n\
             proxy_cache_bypass $arg_bypass;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    // Первые два запроса — upstream, третий — HIT (сохранён второй ответ).
    let first = ask(running.addr, &get_close("/hot")).await;
    assert!(first.ends_with("v1"), "{first}");
    let second = ask(running.addr, &get_close("/hot")).await;
    assert!(second.ends_with("v2"), "{second}");
    assert_eq!(hit_count(&mock), 2);
    let third = ask(running.addr, &get_close("/hot")).await;
    assert!(third.ends_with("v2"), "{third}");
    assert_eq!(hit_count(&mock), 2);

    // Счётчик свой у каждого ключа: /other начинает с нуля.
    let other1 = ask(running.addr, &get_close("/other")).await;
    assert!(other1.ends_with("v3"), "{other1}");
    let other2 = ask(running.addr, &get_close("/other")).await;
    assert!(other2.ends_with("v4"), "{other2}");
    assert_eq!(hit_count(&mock), 4);
    let other3 = ask(running.addr, &get_close("/other")).await;
    assert!(other3.ends_with("v4"), "{other3}");
    assert_eq!(hit_count(&mock), 4);

    // no_cache не сохраняет, но использование ключа всё равно считается:
    // два no_cache-запроса + третий обычный → сохранён v7 → HIT.
    let n1 = ask(running.addr, &get_close("/n?nocache=1")).await;
    assert!(n1.ends_with("v5"), "{n1}");
    let n2 = ask(running.addr, &get_close("/n?nocache=1")).await;
    assert!(n2.ends_with("v6"), "{n2}");
    assert_eq!(hit_count(&mock), 6);
    let n3 = ask(running.addr, &get_close("/n")).await;
    assert!(n3.ends_with("v7"), "{n3}");
    assert_eq!(hit_count(&mock), 7);
    let n4 = ask(running.addr, &get_close("/n")).await;
    assert!(n4.ends_with("v7"), "{n4}");
    assert_eq!(hit_count(&mock), 7);

    // bypass-запрос не читает кэш, но сразу сохраняет ответ (как nginx:
    // для bypass создаётся cache-entry без порога min_uses).
    let bypass = ask(running.addr, &get_close("/b?bypass=1")).await;
    assert!(bypass.ends_with("v8"), "{bypass}");
    assert_eq!(hit_count(&mock), 8);
    let cached = ask(running.addr, &get_close("/b")).await;
    assert!(cached.ends_with("v8"), "{cached}");
    assert_eq!(hit_count(&mock), 8);
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_min_uses_concurrent_requests_populate_after_threshold() {
    let mock = Mock::run(|mut socket, hits| async move {
        if let Some((head, _)) = read_message(&mut socket).await {
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            sleep(Duration::from_millis(30)).await;
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nrace")
                .await;
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_min_uses 2;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let mut tasks = Vec::new();
    for _ in 0..12 {
        let addr = running.addr;
        tasks.push(tokio::spawn(
            async move { ask(addr, &get_close("/race")).await },
        ));
    }
    for task in tasks {
        let response = task.await.unwrap();
        assert!(response.ends_with("race"), "{response}");
    }
    sleep(Duration::from_millis(50)).await;
    let before = hit_count(&mock);
    assert!(
        (2..=12).contains(&before),
        "после порога часть запросов должна была уйти в upstream: {before}"
    );
    let cached = ask(running.addr, &get_close("/race")).await;
    assert!(cached.ends_with("race"), "{cached}");
    assert_eq!(
        hit_count(&mock),
        before,
        "кэш должен быть заполнен после параллельных запросов"
    );
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_min_uses_counter_table_is_bounded_per_zone() {
    let dir = tempfile::tempdir().unwrap();
    let zone = CacheZone::open(
        "t".to_string(),
        1,
        dir.path().to_path_buf(),
        None,
        None,
        Vec::new(),
    );
    assert_eq!(zone.note_use("same"), 1);
    assert_eq!(zone.note_use("same"), 2);
    for index in 0..500 {
        zone.note_use(&format!("key-{index}"));
    }
    assert_eq!(
        zone.uses_len(),
        64,
        "keys_zone=1 даёт минимальный предел 64"
    );
    assert_eq!(
        zone.note_use("same"),
        1,
        "давно не использованный счётчик должен быть вытеснен (LRU)"
    );
    assert_eq!(zone.uses_len(), 64);
}

#[tokio::test]
async fn cache_status_variable_is_available_in_add_header_and_access_log() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody",
        false,
    )
    .await;
    let (dir, cache) = cache_root("cache");
    let log_path = dir.path().join("cache-status.log");
    let log_text = log_path.display().to_string().replace('\\', "/");
    let running = Running::boot(&conf(
        &format!(
            "proxy_cache_path {cache} keys_zone=one:1m;\n\
             log_format cs '$request_method $uri $upstream_cache_status';\n\
             access_log \"{log_text}\" cs;"
        ),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_valid 200 1m;\n\
             proxy_cache_bypass $arg_bypass;\n\
             add_header X-Cache-Status $upstream_cache_status always;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let miss = ask(running.addr, &get_close("/s")).await;
    assert_eq!(
        response_header_values(&miss, "x-cache-status"),
        vec!["MISS"],
        "{miss}"
    );
    let hit = ask(running.addr, &get_close("/s")).await;
    assert_eq!(
        response_header_values(&hit, "x-cache-status"),
        vec!["HIT"],
        "{hit}"
    );
    let bypass = ask(running.addr, &get_close("/s?bypass=1")).await;
    assert_eq!(
        response_header_values(&bypass, "x-cache-status"),
        vec!["BYPASS"],
        "{bypass}"
    );
    // access_log пишется после завершения тела; ждём три строки.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let text = loop {
        let text = std::fs::read_to_string(&log_path).unwrap_or_default();
        if text.lines().count() >= 3 {
            break text;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "нет строк лога: {text:?}"
        );
        sleep(Duration::from_millis(10)).await;
    };
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[0], "GET /s MISS", "{lines:?}");
    assert_eq!(lines[1], "GET /s HIT", "{lines:?}");
    assert_eq!(lines[2], "GET /s BYPASS", "{lines:?}");
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_revalidate_304_refreshes_entry_and_200_replaces() {
    let second = Arc::new(AtomicBool::new(false));
    let calls = Arc::new(AtomicU32::new(0));
    let mock_second = Arc::clone(&second);
    let mock_calls = Arc::clone(&calls);
    let mock = Mock::run(move |mut socket, hits| {
        let second = Arc::clone(&mock_second);
        let calls = Arc::clone(&mock_calls);
        async move {
            let Some((head, _)) = read_message(&mut socket).await else {
                return;
            };
            let lower = head.to_ascii_lowercase();
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            calls.fetch_add(1, Ordering::SeqCst);
            let response = if second.load(Ordering::SeqCst) {
                "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nETag: \"v2\"\r\nLast-Modified: Thu, 22 Oct 2015 07:28:00 GMT\r\nConnection: close\r\n\r\npayload-v2"
            } else if lower.contains("if-none-match: \"v1\"") {
                "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nX-Revalidated: yes\r\nConnection: close\r\n\r\n"
            } else if lower.contains("if-none-match: \"v2\"") {
                "HTTP/1.1 304 Not Modified\r\nETag: \"v2\"\r\nX-Revalidated: yes\r\nConnection: close\r\n\r\n"
            } else {
                "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nETag: \"v1\"\r\nLast-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\nConnection: close\r\n\r\npayload-v1"
            };
            let _ = socket.write_all(response.as_bytes()).await;
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let log_path = dir.path().join("revalidate.log");
    let log_text = log_path.display().to_string().replace('\\', "/");
    let running = Running::boot(&format!(
        "events {{ worker_connections 64; }}\n\
         http {{\n\
         proxy_cache_path {cache} keys_zone=one:1m inactive=30s;\n\
         log_format rv '$uri $upstream_cache_status';\n\
         access_log \"{log_text}\" rv;\n\
         server {{\n\
         listen 127.0.0.1:0;\n\
         location /r {{\n\
         proxy_cache one; proxy_cache_valid 200 1s; proxy_cache_key $uri;\n\
         proxy_cache_revalidate on;\n\
         add_header X-Cache-Status $upstream_cache_status always;\n\
         proxy_pass http://{mock};\n\
         }}\n\
         }}\n\
         }}\n",
        mock = mock.addr
    ))
    .await;
    let first = ask(running.addr, &get_close("/r")).await;
    assert_eq!(response_status(&first), 200, "{first}");
    assert!(first.ends_with("payload-v1"), "{first}");
    assert_eq!(
        response_header_values(&first, "x-cache-status"),
        vec!["MISS"],
        "{first}"
    );
    sleep(Duration::from_millis(1100)).await;

    // Просроченная запись: условный запрос должен нести валидаторы кэша, а
    // не условные заголовки клиента.
    let client_conditional = ask(
        running.addr,
        "GET /r HTTP/1.1\r\nHost: t\r\nConnection: close\r\nIf-None-Match: \"client-bogus\"\r\nIf-Modified-Since: Thu, 01 Jan 1970 00:00:00 GMT\r\n\r\n",
    )
    .await;
    assert_eq!(
        response_status(&client_conditional),
        200,
        "{client_conditional}"
    );
    assert!(
        client_conditional.ends_with("payload-v1"),
        "{client_conditional}"
    );
    assert_eq!(
        response_header_values(&client_conditional, "x-cache-status"),
        vec!["REVALIDATED"],
        "{client_conditional}"
    );
    assert_eq!(
        response_header_values(&client_conditional, "x-revalidated"),
        vec!["yes"],
        "заголовок из 304 должен обновить запись: {client_conditional}"
    );
    let seen = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    assert_eq!(seen.len(), 2, "{seen:?}");
    let revalidate_head = seen[1].to_ascii_lowercase();
    assert!(
        revalidate_head.contains("if-none-match: \"v1\""),
        "апстрим должен видеть ETag кэша: {revalidate_head}"
    );
    assert!(
        revalidate_head.contains("if-modified-since: wed, 21 oct 2015 07:28:00 gmt"),
        "апстрим должен видеть Last-Modified кэша: {revalidate_head}"
    );
    assert!(
        !revalidate_head.contains("client-bogus") && !revalidate_head.contains("1970"),
        "клиентские условные заголовки не должны уйти в revalidate: {revalidate_head}"
    );

    // 304 продлил свежесть: следующий запрос — HIT без похода в апстрим.
    let hit = ask(running.addr, &get_close("/r")).await;
    assert_eq!(response_status(&hit), 200, "{hit}");
    assert!(hit.ends_with("payload-v1"), "{hit}");
    assert_eq!(
        response_header_values(&hit, "x-cache-status"),
        vec!["HIT"],
        "{hit}"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "HIT не должен идти в апстрим"
    );

    // 200 на revalidate заменяет запись как обычный новый ответ.
    second.store(true, Ordering::SeqCst);
    sleep(Duration::from_millis(1100)).await;
    let replaced = ask(running.addr, &get_close("/r")).await;
    assert_eq!(response_status(&replaced), 200, "{replaced}");
    assert!(replaced.ends_with("payload-v2"), "{replaced}");
    assert_eq!(
        response_header_values(&replaced, "x-cache-status"),
        vec!["EXPIRED"],
        "{replaced}"
    );
    let seen = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    assert_eq!(seen.len(), 3, "{seen:?}");
    let replace_head = seen[2].to_ascii_lowercase();
    assert!(
        replace_head.contains("if-none-match: \"v1\""),
        "перед заменой апстрим видит старый ETag: {replace_head}"
    );
    let hit_v2 = ask(running.addr, &get_close("/r")).await;
    assert!(hit_v2.ends_with("payload-v2"), "{hit_v2}");
    assert_eq!(
        response_header_values(&hit_v2, "x-cache-status"),
        vec!["HIT"],
        "{hit_v2}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 3);

    // Новая запись revalidate-ится уже по ETag v2.
    second.store(false, Ordering::SeqCst);
    sleep(Duration::from_millis(1100)).await;
    let revalidated_v2 = ask(running.addr, &get_close("/r")).await;
    assert_eq!(response_status(&revalidated_v2), 200, "{revalidated_v2}");
    assert!(revalidated_v2.ends_with("payload-v2"), "{revalidated_v2}");
    assert_eq!(
        response_header_values(&revalidated_v2, "x-cache-status"),
        vec!["REVALIDATED"],
        "{revalidated_v2}"
    );
    let seen = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    let head_v2 = seen[3].to_ascii_lowercase();
    assert!(head_v2.contains("if-none-match: \"v2\""), "{head_v2}");
    assert!(
        head_v2.contains("if-modified-since: thu, 22 oct 2015"),
        "{head_v2}"
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let text = loop {
        let text = std::fs::read_to_string(&log_path).unwrap_or_default();
        if text.lines().count() >= 6 {
            break text;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "нет строк access_log: {text:?}"
        );
        sleep(Duration::from_millis(10)).await;
    };
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        &lines[..6],
        [
            "/r MISS",
            "/r REVALIDATED",
            "/r HIT",
            "/r EXPIRED",
            "/r HIT",
            "/r REVALIDATED"
        ],
        "{lines:?}"
    );
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_background_update_serves_stale_and_single_flight() {
    let calls = Arc::new(AtomicU32::new(0));
    let gate = Arc::new(tokio::sync::Notify::new());
    let mock_calls = Arc::clone(&calls);
    let mock_gate = Arc::clone(&gate);
    let mock = Mock::run(move |mut socket, hits| {
        let calls = Arc::clone(&mock_calls);
        let gate = Arc::clone(&mock_gate);
        async move {
            let Some((head, _)) = read_message(&mut socket).await else {
                return;
            };
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            let n = calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nv1.0",
                    )
                    .await;
            } else {
                gate.notified().await;
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nv2.0",
                    )
                    .await;
            }
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let log_path = dir.path().join("background.log");
    let log_text = log_path.display().to_string().replace('\\', "/");
    let (running, proxy, _config) = Running::boot_watched(&format!(
        "events {{ worker_connections 64; }}\n\
         http {{\n\
         proxy_cache_path {cache} keys_zone=one:1m inactive=30s;\n\
         log_format bg '$uri $upstream_cache_status';\n\
         access_log \"{log_text}\" bg;\n\
         server {{\n\
         listen 127.0.0.1:0;\n\
         location / {{\n\
         proxy_cache one; proxy_cache_valid 200 1s; proxy_cache_key $uri;\n\
         proxy_cache_use_stale updating;\n\
         proxy_cache_background_update on;\n\
         add_header X-Cache-Status $upstream_cache_status always;\n\
         proxy_pass http://{mock};\n\
         }}\n\
         }}\n\
         }}\n",
        mock = mock.addr
    ))
    .await;
    let zone = proxy.cache.clone().expect("cache zone");
    let warm = ask(running.addr, &get_close("/b")).await;
    assert_eq!(response_status(&warm), 200, "{warm}");
    assert!(warm.ends_with("v1.0"), "{warm}");
    sleep(Duration::from_millis(1100)).await;

    let mut tasks = Vec::new();
    for _ in 0..8 {
        let addr = running.addr;
        tasks.push(tokio::spawn(
            async move { ask(addr, &get_close("/b")).await },
        ));
    }
    for task in tasks {
        let response = task.await.unwrap();
        assert_eq!(response_status(&response), 200, "{response}");
        assert!(
            response.ends_with("v1.0"),
            "stale должен отдаться сразу, не дожидаясь фонового refresh: {response}"
        );
        assert_eq!(
            response_header_values(&response, "x-cache-status"),
            vec!["UPDATING"],
            "{response}"
        );
    }
    // Обновление ещё заблокировано gate: в апстрим ушёл ровно один фоновый
    // запрос, несмотря на 8 конкурентных stale-запросов.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while calls.load(Ordering::SeqCst) < 2 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "фоновый запрос не дошёл до апстрима"
        );
        sleep(Duration::from_millis(5)).await;
    }
    sleep(Duration::from_millis(80)).await;
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "на один ключ должна быть ровно одна фоновая задача"
    );
    assert!(zone.is_refreshing("/b"));
    assert_eq!(zone.refreshing_count(), 1);

    gate.notify_one();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let final_hit = loop {
        let response = ask(running.addr, &get_close("/b")).await;
        if response.ends_with("v2.0")
            && response_header_values(&response, "x-cache-status") == vec!["HIT"]
        {
            break response;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "фон не обновил запись: {response}"
        );
        sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(response_status(&final_hit), 200, "{final_hit}");
    assert_eq!(calls.load(Ordering::SeqCst), 2, "{final_hit}");
    assert_eq!(zone.refreshing_count(), 0);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let text = std::fs::read_to_string(&log_path).unwrap_or_default();
        let upper = text.lines().any(|line| line == "/b UPDATING");
        let hit = text.lines().any(|line| line == "/b HIT");
        if upper && hit {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "access_log без UPDATING/HIT: {text:?}"
        );
        sleep(Duration::from_millis(10)).await;
    }
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_background_update_needs_use_stale_updating() {
    let calls = Arc::new(AtomicU32::new(0));
    let mock_calls = Arc::clone(&calls);
    let mock = Mock::run(move |mut socket, hits| {
        let calls = Arc::clone(&mock_calls);
        async move {
            let Some((head, _)) = read_message(&mut socket).await else {
                return;
            };
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
            let body = format!("v{n}.0");
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(response.as_bytes()).await;
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let (running, proxy, _config) = Running::boot_watched(&format!(
        "events {{ worker_connections 64; }}\n\
         http {{\n\
         proxy_cache_path {cache} keys_zone=one:1m inactive=30s;\n\
         server {{\n\
         listen 127.0.0.1:0;\n\
         location /bg {{\n\
         proxy_cache one; proxy_cache_valid 200 1s; proxy_cache_key $uri;\n\
         proxy_cache_background_update on; proxy_cache_use_stale error;\n\
         add_header X-Cache-Status $upstream_cache_status always;\n\
         proxy_pass http://{mock};\n\
         }}\n\
         location /upd {{\n\
         proxy_cache one; proxy_cache_valid 200 1s; proxy_cache_key $uri;\n\
         proxy_cache_use_stale updating;\n\
         add_header X-Cache-Status $upstream_cache_status always;\n\
         proxy_pass http://{mock};\n\
         }}\n\
         }}\n\
         }}\n",
        mock = mock.addr
    ))
    .await;
    let zone = proxy.cache.clone().expect("cache zone");
    let bg_warm = ask(running.addr, &get_close("/bg")).await;
    assert!(bg_warm.ends_with("v1.0"), "{bg_warm}");
    let upd_warm = ask(running.addr, &get_close("/upd")).await;
    assert!(upd_warm.ends_with("v2.0"), "{upd_warm}");
    sleep(Duration::from_millis(1100)).await;

    // background_update без use_stale updating не отдаёт stale.
    let bg = ask(running.addr, &get_close("/bg")).await;
    assert_eq!(response_status(&bg), 200, "{bg}");
    assert!(bg.ends_with("v3.0"), "должен прийти свежий ответ: {bg}");
    assert_ne!(
        response_header_values(&bg, "x-cache-status"),
        vec!["UPDATING"],
        "{bg}"
    );
    // use_stale updating без background_update тоже не делает фон.
    let upd = ask(running.addr, &get_close("/upd")).await;
    assert_eq!(response_status(&upd), 200, "{upd}");
    assert!(upd.ends_with("v4.0"), "должен прийти свежий ответ: {upd}");
    assert_ne!(
        response_header_values(&upd, "x-cache-status"),
        vec!["UPDATING"],
        "{upd}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    assert_eq!(zone.refreshing_count(), 0);
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_background_update_error_keeps_stale_and_retries() {
    let calls = Arc::new(AtomicU32::new(0));
    let fail = Arc::new(AtomicBool::new(false));
    let mock_calls = Arc::clone(&calls);
    let mock_fail = Arc::clone(&fail);
    let mock = Mock::run(move |mut socket, hits| {
        let calls = Arc::clone(&mock_calls);
        let fail = Arc::clone(&mock_fail);
        async move {
            let Some((head, _)) = read_message(&mut socket).await else {
                return;
            };
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            let n = calls.fetch_add(1, Ordering::SeqCst);
            let response: &'static [u8] = if n == 0 {
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nv1.0"
            } else if fail.load(Ordering::SeqCst) {
                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\noops"
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nv2.0"
            };
            let _ = socket.write_all(response).await;
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let (running, proxy, _config) = Running::boot_watched(&format!(
        "events {{ worker_connections 64; }}\n\
         http {{\n\
         proxy_cache_path {cache} keys_zone=one:1m inactive=30s;\n\
         server {{\n\
         listen 127.0.0.1:0;\n\
         location / {{\n\
         proxy_cache one; proxy_cache_valid 200 1s; proxy_cache_key $uri;\n\
         proxy_cache_use_stale updating;\n\
         proxy_cache_background_update on;\n\
         add_header X-Cache-Status $upstream_cache_status always;\n\
         proxy_pass http://{mock};\n\
         }}\n\
         }}\n\
         }}\n",
        mock = mock.addr
    ))
    .await;
    let zone = proxy.cache.clone().expect("cache zone");
    let warm = ask(running.addr, &get_close("/err")).await;
    assert!(warm.ends_with("v1.0"), "{warm}");
    sleep(Duration::from_millis(1100)).await;

    fail.store(true, Ordering::SeqCst);
    let stale = ask(running.addr, &get_close("/err")).await;
    assert!(stale.ends_with("v1.0"), "{stale}");
    assert_eq!(
        response_header_values(&stale, "x-cache-status"),
        vec!["UPDATING"],
        "{stale}"
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if calls.load(Ordering::SeqCst) >= 2 && !zone.is_refreshing("/err") {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "фоновый запрос с ошибкой не завершился"
        );
        sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "ошибка не должна ретраиться фоново"
    );
    sleep(Duration::from_millis(40)).await;
    assert_eq!(
        zone.refreshing_count(),
        0,
        "после ошибки слот обновления освобождён"
    );

    fail.store(false, Ordering::SeqCst);
    let stale_again = ask(running.addr, &get_close("/err")).await;
    assert!(
        stale_again.ends_with("v1.0"),
        "старая запись должна остаться после ошибки: {stale_again}"
    );
    assert_eq!(
        response_header_values(&stale_again, "x-cache-status"),
        vec!["UPDATING"],
        "{stale_again}"
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let final_hit = loop {
        let response = ask(running.addr, &get_close("/err")).await;
        if response.ends_with("v2.0")
            && response_header_values(&response, "x-cache-status") == vec!["HIT"]
        {
            break response;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "повторный фон не обновил запись: {response}"
        );
        sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(response_status(&final_hit), 200, "{final_hit}");
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_background_update_survives_client_abort() {
    let calls = Arc::new(AtomicU32::new(0));
    let gate = Arc::new(tokio::sync::Notify::new());
    let mock_calls = Arc::clone(&calls);
    let mock_gate = Arc::clone(&gate);
    let mock = Mock::run(move |mut socket, hits| {
        let calls = Arc::clone(&mock_calls);
        let gate = Arc::clone(&mock_gate);
        async move {
            let Some((head, _)) = read_message(&mut socket).await else {
                return;
            };
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            let n = calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nv1.0",
                    )
                    .await;
            } else {
                gate.notified().await;
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nv2.0",
                    )
                    .await;
            }
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let (running, proxy, _config) = Running::boot_watched(&format!(
        "events {{ worker_connections 64; }}\n\
         http {{\n\
         proxy_cache_path {cache} keys_zone=one:1m inactive=30s;\n\
         server {{\n\
         listen 127.0.0.1:0;\n\
         location / {{\n\
         proxy_cache one; proxy_cache_valid 200 1s; proxy_cache_key $uri;\n\
         proxy_cache_use_stale updating;\n\
         proxy_cache_background_update on;\n\
         add_header X-Cache-Status $upstream_cache_status always;\n\
         proxy_pass http://{mock};\n\
         }}\n\
         }}\n\
         }}\n",
        mock = mock.addr
    ))
    .await;
    let zone = proxy.cache.clone().expect("cache zone");
    let warm = ask(running.addr, &get_close("/abort")).await;
    assert!(warm.ends_with("v1.0"), "{warm}");
    sleep(Duration::from_millis(1100)).await;

    // Клиент шлёт запрос и уходит, не дочитав даже заголовки.
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(get_close("/abort").as_bytes())
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while calls.load(Ordering::SeqCst) < 2 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "фон не стартовал до обрыва клиента"
        );
        sleep(Duration::from_millis(5)).await;
    }
    drop(client);
    sleep(Duration::from_millis(60)).await;
    assert!(
        zone.is_refreshing("/abort"),
        "обрыв клиента не должен отменять фоновую задачу"
    );

    gate.notify_one();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let final_hit = loop {
        let response = ask(running.addr, &get_close("/abort")).await;
        if response.ends_with("v2.0")
            && response_header_values(&response, "x-cache-status") == vec!["HIT"]
        {
            break response;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "оборванный клиент не должен мешать обновлению: {response}"
        );
        sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(response_status(&final_hit), 200, "{final_hit}");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[test]
fn cache_refresh_slots_are_per_key_and_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let zone = CacheZone::open(
        "t".to_string(),
        1,
        dir.path().to_path_buf(),
        None,
        None,
        Vec::new(),
    );
    let baseline = CacheZone::global_refresh_count();
    let mut guards = Vec::new();
    for index in 0..64 {
        match super::cache::acquire_cache_refresh(&zone, &format!("key-{index}")) {
            Some(guard) => guards.push(guard),
            None => break,
        }
    }
    assert!(
        guards.len() <= super::cache::CACHE_REFRESH_MAX,
        "слотов обновления не больше глобального лимита"
    );
    if baseline == 0 {
        assert_eq!(
            guards.len(),
            super::cache::CACHE_REFRESH_MAX,
            "должен заполниться весь ограниченный пул слотов"
        );
    } else {
        assert!(
            !guards.is_empty(),
            "должен остаться хотя бы один свободный слот"
        );
    }
    assert_eq!(zone.refreshing_count(), guards.len());
    assert!(
        super::cache::acquire_cache_refresh(&zone, "key-0").is_none(),
        "тот же ключ второй раз не обновляется"
    );
    assert_eq!(
        zone.refreshing_count(),
        guards.len(),
        "отказ по дубликату не занимает слот"
    );
    guards.clear();
    assert_eq!(zone.refreshing_count(), 0);
    assert_eq!(
        CacheZone::global_refresh_count(),
        baseline,
        "Drop guard-а возвращает глобальный слот"
    );
    let again = super::cache::acquire_cache_refresh(&zone, "key-0");
    assert!(again.is_some(), "после освобождения слот снова доступен");
}

#[tokio::test]
async fn cache_use_stale_invalid_header_only_matches_malformed_response() {
    let malformed = Arc::new(AtomicBool::new(false));
    let mock_malformed = Arc::clone(&malformed);
    let mock = Mock::run(move |mut socket, hits| {
        let malformed = Arc::clone(&mock_malformed);
        async move {
            let Some((head, _)) = read_message(&mut socket).await else {
                return;
            };
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            if malformed.load(Ordering::SeqCst) {
                let _ = socket.write_all(b"NOT-HTTP\r\n\r\n").await;
            } else {
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nv1.0",
                    )
                    .await;
            }
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&format!(
        "events {{ worker_connections 64; }}\n\
         http {{\n\
         proxy_cache_path {cache} keys_zone=one:1m inactive=30s;\n\
         server {{\n\
         listen 127.0.0.1:0;\n\
         location /inv {{\n\
         proxy_cache one; proxy_cache_valid 200 1s; proxy_cache_key $uri;\n\
         proxy_cache_use_stale invalid_header;\n\
         add_header X-Cache-Status $upstream_cache_status always;\n\
         proxy_pass http://{mock};\n\
         }}\n\
         location /er {{\n\
         proxy_cache one; proxy_cache_valid 200 1s; proxy_cache_key $uri;\n\
         proxy_cache_use_stale error;\n\
         add_header X-Cache-Status $upstream_cache_status always;\n\
         proxy_pass http://{mock};\n\
         }}\n\
         }}\n\
         }}\n",
        mock = mock.addr
    ))
    .await;
    for path in ["/inv", "/er"] {
        let warm = ask(running.addr, &get_close(path)).await;
        assert!(warm.ends_with("v1.0"), "{warm}");
    }
    sleep(Duration::from_millis(1100)).await;
    malformed.store(true, Ordering::SeqCst);

    let invalid = ask(running.addr, &get_close("/inv")).await;
    assert_eq!(
        response_status(&invalid),
        200,
        "invalid_header должен отдать stale: {invalid}"
    );
    assert!(invalid.ends_with("v1.0"), "{invalid}");
    assert_eq!(
        response_header_values(&invalid, "x-cache-status"),
        vec!["STALE"],
        "{invalid}"
    );
    let error_only = ask(running.addr, &get_close("/er")).await;
    assert_eq!(
        response_status(&error_only),
        502,
        "error не должен матчить malformed response: {error_only}"
    );
    assert!(
        !error_only.ends_with("v1.0"),
        "без matching use_stale stale не отдаётся: {error_only}"
    );
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_revalidate_head_serves_empty_200_and_keeps_cached_body() {
    let calls = Arc::new(AtomicU32::new(0));
    let mock_calls = Arc::clone(&calls);
    let mock = Mock::run(move |mut socket, hits| {
        let calls = Arc::clone(&mock_calls);
        async move {
            let Some((head, _)) = read_message(&mut socket).await else {
                return;
            };
            let lower = head.to_ascii_lowercase();
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            calls.fetch_add(1, Ordering::SeqCst);
            let response = if lower.contains("if-none-match: \"v1\"") {
                "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nX-Revalidated: yes\r\nConnection: close\r\n\r\n"
            } else {
                "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nETag: \"v1\"\r\nLast-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\nConnection: close\r\n\r\npayload-v1"
            };
            let _ = socket.write_all(response.as_bytes()).await;
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_valid 200 1s;\n\
             proxy_cache_key $uri;\n\
             proxy_cache_revalidate on;\n\
             add_header X-Cache-Status $upstream_cache_status always;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let warm = ask(running.addr, &get_close("/h")).await;
    assert!(warm.ends_with("payload-v1"), "{warm}");
    sleep(Duration::from_millis(1100)).await;
    let head = ask(
        running.addr,
        "HEAD /h HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        head.starts_with("HTTP/1.1 200"),
        "HEAD revalidate должен вернуть исходный 200: {head}"
    );
    assert!(
        !head.contains("payload-v1"),
        "ответ на HEAD не должен содержать тела: {head}"
    );
    assert_eq!(
        response_header_values(&head, "x-cache-status"),
        vec!["REVALIDATED"],
        "{head}"
    );
    assert_eq!(
        response_header_values(&head, "content-length"),
        vec!["10"],
        "{head}"
    );
    let seen = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(
        seen[1]
            .to_ascii_lowercase()
            .contains("if-none-match: \"v1\""),
        "HEAD revalidate должен слать ETag кэша: {}",
        seen[1]
    );
    let get = ask(running.addr, &get_close("/h")).await;
    assert!(get.ends_with("payload-v1"), "{get}");
    assert_eq!(
        response_header_values(&get, "x-cache-status"),
        vec!["HIT"],
        "304 на HEAD должен продлить свежесть записи: {get}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}
