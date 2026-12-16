use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

struct Echo {
    addr: SocketAddr,
    hits: Arc<AtomicU32>,
    bytes: Arc<Mutex<Vec<u8>>>,
    stop: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl Echo {
    async fn tcp(echo: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        Self::spawn(addr, echo, listener)
    }

    fn spawn(addr: SocketAddr, echo: bool, listener: TcpListener) -> Self {
        let hits = Arc::new(AtomicU32::new(0));
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let stop = CancellationToken::new();
        let stop_task = stop.clone();
        let hits_task = Arc::clone(&hits);
        let bytes_task = Arc::clone(&bytes);
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = stop_task.cancelled() => break,
                    result = listener.accept() => result,
                };
                let Ok((mut socket, _)) = accepted else {
                    break;
                };
                hits_task.fetch_add(1, Ordering::SeqCst);
                if !echo {
                    continue;
                }
                let bytes_task = Arc::clone(&bytes_task);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match timeout(Duration::from_secs(2), socket.read(&mut buf)).await {
                            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
                            Ok(Ok(n)) => {
                                bytes_task
                                    .lock()
                                    .unwrap_or_else(|err| err.into_inner())
                                    .extend_from_slice(&buf[..n]);
                                if socket.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        Self {
            addr,
            hits,
            bytes,
            stop,
            task,
        }
    }

    async fn udp() -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let hits = Arc::new(AtomicU32::new(0));
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let stop = CancellationToken::new();
        let stop_task = stop.clone();
        let hits_task = Arc::clone(&hits);
        let bytes_task = Arc::clone(&bytes);
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let received = tokio::select! {
                    () = stop_task.cancelled() => break,
                    result = socket.recv_from(&mut buf) => result,
                };
                let Ok((n, peer)) = received else {
                    break;
                };
                hits_task.fetch_add(1, Ordering::SeqCst);
                bytes_task
                    .lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .extend_from_slice(&buf[..n]);
                let _ = socket.send_to(&buf[..n], peer).await;
            }
        });
        Self {
            addr,
            hits,
            bytes,
            stop,
            task,
        }
    }

    fn captured(&self) -> Vec<u8> {
        self.bytes
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    async fn shutdown(self) {
        self.stop.cancel();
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

fn stream_conf(body: &str) -> String {
    format!("events {{ worker_connections 64; }}\nstream {{\n{body}\n}}\n")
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

fn client_hello(host: &str) -> Vec<u8> {
    let name = host.as_bytes();
    let list_len = 3 + name.len();
    let ext_len = 2 + list_len;
    let extensions = 4 + ext_len;
    let mut hello = Vec::new();
    hello.extend_from_slice(&[0x03, 0x03]);
    hello.extend_from_slice(&[0x11; 32]);
    hello.push(0);
    hello.extend_from_slice(&[0x00, 0x02, 0x00, 0x2f]);
    hello.extend_from_slice(&[0x01, 0x00]);
    hello.extend_from_slice(&(extensions as u16).to_be_bytes());
    hello.extend_from_slice(&[0x00, 0x00]);
    hello.extend_from_slice(&(ext_len as u16).to_be_bytes());
    hello.extend_from_slice(&(list_len as u16).to_be_bytes());
    hello.push(0);
    hello.extend_from_slice(&(name.len() as u16).to_be_bytes());
    hello.extend_from_slice(name);
    let mut handshake = Vec::new();
    handshake.push(0x01);
    let len = hello.len();
    handshake.push((len >> 16) as u8);
    handshake.push((len >> 8) as u8);
    handshake.push(len as u8);
    handshake.extend_from_slice(&hello);
    let mut record = Vec::new();
    record.push(0x16);
    record.extend_from_slice(&[0x03, 0x01]);
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

async fn wait_bytes(echo: &Echo) -> Vec<u8> {
    let start = Instant::now();
    loop {
        let got = echo.captured();
        if !got.is_empty() || start.elapsed() > Duration::from_secs(3) {
            return got;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[test]
fn client_hello_sni_matches_builder() {
    let bytes = client_hello("App.Example");
    match look(&bytes) {
        Look::Found(Some(name)) => assert_eq!(name, "app.example"),
        other => panic!("sni не прочитан: {other:?}"),
    }
}

#[tokio::test]
async fn tcp_bytes_come_back_from_one_upstream() {
    let echo = Echo::tcp(true).await;
    let decoy = Echo::tcp(true).await;
    let text = stream_conf(&format!(
        "upstream backend {{ server {}; server {}; }}\nserver {{\nlisten 127.0.0.1:0;\nproxy_pass backend;\n}}\n",
        echo.addr, decoy.addr
    ));
    let running = Running::boot(&text).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let payload = b"only-this-upstream";
    client.write_all(payload).await.unwrap();
    let mut got = vec![0u8; payload.len()];
    timeout(Duration::from_secs(3), client.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, payload);
    assert!(echo.hits.load(Ordering::SeqCst) >= 1);
    assert_eq!(decoy.hits.load(Ordering::SeqCst), 0);
    running.stop().await;
    echo.shutdown().await;
    decoy.shutdown().await;
}

#[tokio::test]
async fn udp_datagram_comes_back() {
    let echo = Echo::udp().await;
    let text = stream_conf(&format!(
        "server {{\nlisten 127.0.0.1:0 udp;\nproxy_pass {};\n}}\n",
        echo.addr
    ));
    let running = Running::boot(&text).await;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let payload = b"one-udp";
    socket.send_to(payload, running.addr).await.unwrap();
    let mut buf = [0u8; 64];
    let (n, _) = timeout(Duration::from_secs(3), socket.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], payload);
    assert_eq!(echo.hits.load(Ordering::SeqCst), 1);
    running.stop().await;
    echo.shutdown().await;
}

#[tokio::test]
async fn accept_then_close_ends_client() {
    let upstream = Echo::tcp(false).await;
    let text = stream_conf(&format!(
        "server {{\nlisten 127.0.0.1:0;\nproxy_connect_timeout 2s;\nproxy_pass {};\n}}\n",
        upstream.addr
    ));
    let running = Running::boot(&text).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let write = client.write_all(b"ping").await;
    let mut buf = [0u8; 32];
    let read = timeout(Duration::from_secs(3), client.read(&mut buf)).await;
    let ended = write.is_err() || matches!(read, Ok(Ok(0)) | Ok(Err(_)));
    assert!(ended, "сессия не закрылась: write={write:?} read={read:?}");
    if let Ok(Ok(n)) = read {
        let text = String::from_utf8_lossy(&buf[..n]);
        assert!(!text.starts_with("HTTP"), "{text}");
    }
    running.stop().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn ssl_preread_selects_server_name() {
    let named = Echo::tcp(true).await;
    let fallback = Echo::tcp(true).await;
    let text = stream_conf(&format!(
        "server {{\nlisten 127.0.0.1:0 default_server;\nssl_preread on;\nproxy_pass {};\n}}\nserver {{\nlisten 127.0.0.1:0;\nssl_preread on;\nserver_name app.example;\nproxy_pass {};\n}}\n",
        fallback.addr, named.addr
    ));
    let running = Running::boot(&text).await;
    let hello = client_hello("app.example");
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client.write_all(&hello).await.unwrap();
    client.shutdown().await.unwrap();
    let got = wait_bytes(&named).await;
    assert_eq!(got, hello);
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(fallback.hits.load(Ordering::SeqCst), 0);
    running.stop().await;
    named.shutdown().await;
    fallback.shutdown().await;
}

#[tokio::test]
async fn proxy_v1_from_trusted_peer_changes_allow() {
    let echo = Echo::tcp(true).await;
    let text = stream_conf(&format!(
        "server {{\nlisten 127.0.0.1:0 proxy_protocol;\nset_real_ip_from 127.0.0.1;\nallow 203.0.113.5;\ndeny all;\nproxy_pass {};\n}}\n",
        echo.addr
    ));
    let running = Running::boot(&text).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let payload = b"trusted-byte";
    let mut wire = b"PROXY TCP4 203.0.113.5 127.0.0.1 40000 80\r\n".to_vec();
    wire.extend_from_slice(payload);
    client.write_all(&wire).await.unwrap();
    let mut got = vec![0u8; payload.len()];
    timeout(Duration::from_secs(3), client.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, payload);
    let seen = wait_bytes(&echo).await;
    assert_eq!(seen, payload);
    running.stop().await;
    echo.shutdown().await;
}

#[tokio::test]
async fn proxy_v1_from_untrusted_peer_closes() {
    let echo = Echo::tcp(true).await;
    let text = stream_conf(&format!(
        "server {{\nlisten 127.0.0.1:0 proxy_protocol;\nset_real_ip_from 198.51.100.1;\nallow 203.0.113.5;\ndeny all;\nproxy_protocol_timeout 2s;\nproxy_pass {};\n}}\n",
        echo.addr
    ));
    let running = Running::boot(&text).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let mut wire = b"PROXY TCP4 203.0.113.5 127.0.0.1 40000 80\r\n".to_vec();
    wire.extend_from_slice(b"trusted-byte");
    let _ = client.write_all(&wire).await;
    let mut buf = [0u8; 32];
    let read = timeout(Duration::from_secs(2), client.read(&mut buf)).await;
    assert!(
        matches!(read, Ok(Ok(0)) | Ok(Err(_))),
        "сессия не закрылась: {read:?}"
    );
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(echo.hits.load(Ordering::SeqCst), 0);
    running.stop().await;
    echo.shutdown().await;
}

#[test]
fn unix_paths_load() {
    let err = load_err(&stream_conf(
        "server { listen unix:/tmp/nginr-in.sock; proxy_pass unix:/tmp/nginr-up.sock; }\n",
    ));
    assert!(err.is_empty(), "{err}");
}

#[cfg(unix)]
#[tokio::test]
async fn unix_listen_and_proxy_pass_forward_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let up_path = dir.path().join("up.sock");
    let in_path = dir.path().join("in.sock");
    let listener = tokio::net::UnixListener::bind(&up_path).unwrap();
    let hits = Arc::new(AtomicU32::new(0));
    let seen = Arc::clone(&hits);
    let stop = CancellationToken::new();
    let stop_task = stop.clone();
    let echo = tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                () = stop_task.cancelled() => break,
                result = listener.accept() => result,
            };
            let Ok((mut socket, _)) = accepted else {
                break;
            };
            seen.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 256];
            let Ok(n) = socket.read(&mut buf).await else {
                continue;
            };
            let _ = socket.write_all(&buf[..n]).await;
        }
    });
    let text = stream_conf(&format!(
        "server {{ listen unix:{}; proxy_pass unix:{}; }}\n",
        in_path.display(),
        up_path.display()
    ));
    let running = Running::boot(&text).await;
    let mut client = tokio::net::UnixStream::connect(&in_path).await.unwrap();
    let payload = b"unix-bytes";
    client.write_all(payload).await.unwrap();
    let mut got = vec![0u8; payload.len()];
    timeout(Duration::from_secs(3), client.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, payload);
    assert!(hits.load(Ordering::SeqCst) >= 1);
    running.stop().await;
    stop.cancel();
    let _ = echo.await;
}

#[test]
fn unready_directive_fails_load() {
    let err = load_err(&stream_conf(
        "server { listen 127.0.0.1:9; proxy_download_rate 0; proxy_pass 127.0.0.1:9; }\n",
    ));
    assert!(err.contains("proxy_download_rate"), "{err}");
    assert!(err.contains("ещё не принимается"), "{err}");
}

#[test]
fn buffer_directive_is_unknown() {
    let err = load_err(&stream_conf(
        "server { listen 127.0.0.1:9; proxy_buffer_size 4k; proxy_pass 127.0.0.1:9; }\n",
    ));
    // proxy_buffer_size теперь известная HTTP-директива (PROXY-04), поэтому
    // в stream-блоке это «не в этом блоке», а не «неизвестная директива».
    assert!(err.contains("не в этом блоке"), "{err}");
    assert!(err.contains("proxy_buffer_size"), "{err}");
}

#[test]
fn proxy_pass_variable_requires_known_stream_variable() {
    let err = load_err(&stream_conf(
        "server { listen 127.0.0.1:9; proxy_pass 127.0.0.1:$port; }\n",
    ));
    assert!(
        err.contains("$port") && err.contains("ещё не принимается"),
        "{err}"
    );
    let ok =
        stream_conf("server { listen 127.0.0.1:9; set $port 9000; proxy_pass 127.0.0.1:$port; }\n");
    assert!(load_err(&ok).is_empty(), "{}", load_err(&ok));
}

#[test]
fn stream_upstream_does_not_see_http_upstream() {
    let err = load_err(
        "events {}\nhttp { upstream shared { server 127.0.0.1:9; } server { listen 127.0.0.1:9; location / { proxy_pass http://127.0.0.1:9; } } }\nstream { server { listen 127.0.0.1:9; proxy_pass shared; } }\n",
    );
    assert!(err.contains("нет upstream shared"), "{err}");
}
#[tokio::test]
async fn trace_stream_session_children_are_safe() {
    let echo = Echo::tcp(true).await;
    let text = stream_conf(&format!(
        "server {{ listen 127.0.0.1:0; proxy_pass {}; }}",
        echo.addr
    ));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = crate::config::load(&path).unwrap();
    let spec = config.stream.specs.into_iter().next().unwrap();
    let meta = Meta {
        proxy_protocol: spec.proxy_protocol,
        preread: spec.preread,
        seats: Arc::new(spec.seats),
        tls: None,
        handshake_timeout: Duration::from_secs(60),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let payload = b"password=STREAM-CANARY-TOKEN\r\n".to_vec();
    let sent = payload.clone();
    let client = tokio::spawn(async move {
        let mut socket = TcpStream::connect(addr).await.unwrap();
        socket.write_all(&sent).await.unwrap();
        let mut got = vec![0u8; sent.len()];
        socket.read_exact(&mut got).await.unwrap();
        assert_eq!(got, sent);
    });
    let (socket, peer) = listener.accept().await.unwrap();
    let incoming = Incoming::Tcp { socket, peer, meta };
    let shutdown = CancellationToken::new();
    let active = Arc::new(AtomicUsize::new(0));
    let (mut root, capture) = crate::trace::build_test_root("stream.session", 0, None, true, 0, 64);
    root.set_bool("background", true);
    root.set_str("network", "tcp");
    let root_span_id = root.context().span_id;
    let context = root.context();
    trace::in_context(context, async {
        drive(incoming, shutdown, active).await;
    })
    .await;
    root.finish_with("complete");
    timeout(Duration::from_secs(2), client)
        .await
        .unwrap()
        .unwrap();
    let echo_addr = echo.addr.to_string();
    echo.shutdown().await;
    let batches = capture.lock().unwrap_or_else(|err| err.into_inner());
    let spans = &batches[0].spans;
    let connect = spans
        .iter()
        .find(|span| span.name == "stream.connect")
        .expect("нет stream.connect");
    assert_eq!(connect.parent_span_id, Some(root_span_id));
    assert_eq!(connect.outcome, "complete");
    assert!(connect.attributes.iter().any(|attribute| {
        attribute.key == "upstream"
            && attribute.value == crate::trace::AttributeValue::Str(echo_addr.clone())
    }));
    for span in spans {
        for attribute in &span.attributes {
            let rendered = format!("{:?}", attribute.value);
            assert!(!rendered.contains("STREAM-CANARY"), "{attribute:?}");
            assert!(!rendered.contains("password"), "{attribute:?}");
        }
    }
}

#[tokio::test]
async fn trace_splice_counts_bytes_without_payload_attrs() {
    let (client, mut client_peer) = tokio::io::duplex(256);
    let (upstream, mut upstream_peer) = tokio::io::duplex(256);
    let payload = b"password=SPLICE-CANARY-TOKEN".to_vec();
    let stop = CancellationToken::new();
    let (mut root, capture) = crate::trace::build_test_root("stream.session", 0, None, true, 0, 64);
    let context = root.context();
    let result = trace::in_context(context, async {
        let (report, _, _) = tokio::join!(
            splice(
                client,
                Vec::new(),
                upstream,
                Duration::from_secs(2),
                &stop,
                true
            ),
            async {
                client_peer.write_all(&payload).await.unwrap();
                let mut got = vec![0u8; payload.len()];
                client_peer.read_exact(&mut got).await.unwrap();
                assert_eq!(got, payload);
                client_peer.shutdown().await.unwrap();
            },
            async {
                let mut got = vec![0u8; payload.len()];
                upstream_peer.read_exact(&mut got).await.unwrap();
                assert_eq!(got, payload);
                upstream_peer.write_all(&got).await.unwrap();
                upstream_peer.shutdown().await.unwrap();
            }
        );
        report
    })
    .await;
    assert_eq!(result.end.outcome, "complete");
    assert_eq!(result.bytes_tx, payload.len() as u64);
    assert_eq!(result.bytes_rx, payload.len() as u64);
    root.set_i64("bytes_tx", result.bytes_tx as i64);
    root.set_i64("bytes_rx", result.bytes_rx as i64);
    root.finish_with(result.end.outcome);
    let batches = capture.lock().unwrap_or_else(|err| err.into_inner());
    let spans = &batches[0].spans;
    assert!(spans.iter().any(|span| {
        span.name == "stream.session"
            && span.attributes.iter().any(|attribute| {
                attribute.key == "bytes_tx"
                    && attribute.value == crate::trace::AttributeValue::Int(payload.len() as i64)
            })
    }));
    for span in spans {
        for attribute in &span.attributes {
            assert!(!format!("{:?}", attribute.value).contains("SPLICE-CANARY"));
        }
    }
}

fn return_context(peer: SocketAddr, local: Option<SocketAddr>) -> ReturnContext<'static> {
    ReturnContext {
        peer,
        local,
        server_name: "app.example",
        sni: Some("sni.example"),
    }
}

#[test]
fn return_template_parses_and_expands_stream_variables() {
    let peer: SocketAddr = "203.0.113.9:41234".parse().unwrap();
    let local: SocketAddr = "198.51.100.7:8443".parse().unwrap();
    let context = return_context(peer, Some(local));
    let parsed = ReturnText::parse(
        "$remote_addr:$remote_port $server_addr:$server_port $server_name $ssl_preread_server_name",
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(parsed.expand(&context)).unwrap(),
        "203.0.113.9:41234 198.51.100.7:8443 app.example sni.example"
    );
    assert_eq!(
        ReturnText::parse("${remote_addr}/x")
            .unwrap()
            .expand(&context),
        b"203.0.113.9/x"
    );
    let empty = ReturnText::parse("").unwrap();
    assert!(empty.expand(&context).is_empty());
    let no_local = return_context(peer, None);
    assert_eq!(
        ReturnText::parse("[$server_addr]:$server_port")
            .unwrap()
            .expand(&no_local),
        b"[]:"
    );
    let no_sni = ReturnContext {
        sni: None,
        ..context
    };
    assert!(ReturnText::parse("$ssl_preread_server_name")
        .unwrap()
        .expand(&no_sni)
        .is_empty());
    for bad in [
        "$",
        "$1",
        "$ nope",
        "${remote_addr",
        "${}",
        "$http_host",
        "$upstream_addr",
        "$arg_x",
    ] {
        assert!(ReturnText::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn return_config_validation_is_explicit() {
    let duplicate = load_err(&stream_conf(
        "server { listen 127.0.0.1:9; return \"a\"; return \"b\"; }",
    ));
    assert!(duplicate.contains("return повторяется"), "{duplicate}");
    for order in [
        "server { listen 127.0.0.1:9; proxy_pass 127.0.0.1:9; return \"a\"; }",
        "server { listen 127.0.0.1:9; return \"a\"; proxy_pass 127.0.0.1:9; }",
    ] {
        let err = load_err(&stream_conf(order));
        assert!(
            err.contains("proxy_pass") && err.contains("return"),
            "{err}"
        );
    }
    for bad in [
        "server { listen 127.0.0.1:9; }",
        "server { listen 127.0.0.1:9; return; }",
        "server { listen 127.0.0.1:9; return a b; }",
        "server { listen 127.0.0.1:9; return \"a\" \"b\"; }",
        "server { listen 127.0.0.1:9; return \"$unknown\"; }",
        "server { listen 127.0.0.1:9; return \"$http_host\"; }",
        "server { listen 127.0.0.1:9; return \"$upstream_addr\"; }",
        "server { listen 127.0.0.1:9; return \"$1\"; }",
        "server { listen 127.0.0.1:9; return \"${remote_addr\"; }",
        "return \"a\";",
    ] {
        let err = load_err(&stream_conf(bad));
        assert!(!err.is_empty(), "accepted: {bad}");
    }
    for ok in [
        "server { listen 127.0.0.1:9; return \"hello world\"; }",
        "server { listen 127.0.0.1:9; return \"\"; }",
        "server { listen 127.0.0.1:9; return \"$remote_addr$remote_port$server_addr$server_port$server_name$ssl_preread_server_name\"; }",
        "server { listen 127.0.0.1:9; return \"\"; proxy_timeout 2s; ssl_preread on; allow 127.0.0.1; }",
    ] {
        let err = load_err(&stream_conf(ok));
        assert!(err.is_empty(), "{ok}: {err}");
    }
}

#[tokio::test]
async fn tcp_return_literal_closes_without_upstream_connect() {
    let unused = Echo::tcp(false).await;
    let text = stream_conf(&format!(
        "upstream unused {{ server {}; }}\nserver {{ listen 127.0.0.1:0; return \"hello world\"; }}\n",
        unused.addr
    ));
    let running = Running::boot(&text).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let mut got = Vec::new();
    timeout(Duration::from_secs(3), client.read_to_end(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, b"hello world");

    // Данные клиента, присланные до ответа, не мешают доставке и FIN:
    // непрочитанный входной буфер не должен превращать закрытие в RST.
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client.write_all(b"ignored request").await.unwrap();
    let mut got = Vec::new();
    timeout(Duration::from_secs(3), client.read_to_end(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, b"hello world");
    assert_eq!(unused.hits.load(Ordering::SeqCst), 0);
    running.stop().await;
    unused.shutdown().await;
}

#[tokio::test]
async fn tcp_return_expands_connection_variables() {
    let text = stream_conf(
        "server { listen 127.0.0.1:0; server_name App.Example; \
         return \"$remote_addr|$remote_port|$server_addr|$server_port|$server_name|$ssl_preread_server_name\"; }",
    );
    let running = Running::boot(&text).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let local = client.local_addr().unwrap();
    let mut got = Vec::new();
    timeout(Duration::from_secs(3), client.read_to_end(&mut got))
        .await
        .unwrap()
        .unwrap();
    let expected = format!(
        "{}|{}|{}|{}|app.example|",
        local.ip(),
        local.port(),
        running.addr.ip(),
        running.addr.port()
    );
    assert_eq!(got, expected.as_bytes());
    running.stop().await;
}

#[tokio::test]
async fn tcp_return_handles_concurrent_clients() {
    let running = Running::boot(&stream_conf(
        "server { listen 127.0.0.1:0; return \"pong:$remote_port\"; }",
    ))
    .await;
    let mut tasks = Vec::new();
    for _ in 0..24 {
        let addr = running.addr;
        tasks.push(tokio::spawn(async move {
            let mut client = TcpStream::connect(addr).await.unwrap();
            let local = client.local_addr().unwrap();
            let mut got = Vec::new();
            timeout(Duration::from_secs(5), client.read_to_end(&mut got))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(got, format!("pong:{}", local.port()).into_bytes());
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    running.stop().await;
}

#[tokio::test]
async fn tcp_return_empty_value_and_unicode_bytes() {
    let empty = Running::boot(&stream_conf("server { listen 127.0.0.1:0; return \"\"; }")).await;
    let mut client = TcpStream::connect(empty.addr).await.unwrap();
    let mut got = Vec::new();
    timeout(Duration::from_secs(3), client.read_to_end(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert!(got.is_empty());
    empty.stop().await;

    let value = "Привет, мир! ✓";
    let text = stream_conf(&format!(
        "server {{ listen 127.0.0.1:0; return \"{value}\"; }}"
    ));
    let running = Running::boot(&text).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let mut got = Vec::new();
    timeout(Duration::from_secs(3), client.read_to_end(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, value.as_bytes());
    assert_eq!(got.len(), value.len());
    running.stop().await;
}

#[tokio::test]
async fn tcp_return_applies_access_rules_before_reply() {
    let denied = Running::boot(&stream_conf(
        "server { listen 127.0.0.1:0; allow 203.0.113.5; deny all; return \"secret\"; }",
    ))
    .await;
    let mut client = TcpStream::connect(denied.addr).await.unwrap();
    let mut got = Vec::new();
    timeout(Duration::from_secs(3), client.read_to_end(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert!(
        got.is_empty(),
        "access denied must not leak the return value"
    );
    denied.stop().await;

    let allowed = Running::boot(&stream_conf(
        "server { listen 127.0.0.1:0; allow 127.0.0.1; deny all; return \"allowed\"; }",
    ))
    .await;
    let mut client = TcpStream::connect(allowed.addr).await.unwrap();
    let mut got = Vec::new();
    timeout(Duration::from_secs(3), client.read_to_end(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, b"allowed");
    allowed.stop().await;
}

#[tokio::test]
async fn tcp_return_with_ssl_preread_replies_plaintext_after_hello() {
    let text = stream_conf(
        "server { listen 127.0.0.1:0 default_server; ssl_preread on; return \"default\"; }\n\
         server { listen 127.0.0.1:0; ssl_preread on; server_name primary.test app.example; \
         return \"tls:$server_name:$ssl_preread_server_name\"; }",
    );
    let running = Running::boot(&text).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(&client_hello("app.example"))
        .await
        .unwrap();
    let mut got = Vec::new();
    timeout(Duration::from_secs(3), client.read_to_end(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, b"tls:primary.test:app.example");

    let mut other = TcpStream::connect(running.addr).await.unwrap();
    other
        .write_all(&client_hello("other.example"))
        .await
        .unwrap();
    let mut got = Vec::new();
    timeout(Duration::from_secs(3), other.read_to_end(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, b"default");
    running.stop().await;
}

#[tokio::test]
async fn udp_return_expands_variables_without_upstream() {
    let unused = Echo::udp().await;
    let text = stream_conf(&format!(
        "upstream unused {{ server {}; }}\nserver {{ listen 127.0.0.1:0 udp; server_name udp.example; \
         return \"pong $remote_addr:$remote_port $server_addr:$server_port $server_name\"; }}\n",
        unused.addr
    ));
    let running = Running::boot(&text).await;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let local = socket.local_addr().unwrap();
    let expected = format!(
        "pong {}:{} {}:{} udp.example",
        local.ip(),
        local.port(),
        running.addr.ip(),
        running.addr.port()
    );
    for payload in [&b"ping"[..], &b"again"[..]] {
        socket.send_to(payload, running.addr).await.unwrap();
        let mut buf = vec![0u8; 256];
        let (n, _) = timeout(Duration::from_secs(3), socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], expected.as_bytes());
    }
    assert_eq!(unused.hits.load(Ordering::SeqCst), 0);
    running.stop().await;
    unused.shutdown().await;

    let denied = Running::boot(&stream_conf(
        "server { listen 127.0.0.1:0 udp; allow 203.0.113.5; deny all; return \"secret\"; }",
    ))
    .await;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.send_to(b"ping", denied.addr).await.unwrap();
    let mut buf = [0u8; 64];
    let received = timeout(Duration::from_millis(300), socket.recv_from(&mut buf)).await;
    assert!(
        received.is_err(),
        "access denied must not answer a datagram"
    );
    denied.stop().await;
}

// ---------------------------------------------------------------------------
// P2-04a: stream TLS termination (`listen ... ssl`) and `proxy_ssl` upstream.

use std::path::{Path, PathBuf};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::RootCertStore;
use tokio_rustls::{TlsAcceptor, TlsConnector};

fn tls_path(path: &Path) -> String {
    path.display().to_string().replace('\\', "/")
}

struct Ca {
    params: rcgen::CertificateParams,
    key: rcgen::KeyPair,
    pem: PathBuf,
    der: CertificateDer<'static>,
}

fn make_ca(dir: &Path, stem: &str) -> Ca {
    let mut params = rcgen::CertificateParams::new(vec![format!("{stem}.test")]).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    let pem = dir.join(format!("{stem}.ca.pem"));
    std::fs::write(&pem, cert.pem()).unwrap();
    Ca {
        der: CertificateDer::from(cert.der().to_vec()),
        params,
        key,
        pem,
    }
}

fn issue_server(
    ca: &Ca,
    dir: &Path,
    stem: &str,
    names: &[&str],
) -> (PathBuf, PathBuf, CertificateDer<'static>) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(
        names
            .iter()
            .map(|name| name.to_string())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let issuer = rcgen::Issuer::from_params(&ca.params, &ca.key);
    let cert = params.signed_by(&key, &issuer).unwrap();
    let cert_path = dir.join(format!("{stem}.cert.pem"));
    let key_path = dir.join(format!("{stem}.key.pem"));
    std::fs::write(&cert_path, cert.pem()).unwrap();
    std::fs::write(&key_path, key.serialize_pem()).unwrap();
    (
        cert_path,
        key_path,
        CertificateDer::from(cert.der().to_vec()),
    )
}

fn self_signed_server(
    dir: &Path,
    stem: &str,
    names: &[&str],
) -> (PathBuf, PathBuf, CertificateDer<'static>) {
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(
        names
            .iter()
            .map(|name| name.to_string())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let cert = params.self_signed(&key).unwrap();
    let cert_path = dir.join(format!("{stem}.cert.pem"));
    let key_path = dir.join(format!("{stem}.key.pem"));
    std::fs::write(&cert_path, cert.pem()).unwrap();
    std::fs::write(&key_path, key.serialize_pem()).unwrap();
    (
        cert_path,
        key_path,
        CertificateDer::from(cert.der().to_vec()),
    )
}

struct ClientIdentity {
    der: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    cert_path: PathBuf,
    key_path: PathBuf,
}

fn issue_client_identity(ca: &Ca, dir: &Path, stem: &str, serial: Option<u64>) -> ClientIdentity {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec![format!("{stem}.client")]).unwrap();
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    params.serial_number = serial.map(rcgen::SerialNumber::from);
    let issuer = rcgen::Issuer::from_params(&ca.params, &ca.key);
    let cert = params.signed_by(&key, &issuer).unwrap();
    let cert_path = dir.join(format!("{stem}.client.cert.pem"));
    let key_path = dir.join(format!("{stem}.client.key.pem"));
    std::fs::write(&cert_path, cert.pem()).unwrap();
    std::fs::write(&key_path, key.serialize_pem()).unwrap();
    ClientIdentity {
        der: CertificateDer::from(cert.der().to_vec()),
        key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        cert_path,
        key_path,
    }
}

fn make_crl(ca: &Ca, dir: &Path, revoked: Option<u64>) -> PathBuf {
    let issuer = rcgen::Issuer::from_params(&ca.params, &ca.key);
    let revoked_certs = revoked
        .map(|serial| rcgen::RevokedCertParams {
            serial_number: rcgen::SerialNumber::from(serial),
            revocation_time: rcgen::date_time_ymd(2025, 1, 1),
            reason_code: Some(rcgen::RevocationReason::KeyCompromise),
            invalidity_date: None,
        })
        .into_iter()
        .collect();
    let params = rcgen::CertificateRevocationListParams {
        this_update: rcgen::date_time_ymd(2025, 1, 1),
        next_update: rcgen::date_time_ymd(2035, 1, 1),
        crl_number: rcgen::SerialNumber::from(1u64),
        issuing_distribution_point: None,
        revoked_certs,
        key_identifier_method: rcgen::KeyIdMethod::Sha256,
    };
    let crl = params.signed_by(&issuer).unwrap();
    let path = dir.join("ca.crl.pem");
    std::fs::write(&path, crl.pem().unwrap()).unwrap();
    path
}

fn roots_of(ders: &[&CertificateDer<'static>]) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    for der in ders {
        roots.add((*der).clone()).unwrap();
    }
    roots
}

fn tls_client_config(
    roots: RootCertStore,
    identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
    alpn: &[&[u8]],
) -> Arc<rustls::ClientConfig> {
    let builder = rustls::ClientConfig::builder_with_provider(crate::tls::ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots);
    let mut config = match identity {
        Some((certs, key)) => builder.with_client_auth_cert(certs, key).unwrap(),
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = alpn.iter().map(|item| item.to_vec()).collect();
    Arc::new(config)
}

async fn tls_dial(
    addr: SocketAddr,
    config: Arc<rustls::ClientConfig>,
    name: &str,
) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(addr).await?;
    let connector = TlsConnector::from(config);
    let name = ServerName::try_from(name.to_string())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "server name"))?;
    match timeout(Duration::from_secs(3), connector.connect(name, tcp)).await {
        Ok(result) => result,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "tls handshake timeout",
        )),
    }
}

async fn echo_over_tls(
    addr: SocketAddr,
    config: Arc<rustls::ClientConfig>,
    name: &str,
    payload: &[u8],
) -> std::io::Result<Vec<u8>> {
    let mut stream = tls_dial(addr, config, name).await?;
    stream.write_all(payload).await?;
    let mut got = vec![0u8; payload.len()];
    timeout(Duration::from_secs(3), stream.read_exact(&mut got))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "echo timeout"))??;
    Ok(got)
}

/// Проверка отказа TLS до приложения. В TLS 1.3 клиент может завершить свою
/// половину рукопожатия раньше, чем получит alert сервера (например,
/// `ssl_verify_client on` без сертификата), поэтому после dial пробуем
/// прочитать данные: отказ = ошибка/EOF, а не успешный обмен.
async fn tls_rejected(addr: SocketAddr, config: Arc<rustls::ClientConfig>, name: &str) -> bool {
    match tls_dial(addr, config, name).await {
        Err(_) => true,
        Ok(mut stream) => {
            let _ = stream.write_all(b"probe").await;
            let mut buf = [0u8; 32];
            matches!(
                timeout(Duration::from_secs(2), stream.read(&mut buf)).await,
                Ok(Ok(0)) | Ok(Err(_))
            )
        }
    }
}

/// Простой TLS-эхо backend: запоминает SNI/ALPN и принятые байты для
/// проверки `proxy_ssl_*` (никогда не отдаёт их вне своего теста).
struct TlsEcho {
    addr: SocketAddr,
    hits: Arc<AtomicU32>,
    bytes: Arc<Mutex<Vec<u8>>>,
    sni: Arc<Mutex<Vec<Option<String>>>>,
    alpn: Arc<Mutex<Vec<Option<Vec<u8>>>>>,
    stop: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl TlsEcho {
    async fn start(config: Arc<rustls::ServerConfig>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicU32::new(0));
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let sni = Arc::new(Mutex::new(Vec::new()));
        let alpn = Arc::new(Mutex::new(Vec::new()));
        let stop = CancellationToken::new();
        let stop_task = stop.clone();
        let hits_task = Arc::clone(&hits);
        let bytes_task = Arc::clone(&bytes);
        let sni_task = Arc::clone(&sni);
        let alpn_task = Arc::clone(&alpn);
        let task = tokio::spawn(async move {
            let acceptor = TlsAcceptor::from(config);
            loop {
                let accepted = tokio::select! {
                    () = stop_task.cancelled() => break,
                    result = listener.accept() => result,
                };
                let Ok((socket, _)) = accepted else {
                    break;
                };
                hits_task.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                let bytes_task = Arc::clone(&bytes_task);
                let sni_task = Arc::clone(&sni_task);
                let alpn_task = Arc::clone(&alpn_task);
                tokio::spawn(async move {
                    let Ok(Ok(mut tls)) =
                        timeout(Duration::from_secs(3), acceptor.accept(socket)).await
                    else {
                        return;
                    };
                    sni_task
                        .lock()
                        .unwrap_or_else(|err| err.into_inner())
                        .push(tls.get_ref().1.server_name().map(str::to_string));
                    alpn_task
                        .lock()
                        .unwrap_or_else(|err| err.into_inner())
                        .push(tls.get_ref().1.alpn_protocol().map(|item| item.to_vec()));
                    let mut buf = [0u8; 4096];
                    loop {
                        match timeout(Duration::from_secs(2), tls.read(&mut buf)).await {
                            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
                            Ok(Ok(n)) => {
                                bytes_task
                                    .lock()
                                    .unwrap_or_else(|err| err.into_inner())
                                    .extend_from_slice(&buf[..n]);
                                if tls.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        Self {
            addr,
            hits,
            bytes,
            sni,
            alpn,
            stop,
            task,
        }
    }

    fn captured(&self) -> Vec<u8> {
        self.bytes
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    async fn shutdown(self) {
        self.stop.cancel();
        let _ = self.task.await;
    }
}

fn backend_tls_config(
    ca: &Ca,
    dir: &Path,
    stem: &str,
    client_ca: Option<&Ca>,
    alpn: Vec<Vec<u8>>,
) -> Arc<rustls::ServerConfig> {
    let (cert, key, _) = issue_server(ca, dir, stem, &["backend.test"]);
    let setup = crate::tls::build(crate::tls::TlsRequest {
        identities: vec![crate::tls::Identity {
            names: vec!["backend.test".to_string()],
            default: true,
            cert,
            key,
        }],
        tls12: true,
        tls13: true,
        client_ca: client_ca.map(|ca| ca.pem.clone()),
        trusted_ca: None,
        verify_client: if client_ca.is_some() {
            crate::tls::ClientVerify::On
        } else {
            crate::tls::ClientVerify::Off
        },
        crl: None,
        http2: false,
        alpn: Some(alpn),
        ciphers: None,
        prefer_server_ciphers: false,
        curves: crate::tls::CurveChoice::Auto,
        sessions: crate::tls::SessionSettings::default(),
    })
    .unwrap();
    setup.config
}

fn load_config(text: &str) -> crate::config::Config {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    crate::config::load(&path).unwrap()
}

#[tokio::test]
async fn stream_tls_terminates_and_proxies_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_ca(dir.path(), "server-ca");
    let (cert, key, _) = issue_server(&ca, dir.path(), "front", &["localhost"]);
    let echo = Echo::tcp(true).await;
    let text = stream_conf(&format!(
        "server {{\nlisten 127.0.0.1:0 ssl;\nssl_certificate \"{}\";\nssl_certificate_key \"{}\";\nproxy_pass {};\n}}\n",
        tls_path(&cert),
        tls_path(&key),
        echo.addr
    ));
    let running = Running::boot(&text).await;
    let config = tls_client_config(roots_of(&[&ca.der]), None, &[]);
    let got = echo_over_tls(running.addr, config, "localhost", b"stream-tls-roundtrip")
        .await
        .unwrap();
    assert_eq!(got, b"stream-tls-roundtrip");
    assert!(echo.hits.load(Ordering::SeqCst) >= 1);
    assert_eq!(echo.captured(), b"stream-tls-roundtrip");

    // Открытый текст на TLS-порт не должен дойти до backend.
    let hits_before = echo.hits.load(Ordering::SeqCst);
    let mut plain = TcpStream::connect(running.addr).await.unwrap();
    plain.write_all(b"plaintext-not-tls").await.unwrap();
    let mut buf = [0u8; 256];
    let read = timeout(Duration::from_secs(2), plain.read(&mut buf)).await;
    let n = match read {
        Ok(Ok(n)) => n,
        Ok(Err(_)) => 0,
        Err(_) => panic!("plaintext session on ssl port was not closed"),
    };
    assert!(!buf[..n].windows(8).any(|window| window == b"plaintext"));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(echo.hits.load(Ordering::SeqCst), hits_before);
    running.stop().await;
    echo.shutdown().await;
}

#[tokio::test]
async fn stream_tls_return_sends_string_after_handshake() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_ca(dir.path(), "return-ca");
    let (cert, key, _) = issue_server(&ca, dir.path(), "return", &["localhost"]);
    let text = stream_conf(&format!(
        "server {{\nlisten 127.0.0.1:0 ssl;\nserver_name localhost;\nssl_certificate \"{}\";\nssl_certificate_key \"{}\";\nreturn \"tls-return-$server_name\";\n}}\n",
        tls_path(&cert),
        tls_path(&key)
    ));
    let running = Running::boot(&text).await;
    let mut stream = tls_dial(
        running.addr,
        tls_client_config(roots_of(&[&ca.der]), None, &[]),
        "localhost",
    )
    .await
    .unwrap();
    let mut got = Vec::new();
    timeout(Duration::from_secs(3), stream.read_to_end(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, b"tls-return-localhost");
    running.stop().await;
}

#[tokio::test]
async fn stream_tls_sni_selects_certificate_and_server() {
    let dir = tempfile::tempdir().unwrap();
    // У alpha есть SAN unknown.example: так проверяется fallback на
    // default_server при неизвестном SNI (клиент всё ещё сверяет имя).
    let (alpha_cert, alpha_key, alpha_der) =
        self_signed_server(dir.path(), "alpha", &["alpha.example", "unknown.example"]);
    let (beta_cert, beta_key, beta_der) = self_signed_server(dir.path(), "beta", &["beta.example"]);
    let text = stream_conf(&format!(
        "server {{\nlisten 127.0.0.1:0 ssl default_server;\nserver_name alpha.example;\nssl_certificate \"{}\";\nssl_certificate_key \"{}\";\nreturn \"alpha\";\n}}\nserver {{\nlisten 127.0.0.1:0 ssl;\nserver_name beta.example;\nssl_certificate \"{}\";\nssl_certificate_key \"{}\";\nreturn \"beta\";\n}}\n",
        tls_path(&alpha_cert),
        tls_path(&alpha_key),
        tls_path(&beta_cert),
        tls_path(&beta_key)
    ));
    let running = Running::boot(&text).await;
    let roots = roots_of(&[&alpha_der, &beta_der]);
    for (sni, expected_cert, expected_body) in [
        ("alpha.example", &alpha_der, "alpha"),
        ("beta.example", &beta_der, "beta"),
        ("unknown.example", &alpha_der, "alpha"),
    ] {
        let mut stream = tls_dial(
            running.addr,
            tls_client_config(roots.clone(), None, &[]),
            sni,
        )
        .await
        .unwrap();
        let leaves = stream.get_ref().1.peer_certificates().unwrap();
        assert_eq!(leaves[0].as_ref(), expected_cert.as_ref(), "SNI {sni}");
        let mut got = Vec::new();
        timeout(Duration::from_secs(3), stream.read_to_end(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, expected_body.as_bytes(), "seat for SNI {sni}");
    }
    running.stop().await;
}

#[tokio::test]
async fn stream_tls_verify_client_on_optional_and_crl() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_ca(dir.path(), "mtls-ca");
    let (cert, key, _) = issue_server(&ca, dir.path(), "mtls", &["localhost"]);
    let echo = Echo::tcp(true).await;
    let good = issue_client_identity(&ca, dir.path(), "good", Some(4002));
    let revoked = issue_client_identity(&ca, dir.path(), "revoked", Some(4001));
    let crl = make_crl(&ca, dir.path(), Some(4001));
    let base = format!(
        "server {{\nlisten 127.0.0.1:0 ssl;\nserver_name localhost;\nssl_certificate \"{}\";\nssl_certificate_key \"{}\";\nssl_trusted_certificate \"{}\";\nproxy_pass {};\n",
        tls_path(&cert),
        tls_path(&key),
        tls_path(&ca.pem),
        echo.addr
    );

    // on: без сертификата и с чужим сертификатом рукопожатие падает до backend.
    let text = stream_conf(&format!("{base}ssl_verify_client on;\n}}\n"));
    let running = Running::boot(&text).await;
    let roots = roots_of(&[&ca.der]);
    assert!(
        tls_rejected(
            running.addr,
            tls_client_config(roots.clone(), None, &[]),
            "localhost",
        )
        .await,
        "verify_client on accepted anonymous"
    );
    let stranger = {
        let other = make_ca(dir.path(), "other-ca");
        issue_client_identity(&other, dir.path(), "stranger", None)
    };
    assert!(
        tls_rejected(
            running.addr,
            tls_client_config(
                roots.clone(),
                Some((vec![stranger.der.clone()], stranger.key.clone_key())),
                &[],
            ),
            "localhost",
        )
        .await,
        "verify_client on accepted a foreign CA"
    );
    assert_eq!(echo.hits.load(Ordering::SeqCst), 0);
    // Валидный mTLS-клиент проходит и данные идут в обе стороны.
    let got = echo_over_tls(
        running.addr,
        tls_client_config(
            roots.clone(),
            Some((vec![good.der.clone()], good.key.clone_key())),
            &[],
        ),
        "localhost",
        b"mtls-required",
    )
    .await
    .unwrap();
    assert_eq!(got, b"mtls-required");
    running.stop().await;

    // optional: анонимный клиент допускается, но невалидный сертификат — нет.
    let text = stream_conf(&format!("{base}ssl_verify_client optional;\n}}\n"));
    let running = Running::boot(&text).await;
    let got = echo_over_tls(
        running.addr,
        tls_client_config(roots.clone(), None, &[]),
        "localhost",
        b"mtls-optional",
    )
    .await
    .unwrap();
    assert_eq!(got, b"mtls-optional");
    assert_eq!(echo.captured(), b"mtls-requiredmtls-optional");
    assert!(
        tls_rejected(
            running.addr,
            tls_client_config(
                roots.clone(),
                Some((vec![stranger.der.clone()], stranger.key.clone_key())),
                &[],
            ),
            "localhost",
        )
        .await,
        "optional accepted a foreign CA"
    );
    running.stop().await;

    // CRL: отозванный валидный-по-цепочке клиент отвергается.
    let text = stream_conf(&format!(
        "{base}ssl_verify_client on;\nssl_crl \"{}\";\n}}\n",
        tls_path(&crl)
    ));
    let running = Running::boot(&text).await;
    assert!(
        tls_rejected(
            running.addr,
            tls_client_config(
                roots,
                Some((vec![revoked.der.clone()], revoked.key.clone_key())),
                &[],
            ),
            "localhost",
        )
        .await,
        "revoked client was accepted"
    );
    running.stop().await;
    echo.shutdown().await;
}

#[tokio::test]
async fn stream_tls_handshake_timeout_closes_without_backend_connect() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_ca(dir.path(), "timeout-ca");
    let (cert, key, _) = issue_server(&ca, dir.path(), "timeout", &["localhost"]);
    let echo = Echo::tcp(true).await;
    let text = stream_conf(&format!(
        "server {{\nlisten 127.0.0.1:0 ssl;\nssl_certificate \"{}\";\nssl_certificate_key \"{}\";\nssl_handshake_timeout 200ms;\nproxy_pass {};\n}}\n",
        tls_path(&cert),
        tls_path(&key),
        echo.addr
    ));
    let running = Running::boot(&text).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let started = Instant::now();
    let mut buf = [0u8; 64];
    let read = timeout(Duration::from_secs(2), client.read(&mut buf)).await;
    assert!(
        matches!(read, Ok(Ok(0)) | Ok(Err(_))),
        "stalled handshake was not closed: {read:?}"
    );
    assert!(started.elapsed() >= Duration::from_millis(100));
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(echo.hits.load(Ordering::SeqCst), 0);
    running.stop().await;
    echo.shutdown().await;
}

#[tokio::test]
async fn stream_proxy_ssl_verifies_upstream_and_sends_sni() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_ca(dir.path(), "backend-ca");
    let backend = TlsEcho::start(backend_tls_config(
        &ca,
        dir.path(),
        "backend",
        None,
        Vec::new(),
    ))
    .await;
    let text = stream_conf(&format!(
        "proxy_ssl on;\nproxy_ssl_trusted_certificate \"{}\";\nproxy_ssl_name backend.test;\nproxy_ssl_server_name on;\nserver {{\nlisten 127.0.0.1:0;\nproxy_pass {};\n}}\n",
        tls_path(&ca.pem),
        backend.addr
    ));
    let running = Running::boot(&text).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let payload = b"encrypted-upstream";
    client.write_all(payload).await.unwrap();
    let mut got = vec![0u8; payload.len()];
    timeout(Duration::from_secs(3), client.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, payload);
    assert_eq!(backend.captured(), payload);
    assert_eq!(
        backend.sni.lock().unwrap_or_else(|err| err.into_inner())[0].as_deref(),
        Some("backend.test")
    );
    // Без proxy_ssl_alpn клиент stream не предлагает HTTP ALPN.
    assert!(backend.alpn.lock().unwrap_or_else(|err| err.into_inner())[0].is_none());
    running.stop().await;
    backend.shutdown().await;
}

#[tokio::test]
async fn stream_proxy_ssl_rejects_wrong_name_and_untrusted_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_ca(dir.path(), "reject-ca");
    let other = make_ca(dir.path(), "wrong-ca");
    let backend = TlsEcho::start(backend_tls_config(
        &ca,
        dir.path(),
        "backend",
        None,
        Vec::new(),
    ))
    .await;
    let roots_for_client =
        |ca: &Ca| format!("proxy_ssl_trusted_certificate \"{}\";\n", tls_path(&ca.pem));
    let cases = [
        // Чужой trusted CA: цепочка не проходит проверку.
        format!(
            "proxy_ssl on;\n{}proxy_ssl_name backend.test;\nproxy_ssl_server_name on;\nserver {{ listen 127.0.0.1:0; proxy_pass {}; }}\n",
            roots_for_client(&other),
            backend.addr
        ),
        // Верный CA, но имя не совпадает с сертификатом backend.
        format!(
            "proxy_ssl on;\n{}proxy_ssl_name wrong.test;\nproxy_ssl_server_name on;\nserver {{ listen 127.0.0.1:0; proxy_pass {}; }}\n",
            roots_for_client(&ca),
            backend.addr
        ),
    ];
    for body in cases {
        let running = Running::boot(&stream_conf(&body)).await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        client.write_all(b"must-not-leak").await.unwrap();
        let mut buf = [0u8; 64];
        let read = timeout(Duration::from_secs(2), client.read(&mut buf)).await;
        let n = match read {
            Ok(Ok(n)) => n,
            Ok(Err(_)) => 0,
            Err(_) => panic!("failed proxy_ssl handshake did not close client"),
        };
        assert_eq!(n, 0, "data leaked to failed TLS upstream: {:?}", &buf[..n]);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(backend.captured().is_empty(), "backend received payload");
        running.stop().await;
    }

    // verify off (небезопасно, с предупреждением) принимает тот же backend
    // даже при несовпадающем имени и без trusted CA.
    let running = Running::boot(&stream_conf(&format!(
        "proxy_ssl on;\nproxy_ssl_verify off;\nproxy_ssl_name wrong.test;\nserver {{ listen 127.0.0.1:0; proxy_pass {}; }}\n",
        backend.addr
    )))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client.write_all(b"verify-off").await.unwrap();
    let mut got = vec![0u8; 10];
    timeout(Duration::from_secs(3), client.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, b"verify-off");
    assert!(backend.hits.load(Ordering::SeqCst) >= 1);
    running.stop().await;
    backend.shutdown().await;
}

#[tokio::test]
async fn stream_proxy_ssl_mtls_and_alpn() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_ca(dir.path(), "proxy-mtls-ca");
    let backend = TlsEcho::start(backend_tls_config(
        &ca,
        dir.path(),
        "backend",
        Some(&ca),
        vec![b"backend-proto".to_vec()],
    ))
    .await;
    let identity = issue_client_identity(&ca, dir.path(), "front", None);
    let with_cert = format!(
        "proxy_ssl on;\nproxy_ssl_trusted_certificate \"{}\";\nproxy_ssl_name backend.test;\nproxy_ssl_server_name on;\nproxy_ssl_certificate \"{}\";\nproxy_ssl_certificate_key \"{}\";\nproxy_ssl_alpn backend-proto;\nserver {{ listen 127.0.0.1:0; proxy_pass {}; }}\n",
        tls_path(&ca.pem),
        tls_path(&identity.cert_path),
        tls_path(&identity.key_path),
        backend.addr
    );
    let running = Running::boot(&stream_conf(&with_cert)).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client.write_all(b"proxy-mtls-alpn").await.unwrap();
    let mut got = vec![0u8; 15];
    timeout(Duration::from_secs(3), client.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, b"proxy-mtls-alpn");
    assert_eq!(
        backend.alpn.lock().unwrap_or_else(|err| err.into_inner())[0].as_deref(),
        Some(b"backend-proto".as_slice())
    );
    running.stop().await;

    // Без клиентского сертификата backend с mTLS отвергает рукопожатие.
    let without_cert = format!(
        "proxy_ssl on;\nproxy_ssl_trusted_certificate \"{}\";\nproxy_ssl_name backend.test;\nproxy_ssl_server_name on;\nserver {{ listen 127.0.0.1:0; proxy_pass {}; }}\n",
        tls_path(&ca.pem),
        backend.addr
    );
    let running = Running::boot(&stream_conf(&without_cert)).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client.write_all(b"no-cert").await.unwrap();
    let mut buf = [0u8; 32];
    let read = timeout(Duration::from_secs(2), client.read(&mut buf)).await;
    let n = match read {
        Ok(Ok(n)) => n,
        Ok(Err(_)) => 0,
        Err(_) => panic!("mTLS-less proxy_ssl did not close"),
    };
    assert_eq!(n, 0);
    running.stop().await;
    backend.shutdown().await;
}

#[tokio::test]
async fn stream_tls_alpn_is_negotiated_only_when_configured() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_ca(dir.path(), "alpn-ca");
    let (cert, key, _) = issue_server(&ca, dir.path(), "alpn", &["localhost"]);
    let text = stream_conf(&format!(
        "server {{\nlisten 127.0.0.1:0 ssl;\nssl_certificate \"{}\";\nssl_certificate_key \"{}\";\nssl_alpn stream-proto;\nreturn \"alpn\";\n}}\n",
        tls_path(&cert),
        tls_path(&key)
    ));
    let running = Running::boot(&text).await;
    let roots = roots_of(&[&ca.der]);
    let mut stream = tls_dial(
        running.addr,
        tls_client_config(roots.clone(), None, &[b"stream-proto"]),
        "localhost",
    )
    .await
    .unwrap();
    assert_eq!(
        stream.get_ref().1.alpn_protocol(),
        Some(b"stream-proto".as_slice())
    );
    let mut got = Vec::new();
    timeout(Duration::from_secs(3), stream.read_to_end(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, b"alpn");
    running.stop().await;

    // По умолчанию ssl_alpn не задан: сервер не согласовывает никакой ALPN.
    let text = stream_conf(&format!(
        "server {{\nlisten 127.0.0.1:0 ssl;\nssl_certificate \"{}\";\nssl_certificate_key \"{}\";\nreturn \"no-alpn\";\n}}\n",
        tls_path(&cert),
        tls_path(&key)
    ));
    let running = Running::boot(&text).await;
    let stream = tls_dial(
        running.addr,
        tls_client_config(roots, None, &[b"stream-proto"]),
        "localhost",
    )
    .await
    .unwrap();
    assert_eq!(stream.get_ref().1.alpn_protocol(), None);
    running.stop().await;
}

#[test]
fn stream_tls_parser_defaults_inheritance_and_proxy_ssl() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_ca(dir.path(), "parser-ca");
    let (cert, key, _) = issue_server(&ca, dir.path(), "parser", &["localhost"]);
    let client = issue_client_identity(&ca, dir.path(), "parser", None);
    let text = stream_conf(&format!(
        "ssl_certificate \"{}\";\nssl_certificate_key \"{}\";\nssl_protocols TLSv1.2;\nssl_handshake_timeout 5s;\nssl_session_cache builtin:16;\nssl_session_timeout 30s;\nssl_session_tickets off;\nproxy_ssl on;\nproxy_ssl_trusted_certificate \"{}\";\nproxy_ssl_name backend.test;\nproxy_ssl_server_name on;\nproxy_ssl_verify on;\nproxy_ssl_protocols TLSv1.2 TLSv1.3;\nproxy_ssl_session_reuse off;\nproxy_ssl_certificate \"{}\";\nproxy_ssl_certificate_key \"{}\";\nproxy_ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256;\nproxy_ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;\nserver {{\nlisten 127.0.0.1:0 ssl;\nserver_name inherited.test;\nproxy_pass 127.0.0.1:9;\n}}\nserver {{\nlisten 127.0.0.1:1 ssl;\nserver_name override.test;\nssl_protocols TLSv1.2 TLSv1.3;\nssl_handshake_timeout 2s;\nreturn \"ok\";\n}}\n",
        tls_path(&cert),
        tls_path(&key),
        tls_path(&ca.pem),
        tls_path(&client.cert_path),
        tls_path(&client.key_path)
    ));
    // proxy_ssl_ciphers повторно на одном уровне — ошибка duplicate.
    let err = load_err(&text);
    assert!(err.contains("proxy_ssl_ciphers повторяется"), "{err}");
    let ok = text.replace(
        "proxy_ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256;\nproxy_ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;\n",
        "proxy_ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256;\n",
    );
    let config = load_config(&ok);
    assert_eq!(config.stream.specs.len(), 2);
    assert!(config.stream.specs.iter().all(|spec| spec.tls.is_some()));
    assert_eq!(
        config.stream.specs[0].handshake_timeout,
        Duration::from_secs(5)
    );
    assert_eq!(
        config.stream.specs[1].handshake_timeout,
        Duration::from_secs(2)
    );
    assert!(config.stream.specs[0]
        .tls
        .as_ref()
        .unwrap()
        .config
        .alpn_protocols
        .is_empty());
    assert!(config.stream.specs[0].seats[0].virt.proxy_tls.is_some());

    // Значения по умолчанию: 60s на рукопожатие, proxy_ssl off, ALPN нет.
    let defaults = load_config(&stream_conf(&format!(
        "server {{ listen 127.0.0.1:0 ssl; ssl_certificate \"{}\"; ssl_certificate_key \"{}\"; return \"ok\"; }}",
        tls_path(&cert),
        tls_path(&key)
    )));
    assert_eq!(
        defaults.stream.specs[0].handshake_timeout,
        Duration::from_secs(60)
    );
    assert!(defaults.stream.specs[0].seats[0].virt.proxy_tls.is_none());
    assert!(defaults.stream.specs[0]
        .tls
        .as_ref()
        .unwrap()
        .config
        .alpn_protocols
        .is_empty());
}

#[test]
fn stream_tls_config_errors_are_explicit() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_ca(dir.path(), "errors-ca");
    let (cert, key, _) = issue_server(&ca, dir.path(), "errors", &["localhost"]);
    let c = tls_path(&cert);
    let k = tls_path(&key);
    let ca_path = tls_path(&ca.pem);
    let base = format!(
        "server {{ listen 127.0.0.1:9 ssl; ssl_certificate \"{c}\"; ssl_certificate_key \"{k}\"; "
    );
    let cases: Vec<(String, &str)> = vec![
        (
            "server { listen 127.0.0.1:9 udp ssl; proxy_pass 127.0.0.1:9; }".to_string(),
            "udp",
        ),
        (
            format!("{base}ssl_preread on; proxy_pass 127.0.0.1:9; }}"),
            "ssl_preread",
        ),
        (
            format!("{base}ssl_verify_client on; proxy_pass 127.0.0.1:9; }}"),
            "ssl_verify_client on|optional",
        ),
        (
            format!("{base}ssl_verify_client on; ssl_trusted_certificate \"{ca_path}\"; ssl_crl \"{ca_path}\"; proxy_pass 127.0.0.1:9; }}"),
            "",
        ),
        (
            format!("server {{ listen 127.0.0.1:9; ssl_certificate \"{c}\"; ssl_certificate_key \"{k}\"; proxy_pass 127.0.0.1:9; }}"),
            "ssl-директива без listen ssl",
        ),
        (
            format!("{base}ssl_password_file \"{ca_path}\"; proxy_pass 127.0.0.1:9; }}"),
            "не поддерживается",
        ),
        (
            format!("{base}ssl_certificate \"$cert\"; proxy_pass 127.0.0.1:9; }}"),
            "ssl_certificate",
        ),
        (
            format!("{base}ssl_handshake_timeout 0; proxy_pass 127.0.0.1:9; }}"),
            "больше 0",
        ),
        (
            format!("{base}ssl_protocols TLSv1.2; ssl_protocols TLSv1.3; proxy_pass 127.0.0.1:9; }}"),
            "повторяется",
        ),
        (
            "server { listen 127.0.0.1:9 udp; proxy_ssl on; proxy_pass 127.0.0.1:9; }".to_string(),
            "udp",
        ),
        (
            format!("server {{ listen 127.0.0.1:9 ssl; ssl_certificate \"{c}\"; ssl_certificate_key \"{k}\"; ssl_protocols TLSv1.2; proxy_pass 127.0.0.1:9; }}\nserver {{ listen 127.0.0.1:9 ssl; ssl_certificate \"{c}\"; ssl_certificate_key \"{k}\"; ssl_protocols TLSv1.3; proxy_pass 127.0.0.1:9; }}"),
            "ssl_protocols различается",
        ),
        (
            format!("server {{ listen 127.0.0.1:9 ssl; ssl_certificate \"{c}\"; ssl_certificate_key \"{k}\"; proxy_ssl_verify_depth 2; proxy_pass 127.0.0.1:9; }}"),
            "proxy_ssl_verify_depth",
        ),
        (
            format!("server {{ listen 127.0.0.1:9; proxy_ssl on; proxy_ssl_certificate \"{c}\"; proxy_pass 127.0.0.1:9; }}"),
            "задаются только вместе",
        ),
        (
            "server { listen 127.0.0.1:9; proxy_ssl on; proxy_pass unix:/tmp/nginr-stream-tls.sock; }"
                .to_string(),
            "unix:",
        ),
        (
            "server { listen 127.0.0.1:9; proxy_ssl on; proxy_ssl_name \"$host\"; proxy_pass 127.0.0.1:9; }"
                .to_string(),
            "proxy_ssl_name",
        ),
    ];
    for (body, needle) in cases {
        if needle.is_empty() {
            // CRL с PEM CA вместо CRL — ошибка загрузки TLS, не принятия.
            let err = load_err(&stream_conf(&body));
            assert!(!err.is_empty(), "accepted invalid crl: {body}");
            continue;
        }
        let err = load_err(&stream_conf(&body));
        assert!(
            !err.is_empty() && err.contains(needle),
            "case {body} -> {err:?} (want {needle:?})"
        );
    }
}

#[tokio::test]
async fn stream_proxy_ssl_group_retries_next_peer_after_handshake_failure() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_ca(dir.path(), "group-ca");
    let plain = Echo::tcp(true).await;
    let backend = TlsEcho::start(backend_tls_config(
        &ca,
        dir.path(),
        "backend",
        None,
        Vec::new(),
    ))
    .await;
    let text = stream_conf(&format!(
        "upstream backend {{ server {}; server {}; }}\nproxy_ssl on;\nproxy_ssl_trusted_certificate \"{}\";\nproxy_ssl_name backend.test;\nproxy_ssl_server_name on;\nserver {{ listen 127.0.0.1:0; proxy_pass backend; }}\n",
        plain.addr,
        backend.addr,
        tls_path(&ca.pem)
    ));
    let running = Running::boot(&text).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let payload = b"next-tls-peer";
    client.write_all(payload).await.unwrap();
    let mut got = vec![0u8; payload.len()];
    timeout(Duration::from_secs(3), client.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, payload);
    assert_eq!(backend.captured(), payload);
    // Первый peer (plain TCP) получил только ClientHello и не увидел payload:
    // рукопожатие завершилось ошибкой до передачи данных приложения.
    assert!(plain.hits.load(Ordering::SeqCst) >= 1);
    assert!(!plain
        .captured()
        .windows(payload.len())
        .any(|window| window == payload));
    running.stop().await;
    plain.shutdown().await;
    backend.shutdown().await;
}

#[test]
fn stream_map_geo_set_parser_accepts_chains_and_rejects_conflicts() {
    let ok = stream_conf(
        r#"
        map $ssl_preread_server_name $mapped {
            hostnames;
            volatile;
            default fallback;
            exact.test exact;
            *.example.com wild;
            prefix.* suffix;
            ~^cap([0-9]+)[.]test$ capture$1;
        }
        geo $remote_addr $ranged {
            ranges;
            volatile;
            default out;
            127.0.0.0-127.0.0.127 low;
        }
        geo $remote_addr $cidr {
            default out;
            127.0.0.1/32 host;
        }
        server {
            listen 127.0.0.1:9;
            set $first $mapped;
            set $first "$first/$ranged/$cidr";
            set $first "$first/late";
            set $backend 127.0.0.1:9000;
            proxy_pass 127.0.0.1:$backend;
        }
        "#,
    );
    assert!(load_err(&ok).is_empty(), "{}", load_err(&ok));

    // A repeated set is allowed (nginx rewrite creates a changeable variable),
    // but map/geo/set share one ownership namespace and may not collide.
    for bad in [
        "map $remote_addr $dupe { default a; }\nmap $remote_addr $dupe { default b; }\nserver { listen 127.0.0.1:9; return ok; }",
        "geo $remote_addr $dupe { default a; }\ngeo $remote_addr $dupe { default b; }\nserver { listen 127.0.0.1:9; return ok; }",
        "map $remote_addr $dupe { default a; }\ngeo $remote_addr $dupe { default b; }\nserver { listen 127.0.0.1:9; return ok; }",
        "map $remote_addr $dupe { default a; }\nserver { listen 127.0.0.1:9; set $dupe b; return ok; }",
        "map $remote_addr $server_port { default a; }\nserver { listen 127.0.0.1:9; return ok; }",
        "geo $remote_addr $remote_addr { default a; }\nserver { listen 127.0.0.1:9; return ok; }",
        "server { listen 127.0.0.1:9; set $remote_addr b; return ok; }",
        "server { listen 127.0.0.1:9; map $remote_addr $x { default a; } return ok; }",
        "server { listen 127.0.0.1:9; geo $remote_addr $x { default a; } return ok; }",
        "set $x a;\nserver { listen 127.0.0.1:9; return ok; }",
        "map $nope $x { default a; }\nserver { listen 127.0.0.1:9; return ok; }",
        "map $remote_addr $x { default $nope; }\nserver { listen 127.0.0.1:9; return ok; }",
        "geo $remote_addr $x { default $nope; }\nserver { listen 127.0.0.1:9; return ok; }",
        "server { listen 127.0.0.1:9; set $x $nope; return ok; }",
        "server { listen 127.0.0.1:9; return $nope; }",
        "server { listen 127.0.0.1:9; set $x $host; return ok; }",
        "map $host $x { default a; }\nserver { listen 127.0.0.1:9; return ok; }",
        "geo $remote_addr $x { 127.0.0.0/8 a; ranges; 127.0.0.0-127.0.0.1 b; }\nserver { listen 127.0.0.1:9; return ok; }",
        "geo $remote_addr $x { proxy 127.0.0.1; }\nserver { listen 127.0.0.1:9; return ok; }",
    ] {
        let err = load_err(&stream_conf(bad));
        assert!(!err.is_empty(), "accepted: {bad}");
    }
    for (body, needle) in [
        (
            "server { listen 127.0.0.1:9; set $remote_addr x; return ok; }",
            "встроенная переменная remote_addr",
        ),
        (
            "map $remote_addr $server_port { default a; }\nserver { listen 127.0.0.1:9; return ok; }",
            "встроенная переменная server_port",
        ),
        (
            "map $host $x { default a; }\nserver { listen 127.0.0.1:9; return ok; }",
            "$host",
        ),
    ] {
        let err = load_err(&stream_conf(body));
        assert!(err.contains(needle), "{body}: {err}");
    }
}

/// Отправить TLS ClientHello с заданным SNI, дочитать локальный ответ и
/// закрыть соединение.
async fn tcp_hello_reply(addr: SocketAddr, sni: &str) -> Vec<u8> {
    let mut client = TcpStream::connect(addr).await.unwrap();
    client.write_all(&client_hello(sni)).await.unwrap();
    let mut got = Vec::new();
    timeout(Duration::from_secs(3), client.read_to_end(&mut got))
        .await
        .unwrap()
        .unwrap();
    got
}

#[tokio::test]
async fn tcp_stream_map_matches_exact_wildcards_regex_hostnames_and_default() {
    let running = Running::boot(&stream_conf(
        r#"
        map $ssl_preread_server_name $dest {
            hostnames;
            default "default:$ssl_preread_server_name";
            exact.test exact;
            *.example.com wild;
            prefix.* suffix;
            .dot.test dot;
            ~^cap([0-9]+)[.]test$ capture$1;
            .example.net both;
        }
        server { listen 127.0.0.1:0; ssl_preread on; return "$dest"; }
        "#,
    ))
    .await;
    for (sni, expected) in [
        ("Exact.Test", "exact"),
        // hostnames снимает ровно одну завершающую точку.
        ("Exact.Test.", "exact"),
        ("a.example.com", "wild"),
        // `*.example.com` не совпадает с самим apex.
        ("example.com", "default:example.com"),
        ("prefix.thing", "suffix"),
        // Префиксная маска имеет приоритет над суффиксной.
        ("prefix.example.com", "wild"),
        ("dot.test", "dot"),
        ("x.dot.test", "dot"),
        ("example.net", "both"),
        ("x.example.net", "both"),
        ("cap42.test", "capture42"),
        ("other.test", "default:other.test"),
    ] {
        let got = tcp_hello_reply(running.addr, sni).await;
        assert_eq!(String::from_utf8(got).unwrap(), expected, "SNI {sni}");
    }
    running.stop().await;
}

#[tokio::test]
async fn tcp_stream_geo_matches_cidr_ranges_and_default() {
    let running = Running::boot(&stream_conf(
        r#"
        geo $remote_addr $cidr {
            default out;
            127.0.0.0/8 loop;
            127.0.0.1/32 host;
        }
        geo $remote_addr $ranged {
            ranges;
            default out;
            127.0.0.0-127.0.0.127 low;
            127.0.0.1-127.0.0.1 host;
        }
        geo $server_name $by_name {
            default out;
            10.0.0.0/8 ten;
        }
        server {
            listen 127.0.0.1:0;
            server_name geo.example;
            return "$cidr|$ranged|$by_name";
        }
        "#,
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let mut got = Vec::new();
    timeout(Duration::from_secs(3), client.read_to_end(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, b"host|host|out");
    running.stop().await;
}

#[tokio::test]
async fn tcp_stream_set_order_chaining_and_volatile_map_geo_cache() {
    let running = Running::boot(&stream_conf(
        r#"
        map $flag $cached_map { default miss; a "A:$flag"; b "B:$flag"; }
        map $flag $volatile_map { volatile; default miss; a "A:$flag"; b "B:$flag"; }
        geo $ip $cached_geo { default miss; 10.0.0.1 "A:$ip"; 10.0.0.2 "B:$ip"; }
        geo $ip $volatile_geo { volatile; default miss; 10.0.0.1 "A:$ip"; 10.0.0.2 "B:$ip"; }
        server {
            listen 127.0.0.1:0;
            set $flag a;
            set $ip 10.0.0.1;
            set $first "$cached_map:$volatile_map:$cached_geo:$volatile_geo";
            set $prefix "$first";
            set $flag b;
            set $ip 10.0.0.2;
            set $second "$cached_map:$volatile_map:$cached_geo:$volatile_geo";
            set $chained "$prefix|$second";
            return "order:$chained";
        }
        "#,
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let mut got = Vec::new();
    timeout(Duration::from_secs(3), client.read_to_end(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        String::from_utf8(got).unwrap(),
        "order:A:a:A:a:A:10.0.0.1:A:10.0.0.1|A:a:B:b:A:10.0.0.1:B:10.0.0.2"
    );
    running.stop().await;
}

#[tokio::test]
async fn tcp_stream_dynamic_proxy_pass_uses_map_and_set_target() {
    let echo = Echo::tcp(true).await;
    let text = stream_conf(&format!(
        r#"
        map $server_name $mapped {{ default 127.0.0.1:1; dyn.test {addr}; }}
        server {{
            listen 127.0.0.1:0;
            server_name dyn.test;
            set $target $mapped;
            set $copy $target;
            proxy_pass $copy;
        }}
        "#,
        addr = echo.addr
    ));
    let running = Running::boot(&text).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let payload = b"dynamic-tcp";
    client.write_all(payload).await.unwrap();
    let mut got = vec![0u8; payload.len()];
    timeout(Duration::from_secs(3), client.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&got, payload);
    assert_eq!(echo.captured(), payload);
    running.stop().await;
    echo.shutdown().await;
}

#[tokio::test]
async fn tcp_stream_dynamic_proxy_pass_rejects_hostname_and_closes() {
    let running = Running::boot(&stream_conf(
        "server { listen 127.0.0.1:0; set $target example.com:9000; proxy_pass $target; }",
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let mut got = Vec::new();
    timeout(Duration::from_secs(3), client.read_to_end(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert!(got.is_empty());
    running.stop().await;
}

#[tokio::test]
async fn udp_stream_return_uses_map_geo_and_set() {
    let running = Running::boot(&stream_conf(
        r#"
        map $server_name $udp_map { default miss; udp.test udp; }
        geo $remote_addr $udp_geo { default out; 127.0.0.0/8 local; }
        server {
            listen 127.0.0.1:0 udp;
            server_name udp.test;
            set $value "$udp_map/$udp_geo";
            return "r:$value";
        }
        "#,
    ))
    .await;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.send_to(b"ping", running.addr).await.unwrap();
    let mut buf = [0u8; 128];
    let (n, _) = timeout(Duration::from_secs(3), socket.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"r:udp/local");
    running.stop().await;
}

#[tokio::test]
async fn udp_stream_dynamic_proxy_pass_uses_set_target() {
    let echo = Echo::udp().await;
    let text = stream_conf(&format!(
        "server {{ listen 127.0.0.1:0 udp; set $target {}; proxy_pass $target; }}",
        echo.addr
    ));
    let running = Running::boot(&text).await;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let payload = b"dynamic-udp";
    socket.send_to(payload, running.addr).await.unwrap();
    let mut buf = [0u8; 64];
    let (n, _) = timeout(Duration::from_secs(3), socket.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], payload);
    running.stop().await;
    echo.shutdown().await;
}

#[test]
fn stream_map_geo_include_and_forward_variable_references_work() {
    use super::variables::StreamVars;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("conf.d")).unwrap();
    std::fs::write(
        root.join("conf.d/map.conf"),
        "hostnames;\ndefault \"inc-miss:$late\";\n*.example.com \"inc-wild:$late\";\n",
    )
    .unwrap();
    std::fs::write(
        root.join("conf.d/geo.conf"),
        "volatile;\ndefault geo-miss;\n10.0.0.0/8 ten;\n",
    )
    .unwrap();
    let conf = root.join("nginx.conf");
    std::fs::write(
        &conf,
        r#"
        events {}
        stream {
            map $ssl_preread_server_name $inc_map { include conf.d/map.conf; }
            geo $remote_addr $inc_geo { include conf.d/geo.conf; }
            server {
                listen 127.0.0.1:9;
                set $late LATE;
                return "$inc_map|$inc_geo";
            }
        }
        "#,
    )
    .unwrap();
    let config = crate::config::load(&conf).unwrap();
    let virt = &config.stream.specs[0].seats[0].virt;
    let context = ReturnContext {
        peer: "10.1.2.3:41234".parse().unwrap(),
        local: Some("127.0.0.1:9".parse().unwrap()),
        server_name: "include.test",
        sni: Some("a.example.com"),
    };
    let mut vars = StreamVars::new(&virt.var_catalog, &context);
    vars.bind("late", "LATE".to_string());
    assert_eq!(vars.get("inc_map"), "inc-wild:LATE");
    assert_eq!(vars.get("inc_geo"), "ten");
    let other = ReturnContext {
        sni: Some("other.test"),
        ..context
    };
    let mut vars = StreamVars::new(&virt.var_catalog, &other);
    vars.bind("late", "LATE".to_string());
    assert_eq!(vars.get("inc_map"), "inc-miss:LATE");
}
