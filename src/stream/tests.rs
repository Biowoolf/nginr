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
        "server { listen 127.0.0.1:9; proxy_ssl on; proxy_pass 127.0.0.1:9; }\n",
    ));
    assert!(err.contains("proxy_ssl"), "{err}");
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
fn variable_in_proxy_pass_fails() {
    let err = load_err(&stream_conf(
        "server { listen 127.0.0.1:9; proxy_pass 127.0.0.1:$port; }\n",
    ));
    assert!(
        err.contains("переменные в proxy_pass ещё не принимается"),
        "{err}"
    );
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
