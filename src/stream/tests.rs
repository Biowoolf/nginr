use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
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
    peers: Arc<Mutex<Vec<SocketAddr>>>,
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
        let peers = Arc::new(Mutex::new(Vec::new()));
        let stop = CancellationToken::new();
        let stop_task = stop.clone();
        let hits_task = Arc::clone(&hits);
        let bytes_task = Arc::clone(&bytes);
        let peers_task = Arc::clone(&peers);
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = stop_task.cancelled() => break,
                    result = listener.accept() => result,
                };
                let Ok((mut socket, peer)) = accepted else {
                    break;
                };
                hits_task.fetch_add(1, Ordering::SeqCst);
                peers_task
                    .lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(peer);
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
            peers,
            stop,
            task,
        }
    }

    async fn udp() -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let hits = Arc::new(AtomicU32::new(0));
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let peers = Arc::new(Mutex::new(Vec::new()));
        let stop = CancellationToken::new();
        let stop_task = stop.clone();
        let hits_task = Arc::clone(&hits);
        let bytes_task = Arc::clone(&bytes);
        let peers_task = Arc::clone(&peers);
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
                peers_task
                    .lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(peer);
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
            peers,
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

    fn peers(&self) -> Vec<SocketAddr> {
        self.peers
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

async fn udp_upstream() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").await.unwrap()
}

async fn recv_one(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut buf = [0u8; 2048];
    let (n, peer) = timeout(Duration::from_secs(3), socket.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    (buf[..n].to_vec(), peer)
}

#[tokio::test]
async fn udp_proxy_requests_zero_reuses_upstream_port() {
    let upstream = udp_upstream().await;
    let up = upstream.local_addr().unwrap();
    let text = stream_conf(&format!(
        "server {{ listen 127.0.0.1:0 udp; proxy_requests 0; proxy_timeout 2s; proxy_pass {up}; }}"
    ));
    let running = Running::boot(&text).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(b"first", running.addr).await.unwrap();
    let (payload, peer1) = recv_one(&upstream).await;
    assert_eq!(payload, b"first");
    upstream.send_to(&payload, peer1).await.unwrap();
    let (got, _) = recv_one(&client).await;
    assert_eq!(got, b"first");

    client.send_to(b"second", running.addr).await.unwrap();
    let (payload, peer2) = recv_one(&upstream).await;
    assert_eq!(payload, b"second");
    assert_eq!(peer1.port(), peer2.port());
    upstream.send_to(&payload, peer2).await.unwrap();
    let (got, _) = recv_one(&client).await;
    assert_eq!(got, b"second");
    running.stop().await;
}

#[tokio::test]
async fn udp_proxy_requests_zero_uses_finite_default() {
    let upstream = udp_upstream().await;
    let up = upstream.local_addr().unwrap();
    let text = stream_conf(&format!(
        "server {{ listen 127.0.0.1:0 udp; proxy_requests 0; proxy_timeout 5s; proxy_pass {up}; }}"
    ));
    let running = Running::boot(&text).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let total = super::udp::DEFAULT_UDP_PROXY_REQUESTS + 1;
    let mut first_port = None;
    for i in 0..total {
        let payload = format!("packet-{i}");
        client
            .send_to(payload.as_bytes(), running.addr)
            .await
            .unwrap();
        let (got, peer) = recv_one(&upstream).await;
        assert_eq!(got, payload.as_bytes());
        let port = peer.port();
        let first = *first_port.get_or_insert(port);
        if i + 1 < total {
            assert_eq!(port, first);
        } else {
            assert_ne!(port, first);
        }
        upstream.send_to(&got, peer).await.unwrap();
        let (echo, _) = recv_one(&client).await;
        assert_eq!(echo, payload.as_bytes());
    }
    running.stop().await;
}

#[tokio::test]
async fn udp_proxy_requests_one_opens_a_new_port() {
    let upstream = udp_upstream().await;
    let up = upstream.local_addr().unwrap();
    let text = stream_conf(&format!(
        "server {{ listen 127.0.0.1:0 udp; proxy_requests 1; proxy_timeout 2s; proxy_pass {up}; }}"
    ));
    let running = Running::boot(&text).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(b"one", running.addr).await.unwrap();
    let (payload, peer1) = recv_one(&upstream).await;
    assert_eq!(payload, b"one");
    upstream.send_to(&payload, peer1).await.unwrap();
    let (got, _) = recv_one(&client).await;
    assert_eq!(got, b"one");

    client.send_to(b"two", running.addr).await.unwrap();
    let (payload, peer2) = recv_one(&upstream).await;
    assert_eq!(payload, b"two");
    assert_ne!(peer1.port(), peer2.port());
    upstream.send_to(&payload, peer2).await.unwrap();
    let (got, _) = recv_one(&client).await;
    assert_eq!(got, b"two");
    running.stop().await;
}

#[tokio::test]
async fn udp_proxy_responses_zero_does_not_wait() {
    let upstream = udp_upstream().await;
    let up = upstream.local_addr().unwrap();
    let text = stream_conf(&format!(
        "server {{ listen 127.0.0.1:0 udp; proxy_responses 0; proxy_timeout 5s; proxy_pass {up}; }}"
    ));
    let running = Running::boot(&text).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(b"drop", running.addr).await.unwrap();
    let (payload, _) = recv_one(&upstream).await;
    assert_eq!(payload, b"drop");
    let started = Instant::now();
    let mut buf = [0u8; 64];
    let waited = timeout(Duration::from_millis(1500), client.recv_from(&mut buf)).await;
    assert!(waited.is_err(), "ответа быть не должно");
    assert!(started.elapsed() < Duration::from_secs(2));
    running.stop().await;
}

#[tokio::test]
async fn udp_proxy_responses_two_forwards_both() {
    let upstream = udp_upstream().await;
    let up = upstream.local_addr().unwrap();
    let text = stream_conf(&format!(
        "server {{ listen 127.0.0.1:0 udp; proxy_responses 2; proxy_timeout 2s; proxy_pass {up}; }}"
    ));
    let running = Running::boot(&text).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(b"ask", running.addr).await.unwrap();
    let (payload, peer) = recv_one(&upstream).await;
    assert_eq!(payload, b"ask");
    upstream.send_to(b"one", peer).await.unwrap();
    upstream.send_to(b"two", peer).await.unwrap();
    let (first, _) = recv_one(&client).await;
    let (second, _) = recv_one(&client).await;
    assert_eq!(first, b"one");
    assert_eq!(second, b"two");
    running.stop().await;
}

#[tokio::test]
async fn udp_proxy_responses_two_drops_session_after_partial_reply() {
    let upstream = udp_upstream().await;
    let up = upstream.local_addr().unwrap();
    let text = stream_conf(&format!(
        "server {{ listen 127.0.0.1:0 udp; proxy_responses 2; proxy_timeout 300ms; proxy_pass {up}; }}"
    ));
    let running = Running::boot(&text).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(b"ask", running.addr).await.unwrap();
    let (payload, peer1) = recv_one(&upstream).await;
    assert_eq!(payload, b"ask");
    upstream.send_to(b"only", peer1).await.unwrap();
    let (got, _) = recv_one(&client).await;
    assert_eq!(got, b"only");

    client.send_to(b"next", running.addr).await.unwrap();
    let (payload, peer2) = recv_one(&upstream).await;
    assert_eq!(payload, b"next");
    assert_ne!(peer1.port(), peer2.port());
    running.stop().await;
}

#[tokio::test]
async fn udp_unanswered_client_does_not_block_another_client() {
    let upstream = udp_upstream().await;
    let up = upstream.local_addr().unwrap();
    let stalled_seen = Arc::new(tokio::sync::Notify::new());
    let seen = Arc::clone(&stalled_seen);
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let Ok((n, peer)) = upstream.recv_from(&mut buf).await else {
                break;
            };
            if buf[..n].starts_with(b"stall") {
                seen.notify_one();
                continue;
            }
            let _ = upstream.send_to(&buf[..n], peer).await;
        }
    });
    let text = stream_conf(&format!(
        "server {{ listen 127.0.0.1:0 udp; proxy_timeout 3s; proxy_pass {up}; }}"
    ));
    let running = Running::boot(&text).await;
    let stalled = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let responsive = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    stalled.send_to(b"stall", running.addr).await.unwrap();
    timeout(Duration::from_secs(1), stalled_seen.notified())
        .await
        .expect("апстрим не получил первую датаграмму");
    let started = Instant::now();
    responsive
        .send_to(b"responsive", running.addr)
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let (n, _) = timeout(Duration::from_secs(1), responsive.recv_from(&mut buf))
        .await
        .expect("второй клиент заблокирован молчащим апстримом первого")
        .unwrap();
    assert_eq!(&buf[..n], b"responsive");
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "ответ второму клиенту задержан: {:?}",
        started.elapsed()
    );
    running.stop().await;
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
        "server { listen 127.0.0.1:9; geoip_country /tmp/GeoIP.dat; proxy_pass 127.0.0.1:9; }\n",
    ));
    assert!(err.contains("geoip_country"), "{err}");
    assert!(err.contains("не в этом блоке"), "{err}");
}

#[test]
fn proxy_requests_and_responses_defaults_and_values() {
    let omitted = load_config(&stream_conf(
        "server { listen 127.0.0.1:19401; proxy_pass 127.0.0.1:9; }\n",
    ));
    let omitted = stream_virt_on(&omitted, 19401);
    assert_eq!(omitted.proxy_requests, 0);
    assert_eq!(omitted.proxy_responses, None);

    let set = load_config(&stream_conf(
        "server { listen 127.0.0.1:19402; proxy_requests 2; proxy_responses 0; proxy_pass 127.0.0.1:9; }\n",
    ));
    let set = stream_virt_on(&set, 19402);
    assert_eq!(set.proxy_requests, 2);
    assert_eq!(set.proxy_responses, Some(0));
}

#[test]
fn proxy_requests_and_responses_inherit_and_override() {
    let config = load_config(&stream_conf(
        "proxy_requests 2;\n\
         proxy_responses 3;\n\
         server { listen 127.0.0.1:19403; proxy_pass 127.0.0.1:9; }\n\
         server { listen 127.0.0.1:19404; proxy_requests 1; proxy_responses 4; proxy_pass 127.0.0.1:9; }\n",
    ));
    let inherited = stream_virt_on(&config, 19403);
    assert_eq!(inherited.proxy_requests, 2);
    assert_eq!(inherited.proxy_responses, Some(3));
    let replaced = stream_virt_on(&config, 19404);
    assert_eq!(replaced.proxy_requests, 1);
    assert_eq!(replaced.proxy_responses, Some(4));
}

#[test]
fn proxy_requests_and_responses_reject_duplicates_and_bad_numbers() {
    let err = load_err(&stream_conf(
        "server { listen 127.0.0.1:9; proxy_requests 1; proxy_requests 2; proxy_pass 127.0.0.1:9; }\n",
    ));
    assert!(err.contains("повторяется"), "{err}");
    let err = load_err(&stream_conf(
        "server { listen 127.0.0.1:9; proxy_responses 1; proxy_responses 2; proxy_pass 127.0.0.1:9; }\n",
    ));
    assert!(err.contains("повторяется"), "{err}");
    for (directive, needle) in [
        ("proxy_requests -1;", "не число"),
        ("proxy_requests 1k;", "не число"),
        ("proxy_requests;", "нужен один аргумент"),
        ("proxy_responses -1;", "не число"),
    ] {
        let err = load_err(&stream_conf(&format!(
            "server {{ listen 127.0.0.1:9; {directive} proxy_pass 127.0.0.1:9; }}\n"
        )));
        assert!(err.contains(needle), "{directive}: {err}");
    }
}

#[tokio::test]
async fn tcp_proxy_requests_and_responses_still_proxy() {
    let echo = Echo::tcp(true).await;
    let text = stream_conf(&format!(
        "server {{ listen 127.0.0.1:0; proxy_requests 1; proxy_responses 1; proxy_pass {}; }}",
        echo.addr
    ));
    let running = Running::boot(&text).await;
    roundtrip(running.addr, b"tcp-ignores-datagram-limits").await;
    running.stop().await;
    echo.shutdown().await;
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
                SpliceOptions {
                    idle_timeout: Duration::from_secs(2),
                    upload_rate: 0,
                    download_rate: 0,
                    half_close: false,
                },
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

#[tokio::test]
async fn trace_udp_worker_span_finishes_complete_without_payload() {
    let echo = Echo::udp().await;
    let text = stream_conf(&format!(
        "server {{ listen 127.0.0.1:0 udp; proxy_pass {}; }}",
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
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = socket.local_addr().unwrap();
    let shutdown = CancellationToken::new();
    let stop = shutdown.clone();
    let slots = Arc::new(Semaphore::new(64));
    let active = Arc::new(AtomicUsize::new(0));
    let (span, capture) = crate::trace::build_test_root("stream.udp.worker", 0, None, true, 0, 64);
    let worker = tokio::spawn(run_udp_with_span(
        span,
        socket,
        Arc::new(Mutex::new(meta)),
        slots,
        shutdown,
        active,
        Arc::new(AtomicBool::new(false)),
        Arc::new(tokio::sync::Notify::new()),
    ));
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let payload = b"password=UDP-CANARY-TOKEN";
    timeout(Duration::from_secs(3), async {
        loop {
            client.send_to(payload, addr).await.unwrap();
            let mut buf = [0u8; 64];
            match timeout(Duration::from_millis(200), client.recv_from(&mut buf)).await {
                Ok(Ok((n, _))) if &buf[..n] == payload => break,
                _ => tokio::task::yield_now().await,
            }
        }
    })
    .await
    .expect("UDP worker did not echo the canary datagram");
    stop.cancel();
    timeout(Duration::from_secs(3), worker)
        .await
        .expect("UDP worker did not finish after shutdown")
        .unwrap();
    echo.shutdown().await;
    let batches = capture.lock().unwrap_or_else(|err| err.into_inner());
    let spans: Vec<_> = batches
        .iter()
        .flat_map(|batch| batch.spans.iter())
        .collect();
    assert_eq!(spans.len(), 1, "{spans:?}");
    let recorded = spans[0];
    assert_eq!(recorded.name, "stream.udp.worker");
    assert_eq!(recorded.outcome, "complete");
    assert!(recorded.attributes.iter().any(|attribute| {
        attribute.key == "background" && attribute.value == crate::trace::AttributeValue::Bool(true)
    }));
    assert!(recorded.attributes.iter().any(|attribute| {
        attribute.key == "network"
            && attribute.value == crate::trace::AttributeValue::Str("udp".into())
    }));
    assert!(!recorded.name.contains("UDP-CANARY"));
    assert!(!recorded.name.contains("password"));
    for attribute in &recorded.attributes {
        let rendered = format!("{:?}", attribute.value);
        assert!(!rendered.contains("UDP-CANARY"), "{attribute:?}");
        assert!(!rendered.contains("password"), "{attribute:?}");
        assert!(
            crate::trace::is_allowed_attribute(attribute.key),
            "{attribute:?}"
        );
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
        "$host",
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
        "server { listen 127.0.0.1:9; return \"$host\"; }",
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
    peers: Arc<Mutex<Vec<SocketAddr>>>,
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
        let peers = Arc::new(Mutex::new(Vec::new()));
        let stop = CancellationToken::new();
        let stop_task = stop.clone();
        let hits_task = Arc::clone(&hits);
        let bytes_task = Arc::clone(&bytes);
        let sni_task = Arc::clone(&sni);
        let alpn_task = Arc::clone(&alpn);
        let peers_task = Arc::clone(&peers);
        let task = tokio::spawn(async move {
            let acceptor = TlsAcceptor::from(config);
            loop {
                let accepted = tokio::select! {
                    () = stop_task.cancelled() => break,
                    result = listener.accept() => result,
                };
                let Ok((socket, peer)) = accepted else {
                    break;
                };
                hits_task.fetch_add(1, Ordering::SeqCst);
                peers_task
                    .lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(peer);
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
            peers,
            stop,
            task,
        }
    }

    fn peers(&self) -> Vec<SocketAddr> {
        self.peers
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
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
            stapling: None,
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
        ocsp: crate::tls::ClientOcsp::Off,
        ocsp_responder: None,
        ocsp_cache: crate::tls::OcspCache::Off,
        crl: None,
        http2: false,
        alpn: Some(alpn),
        acme_tls_alpn: false,
        staple_refresh: Vec::new(),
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
            "есть в nginx, у нас пока нет",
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

#[test]
fn stream_split_clients_accepts_stream_names_and_rejects_conflicts() {
    let ok = stream_conf(
        r#"
        map $remote_addr $zone { default miss; 127.0.0.1 loop; }
        split_clients "$remote_addr$tag" $bucket {
            50% $zone;
            * rest;
        }
        server {
            listen 127.0.0.1:9;
            set $tag x;
            return $bucket;
        }
        "#,
    );
    assert!(load_err(&ok).is_empty(), "{}", load_err(&ok));

    for bad in [
        "split_clients $uri $bucket { 50% a; * b; }\nserver { listen 127.0.0.1:9; return ok; }",
        "split_clients $host $bucket { 50% a; * b; }\nserver { listen 127.0.0.1:9; return ok; }",
        "split_clients $remote_addr $bucket { 50% $uri; * b; }\nserver { listen 127.0.0.1:9; return ok; }",
        "split_clients $remote_addr $bucket { 50% $host; * b; }\nserver { listen 127.0.0.1:9; return ok; }",
        "map $remote_addr $dupe { default a; }\nsplit_clients $remote_addr $dupe { 50% a; * b; }\nserver { listen 127.0.0.1:9; return ok; }",
        "geo $remote_addr $dupe { default a; }\nsplit_clients $remote_addr $dupe { 50% a; * b; }\nserver { listen 127.0.0.1:9; return ok; }",
        "split_clients $remote_addr $dupe { 50% a; * b; }\nserver { listen 127.0.0.1:9; set $dupe b; return ok; }",
        "split_clients $remote_addr $remote_addr { 50% a; * b; }\nserver { listen 127.0.0.1:9; return ok; }",
        "split_clients $remote_addr $bucket { 0% a; }\nserver { listen 127.0.0.1:9; return ok; }",
        "server { listen 127.0.0.1:9; split_clients $remote_addr $bucket { 50% a; * b; } return ok; }",
    ] {
        let err = load_err(&stream_conf(bad));
        assert!(!err.is_empty(), "accepted: {bad}");
    }
    let builtin = load_err(&stream_conf(
        "split_clients $remote_addr $server_port { 50% a; * b; }\nserver { listen 127.0.0.1:9; return ok; }",
    ));
    assert!(
        builtin.contains("встроенная переменная server_port"),
        "{builtin}"
    );
}

#[test]
fn stream_split_clients_selects_stable_arms_from_remote_addr() {
    use super::variables::StreamVars;

    // crc32("127.0.0.1") % 10000 == 3832 попадает в 50%,
    // crc32("8.8.8.8") % 10000 == 7869 остаётся на `*`.
    let conf = stream_conf(
        r#"
        map $remote_addr $zone { default miss; 127.0.0.1 loop; }
        split_clients $remote_addr $bucket {
            50% $zone;
            * rest;
        }
        server { listen 127.0.0.1:9; return $bucket; }
        "#,
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, conf).unwrap();
    let config = crate::config::load(&path).unwrap();
    let virt = &config.stream.specs[0].seats[0].virt;
    let split = &virt.var_catalog.splits[0];
    let low = crate::vars::select_split(split, "127.0.0.1");
    let high = crate::vars::select_split(split, "8.8.8.8");
    assert_eq!(crate::vars::select_split(split, "127.0.0.1"), low);
    assert_eq!(crate::vars::select_split(split, "8.8.8.8"), high);
    assert_ne!(low, high);
    assert_eq!(high.unwrap().as_static(), Some("rest"));

    let loopback = return_context("127.0.0.1:40000".parse().unwrap(), None);
    let mut vars = StreamVars::new(Arc::clone(&virt.var_catalog), &loopback);
    assert_eq!(vars.get("bucket"), "loop");
    assert_eq!(vars.get("bucket"), "loop");

    let other = return_context("8.8.8.8:40000".parse().unwrap(), None);
    let mut vars = StreamVars::new(Arc::clone(&virt.var_catalog), &other);
    assert_eq!(vars.get("bucket"), "rest");
    assert_eq!(vars.get("bucket"), "rest");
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
    let mut vars = StreamVars::new(Arc::clone(&virt.var_catalog), &context);
    vars.bind("late", "LATE".to_string());
    assert_eq!(vars.get("inc_map"), "inc-wild:LATE");
    assert_eq!(vars.get("inc_geo"), "ten");
    let other = ReturnContext {
        sni: Some("other.test"),
        ..context
    };
    let mut vars = StreamVars::new(Arc::clone(&virt.var_catalog), &other);
    vars.bind("late", "LATE".to_string());
    assert_eq!(vars.get("inc_map"), "inc-miss:LATE");
}

fn stream_virt_on(config: &crate::config::Config, port: u16) -> &Virt {
    config
        .stream
        .specs
        .iter()
        .find_map(|spec| match &spec.bind {
            BindAddr::Inet { addr, .. } if addr.port() == port => {
                spec.seats.first().map(|seat| &seat.virt)
            }
            _ => None,
        })
        .unwrap_or_else(|| panic!("нет stream server на порту {port}"))
}

async fn roundtrip(addr: SocketAddr, payload: &[u8]) {
    let mut client = TcpStream::connect(addr).await.unwrap();
    timeout(Duration::from_secs(3), client.write_all(payload))
        .await
        .unwrap()
        .unwrap();
    let mut got = vec![0u8; payload.len()];
    timeout(Duration::from_secs(3), client.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, payload);
}

#[test]
fn stream_proxy_controls_parser_defaults_inheritance_and_validation() {
    let text = stream_conf(
        "proxy_bind 127.0.0.2;\n\
         proxy_socket_keepalive on;\n\
         proxy_connect_timeout 1500ms;\n\
         proxy_timeout 90s;\n\
         proxy_upload_rate 2k;\n\
         proxy_download_rate 4m;\n\
         proxy_half_close on;\n\
         server { listen 127.0.0.1:19301; proxy_pass 127.0.0.1:9; }\n\
         server { listen 127.0.0.1:19302; proxy_bind off; proxy_socket_keepalive off; \
                  proxy_connect_timeout 0; proxy_timeout 0; proxy_upload_rate 0; \
                  proxy_download_rate 0; proxy_half_close off; proxy_pass 127.0.0.1:9; }\n\
         server { listen 127.0.0.1:19303; proxy_bind [::1]:2345; \
                  proxy_connect_timeout 700s; proxy_timeout 2h; \
                  proxy_download_rate 1g; proxy_pass 127.0.0.1:9; }\n",
    );
    let config = load_config(&text);
    let inherited = stream_virt_on(&config, 19301);
    assert_eq!(
        inherited.bind,
        Some(crate::proxy::ProxyBindSpec::Literal(
            crate::proxy::ProxyBind {
                ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
                port: 0,
            }
        ))
    );
    assert!(inherited.socket_keepalive);
    assert!(!inherited.bind_transparent);
    assert_eq!(inherited.connect_timeout, Duration::from_millis(1500));
    assert_eq!(inherited.session_timeout, Duration::from_secs(90));
    assert_eq!(inherited.upload_rate, 2048);
    assert_eq!(inherited.download_rate, 4 * 1024 * 1024);
    assert!(inherited.half_close);

    // Явный `off`/`0` на server перекрывает унаследованное значение.
    let cleared = stream_virt_on(&config, 19302);
    assert_eq!(cleared.bind, None);
    assert!(!cleared.socket_keepalive);
    assert!(cleared.connect_timeout.is_zero());
    assert!(cleared.session_timeout.is_zero());
    assert_eq!(cleared.upload_rate, 0);
    assert_eq!(cleared.download_rate, 0);
    assert!(!cleared.half_close);

    // Остальные директивы наследуются независимо, 700s больше старого
    // ограничения HTTP-таймаутов в 600s, суффиксы k/m/g и IPv6 с портом.
    let partial = stream_virt_on(&config, 19303);
    assert_eq!(
        partial.bind,
        Some(crate::proxy::ProxyBindSpec::Literal(
            crate::proxy::ProxyBind {
                ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
                port: 2345,
            }
        ))
    );
    assert!(partial.socket_keepalive);
    assert_eq!(partial.connect_timeout, Duration::from_secs(700));
    assert_eq!(partial.session_timeout, Duration::from_secs(2 * 3600));
    assert_eq!(partial.upload_rate, 2048);
    assert_eq!(partial.download_rate, 1024 * 1024 * 1024);
    assert!(partial.half_close);

    let defaults = load_config(&stream_conf(
        "server { listen 127.0.0.1:19304; proxy_pass 127.0.0.1:9; }\n",
    ));
    let defaults = stream_virt_on(&defaults, 19304);
    assert_eq!(defaults.bind, None);
    assert!(!defaults.socket_keepalive);
    assert_eq!(defaults.connect_timeout, Duration::from_secs(60));
    assert_eq!(defaults.session_timeout, Duration::from_secs(600));
    assert_eq!(defaults.upload_rate, 0);
    assert_eq!(defaults.download_rate, 0);
    assert!(!defaults.half_close);

    let invalid: &[(&str, &str)] = &[
        ("proxy_bind;", ""),
        ("proxy_bind off transparent;", "proxy_bind"),
        ("proxy_bind transparent;", "proxy_bind"),
        ("proxy_bind localhost;", "proxy_bind"),
        ("proxy_bind $no_such_bind;", "proxy_bind"),
        ("proxy_bind 127.0.0.1:65536;", "proxy_bind"),
        ("proxy_bind [::1;", "proxy_bind"),
        ("proxy_socket_keepalive;", ""),
        ("proxy_socket_keepalive on off;", ""),
        ("proxy_socket_keepalive maybe;", "proxy_socket_keepalive"),
        ("proxy_connect_timeout;", ""),
        ("proxy_connect_timeout abc;", "proxy_connect_timeout"),
        ("proxy_connect_timeout -1;", "proxy_connect_timeout"),
        ("proxy_connect_timeout 1s 2s;", ""),
        ("proxy_connect_timeout 400d;", "proxy_connect_timeout"),
        ("proxy_timeout 1x;", "proxy_timeout"),
        ("proxy_timeout 400d;", "proxy_timeout"),
        ("proxy_upload_rate;", ""),
        ("proxy_upload_rate -1;", "proxy_upload_rate"),
        ("proxy_upload_rate 1x;", "proxy_upload_rate"),
        ("proxy_upload_rate 1b;", "proxy_upload_rate"),
        ("proxy_upload_rate 1.5k;", "proxy_upload_rate"),
        ("proxy_upload_rate +1;", "proxy_upload_rate"),
        ("proxy_upload_rate $rate;", "proxy_upload_rate"),
        ("proxy_upload_rate 1k 2k;", ""),
        ("proxy_download_rate -1;", "proxy_download_rate"),
        ("proxy_download_rate 1x;", "proxy_download_rate"),
        ("proxy_download_rate $rate;", "proxy_download_rate"),
        (
            "proxy_download_rate 999999999999999999999999g;",
            "proxy_download_rate",
        ),
        ("proxy_half_close;", ""),
        ("proxy_half_close maybe;", "proxy_half_close"),
        ("proxy_half_close on off;", ""),
    ];
    for (directive, needle) in invalid {
        let body =
            format!("server {{ listen 127.0.0.1:19310; {directive} proxy_pass 127.0.0.1:9; }}");
        let err = load_err(&stream_conf(&body));
        assert!(
            !err.is_empty() && (needle.is_empty() || err.contains(needle)),
            "{directive} -> {err:?} (want {needle:?})"
        );
    }
    let accepted = load_config(&stream_conf(
        "server { listen 127.0.0.1:19311; proxy_bind 127.0.0.1 transparent; proxy_pass 127.0.0.1:9; }",
    ));
    assert!(stream_virt_on(&accepted, 19311).bind_transparent);
    let variable = load_config(&stream_conf(
        "server { listen 127.0.0.1:19313; proxy_bind $remote_addr; proxy_pass 127.0.0.1:9; }\n",
    ));
    assert!(matches!(
        stream_virt_on(&variable, 19313).bind,
        Some(crate::proxy::ProxyBindSpec::Variable(_))
    ));

    for directive in [
        "proxy_bind 127.0.0.1",
        "proxy_socket_keepalive on",
        "proxy_connect_timeout 1s",
        "proxy_timeout 1s",
        "proxy_upload_rate 1k",
        "proxy_download_rate 1k",
        "proxy_half_close on",
    ] {
        let name = directive.split_whitespace().next().unwrap();
        for body in [
            format!(
                "{directive}; {directive}; server {{ listen 127.0.0.1:19311; proxy_pass 127.0.0.1:9; }}"
            ),
            format!(
                "server {{ listen 127.0.0.1:19312; {directive}; {directive}; proxy_pass 127.0.0.1:9; }}"
            ),
        ] {
            let err = load_err(&stream_conf(&body));
            assert!(
                err.contains(name)
                    && (err.contains("повторяется") || err.contains("уже задана")),
                "{body} -> {err}"
            );
        }
    }

    // stream-only директивы не принимаются в http (proxy_bind,
    // proxy_socket_keepalive и proxy_connect_timeout там имеют свой смысл).
    for directive in [
        "proxy_timeout 1s;",
        "proxy_upload_rate 1k;",
        "proxy_download_rate 1k;",
        "proxy_half_close on;",
    ] {
        let name = directive.split_whitespace().next().unwrap();
        let err = load_err(&format!("events {{}}\nhttp {{ {directive} }}\n"));
        assert!(
            err.contains(name) && err.contains("не в этом блоке"),
            "{directive} in http -> {err:?}"
        );
    }
    for directive in [
        "proxy_bind 127.0.0.1;",
        "proxy_socket_keepalive on;",
        "proxy_connect_timeout 1s;",
        "proxy_upload_rate 1k;",
        "proxy_download_rate 1k;",
        "proxy_half_close on;",
    ] {
        let name = directive.split_whitespace().next().unwrap();
        let err = load_err(&format!("events {{}}\nmail {{ {directive} }}\n"));
        assert!(
            err.contains(name) && err.contains("не в этом блоке"),
            "{directive} in mail -> {err:?}"
        );
    }
}

#[tokio::test]
async fn stream_proxy_bind_and_keepalive_apply_and_off_clears_inherited() {
    let echo = Echo::tcp(true).await;
    let bound = stream_conf(&format!(
        "proxy_bind 127.0.0.2;\nproxy_socket_keepalive on;\n\
         server {{ listen 127.0.0.1:0; proxy_pass {}; }}\n",
        echo.addr
    ));
    let running = Running::boot(&bound).await;
    roundtrip(running.addr, b"bind-inherited").await;
    assert_eq!(echo.peers().last().unwrap().ip().to_string(), "127.0.0.2");
    running.stop().await;

    let cleared = stream_conf(&format!(
        "proxy_bind 127.0.0.2;\nproxy_socket_keepalive on;\n\
         server {{ listen 127.0.0.1:0; proxy_bind off; proxy_socket_keepalive off; proxy_pass {}; }}\n",
        echo.addr
    ));
    let running = Running::boot(&cleared).await;
    roundtrip(running.addr, b"bind-default").await;
    assert_eq!(echo.peers().last().unwrap().ip().to_string(), "127.0.0.1");
    running.stop().await;
    echo.shutdown().await;
}

#[tokio::test]
async fn stream_open_upstream_applies_bind_keepalive_and_zero_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accept = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            held.push(socket);
            if held.len() >= 2 {
                break;
            }
        }
        held
    });

    // proxy_bind + proxy_socket_keepalive on; proxy_connect_timeout 0 не
    // должен трактоваться как немедленный timeout.
    let bound = crate::proxy::ProxyBind {
        ip: "127.0.0.2".parse().unwrap(),
        port: 0,
    };
    let upstream = open_upstream(
        &Pass::Direct(addr),
        Duration::ZERO,
        false,
        None,
        StreamBind {
            local: Some(bound),
            keepalive: true,
            transparent: false,
        },
    )
    .await
    .unwrap();
    let Upstream::Tcp(stream) = upstream else {
        panic!("ожидался plain TCP upstream");
    };
    assert_eq!(stream.local_addr().unwrap().ip().to_string(), "127.0.0.2");
    assert!(
        socket2::SockRef::from(&stream).keepalive().unwrap(),
        "SO_KEEPALIVE не выставлен при proxy_socket_keepalive on"
    );
    drop(stream);

    let upstream = open_upstream(
        &Pass::Direct(addr),
        Duration::ZERO,
        false,
        None,
        StreamBind {
            local: None,
            keepalive: false,
            transparent: false,
        },
    )
    .await
    .unwrap();
    let Upstream::Tcp(stream) = upstream else {
        panic!("ожидался plain TCP upstream");
    };
    assert_eq!(stream.local_addr().unwrap().ip().to_string(), "127.0.0.1");
    assert!(
        !socket2::SockRef::from(&stream).keepalive().unwrap(),
        "SO_KEEPALIVE включён при off/умолчании"
    );
    drop(stream);
    accept.abort();
    let _ = accept.await;
}

#[tokio::test]
async fn stream_proxy_bind_applies_to_udp_upstream_socket() {
    let echo = Echo::udp().await;
    let bound = stream_conf(&format!(
        "proxy_bind 127.0.0.2;\nserver {{ listen 127.0.0.1:0 udp; proxy_pass {}; }}\n",
        echo.addr
    ));
    let running = Running::boot(&bound).await;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.send_to(b"udp-bound", running.addr).await.unwrap();
    let mut buf = [0u8; 64];
    let (n, _) = timeout(Duration::from_secs(3), socket.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"udp-bound");
    assert_eq!(echo.peers().last().unwrap().ip().to_string(), "127.0.0.2");
    running.stop().await;

    let cleared = stream_conf(&format!(
        "proxy_bind 127.0.0.2;\nserver {{ listen 127.0.0.1:0 udp; proxy_bind off; proxy_pass {}; }}\n",
        echo.addr
    ));
    let running = Running::boot(&cleared).await;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.send_to(b"udp-default", running.addr).await.unwrap();
    let (n, _) = timeout(Duration::from_secs(3), socket.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"udp-default");
    assert_eq!(echo.peers().last().unwrap().ip().to_string(), "127.0.0.1");
    running.stop().await;
    echo.shutdown().await;
}

#[tokio::test]
async fn stream_proxy_bind_is_used_before_tls_upstream_handshake() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_ca(dir.path(), "stream-bind-ca");
    let backend = TlsEcho::start(backend_tls_config(
        &ca,
        dir.path(),
        "backend",
        None,
        Vec::new(),
    ))
    .await;
    let text = stream_conf(&format!(
        "proxy_bind 127.0.0.2;\nproxy_socket_keepalive on;\nproxy_ssl on;\n\
         proxy_ssl_trusted_certificate \"{}\";\nproxy_ssl_name backend.test;\n\
         proxy_ssl_server_name on;\n\
         server {{ listen 127.0.0.1:0; proxy_pass {}; }}\n",
        tls_path(&ca.pem),
        backend.addr
    ));
    let running = Running::boot(&text).await;
    roundtrip(running.addr, b"tls-bound").await;
    assert_eq!(
        backend.peers().last().unwrap().ip().to_string(),
        "127.0.0.2"
    );
    running.stop().await;
    backend.shutdown().await;
}

#[tokio::test]
async fn stream_proxy_bind_remote_addr_uses_client_source() {
    let echo = Echo::tcp(true).await;
    let text = stream_conf(&format!(
        "server {{ listen 127.0.0.1:0; proxy_bind $remote_addr; proxy_pass {}; }}\n",
        echo.addr
    ));
    let running = Running::boot(&text).await;
    roundtrip(running.addr, b"bind-remote").await;
    assert_eq!(echo.peers().last().unwrap().ip().to_string(), "127.0.0.1");
    running.stop().await;
    echo.shutdown().await;
}

#[tokio::test]
async fn stream_proxy_bind_variable_expansion_applies_to_udp() {
    let echo = Echo::udp().await;
    let text = stream_conf(&format!(
        "server {{ listen 127.0.0.1:0 udp; set $src 127.0.0.2; proxy_bind $src; proxy_pass {}; }}\n",
        echo.addr
    ));
    if TcpListener::bind("127.0.0.2:0").await.is_err() {
        echo.shutdown().await;
        return;
    }
    let running = Running::boot(&text).await;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(b"udp-var-bound", running.addr)
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let (n, _) = timeout(Duration::from_secs(3), socket.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"udp-var-bound");
    assert_eq!(echo.peers().last().unwrap().ip().to_string(), "127.0.0.2");
    running.stop().await;
    echo.shutdown().await;
}

#[tokio::test]
async fn stream_proxy_connect_timeout_closes_client_on_saturated_backend() {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(1).unwrap();
    let addr = listener.local_addr().unwrap();
    let mut fillers = Vec::new();
    let mut saturated = false;
    for _ in 0..32 {
        match timeout(Duration::from_millis(250), TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => fillers.push(stream),
            Ok(Err(error)) => panic!("заполнение backlog: {error}"),
            Err(_) => {
                saturated = true;
                break;
            }
        }
    }
    assert!(saturated, "backlog не заполнился за 32 соединения");
    let text = stream_conf(&format!(
        "server {{ listen 127.0.0.1:0; proxy_connect_timeout 300ms; proxy_timeout 5s; proxy_pass {addr}; }}"
    ));
    let running = Running::boot(&text).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let started = Instant::now();
    timeout(Duration::from_secs(3), client.write_all(b"x"))
        .await
        .unwrap()
        .unwrap();
    let mut buf = [0u8; 32];
    let read = timeout(Duration::from_secs(3), client.read(&mut buf)).await;
    assert!(
        matches!(read, Ok(Ok(0)) | Ok(Err(_))),
        "connect timeout не закрыл клиента: {read:?}"
    );
    assert!(
        started.elapsed() >= Duration::from_millis(200),
        "connect timeout сработал слишком рано: {:?}",
        started.elapsed()
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "connect timeout не сработал: {:?}",
        started.elapsed()
    );
    running.stop().await;
    drop(fillers);
    drop(listener);
}

#[tokio::test]
async fn stream_proxy_timeout_is_reset_by_successive_operations() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let backend = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0u8; 8];
        let _ = socket.read(&mut request).await.unwrap();
        for index in 0..6u8 {
            tokio::time::sleep(Duration::from_millis(150)).await;
            if socket.write_all(&[b'a' + index]).await.is_err() {
                break;
            }
        }
        let mut sink = [0u8; 8];
        let _ = timeout(Duration::from_secs(2), socket.read(&mut sink)).await;
    });
    let text = stream_conf(&format!(
        "server {{ listen 127.0.0.1:0; proxy_timeout 600ms; proxy_pass {upstream}; }}"
    ));
    let running = Running::boot(&text).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    timeout(Duration::from_secs(3), client.write_all(b"go"))
        .await
        .unwrap()
        .unwrap();
    let started = Instant::now();
    let mut got = Vec::new();
    timeout(Duration::from_secs(4), client.read_to_end(&mut got))
        .await
        .expect("активная сессия не завершилась")
        .unwrap();
    let elapsed = started.elapsed();
    assert_eq!(got, b"abcdef");
    assert!(
        elapsed >= Duration::from_millis(1100),
        "proxy_timeout сработал как общий deadline: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "proxy_timeout не закрыл простаивающую сессию: {elapsed:?}"
    );
    running.stop().await;
    timeout(Duration::from_secs(2), backend)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn stream_proxy_zero_rates_and_timeout_disable_limits() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let payload = vec![b'z'; 8 * 1024];
    let expected = payload.clone();
    let backend = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut got = vec![0u8; expected.len()];
        socket.read_exact(&mut got).await.unwrap();
        assert_eq!(got, expected);
        tokio::time::sleep(Duration::from_millis(400)).await;
        socket.write_all(&got).await.unwrap();
        let _ = socket.shutdown().await;
    });
    let text = stream_conf(&format!(
        "server {{ listen 127.0.0.1:0; proxy_timeout 0; proxy_upload_rate 0; \
         proxy_download_rate 0; proxy_pass {upstream}; }}"
    ));
    let running = Running::boot(&text).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let started = Instant::now();
    timeout(Duration::from_secs(3), client.write_all(&payload))
        .await
        .unwrap()
        .unwrap();
    let mut got = vec![0u8; payload.len()];
    timeout(Duration::from_secs(3), client.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, payload);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "0-лимиты неожиданно замедлили передачу: {:?}",
        started.elapsed()
    );
    running.stop().await;
    timeout(Duration::from_secs(2), backend)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn stream_proxy_upload_rate_throttles_client_to_upstream() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let payload = vec![b'u'; 24 * 1024];
    let expected = payload.clone();
    let (elapsed_tx, elapsed_rx) = tokio::sync::oneshot::channel();
    let backend = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let started = Instant::now();
        let mut got = vec![0u8; expected.len()];
        socket.read_exact(&mut got).await.unwrap();
        let elapsed = started.elapsed();
        assert_eq!(got, expected);
        let _ = elapsed_tx.send(elapsed);
        let _ = socket.write_all(b"done").await;
        let _ = socket.shutdown().await;
    });
    let text = stream_conf(&format!(
        "server {{ listen 127.0.0.1:0; proxy_timeout 5s; proxy_upload_rate 16k; \
         proxy_download_rate 0; proxy_pass {upstream}; }}"
    ));
    let running = Running::boot(&text).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    timeout(Duration::from_secs(6), client.write_all(&payload))
        .await
        .unwrap()
        .unwrap();
    let mut reply = [0u8; 4];
    timeout(Duration::from_secs(6), client.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"done");
    let elapsed = timeout(Duration::from_secs(6), elapsed_rx)
        .await
        .unwrap()
        .unwrap();
    assert!(
        elapsed >= Duration::from_millis(1000),
        "proxy_upload_rate не замедлил 24KiB при 16KiB/s: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "proxy_upload_rate слишком медленный: {elapsed:?}"
    );
    running.stop().await;
    timeout(Duration::from_secs(2), backend)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn stream_proxy_download_rate_throttles_upstream_to_client() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let payload = vec![b'd'; 24 * 1024];
    let expected = payload.clone();
    let backend = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let _ = socket.write_all(&expected).await;
        let _ = socket.shutdown().await;
    });
    let text = stream_conf(&format!(
        "server {{ listen 127.0.0.1:0; proxy_timeout 5s; proxy_upload_rate 0; \
         proxy_download_rate 16k; proxy_pass {upstream}; }}"
    ));
    let running = Running::boot(&text).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let started = Instant::now();
    let mut got = Vec::new();
    timeout(Duration::from_secs(6), client.read_to_end(&mut got))
        .await
        .unwrap()
        .unwrap();
    let elapsed = started.elapsed();
    assert_eq!(got, payload);
    assert!(
        elapsed >= Duration::from_millis(1000),
        "proxy_download_rate не замедлил 24KiB при 16KiB/s: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "proxy_download_rate слишком медленный: {elapsed:?}"
    );
    running.stop().await;
    timeout(Duration::from_secs(2), backend)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn udp_proxy_rates_delay_subsequent_datagrams() {
    let echo = Echo::udp().await;
    let text = stream_conf(&format!(
        "server {{ listen 127.0.0.1:0 udp; proxy_timeout 3s; \
         proxy_upload_rate 3k; proxy_download_rate 3k; proxy_pass {}; }}",
        echo.addr
    ));
    let running = Running::boot(&text).await;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let payload = vec![b'p'; 1500];
    socket.send_to(&payload, running.addr).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let (n, _) = timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], &payload[..]);
    let started = Instant::now();
    socket.send_to(&payload, running.addr).await.unwrap();
    let (n, _) = timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let elapsed = started.elapsed();
    assert_eq!(&buf[..n], &payload[..]);
    assert!(
        elapsed >= Duration::from_millis(250),
        "UDP rate не задержал следующую датаграмму: {elapsed:?}"
    );
    assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
    running.stop().await;
    echo.shutdown().await;
}

async fn half_close_backend() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        let mut got = Vec::new();
        let _ = socket.read_to_end(&mut got).await;
        let _ = socket.write_all(b"reply-after-fin").await;
        let _ = socket.shutdown().await;
    });
    (addr, task)
}

#[tokio::test]
async fn stream_proxy_half_close_on_forwards_client_fin_and_reply() {
    let (upstream, backend) = half_close_backend().await;
    let text = stream_conf(&format!(
        "server {{ listen 127.0.0.1:0; proxy_timeout 5s; proxy_half_close on; proxy_pass {upstream}; }}"
    ));
    let running = Running::boot(&text).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    timeout(Duration::from_secs(3), client.write_all(b"request"))
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(3), client.shutdown())
        .await
        .unwrap()
        .unwrap();
    let mut got = Vec::new();
    timeout(Duration::from_secs(3), client.read_to_end(&mut got))
        .await
        .expect("half-close on не дождался ответа backend после FIN")
        .unwrap();
    assert_eq!(got, b"reply-after-fin");
    running.stop().await;
    timeout(Duration::from_secs(2), backend)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn stream_proxy_half_close_off_is_default_and_closes_both_on_first_fin() {
    let (upstream, backend) = half_close_backend().await;
    let text = stream_conf(&format!(
        "server {{ listen 127.0.0.1:0; proxy_timeout 5s; proxy_pass {upstream}; }}"
    ));
    let running = Running::boot(&text).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    timeout(Duration::from_secs(3), client.write_all(b"request"))
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(3), client.shutdown())
        .await
        .unwrap()
        .unwrap();
    let mut got = Vec::new();
    let read = timeout(Duration::from_secs(3), client.read_to_end(&mut got)).await;
    match read {
        Ok(Ok(_)) => assert_ne!(
            got, b"reply-after-fin",
            "half-close off не должен передавать ответ после FIN клиента"
        ),
        Ok(Err(_)) => {}
        Err(_) => panic!("half-close off по умолчанию не закрыл соединение после FIN"),
    }
    running.stop().await;
    let _ = timeout(Duration::from_secs(2), backend).await;
}

#[tokio::test]
async fn stream_proxy_half_close_on_forwards_upstream_fin_and_keeps_client_write() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let (got_tx, got_rx) = tokio::sync::oneshot::channel();
    let backend = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        socket.write_all(b"greeting").await.unwrap();
        socket.shutdown().await.unwrap();
        let mut got = Vec::new();
        socket.read_to_end(&mut got).await.unwrap();
        let _ = got_tx.send(got);
    });
    let text = stream_conf(&format!(
        "server {{ listen 127.0.0.1:0; proxy_timeout 5s; proxy_half_close on; proxy_pass {upstream}; }}"
    ));
    let running = Running::boot(&text).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let mut greeting = Vec::new();
    timeout(Duration::from_secs(3), client.read_to_end(&mut greeting))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(greeting, b"greeting");
    timeout(
        Duration::from_secs(3),
        client.write_all(b"after-upstream-fin"),
    )
    .await
    .unwrap()
    .unwrap();
    timeout(Duration::from_secs(3), client.shutdown())
        .await
        .unwrap()
        .unwrap();
    let got = timeout(Duration::from_secs(3), got_rx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, b"after-upstream-fin");
    running.stop().await;
    timeout(Duration::from_secs(2), backend)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn stream_proxy_half_close_on_idle_timeout_closes_stalled_upstream() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let backend = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut got = Vec::new();
        let _ = socket.read_to_end(&mut got).await;
        std::future::pending::<()>().await;
    });
    let text = stream_conf(&format!(
        "server {{ listen 127.0.0.1:0; proxy_timeout 300ms; proxy_half_close on; proxy_pass {upstream}; }}"
    ));
    let running = Running::boot(&text).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    timeout(Duration::from_secs(3), client.write_all(b"x"))
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(3), client.shutdown())
        .await
        .unwrap()
        .unwrap();
    let started = Instant::now();
    let mut got = Vec::new();
    timeout(Duration::from_secs(3), client.read_to_end(&mut got))
        .await
        .expect("half-close on завис после FIN при молчащем upstream")
        .unwrap();
    let elapsed = started.elapsed();
    assert!(got.is_empty());
    assert!(
        elapsed >= Duration::from_millis(200),
        "proxy_timeout закрыл полузакрытую сессию слишком рано: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(1500),
        "proxy_timeout не закрыл полузакрытую сессию: {elapsed:?}"
    );
    running.stop().await;
    backend.abort();
    let _ = backend.await;
}

// ---------------------------------------------------------------------------
// P2-04h: stream log_format / access_log и финальные runtime-переменные.
// ---------------------------------------------------------------------------

fn stream_log_path(dir: &std::path::Path, name: &str) -> String {
    dir.join(name).to_string_lossy().replace('\\', "/")
}

fn stream_log_text(path: &std::path::Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

async fn stream_wait_log_lines(path: &std::path::Path, want: usize) -> Vec<String> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let text = stream_log_text(path);
        let lines: Vec<String> = text.lines().map(str::to_owned).collect();
        if lines.len() >= want {
            return lines;
        }
        assert!(
            Instant::now() < deadline,
            "нет {want} строк в {}: {text:?}",
            path.display()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Секунды с миллисекундным разрешением: целая часть и ровно 3 цифры.
fn stream_is_seconds_ms(text: &str) -> bool {
    let Some((whole, fraction)) = text.split_once('.') else {
        return false;
    };
    !whole.is_empty()
        && whole.bytes().all(|byte| byte.is_ascii_digit())
        && fraction.len() == 3
        && fraction.bytes().all(|byte| byte.is_ascii_digit())
}

/// `16/Dec/2026:21:36:41 +0300` (Common Log Format, локальное время).
fn stream_is_time_local(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() != 26 {
        return false;
    }
    if bytes[2] != b'/'
        || bytes[6] != b'/'
        || bytes[11] != b':'
        || bytes[14] != b':'
        || bytes[17] != b':'
        || bytes[20] != b' '
        || (bytes[21] != b'+' && bytes[21] != b'-')
    {
        return false;
    }
    if !bytes[3..6].iter().all(|byte| byte.is_ascii_alphabetic()) {
        return false;
    }
    [
        0usize, 1, 7, 8, 9, 10, 12, 13, 15, 16, 18, 19, 22, 23, 24, 25,
    ]
    .iter()
    .all(|&index| bytes[index].is_ascii_digit())
}

/// `2026-12-16T21:36:41+03:00` (ISO 8601, локальное время).
fn stream_is_iso8601(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() != 25 {
        return false;
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || (bytes[19] != b'+' && bytes[19] != b'-')
        || bytes[22] != b':'
    {
        return false;
    }
    [
        0usize, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18, 20, 21, 23, 24,
    ]
    .iter()
    .all(|&index| bytes[index].is_ascii_digit())
}

#[test]
fn stream_log_format_and_access_log_parser_contexts_inheritance_and_escapes() {
    let dir = tempfile::tempdir().unwrap();
    let top = stream_log_path(dir.path(), "top.log");
    let own = stream_log_path(dir.path(), "own.log");
    let body = format!(
        "log_format custom escape=json '$remote_addr|$status|$upstream_addr|$session_time';\n\
         log_format plain escape=none '$remote_addr';\n\
         access_log \"{top}\" custom;\n\
         server {{ listen 127.0.0.1:31001; proxy_pass 127.0.0.1:9; }}\n\
         server {{ listen 127.0.0.1:31002; proxy_pass 127.0.0.1:9; access_log \"{own}\" plain if=$status; }}\n\
         server {{ listen 127.0.0.1:31003; proxy_pass 127.0.0.1:9; access_log off; }}\n"
    );
    let config = load_config(&stream_conf(&body));

    // Server без собственного access_log наследует набор блока stream.
    let inherited = &stream_virt_on(&config, 31001).access_logs;
    assert_eq!(inherited.len(), 1);
    assert_eq!(inherited[0].format.name, "custom");
    assert_eq!(inherited[0].format.escape, crate::vars::LogEscape::Json);
    assert!(inherited[0].format.template.mentions("status"));
    assert!(inherited[0].format.template.mentions("upstream_addr"));
    assert!(!inherited[0].format.template.mentions("uri"));
    assert!(inherited[0].condition.is_none());
    assert_eq!(inherited[0].path(), Some(std::path::Path::new(&top)));

    // Собственный access_log заменяет унаследованный набор целиком.
    let local = &stream_virt_on(&config, 31002).access_logs;
    assert_eq!(local.len(), 1);
    assert_eq!(local[0].format.name, "plain");
    assert_eq!(local[0].format.escape, crate::vars::LogEscape::None);
    assert!(local[0].condition.is_some());
    assert_eq!(local[0].path(), Some(std::path::Path::new(&own)));

    // `access_log off` на server отменяет наследование.
    assert!(stream_virt_on(&config, 31003).access_logs.is_empty());
}

#[test]
fn stream_log_format_accepts_stream_map_geo_and_set_variables_and_late_declarations() {
    let dir = tempfile::tempdir().unwrap();
    let log = stream_log_path(dir.path(), "map.log");
    let body = format!(
        "map $remote_port $mapped {{ default ok; }}\n\
         geo $remote_addr $located {{ default here; }}\n\
         log_format m '$mapped|$located|$local_set';\n\
         log_format late '$remote_addr $status';\n\
         access_log \"{log}\" m;\n\
         server {{ listen 127.0.0.1:31004; set $local_set yes; proxy_pass 127.0.0.1:9; access_log \"{log}\" late if=$mapped$local_set; }}\n"
    );
    let config = load_config(&stream_conf(&body));
    let virt = stream_virt_on(&config, 31004);
    assert_eq!(virt.access_logs.len(), 1);
    assert_eq!(virt.access_logs[0].format.name, "late");
    assert!(virt.access_logs[0].format.template.mentions("remote_addr"));
    assert!(virt.access_logs[0].condition.is_some());
    // `late` объявлен после дочернего server, но до `access_log` в тексте —
    // предварительный сбор форматов потока это разрешает, как и в HTTP-разборе.
    let top = load_config(&stream_conf(&format!(
        "log_format top '$mapped|$local_set';\nmap $remote_port $mapped {{ default ok; }}\nserver {{ listen 127.0.0.1:31005; set $local_set yes; proxy_pass 127.0.0.1:9; access_log \"{log}\" top; }}\n"
    )));
    let top_virt = stream_virt_on(&top, 31005);
    assert_eq!(top_virt.access_logs.len(), 1);
    assert!(top_virt.access_logs[0].format.template.mentions("mapped"));
    assert!(top_virt.access_logs[0]
        .format
        .template
        .mentions("local_set"));
}

#[test]
fn stream_log_name_combined_is_user_defined_and_namespace_is_isolated() {
    let dir = tempfile::tempdir().unwrap();
    let log = stream_log_path(dir.path(), "combined.log");
    let text = stream_conf(&format!(
        "log_format combined '$remote_addr $status';\n\
         server {{ listen 127.0.0.1:31006; proxy_pass 127.0.0.1:9; access_log \"{log}\" combined; }}"
    ));
    let config = load_config(&text);
    let sink = &stream_virt_on(&config, 31006).access_logs[0];
    assert_eq!(sink.format.name, "combined");
    assert!(sink.format.template.mentions("status"));
    assert!(!sink.format.template.mentions("request"));

    // HTTP-формат не виден в stream.
    let http_only = format!(
        "events {{}}\nhttp {{ log_format httponly '$status'; server {{ listen 127.0.0.1:31007; root t; }} }}\nstream {{ server {{ listen 127.0.0.1:31008; proxy_pass 127.0.0.1:9; access_log \"{log}\" httponly; }} }}\n"
    );
    let err = load_err(&http_only);
    assert!(
        err.contains("httponly") && err.contains("неизвестный формат"),
        "{err}"
    );

    // Stream-формат не виден в HTTP.
    let http_log = stream_log_path(dir.path(), "http.log");
    let stream_only = format!(
        "events {{}}\nhttp {{ server {{ listen 127.0.0.1:31009; root t; access_log \"{http_log}\" streamonly; }} }}\nstream {{ log_format streamonly '$remote_addr'; server {{ listen 127.0.0.1:31010; proxy_pass 127.0.0.1:9; }} }}\n"
    );
    let err = load_err(&stream_only);
    assert!(
        err.contains("streamonly") && err.contains("неизвестный формат"),
        "{err}"
    );
}

#[test]
fn stream_log_format_and_access_log_reject_invalid_config() {
    let dir = tempfile::tempdir().unwrap();
    let log = stream_log_path(dir.path(), "bad.log");
    let cases = vec![
        (
            "log_format x '$host'; server { listen 127.0.0.1:9; proxy_pass 127.0.0.1:9; }"
                .to_string(),
            "$host",
        ),
        (
            "log_format x '$uri'; server { listen 127.0.0.1:9; proxy_pass 127.0.0.1:9; }".to_string(),
            "$uri",
        ),
        (
            "log_format x '$request'; server { listen 127.0.0.1:9; proxy_pass 127.0.0.1:9; }".to_string(),
            "$request",
        ),
        (
            "log_format x '$http_user_agent'; server { listen 127.0.0.1:9; proxy_pass 127.0.0.1:9; }".to_string(),
            "$http_user_agent",
        ),
        (
            "log_format x '$upstream_first_byte_time'; server { listen 127.0.0.1:9; proxy_pass 127.0.0.1:9; }".to_string(),
            "$upstream_first_byte_time",
        ),
        (
            "log_format x '$nosuch'; server { listen 127.0.0.1:9; proxy_pass 127.0.0.1:9; }".to_string(),
            "$nosuch",
        ),
        (
            format!("server {{ listen 127.0.0.1:9; proxy_pass 127.0.0.1:9; access_log \"{log}\"; }}"),
            "log format is not specified",
        ),
        (
            format!("log_format x '$remote_addr'; server {{ listen 127.0.0.1:9; proxy_pass 127.0.0.1:9; access_log \"{log}\" nosuch; }}"),
            "nosuch",
        ),
        (
            "log_format x '$remote_addr'; log_format x '$status'; server { listen 127.0.0.1:9; proxy_pass 127.0.0.1:9; }".to_string(),
            "повторяется",
        ),
        (
            "server { listen 127.0.0.1:9; log_format x '$remote_addr'; proxy_pass 127.0.0.1:9; }".to_string(),
            "log_format",
        ),
        (
            "log_format x escape=weird '$remote_addr'; server { listen 127.0.0.1:9; proxy_pass 127.0.0.1:9; }".to_string(),
            "escape=default|json|none",
        ),
        (
            "log_format x; server { listen 127.0.0.1:9; proxy_pass 127.0.0.1:9; }".to_string(),
            "пустая строка",
        ),
        (
            format!("log_format x '$remote_addr'; server {{ listen 127.0.0.1:9; proxy_pass 127.0.0.1:9; access_log \"{log}\" x buffer=0; }}"),
            "buffer",
        ),
        (
            format!("log_format x '$remote_addr'; server {{ listen 127.0.0.1:9; proxy_pass 127.0.0.1:9; access_log \"{log}\" x gzip=10; }}"),
            "gzip",
        ),
        (
            format!("log_format x '$remote_addr'; server {{ listen 127.0.0.1:9; proxy_pass 127.0.0.1:9; access_log \"{log}\" x flush=1s; }}"),
            "buffer",
        ),
        (
            format!("log_format x '$remote_addr'; server {{ listen 127.0.0.1:9; proxy_pass 127.0.0.1:9; access_log \"{log}\" x if=$nosuch; }}"),
            "$nosuch",
        ),
        (
            format!("log_format x '$remote_addr'; server {{ listen 127.0.0.1:9; proxy_pass 127.0.0.1:9; access_log \"{log}\" x if=$host; }}"),
            "$host",
        ),
        (
            format!("log_format x '$remote_addr'; server {{ listen 127.0.0.1:9; proxy_pass 127.0.0.1:9; access_log \"{log}\" x; access_log off; }}"),
            "off",
        ),
        (
            format!("log_format x '$remote_addr'; server {{ listen 127.0.0.1:9; proxy_pass 127.0.0.1:9; access_log \"{log}\" x buffer=1k; access_log \"{log}\" x buffer=2k; }}"),
            "buffer/flush/gzip",
        ),
        (
            format!("log_format x '$remote_addr'; server {{ listen 127.0.0.1:9; proxy_pass 127.0.0.1:9; access_log \"{log}$remote_addr\" x; }}"),
            "переменные в пути",
        ),
    ];
    for (body, needle) in cases {
        let err = load_err(&stream_conf(&body));
        assert!(
            !err.is_empty() && err.contains(needle),
            "body={body:?} needle={needle:?} err={err:?}"
        );
    }
}

#[test]
fn stream_and_http_access_logs_share_file_buffer_settings_and_conflicts() {
    let dir = tempfile::tempdir().unwrap();
    let log = stream_log_path(dir.path(), "shared.log");
    let both = |stream_buffer: &str| {
        format!(
            "events {{}}\n\
             http {{ log_format h '$status'; server {{ listen 127.0.0.1:31020; root t; access_log \"{log}\" h buffer=1k flush=1s gzip=3; }} }}\n\
             stream {{ log_format s '$status'; server {{ listen 127.0.0.1:31021; proxy_pass 127.0.0.1:9; access_log \"{log}\" s buffer={stream_buffer} flush=1s gzip=3; }} }}\n"
        )
    };
    // Один и тот же путь с одинаковыми buffer/flush/gzip допустим в обоих
    // модулях: LogFile и его буфер общие.
    let config = load_config(&both("1k"));
    assert_eq!(stream_virt_on(&config, 31021).access_logs.len(), 1);
    assert_eq!(config.sites[0].reply.access_logs.len(), 1);

    // Другие параметры на том же пути — ошибка конфигурации, как в nginx.
    let err = load_err(&both("2k"));
    assert!(err.contains("buffer/flush/gzip"), "{err}");
}

#[tokio::test]
async fn tcp_access_log_echo_has_exact_final_variables_and_one_line() {
    let echo = Echo::tcp(true).await;
    let dir = tempfile::tempdir().unwrap();
    let log_file = dir.path().join("tcp.log");
    let log = stream_log_path(dir.path(), "tcp.log");
    let format = "log_format main '$remote_addr|$remote_port|$server_addr|$server_port|$protocol|$status|$bytes_sent|$bytes_received|$session_time|$upstream_addr|$upstream_bytes_sent|$upstream_bytes_received|$upstream_connect_time|$upstream_session_time|$time_local|$msec|$time_iso8601';";
    let text = stream_conf(&format!(
        "{format}\nserver {{\nlisten 127.0.0.1:0;\nproxy_pass {};\naccess_log \"{log}\" main;\n}}\n",
        echo.addr
    ));
    let running = Running::boot(&text).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let local = client.local_addr().unwrap();
    let payload = b"stream-log-payload";
    client.write_all(payload).await.unwrap();
    let mut got = vec![0u8; payload.len()];
    timeout(Duration::from_secs(3), client.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, payload);
    drop(client);

    let lines = stream_wait_log_lines(&log_file, 1).await;
    assert_eq!(lines.len(), 1, "{lines:?}");
    let fields: Vec<&str> = lines[0].split('|').collect();
    assert_eq!(fields.len(), 17, "{:?}", lines[0]);
    let len = payload.len().to_string();
    assert_eq!(fields[0], "127.0.0.1");
    assert_eq!(fields[1], local.port().to_string());
    assert_eq!(fields[2], "127.0.0.1");
    assert_eq!(fields[3], running.addr.port().to_string());
    assert_eq!(fields[4], "TCP");
    assert_eq!(fields[5], "200");
    assert_eq!(fields[6], len);
    assert_eq!(fields[7], len);
    assert!(stream_is_seconds_ms(fields[8]), "{:?}", fields[8]);
    assert_eq!(fields[9], echo.addr.to_string());
    assert_eq!(fields[10], len);
    assert_eq!(fields[11], len);
    assert!(stream_is_seconds_ms(fields[12]), "{:?}", fields[12]);
    assert!(stream_is_seconds_ms(fields[13]), "{:?}", fields[13]);
    assert!(stream_is_time_local(fields[14]), "{:?}", fields[14]);
    assert!(stream_is_seconds_ms(fields[15]), "{:?}", fields[15]);
    assert!(stream_is_iso8601(fields[16]), "{:?}", fields[16]);

    running.stop().await;
    assert_eq!(stream_log_text(&log_file).lines().count(), 1);
    echo.shutdown().await;
}

#[tokio::test]
async fn tcp_return_access_log_has_no_upstream_and_final_status() {
    let dir = tempfile::tempdir().unwrap();
    let plain_file = dir.path().join("return.log");
    let json_file = dir.path().join("return-json.log");
    let no_up_file = dir.path().join("return-no-up.log");
    let plain = stream_log_path(dir.path(), "return.log");
    let json = stream_log_path(dir.path(), "return-json.log");
    let no_up = stream_log_path(dir.path(), "return-no-up.log");
    let plain_format = "log_format ret '$protocol|$status|$bytes_sent|$bytes_received|$upstream_addr|$upstream_bytes_sent|$upstream_bytes_received|$upstream_connect_time|$upstream_session_time';";
    let json_format = r#"log_format ret_json escape=json '{"ua":"$upstream_addr","ct":"$upstream_connect_time","st":"$status","bs":"$bytes_sent"}';"#;
    let text = stream_conf(&format!(
        "{plain_format}\n{json_format}\nserver {{\nlisten 127.0.0.1:0;\nreturn \"hello\";\n\
         access_log \"{plain}\" ret;\naccess_log \"{json}\" ret_json;\naccess_log \"{no_up}\" ret if=$upstream_addr;\n}}\n"
    ));
    let running = Running::boot(&text).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let mut got = [0u8; 5];
    timeout(Duration::from_secs(3), client.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&got, b"hello");
    drop(client);

    let lines = stream_wait_log_lines(&plain_file, 1).await;
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0], "TCP|200|5|0|-|-|-|-|-");
    let json_lines = stream_wait_log_lines(&json_file, 1).await;
    assert_eq!(json_lines[0], r#"{"ua":"","ct":"","st":"200","bs":"5"}"#);
    // if=$upstream_addr: значение not_found в условии — пусто, запись
    // подавлена; файл открыт при разборе конфига, но остаётся пустым.
    assert!(stream_log_text(&no_up_file).is_empty());

    running.stop().await;
    assert_eq!(stream_log_text(&plain_file).lines().count(), 1);
}

#[tokio::test]
async fn tcp_access_log_failed_connect_is_502_with_attempted_peer() {
    let dead = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        addr
    };
    let dir = tempfile::tempdir().unwrap();
    let log_file = dir.path().join("failed.log");
    let log = stream_log_path(dir.path(), "failed.log");
    let format = "log_format failed '$status|$upstream_addr|$upstream_connect_time|$upstream_session_time|$upstream_bytes_sent|$upstream_bytes_received|$bytes_sent|$bytes_received';";
    let text = stream_conf(&format!(
        "{format}\nserver {{\nlisten 127.0.0.1:0;\nproxy_pass {dead};\nproxy_connect_timeout 2s;\naccess_log \"{log}\" failed;\n}}\n"
    ));
    let running = Running::boot(&text).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let mut buf = Vec::new();
    let _ = timeout(Duration::from_secs(3), client.read_to_end(&mut buf)).await;
    drop(client);

    let lines = stream_wait_log_lines(&log_file, 1).await;
    assert_eq!(lines.len(), 1, "{lines:?}");
    let fields: Vec<&str> = lines[0].split('|').collect();
    assert_eq!(fields.len(), 8, "{:?}", lines[0]);
    assert_eq!(fields[0], "502");
    assert_eq!(fields[1], dead.to_string());
    assert_eq!(fields[2], "-");
    assert!(stream_is_seconds_ms(fields[3]), "{:?}", fields[3]);
    assert_eq!(&fields[4..], ["0", "0", "0", "0"]);
    running.stop().await;
}

#[tokio::test]
async fn tcp_access_log_idle_timeout_is_200_and_written_once() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let backend = tokio::spawn(async move {
        let (_socket, _peer) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    let dir = tempfile::tempdir().unwrap();
    let log_file = dir.path().join("timeout.log");
    let log = stream_log_path(dir.path(), "timeout.log");
    let format = "log_format idle '$status|$bytes_received|$bytes_sent|$upstream_addr|$upstream_session_time';";
    let text = stream_conf(&format!(
        "{format}\nserver {{\nlisten 127.0.0.1:0;\nproxy_pass {upstream};\nproxy_timeout 250ms;\naccess_log \"{log}\" idle;\n}}\n"
    ));
    let running = Running::boot(&text).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    timeout(Duration::from_secs(3), client.write_all(b"x"))
        .await
        .unwrap()
        .unwrap();
    let mut got = Vec::new();
    timeout(Duration::from_secs(3), client.read_to_end(&mut got))
        .await
        .expect("proxy_timeout не закрыл сессию")
        .unwrap();
    assert!(got.is_empty());
    drop(client);

    let lines = stream_wait_log_lines(&log_file, 1).await;
    assert_eq!(lines.len(), 1, "{lines:?}");
    let fields: Vec<&str> = lines[0].split('|').collect();
    assert_eq!(fields.len(), 5, "{:?}", lines[0]);
    assert_eq!(fields[0], "200");
    assert_eq!(fields[1], "1");
    assert_eq!(fields[2], "0");
    assert_eq!(fields[3], upstream.to_string());
    assert!(stream_is_seconds_ms(fields[4]), "{:?}", fields[4]);
    let seconds: f64 = fields[4].parse().unwrap();
    assert!(seconds >= 0.2, "proxy_timeout слишком рано: {seconds}");

    running.stop().await;
    backend.abort();
    let _ = backend.await;
    assert_eq!(stream_log_text(&log_file).lines().count(), 1);
}

#[tokio::test]
async fn access_log_if_and_map_use_final_status_and_bytes() {
    let echo = Echo::tcp(true).await;
    let dir = tempfile::tempdir().unwrap();
    let status_file = dir.path().join("status.log");
    let bytes_file = dir.path().join("bytes.log");
    let map_file = dir.path().join("map.log");
    let early_file = dir.path().join("early.log");
    let status_log = stream_log_path(dir.path(), "status.log");
    let bytes_log = stream_log_path(dir.path(), "bytes.log");
    let map_log = stream_log_path(dir.path(), "map.log");
    let early_log = stream_log_path(dir.path(), "early.log");
    let text = stream_conf(&format!(
        "map $status $status_ok {{ 200 1; default 0; }}\n\
         log_format gate '$status|$bytes_received|$bytes_sent';\n\
         log_format early '$early|$status_ok|$status|$bytes_received';\n\
         server {{\nlisten 127.0.0.1:0;\nset $early $status_ok;\nproxy_pass {};\n\
         access_log \"{status_log}\" gate if=$status;\n\
         access_log \"{bytes_log}\" gate if=$bytes_received;\n\
         access_log \"{map_log}\" gate if=$status_ok;\n\
         access_log \"{early_log}\" early if=$status_ok;\n}}\n",
        echo.addr
    ));
    let running = Running::boot(&text).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let payload = b"conditional-final-bytes";
    client.write_all(payload).await.unwrap();
    let mut got = vec![0u8; payload.len()];
    timeout(Duration::from_secs(3), client.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    drop(client);

    let len = payload.len();
    let expected_gate = format!("200|{len}|{len}");
    for file in [&status_file, &bytes_file, &map_file] {
        let lines = stream_wait_log_lines(file, 1).await;
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0], expected_gate);
    }
    // $early был вычислен через map ещё в set-фазе и остался "0"; сам map в
    // лог-фазе пересчитан по финальному $status → "1". if=$status_ok тоже
    // видит финальное значение (иначе файл был бы пуст).
    let early_lines = stream_wait_log_lines(&early_file, 1).await;
    assert_eq!(early_lines[0], format!("0|1|200|{len}"));
    running.stop().await;
    echo.shutdown().await;
}

#[tokio::test]
async fn tcp_access_log_concurrent_sessions_stay_intact_across_multiple_sinks() {
    let echo = Echo::tcp(true).await;
    let dir = tempfile::tempdir().unwrap();
    let a_file = dir.path().join("a.log");
    let b_file = dir.path().join("b.log");
    let a_log = stream_log_path(dir.path(), "a.log");
    let b_log = stream_log_path(dir.path(), "b.log");
    let text = stream_conf(&format!(
        "log_format many '$remote_port|$bytes_received|$status';\n\
         server {{\nlisten 127.0.0.1:0;\nproxy_pass {};\n\
         access_log \"{a_log}\" many;\naccess_log \"{b_log}\" many;\n}}\n",
        echo.addr
    ));
    let running = Running::boot(&text).await;
    let barrier = Arc::new(tokio::sync::Barrier::new(12));
    let mut tasks = Vec::new();
    for index in 0..12 {
        let addr = running.addr;
        let barrier = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            let payload = format!("concurrent-{index:02}");
            let mut client = TcpStream::connect(addr).await.unwrap();
            let port = client.local_addr().unwrap().port();
            client.write_all(payload.as_bytes()).await.unwrap();
            let mut got = vec![0u8; payload.len()];
            timeout(Duration::from_secs(3), client.read_exact(&mut got))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(got, payload.as_bytes());
            // Держим все соединения открытыми одновременно, чтобы локальные
            // порты гарантированно различались и сессии пересекались.
            barrier.wait().await;
            drop(client);
            port
        }));
    }
    let mut ports = std::collections::HashSet::new();
    for task in tasks {
        assert!(
            ports.insert(task.await.unwrap()),
            "порты клиентов повторились"
        );
    }
    assert_eq!(ports.len(), 12);

    for file in [&a_file, &b_file] {
        let lines = stream_wait_log_lines(file, 12).await;
        assert_eq!(lines.len(), 12, "{lines:?}");
        let mut seen = std::collections::HashSet::new();
        for line in &lines {
            let fields: Vec<&str> = line.split('|').collect();
            assert_eq!(fields.len(), 3, "{line:?}");
            assert_eq!(fields[1], "13", "{line:?}");
            assert_eq!(fields[2], "200", "{line:?}");
            let port: u16 = fields[0].parse().unwrap();
            assert!(seen.insert(port), "дубликат строки/порта: {line:?}");
        }
        assert_eq!(seen, ports);
    }

    running.stop().await;
    assert_eq!(stream_log_text(&a_file).lines().count(), 12);
    assert_eq!(stream_log_text(&b_file).lines().count(), 12);
    echo.shutdown().await;
}

#[tokio::test]
async fn stream_access_log_reuses_buffer_flush_timer_and_gzip() {
    use std::io::Read as _;

    let echo = Echo::tcp(true).await;
    let dir = tempfile::tempdir().unwrap();
    let plain_file = dir.path().join("plain.log");
    let gzip_file = dir.path().join("gzip.log");
    let plain_log = stream_log_path(dir.path(), "plain.log");
    let gzip_log = stream_log_path(dir.path(), "gzip.log");
    let text = stream_conf(&format!(
        "log_format buffered '$remote_addr|$status|$bytes_sent|$bytes_received';\n\
         server {{\nlisten 127.0.0.1:0;\nproxy_pass {};\n\
         access_log \"{plain_log}\" buffered buffer=256 flush=100ms;\n\
         access_log \"{gzip_log}\" buffered buffer=256 gzip;\n}}\n",
        echo.addr
    ));
    let running = Running::boot(&text).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let payload = b"buffer-test";
    client.write_all(payload).await.unwrap();
    let mut got = vec![0u8; payload.len()];
    timeout(Duration::from_secs(3), client.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    drop(client);

    // flush=100ms срабатывает без остановки сервера (таймер общего LogFile).
    let lines = stream_wait_log_lines(&plain_file, 1).await;
    assert_eq!(
        lines[0],
        format!("127.0.0.1|200|{}|{}", payload.len(), payload.len())
    );
    // gzip+буфер без flush остаётся в памяти до штатной остановки; после
    // остановки буфер сбрасывается gzip-потоком, который можно распаковать.
    running.stop().await;
    let bytes = std::fs::read(&gzip_file).unwrap();
    let mut decoder = flate2::read::MultiGzDecoder::new(bytes.as_slice());
    let mut decoded = String::new();
    decoder.read_to_string(&mut decoded).unwrap();
    assert_eq!(decoded.lines().count(), 1, "{decoded:?}");
    assert_eq!(
        decoded.trim_end(),
        format!("127.0.0.1|200|{}|{}", payload.len(), payload.len())
    );
    echo.shutdown().await;
}

#[tokio::test]
async fn tcp_dynamic_proxy_pass_access_log_records_selected_peer() {
    let echo = Echo::tcp(true).await;
    let dir = tempfile::tempdir().unwrap();
    let log_file = dir.path().join("dynamic.log");
    let log = stream_log_path(dir.path(), "dynamic.log");
    let text = stream_conf(&format!(
        "map $remote_port $dest {{ default {}; }}\n\
         log_format dyn '$status|$upstream_addr|$upstream_connect_time|$bytes_received';\n\
         server {{\nlisten 127.0.0.1:0;\nproxy_pass $dest;\naccess_log \"{log}\" dyn;\n}}\n",
        echo.addr
    ));
    let running = Running::boot(&text).await;
    roundtrip(running.addr, b"dynamic-log").await;
    // roundtrip возвращает управление после чтения ответа, но соединение ещё
    // открыто; закрываем клиента новым соединением с явным drop.
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client.write_all(b"dynamic-log-2").await.unwrap();
    let mut got = vec![0u8; 13];
    timeout(Duration::from_secs(3), client.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    drop(client);

    let lines = stream_wait_log_lines(&log_file, 2).await;
    assert_eq!(lines.len(), 2, "{lines:?}");
    for line in &lines {
        let fields: Vec<&str> = line.split('|').collect();
        assert_eq!(fields.len(), 4, "{line:?}");
        assert_eq!(fields[0], "200");
        assert_eq!(fields[1], echo.addr.to_string());
        assert!(stream_is_seconds_ms(fields[2]), "{:?}", fields[2]);
        assert_ne!(fields[2], "-");
    }
    assert!(lines.iter().any(|line| line.ends_with("|11")));
    running.stop().await;
    echo.shutdown().await;
}

#[tokio::test]
async fn udp_access_log_is_emitted_per_datagram_with_protocol_udp() {
    let echo = Echo::udp().await;
    let dir = tempfile::tempdir().unwrap();
    let log_file = dir.path().join("udp.log");
    let log = stream_log_path(dir.path(), "udp.log");
    let text = stream_conf(&format!(
        "log_format udp '$protocol|$status|$bytes_sent|$bytes_received|$upstream_addr|$upstream_bytes_sent|$upstream_bytes_received|$upstream_connect_time|$upstream_session_time';\n\
         server {{\nlisten 127.0.0.1:0 udp;\nproxy_pass {};\naccess_log \"{log}\" udp;\n}}\n",
        echo.addr
    ));
    let running = Running::boot(&text).await;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = [0u8; 128];
    for payload in [&b"one"[..], &b"a-longer-datagram"[..]] {
        socket.send_to(payload, running.addr).await.unwrap();
        let (n, _) = timeout(Duration::from_secs(3), socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], payload);
    }
    let lines = stream_wait_log_lines(&log_file, 2).await;
    assert_eq!(lines.len(), 2, "{lines:?}");
    let expected_lengths = ["3", "17"];
    for (line, expected) in lines.iter().zip(expected_lengths) {
        let fields: Vec<&str> = line.split('|').collect();
        assert_eq!(fields.len(), 9, "{line:?}");
        assert_eq!(fields[0], "UDP");
        assert_eq!(fields[1], "200");
        assert_eq!(fields[2], expected, "{line:?}");
        assert_eq!(fields[3], expected, "{line:?}");
        assert_eq!(fields[4], echo.addr.to_string());
        assert_eq!(fields[5], expected, "{line:?}");
        assert_eq!(fields[6], expected, "{line:?}");
        assert!(stream_is_seconds_ms(fields[7]), "{:?}", fields[7]);
        assert!(stream_is_seconds_ms(fields[8]), "{:?}", fields[8]);
    }
    // Каждый датаграмм — отдельный «сеанс» в текущей модели: счётчики не
    // накапливаются между датаграммами (в отличие от UDP-сессии nginx).
    running.stop().await;
    echo.shutdown().await;
}

#[tokio::test]
async fn stream_access_log_reuses_syslog_destination() {
    let dir = tempfile::tempdir().unwrap();
    let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let syslog_addr = receiver.local_addr().unwrap();
    let log_format = "log_format sys '$status|$protocol|$bytes_received';";
    let text = stream_conf(&format!(
        "{log_format}\nserver {{\nlisten 127.0.0.1:0;\nreturn \"ok\";\n\
         access_log syslog:server={syslog_addr},tag=streamlog sys;\n}}\n"
    ));
    let running = Running::boot(&text).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let mut got = [0u8; 2];
    timeout(Duration::from_secs(3), client.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&got, b"ok");
    drop(client);

    let mut buf = [0u8; 1024];
    let (n, _) = timeout(Duration::from_secs(3), receiver.recv_from(&mut buf))
        .await
        .expect("syslog access_log не отправлен")
        .unwrap();
    let message = String::from_utf8_lossy(&buf[..n]);
    // facility local7 (23) * 8 + severity info (6) = 190.
    assert!(message.starts_with("<190>"), "{message:?}");
    assert!(message.contains(" streamlog: "), "{message:?}");
    assert!(message.ends_with("streamlog: 200|TCP|0"), "{message:?}");
    running.stop().await;
    drop(dir);
}

#[tokio::test]
async fn stream_tls_handshake_failure_is_logged_as_500() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_ca(dir.path(), "log-ca");
    let (cert, key, _) = issue_server(&ca, dir.path(), "log", &["localhost"]);
    let log_file = dir.path().join("tls-fail.log");
    let log = stream_log_path(dir.path(), "tls-fail.log");
    let text = stream_conf(&format!(
        "log_format tls '$status|$protocol|$bytes_sent|$bytes_received|$remote_addr';\n\
         server {{\nlisten 127.0.0.1:0 ssl;\nssl_certificate \"{}\";\nssl_certificate_key \"{}\";\n\
         ssl_handshake_timeout 2s;\nreturn \"never\";\naccess_log \"{log}\" tls;\n}}\n",
        tls_path(&cert),
        tls_path(&key)
    ));
    let running = Running::boot(&text).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let _ = client.write_all(b"this is not a TLS ClientHello\r\n").await;
    let mut buf = Vec::new();
    let _ = timeout(Duration::from_secs(3), client.read_to_end(&mut buf)).await;
    drop(client);

    let lines = stream_wait_log_lines(&log_file, 1).await;
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0], "500|TCP|0|0|127.0.0.1");
    running.stop().await;
}

fn load_stream_conf(path: &Path) -> crate::config::Config {
    crate::config::load(path).unwrap()
}

async fn tcp_return_body(addr: SocketAddr) -> Vec<u8> {
    let mut client = TcpStream::connect(addr).await.unwrap();
    let mut got = Vec::new();
    timeout(Duration::from_secs(3), client.read_to_end(&mut got))
        .await
        .unwrap()
        .unwrap();
    got
}

#[test]
fn stream_geoip_country_and_city_mmdb_load() {
    let dir = tempfile::tempdir().unwrap();
    let country = dir.path().join("country.mmdb");
    let city = dir.path().join("city.mmdb");
    std::fs::write(&country, country_mmdb(std::net::Ipv4Addr::LOCALHOST, "FI")).unwrap();
    std::fs::write(&city, city_mmdb(std::net::Ipv4Addr::LOCALHOST, "Helsinki")).unwrap();
    let conf = dir.path().join("nginx.conf");
    std::fs::write(
        &conf,
        stream_conf(&format!(
            "geoip_country \"{}\"; geoip_city \"{}\";\n\
             server {{ listen 127.0.0.1:9; return $geoip_country_code; }}\n",
            tls_path(&country),
            tls_path(&city)
        )),
    )
    .unwrap();
    let config = load_stream_conf(&conf);
    assert_eq!(config.stream.specs.len(), 1);
}

#[tokio::test]
async fn stream_return_geoip_country_code_for_known_client() {
    let dir = tempfile::tempdir().unwrap();
    let country = dir.path().join("country.mmdb");
    std::fs::write(&country, country_mmdb(std::net::Ipv4Addr::LOCALHOST, "FI")).unwrap();
    let running = Running::boot(&stream_conf(&format!(
        "geoip_country \"{}\";\nserver {{ listen 127.0.0.1:0; return $geoip_country_code; }}\n",
        tls_path(&country)
    )))
    .await;
    assert_eq!(tcp_return_body(running.addr).await, b"FI");
    running.stop().await;
}

#[tokio::test]
async fn stream_return_geoip_country_code_empty_for_unknown_client() {
    let dir = tempfile::tempdir().unwrap();
    let country = dir.path().join("country.mmdb");
    std::fs::write(
        &country,
        country_mmdb(std::net::Ipv4Addr::new(10, 1, 2, 3), "FI"),
    )
    .unwrap();
    let running = Running::boot(&stream_conf(&format!(
        "geoip_country \"{}\";\nserver {{ listen 127.0.0.1:0; return $geoip_country_code; }}\n",
        tls_path(&country)
    )))
    .await;
    assert_eq!(tcp_return_body(running.addr).await, b"");
    running.stop().await;
}

#[tokio::test]
async fn stream_return_geoip_city_english_name() {
    let dir = tempfile::tempdir().unwrap();
    let city = dir.path().join("city.mmdb");
    std::fs::write(&city, city_mmdb(std::net::Ipv4Addr::LOCALHOST, "Helsinki")).unwrap();
    let running = Running::boot(&stream_conf(&format!(
        "geoip_city \"{}\";\nserver {{ listen 127.0.0.1:0; return $geoip_city; }}\n",
        tls_path(&city)
    )))
    .await;
    assert_eq!(tcp_return_body(running.addr).await, b"Helsinki");
    running.stop().await;
}

#[test]
fn stream_server_geoip_country_fails_load() {
    let err = load_err(&stream_conf(
        "server { listen 127.0.0.1:9; geoip_country country.mmdb; proxy_pass 127.0.0.1:9; }\n",
    ));
    assert!(err.contains("geoip_country"), "{err}");
    assert!(err.contains("не в этом блоке"), "{err}");
}

#[test]
fn stream_geoip_org_mmdb_load() {
    let dir = tempfile::tempdir().unwrap();
    let org = dir.path().join("org.mmdb");
    std::fs::write(&org, org_mmdb(std::net::Ipv4Addr::LOCALHOST, "Example ASN")).unwrap();
    let conf = dir.path().join("nginx.conf");
    std::fs::write(
        &conf,
        stream_conf(&format!(
            "geoip_org \"{}\";\n\
             server {{ listen 127.0.0.1:9; return $geoip_org; }}\n",
            tls_path(&org)
        )),
    )
    .unwrap();
    let config = load_stream_conf(&conf);
    assert_eq!(config.stream.specs.len(), 1);
}

#[tokio::test]
async fn stream_return_geoip_org_for_known_client() {
    let dir = tempfile::tempdir().unwrap();
    let org = dir.path().join("org.mmdb");
    std::fs::write(&org, org_mmdb(std::net::Ipv4Addr::LOCALHOST, "Example ASN")).unwrap();
    let running = Running::boot(&stream_conf(&format!(
        "geoip_org \"{}\";\nserver {{ listen 127.0.0.1:0; return $geoip_org; }}\n",
        tls_path(&org)
    )))
    .await;
    assert_eq!(tcp_return_body(running.addr).await, b"Example ASN");
    running.stop().await;
}

#[tokio::test]
async fn stream_return_geoip_org_empty_for_unknown_client() {
    let dir = tempfile::tempdir().unwrap();
    let org = dir.path().join("org.mmdb");
    std::fs::write(
        &org,
        org_mmdb(std::net::Ipv4Addr::new(10, 1, 2, 3), "Example ASN"),
    )
    .unwrap();
    let running = Running::boot(&stream_conf(&format!(
        "geoip_org \"{}\";\nserver {{ listen 127.0.0.1:0; return $geoip_org; }}\n",
        tls_path(&org)
    )))
    .await;
    assert_eq!(tcp_return_body(running.addr).await, b"");
    running.stop().await;
}

#[test]
fn stream_server_geoip_org_fails_load() {
    let err = load_err(&stream_conf(
        "server { listen 127.0.0.1:9; geoip_org org.mmdb; proxy_pass 127.0.0.1:9; }\n",
    ));
    assert!(err.contains("geoip_org"), "{err}");
    assert!(err.contains("не в этом блоке"), "{err}");
}

#[test]
fn stream_geoip_proxy_fails_load() {
    let proxy = load_err(&stream_conf(
        "geoip_proxy 127.0.0.1;\nserver { listen 127.0.0.1:9; proxy_pass 127.0.0.1:9; }\n",
    ));
    assert!(proxy.contains("geoip_proxy"), "{proxy}");
    assert!(proxy.contains("есть в nginx, у нас пока нет"), "{proxy}");
    let recursive = load_err(&stream_conf(
        "geoip_proxy_recursive on;\nserver { listen 127.0.0.1:9; proxy_pass 127.0.0.1:9; }\n",
    ));
    assert!(recursive.contains("geoip_proxy_recursive"), "{recursive}");
    assert!(
        recursive.contains("есть в nginx, у нас пока нет"),
        "{recursive}"
    );
}

#[test]
fn stream_geoip_missing_file_fails_load() {
    let err = load_err(&stream_conf(
        "geoip_country a.mmdb;\nserver { listen 127.0.0.1:9; proxy_pass 127.0.0.1:9; }\n",
    ));
    assert!(
        err.contains("нет файла") || err.contains("нужен файл mmdb"),
        "{err}"
    );
}

struct MmdbNode {
    left: u32,
    right: u32,
}

fn country_mmdb(ip: std::net::Ipv4Addr, code: &str) -> Vec<u8> {
    let mut record = Vec::new();
    mmdb_size(&mut record, 7, 1);
    mmdb_string(&mut record, "country");
    mmdb_size(&mut record, 7, 1);
    mmdb_string(&mut record, "iso_code");
    mmdb_string(&mut record, code);
    mmdb_file(&[(ip, record)], "GeoIP2-Country")
}

fn city_mmdb(ip: std::net::Ipv4Addr, name: &str) -> Vec<u8> {
    let mut record = Vec::new();
    mmdb_size(&mut record, 7, 1);
    mmdb_string(&mut record, "city");
    mmdb_size(&mut record, 7, 1);
    mmdb_string(&mut record, "names");
    mmdb_size(&mut record, 7, 1);
    mmdb_string(&mut record, "en");
    mmdb_string(&mut record, name);
    mmdb_file(&[(ip, record)], "GeoIP2-City")
}

fn org_mmdb(ip: std::net::Ipv4Addr, name: &str) -> Vec<u8> {
    let mut record = Vec::new();
    mmdb_size(&mut record, 7, 1);
    mmdb_string(&mut record, "autonomous_system_organization");
    mmdb_string(&mut record, name);
    mmdb_file(&[(ip, record)], "GeoLite2-ASN")
}

fn mmdb_file(rows: &[(std::net::Ipv4Addr, Vec<u8>)], database_type: &str) -> Vec<u8> {
    let mut data = Vec::new();
    let mut leaves = Vec::new();
    for (ip, record) in rows {
        leaves.push((u32::from(*ip), data.len() as u32));
        data.extend_from_slice(record);
    }
    let mut nodes = vec![MmdbNode {
        left: u32::MAX,
        right: u32::MAX,
    }];
    for (ip, offset) in leaves {
        mmdb_insert(&mut nodes, ip, offset);
    }
    let node_count = nodes.len() as u32;
    for node in &mut nodes {
        mmdb_fix(&mut node.left, node_count);
        mmdb_fix(&mut node.right, node_count);
    }
    let mut file = Vec::new();
    for node in &nodes {
        mmdb_u24(&mut file, node.left);
        mmdb_u24(&mut file, node.right);
    }
    file.extend(std::iter::repeat_n(0u8, 16));
    file.extend_from_slice(&data);
    file.extend_from_slice(&[0xab, 0xcd, 0xef]);
    file.extend_from_slice(b"MaxMind.com");
    let mut meta = Vec::new();
    mmdb_size(&mut meta, 7, 9);
    mmdb_string(&mut meta, "node_count");
    mmdb_uint(&mut meta, 6, u64::from(node_count));
    mmdb_string(&mut meta, "record_size");
    mmdb_uint(&mut meta, 5, 24);
    mmdb_string(&mut meta, "ip_version");
    mmdb_uint(&mut meta, 5, 4);
    mmdb_string(&mut meta, "database_type");
    mmdb_string(&mut meta, database_type);
    mmdb_string(&mut meta, "languages");
    mmdb_size(&mut meta, 11, 1);
    mmdb_string(&mut meta, "en");
    mmdb_string(&mut meta, "binary_format_major_version");
    mmdb_uint(&mut meta, 5, 2);
    mmdb_string(&mut meta, "binary_format_minor_version");
    mmdb_uint(&mut meta, 5, 0);
    mmdb_string(&mut meta, "build_epoch");
    mmdb_uint(&mut meta, 9, 1_700_000_000);
    mmdb_string(&mut meta, "description");
    mmdb_size(&mut meta, 7, 1);
    mmdb_string(&mut meta, "en");
    mmdb_string(&mut meta, "test");
    file.extend_from_slice(&meta);
    file
}

fn mmdb_insert(nodes: &mut Vec<MmdbNode>, ip: u32, offset: u32) {
    let mut index = 0usize;
    for bit in (0..32).rev() {
        let right = (ip >> bit) & 1 == 1;
        if bit == 0 {
            let pointer = (1 << 31) | offset;
            if right {
                nodes[index].right = pointer;
            } else {
                nodes[index].left = pointer;
            }
            return;
        }
        let child = if right {
            nodes[index].right
        } else {
            nodes[index].left
        };
        if child == u32::MAX {
            let next = nodes.len();
            nodes.push(MmdbNode {
                left: u32::MAX,
                right: u32::MAX,
            });
            if right {
                nodes[index].right = next as u32;
            } else {
                nodes[index].left = next as u32;
            }
            index = next;
        } else {
            index = child as usize;
        }
    }
}

fn mmdb_fix(slot: &mut u32, node_count: u32) {
    if *slot == u32::MAX {
        *slot = node_count;
    } else if *slot & (1 << 31) != 0 {
        let offset = *slot & !(1 << 31);
        *slot = node_count + 16 + offset;
    }
}

fn mmdb_u24(out: &mut Vec<u8>, value: u32) {
    out.push((value >> 16) as u8);
    out.push((value >> 8) as u8);
    out.push(value as u8);
}

fn mmdb_size(out: &mut Vec<u8>, type_id: u8, size: usize) {
    let stored = if type_id < 8 { type_id } else { 0 };
    if size < 29 {
        out.push((stored << 5) | size as u8);
    } else {
        out.push((stored << 5) | 29);
    }
    if type_id >= 8 {
        out.push(type_id - 7);
    }
    if size >= 29 {
        out.push((size - 29) as u8);
    }
}

fn mmdb_string(out: &mut Vec<u8>, text: &str) {
    mmdb_size(out, 2, text.len());
    out.extend_from_slice(text.as_bytes());
}

fn mmdb_uint(out: &mut Vec<u8>, type_id: u8, value: u64) {
    if value == 0 {
        mmdb_size(out, type_id, 0);
        return;
    }
    let bytes = value.to_be_bytes();
    let start = bytes.iter().position(|byte| *byte != 0).unwrap();
    mmdb_size(out, type_id, bytes.len() - start);
    out.extend_from_slice(&bytes[start..]);
}

fn stream_fallback_ocsp(config: &crate::config::Config) -> Option<Vec<u8>> {
    config.stream.specs[0]
        .tls
        .as_ref()
        .unwrap()
        .slots
        .fallback_ocsp()
}

fn issue_server_chain(ca: &Ca, dir: &Path, stem: &str, names: &[&str]) -> (PathBuf, PathBuf) {
    let (cert, key, _) = issue_server(ca, dir, stem, names);
    let mut pem = std::fs::read(&cert).unwrap();
    pem.extend(std::fs::read(&ca.pem).unwrap());
    std::fs::write(&cert, pem).unwrap();
    (cert, key)
}

struct StreamOcspResponder {
    port: u16,
    hits: Arc<AtomicUsize>,
    body: Arc<Mutex<Vec<u8>>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl StreamOcspResponder {
    fn spawn(body: Vec<u8>) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        Self::serve(listener, body)
    }

    fn serve(listener: std::net::TcpListener, body: Vec<u8>) -> Self {
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let body = Arc::new(Mutex::new(body));
        let stop = Arc::new(AtomicBool::new(false));
        let hits_t = Arc::clone(&hits);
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

impl Drop for StreamOcspResponder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[test]
fn stream_ssl_stapling_parser_inherits_overrides_and_rejects_bad_values() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_ca(dir.path(), "staple-parser-ca");
    let (cert, key, _) = issue_server(&ca, dir.path(), "staple-parser", &["localhost"]);
    let c = tls_path(&cert);
    let k = tls_path(&key);

    let inherit = stream_conf(&format!(
        "ssl_certificate \"{c}\";\nssl_certificate_key \"{k}\";\nssl_stapling on;\nserver {{\nlisten 127.0.0.1:0 ssl;\nreturn \"ok\";\n}}\n"
    ));
    assert!(
        load_config(&inherit).stream.specs[0].tls.is_some(),
        "{inherit}"
    );

    let override_off = stream_conf(&format!(
        "ssl_certificate \"{c}\";\nssl_certificate_key \"{k}\";\nssl_stapling on;\nserver {{\nlisten 127.0.0.1:0 ssl;\nssl_stapling off;\nreturn \"ok\";\n}}\n"
    ));
    assert!(
        load_config(&override_off).stream.specs[0].tls.is_some(),
        "{override_off}"
    );

    let inherit_verify = stream_conf(&format!(
        "ssl_certificate \"{c}\";\nssl_certificate_key \"{k}\";\nssl_stapling_verify on;\nserver {{\nlisten 127.0.0.1:0 ssl;\nreturn \"ok\";\n}}\n"
    ));
    assert!(
        load_config(&inherit_verify).stream.specs[0].tls.is_some(),
        "{inherit_verify}"
    );

    let inherit_responder = stream_conf(&format!(
        "ssl_certificate \"{c}\";\nssl_certificate_key \"{k}\";\nssl_stapling_responder http://127.0.0.1/;\nserver {{\nlisten 127.0.0.1:0 ssl;\nreturn \"ok\";\n}}\n"
    ));
    assert!(
        load_config(&inherit_responder).stream.specs[0]
            .tls
            .is_some(),
        "{inherit_responder}"
    );

    for (text, needle) in [
        (
            stream_conf("ssl_stapling on;\nssl_stapling off;\nserver { listen 127.0.0.1:9; return \"ok\"; }\n"),
            "повторяется",
        ),
        (
            stream_conf(&format!(
                "server {{ listen 127.0.0.1:9 ssl; ssl_certificate \"{c}\"; ssl_certificate_key \"{k}\"; ssl_stapling maybe; return \"ok\"; }}"
            )),
            "on или off",
        ),
        (
            stream_conf(&format!(
                "server {{ listen 127.0.0.1:9 ssl; ssl_certificate \"{c}\"; ssl_certificate_key \"{k}\"; ssl_stapling_verify maybe; return \"ok\"; }}"
            )),
            "on или off",
        ),
        (
            stream_conf(&format!(
                "server {{ listen 127.0.0.1:9 ssl; ssl_certificate \"{c}\"; ssl_certificate_key \"{k}\"; ssl_stapling_responder https://127.0.0.1/; return \"ok\"; }}"
            )),
            "ssl_stapling_responder",
        ),
        (
            "events {} mail { server { listen 127.0.0.1:9; protocol smtp; ssl_stapling on; } }"
                .to_string(),
            "ssl_stapling",
        ),
    ] {
        let err = load_err(&text);
        assert!(err.contains(needle), "{text} -> {err}");
    }
}

#[test]
fn stream_ssl_stapling_file_installs_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_ca(dir.path(), "staple-file-ca");
    let (cert, key, _) = issue_server(&ca, dir.path(), "staple-file", &["localhost"]);
    let staple = dir.path().join("staple.der");
    std::fs::write(&staple, [1, 2, 3, 4]).unwrap();
    let text = stream_conf(&format!(
        "server {{\nlisten 127.0.0.1:0 ssl;\nssl_certificate \"{}\";\nssl_certificate_key \"{}\";\nssl_stapling_file \"{}\";\nreturn \"ok\";\n}}\n",
        tls_path(&cert),
        tls_path(&key),
        tls_path(&staple)
    ));
    let config = load_config(&text);
    assert_eq!(stream_fallback_ocsp(&config), Some(vec![1, 2, 3, 4]));
}

#[test]
fn stream_ssl_stapling_on_installs_responder_body() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_ca(dir.path(), "staple-net-ca");
    let (cert, key) = issue_server_chain(&ca, dir.path(), "staple-net", &["localhost"]);
    let staple = b"stream-ocsp-staple".to_vec();
    let responder = StreamOcspResponder::spawn(staple.clone());
    let text = stream_conf(&format!(
        "server {{\nlisten 127.0.0.1:0 ssl;\nssl_certificate \"{}\";\nssl_certificate_key \"{}\";\nssl_stapling on;\nssl_stapling_responder {};\nreturn \"ok\";\n}}\n",
        tls_path(&cert),
        tls_path(&key),
        responder.url()
    ));
    let config = load_config(&text);
    assert_eq!(responder.hits.load(Ordering::SeqCst), 1);
    assert_eq!(stream_fallback_ocsp(&config), Some(staple));
}

#[test]
fn stream_ssl_stapling_off_does_not_contact_responder() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_ca(dir.path(), "staple-off-ca");
    let (cert, key) = issue_server_chain(&ca, dir.path(), "staple-off", &["localhost"]);
    let responder = StreamOcspResponder::spawn(b"unused".to_vec());
    let text = stream_conf(&format!(
        "server {{\nlisten 127.0.0.1:0 ssl;\nssl_certificate \"{}\";\nssl_certificate_key \"{}\";\nssl_stapling off;\nssl_stapling_responder {};\nreturn \"ok\";\n}}\n",
        tls_path(&cert),
        tls_path(&key),
        responder.url()
    ));
    let config = load_config(&text);
    assert_eq!(responder.hits.load(Ordering::SeqCst), 0);
    assert_eq!(stream_fallback_ocsp(&config), None);
}

#[test]
fn stream_ssl_stapling_file_wins_over_network() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_ca(dir.path(), "staple-win-ca");
    let (cert, key) = issue_server_chain(&ca, dir.path(), "staple-win", &["localhost"]);
    let responder = StreamOcspResponder::spawn(b"from-network".to_vec());
    let staple = dir.path().join("staple.der");
    std::fs::write(&staple, [9, 8, 7, 6]).unwrap();
    let text = stream_conf(&format!(
        "server {{\nlisten 127.0.0.1:0 ssl;\nssl_certificate \"{}\";\nssl_certificate_key \"{}\";\nssl_stapling on;\nssl_stapling_file \"{}\";\nssl_stapling_responder {};\nreturn \"ok\";\n}}\n",
        tls_path(&cert),
        tls_path(&key),
        tls_path(&staple),
        responder.url()
    ));
    let config = load_config(&text);
    assert_eq!(responder.hits.load(Ordering::SeqCst), 0);
    assert_eq!(stream_fallback_ocsp(&config), Some(vec![9, 8, 7, 6]));
}

#[test]
fn stream_ssl_stapling_verify_on_rejects_garbage_file() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_ca(dir.path(), "staple-verify-ca");
    let (cert, key, _) = issue_server(&ca, dir.path(), "staple-verify", &["localhost"]);
    let staple = dir.path().join("staple.der");
    std::fs::write(&staple, [1, 2, 3, 4]).unwrap();
    let text = stream_conf(&format!(
        "server {{\nlisten 127.0.0.1:0 ssl;\nssl_certificate \"{}\";\nssl_certificate_key \"{}\";\nssl_stapling_file \"{}\";\nssl_stapling_verify on;\nreturn \"ok\";\n}}\n",
        tls_path(&cert),
        tls_path(&key),
        tls_path(&staple)
    ));
    let config = load_config(&text);
    assert_eq!(stream_fallback_ocsp(&config), None);
}

#[test]
fn stream_ssl_stapling_closed_responder_still_loads() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_ca(dir.path(), "staple-closed-ca");
    let (cert, key) = issue_server_chain(&ca, dir.path(), "staple-closed", &["localhost"]);
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let text = stream_conf(&format!(
        "server {{\nlisten 127.0.0.1:0 ssl;\nssl_certificate \"{}\";\nssl_certificate_key \"{}\";\nssl_stapling on;\nssl_stapling_responder http://127.0.0.1:{port}/ocsp;\nreturn \"ok\";\n}}\n",
        tls_path(&cert),
        tls_path(&key)
    ));
    let config = load_config(&text);
    assert!(config.stream.specs[0].tls.is_some());
    assert_eq!(stream_fallback_ocsp(&config), None);
}

fn bind_stream_ocsp_listener() -> (std::net::TcpListener, String) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, format!("http://127.0.0.1:{port}/ocsp"))
}

fn der_len(len: usize) -> Vec<u8> {
    if len < 128 {
        vec![len as u8]
    } else if len < 256 {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn der_seq(content: &[u8]) -> Vec<u8> {
    der_tlv(0x30, content)
}

fn der_octet(content: &[u8]) -> Vec<u8> {
    der_tlv(0x04, content)
}

fn der_int(content: &[u8]) -> Vec<u8> {
    let mut bytes = content;
    while bytes.len() > 1 && bytes[0] == 0 && bytes[1] & 0x80 == 0 {
        bytes = &bytes[1..];
    }
    if bytes.is_empty() {
        return der_tlv(0x02, &[0]);
    }
    if bytes[0] & 0x80 != 0 {
        let mut padded = Vec::with_capacity(bytes.len() + 1);
        padded.push(0);
        padded.extend_from_slice(bytes);
        return der_tlv(0x02, &padded);
    }
    der_tlv(0x02, bytes)
}

fn der_bit_string(content: &[u8]) -> Vec<u8> {
    let mut body = vec![0];
    body.extend_from_slice(content);
    der_tlv(0x03, &body)
}

fn sha1(data: &[u8]) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, data)
        .as_ref()
        .to_vec()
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

fn make_client_ocsp_ca(dir: &Path, stem: &str) -> Ca {
    let mut params = rcgen::CertificateParams::new(vec![format!("{stem}.ca.test")]).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, format!("{stem}-ca"));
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

fn issue_client_aia(ca: &Ca, dir: &Path, stem: &str, ocsp_url: Option<&str>) -> ClientIdentity {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec![format!("{stem}.client.test")]).unwrap();
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, format!("{stem}-client"));
    if let Some(url) = ocsp_url {
        params.custom_extensions.push(aia_ocsp_extension(url));
    }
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

fn signed_ocsp_for(
    leaf_der: &[u8],
    issuer_der: &[u8],
    signer: &rcgen::KeyPair,
    good: bool,
) -> Vec<u8> {
    use x509_parser::certificate::X509Certificate;
    use x509_parser::prelude::FromDer;

    let (_, leaf) = X509Certificate::from_der(leaf_der).unwrap();
    let (_, issuer) = X509Certificate::from_der(issuer_der).unwrap();
    let sha1_alg = der_seq(&[0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00]);
    let mut cert_id = Vec::new();
    cert_id.extend_from_slice(&sha1_alg);
    cert_id.extend_from_slice(&der_octet(&sha1(issuer.subject().as_raw())));
    cert_id.extend_from_slice(&der_octet(&sha1(
        issuer.public_key().subject_public_key.data.as_ref(),
    )));
    cert_id.extend_from_slice(&der_int(leaf.raw_serial()));
    let mut single = Vec::new();
    single.extend_from_slice(&der_seq(&cert_id));
    if good {
        single.extend_from_slice(&[0x80, 0x00]);
    } else {
        let revoked = der_tlv(0x18, b"20260101000000Z");
        single.extend_from_slice(&der_tlv(0xa1, &revoked));
    }
    single.extend_from_slice(&der_tlv(0x18, b"20260101000000Z"));
    let responses = der_seq(&der_seq(&single));
    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&der_tlv(0xa1, issuer.subject().as_raw()));
    tbs_body.extend_from_slice(&der_tlv(0x18, b"20260101000000Z"));
    tbs_body.extend_from_slice(&responses);
    let tbs = der_seq(&tbs_body);
    let rng = ring::rand::SystemRandom::new();
    let pair = ring::signature::EcdsaKeyPair::from_pkcs8(
        &ring::signature::ECDSA_P384_SHA384_ASN1_SIGNING,
        signer.serialized_der(),
        &rng,
    )
    .unwrap();
    let signature = pair.sign(&rng, &tbs).unwrap();
    let ecdsa_alg = der_seq(&[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03]);
    let mut basic_body = Vec::new();
    basic_body.extend_from_slice(&tbs);
    basic_body.extend_from_slice(&ecdsa_alg);
    basic_body.extend_from_slice(&der_bit_string(signature.as_ref()));
    let basic = der_seq(&basic_body);
    let mut response_bytes = Vec::new();
    response_bytes.extend_from_slice(&[
        0x06, 0x09, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01,
    ]);
    response_bytes.extend_from_slice(&der_octet(&basic));
    let mut ocsp_body = Vec::new();
    ocsp_body.extend_from_slice(&[0x0a, 0x01, 0x00]);
    ocsp_body.extend_from_slice(&der_tlv(0xa0, &der_seq(&response_bytes)));
    der_seq(&ocsp_body)
}

fn stream_ocsp_client(ca: &Ca, client_cert: &ClientIdentity) -> Arc<rustls::ClientConfig> {
    tls_client_config(
        roots_of(&[&ca.der]),
        Some((vec![client_cert.der.clone()], client_cert.key.clone_key())),
        &[],
    )
}

fn stream_ocsp_server_text(
    cert: &Path,
    key: &Path,
    ca: &Path,
    extra: &str,
    backend: SocketAddr,
) -> String {
    stream_conf(&format!(
        "server {{\nlisten 127.0.0.1:0 ssl;\nserver_name localhost;\nssl_certificate \"{}\";\nssl_certificate_key \"{}\";\nssl_client_certificate \"{}\";\n{extra}\nproxy_pass {backend};\n}}\n",
        tls_path(cert),
        tls_path(key),
        tls_path(ca)
    ))
}

#[test]
fn stream_ssl_ocsp_parser_inherits_overrides_and_rejects_bad_values() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_client_ocsp_ca(dir.path(), "ocsp-parser");
    let (cert, key, _) = issue_server(&ca, dir.path(), "ocsp-parser", &["localhost"]);
    let c = tls_path(&cert);
    let k = tls_path(&key);
    let ca_shown = tls_path(&ca.pem);
    let mtls = format!("ssl_client_certificate \"{ca_shown}\";\nssl_verify_client on;");

    let inherit_on = stream_conf(&format!(
        "ssl_ocsp on;\nssl_certificate \"{c}\";\nssl_certificate_key \"{k}\";\n{mtls}\nserver {{\nlisten 127.0.0.1:0 ssl;\nserver_name localhost;\nreturn \"ok\";\n}}\n"
    ));
    assert!(
        load_config(&inherit_on).stream.specs[0].tls.is_some(),
        "{inherit_on}"
    );

    let inherit_leaf = stream_conf(&format!(
        "ssl_ocsp leaf;\nssl_certificate \"{c}\";\nssl_certificate_key \"{k}\";\n{mtls}\nserver {{\nlisten 127.0.0.1:0 ssl;\nserver_name localhost;\nreturn \"ok\";\n}}\n"
    ));
    assert!(
        load_config(&inherit_leaf).stream.specs[0].tls.is_some(),
        "{inherit_leaf}"
    );

    let server_off = stream_conf(&format!(
        "ssl_ocsp on;\nssl_certificate \"{c}\";\nssl_certificate_key \"{k}\";\n{mtls}\nserver {{\nlisten 127.0.0.1:0 ssl;\nserver_name localhost;\nssl_ocsp off;\nreturn \"ok\";\n}}\n"
    ));
    assert!(
        load_config(&server_off).stream.specs[0].tls.is_some(),
        "{server_off}"
    );

    let explicit_leaf = stream_conf(&format!(
        "server {{\nlisten 127.0.0.1:0 ssl;\nserver_name localhost;\nssl_certificate \"{c}\";\nssl_certificate_key \"{k}\";\nssl_ocsp leaf;\n{mtls}\nreturn \"ok\";\n}}\n"
    ));
    assert!(
        load_config(&explicit_leaf).stream.specs[0].tls.is_some(),
        "{explicit_leaf}"
    );

    for (text, needle) in [
        (
            stream_conf("ssl_ocsp on;\nssl_ocsp off;\nserver { listen 127.0.0.1:9; return \"ok\"; }\n"),
            "повторяется",
        ),
        (
            stream_conf(&format!(
                "server {{ listen 127.0.0.1:9 ssl; ssl_certificate \"{c}\"; ssl_certificate_key \"{k}\"; ssl_ocsp maybe; return \"ok\"; }}"
            )),
            "ssl_ocsp",
        ),
        (
            stream_conf(&format!(
                "server {{ listen 127.0.0.1:9 ssl; ssl_certificate \"{c}\"; ssl_certificate_key \"{k}\"; ssl_ocsp on; return \"ok\"; }}"
            )),
            "ssl_ocsp без ssl_verify_client on|optional",
        ),
        (
            stream_conf(&format!(
                "server {{ listen 127.0.0.1:9 ssl; ssl_certificate \"{c}\"; ssl_certificate_key \"{k}\"; ssl_ocsp leaf; return \"ok\"; }}"
            )),
            "ssl_ocsp без ssl_verify_client on|optional",
        ),
        (
            "events {} mail { server { listen 127.0.0.1:9; protocol smtp; ssl_ocsp on; } }"
                .to_string(),
            "ssl_ocsp",
        ),
    ] {
        let err = load_err(&text);
        assert!(err.contains(needle), "{text} -> {err}");
    }
}

#[test]
fn stream_ssl_ocsp_same_address_must_match() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_client_ocsp_ca(dir.path(), "ocsp-addr");
    let (cert, key, _) = issue_server(&ca, dir.path(), "ocsp-addr", &["localhost"]);
    let text = stream_conf(&format!(
        "server {{\nlisten 127.0.0.1:0 ssl;\nserver_name a.example;\nssl_certificate \"{}\";\nssl_certificate_key \"{}\";\nssl_client_certificate \"{}\";\nssl_verify_client on;\nssl_ocsp leaf;\nreturn \"a\";\n}}\nserver {{\nlisten 127.0.0.1:0 ssl;\nserver_name b.example;\nssl_certificate \"{}\";\nssl_certificate_key \"{}\";\nssl_client_certificate \"{}\";\nssl_verify_client on;\nssl_ocsp off;\nreturn \"b\";\n}}\n",
        tls_path(&cert),
        tls_path(&key),
        tls_path(&ca.pem),
        tls_path(&cert),
        tls_path(&key),
        tls_path(&ca.pem)
    ));
    let err = load_err(&text);
    assert!(
        err.contains("ssl_ocsp различается на одном адресе"),
        "{text} -> {err}"
    );
}

#[tokio::test]
async fn stream_ssl_ocsp_leaf_accepts_signed_good_client_status() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_client_ocsp_ca(dir.path(), "ocsp-leaf");
    let (cert, key, _) = issue_server(&ca, dir.path(), "ocsp-leaf", &["localhost"]);
    let echo = Echo::tcp(true).await;
    let (listener, url) = bind_stream_ocsp_listener();
    let client_cert = issue_client_aia(&ca, dir.path(), "good", Some(&url));
    let staple = signed_ocsp_for(client_cert.der.as_ref(), ca.der.as_ref(), &ca.key, true);
    let responder = StreamOcspResponder::serve(listener, staple);
    let text = stream_ocsp_server_text(
        &cert,
        &key,
        &ca.pem,
        "ssl_verify_client on;\nssl_ocsp leaf;",
        echo.addr,
    );
    let running = Running::boot(&text).await;
    let got = echo_over_tls(
        running.addr,
        tls_client_config(
            roots_of(&[&ca.der]),
            Some((vec![client_cert.der.clone()], client_cert.key.clone_key())),
            &[],
        ),
        "localhost",
        b"ocsp-leaf-ok",
    )
    .await
    .unwrap();
    assert_eq!(got, b"ocsp-leaf-ok");
    assert!(responder.hits.load(Ordering::SeqCst) >= 1);
    running.stop().await;
    echo.shutdown().await;
}

#[tokio::test]
async fn stream_ssl_ocsp_leaf_rejects_revoked_or_garbage_status() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_client_ocsp_ca(dir.path(), "ocsp-bad");
    let (cert, key, _) = issue_server(&ca, dir.path(), "ocsp-bad", &["localhost"]);
    let echo = Echo::tcp(true).await;

    let (listener, url) = bind_stream_ocsp_listener();
    let revoked_client = issue_client_aia(&ca, dir.path(), "revoked", Some(&url));
    let revoked = signed_ocsp_for(revoked_client.der.as_ref(), ca.der.as_ref(), &ca.key, false);
    let responder = StreamOcspResponder::serve(listener, revoked);
    let text = stream_ocsp_server_text(
        &cert,
        &key,
        &ca.pem,
        "ssl_verify_client on;\nssl_ocsp leaf;",
        echo.addr,
    );
    let running = Running::boot(&text).await;
    assert!(
        tls_rejected(
            running.addr,
            tls_client_config(
                roots_of(&[&ca.der]),
                Some((
                    vec![revoked_client.der.clone()],
                    revoked_client.key.clone_key()
                )),
                &[],
            ),
            "localhost",
        )
        .await,
        "revoked OCSP status was accepted"
    );
    assert_eq!(echo.hits.load(Ordering::SeqCst), 0);
    running.stop().await;
    drop(responder);

    let (listener, url) = bind_stream_ocsp_listener();
    let garbage_client = issue_client_aia(&ca, dir.path(), "garbage", Some(&url));
    let responder = StreamOcspResponder::serve(listener, b"not-an-ocsp-response".to_vec());
    let running = Running::boot(&text).await;
    assert!(
        tls_rejected(
            running.addr,
            tls_client_config(
                roots_of(&[&ca.der]),
                Some((
                    vec![garbage_client.der.clone()],
                    garbage_client.key.clone_key()
                )),
                &[],
            ),
            "localhost",
        )
        .await,
        "garbage OCSP status was accepted"
    );
    assert_eq!(echo.hits.load(Ordering::SeqCst), 0);
    running.stop().await;
    drop(responder);
    echo.shutdown().await;
}

#[tokio::test]
async fn stream_ssl_ocsp_leaf_rejects_client_without_aia() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_client_ocsp_ca(dir.path(), "ocsp-aia");
    let (cert, key, _) = issue_server(&ca, dir.path(), "ocsp-aia", &["localhost"]);
    let echo = Echo::tcp(true).await;
    let client_cert = issue_client_aia(&ca, dir.path(), "no-aia", None);
    let text = stream_ocsp_server_text(
        &cert,
        &key,
        &ca.pem,
        "ssl_verify_client on;\nssl_ocsp leaf;",
        echo.addr,
    );
    let running = Running::boot(&text).await;
    assert!(
        tls_rejected(
            running.addr,
            tls_client_config(
                roots_of(&[&ca.der]),
                Some((vec![client_cert.der.clone()], client_cert.key.clone_key())),
                &[],
            ),
            "localhost",
        )
        .await,
        "client without AIA was accepted"
    );
    assert_eq!(echo.hits.load(Ordering::SeqCst), 0);
    running.stop().await;
    echo.shutdown().await;
}

#[tokio::test]
async fn stream_ssl_ocsp_off_allows_client_without_aia() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_client_ocsp_ca(dir.path(), "ocsp-off");
    let (cert, key, _) = issue_server(&ca, dir.path(), "ocsp-off", &["localhost"]);
    let echo = Echo::tcp(true).await;
    let client_cert = issue_client_aia(&ca, dir.path(), "off-client", None);
    let text = stream_ocsp_server_text(
        &cert,
        &key,
        &ca.pem,
        "ssl_verify_client on;\nssl_ocsp off;",
        echo.addr,
    );
    let running = Running::boot(&text).await;
    let got = echo_over_tls(
        running.addr,
        tls_client_config(
            roots_of(&[&ca.der]),
            Some((vec![client_cert.der.clone()], client_cert.key.clone_key())),
            &[],
        ),
        "localhost",
        b"ocsp-off-ok",
    )
    .await
    .unwrap();
    assert_eq!(got, b"ocsp-off-ok");
    running.stop().await;
    echo.shutdown().await;
}

#[tokio::test]
async fn stream_ssl_ocsp_optional_without_client_cert_skips_ocsp() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_client_ocsp_ca(dir.path(), "ocsp-opt");
    let (cert, key, _) = issue_server(&ca, dir.path(), "ocsp-opt", &["localhost"]);
    let echo = Echo::tcp(true).await;
    let text = stream_ocsp_server_text(
        &cert,
        &key,
        &ca.pem,
        "ssl_verify_client optional;\nssl_ocsp leaf;",
        echo.addr,
    );
    let running = Running::boot(&text).await;
    let got = echo_over_tls(
        running.addr,
        tls_client_config(roots_of(&[&ca.der]), None, &[]),
        "localhost",
        b"ocsp-optional",
    )
    .await
    .unwrap();
    assert_eq!(got, b"ocsp-optional");
    running.stop().await;
    echo.shutdown().await;
}

#[test]
fn stream_ssl_ocsp_responder_parser_inherits_overrides_and_rejects_bad_values() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_client_ocsp_ca(dir.path(), "ocsp-resp-parser");
    let (cert, key, _) = issue_server(&ca, dir.path(), "ocsp-resp-parser", &["localhost"]);
    let c = tls_path(&cert);
    let k = tls_path(&key);
    let ca_shown = tls_path(&ca.pem);
    let mtls = format!("ssl_client_certificate \"{ca_shown}\";\nssl_verify_client on;");

    let inherit = stream_conf(&format!(
        "ssl_ocsp_responder http://127.0.0.1/;\nssl_certificate \"{c}\";\nssl_certificate_key \"{k}\";\n{mtls}\nssl_ocsp leaf;\nserver {{\nlisten 127.0.0.1:0 ssl;\nserver_name localhost;\nreturn \"ok\";\n}}\n"
    ));
    assert!(
        load_config(&inherit).stream.specs[0].tls.is_some(),
        "{inherit}"
    );

    let unused = stream_conf(&format!(
        "server {{\nlisten 127.0.0.1:0 ssl;\nserver_name localhost;\nssl_certificate \"{c}\";\nssl_certificate_key \"{k}\";\nssl_ocsp_responder http://127.0.0.1/;\nreturn \"ok\";\n}}\n"
    ));
    assert!(
        load_config(&unused).stream.specs[0].tls.is_some(),
        "{unused}"
    );

    let server_override = stream_conf(&format!(
        "ssl_ocsp_responder http://127.0.0.1/;\nssl_certificate \"{c}\";\nssl_certificate_key \"{k}\";\n{mtls}\nssl_ocsp leaf;\nserver {{\nlisten 127.0.0.1:0 ssl;\nserver_name localhost;\nssl_ocsp_responder http://127.0.0.1:9/;\nreturn \"ok\";\n}}\n"
    ));
    assert!(
        load_config(&server_override).stream.specs[0].tls.is_some(),
        "{server_override}"
    );

    for (text, needle) in [
        (
            stream_conf(
                "ssl_ocsp_responder http://127.0.0.1/;\nssl_ocsp_responder http://127.0.0.1:9/;\nserver { listen 127.0.0.1:9; return \"ok\"; }\n",
            ),
            "повторяется",
        ),
        (
            stream_conf(
                "server { listen 127.0.0.1:9 ssl; ssl_ocsp_responder https://127.0.0.1/; ssl_certificate \"c.pem\"; ssl_certificate_key \"k.pem\"; return \"ok\"; }\n",
            ),
            "ssl_ocsp_responder",
        ),
        (
            stream_conf(
                "server { listen 127.0.0.1:9 ssl; ssl_ocsp_responder http:///; ssl_certificate \"c.pem\"; ssl_certificate_key \"k.pem\"; return \"ok\"; }\n",
            ),
            "ssl_ocsp_responder",
        ),
        (
            stream_conf(
                "server { listen 127.0.0.1:9 ssl; ssl_ocsp_responder ftp://127.0.0.1/; ssl_certificate \"c.pem\"; ssl_certificate_key \"k.pem\"; return \"ok\"; }\n",
            ),
            "ssl_ocsp_responder",
        ),
        (
            "events {} mail { server { listen 127.0.0.1:9; protocol smtp; ssl_ocsp_responder http://127.0.0.1/; } }"
                .to_string(),
            "ssl_ocsp_responder",
        ),
    ] {
        let err = load_err(&text);
        assert!(err.contains(needle), "{text} -> {err}");
    }
}

#[test]
fn stream_ssl_ocsp_responder_same_address_must_match() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_client_ocsp_ca(dir.path(), "ocsp-resp-addr");
    let (cert, key, _) = issue_server(&ca, dir.path(), "ocsp-resp-addr", &["localhost"]);
    let text = stream_conf(&format!(
        "server {{\nlisten 127.0.0.1:0 ssl;\nserver_name a.example;\nssl_certificate \"{}\";\nssl_certificate_key \"{}\";\nssl_client_certificate \"{}\";\nssl_verify_client on;\nssl_ocsp leaf;\nssl_ocsp_responder http://127.0.0.1:9/;\nreturn \"a\";\n}}\nserver {{\nlisten 127.0.0.1:0 ssl;\nserver_name b.example;\nssl_certificate \"{}\";\nssl_certificate_key \"{}\";\nssl_client_certificate \"{}\";\nssl_verify_client on;\nssl_ocsp leaf;\nssl_ocsp_responder http://127.0.0.1:10/;\nreturn \"b\";\n}}\n",
        tls_path(&cert),
        tls_path(&key),
        tls_path(&ca.pem),
        tls_path(&cert),
        tls_path(&key),
        tls_path(&ca.pem)
    ));
    let err = load_err(&text);
    assert!(
        err.contains("ssl_ocsp_responder различается на одном адресе"),
        "{text} -> {err}"
    );
}

#[tokio::test]
async fn stream_ssl_ocsp_responder_accepts_client_without_aia() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_client_ocsp_ca(dir.path(), "ocsp-resp-good");
    let (cert, key, _) = issue_server(&ca, dir.path(), "ocsp-resp-good", &["localhost"]);
    let echo = Echo::tcp(true).await;
    let (listener, url) = bind_stream_ocsp_listener();
    let client_cert = issue_client_aia(&ca, dir.path(), "no-aia-good", None);
    let staple = signed_ocsp_for(client_cert.der.as_ref(), ca.der.as_ref(), &ca.key, true);
    let responder = StreamOcspResponder::serve(listener, staple);
    let extra = format!("ssl_verify_client on;\nssl_ocsp leaf;\nssl_ocsp_responder {url};");
    let text = stream_ocsp_server_text(&cert, &key, &ca.pem, &extra, echo.addr);
    let running = Running::boot(&text).await;
    let got = echo_over_tls(
        running.addr,
        tls_client_config(
            roots_of(&[&ca.der]),
            Some((vec![client_cert.der.clone()], client_cert.key.clone_key())),
            &[],
        ),
        "localhost",
        b"ocsp-resp-ok",
    )
    .await
    .unwrap();
    assert_eq!(got, b"ocsp-resp-ok");
    assert!(responder.hits.load(Ordering::SeqCst) >= 1);
    running.stop().await;
    echo.shutdown().await;
}

#[tokio::test]
async fn stream_ssl_ocsp_responder_rejects_garbage_status() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_client_ocsp_ca(dir.path(), "ocsp-resp-bad");
    let (cert, key, _) = issue_server(&ca, dir.path(), "ocsp-resp-bad", &["localhost"]);
    let echo = Echo::tcp(true).await;
    let (listener, url) = bind_stream_ocsp_listener();
    let client_cert = issue_client_aia(&ca, dir.path(), "no-aia-garbage", None);
    let responder = StreamOcspResponder::serve(listener, b"not-an-ocsp-response".to_vec());
    let extra = format!("ssl_verify_client on;\nssl_ocsp leaf;\nssl_ocsp_responder {url};");
    let text = stream_ocsp_server_text(&cert, &key, &ca.pem, &extra, echo.addr);
    let running = Running::boot(&text).await;
    assert!(
        tls_rejected(
            running.addr,
            tls_client_config(
                roots_of(&[&ca.der]),
                Some((vec![client_cert.der.clone()], client_cert.key.clone_key())),
                &[],
            ),
            "localhost",
        )
        .await,
        "garbage override OCSP status was accepted"
    );
    assert_eq!(echo.hits.load(Ordering::SeqCst), 0);
    running.stop().await;
    drop(responder);
    echo.shutdown().await;
}

#[tokio::test]
async fn stream_ssl_ocsp_responder_overrides_client_aia_url() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_client_ocsp_ca(dir.path(), "ocsp-resp-over");
    let (cert, key, _) = issue_server(&ca, dir.path(), "ocsp-resp-over", &["localhost"]);
    let echo = Echo::tcp(true).await;
    let (aia_listener, aia_url) = bind_stream_ocsp_listener();
    let (override_listener, override_url) = bind_stream_ocsp_listener();
    let client_cert = issue_client_aia(&ca, dir.path(), "aia-over", Some(&aia_url));
    let staple = signed_ocsp_for(client_cert.der.as_ref(), ca.der.as_ref(), &ca.key, true);
    let aia_responder = StreamOcspResponder::serve(aia_listener, b"not-an-ocsp-response".to_vec());
    let override_responder = StreamOcspResponder::serve(override_listener, staple);
    let extra =
        format!("ssl_verify_client on;\nssl_ocsp leaf;\nssl_ocsp_responder {override_url};");
    let text = stream_ocsp_server_text(&cert, &key, &ca.pem, &extra, echo.addr);
    let running = Running::boot(&text).await;
    let got = echo_over_tls(
        running.addr,
        tls_client_config(
            roots_of(&[&ca.der]),
            Some((vec![client_cert.der.clone()], client_cert.key.clone_key())),
            &[],
        ),
        "localhost",
        b"ocsp-over-ok",
    )
    .await
    .unwrap();
    assert_eq!(got, b"ocsp-over-ok");
    assert!(override_responder.hits.load(Ordering::SeqCst) >= 1);
    assert_eq!(aia_responder.hits.load(Ordering::SeqCst), 0);
    running.stop().await;
    echo.shutdown().await;
}

#[test]
fn stream_ssl_ocsp_cache_parser_inherits_overrides_and_rejects_bad_values() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_client_ocsp_ca(dir.path(), "ocsp-cache-parser");
    let (cert, key, _) = issue_server(&ca, dir.path(), "ocsp-cache-parser", &["localhost"]);
    let c = tls_path(&cert);
    let k = tls_path(&key);
    let ca_shown = tls_path(&ca.pem);
    let mtls = format!("ssl_client_certificate \"{ca_shown}\";\nssl_verify_client on;");

    let inherit = stream_conf(&format!(
        "ssl_ocsp_cache shared:STREAMOCSP:1m;\nssl_certificate \"{c}\";\nssl_certificate_key \"{k}\";\n{mtls}\nssl_ocsp leaf;\nserver {{\nlisten 127.0.0.1:0 ssl;\nserver_name localhost;\nreturn \"ok\";\n}}\n"
    ));
    assert!(
        load_config(&inherit).stream.specs[0].tls.is_some(),
        "{inherit}"
    );

    let unused = stream_conf(&format!(
        "server {{\nlisten 127.0.0.1:0 ssl;\nserver_name localhost;\nssl_certificate \"{c}\";\nssl_certificate_key \"{k}\";\nssl_ocsp_cache shared:STREAMOCSP:1m;\nreturn \"ok\";\n}}\n"
    ));
    assert!(
        load_config(&unused).stream.specs[0].tls.is_some(),
        "{unused}"
    );

    let server_override = stream_conf(&format!(
        "ssl_ocsp_cache shared:STREAMOCSP:1m;\nssl_certificate \"{c}\";\nssl_certificate_key \"{k}\";\n{mtls}\nssl_ocsp leaf;\nserver {{\nlisten 127.0.0.1:0 ssl;\nserver_name localhost;\nssl_ocsp_cache off;\nreturn \"ok\";\n}}\n"
    ));
    assert!(
        load_config(&server_override).stream.specs[0].tls.is_some(),
        "{server_override}"
    );

    let same_zone = stream_conf(&format!(
        "server {{\nlisten 127.0.0.1:9 ssl;\nserver_name a.example;\nssl_certificate \"{c}\";\nssl_certificate_key \"{k}\";\nssl_ocsp_cache shared:STREAMOCSP:1m;\nreturn \"a\";\n}}\nserver {{\nlisten 127.0.0.1:10 ssl;\nserver_name b.example;\nssl_certificate \"{c}\";\nssl_certificate_key \"{k}\";\nssl_ocsp_cache shared:STREAMOCSP:1m;\nreturn \"b\";\n}}\n"
    ));
    assert!(
        load_config(&same_zone).stream.specs[0].tls.is_some(),
        "{same_zone}"
    );

    for (text, needle) in [
        (
            stream_conf(
                "ssl_ocsp_cache off;\nssl_ocsp_cache shared:STREAMOCSP:1m;\nserver { listen 127.0.0.1:9; return \"ok\"; }\n",
            ),
            "повторяется",
        ),
        (
            stream_conf(&format!(
                "server {{ listen 127.0.0.1:9 ssl; ssl_certificate \"{c}\"; ssl_certificate_key \"{k}\"; ssl_ocsp_cache builtin; return \"ok\"; }}"
            )),
            "ssl_ocsp_cache",
        ),
        (
            stream_conf(&format!(
                "server {{ listen 127.0.0.1:9 ssl; ssl_certificate \"{c}\"; ssl_certificate_key \"{k}\"; ssl_ocsp_cache none; return \"ok\"; }}"
            )),
            "ssl_ocsp_cache",
        ),
        (
            stream_conf(&format!(
                "server {{ listen 127.0.0.1:9 ssl; ssl_certificate \"{c}\"; ssl_certificate_key \"{k}\"; ssl_ocsp_cache shared:STREAMOCSP; return \"ok\"; }}"
            )),
            "shared:name:size",
        ),
        (
            stream_conf(&format!(
                "server {{ listen 127.0.0.1:9 ssl; ssl_certificate \"{c}\"; ssl_certificate_key \"{k}\"; ssl_ocsp_cache shared::1m; return \"ok\"; }}"
            )),
            "имя зоны",
        ),
        (
            stream_conf(&format!(
                "server {{ listen 127.0.0.1:9 ssl; ssl_certificate \"{c}\"; ssl_certificate_key \"{k}\"; ssl_ocsp_cache shared:STREAMOCSP:0; return \"ok\"; }}"
            )),
            "> 0",
        ),
        (
            stream_conf(&format!(
                "server {{ listen 127.0.0.1:9 ssl; ssl_certificate \"{c}\"; ssl_certificate_key \"{k}\"; ssl_ocsp_cache maybe; return \"ok\"; }}"
            )),
            "ssl_ocsp_cache",
        ),
        (
            stream_conf(&format!(
                "server {{\nlisten 127.0.0.1:9 ssl;\nserver_name a.example;\nssl_certificate \"{c}\";\nssl_certificate_key \"{k}\";\nssl_ocsp_cache shared:STREAMOCSP:1m;\nreturn \"a\";\n}}\nserver {{\nlisten 127.0.0.1:10 ssl;\nserver_name b.example;\nssl_certificate \"{c}\";\nssl_certificate_key \"{k}\";\nssl_ocsp_cache shared:STREAMOCSP:2m;\nreturn \"b\";\n}}\n"
            )),
            "разным размером",
        ),
        (
            stream_conf(&format!(
                "server {{\nlisten 127.0.0.1:9 ssl;\nserver_name a.example;\nssl_certificate \"{c}\";\nssl_certificate_key \"{k}\";\nssl_ocsp_cache shared:STREAMOCSPA:1m;\nreturn \"a\";\n}}\nserver {{\nlisten 127.0.0.1:9 ssl;\nserver_name b.example;\nssl_certificate \"{c}\";\nssl_certificate_key \"{k}\";\nssl_ocsp_cache shared:STREAMOCSPB:1m;\nreturn \"b\";\n}}\n"
            )),
            "ssl_ocsp_cache различается на одном адресе",
        ),
        (
            "events {} mail { server { listen 127.0.0.1:9; protocol smtp; ssl_ocsp_cache shared:STREAMOCSP:1m; } }"
                .to_string(),
            "ssl_ocsp_cache",
        ),
    ] {
        let err = load_err(&text);
        assert!(err.contains(needle), "{text} -> {err}");
    }
}

#[tokio::test]
async fn stream_ssl_ocsp_cache_off_fetches_every_handshake() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_client_ocsp_ca(dir.path(), "ocsp-cache-off");
    let (cert, key, _) = issue_server(&ca, dir.path(), "ocsp-cache-off", &["localhost"]);
    let echo = Echo::tcp(true).await;
    let (listener, url) = bind_stream_ocsp_listener();
    let client_cert = issue_client_aia(&ca, dir.path(), "cache-off", Some(&url));
    let staple = signed_ocsp_for(client_cert.der.as_ref(), ca.der.as_ref(), &ca.key, true);
    let responder = StreamOcspResponder::serve(listener, staple);
    let text = stream_ocsp_server_text(
        &cert,
        &key,
        &ca.pem,
        "ssl_verify_client on;\nssl_ocsp leaf;",
        echo.addr,
    );
    let running = Running::boot(&text).await;
    let first = echo_over_tls(
        running.addr,
        stream_ocsp_client(&ca, &client_cert),
        "localhost",
        b"cache-off-1",
    )
    .await
    .unwrap();
    assert_eq!(first, b"cache-off-1");
    let second = echo_over_tls(
        running.addr,
        stream_ocsp_client(&ca, &client_cert),
        "localhost",
        b"cache-off-2",
    )
    .await
    .unwrap();
    assert_eq!(second, b"cache-off-2");
    assert!(responder.hits.load(Ordering::SeqCst) >= 2);
    running.stop().await;
    echo.shutdown().await;
}

#[tokio::test]
async fn stream_ssl_ocsp_cache_shared_skips_second_fetch() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_client_ocsp_ca(dir.path(), "ocsp-cache-hit");
    let (cert, key, _) = issue_server(&ca, dir.path(), "ocsp-cache-hit", &["localhost"]);
    let echo = Echo::tcp(true).await;
    let (listener, url) = bind_stream_ocsp_listener();
    let client_cert = issue_client_aia(&ca, dir.path(), "cache-hit", Some(&url));
    let staple = signed_ocsp_for(client_cert.der.as_ref(), ca.der.as_ref(), &ca.key, true);
    let responder = StreamOcspResponder::serve(listener, staple);
    let text = stream_ocsp_server_text(
        &cert,
        &key,
        &ca.pem,
        "ssl_verify_client on;\nssl_ocsp leaf;\nssl_ocsp_cache shared:STREAMOCSP:1m;",
        echo.addr,
    );
    let running = Running::boot(&text).await;
    let first = echo_over_tls(
        running.addr,
        stream_ocsp_client(&ca, &client_cert),
        "localhost",
        b"cache-hit-1",
    )
    .await
    .unwrap();
    assert_eq!(first, b"cache-hit-1");
    let after_first = responder.hits.load(Ordering::SeqCst);
    assert!(after_first >= 1);
    let second = echo_over_tls(
        running.addr,
        stream_ocsp_client(&ca, &client_cert),
        "localhost",
        b"cache-hit-2",
    )
    .await
    .unwrap();
    assert_eq!(second, b"cache-hit-2");
    assert_eq!(responder.hits.load(Ordering::SeqCst), after_first);
    running.stop().await;
    echo.shutdown().await;
}

#[tokio::test]
async fn stream_ssl_ocsp_cache_does_not_store_garbage_status() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_client_ocsp_ca(dir.path(), "ocsp-cache-bad");
    let (cert, key, _) = issue_server(&ca, dir.path(), "ocsp-cache-bad", &["localhost"]);
    let echo = Echo::tcp(true).await;
    let (listener, url) = bind_stream_ocsp_listener();
    let client_cert = issue_client_aia(&ca, dir.path(), "cache-bad", Some(&url));
    let responder = StreamOcspResponder::serve(listener, b"not-an-ocsp-response".to_vec());
    let text = stream_ocsp_server_text(
        &cert,
        &key,
        &ca.pem,
        "ssl_verify_client on;\nssl_ocsp leaf;\nssl_ocsp_cache shared:STREAMOCSPBAD:1m;",
        echo.addr,
    );
    let running = Running::boot(&text).await;
    assert!(
        tls_rejected(
            running.addr,
            stream_ocsp_client(&ca, &client_cert),
            "localhost"
        )
        .await,
        "garbage OCSP status was accepted"
    );
    let staple = signed_ocsp_for(client_cert.der.as_ref(), ca.der.as_ref(), &ca.key, true);
    responder.set_body(staple);
    let good = echo_over_tls(
        running.addr,
        stream_ocsp_client(&ca, &client_cert),
        "localhost",
        b"cache-bad-ok",
    )
    .await
    .unwrap();
    assert_eq!(good, b"cache-bad-ok");
    running.stop().await;
    echo.shutdown().await;
}

#[tokio::test]
async fn stream_ssl_ocsp_cache_shared_skips_override_responder() {
    let dir = tempfile::tempdir().unwrap();
    let ca = make_client_ocsp_ca(dir.path(), "ocsp-cache-over");
    let (cert, key, _) = issue_server(&ca, dir.path(), "ocsp-cache-over", &["localhost"]);
    let echo = Echo::tcp(true).await;
    let (aia_listener, aia_url) = bind_stream_ocsp_listener();
    let (override_listener, override_url) = bind_stream_ocsp_listener();
    let client_cert = issue_client_aia(&ca, dir.path(), "cache-over", Some(&aia_url));
    let staple = signed_ocsp_for(client_cert.der.as_ref(), ca.der.as_ref(), &ca.key, true);
    let aia_responder = StreamOcspResponder::serve(aia_listener, b"not-an-ocsp-response".to_vec());
    let override_responder = StreamOcspResponder::serve(override_listener, staple);
    let extra = format!(
        "ssl_verify_client on;\nssl_ocsp leaf;\nssl_ocsp_responder {override_url};\nssl_ocsp_cache shared:STREAMOCSPOVER:1m;"
    );
    let text = stream_ocsp_server_text(&cert, &key, &ca.pem, &extra, echo.addr);
    let running = Running::boot(&text).await;
    let first = echo_over_tls(
        running.addr,
        stream_ocsp_client(&ca, &client_cert),
        "localhost",
        b"cache-over-1",
    )
    .await
    .unwrap();
    assert_eq!(first, b"cache-over-1");
    let after_first = override_responder.hits.load(Ordering::SeqCst);
    assert!(after_first >= 1);
    assert_eq!(aia_responder.hits.load(Ordering::SeqCst), 0);
    let second = echo_over_tls(
        running.addr,
        stream_ocsp_client(&ca, &client_cert),
        "localhost",
        b"cache-over-2",
    )
    .await
    .unwrap();
    assert_eq!(second, b"cache-over-2");
    assert_eq!(override_responder.hits.load(Ordering::SeqCst), after_first);
    assert_eq!(aia_responder.hits.load(Ordering::SeqCst), 0);
    running.stop().await;
    echo.shutdown().await;
}
