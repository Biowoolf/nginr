// PROXY-06: static `proxy_bind` and `proxy_socket_keepalive`.

/// Minimal HTTP/1.1 upstream that records the peer address of every accepted
/// connection and keeps serving requests on that connection (so pool reuse is
/// observable through `accepts`).
struct BindMock {
    addr: SocketAddr,
    peers: Arc<Mutex<Vec<SocketAddr>>>,
    accepts: Arc<AtomicU32>,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl BindMock {
    async fn start() -> Self {
        Self::start_on("127.0.0.1:0").await
    }

    async fn start_on(bind: &str) -> Self {
        let listener = TcpListener::bind(bind).await.unwrap();
        Self::from_listener(listener).await
    }

    async fn from_listener(listener: TcpListener) -> Self {
        let addr = listener.local_addr().unwrap();
        let peers = Arc::new(Mutex::new(Vec::new()));
        let accepts = Arc::new(AtomicU32::new(0));
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let seen = Arc::clone(&peers);
        let opened = Arc::clone(&accepts);
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = stop.cancelled() => break,
                    result = listener.accept() => result,
                };
                let Ok((mut socket, peer)) = accepted else {
                    break;
                };
                opened.fetch_add(1, Ordering::SeqCst);
                seen.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(peer);
                tokio::spawn(async move {
                    loop {
                        if read_message(&mut socket).await.is_none() {
                            break;
                        }
                        if socket
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });
        Self {
            addr,
            peers,
            accepts,
            shutdown,
            task,
        }
    }

    fn peers(&self) -> Vec<SocketAddr> {
        self.peers
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    fn accepts(&self) -> u32 {
        self.accepts.load(Ordering::SeqCst)
    }

    async fn stop(self) {
        self.shutdown.cancel();
        let _ = self.task.await;
    }
}

/// 127.0.0.0/8 is a loopback range on Linux and Windows; some platforms only
/// configure 127.0.0.1. Return false on those so the bind-address tests can
/// skip instead of reporting a platform limitation as a product failure.
async fn ipv4_bind_alias_available() -> bool {
    TcpListener::bind("127.0.0.2:0").await.is_ok()
}

#[tokio::test]
async fn proxy_bind_uses_configured_ipv4_source_address() {
    if !ipv4_bind_alias_available().await {
        return;
    }
    let mock = BindMock::start().await;
    let running = Running::boot(&conf(
        "",
        &format!("proxy_bind 127.0.0.2;\nproxy_pass http://{};", mock.addr),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        response.contains("200") && response.ends_with("ok"),
        "{response}"
    );
    let peers = mock.peers();
    assert_eq!(peers.len(), 1, "{peers:?}");
    assert_eq!(peers[0].ip().to_string(), "127.0.0.2");
    assert_ne!(peers[0].port(), 0);
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_bind_explicit_source_port_is_used() {
    if !ipv4_bind_alias_available().await {
        return;
    }
    let mock = BindMock::start().await;
    let mut bound = false;
    // The probe port may be grabbed by another connection between drop and
    // bind; try a few fresh ephemeral ports before declaring failure.
    for _ in 0..3 {
        let probe = TcpListener::bind("127.0.0.2:0").await.unwrap();
        let source_port = probe.local_addr().unwrap().port();
        drop(probe);
        let running = Running::boot(&conf(
            "",
            &format!(
                "proxy_bind 127.0.0.2:{source_port};\nproxy_pass http://{};",
                mock.addr
            ),
        ))
        .await;
        let response = ask(
            running.addr,
            "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        running.stop().await;
        if response.contains("200") {
            let peers = mock.peers();
            assert_eq!(
                peers.first(),
                Some(&SocketAddr::new(
                    "127.0.0.2".parse().unwrap(),
                    source_port
                )),
                "{peers:?}"
            );
            bound = true;
            break;
        }
    }
    assert!(bound, "свободный исходный порт так и не удалось занять");
    mock.stop().await;
}

#[tokio::test]
async fn proxy_bind_occupied_source_port_is_a_per_attempt_502() {
    if !ipv4_bind_alias_available().await {
        return;
    }
    let occupied = TcpListener::bind("127.0.0.2:0").await.unwrap();
    let source_port = occupied.local_addr().unwrap().port();
    let mock = BindMock::start().await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_bind 127.0.0.2:{source_port};\nproxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.contains("502"), "{response}");
    assert_eq!(mock.accepts(), 0, "занятый исходный порт не должен подключаться");
    running.stop().await;
    mock.stop().await;
    drop(occupied);
}

#[tokio::test]
async fn proxy_bind_wrong_family_is_502_without_connecting() {
    let mock = BindMock::start().await;
    let running = Running::boot(&conf(
        "",
        &format!("proxy_bind [::1];\nproxy_pass http://{};", mock.addr),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.contains("502"), "{response}");
    assert_eq!(
        mock.accepts(),
        0,
        "upstream не должен получить соединение с неверным семейством"
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_bind_mixed_upstream_group_retries_on_matching_family() {
    let Ok(v6_listener) = TcpListener::bind("[::1]:0").await else {
        return;
    };
    let v4 = BindMock::start().await;
    let v6 = BindMock::from_listener(v6_listener).await;
    let running = Running::boot(&conf(
        &format!(
            "upstream mixed {{ server {}; server {}; }}",
            v4.addr, v6.addr
        ),
        "proxy_bind [::1];\nproxy_pass http://mixed;",
    ))
    .await;
    let response = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        response.contains("200") && response.ends_with("ok"),
        "{response}"
    );
    assert_eq!(v4.accepts(), 0, "IPv4 peer must fail the family check");
    assert_eq!(v6.accepts(), 1, "IPv6 peer must serve the retried attempt");
    assert_eq!(v6.peers()[0].ip().to_string(), "::1");
    running.stop().await;
    v4.stop().await;
    v6.stop().await;
}

/// `proxy_pass http://localhost.:port`: the startup OS resolution can contain
/// both families (IPv4 is tried first). An IPv6 bind fails the IPv4 address
/// with a per-attempt error and the retry reaches the matching IPv6 address.
/// (A bare `localhost:port` is a literal-IPv4 shorthand in `proxy_pass` and
/// does not take this hostname path.)
#[tokio::test]
async fn proxy_bind_hostname_target_uses_bound_address_after_mixed_retry() {
    let Ok(v6_listener) = TcpListener::bind("[::1]:0").await else {
        return;
    };
    let v6_addr = v6_listener.local_addr().unwrap();
    let resolved = startup_os_addrs("localhost.", v6_addr.port());
    if !resolved.iter().any(SocketAddr::is_ipv6) {
        return;
    }
    let v6 = BindMock::from_listener(v6_listener).await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_bind [::1];\nproxy_pass http://localhost.:{};",
            v6_addr.port()
        ),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        response.contains("200") && response.ends_with("ok"),
        "{response}"
    );
    assert_eq!(v6.accepts(), 1);
    assert_eq!(v6.peers()[0].ip().to_string(), "::1");
    running.stop().await;
    v6.stop().await;
}

/// Both the OS-resolved hostname target and the async `resolver` target flow
/// through `send_once` and therefore use the same static bind.
#[tokio::test]
async fn proxy_bind_applies_to_hostname_and_dns_resolved_addresses() {
    if !ipv4_bind_alias_available().await {
        return;
    }
    let mock = BindMock::start().await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_bind 127.0.0.2;\nproxy_pass http://localhost.:{};",
            mock.addr.port()
        ),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET /host HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        response.contains("200") && response.ends_with("ok"),
        "{response}"
    );
    let peers = mock.peers();
    assert_eq!(peers.len(), 1, "{peers:?}");
    assert_eq!(peers[0].ip().to_string(), "127.0.0.2");
    running.stop().await;

    let dns = FakeDns::start(&["127.0.0.1"], 30).await;
    let running = Running::boot(&conf(
        &format!("resolver 127.0.0.1:{} ipv6=off;", dns.addr.port()),
        &format!(
            "proxy_bind 127.0.0.2;\nproxy_pass http://bind-host.test:{};",
            mock.addr.port()
        ),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET /dns HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        response.contains("200") && response.ends_with("ok"),
        "{response}"
    );
    let peers = mock.peers();
    assert_eq!(peers.len(), 2, "{peers:?}");
    assert_eq!(peers[1].ip().to_string(), "127.0.0.2");
    running.stop().await;
    dns.stop().await;
    mock.stop().await;
}

/// The pool key must include the static bind and the keepalive flag. `off`
/// and an absent directive are both "OS default"; `address` and `address:0`
/// are the same spec. TLS keys carry the same two fields.
#[tokio::test]
async fn pool_key_includes_static_bind_and_socket_keepalive() {
    let text = "events {} http { upstream backend { server 127.0.0.1:8443; keepalive 4; } \
        server { listen 127.0.0.1:9; \
            location /default { proxy_pass http://backend; } \
            location /bind2 { proxy_bind 127.0.0.2; proxy_pass http://backend; } \
            location /bind2zero { proxy_bind 127.0.0.2:0; proxy_pass http://backend; } \
            location /bind3 { proxy_bind 127.0.0.3:80; proxy_pass http://backend; } \
            location /keep { proxy_socket_keepalive on; proxy_pass http://backend; } \
            location /keepbind { proxy_bind 127.0.0.2; proxy_socket_keepalive on; proxy_pass http://backend; } \
            location /off { proxy_bind off; proxy_socket_keepalive off; proxy_pass http://backend; } \
            location /tls { proxy_ssl_verify off; proxy_pass https://backend; } \
            location /tlsbind { proxy_ssl_verify off; proxy_bind 127.0.0.2; proxy_pass https://backend; } \
            location /tlskeep { proxy_ssl_verify off; proxy_socket_keepalive on; proxy_pass https://backend; } \
        } }";
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = crate::config::load(&path).unwrap();
    let addr: SocketAddr = "127.0.0.1:8443".parse().unwrap();
    let keys: Vec<_> = config.sites[0]
        .locations
        .iter()
        .map(|location| location.proxy.as_ref().unwrap().pool_key(addr))
        .collect();
    assert_eq!(keys.len(), 10);
    assert!(keys[0].bind.is_none() && !keys[0].socket_keepalive && !keys[0].secure);
    assert_eq!(keys[0], keys[6], "off эквивалентен отсутствию директивы");
    assert_eq!(keys[1], keys[2], "без :port и с :0 — один и тот же bind");
    assert_eq!(
        keys[1].bind,
        Some(crate::proxy::ProxyBind {
            ip: "127.0.0.2".parse().unwrap(),
            port: 0
        })
    );
    assert!(keys[4].socket_keepalive && keys[4].bind.is_none());
    assert!(keys[5].socket_keepalive && keys[5].bind.is_some());
    for (left, right, what) in [
        (0usize, 1usize, "default != bind"),
        (1, 3, "different bind IP/port"),
        (1, 4, "different keepalive flag"),
        (4, 5, "keepalive with/without bind"),
        (1, 5, "same bind, different keepalive"),
        (7, 8, "TLS bind differs"),
        (7, 9, "TLS keepalive differs"),
        (8, 9, "TLS bind+keepalive differs"),
        (0, 7, "plain != TLS"),
    ] {
        assert_ne!(keys[left], keys[right], "{what}");
    }
    assert!(keys[7].secure && keys[8].secure && keys[9].secure);
    assert!(keys[7].bind.is_none() && !keys[7].socket_keepalive);
    assert!(keys[8].bind.is_some() && !keys[8].socket_keepalive);
    assert!(keys[9].bind.is_none() && keys[9].socket_keepalive);
}

#[test]
fn pool_key_includes_transparent_flag() {
    let text = "events {} http { server { listen 127.0.0.1:9; \
        location /plain { proxy_bind 127.0.0.1; proxy_pass http://127.0.0.1:9; } \
        location /trans { proxy_bind 127.0.0.1 transparent; proxy_pass http://127.0.0.1:9; } \
        } }";
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = crate::config::load(&path).unwrap();
    let addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let plain = config.sites[0].locations[0]
        .proxy
        .as_ref()
        .unwrap()
        .pool_key(addr);
    let trans = config.sites[0].locations[1]
        .proxy
        .as_ref()
        .unwrap()
        .pool_key(addr);
    assert!(!plain.bind_transparent);
    assert!(trans.bind_transparent);
    assert_ne!(plain, trans);
}

/// End-to-end proof that a connection created under one bind/keepalive
/// profile is not handed to a location with another profile, while a repeat
/// of the same profile does reuse its pooled connection.
#[tokio::test]
async fn pooled_connections_are_isolated_by_bind_and_keepalive() {
    if !ipv4_bind_alias_available().await {
        return;
    }
    let mock = BindMock::start().await;
    let text = format!(
        "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\n\
         upstream u {{ server {}; keepalive 4; }}\nserver {{\n listen 127.0.0.1:0;\n\
         location /default {{ proxy_http_version 1.1; proxy_pass http://u; }}\n\
         location /bind {{ proxy_http_version 1.1; proxy_bind 127.0.0.2; proxy_pass http://u; }}\n\
         location /keep {{ proxy_http_version 1.1; proxy_socket_keepalive on; proxy_pass http://u; }}\n\
         }}\n}}\n",
        mock.addr
    );
    let running = Running::boot(&text).await;
    for path in ["/default", "/bind", "/keep"] {
        let response = ask(
            running.addr,
            &format!("GET {path} HTTP/1.1\r\nHost: t\r\n\r\n"),
        )
        .await;
        assert!(
            response.contains("200") && response.ends_with("ok"),
            "{path}: {response}"
        );
    }
    assert_eq!(
        mock.accepts(),
        3,
        "разные bind/keepalive не должны делить соединение"
    );
    let peers = mock.peers();
    assert_eq!(peers[0].ip().to_string(), "127.0.0.1");
    assert_eq!(peers[1].ip().to_string(), "127.0.0.2");
    assert_eq!(peers[2].ip().to_string(), "127.0.0.1");

    for path in ["/bind", "/default", "/keep"] {
        let response = ask(
            running.addr,
            &format!("GET {path} HTTP/1.1\r\nHost: t\r\n\r\n"),
        )
        .await;
        assert!(
            response.contains("200") && response.ends_with("ok"),
            "{path}: {response}"
        );
    }
    assert_eq!(
        mock.accepts(),
        3,
        "соединения с тем же ключом должны переиспользоваться"
    );
    running.stop().await;
    mock.stop().await;
}

/// Direct setup test: inspect SO_KEEPALIVE with socket2's safe `SockRef` on
/// the connected stream and verify the local endpoint selected by the bind.
#[tokio::test]
async fn connect_upstream_applies_keepalive_and_static_bind() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                sleep(Duration::from_secs(5)).await;
                drop(socket);
            });
        }
    });

    let plain = connect_upstream(addr, None, false, false).await.unwrap();
    assert_eq!(plain.local_addr().unwrap().ip().to_string(), "127.0.0.1");
    assert!(
        !socket2::SockRef::from(&plain).keepalive().unwrap(),
        "off не включает SO_KEEPALIVE"
    );
    drop(plain);

    let kept = connect_upstream(addr, None, true, false).await.unwrap();
    assert!(
        socket2::SockRef::from(&kept).keepalive().unwrap(),
        "on должен включать SO_KEEPALIVE"
    );
    drop(kept);

    if ipv4_bind_alias_available().await {
        let bound = connect_upstream(
            addr,
            Some(crate::proxy::ProxyBind {
                ip: "127.0.0.2".parse().unwrap(),
                port: 0,
            }),
            true,
            false,
        )
        .await
        .unwrap();
        assert_eq!(bound.local_addr().unwrap().ip().to_string(), "127.0.0.2");
        assert!(socket2::SockRef::from(&bound).keepalive().unwrap());
        drop(bound);
    }
    task.abort();
}

struct TlsBindMock {
    addr: SocketAddr,
    peers: Arc<Mutex<Vec<SocketAddr>>>,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl TlsBindMock {
    async fn start(config: Arc<rustls::ServerConfig>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let peers = Arc::new(Mutex::new(Vec::new()));
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let seen = Arc::clone(&peers);
        let task = tokio::spawn(async move {
            let acceptor = tokio_rustls::TlsAcceptor::from(config);
            loop {
                let accepted = tokio::select! {
                    () = stop.cancelled() => break,
                    result = listener.accept() => result,
                };
                let Ok((socket, peer)) = accepted else {
                    break;
                };
                seen.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(peer);
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(Ok(mut tls)) =
                        timeout(Duration::from_secs(5), acceptor.accept(socket)).await
                    else {
                        return;
                    };
                    let mut buffer = Vec::new();
                    let mut chunk = [0u8; 1024];
                    loop {
                        match timeout(Duration::from_secs(5), tls.read(&mut chunk)).await {
                            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
                            Ok(Ok(read)) => {
                                buffer.extend_from_slice(&chunk[..read]);
                                if buffer.windows(4).any(|part| part == b"\r\n\r\n") {
                                    break;
                                }
                            }
                        }
                    }
                    let _ = tls
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        Self {
            addr,
            peers,
            shutdown,
            task,
        }
    }

    fn peers(&self) -> Vec<SocketAddr> {
        self.peers
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    async fn stop(self) {
        self.shutdown.cancel();
        let _ = self.task.await;
    }
}

/// HTTPS keeps the configured source address: the TLS handshake happens only
/// after the bound TCP connect and keepalive is set on that socket.
#[tokio::test]
async fn https_upstream_binds_source_before_tls_handshake() {
    if !ipv4_bind_alias_available().await {
        return;
    }
    use rustls::version::{TLS12, TLS13};
    let pki = Pki::new();
    let (cert, key) = pki.issue(&["localhost", "127.0.0.1"], false);
    let config = tls_server_config(&cert, &key, None, &["http/1.1"], &[&TLS12, &TLS13]);
    let mock = TlsBindMock::start(config).await;
    let dir = tempfile::tempdir().unwrap();
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, pki.pem()).unwrap();
    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_bind 127.0.0.2;\nproxy_socket_keepalive on;\nproxy_ssl_trusted_certificate \"{}\";\nproxy_pass https://127.0.0.1:{};",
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
    let peers = mock.peers();
    assert_eq!(peers.len(), 1, "{peers:?}");
    assert_eq!(peers[0].ip().to_string(), "127.0.0.2");
    running.stop().await;
    mock.stop().await;
}

/// CONNECT tunnels share the same upstream transport, so `proxy_bind` and
/// `proxy_socket_keepalive` apply there as well. The tunnel still uses its
/// historical first-address-only choice and one connect timeout.
struct TunnelBindMock {
    addr: SocketAddr,
    peers: Arc<Mutex<Vec<SocketAddr>>>,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl TunnelBindMock {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let peers = Arc::new(Mutex::new(Vec::new()));
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let seen = Arc::clone(&peers);
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = stop.cancelled() => break,
                    result = listener.accept() => result,
                };
                let Ok((mut socket, peer)) = accepted else {
                    break;
                };
                seen.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(peer);
                tokio::spawn(async move {
                    let mut buffer = [0u8; 128];
                    while let Ok(read) = socket.read(&mut buffer).await {
                        if read == 0 || socket.write_all(&buffer[..read]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        Self {
            addr,
            peers,
            shutdown,
            task,
        }
    }

    fn peers(&self) -> Vec<SocketAddr> {
        self.peers
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    async fn stop(self) {
        self.shutdown.cancel();
        let _ = self.task.await;
    }
}

#[tokio::test]
async fn connect_tunnel_uses_proxy_bind_and_socket_keepalive_transport() {
    if !ipv4_bind_alias_available().await {
        return;
    }
    let mock = TunnelBindMock::start().await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_bind 127.0.0.2;\nproxy_socket_keepalive on;\nproxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let mut socket = TcpStream::connect(running.addr).await.unwrap();
    socket
        .write_all(b"CONNECT upstream.example:443 HTTP/1.1\r\nHost: upstream.example:443\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    let mut chunk = [0u8; 1024];
    let head_end = loop {
        let read = timeout(Duration::from_secs(3), socket.read(&mut chunk))
            .await
            .expect("CONNECT: нет ответа")
            .unwrap();
        assert_ne!(read, 0, "CONNECT: соединение закрыто до заголовков");
        raw.extend_from_slice(&chunk[..read]);
        if let Some(pos) = raw.windows(4).position(|part| part == b"\r\n\r\n") {
            break pos;
        }
    };
    let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
    assert!(head.contains("200"), "{head}");

    socket.write_all(b"ping-tunnel").await.unwrap();
    let mut echoed = raw[head_end + 4..].to_vec();
    while !echoed.windows(11).any(|part| part == b"ping-tunnel") {
        let read = timeout(Duration::from_secs(3), socket.read(&mut chunk))
            .await
            .expect("CONNECT: туннель не вернул данные")
            .unwrap();
        if read == 0 {
            break;
        }
        echoed.extend_from_slice(&chunk[..read]);
    }
    assert!(
        echoed.windows(11).any(|part| part == b"ping-tunnel"),
        "CONNECT: туннель не пропустил данные"
    );
    let peers = mock.peers();
    assert_eq!(peers.len(), 1, "{peers:?}");
    assert_eq!(peers[0].ip().to_string(), "127.0.0.2");
    drop(socket);
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_bind_remote_addr_variable_loads_and_uses_client_source() {
    let path = {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nginx.conf");
        std::fs::write(
            &path,
            conf(
                "",
                "proxy_bind $remote_addr;\nproxy_pass http://127.0.0.1:9;",
            ),
        )
        .unwrap();
        let config = crate::config::load(&path).unwrap();
        assert!(matches!(
            config.sites[0].locations[0].proxy.as_ref().unwrap().bind,
            Some(crate::proxy::ProxyBindSpec::Variable(_))
        ));
        path
    };
    let _ = path;

    let mock = BindMock::start().await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_bind $remote_addr;\nproxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        response.contains("200") && response.ends_with("ok"),
        "{response}"
    );
    let peers = mock.peers();
    assert_eq!(peers.len(), 1, "{peers:?}");
    assert_eq!(peers[0].ip().to_string(), "127.0.0.1");
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_bind_set_variable_uses_configured_ipv4_source_address() {
    if !ipv4_bind_alias_available().await {
        return;
    }
    let mock = BindMock::start().await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "set $src 127.0.0.2;\nproxy_bind $src;\nproxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        response.contains("200") && response.ends_with("ok"),
        "{response}"
    );
    let peers = mock.peers();
    assert_eq!(peers.len(), 1, "{peers:?}");
    assert_eq!(peers[0].ip().to_string(), "127.0.0.2");
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_bind_variable_localhost_or_empty_is_502_without_connecting() {
    let mock = BindMock::start().await;
    for location in [
        "set $src localhost;\nproxy_bind $src;\nproxy_pass http://ADDR;",
        "proxy_bind $arg_missing;\nproxy_pass http://ADDR;",
    ] {
        let running = Running::boot(&conf(
            "",
            &location.replace("ADDR", &mock.addr.to_string()),
        ))
        .await;
        let response = ask(
            running.addr,
            "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.contains("502"), "{location}: {response}");
        assert!(
            !response.ends_with("ok"),
            "{location}: upstream body must not succeed: {response}"
        );
        running.stop().await;
    }
    assert_eq!(
        mock.accepts(),
        0,
        "hostname or empty bind must not reach the upstream"
    );
    mock.stop().await;
}

#[tokio::test]
async fn pooled_connections_are_isolated_by_resolved_variable_bind() {
    if !ipv4_bind_alias_available().await {
        return;
    }
    let mock = BindMock::start().await;
    let text = format!(
        "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\n\
         upstream u {{ server {}; keepalive 4; }}\nserver {{\n listen 127.0.0.1:0;\n\
         location / {{ proxy_http_version 1.1; proxy_bind $arg_src; proxy_pass http://u; }}\n\
         }}\n}}\n",
        mock.addr
    );
    let running = Running::boot(&text).await;
    for query in ["src=127.0.0.1", "src=127.0.0.2"] {
        let response = ask(
            running.addr,
            &format!("GET /?{query} HTTP/1.1\r\nHost: t\r\n\r\n"),
        )
        .await;
        assert!(
            response.contains("200") && response.ends_with("ok"),
            "{query}: {response}"
        );
    }
    assert_eq!(
        mock.accepts(),
        2,
        "разные раскрытые bind не должны делить keepalive-соединение"
    );
    let peers = mock.peers();
    assert_eq!(peers[0].ip().to_string(), "127.0.0.1");
    assert_eq!(peers[1].ip().to_string(), "127.0.0.2");

    let response = ask(
        running.addr,
        "GET /?src=127.0.0.1 HTTP/1.1\r\nHost: t\r\n\r\n",
    )
    .await;
    assert!(
        response.contains("200") && response.ends_with("ok"),
        "{response}"
    );
    assert_eq!(
        mock.accepts(),
        2,
        "тот же раскрытый bind должен переиспользовать пул"
    );
    running.stop().await;
    mock.stop().await;
}

async fn boot_without_proxy(text: &str) -> Running {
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
    Running {
        addr,
        shutdown,
        task,
    }
}

fn auth_bind_root() -> (tempfile::TempDir, String) {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.html"), "ok").unwrap();
    let path = root.path().display().to_string().replace('\\', "/");
    (root, path)
}

fn auth_bind_conf(root: &str, http_extra: &str, main: &str, auth: &str) -> String {
    format!(
        "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\n{http_extra}\nserver {{\nlisten 127.0.0.1:0;\nroot {root};\nlocation / {{\n{main}\n}}\nlocation /auth {{\n{auth}\n}}\n}}\n}}\n"
    )
}

#[tokio::test]
async fn auth_request_proxy_bind_set_variable_uses_configured_ipv4_source_address() {
    if !ipv4_bind_alias_available().await {
        return;
    }
    let mock = BindMock::start().await;
    let (_root, root) = auth_bind_root();
    let running = boot_without_proxy(&auth_bind_conf(
        &root,
        "",
        "auth_request /auth;",
        &format!(
            "set $src 127.0.0.2;\nproxy_bind $src;\nproxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET /index.html HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        response.contains("200") && response.ends_with("ok"),
        "{response}"
    );
    let peers = mock.peers();
    assert_eq!(peers.len(), 1, "{peers:?}");
    assert_eq!(peers[0].ip().to_string(), "127.0.0.2");
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn auth_request_proxy_bind_remote_addr_uses_client_source() {
    let mock = BindMock::start().await;
    let (_root, root) = auth_bind_root();
    let running = boot_without_proxy(&auth_bind_conf(
        &root,
        "",
        "auth_request /auth;",
        &format!(
            "proxy_bind $remote_addr;\nproxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET /index.html HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        response.contains("200") && response.ends_with("ok"),
        "{response}"
    );
    let peers = mock.peers();
    assert_eq!(peers.len(), 1, "{peers:?}");
    assert_eq!(peers[0].ip().to_string(), "127.0.0.1");
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn auth_request_proxy_bind_parent_set_uses_configured_ipv4_source_address() {
    if !ipv4_bind_alias_available().await {
        return;
    }
    let mock = BindMock::start().await;
    let (_root, root) = auth_bind_root();
    let running = boot_without_proxy(&auth_bind_conf(
        &root,
        "",
        "set $src 127.0.0.2;\nauth_request /auth;",
        &format!("proxy_bind $src;\nproxy_pass http://{};", mock.addr),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET /index.html HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        response.contains("200") && response.ends_with("ok"),
        "{response}"
    );
    let peers = mock.peers();
    assert_eq!(peers.len(), 1, "{peers:?}");
    assert_eq!(peers[0].ip().to_string(), "127.0.0.2");
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn auth_request_proxy_bind_map_uses_configured_ipv4_source_address() {
    if !ipv4_bind_alias_available().await {
        return;
    }
    let mock = BindMock::start().await;
    let (_root, root) = auth_bind_root();
    let running = boot_without_proxy(&auth_bind_conf(
        &root,
        "map $remote_addr $src {\ndefault 127.0.0.1;\n127.0.0.1 127.0.0.2;\n}",
        "auth_request /auth;",
        &format!("proxy_bind $src;\nproxy_pass http://{};", mock.addr),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET /index.html HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        response.contains("200") && response.ends_with("ok"),
        "{response}"
    );
    let peers = mock.peers();
    assert_eq!(peers.len(), 1, "{peers:?}");
    assert_eq!(peers[0].ip().to_string(), "127.0.0.2");
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn auth_request_proxy_bind_literal_uses_configured_ipv4_source_address() {
    if !ipv4_bind_alias_available().await {
        return;
    }
    let mock = BindMock::start().await;
    let (_root, root) = auth_bind_root();
    let running = boot_without_proxy(&auth_bind_conf(
        &root,
        "",
        "auth_request /auth;",
        &format!("proxy_bind 127.0.0.2;\nproxy_pass http://{};", mock.addr),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET /index.html HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        response.contains("200") && response.ends_with("ok"),
        "{response}"
    );
    let peers = mock.peers();
    assert_eq!(peers.len(), 1, "{peers:?}");
    assert_eq!(peers[0].ip().to_string(), "127.0.0.2");
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_bind_transparent_is_accepted_and_does_not_fall_back() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    std::fs::write(
        &path,
        conf(
            "",
            "proxy_bind 127.0.0.1 transparent;\nproxy_pass http://127.0.0.1:9;",
        ),
    )
    .unwrap();
    let config = crate::config::load(&path).unwrap();
    let proxy = config.sites[0].locations[0].proxy.as_ref().unwrap();
    assert!(proxy.bind_transparent);

    let mock = BindMock::start().await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_bind 127.0.0.1 transparent;\nproxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let allowed = crate::proxy::set_transparent(&probe, "127.0.0.1".parse().unwrap()).is_ok();
    if allowed {
        assert!(
            response.contains("200") && response.ends_with("ok"),
            "{response}"
        );
        let peers = mock.peers();
        assert_eq!(peers.len(), 1, "{peers:?}");
        assert_eq!(peers[0].ip().to_string(), "127.0.0.1");
    } else {
        assert!(response.contains("502"), "{response}");
        assert!(mock.peers().is_empty(), "{:?}", mock.peers());
    }
    running.stop().await;
    mock.stop().await;
}
