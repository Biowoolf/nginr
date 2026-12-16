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
            "events {{ worker_connections 64; }}\nhttp {{\nabsolute_redirect off;\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\n{http_extra}\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\n{location}\n}}\n}}\n}}\n"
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

/// Test-side mirror of the startup OS-resolution fallback in the config
/// resolver: a verbatim lookup is tried first and a single trailing-dot FQDN
/// is retried without the root dot only when the first lookup fails or is
/// empty. Used for expected address lists so the tests also work in minimal
/// containers whose getaddrinfo rejects `localhost.`.
fn startup_os_addrs(host: &str, port: u16) -> Vec<SocketAddr> {
    use std::net::ToSocketAddrs;

    let resolve = |name: &str| -> std::io::Result<Vec<SocketAddr>> {
        let mut addrs: Vec<SocketAddr> = (name, port).to_socket_addrs()?.collect();
        addrs.sort_by_key(|addr| addr.is_ipv6());
        addrs.dedup();
        Ok(addrs)
    };
    let first = resolve(host);
    if matches!(&first, Ok(addrs) if !addrs.is_empty()) {
        return first.unwrap();
    }
    let fallback = host
        .strip_suffix('.')
        .filter(|name| !name.is_empty() && !name.ends_with('.'))
        .and_then(|name| resolve(name).ok().filter(|addrs| !addrs.is_empty()));
    match fallback {
        Some(addrs) => addrs,
        None => first.unwrap_or_default(),
    }
}
