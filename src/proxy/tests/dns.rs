// DNS-01/02/03 integration tests: parser wiring is covered in
// `config::nginx_conf::tests`; these tests exercise runtime hostname
// resolution through the async DNS core with a local fake DNS server.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use tokio::net::UdpSocket;

const QTYPE_A: u16 = 1;
const QTYPE_SRV: u16 = 33;

fn ipv4(text: &str) -> Ipv4Addr {
    text.parse().expect("valid IPv4 test address")
}

/// Minimal UDP DNS server returning A records from mutable state. AAAA queries
/// get an empty NOERROR answer (the tests use `ipv6=off`, except where an
/// explicit parser assertion is made), NXDOMAIN answers are optional, and a
/// reply can be delayed or dropped to exercise timeouts.
struct DnsState {
    a: Vec<Ipv4Addr>,
    ttl: u32,
    delay: Duration,
    drop_reply: bool,
    nxdomain: bool,
    queries: u32,
    qtypes: Vec<u16>,
}

struct FakeDns {
    addr: SocketAddr,
    state: Arc<Mutex<DnsState>>,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl FakeDns {
    async fn start(a: &[&str], ttl: u32) -> Self {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = socket.local_addr().unwrap();
        let state = Arc::new(Mutex::new(DnsState {
            a: a.iter().map(|text| ipv4(text)).collect(),
            ttl,
            delay: Duration::ZERO,
            drop_reply: false,
            nxdomain: false,
            queries: 0,
            qtypes: Vec::new(),
        }));
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let task_state = Arc::clone(&state);
        let task = tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            loop {
                let received = tokio::select! {
                    () = stop.cancelled() => break,
                    result = socket.recv_from(&mut buffer) => result,
                };
                let Ok((len, peer)) = received else {
                    break;
                };
                let (reply, delay, drop_reply) = {
                    let mut inner = task_state.lock().unwrap_or_else(|err| err.into_inner());
                    inner.queries += 1;
                    if let Some(qtype) = dns_query_type(&buffer[..len]) {
                        inner.qtypes.push(qtype);
                    }
                    let reply = dns_response_for(&buffer[..len], &inner);
                    (reply, inner.delay, inner.drop_reply)
                };
                let socket = Arc::clone(&socket);
                tokio::spawn(async move {
                    if !delay.is_zero() {
                        sleep(delay).await;
                    }
                    if drop_reply {
                        return;
                    }
                    if let Some(reply) = reply {
                        let _ = socket.send_to(&reply, peer).await;
                    }
                });
            }
        });
        Self {
            addr,
            state,
            shutdown,
            task,
        }
    }

    fn set_a(&self, a: &[&str]) {
        let mut inner = self.state.lock().unwrap_or_else(|err| err.into_inner());
        inner.a = a.iter().map(|text| ipv4(text)).collect();
    }

    fn set_delay(&self, delay: Duration) {
        self.state
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .delay = delay;
    }

    fn set_drop(&self, value: bool) {
        self.state
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .drop_reply = value;
    }

    fn set_nxdomain(&self, value: bool) {
        self.state
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .nxdomain = value;
    }

    fn queries(&self) -> u32 {
        self.state
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .queries
    }

    fn qtypes(&self) -> Vec<u16> {
        self.state
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .qtypes
            .clone()
    }

    async fn stop(self) {
        self.shutdown.cancel();
        let _ = self.task.await;
    }
}

fn dns_query_type(packet: &[u8]) -> Option<u16> {
    let (_, qtype) = dns_question(packet)?;
    Some(qtype)
}

fn dns_question(packet: &[u8]) -> Option<(usize, u16)> {
    if packet.len() < 12 {
        return None;
    }
    let mut pos = 12usize;
    loop {
        let len = usize::from(*packet.get(pos)?);
        if len == 0 {
            pos += 1;
            break;
        }
        if len & 0xC0 == 0xC0 {
            pos += 2;
            break;
        }
        pos += 1 + len;
    }
    let qtype = u16::from_be_bytes([*packet.get(pos)?, *packet.get(pos + 1)?]);
    Some((pos + 4, qtype))
}

fn dns_response_for(packet: &[u8], state: &DnsState) -> Option<Vec<u8>> {
    let (question_end, qtype) = dns_question(packet)?;
    let mut response = Vec::with_capacity(96);
    response.extend_from_slice(&packet[..2]);
    let flags: u16 = if state.nxdomain { 0x8183 } else { 0x8180 };
    response.extend_from_slice(&flags.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    let answers: &[Ipv4Addr] = if state.nxdomain || qtype != QTYPE_A {
        &[]
    } else {
        &state.a
    };
    response.extend_from_slice(&u16::try_from(answers.len()).ok()?.to_be_bytes());
    response.extend_from_slice(&0u16.to_be_bytes());
    response.extend_from_slice(&0u16.to_be_bytes());
    response.extend_from_slice(packet.get(12..question_end)?);
    for ip in answers {
        response.push(0xC0);
        response.push(0x0C);
        response.extend_from_slice(&QTYPE_A.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&state.ttl.to_be_bytes());
        response.extend_from_slice(&4u16.to_be_bytes());
        response.extend_from_slice(&ip.octets());
    }
    Some(response)
}

/// TCP backend with a fixed body, bindable to any explicit loopback address.
struct Backend {
    addr: SocketAddr,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl Backend {
    async fn serve(listener: TcpListener, body: &'static str) -> Self {
        let addr = listener.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = stop.cancelled() => break,
                    result = listener.accept() => result,
                };
                let Ok((mut socket, _)) = accepted else {
                    break;
                };
                tokio::spawn(async move {
                    let mut seen = Vec::new();
                    let mut buffer = [0u8; 2048];
                    loop {
                        let Ok(read) = socket.read(&mut buffer).await else {
                            return;
                        };
                        if read == 0 {
                            break;
                        }
                        seen.extend_from_slice(&buffer[..read]);
                        if seen.windows(4).any(|part| part == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        });
        Self {
            addr,
            shutdown,
            task,
        }
    }

    async fn stop(self) {
        self.shutdown.cancel();
        let _ = self.task.await;
    }
}

/// Bind the same ephemeral port on 127.0.0.1 and 127.0.0.2 so two backends can
/// be reached through one `hostname:port` target whose DNS answer changes.
async fn bind_pair() -> (TcpListener, TcpListener) {
    for _ in 0..100 {
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        if let Ok(second) = TcpListener::bind(("127.0.0.2", port)).await {
            return (first, second);
        }
    }
    panic!("could not bind one port on both 127.0.0.1 and 127.0.0.2");
}

async fn http_get(addr: SocketAddr, path: &str) -> String {
    ask(
        addr,
        &format!("GET {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n"),
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hostname_with_resolver_follows_dns_ttl_without_restart() {
    let (first, second) = bind_pair().await;
    let one = Backend::serve(first, "one").await;
    let two = Backend::serve(second, "two").await;
    let port = one.addr.port();
    let dns = FakeDns::start(&["127.0.0.1"], 1).await;
    let config = conf(
        &format!("resolver 127.0.0.1:{} ipv6=off;", dns.addr.port()),
        &format!("proxy_pass http://rotate.test:{port};"),
    );
    let running = Running::boot(&config).await;

    let response = http_get(running.addr, "/").await;
    assert!(response.contains("200") && response.contains("one"), "{response}");
    let queries_before = dns.queries();
    assert_eq!(dns.qtypes(), vec![QTYPE_A], "ipv6=off must suppress AAAA queries");

    // The A record has TTL=1. Before it expires the cached address is used.
    dns.set_a(&["127.0.0.2"]);
    let cached = http_get(running.addr, "/").await;
    assert!(cached.contains("one"), "{cached}");
    assert_eq!(dns.queries(), queries_before);

    sleep(Duration::from_millis(1300)).await;
    let refreshed = http_get(running.addr, "/").await;
    assert!(
        refreshed.contains("200") && refreshed.contains("two"),
        "after TTL expiry the new DNS answer should be used: {refreshed}"
    );
    assert!(
        dns.queries() > queries_before,
        "expired record must be queried again without restart"
    );
    assert!(dns.qtypes().iter().all(|qtype| *qtype == QTYPE_A));

    running.stop().await;
    one.stop().await;
    two.stop().await;
    dns.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multiple_a_addresses_rotate_round_robin_across_requests() {
    let (first, second) = bind_pair().await;
    let one = Backend::serve(first, "one").await;
    let two = Backend::serve(second, "two").await;
    let port = one.addr.port();
    let dns = FakeDns::start(&["127.0.0.1", "127.0.0.2"], 30).await;
    let config = conf(
        &format!("resolver 127.0.0.1:{} ipv6=off;", dns.addr.port()),
        &format!("proxy_pass http://rotate.test:{port};"),
    );
    let running = Running::boot(&config).await;

    let mut used_first = Vec::new();
    for _ in 0..4 {
        let response = http_get(running.addr, "/").await;
        assert!(response.contains("200"), "{response}");
        assert!(
            response.contains("one") ^ response.contains("two"),
            "one backend body expected: {response}"
        );
        used_first.push(response.contains("one"));
    }
    assert_eq!(used_first, vec![true, false, true, false]);
    // The TTL=30 cache means one A lookup served all four requests.
    assert_eq!(dns.queries(), 1);
    assert_eq!(dns.qtypes(), vec![QTYPE_A]);

    running.stop().await;
    one.stop().await;
    two.stop().await;
    dns.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_failure_rotates_to_the_next_resolved_address() {
    let (first, second) = bind_pair().await;
    // Leave 127.0.0.1:port unbound so the first rotated address is refused.
    drop(first);
    let two = Backend::serve(second, "two").await;
    let port = two.addr.port();
    let dns = FakeDns::start(&["127.0.0.1", "127.0.0.2"], 30).await;
    let config = conf(
        &format!("resolver 127.0.0.1:{} ipv6=off;", dns.addr.port()),
        &format!("proxy_pass http://fallback.test:{port};"),
    );
    let running = Running::boot(&config).await;

    let response = http_get(running.addr, "/").await;
    assert!(
        response.contains("200") && response.contains("two"),
        "a connect failure on the first address should retry the next one: {response}"
    );

    running.stop().await;
    two.stop().await;
    dns.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_dns_times_out_bounded_without_blocking_ip_requests() {
    let ip_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fast = Backend::serve(ip_listener, "fast").await;
    let dns = FakeDns::start(&["127.0.0.1"], 30).await;
    dns.set_drop(true);
    let config = format!(
        "events {{ worker_connections 64; }}\nhttp {{\n\
         resolver 127.0.0.1:{} ipv6=off;\nresolver_timeout 300ms;\n\
         proxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\n\
         server {{\nlisten 127.0.0.1:0;\n\
         location /dns {{ proxy_pass http://slow.test:80; }}\n\
         location /ip {{ proxy_pass http://{}; }}\n}}\n}}\n",
        dns.addr.port(),
        fast.addr
    );
    let running = Running::boot(&config).await;
    let client = running.addr;

    let slow = tokio::spawn(async move {
        let started = Instant::now();
        let response = http_get(client, "/dns").await;
        (started.elapsed(), response)
    });
    sleep(Duration::from_millis(60)).await;
    // While the hostname request waits for DNS, a request to an IP target on
    // another connection must be served promptly (the accept loop is not
    // blocked by the resolver future).
    let fast_started = Instant::now();
    let fast_response = timeout(Duration::from_millis(800), http_get(client, "/ip"))
        .await
        .expect("IP request must not wait for the DNS lookup");
    let fast_elapsed = fast_started.elapsed();
    assert!(
        fast_response.contains("200") && fast_response.contains("fast"),
        "{fast_response}"
    );
    assert!(
        fast_elapsed < Duration::from_millis(500),
        "IP request was blocked by slow DNS: {fast_elapsed:?}"
    );

    let (slow_elapsed, slow_response) = timeout(Duration::from_secs(3), slow)
        .await
        .expect("slow DNS must be bounded by resolver_timeout")
        .unwrap();
    assert!(
        slow_elapsed >= Duration::from_millis(200),
        "the resolver timeout should have been reached: {slow_elapsed:?}"
    );
    assert!(
        slow_elapsed < Duration::from_secs(2),
        "DNS timeout took too long: {slow_elapsed:?}"
    );
    assert!(
        slow_response.contains("504"),
        "resolver timeout maps to 504: {slow_response}"
    );

    // An immediate NXDOMAIN is a 502 (a different DNS error, never a fallback
    // attempt against an unresolved name).
    dns.set_drop(false);
    dns.set_nxdomain(true);
    let nxdomain = http_get(client, "/dns").await;
    assert!(nxdomain.contains("502"), "NXDOMAIN maps to 502: {nxdomain}");

    running.stop().await;
    fast.stop().await;
    dns.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_dns_answer_is_also_bounded_by_resolver_timeout() {
    // A DNS reply that arrives after the deadline is ignored (not just a
    // dropped packet): the request is still bounded by resolver_timeout.
    let dns = FakeDns::start(&["127.0.0.1"], 30).await;
    dns.set_delay(Duration::from_millis(900));
    let config = format!(
        "events {{ worker_connections 64; }}\nhttp {{\n\
         resolver 127.0.0.1:{} ipv6=off;\nresolver_timeout 200ms;\n\
         proxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\n\
         server {{\nlisten 127.0.0.1:0;\n\
         location / {{ proxy_pass http://slow-delay.test:80; }}\n}}\n}}\n",
        dns.addr.port()
    );
    let running = Running::boot(&config).await;
    let started = Instant::now();
    let response = http_get(running.addr, "/").await;
    let elapsed = started.elapsed();
    assert!(response.contains("504"), "{response}");
    assert!(
        elapsed < Duration::from_millis(700),
        "reply delay must not extend the resolver deadline: {elapsed:?}"
    );
    running.stop().await;
    dns.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_group_hostname_resolves_to_all_startup_addresses() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = Backend::serve(listener, "group").await;
    let port = backend.addr.port();
    let expected = startup_os_addrs("localhost.", port);
    assert!(expected.contains(&SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port)));
    let config = format!(
        "events {{ worker_connections 64; }}\nhttp {{\n\
         upstream backends {{ server localhost.:{port}; }}\n\
         proxy_connect_timeout 1s;\nproxy_read_timeout 1s;\nproxy_send_timeout 1s;\n\
         server {{\nlisten 127.0.0.1:0;\n\
         location / {{ proxy_pass http://backends; }}\n}}\n}}\n"
    );
    let (running, proxy, _metrics) = Running::boot_watched(&config).await;
    match &proxy.target {
        Target::Group(group) => assert_eq!(group.live_addrs(), expected),
        other => panic!("expected upstream group target, got {other:?}"),
    }
    let response = http_get(running.addr, "/").await;
    assert!(response.contains("200") && response.contains("group"), "{response}");
    running.stop().await;
    backend.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hostname_without_resolver_is_resolved_once_at_startup() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = Backend::serve(listener, "startup").await;
    let port = backend.addr.port();
    // `localhost.` is a hostname (not the bare `localhost` literal) and is
    // resolved once through the OS resolver at config load.
    let config = conf(
        "",
        &format!("proxy_pass http://localhost.:{port};"),
    );
    let (running, proxy, _metrics) = Running::boot_watched(&config).await;
    match &proxy.target {
        Target::Host(host) => assert!(!host.startup_addrs().is_empty()),
        other => panic!("expected hostname target, got {other:?}"),
    }
    let response = http_get(running.addr, "/").await;
    assert!(response.contains("200") && response.contains("startup"), "{response}");
    running.stop().await;
    backend.stop().await;
}

// ---------------------------------------------------------------------------
// DNS-03-R: `upstream { server hostname:port ... resolve; }`
// ---------------------------------------------------------------------------

/// Loopback backend that keeps its HTTP/1.1 connections open for the keepalive
/// pool tests, and counts accepted connections.
struct KeepBackend {
    addr: SocketAddr,
    accepts: Arc<AtomicU32>,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl KeepBackend {
    async fn serve(listener: TcpListener, body: &'static str) -> Self {
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicU32::new(0));
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let opened = Arc::clone(&accepts);
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = stop.cancelled() => break,
                    result = listener.accept() => result,
                };
                let Ok((mut socket, _)) = accepted else {
                    break;
                };
                opened.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut pending = Vec::new();
                    let mut buffer = [0u8; 2048];
                    loop {
                        let Ok(read) = socket.read(&mut buffer).await else {
                            return;
                        };
                        if read == 0 {
                            return;
                        }
                        pending.extend_from_slice(&buffer[..read]);
                        while let Some(pos) =
                            pending.windows(4).position(|part| part == b"\r\n\r\n")
                        {
                            pending.drain(..pos + 4);
                            let response = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            if socket.write_all(response.as_bytes()).await.is_err() {
                                return;
                            }
                        }
                    }
                });
            }
        });
        Self {
            addr,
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_dynamic_follows_dns_ttl_without_restart() {
    let (first, second) = bind_pair().await;
    let one = Backend::serve(first, "one").await;
    let two = Backend::serve(second, "two").await;
    let port = one.addr.port();
    let dns = FakeDns::start(&["127.0.0.1"], 1).await;
    let config = conf(
        &format!(
            "upstream backends {{ resolver 127.0.0.1:{} ipv6=off; server rotate.test:{port} resolve; }}",
            dns.addr.port()
        ),
        "proxy_pass http://backends;",
    );
    let (running, proxy, _metrics) = Running::boot_watched(&config).await;
    match &proxy.target {
        Target::Group(group) => {
            assert!(group.has_dynamic());
            assert!(
                group.live_addrs().is_empty(),
                "a resolve hostname must not be OS-resolved at config load"
            );
        }
        other => panic!("expected upstream group, got {other:?}"),
    }

    let response = http_get(running.addr, "/").await;
    assert!(response.contains("200") && response.contains("one"), "{response}");
    let queries_before = dns.queries();
    assert_eq!(queries_before, 1);
    assert_eq!(dns.qtypes(), vec![QTYPE_A], "ipv6=off suppresses AAAA");

    dns.set_a(&["127.0.0.2"]);
    let cached = http_get(running.addr, "/").await;
    assert!(cached.contains("one"), "TTL has not expired yet: {cached}");
    assert_eq!(dns.queries(), queries_before);

    sleep(Duration::from_millis(1300)).await;
    let refreshed = http_get(running.addr, "/").await;
    assert!(
        refreshed.contains("200") && refreshed.contains("two"),
        "after TTL expiry the new resolved address is used: {refreshed}"
    );
    assert!(dns.queries() > queries_before);
    assert!(dns.qtypes().iter().all(|qtype| *qtype == QTYPE_A));

    running.stop().await;
    one.stop().await;
    two.stop().await;
    dns.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_dynamic_rotates_all_resolved_addresses() {
    let (first, second) = bind_pair().await;
    let one = Backend::serve(first, "one").await;
    let two = Backend::serve(second, "two").await;
    let port = one.addr.port();
    let dns = FakeDns::start(&["127.0.0.1", "127.0.0.2"], 30).await;
    let config = conf(
        &format!(
            "upstream backends {{ resolver 127.0.0.1:{} ipv6=off; server rotate.test:{port} resolve; }}",
            dns.addr.port()
        ),
        "proxy_pass http://backends;",
    );
    let running = Running::boot(&config).await;

    let mut used_first = Vec::new();
    for _ in 0..4 {
        let response = http_get(running.addr, "/").await;
        assert!(response.contains("200"), "{response}");
        assert!(response.contains("one") ^ response.contains("two"), "{response}");
        used_first.push(response.contains("one"));
    }
    assert_eq!(used_first, vec![true, false, true, false]);
    assert_eq!(dns.queries(), 1, "the cached A answer serves all requests");

    running.stop().await;
    one.stop().await;
    two.stop().await;
    dns.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_dynamic_passive_health_is_per_resolved_address() {
    let (first, second) = bind_pair().await;
    // 127.0.0.1:port is refused, 127.0.0.2:port is alive. The default
    // max_fails=1 must eject only the failed address, not the whole slot.
    drop(first);
    let two = Backend::serve(second, "two").await;
    let port = two.addr.port();
    let dns = FakeDns::start(&["127.0.0.1", "127.0.0.2"], 30).await;
    let config = conf(
        &format!(
            "upstream backends {{ resolver 127.0.0.1:{} ipv6=off; server failover.test:{port} resolve; }}",
            dns.addr.port()
        ),
        "proxy_pass http://backends;",
    );
    let running = Running::boot(&config).await;

    for _ in 0..2 {
        let response = http_get(running.addr, "/").await;
        assert!(
            response.contains("200") && response.contains("two"),
            "the failed address must not eject the healthy resolved address: {response}"
        );
    }

    running.stop().await;
    two.stop().await;
    dns.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_dynamic_keeps_last_known_address_on_refresh_failure() {
    let (first, second) = bind_pair().await;
    let one = Backend::serve(first, "one").await;
    let _two = Backend::serve(second, "two").await;
    let port = one.addr.port();
    let dns = FakeDns::start(&["127.0.0.1"], 1).await;
    let config = conf(
        &format!(
            "upstream backends {{ resolver 127.0.0.1:{} ipv6=off; resolver_timeout 200ms; server rotate.test:{port} resolve; }}",
            dns.addr.port()
        ),
        "proxy_pass http://backends;",
    );
    let running = Running::boot(&config).await;

    let response = http_get(running.addr, "/").await;
    assert!(response.contains("200") && response.contains("one"), "{response}");

    // TTL expires; the refresh times out (non-NXDOMAIN). nginx keeps the
    // existing peers in this case and so do we.
    dns.set_drop(true);
    sleep(Duration::from_millis(1300)).await;
    let started = Instant::now();
    let stale = http_get(running.addr, "/").await;
    assert!(
        stale.contains("200") && stale.contains("one"),
        "last-known address survives a DNS timeout: {stale}"
    );
    assert!(started.elapsed() >= Duration::from_millis(150));
    assert!(started.elapsed() < Duration::from_secs(2));

    // NXDOMAIN is also a failed refresh. We deliberately keep the last-known
    // address (a robustness divergence from nginx's NXDOMAIN peer removal).
    dns.set_drop(false);
    dns.set_nxdomain(true);
    let nx = http_get(running.addr, "/").await;
    assert!(
        nx.contains("200") && nx.contains("one"),
        "last-known address survives a negative refresh: {nx}"
    );

    running.stop().await;
    one.stop().await;
    dns.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_dynamic_first_resolution_failure_maps_to_504_or_502() {
    let dns = FakeDns::start(&["127.0.0.1"], 30).await;
    dns.set_drop(true);
    let config = conf(
        &format!(
            "upstream slow {{ resolver 127.0.0.1:{} ipv6=off valid=0; \
             resolver_timeout 200ms; server slow.test:80 resolve; }}",
            dns.addr.port()
        ),
        "proxy_pass http://slow;",
    );
    let running = Running::boot(&config).await;
    let started = Instant::now();
    let response = http_get(running.addr, "/").await;
    let elapsed = started.elapsed();
    assert!(response.contains("504"), "resolver timeout maps to 504: {response}");
    assert!(elapsed >= Duration::from_millis(150), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");

    dns.set_drop(false);
    dns.set_nxdomain(true);
    let response = http_get(running.addr, "/").await;
    assert!(response.contains("502"), "NXDOMAIN maps to 502: {response}");

    running.stop().await;
    dns.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_dynamic_refresh_is_single_flight_for_concurrent_requests() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = Backend::serve(listener, "one").await;
    let port = backend.addr.port();
    let dns = FakeDns::start(&["127.0.0.1"], 30).await;
    dns.set_delay(Duration::from_millis(250));
    let config = conf(
        &format!(
            "upstream backends {{ resolver 127.0.0.1:{} ipv6=off; server rotate.test:{port} resolve; }}",
            dns.addr.port()
        ),
        "proxy_pass http://backends;",
    );
    let running = Running::boot(&config).await;
    let client = running.addr;
    let mut tasks = Vec::new();
    for _ in 0..8 {
        tasks.push(tokio::spawn(async move { http_get(client, "/").await }));
    }
    for task in tasks {
        let response = task.await.unwrap();
        assert!(response.contains("200") && response.contains("one"), "{response}");
    }
    assert_eq!(
        dns.queries(),
        1,
        "concurrent requests must coalesce into one upstream DNS query"
    );

    running.stop().await;
    backend.stop().await;
    dns.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_dynamic_honors_ipv4_off_family_filter() {
    let dns = FakeDns::start(&["127.0.0.1"], 30).await;
    let config = conf(
        &format!(
            "upstream v6only {{ resolver 127.0.0.1:{} ipv4=off; server v6only.test:80 resolve; }}",
            dns.addr.port()
        ),
        "proxy_pass http://v6only;",
    );
    let running = Running::boot(&config).await;
    let response = http_get(running.addr, "/").await;
    assert!(response.contains("502"), "NoData maps to 502: {response}");
    assert_eq!(dns.qtypes(), vec![28u16], "only AAAA is queried with ipv4=off");

    running.stop().await;
    dns.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_dynamic_never_checks_out_an_idle_connection_to_a_removed_address() {
    let (first, second) = bind_pair().await;
    let one = KeepBackend::serve(first, "one").await;
    let two = KeepBackend::serve(second, "two").await;
    let port = one.addr.port();
    let dns = FakeDns::start(&["127.0.0.1"], 1).await;
    let config = conf(
        &format!(
            "upstream backends {{ resolver 127.0.0.1:{} ipv6=off; \
             server rotate.test:{port} resolve; keepalive 8; }}",
            dns.addr.port()
        ),
        "proxy_http_version 1.1;\nproxy_set_header Connection \"\";\nproxy_pass http://backends;",
    );
    let running = Running::boot(&config).await;

    let first_response = http_get(running.addr, "/").await;
    assert!(first_response.contains("200") && first_response.contains("one"), "{first_response}");
    assert_eq!(one.accepts.load(Ordering::SeqCst), 1);

    dns.set_a(&["127.0.0.2"]);
    sleep(Duration::from_millis(1300)).await;
    let moved = http_get(running.addr, "/").await;
    assert!(moved.contains("200") && moved.contains("two"), "{moved}");
    assert_eq!(two.accepts.load(Ordering::SeqCst), 1);
    assert_eq!(
        one.accepts.load(Ordering::SeqCst),
        1,
        "the idle connection to the removed address must not be reused"
    );

    let again = http_get(running.addr, "/").await;
    assert!(again.contains("200") && again.contains("two"), "{again}");
    assert_eq!(
        two.accepts.load(Ordering::SeqCst),
        1,
        "the new address has its own keepalive pool key and is reused"
    );

    running.stop().await;
    one.stop().await;
    two.stop().await;
    dns.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_hostname_without_resolve_still_uses_startup_os_resolution() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = Backend::serve(listener, "static-os").await;
    let port = backend.addr.port();
    let dns = FakeDns::start(&["127.0.0.2"], 30).await;
    let config = conf(
        &format!(
            "upstream backends {{ resolver 127.0.0.1:{} ipv6=off; server localhost.:{port}; }}",
            dns.addr.port()
        ),
        "proxy_pass http://backends;",
    );
    let (running, proxy, _metrics) = Running::boot_watched(&config).await;
    let expected = startup_os_addrs("localhost.", port);
    match &proxy.target {
        Target::Group(group) => {
            assert!(!group.has_dynamic());
            assert_eq!(group.live_addrs(), expected);
        }
        other => panic!("expected upstream group, got {other:?}"),
    }
    let response = http_get(running.addr, "/").await;
    assert!(response.contains("200") && response.contains("static-os"), "{response}");
    assert_eq!(dns.queries(), 0, "without resolve the upstream resolver is unused");

    running.stop().await;
    backend.stop().await;
    dns.stop().await;
}

// ---------------------------------------------------------------------------
// DNS-04: `upstream { server hostname service=... resolve; }`
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct SrvAnswer {
    priority: u16,
    weight: u16,
    port: u16,
    target: String,
}

struct SrvDnsState {
    srv: HashMap<String, Vec<SrvAnswer>>,
    a: HashMap<String, Vec<Ipv4Addr>>,
    ttl: u32,
    nxdomain: bool,
    queries: Vec<(String, u16)>,
}

struct SrvFakeDns {
    addr: SocketAddr,
    state: Arc<Mutex<SrvDnsState>>,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl SrvFakeDns {
    async fn start(ttl: u32) -> Self {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = socket.local_addr().unwrap();
        let state = Arc::new(Mutex::new(SrvDnsState {
            srv: HashMap::new(),
            a: HashMap::new(),
            ttl,
            nxdomain: false,
            queries: Vec::new(),
        }));
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let task_state = Arc::clone(&state);
        let task = tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            loop {
                let received = tokio::select! {
                    () = stop.cancelled() => break,
                    result = socket.recv_from(&mut buffer) => result,
                };
                let Ok((len, peer)) = received else {
                    break;
                };
                let reply = {
                    let mut inner = task_state.lock().unwrap_or_else(|err| err.into_inner());
                    if let Some((name, qtype)) = dns_question_name(&buffer[..len]) {
                        inner.queries.push((name, qtype));
                    }
                    srv_dns_response(&buffer[..len], &inner)
                };
                if let Some(reply) = reply {
                    let _ = socket.send_to(&reply, peer).await;
                }
            }
        });
        Self {
            addr,
            state,
            shutdown,
            task,
        }
    }

    fn set_srv(&self, name: &str, records: Vec<SrvAnswer>) {
        self.state
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .srv
            .insert(name.to_owned(), records);
    }

    fn set_a(&self, name: &str, addrs: &[&str]) {
        self.state
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .a
            .insert(name.to_owned(), addrs.iter().map(|text| ipv4(text)).collect());
    }

    fn set_nxdomain(&self, value: bool) {
        self.state
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .nxdomain = value;
    }

    fn queries(&self) -> Vec<(String, u16)> {
        self.state
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .queries
            .clone()
    }

    async fn stop(self) {
        self.shutdown.cancel();
        let _ = self.task.await;
    }
}

fn dns_wire_name(name: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    if !name.is_empty() {
        for label in name.split('.') {
            bytes.push(label.len() as u8);
            bytes.extend_from_slice(label.as_bytes());
        }
    }
    bytes.push(0);
    bytes
}

fn dns_question_name(packet: &[u8]) -> Option<(String, u16)> {
    if packet.len() < 12 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels = Vec::new();
    loop {
        let len = usize::from(*packet.get(pos)?);
        if len == 0 {
            pos += 1;
            break;
        }
        if len & 0xC0 == 0xC0 {
            return None;
        }
        pos += 1;
        let label = packet.get(pos..pos + len)?;
        labels.push(std::str::from_utf8(label).ok()?.to_ascii_lowercase());
        pos += len;
    }
    let qtype = u16::from_be_bytes([*packet.get(pos)?, *packet.get(pos + 1)?]);
    Some((labels.join("."), qtype))
}

fn srv_dns_response(packet: &[u8], state: &SrvDnsState) -> Option<Vec<u8>> {
    let (question_end, qtype) = dns_question(packet)?;
    let (name, _) = dns_question_name(packet)?;
    let mut response = Vec::with_capacity(160);
    response.extend_from_slice(&packet[..2]);
    let flags: u16 = if state.nxdomain { 0x8183 } else { 0x8180 };
    response.extend_from_slice(&flags.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    let mut answers = Vec::new();
    if !state.nxdomain {
        if qtype == QTYPE_SRV {
            if let Some(records) = state.srv.get(&name) {
                for record in records {
                    answers.push((QTYPE_SRV, {
                        let mut rdata = Vec::new();
                        rdata.extend_from_slice(&record.priority.to_be_bytes());
                        rdata.extend_from_slice(&record.weight.to_be_bytes());
                        rdata.extend_from_slice(&record.port.to_be_bytes());
                        rdata.extend_from_slice(&dns_wire_name(&record.target));
                        rdata
                    }));
                }
            }
        } else if qtype == QTYPE_A {
            if let Some(addrs) = state.a.get(&name) {
                for ip in addrs {
                    answers.push((QTYPE_A, ip.octets().to_vec()));
                }
            }
        }
    }
    response.extend_from_slice(&u16::try_from(answers.len()).ok()?.to_be_bytes());
    response.extend_from_slice(&0u16.to_be_bytes());
    response.extend_from_slice(&0u16.to_be_bytes());
    response.extend_from_slice(packet.get(12..question_end)?);
    for (rtype, rdata) in answers {
        response.push(0xC0);
        response.push(0x0C);
        response.extend_from_slice(&rtype.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&state.ttl.to_be_bytes());
        response.extend_from_slice(&u16::try_from(rdata.len()).ok()?.to_be_bytes());
        response.extend_from_slice(&rdata);
    }
    Some(response)
}

fn srv_answer(priority: u16, weight: u16, port: u16, target: &str) -> SrvAnswer {
    SrvAnswer {
        priority,
        weight,
        port,
        target: target.to_owned(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_srv_service_http_queries_rfc_name_and_dials_record_port() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = Backend::serve(listener, "srv-port").await;
    let dns = SrvFakeDns::start(30).await;
    dns.set_srv(
        "_http._tcp.backend.test",
        vec![srv_answer(1, 1, backend.addr.port(), "one.backend.test")],
    );
    dns.set_a("one.backend.test", &["127.0.0.1"]);
    let config = conf(
        &format!(
            "upstream backends {{ resolver 127.0.0.1:{} ipv6=off; server backend.test service=http resolve; }}",
            dns.addr.port()
        ),
        "proxy_pass http://backends;",
    );
    let running = Running::boot(&config).await;
    let response = http_get(running.addr, "/").await;
    assert!(
        response.contains("200") && response.contains("srv-port"),
        "SRV port must be dialled: {response}"
    );
    let queries = dns.queries();
    assert!(
        queries
            .iter()
            .any(|(name, qtype)| name == "_http._tcp.backend.test" && *qtype == QTYPE_SRV),
        "service=http must query _http._tcp.backend.test: {queries:?}"
    );
    running.stop().await;
    backend.stop().await;
    dns.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_srv_dotted_service_is_prefixed_to_hostname() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = Backend::serve(listener, "dotted").await;
    let dns = SrvFakeDns::start(30).await;
    dns.set_srv(
        "server1.backend.example.test",
        vec![srv_answer(1, 1, backend.addr.port(), "one.backend.test")],
    );
    dns.set_a("one.backend.test", &["127.0.0.1"]);
    let config = conf(
        &format!(
            "upstream backends {{ resolver 127.0.0.1:{} ipv6=off; server example.test service=server1.backend resolve; }}",
            dns.addr.port()
        ),
        "proxy_pass http://backends;",
    );
    let running = Running::boot(&config).await;
    let response = http_get(running.addr, "/").await;
    assert!(response.contains("200") && response.contains("dotted"), "{response}");
    let queries = dns.queries();
    assert!(
        queries.iter().any(|(name, qtype)| {
            name == "server1.backend.example.test" && *qtype == QTYPE_SRV
        }),
        "dotted service must be queried as service.host: {queries:?}"
    );
    running.stop().await;
    backend.stop().await;
    dns.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_srv_min_priority_is_primary_and_worse_is_backup() {
    let primary_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backup_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backup = Backend::serve(backup_listener, "backup").await;
    let primary_port = primary_listener.local_addr().unwrap().port();
    drop(primary_listener);
    let dns = SrvFakeDns::start(30).await;
    dns.set_srv(
        "_http._tcp.prio.test",
        vec![
            srv_answer(1, 1, primary_port, "pri.prio.test"),
            srv_answer(10, 1, backup.addr.port(), "bak.prio.test"),
        ],
    );
    dns.set_a("pri.prio.test", &["127.0.0.1"]);
    dns.set_a("bak.prio.test", &["127.0.0.1"]);
    let config = conf(
        &format!(
            "upstream backends {{ resolver 127.0.0.1:{} ipv6=off; server prio.test service=http resolve; }}",
            dns.addr.port()
        ),
        "proxy_pass http://backends;",
    );
    let (running, proxy, _metrics) = Running::boot_watched(&config).await;
    let response = http_get(running.addr, "/").await;
    assert!(
        response.contains("200") && response.contains("backup"),
        "failed primary SRV address must fall through to backup priority: {response}"
    );
    match &proxy.target {
        Target::Group(group) => {
            let live = group.live_addrs();
            assert_eq!(live.len(), 2, "{live:?}");
            assert_eq!(live[0].port(), primary_port);
            assert_eq!(live[1], backup.addr);
        }
        other => panic!("expected upstream group, got {other:?}"),
    }
    running.stop().await;
    backup.stop().await;
    dns.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_srv_configured_backup_ignores_worse_priority() {
    let kept_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ignored_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let kept = Backend::serve(kept_listener, "kept").await;
    let ignored = Backend::serve(ignored_listener, "ignored").await;
    let dns = SrvFakeDns::start(30).await;
    dns.set_srv(
        "_http._tcp.onlybest.test",
        vec![
            srv_answer(1, 1, kept.addr.port(), "best.onlybest.test"),
            srv_answer(20, 1, ignored.addr.port(), "worse.onlybest.test"),
        ],
    );
    dns.set_a("best.onlybest.test", &["127.0.0.1"]);
    dns.set_a("worse.onlybest.test", &["127.0.0.1"]);
    let config = conf(
        &format!(
            "upstream backends {{ resolver 127.0.0.1:{} ipv6=off; server onlybest.test service=http resolve backup; }}",
            dns.addr.port()
        ),
        "proxy_pass http://backends;",
    );
    let (running, proxy, _metrics) = Running::boot_watched(&config).await;
    let response = http_get(running.addr, "/").await;
    assert!(response.contains("200") && response.contains("kept"), "{response}");
    match &proxy.target {
        Target::Group(group) => {
            assert_eq!(group.live_addrs(), vec![kept.addr]);
        }
        other => panic!("expected upstream group, got {other:?}"),
    }
    running.stop().await;
    kept.stop().await;
    ignored.stop().await;
    dns.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_srv_default_weight_uses_record_weight() {
    let first_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let one = Backend::serve(first_listener, "w1").await;
    let two = Backend::serve(second_listener, "w3").await;
    let dns = SrvFakeDns::start(30).await;
    dns.set_srv(
        "_http._tcp.weight.test",
        vec![
            srv_answer(1, 1, one.addr.port(), "one.weight.test"),
            srv_answer(1, 3, two.addr.port(), "two.weight.test"),
        ],
    );
    dns.set_a("one.weight.test", &["127.0.0.1"]);
    dns.set_a("two.weight.test", &["127.0.0.1"]);
    let config = conf(
        &format!(
            "upstream backends {{ resolver 127.0.0.1:{} ipv6=off; server weight.test service=http resolve; }}",
            dns.addr.port()
        ),
        "proxy_pass http://backends;",
    );
    let running = Running::boot(&config).await;
    let mut one_hits = 0;
    let mut two_hits = 0;
    for _ in 0..8 {
        let response = http_get(running.addr, "/").await;
        assert!(response.contains("200"), "{response}");
        if response.contains("w1") {
            one_hits += 1;
        } else if response.contains("w3") {
            two_hits += 1;
        } else {
            panic!("unexpected body: {response}");
        }
    }
    assert_eq!((one_hits, two_hits), (2, 6), "default weight 1 uses SRV weights");
    running.stop().await;
    one.stop().await;
    two.stop().await;
    dns.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_srv_configured_weight_overrides_record_weight() {
    let first_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let one = Backend::serve(first_listener, "w1").await;
    let two = Backend::serve(second_listener, "w3").await;
    let dns = SrvFakeDns::start(30).await;
    dns.set_srv(
        "_http._tcp.override.test",
        vec![
            srv_answer(1, 1, one.addr.port(), "one.override.test"),
            srv_answer(1, 9, two.addr.port(), "two.override.test"),
        ],
    );
    dns.set_a("one.override.test", &["127.0.0.1"]);
    dns.set_a("two.override.test", &["127.0.0.1"]);
    let config = conf(
        &format!(
            "upstream backends {{ resolver 127.0.0.1:{} ipv6=off; server override.test service=http resolve weight=3; }}",
            dns.addr.port()
        ),
        "proxy_pass http://backends;",
    );
    let running = Running::boot(&config).await;
    let mut one_hits = 0;
    let mut two_hits = 0;
    for _ in 0..8 {
        let response = http_get(running.addr, "/").await;
        assert!(response.contains("200"), "{response}");
        if response.contains("w1") {
            one_hits += 1;
        } else if response.contains("w3") {
            two_hits += 1;
        } else {
            panic!("unexpected body: {response}");
        }
    }
    assert_eq!(
        (one_hits, two_hits),
        (4, 4),
        "configured weight 3 overrides SRV weight"
    );
    running.stop().await;
    one.stop().await;
    two.stop().await;
    dns.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_srv_keeps_last_known_addresses_on_refresh_failure() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = Backend::serve(listener, "kept-srv").await;
    let dns = SrvFakeDns::start(1).await;
    dns.set_srv(
        "_http._tcp.keep.test",
        vec![srv_answer(1, 1, backend.addr.port(), "one.keep.test")],
    );
    dns.set_a("one.keep.test", &["127.0.0.1"]);
    let config = conf(
        &format!(
            "upstream backends {{ resolver 127.0.0.1:{} ipv6=off; resolver_timeout 200ms; server keep.test service=http resolve; }}",
            dns.addr.port()
        ),
        "proxy_pass http://backends;",
    );
    let running = Running::boot(&config).await;
    let response = http_get(running.addr, "/").await;
    assert!(response.contains("200") && response.contains("kept-srv"), "{response}");

    dns.set_nxdomain(true);
    sleep(Duration::from_millis(1300)).await;
    let stale = http_get(running.addr, "/").await;
    assert!(
        stale.contains("200") && stale.contains("kept-srv"),
        "last-known SRV addresses survive a later failed refresh: {stale}"
    );
    running.stop().await;
    backend.stop().await;
    dns.stop().await;
}
