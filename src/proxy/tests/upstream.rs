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
            "есть в nginx, у нас пока нет",
        ),
        (
            "upstream u { server 127.0.0.1:1; hash $uri; ip_hash; }",
            "один способ",
        ),
        (
            "upstream u { server 127.0.0.1:1; sticky learn name=x; }",
            "есть в nginx, у нас пока нет",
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

#[test]
fn sticky_route_accepts_listed_variables() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    for variable in [
        "$arg_backend",
        "$cookie_node",
        "$uri",
        "$request_uri",
        "$remote_addr",
    ] {
        let text = format!(
            "events {{ worker_connections 8; }} http {{ upstream u {{ server 127.0.0.1:1 route=a; sticky route {variable}; }} server {{ listen 127.0.0.1:9; location / {{ proxy_pass http://u; }} }} }}\n"
        );
        std::fs::write(&path, &text).unwrap();
        crate::config::load(&path).unwrap();
    }
    for directive in ["sticky route $host", "sticky route $route"] {
        let text = format!(
            "events {{ worker_connections 8; }} http {{ upstream u {{ server 127.0.0.1:1 route=a; {directive}; }} server {{ listen 127.0.0.1:9; location / {{ proxy_pass http://u; }} }} }}\n"
        );
        std::fs::write(&path, text).unwrap();
        let err = crate::config::load(&path).unwrap_err();
        assert!(
            err.to_string().contains("есть в nginx, у нас пока нет"),
            "{directive} -> {err}"
        );
    }
    for directive in [
        "sticky route",
        "sticky route $arg_",
        "sticky route $cookie_",
        "sticky route $arg_backend expires=1h",
    ] {
        let text = format!(
            "events {{ worker_connections 8; }} http {{ upstream u {{ server 127.0.0.1:1 route=a; {directive}; }} server {{ listen 127.0.0.1:9; location / {{ proxy_pass http://u; }} }} }}\n"
        );
        std::fs::write(&path, text).unwrap();
        let err = crate::config::load(&path).unwrap_err();
        assert!(
            err.to_string().contains("sticky route"),
            "{directive} -> {err}"
        );
    }
}

#[tokio::test]
async fn sticky_route_arg_selects_the_named_peer() {
    let left = Mock::serve(OK, false).await;
    let right = Mock::serve(OK, false).await;
    let block = format!(
        "upstream u {{\nserver {} route=a;\nserver {} route=b;\nsticky route $arg_backend;\n}}",
        left.addr, right.addr
    );
    let running = Running::boot(&conf(&block, "proxy_pass http://u;")).await;
    let to_b = ask(
        running.addr,
        "GET /?backend=b HTTP/1.1\r\nHost: t\r\n\r\n",
    )
    .await;
    let lower = to_b.to_ascii_lowercase();
    assert!(lower.contains("200"), "{to_b}");
    assert!(!lower.contains("set-cookie:"), "{to_b}");
    assert_eq!(right.accepts.load(Ordering::SeqCst), 1);
    assert_eq!(left.accepts.load(Ordering::SeqCst), 0);
    let to_a = ask(
        running.addr,
        "GET /?backend=a HTTP/1.1\r\nHost: t\r\n\r\n",
    )
    .await;
    assert!(to_a.contains("200"), "{to_a}");
    assert_eq!(left.accepts.load(Ordering::SeqCst), 1);
    running.stop().await;
    left.stop().await;
    right.stop().await;
}

#[tokio::test]
async fn sticky_route_cookie_selects_the_named_peer() {
    let left = Mock::serve(OK, false).await;
    let right = Mock::serve(OK, false).await;
    let block = format!(
        "upstream u {{\nserver {} route=a;\nserver {} route=b;\nsticky route $cookie_backend;\n}}",
        left.addr, right.addr
    );
    let running = Running::boot(&conf(&block, "proxy_pass http://u;")).await;
    let to_b = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nCookie: backend=b\r\n\r\n",
    )
    .await;
    let lower = to_b.to_ascii_lowercase();
    assert!(lower.contains("200"), "{to_b}");
    assert!(!lower.contains("set-cookie:"), "{to_b}");
    assert_eq!(right.accepts.load(Ordering::SeqCst), 1);
    assert_eq!(left.accepts.load(Ordering::SeqCst), 0);
    running.stop().await;
    left.stop().await;
    right.stop().await;
}

#[tokio::test]
async fn sticky_route_missing_value_still_proxies() {
    let left = Mock::serve(OK, false).await;
    let right = Mock::serve(OK, false).await;
    let block = format!(
        "upstream u {{\nserver {} route=a;\nserver {} route=b;\nsticky route $arg_backend;\n}}",
        left.addr, right.addr
    );
    let running = Running::boot(&conf(&block, "proxy_pass http://u;")).await;
    let response = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
    let lower = response.to_ascii_lowercase();
    assert!(lower.contains("200"), "{response}");
    assert!(!lower.contains("set-cookie:"), "{response}");
    running.stop().await;
    left.stop().await;
    right.stop().await;
}

#[tokio::test]
async fn http_keepalive_requests_closes_after_the_limit() {
    let mock = Mock::serve(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", true).await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; keepalive 4; keepalive_requests 2; }}",
            mock.addr
        ),
        "proxy_http_version 1.1;\nproxy_pass http://u;",
    ))
    .await;
    for _ in 0..3 {
        let response = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
        assert!(response.contains("200"), "{response}");
        assert!(response.contains("ok"), "{response}");
    }
    assert_eq!(mock.accepts.load(Ordering::SeqCst), 2);
    let fourth = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
    assert!(fourth.contains("200"), "{fourth}");
    assert_eq!(
        mock.accepts.load(Ordering::SeqCst),
        2,
        "second connection still has requests left"
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn http_keepalive_time_limits_connection_lifetime() {
    let mock = Mock::serve(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", true).await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; keepalive 4; keepalive_time 150ms; keepalive_timeout 30s; }}",
            mock.addr
        ),
        "proxy_http_version 1.1;\nproxy_pass http://u;",
    ))
    .await;
    for _ in 0..2 {
        let response = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
        assert!(response.contains("200"), "{response}");
    }
    assert_eq!(mock.accepts.load(Ordering::SeqCst), 1);
    sleep(Duration::from_millis(350)).await;
    let response = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
    assert!(response.contains("200"), "{response}");
    assert_eq!(
        mock.accepts.load(Ordering::SeqCst),
        2,
        "connection reached keepalive_time and must be replaced"
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn http_keepalive_timeout_expires_the_idle_pool_connection() {
    let mock = Mock::serve(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", true).await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; keepalive 4; keepalive_timeout 150ms; keepalive_time 30s; }}",
            mock.addr
        ),
        "proxy_http_version 1.1;\nproxy_pass http://u;",
    ))
    .await;
    let first = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
    assert!(first.contains("200"), "{first}");
    assert_eq!(mock.accepts.load(Ordering::SeqCst), 1);
    sleep(Duration::from_millis(350)).await;
    let second = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
    assert!(second.contains("200"), "{second}");
    assert_eq!(
        mock.accepts.load(Ordering::SeqCst),
        2,
        "idle connection exceeded keepalive_timeout"
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn http_keepalive_time_zero_closes_after_each_request() {
    let mock = Mock::serve(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", true).await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; keepalive 4; keepalive_time 0; keepalive_timeout 30s; }}",
            mock.addr
        ),
        "proxy_http_version 1.1;\nproxy_pass http://u;",
    ))
    .await;
    for _ in 0..2 {
        let response = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
        assert!(response.contains("200"), "{response}");
    }
    assert_eq!(mock.accepts.load(Ordering::SeqCst), 2);
    running.stop().await;
    mock.stop().await;
}

/// Динамический HTTP mock: читает запрос и, если `healthy`, отвечает 200 с
/// телом `body`; иначе закрывает соединение без ответа (communication error).
async fn switchable_http_mock(
    healthy: Arc<AtomicBool>,
    body: &'static str,
) -> Mock {
    Mock::run(move |mut socket, hits| {
        let healthy = Arc::clone(&healthy);
        async move {
            if let Some((head, _)) = read_message(&mut socket).await {
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
                if healthy.load(Ordering::SeqCst) {
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(reply.as_bytes()).await;
                }
            }
        }
    })
    .await
}

#[tokio::test]
async fn http_passive_health_marks_failure_ejects_and_recovers() {
    let healthy = Arc::new(AtomicBool::new(false));
    let bad = switchable_http_mock(Arc::clone(&healthy), "bad").await;
    let good = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ngood",
        false,
    )
    .await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ least_conn; server {} max_fails=1 fail_timeout=250ms; server {}; }}",
            bad.addr, good.addr
        ),
        "proxy_pass http://u;",
    ))
    .await;
    let first = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
    assert!(first.contains("good"), "{first}");
    assert_eq!(bad.accepts.load(Ordering::SeqCst), 1);
    assert_eq!(good.accepts.load(Ordering::SeqCst), 1);
    let second = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
    assert!(second.contains("good"), "{second}");
    assert_eq!(
        bad.accepts.load(Ordering::SeqCst),
        1,
        "failed peer must be skipped for fail_timeout"
    );
    assert_eq!(good.accepts.load(Ordering::SeqCst), 2);

    healthy.store(true, Ordering::SeqCst);
    sleep(Duration::from_millis(350)).await;
    let third = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
    assert!(third.contains("bad"), "{third}");
    assert_eq!(
        bad.accepts.load(Ordering::SeqCst),
        2,
        "after fail_timeout the peer gets one probe"
    );
    assert_eq!(good.accepts.load(Ordering::SeqCst), 2);
    let fourth = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
    assert!(fourth.contains("bad"), "{fourth}");
    assert_eq!(bad.accepts.load(Ordering::SeqCst), 3);
    running.stop().await;
    bad.stop().await;
    good.stop().await;
}

#[tokio::test]
async fn http_passive_health_needs_max_fails_and_success_resets_them() {
    let healthy = Arc::new(AtomicBool::new(false));
    let bad = switchable_http_mock(Arc::clone(&healthy), "bad").await;
    let good = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ngood",
        false,
    )
    .await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ least_conn; server {} max_fails=2 fail_timeout=1s; server {}; }}",
            bad.addr, good.addr
        ),
        "proxy_pass http://u;",
    ))
    .await;
    // 1-я ошибка: count=1 < max_fails=2, peer ещё доступен.
    let first = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
    assert!(first.contains("good"), "{first}");
    assert_eq!(bad.accepts.load(Ordering::SeqCst), 1);
    // Успех сбрасывает счётчик ошибок.
    healthy.store(true, Ordering::SeqCst);
    let second = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
    assert!(second.contains("bad"), "{second}");
    assert_eq!(bad.accepts.load(Ordering::SeqCst), 2);
    healthy.store(false, Ordering::SeqCst);
    // После сброса снова нужны две ошибки, а не одна.
    let third = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
    assert!(third.contains("good"), "{third}");
    assert_eq!(bad.accepts.load(Ordering::SeqCst), 3);
    let fourth = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
    assert!(fourth.contains("good"), "{fourth}");
    assert_eq!(bad.accepts.load(Ordering::SeqCst), 4);
    let fifth = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
    assert!(fifth.contains("good"), "{fifth}");
    assert_eq!(
        bad.accepts.load(Ordering::SeqCst),
        4,
        "after max_fails=2 failures peer is skipped for fail_timeout"
    );
    running.stop().await;
    bad.stop().await;
    good.stop().await;
}

#[tokio::test]
async fn http_max_fails_zero_disables_ejection() {
    let healthy = Arc::new(AtomicBool::new(false));
    let bad = switchable_http_mock(Arc::clone(&healthy), "bad").await;
    let good = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ngood",
        false,
    )
    .await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ least_conn; server {} max_fails=0; server {}; }}",
            bad.addr, good.addr
        ),
        "proxy_pass http://u;",
    ))
    .await;
    for _ in 0..3 {
        let response = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
        assert!(response.contains("good"), "{response}");
    }
    assert_eq!(
        bad.accepts.load(Ordering::SeqCst),
        3,
        "max_fails=0 must disable failure accounting"
    );
    assert_eq!(good.accepts.load(Ordering::SeqCst), 3);
    running.stop().await;
    bad.stop().await;
    good.stop().await;
}

#[tokio::test]
async fn http_fail_timeout_zero_immediately_allows_another_attempt() {
    let healthy = Arc::new(AtomicBool::new(false));
    let bad = switchable_http_mock(Arc::clone(&healthy), "bad").await;
    let good = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ngood",
        false,
    )
    .await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ least_conn; server {} max_fails=1 fail_timeout=0; server {}; }}",
            bad.addr, good.addr
        ),
        "proxy_pass http://u;",
    ))
    .await;
    for _ in 0..2 {
        let response = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
        assert!(response.contains("good"), "{response}");
    }
    assert_eq!(bad.accepts.load(Ordering::SeqCst), 2);
    running.stop().await;
    bad.stop().await;
    good.stop().await;
}

#[tokio::test]
async fn http_single_server_group_ignores_max_fails() {
    let healthy = Arc::new(AtomicBool::new(false));
    let bad = switchable_http_mock(healthy, "bad").await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {} max_fails=1 fail_timeout=60s; }}",
            bad.addr
        ),
        "proxy_pass http://u;",
    ))
    .await;
    for _ in 0..2 {
        let response = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
        assert!(response.contains("502"), "{response}");
    }
    assert_eq!(
        bad.accepts.load(Ordering::SeqCst),
        2,
        "single-server group is never marked unavailable by max_fails"
    );
    running.stop().await;
    bad.stop().await;
}

#[tokio::test]
async fn http_passive_health_counts_read_timeout() {
    let slow = Mock::stall().await;
    let good = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ngood",
        false,
    )
    .await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ least_conn; server {} max_fails=1 fail_timeout=1500ms; server {}; }}",
            slow.addr, good.addr
        ),
        "proxy_read_timeout 1s;\nproxy_pass http://u;",
    ))
    .await;
    let first = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
    assert!(first.contains("good"), "{first}");
    assert_eq!(slow.accepts.load(Ordering::SeqCst), 1);
    let second = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
    assert!(second.contains("good"), "{second}");
    assert_eq!(
        slow.accepts.load(Ordering::SeqCst),
        1,
        "timed-out peer is skipped for fail_timeout"
    );
    sleep(Duration::from_millis(1700)).await;
    let third = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
    assert!(third.contains("good"), "{third}");
    assert_eq!(
        slow.accepts.load(Ordering::SeqCst),
        2,
        "expired peer is probed again"
    );
    running.stop().await;
    slow.stop().await;
    good.stop().await;
}

#[tokio::test]
async fn http_stale_pooled_connection_retry_is_not_a_peer_failure() {
    let opened = Arc::new(AtomicU32::new(0));
    let counter = Arc::clone(&opened);
    let a = Mock::run(move |mut socket, hits| {
        let index = counter.fetch_add(1, Ordering::SeqCst);
        async move {
            if let Some((head, _)) = read_message(&mut socket).await {
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
                if index == 0 {
                    let _ = socket
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na")
                        .await;
                    // Соединение лежит в пуле. Следующий запрос закрываем без
                    // ответа — это stale pooled retry того же peer'а.
                    let mut probe = [0u8; 1];
                    let _ = socket.read(&mut probe).await;
                } else {
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\na",
                        )
                        .await;
                }
            }
        }
    })
    .await;
    let b = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nb",
        false,
    )
    .await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ least_conn; server {} max_fails=1 fail_timeout=60s; server {}; }}",
            a.addr, b.addr
        ),
        "proxy_http_version 1.1;\nproxy_pass http://u;",
    ))
    .await;
    for _ in 0..3 {
        let response = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
        assert!(response.contains("a"), "{response}");
    }
    assert_eq!(
        a.accepts.load(Ordering::SeqCst),
        3,
        "stale pooled retry must not eject the peer"
    );
    assert_eq!(
        b.accepts.load(Ordering::SeqCst),
        0,
        "healthy peer a must still be selected"
    );
    running.stop().await;
    a.stop().await;
    b.stop().await;
}

#[tokio::test]
async fn upstream_zone_still_proxies() {
    let mock = Mock::serve(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nzone", false).await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ zone backend 64k; server {}; }}",
            mock.addr
        ),
        "proxy_pass http://u;",
    ))
    .await;
    let response = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.contains("200"), "{response}");
    assert!(response.contains("zone"), "{response}");
    running.stop().await;
    mock.stop().await;
}
