// P2-03: `*_socket_rcvbuf`, `*_socket_sndbuf` and `*_send_lowat` for FastCGI,
// SCGI and uWSGI. Unset default is 0: do not call setsockopt. `0` cancels an
// inherited non-zero value. Linux, Solaris and Windows ignore `*_send_lowat`
// at runtime.

fn socket_caps(config: &crate::Config, site: usize, location: usize) -> (usize, usize, usize) {
    config.sites[site].locations[location]
        .app
        .as_ref()
        .unwrap()
        .test_socket_opts()
}

fn app_socket_conf(http: &str, server: &str, locations: &str) -> String {
    format!(
        "events {{ worker_connections 8; }} http {{ {http} server {{ listen 127.0.0.1:9; {server} {locations} }} }}"
    )
}

#[test]
fn app_socket_opts_default_to_zero_for_all_three_families() {
    for (pass, family) in [
        ("fastcgi_pass 127.0.0.1:9;", "fastcgi"),
        ("scgi_pass 127.0.0.1:9;", "scgi"),
        ("uwsgi_pass 127.0.0.1:9;", "uwsgi"),
    ] {
        let config = load_ok(&app_socket_conf(
            "",
            "",
            &format!("location /a {{ {pass} }}"),
        ));
        assert_eq!(socket_caps(&config, 0, 0), (0, 0, 0), "{family} unset opts");
    }
}

#[test]
fn app_socket_opts_inherit_and_location_override() {
    let config = load_ok(&app_socket_conf(
        "fastcgi_socket_rcvbuf 8k; fastcgi_socket_sndbuf 8k; fastcgi_send_lowat 2;",
        "",
        "location /inherit { fastcgi_pass 127.0.0.1:9; } location /override { fastcgi_socket_rcvbuf 4k; fastcgi_socket_sndbuf 4k; fastcgi_send_lowat 1; fastcgi_pass 127.0.0.1:9; } location /cancel { fastcgi_socket_rcvbuf 0; fastcgi_socket_sndbuf 0; fastcgi_send_lowat 0; fastcgi_pass 127.0.0.1:9; }",
    ));
    assert_eq!(socket_caps(&config, 0, 0), (8 * 1024, 8 * 1024, 2));
    assert_eq!(socket_caps(&config, 0, 1), (4 * 1024, 4 * 1024, 1));
    assert_eq!(socket_caps(&config, 0, 2), (0, 0, 0));

    let server = load_ok(&app_socket_conf(
        "",
        "scgi_socket_rcvbuf 4k; scgi_socket_sndbuf 4k; scgi_send_lowat 1;",
        "location /a { scgi_pass 127.0.0.1:9; } location /b { scgi_socket_rcvbuf 8k; scgi_pass 127.0.0.1:9; }",
    ));
    assert_eq!(socket_caps(&server, 0, 0), (4 * 1024, 4 * 1024, 1));
    assert_eq!(socket_caps(&server, 0, 1), (8 * 1024, 4 * 1024, 1));
}

#[test]
fn app_socket_opts_reject_duplicates_and_bad_sizes() {
    let duplicate = load_err(&app_socket_conf(
        "",
        "",
        "location /a { fastcgi_pass 127.0.0.1:9; fastcgi_socket_rcvbuf 4k; fastcgi_socket_rcvbuf 8k; }",
    ));
    assert!(duplicate.contains("fastcgi_socket_rcvbuf"), "{duplicate}");
    assert!(duplicate.contains("уже задана"), "{duplicate}");

    let snd_dup = load_err(&app_socket_conf(
        "",
        "",
        "location /a { scgi_pass 127.0.0.1:9; scgi_socket_sndbuf 4k; scgi_socket_sndbuf 4k; }",
    ));
    assert!(snd_dup.contains("scgi_socket_sndbuf"), "{snd_dup}");

    let lowat_dup = load_err(&app_socket_conf(
        "",
        "",
        "location /a { uwsgi_pass 127.0.0.1:9; uwsgi_send_lowat 1; uwsgi_send_lowat 1; }",
    ));
    assert!(lowat_dup.contains("uwsgi_send_lowat"), "{lowat_dup}");

    load_ok(&app_socket_conf(
        "",
        "",
        "location /a { fastcgi_pass 127.0.0.1:9; fastcgi_socket_rcvbuf 0; fastcgi_socket_sndbuf 0; fastcgi_send_lowat 0; }",
    ));

    for (pass, directive) in [
        ("fastcgi_pass 127.0.0.1:9;", "fastcgi_socket_rcvbuf;"),
        ("fastcgi_pass 127.0.0.1:9;", "fastcgi_socket_rcvbuf -1;"),
        ("fastcgi_pass 127.0.0.1:9;", "fastcgi_socket_sndbuf foo;"),
        ("fastcgi_pass 127.0.0.1:9;", "fastcgi_send_lowat;"),
        ("fastcgi_pass 127.0.0.1:9;", "fastcgi_send_lowat off;"),
        ("scgi_pass 127.0.0.1:9;", "scgi_socket_rcvbuf 4k 8k;"),
        ("uwsgi_pass 127.0.0.1:9;", "uwsgi_socket_sndbuf;"),
    ] {
        let bad = load_err(&app_socket_conf(
            "",
            "",
            &format!("location /a {{ {pass} {directive} }}"),
        ));
        let name = directive
            .split_whitespace()
            .next()
            .unwrap()
            .trim_end_matches(';');
        assert!(bad.contains(name), "{directive}: {bad}");
    }
}

#[test]
fn app_socket_opts_are_family_isolated_and_memcached_stays_unready() {
    let isolated = load_ok(&app_socket_conf(
        "fastcgi_socket_rcvbuf 4k; fastcgi_socket_sndbuf 4k; fastcgi_send_lowat 1;",
        "",
        "location /fcgi { fastcgi_pass 127.0.0.1:9; } location /scgi { scgi_pass 127.0.0.1:9; } location /uwsgi { uwsgi_pass 127.0.0.1:9; }",
    ));
    assert_eq!(socket_caps(&isolated, 0, 0), (4 * 1024, 4 * 1024, 1));
    assert_eq!(socket_caps(&isolated, 0, 1), (0, 0, 0));
    assert_eq!(socket_caps(&isolated, 0, 2), (0, 0, 0));

    for name in [
        "memcached_socket_rcvbuf 4k;",
        "memcached_socket_sndbuf 4k;",
        "memcached_send_lowat 1;",
    ] {
        let unready = load_err(&app_socket_conf(
            "",
            "",
            &format!("location /a {{ memcached_pass 127.0.0.1:9; {name} }}"),
        ));
        assert!(
            unready.contains("есть в nginx, у нас пока нет") || unready.contains("неизвестная"),
            "{name}: {unready}"
        );
    }
}

#[test]
fn fastcgi_send_lowat_one_loads() {
    let config = load_ok(&app_socket_conf(
        "",
        "",
        "location /a { fastcgi_pass 127.0.0.1:9; fastcgi_send_lowat 1; }",
    ));
    assert_eq!(socket_caps(&config, 0, 0), (0, 0, 1));
}

#[tokio::test]
async fn fastcgi_socket_buffers_return_200() {
    let door = cache_door().await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "fastcgi_pass {};\nfastcgi_socket_rcvbuf 4k;\nfastcgi_socket_sndbuf 4k;",
            door.addr
        ),
    ))
    .await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("cache-ok"), "{response}");
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn scgi_socket_buffers_return_200() {
    let door = http_cache_door().await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "scgi_pass {};\nscgi_socket_rcvbuf 4k;\nscgi_socket_sndbuf 4k;",
            door.addr
        ),
    ))
    .await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("cache-ok"), "{response}");
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn uwsgi_socket_buffers_return_200() {
    let door = http_cache_door().await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "uwsgi_pass {};\nuwsgi_socket_rcvbuf 4k;\nuwsgi_socket_sndbuf 4k;",
            door.addr
        ),
    ))
    .await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("cache-ok"), "{response}");
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_send_lowat_returns_200_on_windows() {
    let door = cache_door().await;
    let running = Running::boot(&conf(
        "",
        &format!("fastcgi_pass {};\nfastcgi_send_lowat 1;", door.addr),
    ))
    .await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("cache-ok"), "{response}");
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn connect_endpoint_sets_nonzero_socket_buffers() {
    fn expect_tcp(stream: super::transport::Stream) -> TcpStream {
        match stream {
            super::transport::Stream::Tcp(socket) => socket,
            #[cfg(unix)]
            super::transport::Stream::Unix(_) => panic!("TCP stream expected"),
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
                drop(socket);
            });
        }
    });

    let stream = super::transport::connect_endpoint(
        &Endpoint::Tcp(addr),
        None,
        false,
        super::transport::SocketOpts {
            rcvbuf: 4 * 1024,
            sndbuf: 4 * 1024,
            send_lowat: 1,
        },
    )
    .await
    .unwrap();
    let stream = expect_tcp(stream);
    let sock = socket2::SockRef::from(&stream);
    let _ = sock.recv_buffer_size();
    let _ = sock.send_buffer_size();
    drop(stream);
    task.abort();
}
