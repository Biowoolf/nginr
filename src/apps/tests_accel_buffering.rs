// P2-03: `X-Accel-Buffering` switches FastCGI/SCGI/uWSGI response buffering
// after the complete upstream header is accepted.

async fn gated_fcgi_accel_door(gate: Arc<Notify>, extra_header: &'static str) -> Door {
    accept_loop(move |mut socket: TcpStream| {
        let gate = Arc::clone(&gate);
        tokio::spawn(async move {
            if read_fcgi_request(&mut socket).await.is_none() {
                return;
            }
            let page = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n{extra_header}\r\nfirst"
            );
            if socket
                .write_all(&fcgi_record(FCGI_STDOUT, page.as_bytes()).unwrap())
                .await
                .is_err()
            {
                return;
            }
            gate.notified().await;
            let tail = b"second";
            if socket
                .write_all(&fcgi_record(FCGI_STDOUT, tail).unwrap())
                .await
                .is_err()
            {
                return;
            }
            let _ = socket
                .write_all(&fcgi_record(FCGI_END, &[0, 0, 0, 0, 0, 0, 0, 0]).unwrap())
                .await;
        });
    })
    .await
}

async fn gated_http_accel_door(
    kind: Kind,
    gate: Arc<Notify>,
    extra_header: &'static str,
) -> Door {
    accept_loop(move |mut socket: TcpStream| {
        let gate = Arc::clone(&gate);
        tokio::spawn(async move {
            if read_adapter_request(kind, &mut socket).await.is_none() {
                return;
            }
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n{extra_header}Content-Length: 11\r\n\r\nfirst"
            );
            if socket.write_all(header.as_bytes()).await.is_err() {
                return;
            }
            gate.notified().await;
            if socket.write_all(b"second").await.is_err() {
                return;
            }
            let _ = socket.shutdown().await;
        });
    })
    .await
}

async fn assert_waits_for_complete(addr: SocketAddr, gate: &Notify) {
    let mut socket = TcpStream::connect(addr).await.unwrap();
    socket.write_all(get("/app").as_bytes()).await.unwrap();
    let early = read_some(&mut socket, Duration::from_millis(300)).await;
    assert!(
        early.is_empty(),
        "buffered reply must wait for the upstream to finish: {:?}",
        String::from_utf8_lossy(&early)
    );
    gate.notify_one();
    let mut rest = Vec::new();
    timeout(Duration::from_secs(5), socket.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8_lossy(&rest).into_owned();
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    assert!(text.contains("first"), "{text}");
    assert!(text.contains("second"), "{text}");
}

#[tokio::test]
async fn fastcgi_accel_buffering_no_streams_first_chunk_before_finish() {
    let gate = Arc::new(Notify::new());
    let door = gated_fcgi_accel_door(Arc::clone(&gate), "X-Accel-Buffering: no\r\n").await;
    let running = Running::boot(&conf(
        "",
        &format!("fastcgi_pass {};\nfastcgi_buffering on;", door.addr),
    ))
    .await;
    let mut socket = TcpStream::connect(running.addr).await.unwrap();
    socket.write_all(get("/app").as_bytes()).await.unwrap();
    let early = read_some(&mut socket, Duration::from_millis(300)).await;
    let early_text = String::from_utf8_lossy(&early).into_owned();
    assert!(early_text.starts_with("HTTP/1.1 200"), "{early_text}");
    assert!(early_text.contains("first"), "{early_text}");
    assert!(!early_text.contains("second"), "{early_text}");
    gate.notify_one();
    let mut rest = Vec::new();
    timeout(Duration::from_secs(5), socket.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn scgi_uwsgi_accel_buffering_no_streams_first_chunk_before_finish() {
    for (kind, family, pass) in [
        (Kind::Scgi, "scgi", "scgi_pass"),
        (Kind::Uwsgi, "uwsgi", "uwsgi_pass"),
    ] {
        let gate = Arc::new(Notify::new());
        let door =
            gated_http_accel_door(kind, Arc::clone(&gate), "X-Accel-Buffering: no\r\n").await;
        let running = Running::boot(&conf(
            "",
            &format!("{pass} {};\n{family}_buffering on;", door.addr),
        ))
        .await;
        let mut socket = TcpStream::connect(running.addr).await.unwrap();
        socket.write_all(get("/app").as_bytes()).await.unwrap();
        let early = read_some(&mut socket, Duration::from_millis(300)).await;
        let early_text = String::from_utf8_lossy(&early).into_owned();
        assert!(
            early_text.starts_with("HTTP/1.1 200"),
            "{family}: {early_text}"
        );
        assert!(early_text.contains("first"), "{family}: {early_text}");
        assert!(!early_text.contains("second"), "{family}: {early_text}");
        gate.notify_one();
        let mut rest = Vec::new();
        timeout(Duration::from_secs(5), socket.read_to_end(&mut rest))
            .await
            .unwrap()
            .unwrap();
        running.stop().await;
        door.stop().await;
    }
}

#[tokio::test]
async fn fastcgi_accel_buffering_yes_keeps_small_stalled_body_buffered() {
    let gate = Arc::new(Notify::new());
    let door = gated_fcgi_accel_door(Arc::clone(&gate), "X-Accel-Buffering: yes\r\n").await;
    let running = Running::boot(&conf(
        "",
        &format!("fastcgi_pass {};\nfastcgi_buffering off;", door.addr),
    ))
    .await;
    assert_waits_for_complete(running.addr, &gate).await;
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_ignore_headers_x_accel_buffering_keeps_configured_on() {
    let gate = Arc::new(Notify::new());
    let door = gated_fcgi_accel_door(Arc::clone(&gate), "X-Accel-Buffering: no\r\n").await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "fastcgi_pass {};\nfastcgi_buffering on;\nfastcgi_ignore_headers X-Accel-Buffering;",
            door.addr
        ),
    ))
    .await;
    assert_waits_for_complete(running.addr, &gate).await;
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_cache_accel_buffering_no_still_misses_on_second_get() {
    let door = accept_loop(move |mut socket: TcpStream| {
        tokio::spawn(async move {
            if read_fcgi_request(&mut socket).await.is_none() {
                return;
            }
            let page = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Accel-Buffering: no\r\nContent-Length: 8\r\n\r\ncache-ok";
            let _ = socket.write_all(&fcgi_stdout(page)).await;
        });
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let cache = cache_path_text(&dir);
    let running = Running::boot(&conf(
        &format!("fastcgi_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "fastcgi_cache one;\nfastcgi_cache_valid 200 10s;\nfastcgi_buffering on;\nfastcgi_pass {};",
            door.addr
        ),
    ))
    .await;
    let first = ask(running.addr, &get("/app")).await;
    assert!(first.contains("cache-ok"), "{first}");
    let second = ask(running.addr, &get("/app")).await;
    assert!(second.contains("cache-ok"), "{second}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 2);
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_accel_buffering_unknown_value_keeps_buffering_on() {
    let gate = Arc::new(Notify::new());
    let door = gated_fcgi_accel_door(Arc::clone(&gate), "X-Accel-Buffering: maybe\r\n").await;
    let running = Running::boot(&conf(
        "",
        &format!("fastcgi_pass {};\nfastcgi_buffering on;", door.addr),
    ))
    .await;
    assert_waits_for_complete(running.addr, &gate).await;
    running.stop().await;
    door.stop().await;
}
