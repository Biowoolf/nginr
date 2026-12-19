// P2-03: `*_busy_buffers_size` send timing for FastCGI, SCGI and uWSGI.
// With buffering on, the client starts receiving the body after the busy
// threshold, when the reply completes, or when memory is full and temp files
// are disabled. A body smaller than busy still waits for completion.

fn busy_1k(family: &str) -> String {
    format!(
        "{family}_buffer_size 1k;\n{family}_buffers 2 1k;\n{family}_busy_buffers_size 1k;"
    )
}

async fn gated_fcgi_busy_door(gate: Arc<Notify>, body: Vec<u8>) -> Door {
    accept_loop(move |mut socket: TcpStream| {
        let gate = Arc::clone(&gate);
        let body = body.clone();
        tokio::spawn(async move {
            if read_fcgi_request(&mut socket).await.is_none() {
                return;
            }
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            if socket
                .write_all(&fcgi_record(FCGI_STDOUT, header.as_bytes()).unwrap())
                .await
                .is_err()
            {
                return;
            }
            if socket
                .write_all(&fcgi_record(FCGI_STDOUT, &body).unwrap())
                .await
                .is_err()
            {
                return;
            }
            gate.notified().await;
            let _ = socket
                .write_all(&fcgi_record(FCGI_END, &[0, 0, 0, 0, 0, 0, 0, 0]).unwrap())
                .await;
        });
    })
    .await
}

/// SCGI/uWSGI complete when `Content-Length` bytes have arrived. Send a
/// prefix, stall, then the tail so the reply stays incomplete during the gate.
async fn gated_http_busy_door(
    kind: Kind,
    gate: Arc<Notify>,
    prefix: Vec<u8>,
    tail: Vec<u8>,
) -> Door {
    accept_loop(move |mut socket: TcpStream| {
        let gate = Arc::clone(&gate);
        let prefix = prefix.clone();
        let tail = tail.clone();
        tokio::spawn(async move {
            if read_adapter_request(kind, &mut socket).await.is_none() {
                return;
            }
            let total = prefix.len() + tail.len();
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {total}\r\n\r\n"
            );
            if socket.write_all(header.as_bytes()).await.is_err() {
                return;
            }
            if socket.write_all(&prefix).await.is_err() {
                return;
            }
            gate.notified().await;
            if socket.write_all(&tail).await.is_err() {
                return;
            }
            let _ = socket.shutdown().await;
        });
    })
    .await
}

async fn assert_early_body(addr: SocketAddr, marker: &[u8]) -> (TcpStream, Vec<u8>) {
    let mut socket = TcpStream::connect(addr).await.unwrap();
    socket.write_all(get("/app").as_bytes()).await.unwrap();
    let early = read_some(&mut socket, Duration::from_millis(400)).await;
    let early_text = String::from_utf8_lossy(&early).into_owned();
    assert!(early_text.starts_with("HTTP/1.1 200"), "{early_text}");
    assert!(
        early.windows(marker.len()).any(|part| part == marker),
        "client must receive body bytes before the upstream stall is released: {early_text}"
    );
    (socket, early)
}

fn assert_complete_body(early: &[u8], rest: &[u8], body: &[u8]) {
    let mut all = early.to_vec();
    all.extend_from_slice(rest);
    let text = String::from_utf8_lossy(&all);
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    let head_end = text.find("\r\n\r\n").expect("response head") + 4;
    let received = &all[head_end..];
    if received == body {
        return;
    }
    // Chunked framing keeps the payload bytes even when Content-Length is
    // absent because the full length was not yet committed.
    assert!(
        received.windows(body.len()).any(|part| part == body)
            || all.windows(body.len()).any(|part| part == body),
        "full body must arrive after the stall is released"
    );
}

#[tokio::test]
async fn fastcgi_busy_buffers_size_sends_before_end_request() {
    let gate = Arc::new(Notify::new());
    let body = vec![b'F'; 1500];
    let door = gated_fcgi_busy_door(Arc::clone(&gate), body.clone()).await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "fastcgi_pass {};\n{}\nfastcgi_max_temp_file_size 0;",
            door.addr,
            busy_1k("fastcgi")
        ),
    ))
    .await;
    let (mut socket, early) = assert_early_body(running.addr, b"FFFF").await;
    gate.notify_one();
    let mut rest = Vec::new();
    timeout(Duration::from_secs(5), socket.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    assert_complete_body(&early, &rest, &body);
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn scgi_busy_buffers_size_sends_before_upstream_closes() {
    let gate = Arc::new(Notify::new());
    let body = vec![b'S'; 1500];
    let door = gated_http_busy_door(
        Kind::Scgi,
        Arc::clone(&gate),
        body.clone(),
        vec![b's'; 200],
    )
    .await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "scgi_pass {};\n{}\nscgi_max_temp_file_size 0;",
            door.addr,
            busy_1k("scgi")
        ),
    ))
    .await;
    let (mut socket, early) = assert_early_body(running.addr, b"SSSS").await;
    gate.notify_one();
    let mut rest = Vec::new();
    timeout(Duration::from_secs(5), socket.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    let mut full = body.clone();
    full.extend(vec![b's'; 200]);
    assert_complete_body(&early, &rest, &full);
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn uwsgi_busy_buffers_size_sends_before_upstream_closes() {
    let gate = Arc::new(Notify::new());
    let body = vec![b'U'; 1500];
    let door = gated_http_busy_door(
        Kind::Uwsgi,
        Arc::clone(&gate),
        body.clone(),
        vec![b'u'; 200],
    )
    .await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "uwsgi_pass {};\n{}\nuwsgi_max_temp_file_size 0;",
            door.addr,
            busy_1k("uwsgi")
        ),
    ))
    .await;
    let (mut socket, early) = assert_early_body(running.addr, b"UUUU").await;
    gate.notify_one();
    let mut rest = Vec::new();
    timeout(Duration::from_secs(5), socket.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    let mut full = body.clone();
    full.extend(vec![b'u'; 200]);
    assert_complete_body(&early, &rest, &full);
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_busy_default_still_waits_for_small_stalled_body() {
    let gate = Arc::new(Notify::new());
    let door = gated_fcgi_door(Arc::clone(&gate)).await;
    let running = Running::boot(&conf(
        "",
        &format!("fastcgi_pass {};\nfastcgi_buffering on;", door.addr),
    ))
    .await;
    let mut socket = TcpStream::connect(running.addr).await.unwrap();
    socket.write_all(get("/app").as_bytes()).await.unwrap();
    let early = read_some(&mut socket, Duration::from_millis(300)).await;
    assert!(
        early.is_empty(),
        "a body smaller than default busy must wait for END_REQUEST: {:?}",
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
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn app_buffering_off_still_streams_first_chunk_before_finish() {
    let gate = Arc::new(Notify::new());
    let door = gated_fcgi_door(Arc::clone(&gate)).await;
    let running = Running::boot(&conf(
        "",
        &format!("fastcgi_pass {};\nfastcgi_buffering off;", door.addr),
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
async fn fastcgi_busy_does_not_change_scgi_default_wait() {
    let scgi_gate = Arc::new(Notify::new());
    let fcgi = gated_fcgi_door(Arc::new(Notify::new())).await;
    let scgi = gated_http_busy_door(
        Kind::Scgi,
        Arc::clone(&scgi_gate),
        b"ti".to_vec(),
        b"ny".to_vec(),
    )
    .await;
    let running = Running::boot(&conf_locations(
        "",
        &format!(
            "location /fcgi {{ fastcgi_pass {};\n{} }}\nlocation /scgi {{ scgi_pass {}; }}",
            fcgi.addr,
            busy_1k("fastcgi"),
            scgi.addr
        ),
    ))
    .await;
    let mut socket = TcpStream::connect(running.addr).await.unwrap();
    socket
        .write_all(get("/scgi").as_bytes())
        .await
        .unwrap();
    let early = read_some(&mut socket, Duration::from_millis(300)).await;
    assert!(
        early.is_empty(),
        "FastCGI busy 1k must not make a default SCGI location send a small stalled body: {:?}",
        String::from_utf8_lossy(&early)
    );
    scgi_gate.notify_one();
    let mut rest = Vec::new();
    timeout(Duration::from_secs(5), socket.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    running.stop().await;
    fcgi.stop().await;
    scgi.stop().await;
}

#[tokio::test]
async fn fastcgi_busy_cache_stores_complete_body_after_early_send() {
    let gate = Arc::new(Notify::new());
    let body = vec![b'C'; 1500];
    let door = gated_fcgi_busy_door(Arc::clone(&gate), body.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let cache = cache_path_text(&dir);
    let running = Running::boot(&conf(
        &format!("fastcgi_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "fastcgi_cache one;\nfastcgi_cache_valid 200 10s;\nfastcgi_pass {};\n{}",
            door.addr,
            busy_1k("fastcgi")
        ),
    ))
    .await;
    let (mut socket, early) = assert_early_body(running.addr, b"CCCC").await;
    gate.notify_one();
    let mut rest = Vec::new();
    timeout(Duration::from_secs(5), socket.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    assert_complete_body(&early, &rest, &body);
    assert_eq!(door.accepts.load(Ordering::SeqCst), 1);
    let second = ask(running.addr, &get("/app")).await;
    assert!(second.starts_with("HTTP/1.1 200"), "{second}");
    let head_end = second.find("\r\n\r\n").unwrap() + 4;
    assert_eq!(&second.as_bytes()[head_end..], body.as_slice());
    assert_eq!(
        door.accepts.load(Ordering::SeqCst),
        1,
        "second GET must be a cache HIT without a second accept"
    );
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_busy_use_stale_releases_connection_after_http_500() {
    let door = keepalive_door(|n, _| async move {
        if n == 0 {
            fcgi_stdout(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 8\r\n\r\ncache-ok",
            )
        } else {
            let body = "E".repeat(1500);
            fcgi_stdout(&format!(
                "Status: 500 Internal Server Error\r\nContent-Type: text/plain\r\nContent-Length: 1500\r\n\r\n{body}"
            ))
        }
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let cache = cache_path_text(&dir);
    let running = Running::boot(&conf(
        &format!(
            "fastcgi_cache_path {cache} keys_zone=one:1m;\nupstream u {{ server {}; keepalive 2; }}",
            door.addr
        ),
        &format!(
            "fastcgi_cache one;\nfastcgi_cache_valid 200 1s;\nfastcgi_cache_use_stale http_500;\nfastcgi_keep_conn on;\nfastcgi_pass u;\n{}",
            busy_1k("fastcgi")
        ),
    ))
    .await;
    let first = ask(running.addr, &get("/app")).await;
    assert!(first.contains("cache-ok"), "{first}");
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let second = ask(running.addr, &get("/app")).await;
    assert!(second.starts_with("HTTP/1.1 200"), "{second}");
    assert!(second.contains("cache-ok"), "{second}");
    tokio::time::sleep(Duration::from_millis(200)).await;
    let third = ask(running.addr, &get("/app")).await;
    assert!(third.starts_with("HTTP/1.1 200"), "{third}");
    assert!(third.contains("cache-ok"), "{third}");
    assert_eq!(
        door.accepts.load(Ordering::SeqCst),
        1,
        "busy reader must finish and return the keepalive connection after stale http_500"
    );
    running.stop().await;
    door.stop().await;
}
