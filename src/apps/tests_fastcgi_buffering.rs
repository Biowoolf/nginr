// P2-03: `fastcgi_buffering on|off`.
//
// `on` (nginx default) keeps the historical full-buffer path: the client gets
// nothing until FCGI_END_REQUEST. `off` forwards the first FCGI_STDOUT bytes
// as soon as the CGI header block is complete, keeps a bounded channel between
// the upstream reader and the client (backpressure), does not impose the
// buffered MAX_REPLY cap, and returns the connection to the pool only after a
// clean END_REQUEST.

use tokio::sync::Notify;

/// FastCGI door that sends headers + "first", waits for `gate`, then sends
/// "second" and FCGI_END_REQUEST. Lets a test observe whether the proxy
/// replies before the upstream has finished.
async fn gated_fcgi_door(gate: Arc<Notify>) -> Door {
    accept_loop(move |mut socket: TcpStream| {
        let gate = Arc::clone(&gate);
        tokio::spawn(async move {
            if read_fcgi_request(&mut socket).await.is_none() {
                return;
            }
            let page = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nfirst";
            if socket
                .write_all(&fcgi_record(FCGI_STDOUT, page).unwrap())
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

#[tokio::test]
async fn fastcgi_buffering_off_streams_first_chunk_before_upstream_finishes() {
    let gate = Arc::new(Notify::new());
    let door = gated_fcgi_door(Arc::clone(&gate)).await;
    let running = Running::boot(&conf(
        "",
        &format!("fastcgi_pass {};\nfastcgi_buffering off;", door.addr),
    ))
    .await;
    let mut socket = TcpStream::connect(running.addr).await.unwrap();
    socket.write_all(get("/app").as_bytes()).await.unwrap();

    // Upstream is still blocked on the gate: the client must already have
    // received the response head and first body bytes, chunked (the upstream
    // Content-Length was stripped).
    let early = read_some(&mut socket, Duration::from_millis(300)).await;
    let early_text = String::from_utf8_lossy(&early).into_owned();
    assert!(early_text.starts_with("HTTP/1.1 200"), "{early_text}");
    assert!(early_text.contains("first"), "{early_text}");
    assert!(!early_text.contains("second"), "{early_text}");
    assert!(
        early_text
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked"),
        "{early_text}"
    );
    assert!(
        !early_text.to_ascii_lowercase().contains("content-length:"),
        "streamed response must not keep the upstream Content-Length: {early_text}"
    );

    gate.notify_one();
    let mut rest = Vec::new();
    timeout(Duration::from_secs(5), socket.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    let rest_text = String::from_utf8_lossy(&rest).into_owned();
    assert!(rest_text.contains("second"), "{rest_text}");
    assert!(rest_text.ends_with("0\r\n\r\n"), "{rest_text:?}");
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_buffering_on_waits_for_complete_upstream_response() {
    let gate = Arc::new(Notify::new());
    let door = gated_fcgi_door(Arc::clone(&gate)).await;
    let running = Running::boot(&conf(
        "",
        &format!("fastcgi_pass {};\nfastcgi_buffering on;", door.addr),
    ))
    .await;
    let mut socket = TcpStream::connect(running.addr).await.unwrap();
    socket.write_all(get("/app").as_bytes()).await.unwrap();

    // With buffering on the historical behaviour is preserved: no response
    // bytes are released while the upstream has not sent FCGI_END_REQUEST.
    let early = read_some(&mut socket, Duration::from_millis(300)).await;
    assert!(
        early.is_empty(),
        "buffered response must not start before END_REQUEST: {:?}",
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
    assert!(
        text.to_ascii_lowercase().contains("content-length:"),
        "{text}"
    );
    assert!(
        !text
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked"),
        "{text}"
    );
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_buffering_off_streams_large_body_past_buffered_cap() {
    // `on` caps a complete FastCGI stdout at MAX_REPLY (8 MiB); streaming
    // must not accumulate the response and must deliver every byte.
    let size = super::transport::MAX_REPLY + 4096;
    let body: Arc<Vec<u8>> = Arc::new(
        (0..size)
            .map(|index| b'a' + u8::try_from(index % 26).unwrap_or(0))
            .collect(),
    );
    let reply_body = Arc::clone(&body);
    let door = raw_fcgi_door(move || {
        let mut out = fcgi_record(
            FCGI_STDOUT,
            b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n",
        )
        .unwrap();
        for chunk in reply_body.chunks(32_768) {
            out.extend(fcgi_record(FCGI_STDOUT, chunk).unwrap());
        }
        out.extend(fcgi_record(FCGI_END, &[0, 0, 0, 0, 0, 0, 0, 0]).unwrap());
        out
    })
    .await;
    let running = Running::boot(&conf(
        "",
        &format!("fastcgi_pass {};\nfastcgi_buffering off;", door.addr),
    ))
    .await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(
        response.starts_with("HTTP/1.1 200"),
        "{}",
        &response[..response.len().min(200)]
    );
    let head_end = response.find("\r\n\r\n").unwrap() + 4;
    let received = &response.as_bytes()[head_end..];
    assert_eq!(received.len(), body.len());
    assert_eq!(received, body.as_slice());
    running.stop().await;
    door.stop().await;

    // Same large upstream with buffering on still hits the existing cap: the
    // attempt is committed to the first peer and answers 502.
    let reply_body = Arc::clone(&body);
    let door = raw_fcgi_door(move || {
        let mut out = fcgi_record(
            FCGI_STDOUT,
            b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n",
        )
        .unwrap();
        for chunk in reply_body.chunks(32_768) {
            out.extend(fcgi_record(FCGI_STDOUT, chunk).unwrap());
        }
        out.extend(fcgi_record(FCGI_END, &[0, 0, 0, 0, 0, 0, 0, 0]).unwrap());
        out
    })
    .await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "fastcgi_pass {};\nfastcgi_buffering on;\nfastcgi_max_temp_file_size 0;",
            door.addr
        ),
    ))
    .await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(
        response.starts_with("HTTP/1.1 502"),
        "{}",
        &response[..response.len().min(200)]
    );
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_buffering_off_returns_connection_to_pool_after_clean_end() {
    let door = keepalive_door(|_, _| async { fcgi_stdout(FCGI_PAGE) }).await;
    let running = Running::boot(&conf(
        &format!("upstream u {{ server {}; keepalive 4; }}", door.addr),
        "fastcgi_pass u;\nfastcgi_keep_conn on;\nfastcgi_buffering off;",
    ))
    .await;
    for _ in 0..2 {
        let response = ask(running.addr, &get("/app")).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.contains("pool-ok"), "{response}");
        assert!(
            response
                .to_ascii_lowercase()
                .contains("transfer-encoding: chunked"),
            "{response}"
        );
    }
    assert_eq!(door.accepts.load(Ordering::SeqCst), 1, "reuse pooled conn");
    assert_eq!(door.requests.load(Ordering::SeqCst), 2);
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_buffering_off_client_abort_closes_upstream_and_does_not_pool() {
    let gate = Arc::new(Notify::new());
    let closed = Arc::new(AtomicBool::new(false));
    let seen_closed = Arc::clone(&closed);
    let door_gate = Arc::clone(&gate);
    let door = accept_loop(move |mut socket: TcpStream| {
        let gate = Arc::clone(&door_gate);
        let closed = Arc::clone(&seen_closed);
        tokio::spawn(async move {
            if read_fcgi_request(&mut socket).await.is_none() {
                return;
            }
            let page = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nfirst";
            if socket
                .write_all(&fcgi_record(FCGI_STDOUT, page).unwrap())
                .await
                .is_err()
            {
                return;
            }
            // Wait for the gate (normal completion), writing a small chunk
            // every 500ms. Once the client is gone hyper drops the response
            // body, the proxy closes this upstream, and a later write fails.
            loop {
                tokio::select! {
                    _ = gate.notified() => break,
                    _ = tokio::time::sleep(Duration::from_millis(500)) => {
                        if socket
                            .write_all(&fcgi_record(FCGI_STDOUT, b"x").unwrap())
                            .await
                            .is_err()
                        {
                            closed.store(true, Ordering::SeqCst);
                            return;
                        }
                    }
                }
            }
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
    .await;
    let running = Running::boot(&conf(
        &format!("upstream u {{ server {}; keepalive 4; }}", door.addr),
        "fastcgi_pass u;\nfastcgi_keep_conn on;\nfastcgi_buffering off;",
    ))
    .await;

    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client.write_all(get("/app").as_bytes()).await.unwrap();
    let early = read_some(&mut client, Duration::from_millis(300)).await;
    let early_text = String::from_utf8_lossy(&early).into_owned();
    assert!(early_text.contains("first"), "{early_text}");
    drop(client);

    let started = Instant::now();
    while !closed.load(Ordering::SeqCst) {
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "proxy did not close the upstream after client abort"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // The aborted connection must not be pooled: the next request opens a
    // fresh connection (accepts == 2) and completes normally.
    let second = tokio::spawn(async move { ask(running.addr, &get("/app")).await });
    tokio::time::sleep(Duration::from_millis(80)).await;
    gate.notify_one();
    let response = timeout(Duration::from_secs(5), second)
        .await
        .unwrap()
        .unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("first"), "{response}");
    assert!(response.contains("second"), "{response}");
    assert_eq!(
        door.accepts.load(Ordering::SeqCst),
        2,
        "aborted connection must not be returned to the pool"
    );
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_buffering_off_retries_only_before_the_cgi_header_is_accepted() {
    // A malformed header before anything was sent to the client is retryable
    // with `next_upstream invalid_header` exactly as in buffering on mode.
    let bad = raw_fcgi_door(|| fcgi_stdout("BadHeaderNoColon\r\n\r\n")).await;
    let good = ok_fcgi_door("stream-invalid-header-ok").await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; server {}; }}",
            bad.addr, good.addr
        ),
        "fastcgi_pass u;\nfastcgi_buffering off;\nfastcgi_next_upstream invalid_header;",
    ))
    .await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("stream-invalid-header-ok"), "{response}");
    assert_eq!(good.accepts.load(Ordering::SeqCst), 1);
    running.stop().await;
    bad.stop().await;
    good.stop().await;

    // Once the CGI header was accepted the response is committed: a peer
    // closing before END_REQUEST is an error of the already-started stream
    // and must never be retried to the healthy second peer.
    let broken = raw_fcgi_door(|| {
        fcgi_record(
            FCGI_STDOUT,
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nab",
        )
        .unwrap()
    })
    .await;
    let good = ok_fcgi_door("must-not-see").await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; server {}; }}",
            broken.addr, good.addr
        ),
        "fastcgi_pass u;\nfastcgi_buffering off;\nfastcgi_next_upstream invalid_header error timeout non_idempotent;",
    ))
    .await;
    let mut socket = TcpStream::connect(running.addr).await.unwrap();
    socket.write_all(get("/app").as_bytes()).await.unwrap();
    let partial = read_some(&mut socket, Duration::from_millis(400)).await;
    let partial_text = String::from_utf8_lossy(&partial).into_owned();
    assert!(partial_text.starts_with("HTTP/1.1 200"), "{partial_text}");
    assert!(
        partial_text
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked"),
        "the committed response is the streamed (chunked) one: {partial_text}"
    );
    // The upstream aborts right after its only STDOUT record. hyper may tear
    // the chunked connection down before flushing the already-read "ab"
    // fragment, so the client is not guaranteed to observe it; what matters
    // here is that the streaming response was committed and the healthy peer
    // was never tried. (Delivery of ordinary streamed chunks is covered by
    // the first test above.)
    assert!(!partial_text.contains("must-not-see"), "{partial_text}");
    assert_eq!(
        good.accepts.load(Ordering::SeqCst),
        0,
        "accepted CGI headers commit the streaming attempt"
    );
    drop(socket);
    running.stop().await;
    broken.stop().await;
    good.stop().await;
}

#[tokio::test]
async fn fastcgi_buffering_off_drains_head_body_and_reuses_the_pool() {
    // HEAD has no client-visible body, but the streaming reader still drains
    // FCGI_STDOUT until a clean END_REQUEST so the keepalive connection can be
    // returned to the pool for a following GET.
    let door = keepalive_door(|_, _| async { fcgi_stdout(FCGI_PAGE) }).await;
    let running = Running::boot(&conf(
        &format!("upstream u {{ server {}; keepalive 4; }}", door.addr),
        "fastcgi_pass u;\nfastcgi_keep_conn on;\nfastcgi_buffering off;",
    ))
    .await;
    let mut socket = TcpStream::connect(running.addr).await.unwrap();
    let head = "HEAD /app HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
    socket.write_all(head.as_bytes()).await.unwrap();
    let response = read_some(&mut socket, Duration::from_millis(400)).await;
    let text = String::from_utf8_lossy(&response).into_owned();
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    assert!(
        !text.contains("pool-ok"),
        "HEAD must not carry a body: {text}"
    );
    drop(socket);
    // Let the background reader finish draining the already-sent response and
    // return the connection before the next request looks in the pool.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("pool-ok"), "{response}");
    assert_eq!(
        door.accepts.load(Ordering::SeqCst),
        1,
        "HEAD should drain the stream and return the connection to the pool"
    );
    assert_eq!(door.requests.load(Ordering::SeqCst), 2);
    running.stop().await;
    door.stop().await;
}
