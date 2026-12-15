// PROXY-05: intercept errors, client-abort policy, retry budget/flags,
// upstream rate limiting and forced byte ranges.

fn body_of(response: &str) -> &str {
    response.split("\r\n\r\n").nth(1).unwrap_or("")
}

fn request_with_range(path: &str, range: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nHost: t\r\nRange: {range}\r\nConnection: close\r\n\r\n"
    )
}

// ---------------------------------------------------------------------------
// proxy_intercept_errors
// ---------------------------------------------------------------------------

#[tokio::test]
async fn proxy_intercept_errors_serves_matching_error_page_without_upstream_leak() {
    let dir = tempfile::tempdir().unwrap();
    for (name, content) in [
        ("e401.html", "custom-401-page"),
        ("e404.html", "custom-404-page"),
        ("e500.html", "custom-500-page"),
        ("e502.html", "custom-502-page"),
        ("loc404.html", "custom-loc-404-page"),
    ] {
        std::fs::write(dir.path().join(name), content).unwrap();
    }
    let root = dir.path().display().to_string().replace('\\', "/");
    let mock = Mock::run(|mut socket, hits| async move {
        let Some((head, _)) = read_message(&mut socket).await else {
            return;
        };
        hits.lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(head.clone());
        let response: Vec<u8> = if head.starts_with("GET /s404")
            || head.starts_with("GET /loc")
            || head.starts_with("GET /off")
        {
            b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nX-Leak: leak-404\r\nContent-Length: 17\r\nConnection: close\r\n\r\nupstream-body-404".to_vec()
        } else if head.starts_with("GET /s500") {
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\nX-Leak: leak-500\r\nContent-Length: 17\r\nConnection: close\r\n\r\nupstream-body-500".to_vec()
        } else if head.starts_with("GET /s401") {
            b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"app\"\r\nX-Leak: leak-401\r\nContent-Length: 17\r\nConnection: close\r\n\r\nupstream-body-401".to_vec()
        } else if head.starts_with("GET /s403") {
            b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nX-Leak: leak-403\r\nContent-Length: 17\r\nConnection: close\r\n\r\nupstream-body-403".to_vec()
        } else if head.starts_with("GET /s301") {
            b"HTTP/1.1 301 Moved Permanently\r\nLocation: /moved\r\nX-Leak: leak-301\r\nContent-Length: 17\r\nConnection: close\r\n\r\nupstream-body-301".to_vec()
        } else {
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Leak: leak-200\r\nContent-Length: 17\r\nConnection: close\r\n\r\nupstream-body-200".to_vec()
        };
        let _ = socket.write_all(&response).await;
    })
    .await;
    let running = Running::boot(&format!(
        "events {{ worker_connections 64; }}
         http {{
           absolute_redirect off;
           proxy_connect_timeout 2s; proxy_read_timeout 2s; proxy_send_timeout 2s;
           server {{
             listen 127.0.0.1:0;
             root {root};
             error_page 401 /e401.html;
             error_page 404 /e404.html;
             error_page 500 /e500.html;
             error_page 502 /e502.html;
             error_page 403 /does-not-exist.html;
             location / {{ proxy_pass http://{mock}; proxy_intercept_errors on; }}
             location /off {{ proxy_pass http://{mock}; }}
             location /loc {{
               root {root}; error_page 404 /loc404.html;
               proxy_pass http://{mock}; proxy_intercept_errors on;
             }}
             location /dead {{
               proxy_pass http://127.0.0.1:0; proxy_intercept_errors on;
             }}
           }}
         }}",
        mock = mock.addr
    ))
    .await;

    for (path, status, body) in [
        ("/s404", 404, "custom-404-page"),
        ("/s500", 500, "custom-500-page"),
        ("/s502", 502, ""),
    ] {
        if status == 502 {
            // /s502 is answered by the mock with the default 200 branch;
            // the connect-failure case is checked through /dead below.
            continue;
        }
        let response = ask(running.addr, &get_close(path)).await;
        assert_eq!(response_status(&response), status, "{path}: {response}");
        assert!(response.contains(body), "{path}: {response}");
        assert!(!response.contains("upstream-body"), "{path}: {response}");
        let lower = response.to_ascii_lowercase();
        assert!(!lower.contains("x-leak"), "{path}: {response}");
    }

    let ok = ask(running.addr, &get_close("/s200")).await;
    assert_eq!(response_status(&ok), 200, "{ok}");
    assert!(ok.contains("upstream-body-200"), "{ok}");
    assert!(ok.to_ascii_lowercase().contains("x-leak: leak-200"), "{ok}");

    let redirect = ask(running.addr, &get_close("/s301")).await;
    assert_eq!(response_status(&redirect), 301, "{redirect}");
    assert!(redirect.contains("upstream-body-301"), "{redirect}");
    assert!(redirect.to_ascii_lowercase().contains("location: /moved"), "{redirect}");
    assert!(!redirect.contains("custom-"), "{redirect}");

    let unauthorized = ask(running.addr, &get_close("/s401")).await;
    assert_eq!(response_status(&unauthorized), 401, "{unauthorized}");
    assert!(unauthorized.contains("custom-401-page"), "{unauthorized}");
    assert!(!unauthorized.contains("upstream-body-401"), "{unauthorized}");
    assert!(!unauthorized.to_ascii_lowercase().contains("x-leak"), "{unauthorized}");
    assert!(
        unauthorized
            .to_ascii_lowercase()
            .contains("www-authenticate: basic realm=\"app\""),
        "{unauthorized}"
    );

    // Matching error_page whose file is absent falls back to the standard
    // status response, never the upstream body/headers.
    let forbidden = ask(running.addr, &get_close("/s403")).await;
    assert_eq!(response_status(&forbidden), 403, "{forbidden}");
    assert!(!forbidden.contains("upstream-body-403"), "{forbidden}");
    assert!(!forbidden.to_ascii_lowercase().contains("x-leak"), "{forbidden}");

    // location-level error_page replaces the inherited map.
    let loc = ask(running.addr, &get_close("/loc")).await;
    assert_eq!(response_status(&loc), 404, "{loc}");
    assert!(loc.contains("custom-loc-404-page"), "{loc}");
    assert!(!loc.contains("custom-404-page"), "{loc}");

    // Interception is off for /off even though server-level error_page exists.
    let off = ask(running.addr, &get_close("/off")).await;
    assert_eq!(response_status(&off), 404, "{off}");
    assert!(off.contains("upstream-body-404"), "{off}");
    assert!(off.to_ascii_lowercase().contains("x-leak: leak-404"), "{off}");
    assert!(!off.contains("custom-404-page"), "{off}");

    // A connect failure (502 from the proxy layer itself) is intercepted too.
    let dead = ask(running.addr, &get_close("/dead")).await;
    assert_eq!(response_status(&dead), 502, "{dead}");
    assert!(dead.contains("custom-502-page"), "{dead}");

    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_intercept_errors_off_or_unmatched_passes_original() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("e404.html"), "custom-404-page").unwrap();
    std::fs::write(dir.path().join("e500.html"), "custom-500-page").unwrap();
    let root = dir.path().display().to_string().replace('\\', "/");
    let mock = Mock::run(|mut socket, hits| async move {
        let Some((head, _)) = read_message(&mut socket).await else {
            return;
        };
        hits.lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(head);
        let _ = socket
            .write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nX-Leak: leak-404\r\nContent-Length: 17\r\nConnection: close\r\n\r\nupstream-body-404",
            )
            .await;
    })
    .await;

    let running = Running::boot(&format!(
        "events {{ worker_connections 64; }}
         http {{
           server {{
             listen 127.0.0.1:0; root {root};
             error_page 404 /e404.html;
             location / {{ proxy_pass http://{mock}; }}
           }}
         }}",
        mock = mock.addr
    ))
    .await;
    let response = ask(running.addr, &get_close("/x")).await;
    assert_eq!(response_status(&response), 404, "{response}");
    assert!(response.contains("upstream-body-404"), "{response}");
    assert!(!response.contains("custom-404-page"), "{response}");
    running.stop().await;

    let running = Running::boot(&format!(
        "events {{ worker_connections 64; }}
         http {{
           server {{
             listen 127.0.0.1:0; root {root};
             error_page 500 /e500.html;
             location / {{ proxy_pass http://{mock}; proxy_intercept_errors on; }}
           }}
         }}",
        mock = mock.addr
    ))
    .await;
    let response = ask(running.addr, &get_close("/x")).await;
    assert_eq!(response_status(&response), 404, "{response}");
    assert!(response.contains("upstream-body-404"), "{response}");
    assert!(response.to_ascii_lowercase().contains("x-leak: leak-404"), "{response}");
    assert!(!response.contains("custom-500-page"), "{response}");
    running.stop().await;
    mock.stop().await;
}

// ---------------------------------------------------------------------------
// proxy_ignore_client_abort
// ---------------------------------------------------------------------------

fn abort_stream_mock(
    completed: Arc<AtomicBool>,
    failed: Arc<AtomicU32>,
) -> impl std::future::Future<Output = Mock> {
    Mock::run(move |mut socket, hits| {
        let completed = Arc::clone(&completed);
        let failed = Arc::clone(&failed);
        async move {
            let Some((head, _)) = read_message(&mut socket).await else {
                return;
            };
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            if socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\n\r\n")
                .await
                .is_err()
            {
                failed.fetch_add(1, Ordering::SeqCst);
                return;
            }
            let chunk = vec![b'x'; 8192];
            for _ in 0..128 {
                if socket.write_all(&chunk).await.is_err() {
                    failed.fetch_add(1, Ordering::SeqCst);
                    return;
                }
                sleep(Duration::from_millis(2)).await;
            }
            completed.store(true, Ordering::SeqCst);
        }
    })
}

#[tokio::test]
async fn proxy_ignore_client_abort_continues_vs_default_cancels() {
    // Default off: a client disconnect aborts the fill task and closes the
    // upstream socket before the upstream can finish its body.
    let failed = Arc::new(AtomicU32::new(0));
    let completed = Arc::new(AtomicBool::new(false));
    let mock = abort_stream_mock(Arc::clone(&completed), Arc::clone(&failed)).await;
    let running = Running::boot(&conf("", &format!("proxy_pass http://{};", mock.addr))).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(b"GET /big HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .unwrap();
    let mut tmp = [0u8; 256];
    let n = timeout(Duration::from_secs(3), client.read(&mut tmp))
        .await
        .unwrap()
        .unwrap();
    assert!(n > 0, "response headers did not arrive");
    drop(client);
    for _ in 0..150 {
        if failed.load(Ordering::SeqCst) > 0 {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert!(
        failed.load(Ordering::SeqCst) > 0,
        "default off must close the upstream on client abort"
    );
    assert!(!completed.load(Ordering::SeqCst));
    running.stop().await;
    mock.stop().await;

    // On: the detached body reader consumes the complete upstream response
    // even after the downstream connection is gone.
    let failed = Arc::new(AtomicU32::new(0));
    let completed = Arc::new(AtomicBool::new(false));
    let mock = abort_stream_mock(Arc::clone(&completed), Arc::clone(&failed)).await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_ignore_client_abort on; proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(b"GET /big HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .unwrap();
    let n = timeout(Duration::from_secs(3), client.read(&mut tmp))
        .await
        .unwrap()
        .unwrap();
    assert!(n > 0, "response headers did not arrive");
    drop(client);
    for _ in 0..300 {
        if completed.load(Ordering::SeqCst) {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert!(
        completed.load(Ordering::SeqCst),
        "ignore on must read the upstream body to completion after client abort"
    );
    assert_eq!(
        failed.load(Ordering::SeqCst),
        0,
        "upstream must not observe a write failure with ignore_client_abort on"
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_ignore_client_abort_finishes_cache_store_after_client_cancel() {
    let (dir, cache) = cache_root("abort-cache");
    let failed = Arc::new(AtomicU32::new(0));
    let completed = Arc::new(AtomicBool::new(false));
    let mock = abort_stream_mock(Arc::clone(&completed), Arc::clone(&failed)).await;
    let running = Running::boot(&format!(
        "events {{ worker_connections 64; }}
         http {{
           proxy_cache_path {cache} keys_zone=one:1m inactive=30s;
           proxy_connect_timeout 2s; proxy_read_timeout 2s; proxy_send_timeout 2s;
           server {{
             listen 127.0.0.1:0;
             location / {{
               proxy_cache one; proxy_cache_valid 200 1m;
               proxy_ignore_client_abort on;
               add_header X-Cache-Status $upstream_cache_status always;
               proxy_pass http://{mock};
             }}
           }}
         }}",
        mock = mock.addr
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(b"GET /cached HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .unwrap();
    let mut tmp = [0u8; 256];
    let n = timeout(Duration::from_secs(3), client.read(&mut tmp))
        .await
        .unwrap()
        .unwrap();
    assert!(n > 0, "response headers did not arrive");
    drop(client);
    for _ in 0..300 {
        if completed.load(Ordering::SeqCst) {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert!(completed.load(Ordering::SeqCst));
    // Give the cache commit a moment to finish after the upstream EOF.
    for _ in 0..20 {
        sleep(Duration::from_millis(10)).await;
        let hit = ask(running.addr, &get_close("/cached")).await;
        if response_header_values(&hit, "x-cache-status") == vec!["HIT"] {
            assert_eq!(response_status(&hit), 200, "{hit}");
            assert_eq!(body_of(&hit).len(), 1048576);
            let hits = mock
                .hits
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .len();
            assert_eq!(hits, 1, "cache HIT must not contact upstream again");
            running.stop().await;
            mock.stop().await;
            let _ = dir;
            return;
        }
    }
    panic!("cache entry was not populated after ignored client abort");
}

// ---------------------------------------------------------------------------
// proxy_next_upstream_tries / timeout / flags
// ---------------------------------------------------------------------------

#[tokio::test]
async fn proxy_next_upstream_tries_limits_total_attempts() {
    let live = Mock::serve(OK, false).await;
    let upstream = format!("upstream u {{ server 127.0.0.1:0; server {}; }}", live.addr);
    let running = Running::boot(&conf(
        &upstream,
        "proxy_next_upstream error timeout;\nproxy_next_upstream_tries 1;\nproxy_pass http://u;",
    ))
    .await;
    let response = ask(running.addr, &get_close("/x")).await;
    assert_eq!(response_status(&response), 502, "{response}");
    assert_eq!(
        live.hits
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .len(),
        0,
        "tries 1 must not make a second attempt"
    );
    running.stop().await;

    let running = Running::boot(&conf(
        &upstream,
        "proxy_next_upstream error timeout;\nproxy_next_upstream_tries 2;\nproxy_pass http://u;",
    ))
    .await;
    let response = ask(running.addr, &get_close("/x")).await;
    assert_eq!(response_status(&response), 200, "{response}");
    assert!(response.contains("ok"), "{response}");
    assert_eq!(
        live.hits
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .len(),
        1
    );
    running.stop().await;
    live.stop().await;

    // tries=2 includes the first attempt: with three failing peers only two
    // are contacted.
    let a = Mock::reset().await;
    let b = Mock::reset().await;
    let c = Mock::reset().await;
    let upstream = format!(
        "upstream u {{ server {}; server {}; server {}; }}",
        a.addr, b.addr, c.addr
    );
    let running = Running::boot(&conf(
        &upstream,
        "proxy_next_upstream error timeout;\nproxy_next_upstream_tries 2;\nproxy_pass http://u;",
    ))
    .await;
    let response = ask(running.addr, &get_close("/x")).await;
    assert_eq!(response_status(&response), 502, "{response}");
    let total = a.accepts.load(Ordering::SeqCst)
        + b.accepts.load(Ordering::SeqCst)
        + c.accepts.load(Ordering::SeqCst);
    assert_eq!(total, 2, "tries 2 is a total-attempt cap including the first");
    running.stop().await;
    a.stop().await;
    b.stop().await;
    c.stop().await;
}

#[tokio::test]
async fn proxy_next_upstream_timeout_is_measured_from_first_attempt_and_does_not_interrupt_it() {
    let bad = Mock::run(|mut socket, hits| async move {
        let Some((head, _)) = read_message(&mut socket).await else {
            return;
        };
        hits.lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(head);
        sleep(Duration::from_millis(120)).await;
        // Close without a response: this is an upstream error after ~120ms.
    })
    .await;
    let live = Mock::serve(OK, false).await;
    let upstream = format!("upstream u {{ server {}; server {}; }}", bad.addr, live.addr);

    let running = Running::boot(&conf(
        &upstream,
        "proxy_next_upstream error timeout;\nproxy_next_upstream_timeout 40ms;\nproxy_pass http://u;",
    ))
    .await;
    let response = ask(running.addr, &get_close("/x")).await;
    assert_eq!(response_status(&response), 502, "{response}");
    assert_eq!(
        live.hits
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .len(),
        0,
        "retry window already elapsed from the first attempt"
    );
    running.stop().await;

    let running = Running::boot(&conf(
        &upstream,
        "proxy_next_upstream error timeout;\nproxy_next_upstream_timeout 1500ms;\nproxy_pass http://u;",
    ))
    .await;
    let response = ask(running.addr, &get_close("/x")).await;
    assert_eq!(response_status(&response), 200, "{response}");
    assert!(response.contains("ok"), "{response}");
    assert_eq!(
        live.hits
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .len(),
        1
    );
    running.stop().await;

    // An in-flight attempt is not cut at the 40ms retry-window deadline: the
    // stalled upstream is allowed to reach proxy_read_timeout (1s, the
    // parser's minimum).
    // Hold an accepted socket open after reading the request so the first
    // attempt really waits for response headers until proxy_read_timeout.
    let stalled = Mock::run(|mut socket, _hits| async move {
        let mut tmp = [0u8; 1024];
        let _ = socket.read(&mut tmp).await;
        sleep(Duration::from_secs(30)).await;
    })
    .await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_read_timeout 1s;\nproxy_next_upstream error timeout;\n\
             proxy_next_upstream_timeout 40ms;\nproxy_pass http://{};",
            stalled.addr
        ),
    ))
    .await;
    let started = Instant::now();
    let response = ask(running.addr, &get_close("/x")).await;
    let elapsed = started.elapsed();
    assert_eq!(
        response_status(&response),
        504,
        "{response} after {elapsed:?}, accepts={}",
        stalled.accepts.load(Ordering::SeqCst)
    );
    assert!(
        elapsed >= Duration::from_millis(800),
        "active attempt was interrupted by next_upstream_timeout: {elapsed:?}"
    );
    running.stop().await;
    stalled.stop().await;
    bad.stop().await;
    live.stop().await;
}

#[tokio::test]
async fn proxy_next_upstream_tries_caps_the_stale_pool_retry() {
    // First keepalive connection answers its first request, then closes on
    // the second (reused) request without sending a response. A fresh
    // connection answers normally.
    async fn keepalive_poison() -> Mock {
        Mock::run(|mut socket, hits| async move {
            for n in 0..2 {
                let Some((head, _)) = read_message(&mut socket).await else {
                    break;
                };
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
                if n == 0 {
                    if socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nfirst",
                        )
                        .await
                        .is_err()
                    {
                        break;
                    }
                } else {
                    break;
                }
            }
        })
        .await
    }

    let mock = keepalive_poison().await;
    let upstream = format!("upstream u {{ server {}; keepalive 2; }}", mock.addr);
    let running = Running::boot(&conf(
        &upstream,
        "proxy_http_version 1.1;\nproxy_next_upstream error timeout;\n\
         proxy_next_upstream_tries 1;\nproxy_pass http://u;",
    ))
    .await;
    let first = ask(running.addr, &get_close("/one")).await;
    assert_eq!(response_status(&first), 200, "{first}");
    assert!(first.contains("first"), "{first}");
    let second = ask(running.addr, &get_close("/two")).await;
    assert_eq!(response_status(&second), 502, "{second}");
    assert_eq!(
        mock.accepts.load(Ordering::SeqCst),
        1,
        "tries 1 must not retry the stale pooled connection"
    );
    running.stop().await;
    mock.stop().await;

    let mock = keepalive_poison().await;
    let upstream = format!("upstream u {{ server {}; keepalive 2; }}", mock.addr);
    let running = Running::boot(&conf(
        &upstream,
        "proxy_http_version 1.1;\nproxy_next_upstream error timeout;\n\
         proxy_next_upstream_tries 2;\nproxy_pass http://u;",
    ))
    .await;
    let first = ask(running.addr, &get_close("/one")).await;
    assert_eq!(response_status(&first), 200, "{first}");
    let second = ask(running.addr, &get_close("/two")).await;
    assert_eq!(response_status(&second), 200, "{second}");
    assert_eq!(
        mock.accepts.load(Ordering::SeqCst),
        2,
        "tries 2 allows one fresh-connection retry of the stale pool entry"
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_next_upstream_http_status_and_invalid_header_flags() {
    let status500 = Mock::serve(
        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad",
        false,
    )
    .await;
    let good = Mock::serve(OK, false).await;
    let upstream = format!("upstream u {{ server {}; server {}; }}", status500.addr, good.addr);

    let running = Running::boot(&conf(&upstream, "proxy_pass http://u;")).await;
    let response = ask(running.addr, &get_close("/x")).await;
    assert_eq!(response_status(&response), 500, "{response}");
    assert!(response.contains("bad"), "{response}");
    assert_eq!(
        good.hits.lock().unwrap_or_else(|err| err.into_inner()).len(),
        0,
        "default next_upstream does not retry http_500"
    );
    running.stop().await;

    let running = Running::boot(&conf(
        &upstream,
        "proxy_next_upstream http_500;\nproxy_pass http://u;",
    ))
    .await;
    let response = ask(running.addr, &get_close("/x")).await;
    assert_eq!(response_status(&response), 200, "{response}");
    assert!(response.contains("ok"), "{response}");
    assert_eq!(
        good.hits.lock().unwrap_or_else(|err| err.into_inner()).len(),
        1
    );
    running.stop().await;

    let running = Running::boot(&conf(
        &upstream,
        "proxy_next_upstream http_500;\nproxy_next_upstream_tries 1;\nproxy_pass http://u;",
    ))
    .await;
    let response = ask(running.addr, &get_close("/x")).await;
    assert_eq!(response_status(&response), 500, "{response}");
    assert_eq!(
        good.hits.lock().unwrap_or_else(|err| err.into_inner()).len(),
        1,
        "http_500 retry is also bounded by tries"
    );
    running.stop().await;

    status500.stop().await;
    good.stop().await;

    let bad_status = Mock::serve(
        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad",
        false,
    )
    .await;
    let good = Mock::serve(OK, false).await;
    let upstream = format!(
        "upstream u {{ server {}; server {}; }}",
        bad_status.addr, good.addr
    );
    let running = Running::boot(&conf(
        &upstream,
        "proxy_next_upstream off;\nproxy_pass http://u;",
    ))
    .await;
    let response = ask(running.addr, &get_close("/x")).await;
    assert_eq!(response_status(&response), 500, "{response}");
    assert!(response.contains("bad"), "{response}");
    assert_eq!(
        good.hits.lock().unwrap_or_else(|err| err.into_inner()).len(),
        0,
        "next_upstream off must not retry"
    );
    running.stop().await;
    bad_status.stop().await;
    good.stop().await;

    // invalid_header is a separate flag, default off, and triggers retry only
    // when explicitly listed.
    let malformed = Mock::run(|mut socket, hits| async move {
        let Some((head, _)) = read_message(&mut socket).await else {
            return;
        };
        hits.lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(head);
        let _ = socket.write_all(b"NOT-HTTP\r\n\r\n").await;
    })
    .await;
    let good = Mock::serve(OK, false).await;
    let upstream = format!(
        "upstream u {{ server {}; server {}; }}",
        malformed.addr, good.addr
    );
    let running = Running::boot(&conf(&upstream, "proxy_pass http://u;")).await;
    let response = ask(running.addr, &get_close("/x")).await;
    assert_eq!(response_status(&response), 502, "{response}");
    assert_eq!(
        good.hits.lock().unwrap_or_else(|err| err.into_inner()).len(),
        0,
        "default next_upstream error timeout must not retry invalid_header"
    );
    running.stop().await;

    let running = Running::boot(&conf(
        &upstream,
        "proxy_next_upstream invalid_header;\nproxy_pass http://u;",
    ))
    .await;
    let response = ask(running.addr, &get_close("/x")).await;
    assert_eq!(response_status(&response), 200, "{response}");
    assert!(response.contains("ok"), "{response}");
    assert_eq!(
        good.hits.lock().unwrap_or_else(|err| err.into_inner()).len(),
        1
    );
    running.stop().await;
    malformed.stop().await;
    good.stop().await;
}

// ---------------------------------------------------------------------------
// proxy_limit_rate
// ---------------------------------------------------------------------------

#[tokio::test]
async fn proxy_limit_rate_paces_upstream_body_and_suffixes_are_bytes() {
    const LEN: usize = 20_000;
    let mock = Mock::run(|mut socket, hits| async move {
        let Some((head, _)) = read_message(&mut socket).await else {
            return;
        };
        hits.lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(head);
        let mut response = Vec::with_capacity(LEN + 96);
        response.extend_from_slice(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: close\r\nContent-Length: 20000\r\n\r\n",
        );
        response.extend(std::iter::repeat_n(b'x', LEN));
        let _ = socket.write_all(&response).await;
    })
    .await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_limit_rate 10k;\nproxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let started = Instant::now();
    let response = ask(running.addr, &get_close("/big")).await;
    let elapsed = started.elapsed();
    assert_eq!(response_status(&response), 200, "{response}");
    assert_eq!(body_of(&response).len(), LEN);
    assert_eq!(body_of(&response).as_bytes(), vec![b'x'; LEN].as_slice());
    // 20000 bytes at 10240 B/s is ~1.95s. Keep a wide CI margin while still
    // proving that the body did not arrive at full localhost speed.
    assert!(
        elapsed >= Duration::from_millis(1200),
        "proxy_limit_rate did not pace body: {elapsed:?}"
    );
    assert!(elapsed < Duration::from_secs(8), "rate stalled: {elapsed:?}");
    running.stop().await;
    mock.stop().await;

    // The limit is ineffective when response buffering is off (nginx).
    let mock = Mock::run(|mut socket, hits| async move {
        let Some((head, _)) = read_message(&mut socket).await else {
            return;
        };
        hits.lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(head);
        let mut response = Vec::with_capacity(LEN + 96);
        response.extend_from_slice(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: close\r\nContent-Length: 20000\r\n\r\n",
        );
        response.extend(std::iter::repeat_n(b'y', LEN));
        let _ = socket.write_all(&response).await;
    })
    .await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_buffering off;\nproxy_limit_rate 10k;\nproxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let started = Instant::now();
    let response = ask(running.addr, &get_close("/big")).await;
    let unbuffered = started.elapsed();
    assert_eq!(response_status(&response), 200, "{response}");
    assert_eq!(body_of(&response).len(), LEN);
    assert!(
        unbuffered < Duration::from_millis(900),
        "proxy_limit_rate must not apply when buffering is off: {unbuffered:?}"
    );
    running.stop().await;
    mock.stop().await;
}

// ---------------------------------------------------------------------------
// proxy_force_ranges
// ---------------------------------------------------------------------------

fn range_source_mock() -> impl std::future::Future<Output = Mock> {
    Mock::run(|mut socket, hits| async move {
        let Some((head, _)) = read_message(&mut socket).await else {
            return;
        };
        hits.lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(head.clone());
        let full: Vec<u8> = b"0123456789".repeat(10);
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            full.len()
        )
        .into_bytes();
        if !head.starts_with("HEAD ") {
            response.extend_from_slice(&full);
        }
        let _ = socket.write_all(&response).await;
    })
}

#[tokio::test]
async fn proxy_force_ranges_slices_full_upstream_200_and_handles_416_head() {
    let mock = range_source_mock().await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_force_ranges on;\nproxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let full: String = "0123456789".repeat(10);

    let r = ask(running.addr, &request_with_range("/data", "bytes=10-19")).await;
    assert_eq!(response_status(&r), 206, "{r}");
    assert_eq!(
        response_header_values(&r, "content-range"),
        vec!["bytes 10-19/100"]
    );
    assert_eq!(response_header_values(&r, "content-length"), vec!["10"]);
    assert_eq!(body_of(&r), &full[10..=19]);

    let suffix = ask(running.addr, &request_with_range("/data", "bytes=-5")).await;
    assert_eq!(response_status(&suffix), 206, "{suffix}");
    assert_eq!(
        response_header_values(&suffix, "content-range"),
        vec!["bytes 95-99/100"]
    );
    assert_eq!(body_of(&suffix), &full[95..=99]);

    let open = ask(running.addr, &request_with_range("/data", "bytes=95-")).await;
    assert_eq!(response_status(&open), 206, "{open}");
    assert_eq!(
        response_header_values(&open, "content-range"),
        vec!["bytes 95-99/100"]
    );
    assert_eq!(body_of(&open), &full[95..=99]);

    let miss = ask(running.addr, &request_with_range("/data", "bytes=200-")).await;
    assert_eq!(response_status(&miss), 416, "{miss}");
    assert_eq!(
        response_header_values(&miss, "content-range"),
        vec!["bytes */100"]
    );

    let malformed = ask(running.addr, &request_with_range("/data", "bytes=x-y")).await;
    assert_eq!(response_status(&malformed), 200, "{malformed}");
    assert_eq!(body_of(&malformed), full);

    let multiple = ask(
        running.addr,
        &request_with_range("/data", "bytes=0-1,5-6"),
    )
    .await;
    assert_eq!(response_status(&multiple), 200, "{multiple}");
    assert_eq!(body_of(&multiple), full);

    let head = ask(
        running.addr,
        "HEAD /data HTTP/1.1\r\nHost: t\r\nRange: bytes=0-9\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(response_status(&head), 206, "{head}");
    assert_eq!(
        response_header_values(&head, "content-range"),
        vec!["bytes 0-9/100"]
    );
    assert_eq!(response_header_values(&head, "content-length"), vec!["10"]);
    assert!(body_of(&head).is_empty(), "HEAD must not return a body: {head}");

    let hits = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    let first = hits.first().cloned().unwrap_or_default().to_ascii_lowercase();
    assert!(
        first.contains("range: bytes=10-19"),
        "client Range must be forwarded upstream: {first}"
    );
    running.stop().await;

    // Default off preserves current behaviour: upstream ignored Range and
    // returned 200 with the full body, so the client gets exactly that.
    let running = Running::boot(&conf(
        "",
        &format!("proxy_pass http://{};", mock.addr),
    ))
    .await;
    let plain = ask(running.addr, &request_with_range("/data", "bytes=10-19")).await;
    assert_eq!(response_status(&plain), 200, "{plain}");
    assert!(
        response_header_values(&plain, "content-range").is_empty(),
        "{plain}"
    );
    assert_eq!(response_header_values(&plain, "content-length"), vec!["100"]);
    assert_eq!(body_of(&plain), full);
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_ignore_client_abort_continues_when_client_gone_before_upstream_headers() {
    for ignore in [false, true] {
        let failed = Arc::new(AtomicU32::new(0));
        let completed = Arc::new(AtomicBool::new(false));
        let failed_mock = Arc::clone(&failed);
        let completed_mock = Arc::clone(&completed);
        let mock = Mock::run(move |mut socket, hits| {
            let failed = Arc::clone(&failed_mock);
            let completed = Arc::clone(&completed_mock);
            async move {
                let Some((head, _)) = read_message(&mut socket).await else {
                    return;
                };
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
                sleep(Duration::from_millis(300)).await;
                if socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\n\r\n")
                    .await
                    .is_err()
                {
                    failed.fetch_add(1, Ordering::SeqCst);
                    return;
                }
                let chunk = vec![b'x'; 8192];
                for _ in 0..128 {
                    if socket.write_all(&chunk).await.is_err() {
                        failed.fetch_add(1, Ordering::SeqCst);
                        return;
                    }
                    sleep(Duration::from_millis(2)).await;
                }
                completed.store(true, Ordering::SeqCst);
            }
        })
        .await;
        let location = if ignore {
            format!("proxy_ignore_client_abort on; proxy_pass http://{};", mock.addr)
        } else {
            format!("proxy_pass http://{};", mock.addr)
        };
        let running = Running::boot(&conf("", &location)).await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        client
            .write_all(b"GET /headers HTTP/1.1\r\nHost: t\r\n\r\n")
            .await
            .unwrap();
        sleep(Duration::from_millis(100)).await;
        drop(client);
        for _ in 0..200 {
            if completed.load(Ordering::SeqCst) || failed.load(Ordering::SeqCst) > 0 {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
        let hits = mock
            .hits
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .len();
        assert_eq!(hits, 1, "upstream must have received the request");
        if ignore {
            assert!(
                completed.load(Ordering::SeqCst),
                "ignore on must keep the upstream exchange alive while waiting for headers"
            );
            assert_eq!(
                failed.load(Ordering::SeqCst),
                0,
                "ignore on must not close the upstream when the client is gone"
            );
        } else {
            assert!(
                !completed.load(Ordering::SeqCst),
                "default off must not finish the upstream body after client disconnect"
            );
            assert!(
                failed.load(Ordering::SeqCst) > 0,
                "default off must close the upstream socket"
            );
        }
        running.stop().await;
        mock.stop().await;
    }
}
