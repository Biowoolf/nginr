fn response_status(response: &str) -> u16 {
    response
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0)
}

#[tokio::test]
async fn cache_use_stale_http_statuses_and_off_disable() {
    let status = Arc::new(AtomicU16::new(200));
    let calls = Arc::new(AtomicU32::new(0));
    let mock_status = Arc::clone(&status);
    let mock_calls = Arc::clone(&calls);
    let mock = Mock::run(move |mut socket, hits| {
        let status = Arc::clone(&mock_status);
        let calls = Arc::clone(&mock_calls);
        async move {
            let Some((head, _)) = read_message(&mut socket).await else {
                return;
            };
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            let n = calls.fetch_add(1, Ordering::SeqCst);
            let code = status.load(Ordering::SeqCst);
            let response = if n == 0 {
                "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbase".to_string()
            } else if code == 200 {
                "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnew!".to_string()
            } else {
                format!(
                    "HTTP/1.1 {code} Status\r\nContent-Length: 3\r\nConnection: close\r\n\r\nerr"
                )
            };
            let _ = socket.write_all(response.as_bytes()).await;
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&format!(
        "events {{ worker_connections 64; }}\n\
         http {{\n\
         proxy_cache_path {cache} keys_zone=one:1m inactive=30s;\n\
         proxy_cache_use_stale http_500;\n\
         server {{\n\
         listen 127.0.0.1:0;\n\
         location /match {{\n\
         proxy_cache one; proxy_cache_valid 200 1s; proxy_cache_key $uri;\n\
         proxy_cache_use_stale http_500 http_502 http_503 http_504 http_403 http_404 http_429;\n\
         add_header X-Cache-Status $upstream_cache_status always;\n\
         proxy_pass http://{mock};\n\
         }}\n\
         location /mismatch {{\n\
         proxy_cache one; proxy_cache_valid 200 1s; proxy_cache_key $uri;\n\
         proxy_cache_use_stale http_404;\n\
         add_header X-Cache-Status $upstream_cache_status always;\n\
         proxy_pass http://{mock};\n\
         }}\n\
         location /off {{\n\
         proxy_cache one; proxy_cache_valid 200 1s; proxy_cache_key $uri;\n\
         proxy_cache_use_stale off;\n\
         add_header X-Cache-Status $upstream_cache_status always;\n\
         proxy_pass http://{mock};\n\
         }}\n\
         location /erronly {{\n\
         proxy_cache one; proxy_cache_valid 200 1s; proxy_cache_key $uri;\n\
         proxy_cache_use_stale error;\n\
         add_header X-Cache-Status $upstream_cache_status always;\n\
         proxy_pass http://{mock};\n\
         }}\n\
         }}\n\
         }}\n",
        mock = mock.addr
    ))
    .await;
    let base = ask(running.addr, &get_close("/match")).await;
    assert_eq!(response_status(&base), 200, "{base}");
    assert!(base.ends_with("base"), "{base}");
    let mismatch_warm = ask(running.addr, &get_close("/mismatch")).await;
    assert_eq!(response_status(&mismatch_warm), 200, "{mismatch_warm}");
    let off_warm = ask(running.addr, &get_close("/off")).await;
    assert_eq!(response_status(&off_warm), 200, "{off_warm}");
    let err_warm = ask(running.addr, &get_close("/erronly")).await;
    assert_eq!(response_status(&err_warm), 200, "{err_warm}");
    sleep(Duration::from_millis(1100)).await;

    status.store(500, Ordering::SeqCst);
    let matched = ask(running.addr, &get_close("/match")).await;
    assert_eq!(response_status(&matched), 200, "{matched}");
    assert!(
        matched.ends_with("base"),
        "http_500 должен дать stale: {matched}"
    );
    assert_eq!(
        response_header_values(&matched, "x-cache-status"),
        vec!["STALE"],
        "{matched}"
    );
    let mismatched = ask(running.addr, &get_close("/mismatch")).await;
    assert_eq!(
        response_status(&mismatched),
        500,
        "http_404 не должен матчить 500: {mismatched}"
    );
    assert!(!mismatched.ends_with("new!"), "{mismatched}");
    let off = ask(running.addr, &get_close("/off")).await;
    assert_eq!(
        response_status(&off),
        500,
        "off снял унаследованный http_500: {off}"
    );
    let erronly = ask(running.addr, &get_close("/erronly")).await;
    assert_eq!(
        response_status(&erronly),
        500,
        "error не включает http-статусы: {erronly}"
    );
    assert!(
        !response_header_values(&erronly, "x-cache-status")
            .iter()
            .any(|value| value == "STALE"),
        "error без http_500 не должен отдавать stale: {erronly}"
    );

    status.store(404, Ordering::SeqCst);
    let matched_404 = ask(running.addr, &get_close("/mismatch")).await;
    assert_eq!(response_status(&matched_404), 200, "{matched_404}");
    assert!(matched_404.ends_with("new!"), "{matched_404}");
    assert_eq!(
        response_header_values(&matched_404, "x-cache-status"),
        vec!["STALE"],
        "{matched_404}"
    );
    status.store(418, Ordering::SeqCst);
    let unmatched_418 = ask(running.addr, &get_close("/match")).await;
    assert_eq!(response_status(&unmatched_418), 418, "{unmatched_418}");

    // Все перечисленные http_* статусы. Каждый раз запись остаётся stale
    // (успешный stale не продлевает свежесть), поэтому код можно менять.
    status.store(200, Ordering::SeqCst);
    let _ = ask(running.addr, &get_close("/match?codes=1")).await;
    sleep(Duration::from_millis(1100)).await;
    for code in [502u16, 503, 504, 403, 404, 429, 500] {
        status.store(code, Ordering::SeqCst);
        let response = ask(running.addr, &get_close("/match?codes=1")).await;
        assert_eq!(
            response_status(&response),
            200,
            "http_{code} => stale: {response}"
        );
        assert!(response.ends_with("new!"), "{response}");
        assert_eq!(
            response_header_values(&response, "x-cache-status"),
            vec!["STALE"],
            "{response}"
        );
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        4 + 4 + 2 + 1 + 7,
        "все запросы, включая ошибки/статусы, дошли до апстрима"
    );
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn stage10_stale_error_and_inactive() {
    let (dir, cache) = cache_root("cache");
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nstal",
        false,
    )
    .await;
    let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 1s;\nproxy_read_timeout 1s;\nproxy_send_timeout 1s;\nproxy_cache_path {cache} keys_zone=one:1m inactive=30s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_cache_valid 200 1s;\nproxy_cache_use_stale error;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
    let first = ask(running.addr, &get_close("/old")).await;
    assert!(first.contains("stal"), "{first}");
    sleep(Duration::from_millis(1100)).await;
    let hits = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .len();
    assert_eq!(hits, 1);
    let closed = mock.addr;
    running.stop().await;
    mock.stop().await;
    let reset = TcpListener::bind(closed).await.unwrap();
    let reset_task = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = reset.accept().await else {
                break;
            };
            drop(socket);
        }
    });
    let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 1s;\nproxy_read_timeout 1s;\nproxy_send_timeout 1s;\nproxy_cache_path {cache} keys_zone=one:1m inactive=30s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_cache_valid 200 1s;\nproxy_cache_use_stale error;\nproxy_pass http://{closed};\n}}\n}}\n}}\n"
        ))
        .await;
    let second = ask(running.addr, &get_close("/old")).await;
    assert!(second.contains("stal"), "{second}");
    running.stop().await;
    reset_task.abort();

    let calls = Arc::new(AtomicU32::new(0));
    let seen = Arc::clone(&calls);
    let slow = Mock::run(move |mut socket, hits| {
        let seen = Arc::clone(&seen);
        async move {
            if let Some((head, _)) = read_message(&mut socket).await {
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
            }
            if seen.fetch_add(1, Ordering::SeqCst) > 0 {
                sleep(Duration::from_secs(5)).await;
            }
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nlate")
                .await;
        }
    })
    .await;
    let (_slow_dir, slow_cache) = cache_root("slow");
    let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 1s;\nproxy_read_timeout 1s;\nproxy_send_timeout 1s;\nproxy_cache_path {slow_cache} keys_zone=one:1m inactive=30s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_cache_valid 200 1s;\nproxy_cache_use_stale timeout;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            slow.addr
        ))
        .await;
    let warmed = ask(running.addr, &get_close("/old")).await;
    assert!(warmed.contains("late"), "{warmed}");
    sleep(Duration::from_millis(1100)).await;
    let started = std::time::Instant::now();
    let stale = ask(running.addr, &get_close("/old")).await;
    assert!(stale.contains("late"), "{stale}");
    assert!(started.elapsed() < Duration::from_millis(2500));
    running.stop().await;
    slow.stop().await;

    let (_dir2, cache2) = cache_root("cache");
    let again = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ngone",
        false,
    )
    .await;
    let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 1s;\nproxy_read_timeout 1s;\nproxy_send_timeout 1s;\nproxy_cache_path {cache2} keys_zone=one:1m inactive=1s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            again.addr
        ))
        .await;
    let _ = ask(running.addr, &get_close("/fresh")).await;
    sleep(Duration::from_millis(1100)).await;
    let _ = ask(running.addr, &get_close("/fresh")).await;
    let hits = again
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .len();
    assert_eq!(hits, 2, "inactive не удалил запись");
    running.stop().await;
    again.stop().await;
    let _ = dir;
}
