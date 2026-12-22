#[tokio::test]
async fn cache_revalidate_304_refreshes_entry_and_200_replaces() {
    let second = Arc::new(AtomicBool::new(false));
    let calls = Arc::new(AtomicU32::new(0));
    let mock_second = Arc::clone(&second);
    let mock_calls = Arc::clone(&calls);
    let mock = Mock::run(move |mut socket, hits| {
        let second = Arc::clone(&mock_second);
        let calls = Arc::clone(&mock_calls);
        async move {
            let Some((head, _)) = read_message(&mut socket).await else {
                return;
            };
            let lower = head.to_ascii_lowercase();
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            calls.fetch_add(1, Ordering::SeqCst);
            let response = if second.load(Ordering::SeqCst) {
                "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nETag: \"v2\"\r\nLast-Modified: Thu, 22 Oct 2015 07:28:00 GMT\r\nConnection: close\r\n\r\npayload-v2"
            } else if lower.contains("if-none-match: \"v1\"") {
                "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nX-Revalidated: yes\r\nConnection: close\r\n\r\n"
            } else if lower.contains("if-none-match: \"v2\"") {
                "HTTP/1.1 304 Not Modified\r\nETag: \"v2\"\r\nX-Revalidated: yes\r\nConnection: close\r\n\r\n"
            } else {
                "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nETag: \"v1\"\r\nLast-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\nConnection: close\r\n\r\npayload-v1"
            };
            let _ = socket.write_all(response.as_bytes()).await;
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let log_path = dir.path().join("revalidate.log");
    let log_text = log_path.display().to_string().replace('\\', "/");
    let running = Running::boot(&format!(
        "events {{ worker_connections 64; }}\n\
         http {{\n\
         proxy_cache_path {cache} keys_zone=one:1m inactive=30s;\n\
         log_format rv '$uri $upstream_cache_status';\n\
         access_log \"{log_text}\" rv;\n\
         server {{\n\
         listen 127.0.0.1:0;\n\
         location /r {{\n\
         proxy_cache one; proxy_cache_valid 200 1s; proxy_cache_key $uri;\n\
         proxy_cache_revalidate on;\n\
         add_header X-Cache-Status $upstream_cache_status always;\n\
         proxy_pass http://{mock};\n\
         }}\n\
         }}\n\
         }}\n",
        mock = mock.addr
    ))
    .await;
    let first = ask(running.addr, &get_close("/r")).await;
    assert_eq!(response_status(&first), 200, "{first}");
    assert!(first.ends_with("payload-v1"), "{first}");
    assert_eq!(
        response_header_values(&first, "x-cache-status"),
        vec!["MISS"],
        "{first}"
    );
    sleep(Duration::from_millis(1100)).await;

    // Просроченная запись: условный запрос должен нести валидаторы кэша, а
    // не условные заголовки клиента.
    let client_conditional = ask(
        running.addr,
        "GET /r HTTP/1.1\r\nHost: t\r\nConnection: close\r\nIf-None-Match: \"client-bogus\"\r\nIf-Modified-Since: Thu, 01 Jan 1970 00:00:00 GMT\r\n\r\n",
    )
    .await;
    assert_eq!(
        response_status(&client_conditional),
        200,
        "{client_conditional}"
    );
    assert!(
        client_conditional.ends_with("payload-v1"),
        "{client_conditional}"
    );
    assert_eq!(
        response_header_values(&client_conditional, "x-cache-status"),
        vec!["REVALIDATED"],
        "{client_conditional}"
    );
    assert_eq!(
        response_header_values(&client_conditional, "x-revalidated"),
        vec!["yes"],
        "заголовок из 304 должен обновить запись: {client_conditional}"
    );
    let seen = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    assert_eq!(seen.len(), 2, "{seen:?}");
    let revalidate_head = seen[1].to_ascii_lowercase();
    assert!(
        revalidate_head.contains("if-none-match: \"v1\""),
        "апстрим должен видеть ETag кэша: {revalidate_head}"
    );
    assert!(
        revalidate_head.contains("if-modified-since: wed, 21 oct 2015 07:28:00 gmt"),
        "апстрим должен видеть Last-Modified кэша: {revalidate_head}"
    );
    assert!(
        !revalidate_head.contains("client-bogus") && !revalidate_head.contains("1970"),
        "клиентские условные заголовки не должны уйти в revalidate: {revalidate_head}"
    );

    // 304 продлил свежесть: следующий запрос — HIT без похода в апстрим.
    let hit = ask(running.addr, &get_close("/r")).await;
    assert_eq!(response_status(&hit), 200, "{hit}");
    assert!(hit.ends_with("payload-v1"), "{hit}");
    assert_eq!(
        response_header_values(&hit, "x-cache-status"),
        vec!["HIT"],
        "{hit}"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "HIT не должен идти в апстрим"
    );

    // 200 на revalidate заменяет запись как обычный новый ответ.
    second.store(true, Ordering::SeqCst);
    sleep(Duration::from_millis(1100)).await;
    let replaced = ask(running.addr, &get_close("/r")).await;
    assert_eq!(response_status(&replaced), 200, "{replaced}");
    assert!(replaced.ends_with("payload-v2"), "{replaced}");
    assert_eq!(
        response_header_values(&replaced, "x-cache-status"),
        vec!["EXPIRED"],
        "{replaced}"
    );
    let seen = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    assert_eq!(seen.len(), 3, "{seen:?}");
    let replace_head = seen[2].to_ascii_lowercase();
    assert!(
        replace_head.contains("if-none-match: \"v1\""),
        "перед заменой апстрим видит старый ETag: {replace_head}"
    );
    let hit_v2 = ask(running.addr, &get_close("/r")).await;
    assert!(hit_v2.ends_with("payload-v2"), "{hit_v2}");
    assert_eq!(
        response_header_values(&hit_v2, "x-cache-status"),
        vec!["HIT"],
        "{hit_v2}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 3);

    // Новая запись revalidate-ится уже по ETag v2.
    second.store(false, Ordering::SeqCst);
    sleep(Duration::from_millis(1100)).await;
    let revalidated_v2 = ask(running.addr, &get_close("/r")).await;
    assert_eq!(response_status(&revalidated_v2), 200, "{revalidated_v2}");
    assert!(revalidated_v2.ends_with("payload-v2"), "{revalidated_v2}");
    assert_eq!(
        response_header_values(&revalidated_v2, "x-cache-status"),
        vec!["REVALIDATED"],
        "{revalidated_v2}"
    );
    let seen = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    let head_v2 = seen[3].to_ascii_lowercase();
    assert!(head_v2.contains("if-none-match: \"v2\""), "{head_v2}");
    assert!(
        head_v2.contains("if-modified-since: thu, 22 oct 2015"),
        "{head_v2}"
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let text = loop {
        let text = std::fs::read_to_string(&log_path).unwrap_or_default();
        if text.lines().count() >= 6 {
            break text;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "нет строк access_log: {text:?}"
        );
        sleep(Duration::from_millis(10)).await;
    };
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        &lines[..6],
        [
            "/r MISS",
            "/r REVALIDATED",
            "/r HIT",
            "/r EXPIRED",
            "/r HIT",
            "/r REVALIDATED"
        ],
        "{lines:?}"
    );
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_background_update_serves_stale_and_single_flight() {
    let calls = Arc::new(AtomicU32::new(0));
    let gate = Arc::new(tokio::sync::Notify::new());
    let mock_calls = Arc::clone(&calls);
    let mock_gate = Arc::clone(&gate);
    let mock = Mock::run(move |mut socket, hits| {
        let calls = Arc::clone(&mock_calls);
        let gate = Arc::clone(&mock_gate);
        async move {
            let Some((head, _)) = read_message(&mut socket).await else {
                return;
            };
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            let n = calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nv1.0",
                    )
                    .await;
            } else {
                gate.notified().await;
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nv2.0",
                    )
                    .await;
            }
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let log_path = dir.path().join("background.log");
    let log_text = log_path.display().to_string().replace('\\', "/");
    let (running, proxy, _config) = Running::boot_watched(&format!(
        "events {{ worker_connections 64; }}\n\
         http {{\n\
         proxy_cache_path {cache} keys_zone=one:1m inactive=30s;\n\
         log_format bg '$uri $upstream_cache_status';\n\
         access_log \"{log_text}\" bg;\n\
         server {{\n\
         listen 127.0.0.1:0;\n\
         location / {{\n\
         proxy_cache one; proxy_cache_valid 200 1s; proxy_cache_key $uri;\n\
         proxy_cache_use_stale updating;\n\
         proxy_cache_background_update on;\n\
         add_header X-Cache-Status $upstream_cache_status always;\n\
         proxy_pass http://{mock};\n\
         }}\n\
         }}\n\
         }}\n",
        mock = mock.addr
    ))
    .await;
    let zone = proxy.cache.clone().expect("cache zone");
    let warm = ask(running.addr, &get_close("/b")).await;
    assert_eq!(response_status(&warm), 200, "{warm}");
    assert!(warm.ends_with("v1.0"), "{warm}");
    sleep(Duration::from_millis(1100)).await;

    let mut tasks = Vec::new();
    for _ in 0..8 {
        let addr = running.addr;
        tasks.push(tokio::spawn(
            async move { ask(addr, &get_close("/b")).await },
        ));
    }
    for task in tasks {
        let response = task.await.unwrap();
        assert_eq!(response_status(&response), 200, "{response}");
        assert!(
            response.ends_with("v1.0"),
            "stale должен отдаться сразу, не дожидаясь фонового refresh: {response}"
        );
        assert_eq!(
            response_header_values(&response, "x-cache-status"),
            vec!["UPDATING"],
            "{response}"
        );
    }
    // Обновление ещё заблокировано gate: в апстрим ушёл ровно один фоновый
    // запрос, несмотря на 8 конкурентных stale-запросов.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while calls.load(Ordering::SeqCst) < 2 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "фоновый запрос не дошёл до апстрима"
        );
        sleep(Duration::from_millis(5)).await;
    }
    sleep(Duration::from_millis(80)).await;
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "на один ключ должна быть ровно одна фоновая задача"
    );
    assert!(zone.is_refreshing("/b"));
    assert_eq!(zone.refreshing_count(), 1);

    gate.notify_one();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let final_hit = loop {
        let response = ask(running.addr, &get_close("/b")).await;
        if response.ends_with("v2.0")
            && response_header_values(&response, "x-cache-status") == vec!["HIT"]
        {
            break response;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "фон не обновил запись: {response}"
        );
        sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(response_status(&final_hit), 200, "{final_hit}");
    assert_eq!(calls.load(Ordering::SeqCst), 2, "{final_hit}");
    assert_eq!(zone.refreshing_count(), 0);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let text = std::fs::read_to_string(&log_path).unwrap_or_default();
        let upper = text.lines().any(|line| line == "/b UPDATING");
        let hit = text.lines().any(|line| line == "/b HIT");
        if upper && hit {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "access_log без UPDATING/HIT: {text:?}"
        );
        sleep(Duration::from_millis(10)).await;
    }
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_background_update_needs_use_stale_updating() {
    let calls = Arc::new(AtomicU32::new(0));
    let mock_calls = Arc::clone(&calls);
    let mock = Mock::run(move |mut socket, hits| {
        let calls = Arc::clone(&mock_calls);
        async move {
            let Some((head, _)) = read_message(&mut socket).await else {
                return;
            };
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
            let body = format!("v{n}.0");
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(response.as_bytes()).await;
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let (running, proxy, _config) = Running::boot_watched(&format!(
        "events {{ worker_connections 64; }}\n\
         http {{\n\
         proxy_cache_path {cache} keys_zone=one:1m inactive=30s;\n\
         server {{\n\
         listen 127.0.0.1:0;\n\
         location /bg {{\n\
         proxy_cache one; proxy_cache_valid 200 1s; proxy_cache_key $uri;\n\
         proxy_cache_background_update on; proxy_cache_use_stale error;\n\
         add_header X-Cache-Status $upstream_cache_status always;\n\
         proxy_pass http://{mock};\n\
         }}\n\
         location /upd {{\n\
         proxy_cache one; proxy_cache_valid 200 1s; proxy_cache_key $uri;\n\
         proxy_cache_use_stale updating;\n\
         add_header X-Cache-Status $upstream_cache_status always;\n\
         proxy_pass http://{mock};\n\
         }}\n\
         }}\n\
         }}\n",
        mock = mock.addr
    ))
    .await;
    let zone = proxy.cache.clone().expect("cache zone");
    let bg_warm = ask(running.addr, &get_close("/bg")).await;
    assert!(bg_warm.ends_with("v1.0"), "{bg_warm}");
    let upd_warm = ask(running.addr, &get_close("/upd")).await;
    assert!(upd_warm.ends_with("v2.0"), "{upd_warm}");
    sleep(Duration::from_millis(1100)).await;

    // background_update без use_stale updating не отдаёт stale.
    let bg = ask(running.addr, &get_close("/bg")).await;
    assert_eq!(response_status(&bg), 200, "{bg}");
    assert!(bg.ends_with("v3.0"), "должен прийти свежий ответ: {bg}");
    assert_ne!(
        response_header_values(&bg, "x-cache-status"),
        vec!["UPDATING"],
        "{bg}"
    );
    // use_stale updating без background_update тоже не делает фон.
    let upd = ask(running.addr, &get_close("/upd")).await;
    assert_eq!(response_status(&upd), 200, "{upd}");
    assert!(upd.ends_with("v4.0"), "должен прийти свежий ответ: {upd}");
    assert_ne!(
        response_header_values(&upd, "x-cache-status"),
        vec!["UPDATING"],
        "{upd}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    assert_eq!(zone.refreshing_count(), 0);
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_background_update_error_keeps_stale_and_retries() {
    let calls = Arc::new(AtomicU32::new(0));
    let fail = Arc::new(AtomicBool::new(false));
    let mock_calls = Arc::clone(&calls);
    let mock_fail = Arc::clone(&fail);
    let mock = Mock::run(move |mut socket, hits| {
        let calls = Arc::clone(&mock_calls);
        let fail = Arc::clone(&mock_fail);
        async move {
            let Some((head, _)) = read_message(&mut socket).await else {
                return;
            };
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            let n = calls.fetch_add(1, Ordering::SeqCst);
            let response: &'static [u8] = if n == 0 {
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nv1.0"
            } else if fail.load(Ordering::SeqCst) {
                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\noops"
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nv2.0"
            };
            let _ = socket.write_all(response).await;
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let (running, proxy, _config) = Running::boot_watched(&format!(
        "events {{ worker_connections 64; }}\n\
         http {{\n\
         proxy_cache_path {cache} keys_zone=one:1m inactive=30s;\n\
         server {{\n\
         listen 127.0.0.1:0;\n\
         location / {{\n\
         proxy_cache one; proxy_cache_valid 200 1s; proxy_cache_key $uri;\n\
         proxy_cache_use_stale updating;\n\
         proxy_cache_background_update on;\n\
         add_header X-Cache-Status $upstream_cache_status always;\n\
         proxy_pass http://{mock};\n\
         }}\n\
         }}\n\
         }}\n",
        mock = mock.addr
    ))
    .await;
    let zone = proxy.cache.clone().expect("cache zone");
    let warm = ask(running.addr, &get_close("/err")).await;
    assert!(warm.ends_with("v1.0"), "{warm}");
    sleep(Duration::from_millis(1100)).await;

    fail.store(true, Ordering::SeqCst);
    let stale = ask(running.addr, &get_close("/err")).await;
    assert!(stale.ends_with("v1.0"), "{stale}");
    assert_eq!(
        response_header_values(&stale, "x-cache-status"),
        vec!["UPDATING"],
        "{stale}"
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if calls.load(Ordering::SeqCst) >= 2 && !zone.is_refreshing("/err") {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "фоновый запрос с ошибкой не завершился"
        );
        sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "ошибка не должна ретраиться фоново"
    );
    sleep(Duration::from_millis(40)).await;
    assert_eq!(
        zone.refreshing_count(),
        0,
        "после ошибки слот обновления освобождён"
    );

    fail.store(false, Ordering::SeqCst);
    let stale_again = ask(running.addr, &get_close("/err")).await;
    assert!(
        stale_again.ends_with("v1.0"),
        "старая запись должна остаться после ошибки: {stale_again}"
    );
    assert_eq!(
        response_header_values(&stale_again, "x-cache-status"),
        vec!["UPDATING"],
        "{stale_again}"
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let final_hit = loop {
        let response = ask(running.addr, &get_close("/err")).await;
        if response.ends_with("v2.0")
            && response_header_values(&response, "x-cache-status") == vec!["HIT"]
        {
            break response;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "повторный фон не обновил запись: {response}"
        );
        sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(response_status(&final_hit), 200, "{final_hit}");
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_background_update_survives_client_abort() {
    let calls = Arc::new(AtomicU32::new(0));
    let gate = Arc::new(tokio::sync::Notify::new());
    let mock_calls = Arc::clone(&calls);
    let mock_gate = Arc::clone(&gate);
    let mock = Mock::run(move |mut socket, hits| {
        let calls = Arc::clone(&mock_calls);
        let gate = Arc::clone(&mock_gate);
        async move {
            let Some((head, _)) = read_message(&mut socket).await else {
                return;
            };
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            let n = calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nv1.0",
                    )
                    .await;
            } else {
                gate.notified().await;
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nv2.0",
                    )
                    .await;
            }
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let (running, proxy, _config) = Running::boot_watched(&format!(
        "events {{ worker_connections 64; }}\n\
         http {{\n\
         proxy_cache_path {cache} keys_zone=one:1m inactive=30s;\n\
         server {{\n\
         listen 127.0.0.1:0;\n\
         location / {{\n\
         proxy_cache one; proxy_cache_valid 200 1s; proxy_cache_key $uri;\n\
         proxy_cache_use_stale updating;\n\
         proxy_cache_background_update on;\n\
         add_header X-Cache-Status $upstream_cache_status always;\n\
         proxy_pass http://{mock};\n\
         }}\n\
         }}\n\
         }}\n",
        mock = mock.addr
    ))
    .await;
    let zone = proxy.cache.clone().expect("cache zone");
    let warm = ask(running.addr, &get_close("/abort")).await;
    assert!(warm.ends_with("v1.0"), "{warm}");
    sleep(Duration::from_millis(1100)).await;

    // Клиент шлёт запрос и уходит, не дочитав даже заголовки.
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(get_close("/abort").as_bytes())
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while calls.load(Ordering::SeqCst) < 2 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "фон не стартовал до обрыва клиента"
        );
        sleep(Duration::from_millis(5)).await;
    }
    drop(client);
    sleep(Duration::from_millis(60)).await;
    assert!(
        zone.is_refreshing("/abort"),
        "обрыв клиента не должен отменять фоновую задачу"
    );

    gate.notify_one();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let final_hit = loop {
        let response = ask(running.addr, &get_close("/abort")).await;
        if response.ends_with("v2.0")
            && response_header_values(&response, "x-cache-status") == vec!["HIT"]
        {
            break response;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "оборванный клиент не должен мешать обновлению: {response}"
        );
        sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(response_status(&final_hit), 200, "{final_hit}");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[test]
fn cache_refresh_slots_are_per_key_and_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let zone = CacheZone::open(
        "t".to_string(),
        1,
        dir.path().to_path_buf(),
        None,
        None,
        Vec::new(),
    );
    let baseline = CacheZone::global_refresh_count();
    let mut guards = Vec::new();
    for index in 0..64 {
        match super::cache::acquire_cache_refresh(&zone, &format!("key-{index}")) {
            Some(guard) => guards.push(guard),
            None => break,
        }
    }
    assert!(
        guards.len() <= super::cache::CACHE_REFRESH_MAX,
        "слотов обновления не больше глобального лимита"
    );
    if baseline == 0 {
        assert_eq!(
            guards.len(),
            super::cache::CACHE_REFRESH_MAX,
            "должен заполниться весь ограниченный пул слотов"
        );
    } else {
        assert!(
            !guards.is_empty(),
            "должен остаться хотя бы один свободный слот"
        );
    }
    assert_eq!(zone.refreshing_count(), guards.len());
    assert!(
        super::cache::acquire_cache_refresh(&zone, "key-0").is_none(),
        "тот же ключ второй раз не обновляется"
    );
    assert_eq!(
        zone.refreshing_count(),
        guards.len(),
        "отказ по дубликату не занимает слот"
    );
    guards.clear();
    assert_eq!(zone.refreshing_count(), 0);
    assert_eq!(
        CacheZone::global_refresh_count(),
        baseline,
        "Drop guard-а возвращает глобальный слот"
    );
    let again = super::cache::acquire_cache_refresh(&zone, "key-0");
    assert!(again.is_some(), "после освобождения слот снова доступен");
}

#[tokio::test]
async fn cache_use_stale_invalid_header_only_matches_malformed_response() {
    let malformed = Arc::new(AtomicBool::new(false));
    let mock_malformed = Arc::clone(&malformed);
    let mock = Mock::run(move |mut socket, hits| {
        let malformed = Arc::clone(&mock_malformed);
        async move {
            let Some((head, _)) = read_message(&mut socket).await else {
                return;
            };
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            if malformed.load(Ordering::SeqCst) {
                let _ = socket.write_all(b"NOT-HTTP\r\n\r\n").await;
            } else {
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nv1.0",
                    )
                    .await;
            }
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&format!(
        "events {{ worker_connections 64; }}\n\
         http {{\n\
         proxy_cache_path {cache} keys_zone=one:1m inactive=30s;\n\
         server {{\n\
         listen 127.0.0.1:0;\n\
         location /inv {{\n\
         proxy_cache one; proxy_cache_valid 200 1s; proxy_cache_key $uri;\n\
         proxy_cache_use_stale invalid_header;\n\
         add_header X-Cache-Status $upstream_cache_status always;\n\
         proxy_pass http://{mock};\n\
         }}\n\
         location /er {{\n\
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
    for path in ["/inv", "/er"] {
        let warm = ask(running.addr, &get_close(path)).await;
        assert!(warm.ends_with("v1.0"), "{warm}");
    }
    sleep(Duration::from_millis(1100)).await;
    malformed.store(true, Ordering::SeqCst);

    let invalid = ask(running.addr, &get_close("/inv")).await;
    assert_eq!(
        response_status(&invalid),
        200,
        "invalid_header должен отдать stale: {invalid}"
    );
    assert!(invalid.ends_with("v1.0"), "{invalid}");
    assert_eq!(
        response_header_values(&invalid, "x-cache-status"),
        vec!["STALE"],
        "{invalid}"
    );
    let error_only = ask(running.addr, &get_close("/er")).await;
    assert_eq!(
        response_status(&error_only),
        502,
        "error не должен матчить malformed response: {error_only}"
    );
    assert!(
        !error_only.ends_with("v1.0"),
        "без matching use_stale stale не отдаётся: {error_only}"
    );
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_revalidate_head_serves_empty_200_and_keeps_cached_body() {
    let calls = Arc::new(AtomicU32::new(0));
    let mock_calls = Arc::clone(&calls);
    let mock = Mock::run(move |mut socket, hits| {
        let calls = Arc::clone(&mock_calls);
        async move {
            let Some((head, _)) = read_message(&mut socket).await else {
                return;
            };
            let lower = head.to_ascii_lowercase();
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            calls.fetch_add(1, Ordering::SeqCst);
            let response = if lower.contains("if-none-match: \"v1\"") {
                "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nX-Revalidated: yes\r\nConnection: close\r\n\r\n"
            } else {
                "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nETag: \"v1\"\r\nLast-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\nConnection: close\r\n\r\npayload-v1"
            };
            let _ = socket.write_all(response.as_bytes()).await;
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_valid 200 1s;\n\
             proxy_cache_key $uri;\n\
             proxy_cache_revalidate on;\n\
             add_header X-Cache-Status $upstream_cache_status always;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let warm = ask(running.addr, &get_close("/h")).await;
    assert!(warm.ends_with("payload-v1"), "{warm}");
    sleep(Duration::from_millis(1100)).await;
    let head = ask(
        running.addr,
        "HEAD /h HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        head.starts_with("HTTP/1.1 200"),
        "HEAD revalidate должен вернуть исходный 200: {head}"
    );
    assert!(
        !head.contains("payload-v1"),
        "ответ на HEAD не должен содержать тела: {head}"
    );
    assert_eq!(
        response_header_values(&head, "x-cache-status"),
        vec!["REVALIDATED"],
        "{head}"
    );
    assert_eq!(
        response_header_values(&head, "content-length"),
        vec!["10"],
        "{head}"
    );
    let seen = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(
        seen[1]
            .to_ascii_lowercase()
            .contains("if-none-match: \"v1\""),
        "HEAD revalidate должен слать ETag кэша: {}",
        seen[1]
    );
    let get = ask(running.addr, &get_close("/h")).await;
    assert!(get.ends_with("payload-v1"), "{get}");
    assert_eq!(
        response_header_values(&get, "x-cache-status"),
        vec!["HIT"],
        "304 на HEAD должен продлить свежесть записи: {get}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_revalidate_304_does_not_merge_or_store_uncacheable_or_ignored_headers() {
    let calls = Arc::new(AtomicU32::new(0));
    let mock_calls = Arc::clone(&calls);
    let mock = Mock::run(move |mut socket, hits| {
        let calls = Arc::clone(&mock_calls);
        async move {
            let Some((head, _)) = read_message(&mut socket).await else {
                return;
            };
            let lower = head.to_ascii_lowercase();
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            calls.fetch_add(1, Ordering::SeqCst);
            let response = if lower.contains("if-none-match: \"v1\"") {
                "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nX-Revalidated: yes\r\nCache-Control: max-age=600\r\nSet-Cookie: leaked=1\r\nVary: *\r\nConnection: close\r\n\r\n"
            } else {
                "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nETag: \"v1\"\r\nLast-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\nConnection: close\r\n\r\npayload-v1"
            };
            let _ = socket.write_all(response.as_bytes()).await;
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_valid 200 1s;\n\
             proxy_cache_key $uri;\n\
             proxy_cache_revalidate on;\n\
             proxy_ignore_headers Cache-Control;\n\
             add_header X-Cache-Status $upstream_cache_status always;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let first = ask(running.addr, &get_close("/h")).await;
    assert!(first.ends_with("payload-v1"), "{first}");
    sleep(Duration::from_millis(1100)).await;
    let revalidated = ask(running.addr, &get_close("/h")).await;
    assert_eq!(response_status(&revalidated), 200, "{revalidated}");
    assert!(revalidated.ends_with("payload-v1"), "{revalidated}");
    assert_eq!(
        response_header_values(&revalidated, "x-cache-status"),
        vec!["REVALIDATED"],
        "{revalidated}"
    );
    assert_eq!(
        response_header_values(&revalidated, "x-revalidated"),
        vec!["yes"],
        "{revalidated}"
    );
    let lower = revalidated.to_ascii_lowercase();
    assert!(!lower.contains("set-cookie:"), "{revalidated}");
    assert!(!lower.contains("vary:"), "{revalidated}");
    assert!(!lower.contains("cache-control:"), "{revalidated}");
    let hit = ask(running.addr, &get_close("/h")).await;
    assert_eq!(response_status(&hit), 200, "{hit}");
    assert_eq!(
        response_header_values(&hit, "x-cache-status"),
        vec!["HIT"],
        "{hit}"
    );
    let lower = hit.to_ascii_lowercase();
    assert!(!lower.contains("set-cookie:"), "{hit}");
    assert!(!lower.contains("vary:"), "{hit}");
    assert!(!lower.contains("cache-control:"), "{hit}");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}
