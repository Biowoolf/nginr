#[tokio::test]
async fn cache_lock_on_cold_stampede_single_upstream_fill() {
    let (mock, counter) = lock_delayed_mock(Duration::from_millis(200)).await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $uri;\n\
             proxy_cache_lock on;\n\
             add_header X-Cache-Status $upstream_cache_status always;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let mut tasks = Vec::new();
    for _ in 0..10 {
        let addr = running.addr;
        tasks.push(tokio::spawn(async move {
            ask(addr, &get_close("/stampede")).await
        }));
    }
    let mut misses = 0;
    let mut hits = 0;
    for task in tasks {
        let response = task.await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(
            response.ends_with("v1"),
            "все ожидающие должны получить один ответ: {response}"
        );
        match response_header_values(&response, "x-cache-status")
            .first()
            .map(String::as_str)
        {
            Some("MISS") => misses += 1,
            Some("HIT") => hits += 1,
            other => panic!("неожиданный cache status {other:?}: {response}"),
        }
    }
    assert_eq!(
        counter.load(Ordering::SeqCst),
        1,
        "10 одновременных cold GET при proxy_cache_lock on => один upstream-запрос"
    );
    assert_eq!(
        (misses, hits),
        (1, 9),
        "ровно один заполняющий MISS, остальные ждут и получают HIT"
    );
    let after = ask(running.addr, &get_close("/stampede")).await;
    assert!(after.ends_with("v1"), "{after}");
    assert_eq!(
        response_header_values(&after, "x-cache-status"),
        vec!["HIT"],
        "{after}"
    );
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_lock_off_concurrent_cold_requests_all_go_upstream() {
    let (mock, counter) = lock_delayed_mock(Duration::from_millis(200)).await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $uri;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let mut tasks = Vec::new();
    for _ in 0..10 {
        let addr = running.addr;
        tasks.push(tokio::spawn(async move {
            ask(addr, &get_close("/nolock")).await
        }));
    }
    let mut bodies = std::collections::HashSet::new();
    for task in tasks {
        let response = task.await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        bodies.insert(lock_response_body(&response));
    }
    let calls = counter.load(Ordering::SeqCst);
    assert!(
        calls >= 2,
        "с proxy_cache_lock off (default) холодные запросы не сериализуются: {calls}"
    );
    assert!(
        bodies.len() >= 2,
        "должно быть несколько upstream-ответов: {bodies:?}"
    );
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_lock_timeout_follower_goes_upstream_without_caching() {
    let (mock, counter) = lock_delayed_mock(Duration::from_millis(400)).await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $uri;\n\
             proxy_cache_lock on;\n\
             proxy_cache_lock_timeout 80ms;\n\
             proxy_cache_lock_age 5s;\n\
             add_header X-Cache-Status $upstream_cache_status always;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let addr = running.addr;
    let holder = tokio::spawn(async move { ask(addr, &get_close("/timeout")).await });
    lock_wait_count(&counter, 1).await;
    let addr = running.addr;
    let follower = tokio::spawn(async move { ask(addr, &get_close("/timeout")).await });
    let holder_response = holder.await.unwrap();
    let follower_response = follower.await.unwrap();
    assert_eq!(
        counter.load(Ordering::SeqCst),
        2,
        "после proxy_cache_lock_timeout ожидающий сам идёт в upstream, без deadlock"
    );
    assert!(
        holder_response.starts_with("HTTP/1.1 200"),
        "{holder_response}"
    );
    assert!(
        follower_response.starts_with("HTTP/1.1 200"),
        "{follower_response}"
    );
    let holder_body = lock_response_body(&holder_response);
    let follower_body = lock_response_body(&follower_response);
    assert_eq!(holder_body, "v1");
    assert_eq!(
        follower_body, "v2",
        "followers после timeout получает свой ответ"
    );
    assert_eq!(
        response_header_values(&follower_response, "x-cache-status"),
        vec!["MISS"],
        "status таймаутнувшего ожидания остаётся MISS: {follower_response}"
    );
    // Ответ follower-а после timeout не сохраняется (пока lock жив): в кэше
    // остаётся только v1 владельца.
    let after = ask(running.addr, &get_close("/timeout")).await;
    assert!(
        after.ends_with("v1"),
        "ответ после timeout не должен перезаписать кэш: {after}"
    );
    assert_eq!(
        response_header_values(&after, "x-cache-status"),
        vec!["HIT"],
        "{after}"
    );
    assert_eq!(counter.load(Ordering::SeqCst), 2);
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_lock_age_allows_takeover_and_new_holder_caches() {
    let (mock, counter) = lock_delayed_mock(Duration::from_millis(500)).await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $uri;\n\
             proxy_cache_lock on;\n\
             proxy_cache_lock_timeout 5s;\n\
             proxy_cache_lock_age 100ms;\n\
             add_header X-Cache-Status $upstream_cache_status always;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let addr = running.addr;
    let holder = tokio::spawn(async move { ask(addr, &get_close("/age")).await });
    lock_wait_count(&counter, 1).await;
    let addr = running.addr;
    let taker = tokio::spawn(async move { ask(addr, &get_close("/age")).await });
    let holder_response = holder.await.unwrap();
    let taker_response = taker.await.unwrap();
    assert_eq!(
        counter.load(Ordering::SeqCst),
        2,
        "после proxy_cache_lock_age второй запрос забирает заполнение (без ожидания lock_timeout)"
    );
    assert!(
        holder_response.starts_with("HTTP/1.1 200"),
        "{holder_response}"
    );
    assert!(
        taker_response.starts_with("HTTP/1.1 200"),
        "{taker_response}"
    );
    assert_eq!(lock_response_body(&holder_response), "v1");
    assert_eq!(lock_response_body(&taker_response), "v2");
    // Новый владелец caches: его ответ v2 закончил позже v1 и стал записью.
    let after = ask(running.addr, &get_close("/age")).await;
    assert!(
        after.ends_with("v2"),
        "второй владелец после takeover имеет право сохранить ответ: {after}"
    );
    assert_eq!(
        response_header_values(&after, "x-cache-status"),
        vec!["HIT"],
        "{after}"
    );
    assert_eq!(counter.load(Ordering::SeqCst), 2);
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_lock_holder_error_releases_followers() {
    let counter = Arc::new(AtomicU32::new(0));
    let seen = Arc::clone(&counter);
    let mock = Mock::run(move |mut socket, hits| {
        let seen = Arc::clone(&seen);
        async move {
            let Some((head, _)) = read_message(&mut socket).await else {
                return;
            };
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            let n = seen.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 1 {
                // Первый (владелец lock) получает обрыв соединения.
                return;
            }
            let body = format!("v{n}");
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = socket.write_all(response.as_bytes()).await;
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $uri;\n\
             proxy_cache_lock on;\n\
             proxy_cache_lock_timeout 5s;\n\
             add_header X-Cache-Status $upstream_cache_status always;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let addr = running.addr;
    let first = tokio::spawn(async move { ask(addr, &get_close("/error")).await });
    lock_wait_count(&counter, 1).await;
    let addr = running.addr;
    let second = tokio::spawn(async move { ask(addr, &get_close("/error")).await });
    let first = first.await.unwrap();
    let second = second.await.unwrap();
    assert!(
        first.starts_with("HTTP/1.1 502"),
        "владелец с обрывом upstream должен получить 502: {first}"
    );
    assert!(
        second.starts_with("HTTP/1.1 200") && second.ends_with("v2"),
        "ожидающий после ошибки владельца сам становится владельцем: {second}"
    );
    assert_eq!(counter.load(Ordering::SeqCst), 2);
    let after = ask(running.addr, &get_close("/error")).await;
    assert!(after.ends_with("v2"), "{after}");
    assert_eq!(
        response_header_values(&after, "x-cache-status"),
        vec!["HIT"],
        "{after}"
    );
    assert_eq!(counter.load(Ordering::SeqCst), 2);
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_lock_no_cache_holder_releases_without_saving() {
    let (mock, counter) = lock_delayed_mock(Duration::from_millis(200)).await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $uri;\n\
             proxy_cache_lock on;\n\
             proxy_no_cache $arg_nocache;\n\
             add_header X-Cache-Status $upstream_cache_status always;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let addr = running.addr;
    let holder = tokio::spawn(async move { ask(addr, &get_close("/nocache?nocache=1")).await });
    lock_wait_count(&counter, 1).await;
    let addr = running.addr;
    let follower = tokio::spawn(async move { ask(addr, &get_close("/nocache")).await });
    let holder_response = holder.await.unwrap();
    let follower_response = follower.await.unwrap();
    assert!(
        holder_response.starts_with("HTTP/1.1 200"),
        "{holder_response}"
    );
    assert_eq!(lock_response_body(&holder_response), "v1");
    assert_eq!(
        lock_response_body(&follower_response),
        "v2",
        "no_cache-владелец не сохраняет ответ; ожидающий идёт в upstream: {follower_response}"
    );
    assert_eq!(counter.load(Ordering::SeqCst), 2);
    let after = ask(running.addr, &get_close("/nocache")).await;
    assert!(after.ends_with("v2"), "{after}");
    assert_eq!(
        response_header_values(&after, "x-cache-status"),
        vec!["HIT"],
        "{after}"
    );
    assert_eq!(counter.load(Ordering::SeqCst), 2);
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_lock_keys_are_independent_and_bypass_skips_the_lock() {
    let counter = Arc::new(AtomicU32::new(0));
    let gate = Arc::new(tokio::sync::Notify::new());
    let seen = Arc::clone(&counter);
    let held = Arc::clone(&gate);
    let mock = Mock::run(move |mut socket, hits| {
        let seen = Arc::clone(&seen);
        let held = Arc::clone(&held);
        async move {
            let Some((head, _)) = read_message(&mut socket).await else {
                return;
            };
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            let n = seen.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 1 {
                held.notified().await;
            }
            let body = format!("v{n}");
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = socket.write_all(response.as_bytes()).await;
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $uri;\n\
             proxy_cache_bypass $arg_bypass;\n\
             proxy_cache_lock on;\n\
             proxy_cache_lock_timeout 5s;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let addr = running.addr;
    let holder = tokio::spawn(async move { ask(addr, &get_close("/held")).await });
    lock_wait_count(&counter, 1).await;

    // Другой ключ независим: не ждёт lock ключа /held, который удерживается
    // gate-ом (если бы ждал — timeout 1s сработал бы раньше lock_timeout 5s).
    let other = timeout(Duration::from_secs(1), ask(addr, &get_close("/other")))
        .await
        .expect("другой ключ не должен ждать чужой proxy_cache_lock");
    assert!(
        other.starts_with("HTTP/1.1 200") && other.ends_with("v2"),
        "{other}"
    );

    // Bypass не ждёт lock (и не становится владельцем), но сохраняет ответ.
    let bypass = timeout(
        Duration::from_secs(1),
        ask(addr, &get_close("/held?bypass=1")),
    )
    .await
    .expect("bypass не должен ждать proxy_cache_lock");
    assert!(
        bypass.starts_with("HTTP/1.1 200") && bypass.ends_with("v3"),
        "{bypass}"
    );
    assert_eq!(
        counter.load(Ordering::SeqCst),
        3,
        "владелец всё ещё на gate, а /other и bypass уже сходили в upstream"
    );

    gate.notify_one();
    let held_response = holder.await.unwrap();
    assert!(held_response.starts_with("HTTP/1.1 200"), "{held_response}");
    assert!(
        held_response.ends_with("v1"),
        "владелец, наконец, получает свой ответ: {held_response}"
    );
    let after = ask(running.addr, &get_close("/held")).await;
    assert!(
        after.ends_with("v1"),
        "финальная запись — ответ владельца: {after}"
    );
    assert_eq!(counter.load(Ordering::SeqCst), 3);
    let other_again = ask(running.addr, &get_close("/other")).await;
    assert!(other_again.ends_with("v2"), "{other_again}");
    assert_eq!(counter.load(Ordering::SeqCst), 3);
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_lock_min_uses_below_threshold_does_not_wait() {
    let (mock, counter) = lock_delayed_mock(Duration::from_millis(200)).await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $uri;\n\
             proxy_cache_min_uses 2;\n\
             proxy_cache_lock on;\n\
             add_header X-Cache-Status $upstream_cache_status always;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let mut tasks = Vec::new();
    for _ in 0..10 {
        let addr = running.addr;
        tasks.push(tokio::spawn(
            async move { ask(addr, &get_close("/min")).await },
        ));
    }
    let mut misses = 0;
    let mut hits = 0;
    let mut bodies: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for task in tasks {
        let response = task.await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        *bodies.entry(lock_response_body(&response)).or_default() += 1;
        match response_header_values(&response, "x-cache-status")
            .first()
            .map(String::as_str)
        {
            Some("MISS") => misses += 1,
            Some("HIT") => hits += 1,
            other => panic!("неожиданный cache status {other:?}: {response}"),
        }
    }
    assert_eq!(
        counter.load(Ordering::SeqCst),
        2,
        "ниже min_uses запрос не ждёт lock и не кэшируется; выше — один заполняющий"
    );
    assert_eq!(
        (misses, hits),
        (2, 8),
        "два MISS (до порога и владелец), восемь HIT"
    );
    assert_eq!(bodies.len(), 2, "{bodies:?}");
    let mut counts: Vec<usize> = bodies.values().copied().collect();
    counts.sort_unstable();
    assert_eq!(
        counts,
        vec![1, 9],
        "один несохранённый ответ ниже min_uses: {bodies:?}"
    );
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_lock_cancelled_holder_releases_and_cancelled_follower_does_not_disturb() {
    let (mock, counter) = lock_delayed_mock(Duration::from_millis(250)).await;
    let (dir, cache) = cache_root("cache");
    let (proxy, kind) = direct_proxy(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $uri;\n\
             proxy_cache_lock on;\n\
             proxy_cache_lock_timeout 5s;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ));

    // 1. Отмена ожидающего не мешает владельцу: он один идёт в upstream,
    // сохраняет запись, а отменённый ожидающий не попадает в upstream.
    let holder_proxy = proxy.clone();
    let holder_kind = kind.clone();
    let holder = tokio::spawn(async move {
        direct_get_all(&holder_proxy, &holder_kind, "/cancel-follower").await
    });
    lock_wait_count(&counter, 1).await;
    let follower_proxy = proxy.clone();
    let follower_kind = kind.clone();
    let follower = tokio::spawn(async move {
        let response = forward_empty(
            Method::GET,
            "/cancel-follower",
            direct_headers(None),
            &follower_kind,
            &follower_proxy,
            direct_ctx(Some("/cancel-follower")),
            "/cancel-follower",
        )
        .await;
        let _ = response.into_body().collect().await;
    });
    sleep(Duration::from_millis(40)).await;
    follower.abort();
    assert!(follower.await.is_err());
    let (status, body) = holder.await.unwrap();
    assert_eq!(status, 200);
    assert_eq!(&body[..], b"v1");
    assert_eq!(
        counter.load(Ordering::SeqCst),
        1,
        "отменённый ожидающий не должен сам уходить в upstream"
    );
    let (status, body) = direct_get_all(&proxy, &kind, "/cancel-follower").await;
    assert_eq!(status, 200);
    assert_eq!(
        &body[..],
        b"v1",
        "владелец сохранил запись, несмотря на отмену follower-а"
    );
    assert_eq!(counter.load(Ordering::SeqCst), 1);

    // 2. Отмена владельца до получения заголовков освобождает lock: следующий
    // запрос сам идёт в upstream и заполняет кэш.
    let holder_proxy = proxy.clone();
    let holder_kind = kind.clone();
    let holder =
        tokio::spawn(
            async move { direct_get_all(&holder_proxy, &holder_kind, "/cancel-holder").await },
        );
    lock_wait_count(&counter, 2).await;
    holder.abort();
    assert!(holder.await.is_err());
    let (status, body) = direct_get_all(&proxy, &kind, "/cancel-holder").await;
    assert_eq!(
        status, 200,
        "после отмены владельца ожидающий не должен висеть до timeout"
    );
    assert_eq!(&body[..], b"v3");
    let (status, body) = direct_get_all(&proxy, &kind, "/cancel-holder").await;
    assert_eq!(status, 200);
    assert_eq!(&body[..], b"v3", "новый владелец заполнил кэш");
    assert_eq!(counter.load(Ordering::SeqCst), 3);

    let _ = dir;
    mock.stop().await;
}

#[tokio::test]
async fn cache_lock_aborted_http_client_releases_holder_lock() {
    let counter = Arc::new(AtomicU32::new(0));
    let gate = Arc::new(tokio::sync::Notify::new());
    let seen = Arc::clone(&counter);
    let held = Arc::clone(&gate);
    let mock = Mock::run(move |mut socket, hits| {
        let seen = Arc::clone(&seen);
        let held = Arc::clone(&held);
        async move {
            let Some((head, _)) = read_message(&mut socket).await else {
                return;
            };
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            let n = seen.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 1 {
                // Владелец lock висит у upstream, пока клиент не оборвётся.
                held.notified().await;
            }
            let body = format!("v{n}");
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = socket.write_all(response.as_bytes()).await;
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $uri;\n\
             proxy_cache_lock on;\n\
             proxy_cache_lock_timeout 5s;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(get_close("/http-abort").as_bytes())
        .await
        .unwrap();
    lock_wait_count(&counter, 1).await;
    sleep(Duration::from_millis(30)).await;
    // Клиент обрывает соединение до получения заголовков ответа.
    drop(client);
    let second = timeout(
        Duration::from_secs(1),
        ask(running.addr, &get_close("/http-abort")),
    )
    .await
    .expect("обрыв HTTP-клиента-владельца должен освободить proxy_cache_lock");
    assert!(
        second.starts_with("HTTP/1.1 200") && second.ends_with("v2"),
        "{second}"
    );
    gate.notify_one();
    let after = ask(running.addr, &get_close("/http-abort")).await;
    assert!(after.ends_with("v2"), "{after}");
    assert_eq!(counter.load(Ordering::SeqCst), 2);
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

