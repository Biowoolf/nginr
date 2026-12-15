fn conf_timeouts(connect: &str, read: &str, send: &str, location: &str) -> String {
    format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout {connect};\nproxy_read_timeout {read};\nproxy_send_timeout {send};\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\n{location}\n}}\n}}\n}}\n"
        )
}

/// Заголовки пришли, но апстрим отдал 10 из 100 байт тела и замолчал.
/// Таймер чтения тела обязан оборвать ответ и закрыть соединение с апстримом.
#[tokio::test]
async fn stalled_response_body_is_cut_by_read_timeout() {
    let closed = Arc::new(AtomicU32::new(0));
    let marker = Arc::clone(&closed);
    let mock = Mock::run(move |mut socket, hits| {
        let marker = Arc::clone(&marker);
        async move {
            if let Some((head, _)) = read_message(&mut socket).await {
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
            }
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n0123456789")
                .await;
            let mut tmp = [0u8; 64];
            if let Ok(Ok(0)) = timeout(Duration::from_secs(6), socket.read(&mut tmp)).await {
                marker.fetch_add(1, Ordering::SeqCst);
            }
        }
    })
    .await;
    let running = Running::boot(&conf("", &format!("proxy_pass http://{};", mock.addr))).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let started = Instant::now();
    client
        .write_all(b"GET /slow HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = timeout(Duration::from_secs(4), client.read(&mut tmp))
            .await
            .expect("заголовки ответа не пришли")
            .unwrap();
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&tmp[..n]);
        if raw.windows(4).any(|part| part == b"\r\n\r\n") {
            break;
        }
    }
    let head = String::from_utf8_lossy(&raw).into_owned();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let mut cut = false;
    loop {
        match timeout(Duration::from_secs(6), client.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {
                cut = true;
                break;
            }
            Ok(Ok(_)) => continue,
            Err(_) => break,
        }
    }
    let elapsed = started.elapsed();
    assert!(
        cut,
        "ответ на медленном теле не оборван за 6с после старта (read_timeout=2s)"
    );
    assert!(
        elapsed < Duration::from_millis(4500),
        "обрыв слишком поздно: {elapsed:?}"
    );
    for _ in 0..100 {
        if closed.load(Ordering::SeqCst) > 0 {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert!(
        closed.load(Ordering::SeqCst) > 0,
        "соединение с апстримом не закрыто после таймаута чтения тела"
    );
    running.stop().await;
    mock.stop().await;
}

/// Апстрим принял запрос и молчит до заголовков: 504, а не ожидание до конца окна.
#[tokio::test]
async fn stalled_response_headers_become_gateway_timeout() {
    // Держим сокет живым: читаем запрос и молчим дольше proxy_read_timeout.
    // (Mock::stall не читает сокет, и его параметр закрывается сразу.)
    let mock = Mock::run(|mut socket, _hits| async move {
        let mut tmp = [0u8; 1024];
        let _ = socket.read(&mut tmp).await;
        sleep(Duration::from_secs(30)).await;
    })
    .await;
    let running = Running::boot(&conf("", &format!("proxy_pass http://{};", mock.addr))).await;
    let started = Instant::now();
    let response = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    let elapsed = started.elapsed();
    assert!(response.contains("504"), "{elapsed:?} {response}");
    assert!(elapsed < Duration::from_millis(4500), "{elapsed:?}");
    running.stop().await;
    mock.stop().await;
}

/// Клиент шлёт заголовки и 1 байт из 10 и замолкает: срабатывает proxy_send_timeout.
#[tokio::test]
async fn stalled_request_body_hits_send_timeout() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        false,
    )
    .await;
    let running = Running::boot(&conf_timeouts(
        "2s",
        "4s",
        "1s",
        &format!("proxy_pass http://{};", mock.addr),
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(b"POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 10\r\n\r\nx")
        .await
        .unwrap();
    let started = Instant::now();
    let mut raw = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = timeout(Duration::from_secs(5), client.read(&mut tmp))
            .await
            .expect("ответа на медленное тело запроса нет")
            .unwrap();
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&tmp[..n]);
        if raw.windows(4).any(|part| part == b"\r\n\r\n") {
            break;
        }
    }
    let elapsed = started.elapsed();
    let text = String::from_utf8_lossy(&raw).into_owned();
    assert!(text.contains("504"), "{text}");
    assert!(
        elapsed < Duration::from_millis(2500),
        "таймаут тела запроса сработал поздно: {elapsed:?}"
    );
    running.stop().await;
    mock.stop().await;
}

/// Клиент бросил соединение посреди большого ответа: прокси обязан закрыть
/// соединение с апстримом, а не вычитывать его тело в никуда.
#[tokio::test]
async fn client_abort_mid_body_closes_the_upstream_connection() {
    let failed = Arc::new(AtomicU32::new(0));
    let marker = Arc::clone(&failed);
    let mock = Mock::run(move |mut socket, hits| {
        let marker = Arc::clone(&marker);
        async move {
            if let Some((head, _)) = read_message(&mut socket).await {
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
            }
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\n\r\n")
                .await;
            let chunk = vec![b'x'; 8192];
            for _ in 0..128 {
                if socket.write_all(&chunk).await.is_err() {
                    marker.fetch_add(1, Ordering::SeqCst);
                    return;
                }
                sleep(Duration::from_millis(2)).await;
            }
        }
    })
    .await;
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
    assert!(n > 0, "заголовки ответа не пришли");
    drop(client);
    for _ in 0..150 {
        if failed.load(Ordering::SeqCst) > 0 {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert!(
        failed.load(Ordering::SeqCst) > 0,
        "апстрим дописал 1 МиБ в соединение, которое прокси не закрыл после обрыва клиента"
    );
    running.stop().await;
    mock.stop().await;
}

/// Апстрим отдал тело и сделал shutdown записи (FIN), а клиент читает медленно.
/// Ответ должен дойти целиком, а соединение с апстримом — закрыться.
#[tokio::test]
async fn upstream_half_close_with_slow_client_completes() {
    const BIG: usize = 65536;
    let closed = Arc::new(AtomicU32::new(0));
    let marker = Arc::clone(&closed);
    let mock = Mock::run(move |mut socket, hits| {
        let marker = Arc::clone(&marker);
        async move {
            if let Some((head, _)) = read_message(&mut socket).await {
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
            }
            let mut out = Vec::with_capacity(BIG + 80);
            out.extend_from_slice(
                b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nConnection: keep-alive\r\n\r\n",
            );
            out.resize(out.len() + BIG, b'y');
            let _ = socket.write_all(&out).await;
            let _ = socket.shutdown().await;
            let mut tmp = [0u8; 64];
            if let Ok(Ok(0)) = timeout(Duration::from_secs(5), socket.read(&mut tmp)).await {
                marker.fetch_add(1, Ordering::SeqCst);
            }
        }
    })
    .await;
    let running = Running::boot(&conf("", &format!("proxy_pass http://{};", mock.addr))).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(b"GET /big HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    let mut tmp = [0u8; 1024];
    let head_end = loop {
        let n = timeout(Duration::from_secs(4), client.read(&mut tmp))
            .await
            .expect("заголовки ответа не пришли")
            .unwrap();
        assert!(n > 0, "обрыв до заголовков");
        raw.extend_from_slice(&tmp[..n]);
        if let Some(pos) = raw.windows(4).position(|part| part == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&raw[..head_end - 4]).into_owned();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let mut body = raw[head_end..].to_vec();
    while body.len() < BIG {
        let n = timeout(Duration::from_secs(4), client.read(&mut tmp))
            .await
            .expect("тело ответа не дошло при медленном чтении")
            .unwrap();
        assert!(n > 0, "обрыв тела на {} байтах", body.len());
        body.extend_from_slice(&tmp[..n]);
        sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(body.len(), BIG);
    assert!(body.iter().all(|byte| *byte == b'y'));
    for _ in 0..150 {
        if closed.load(Ordering::SeqCst) > 0 {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert!(
        closed.load(Ordering::SeqCst) > 0,
        "после половины закрытия апстрима прокси не закрыл свою сторону"
    );
    running.stop().await;
    mock.stop().await;
}

/// Ответ без тела (Content-Length: 0) при keepalive обязан вернуть соединение в пул.
#[tokio::test]
async fn keepalive_reuses_the_upstream_connection_after_empty_body() {
    let mock = Mock::serve(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", true).await;
    let running = Running::boot(&conf(
        &format!("upstream u {{ server {}; keepalive 2; }}", mock.addr),
        "proxy_http_version 1.1;\nproxy_pass http://u;",
    ))
    .await;
    for _ in 0..3 {
        let response = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
        assert!(response.contains("200"), "{response}");
    }
    assert_eq!(
        mock.accepts.load(Ordering::SeqCst),
        1,
        "соединение после ответа без тела не вернулось в пул"
    );
    running.stop().await;
    mock.stop().await;
}

/// HEAD: в ответе Content-Length: 100, но тела нет. hyper такое тело не опрашивает.
#[tokio::test]
async fn keepalive_reuses_the_upstream_connection_after_head() {
    let mock = Mock::run(|mut socket, hits| async move {
        loop {
            let Some((head, _)) = read_message(&mut socket).await else {
                break;
            };
            let head_only = head.starts_with("HEAD ");
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            let response: &[u8] = if head_only {
                b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n"
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
            };
            if socket.write_all(response).await.is_err() {
                break;
            }
        }
    })
    .await;
    let running = Running::boot(&conf(
        &format!("upstream u {{ server {}; keepalive 2; }}", mock.addr),
        "proxy_http_version 1.1;\nproxy_pass http://u;",
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(b"HEAD / HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    let mut tmp = [0u8; 512];
    loop {
        let n = timeout(Duration::from_secs(3), client.read(&mut tmp))
            .await
            .expect("HEAD: нет заголовков ответа")
            .unwrap();
        assert!(n > 0, "HEAD: обрыв до заголовков");
        raw.extend_from_slice(&tmp[..n]);
        if raw.windows(4).any(|part| part == b"\r\n\r\n") {
            break;
        }
    }
    let head = String::from_utf8_lossy(&raw).into_owned();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    drop(client);
    let response = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
    assert!(
        response.contains("200") && response.contains("ok"),
        "{response}"
    );
    assert_eq!(
        mock.accepts.load(Ordering::SeqCst),
        1,
        "соединение после HEAD не вернулось в пул"
    );
    running.stop().await;
    mock.stop().await;
}

/// Chunked-ответ с трейлерами: после кадра трейлеров соединение должно вернуться в пул.
#[tokio::test]
async fn keepalive_reuses_the_upstream_connection_after_chunked_trailers() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nX-End: yes\r\n\r\n",
        true,
    )
    .await;
    let running = Running::boot(&conf(
        &format!("upstream u {{ server {}; keepalive 2; }}", mock.addr),
        "proxy_http_version 1.1;\nproxy_pass http://u;",
    ))
    .await;
    for _ in 0..3 {
        let response = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
        assert!(
            response.contains("200") && response.contains("ok"),
            "{response}"
        );
    }
    assert_eq!(
        mock.accepts.load(Ordering::SeqCst),
        1,
        "соединение после chunked-ответа с трейлерами не вернулось в пул"
    );
    running.stop().await;
    mock.stop().await;
}

/// Таймаут тела при keepalive: соединение с апстримом не должно вернуться в пул.
#[tokio::test]
async fn keepalive_body_timeout_is_not_returned_to_the_pool() {
    let mock = Mock::run(|mut socket, hits| async move {
        let Some((head, _)) = read_message(&mut socket).await else {
            return;
        };
        let slow = head.starts_with("GET /slow");
        hits.lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(head);
        if slow {
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n0123456789")
                .await;
            let mut tmp = [0u8; 16];
            let _ = timeout(Duration::from_secs(8), socket.read(&mut tmp)).await;
        } else {
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
            let mut tmp = [0u8; 16];
            let _ = timeout(Duration::from_secs(2), socket.read(&mut tmp)).await;
        }
    })
    .await;
    let running = Running::boot(&conf(
        &format!("upstream u {{ server {}; keepalive 2; }}", mock.addr),
        "proxy_http_version 1.1;\nproxy_pass http://u;",
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(b"GET /slow HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = timeout(Duration::from_secs(4), client.read(&mut tmp))
            .await
            .expect("заголовки ответа не пришли")
            .unwrap();
        assert!(n > 0, "обрыв до заголовков");
        raw.extend_from_slice(&tmp[..n]);
        if raw.windows(4).any(|part| part == b"\r\n\r\n") {
            break;
        }
    }
    assert!(String::from_utf8_lossy(&raw).starts_with("HTTP/1.1 200"));
    let mut cut = false;
    loop {
        match timeout(Duration::from_secs(6), client.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {
                cut = true;
                break;
            }
            Ok(Ok(_)) => continue,
            Err(_) => break,
        }
    }
    assert!(cut, "медленное тело не оборвано по таймауту");
    drop(client);
    let response = ask(running.addr, "GET /ok HTTP/1.1\r\nHost: t\r\n\r\n").await;
    assert!(
        response.contains("200") && response.contains("ok"),
        "после таймаута тела здоровый запрос не прошёл: {response}"
    );
    assert_eq!(
        mock.accepts.load(Ordering::SeqCst),
        2,
        "таймаутнутое соединение вернулось в пул"
    );
    running.stop().await;
    mock.stop().await;
}

/// Все worker_connections заняты запросами, зависшими на теле ответа.
/// Каждый должен быть оборван proxy_read_timeout, а слоты — освободиться.
#[tokio::test]
async fn concurrent_body_timeouts_release_connection_slots() {
    let mock = Mock::run(|mut socket, hits| async move {
        let Some((head, _)) = read_message(&mut socket).await else {
            return;
        };
        let slow = head.starts_with("GET /slow");
        hits.lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(head);
        if slow {
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n0123456789")
                .await;
            let mut tmp = [0u8; 16];
            let _ = timeout(Duration::from_secs(6), socket.read(&mut tmp)).await;
        } else {
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    })
    .await;
    let running = Running::boot(&conf("", &format!("proxy_pass http://{};", mock.addr))).await;
    let mut clients = Vec::new();
    for _ in 0..64 {
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        client
            .write_all(b"GET /slow HTTP/1.1\r\nHost: t\r\n\r\n")
            .await
            .unwrap();
        clients.push(client);
    }
    for (index, mut client) in clients.into_iter().enumerate() {
        let mut tmp = [0u8; 512];
        let mut cut = false;
        loop {
            match timeout(Duration::from_secs(6), client.read(&mut tmp)).await {
                Ok(Ok(0)) | Ok(Err(_)) => {
                    cut = true;
                    break;
                }
                Ok(Ok(_)) => continue,
                Err(_) => break,
            }
        }
        assert!(cut, "клиент {index} не дождался обрыва после таймаута");
    }
    sleep(Duration::from_millis(200)).await;
    let response = ask(
        running.addr,
        "GET /ok HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
            response.contains("200") && response.contains("ok"),
            "после 64 таймаутов тела сервер не принимает новые соединения (слоты не освободились): {response}"
        );
    running.stop().await;
    mock.stop().await;
}
