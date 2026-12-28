#[tokio::test]
async fn stage10_mirror_does_not_wait() {
    let gate = Arc::new(tokio::sync::Notify::new());
    let main = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nMAIN",
        false,
    )
    .await;
    let mirror = Mock::hold(Arc::clone(&gate)).await;
    let third = Mock::stall().await;
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        port
    };
    let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nmirror /copy;\nproxy_pass http://{};\n}}\nlocation /copy {{\nmirror /again;\nmirror_request_body on;\nproxy_pass http://{};\n}}\nlocation /again {{\nproxy_pass http://{};\n}}\nlocation /down {{\nproxy_pass http://127.0.0.1:{closed};\n}}\n}}\n}}\n",
            main.addr, mirror.addr, third.addr
        ))
        .await;
    let started = std::time::Instant::now();
    let response = ask(running.addr, &get_close("/page")).await;
    let elapsed = started.elapsed();
    assert!(
        response.contains("200") && response.contains("MAIN"),
        "{response}"
    );
    assert!(
        elapsed < Duration::from_millis(800),
        "клиент ждал зеркало: {elapsed:?}"
    );
    let saw = timeout(Duration::from_millis(800), async {
        loop {
            if !mirror
                .hits
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .is_empty()
            {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(saw.is_ok(), "зеркало не получило запрос");
    assert!(
        third.accepts.load(Ordering::SeqCst) == 0,
        "зеркало зеркала выполнилось"
    );
    gate.notify_waiters();
    let down = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nmirror /down;\nproxy_pass http://{};\n}}\nlocation /down {{\nproxy_pass http://127.0.0.1:{closed};\n}}\n}}\n}}\n",
            main.addr
        ))
        .await;
    let started = std::time::Instant::now();
    let response = ask(down.addr, &get_close("/page")).await;
    assert!(response.contains("MAIN"), "{response}");
    assert!(started.elapsed() < Duration::from_millis(800));
    let stall = Mock::stall().await;
    let held = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nmirror /slow;\nproxy_pass http://{};\n}}\nlocation /slow {{\nproxy_pass http://{};\n}}\n}}\n}}\n",
            main.addr, stall.addr
        ))
        .await;
    let started = std::time::Instant::now();
    let response = ask(held.addr, &get_close("/page")).await;
    assert!(
        response.contains("200") && response.contains("MAIN"),
        "{response}"
    );
    assert!(started.elapsed() < Duration::from_millis(800));
    let accepted = timeout(Duration::from_millis(800), async {
        loop {
            if stall.accepts.load(Ordering::SeqCst) >= 1 {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(accepted.is_ok(), "молчащее зеркало не приняло соединение");
    running.stop().await;
    down.stop().await;
    held.stop().await;
    main.stop().await;
    mirror.stop().await;
    third.stop().await;
    stall.stop().await;
}

#[tokio::test]
async fn stage10_mirror_can_drop_the_body() {
    let main = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nMAIN",
        false,
    )
    .await;
    let mirror = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        false,
    )
    .await;
    let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nmirror /copy;\nmirror_request_body off;\nproxy_pass http://{};\n}}\nlocation /copy {{\nproxy_pass http://{};\n}}\n}}\n}}\n",
            main.addr, mirror.addr
        ))
        .await;
    let response = ask(
        running.addr,
        "POST /page HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc",
    )
    .await;
    assert!(response.contains("MAIN"), "{response}");
    let saw = timeout(Duration::from_millis(800), async {
        loop {
            let ready = !main
                .hits
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .is_empty()
                && !mirror
                    .hits
                    .lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .is_empty();
            if ready {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(saw.is_ok());
    let main_hit = main
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    let mirror_hit = mirror
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    assert!(main_hit[0].contains("abc"), "{}", main_hit[0]);
    assert!(!mirror_hit[0].contains("abc"), "{}", mirror_hit[0]);
    running.stop().await;
    main.stop().await;
    mirror.stop().await;
}

#[tokio::test]
async fn stage10_slice_streams_ranges_in_order() {
    let release = Arc::new(tokio::sync::watch::channel(false));
    let body = b"abcdefghij".to_vec();
    let watch = release.0.clone();
    let mock = Mock::run(move |mut socket, hits| {
            let body = body.clone();
            let mut watch = watch.subscribe();
            async move {
                let Some((head, _)) = read_message(&mut socket).await else {
                    return;
                };
                hits.lock().unwrap_or_else(|err| err.into_inner()).push(head.clone());
                let start = head
                    .lines()
                    .find_map(|line| {
                        let lower = line.to_ascii_lowercase();
                        let rest = lower.strip_prefix("range:")?;
                        let rest = rest.trim().strip_prefix("bytes=")?;
                        rest.split('-').next()?.parse::<usize>().ok()
                    })
                    .unwrap_or(0);
                if start != 0 {
                    while !*watch.borrow() {
                        if watch.changed().await.is_err() {
                            return;
                        }
                    }
                }
                let end = (start + 4).min(body.len());
                let slice = &body[start..end];
                let total = body.len();
                let last = end - 1;
                let response = format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {start}-{last}/{total}\r\nConnection: close\r\n\r\n",
                    slice.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.write_all(slice).await;
            }
        })
        .await;
    let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nslice 4;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
    let mut socket = TcpStream::connect(running.addr).await.unwrap();
    socket
        .write_all(get_close("/file").as_bytes())
        .await
        .unwrap();
    let mut got = Vec::new();
    let partial = timeout(Duration::from_millis(800), async {
        let mut tmp = [0u8; 256];
        loop {
            let n = socket.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&tmp[..n]);
            if got.windows(4).any(|part| part == b"abcd") {
                break;
            }
        }
    })
    .await;
    assert!(
        partial.is_ok(),
        "первый срез не пришёл до остальных: {}",
        String::from_utf8_lossy(&got)
    );
    assert!(got.windows(4).any(|part| part == b"abcd"));
    let _ = release.0.send(true);
    let rest = timeout(Duration::from_secs(2), async {
        let mut tmp = [0u8; 256];
        loop {
            if got.windows(10).any(|part| part == b"abcdefghij") {
                break;
            }
            let n = socket.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&tmp[..n]);
        }
    })
    .await;
    assert!(rest.is_ok(), "{}", String::from_utf8_lossy(&got));
    assert!(
        got.windows(10).any(|part| part == b"abcdefghij"),
        "{}",
        String::from_utf8_lossy(&got)
    );
    let hits = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    let ranges: Vec<String> = hits
        .iter()
        .filter_map(|head| {
            head.lines().find_map(|line| {
                let lower = line.to_ascii_lowercase();
                lower
                    .strip_prefix("range:")
                    .map(|rest| rest.trim().to_string())
            })
        })
        .collect();
    assert!(ranges.len() > 1, "{ranges:?}");
    assert!(ranges.iter().any(|item| item == "bytes=0-3"), "{ranges:?}");
    assert!(ranges.iter().any(|item| item == "bytes=4-7"), "{ranges:?}");
    assert!(ranges.iter().any(|item| item == "bytes=8-9"), "{ranges:?}");
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn stage10_slice_passes_full_200_once() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nabcdefghij",
        false,
    )
    .await;
    let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nslice 4;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
    let response = ask(running.addr, &get_close("/file")).await;
    assert!(response.contains("abcdefghij"), "{response}");
    let hits = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .len();
    assert_eq!(hits, 1);
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn stage10_mirror_concurrency_is_bounded() {
    let main = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nMAIN",
        false,
    )
    .await;
    let mirror = Mock::stall().await;
    let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nmirror /copy;\nproxy_pass http://{};\n}}\nlocation /copy {{\nproxy_pass http://{};\n}}\n}}\n}}\n",
            main.addr, mirror.addr
        ))
        .await;
    let addr = running.addr;
    let mut tasks = Vec::new();
    for _ in 0..(super::MIRROR_MAX + 8) {
        tasks.push(tokio::spawn(async move {
            ask(addr, &get_close("/page")).await
        }));
    }
    for task in tasks {
        let response = task.await.unwrap();
        assert!(
            response.contains("200") && response.contains("MAIN"),
            "{response}"
        );
    }
    sleep(Duration::from_millis(500)).await;
    let accepts = mirror.accepts.load(Ordering::SeqCst);
    assert!(
        accepts <= super::MIRROR_MAX as u32,
        "зеркало запустило {accepts} задач при лимите {}",
        super::MIRROR_MAX
    );
    running.stop().await;
    main.stop().await;
    mirror.stop().await;
}

