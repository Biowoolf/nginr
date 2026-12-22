// PROXY-04: proxy_buffering / proxy_request_buffering, temp-файлы, replay.

fn temp_path_text(dir: &std::path::Path) -> String {
    dir.display().to_string().replace('\\', "/")
}

fn small_buffers(temp: &std::path::Path) -> String {
    format!(
        "proxy_buffers 2 1k;\nproxy_buffer_size 1k;\nproxy_busy_buffers_size 1k;\nproxy_temp_file_write_size 1k;\nproxy_temp_path \"{}\" 1 2;\nclient_body_buffer_size 1k;\nclient_body_temp_path \"{}\" 1 2;\n",
        temp_path_text(temp),
        temp_path_text(temp)
    )
}

/// Прочитать только заголовки ответа; вернуть (заголовок с CRLFCRLF, уже
/// пришедшие байты тела).
async fn read_head(socket: &mut TcpStream) -> (Vec<u8>, Vec<u8>) {
    let mut raw = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let n = timeout(Duration::from_secs(5), socket.read(&mut tmp))
            .await
            .expect("заголовки не пришли")
            .unwrap();
        assert!(n > 0, "соединение закрыто до заголовков");
        raw.extend_from_slice(&tmp[..n]);
        if let Some(pos) = raw.windows(4).position(|part| part == b"\r\n\r\n") {
            return (raw[..pos + 4].to_vec(), raw[pos + 4..].to_vec());
        }
    }
}

async fn read_to_end(socket: &mut TcpStream, limit: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 16384];
    loop {
        match timeout(Duration::from_secs(5), socket.read(&mut tmp)).await {
            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
            Ok(Ok(n)) => {
                out.extend_from_slice(&tmp[..n]);
                if out.len() > limit {
                    break;
                }
            }
        }
    }
    out
}

async fn wait_until(mut check: impl FnMut() -> bool, what: &str) {
    let started = Instant::now();
    while !check() {
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "не дождались: {what}"
        );
        sleep(Duration::from_millis(20)).await;
    }
}

fn body_bytes(response: &[u8]) -> &[u8] {
    let pos = response
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .expect("нет конца заголовков");
    &response[pos + 4..]
}

/// `proxy_buffering on`: маленький ответ целиком буферизуется и не начинает
/// отдаваться клиенту до завершения апстрима.
#[tokio::test]
async fn proxy_buffering_on_delays_small_body_until_upstream_completes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut raw = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let n = socket.read(&mut tmp).await.unwrap();
            if n == 0 {
                return;
            }
            raw.extend_from_slice(&tmp[..n]);
            if raw.windows(4).any(|part| part == b"\r\n\r\n") {
                break;
            }
        }
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        sleep(Duration::from_millis(350)).await;
        let _ = socket.write_all(b"hello").await;
    });
    let running = Running::boot(&conf(
        "proxy_buffering on;",
        &format!("proxy_pass http://{upstream};"),
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let (head, rest) = read_head(&mut client).await;
    assert!(String::from_utf8_lossy(&head).contains("200 OK"));
    assert!(rest.is_empty(), "тело пришло до завершения апстрима: {rest:?}");
    let early = timeout(Duration::from_millis(150), client.read(&mut [0u8; 64])).await;
    assert!(early.is_err(), "buffering on отдал тело раньше времени");
    let tail = read_to_end(&mut client, 4096).await;
    let mut all = rest;
    all.extend_from_slice(&tail);
    assert_eq!(all, b"hello");
    running.stop().await;
    task.await.unwrap();
}

/// `proxy_buffering off`: первый кусок уходит клиенту сразу, не дожидаясь
/// оставшейся части ответа апстрима.
#[tokio::test]
async fn proxy_buffering_off_streams_first_bytes_before_upstream_completes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut raw = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let n = socket.read(&mut tmp).await.unwrap();
            if n == 0 {
                return;
            }
            raw.extend_from_slice(&tmp[..n]);
            if raw.windows(4).any(|part| part == b"\r\n\r\n") {
                break;
            }
        }
        socket
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhello",
            )
            .await
            .unwrap();
        sleep(Duration::from_millis(450)).await;
        let _ = socket.write_all(b"world").await;
    });
    let running = Running::boot(&conf(
        "proxy_buffering off;",
        &format!("proxy_pass http://{upstream};"),
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let started = Instant::now();
    let (head, mut body) = read_head(&mut client).await;
    assert!(String::from_utf8_lossy(&head).contains("200 OK"));
    // Первые 5 байт должны прийти раньше, чем апстрим отправит "world".
    let deadline = Duration::from_millis(250);
    let mut tmp = [0u8; 64];
    while body.len() < 5 {
        let n = timeout(deadline, client.read(&mut tmp))
            .await
            .expect("нет первого куска тела")
            .unwrap();
        assert!(n > 0);
        body.extend_from_slice(&tmp[..n]);
    }
    let mut got = body;
    assert_eq!(&got[..5], b"hello");
    assert!(started.elapsed() < Duration::from_millis(400));
    let rest = read_to_end(&mut client, 4096).await;
    got.extend_from_slice(&rest);
    assert_eq!(got, b"helloworld");
    running.stop().await;
    task.await.unwrap();
}

/// Большой ответ при `proxy_buffering on` вытесняется в temp-файл и
/// удаляется после доставки. Пока клиент не читает, апстрим всё равно
/// вычитывается в ограниченную память/файл.
#[tokio::test]
async fn proxy_buffering_on_spills_large_response_to_temp_and_cleans_up() {
    let dir = tempfile::tempdir().unwrap();
    let temp = dir.path().join("proxy-temp");
    // Больше размера сокетных буферов и больше proxy_max_temp_file_size:
    // файл обязан переиспользоваться циклически, а не остаться в сокете.
    let len = 4 * 1024 * 1024usize;
    let mut response = Vec::with_capacity(len + 128);
    response.extend_from_slice(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    );
    let body: Vec<u8> = (0..len).map(|i| b'a' + (i % 26) as u8).collect();
    response.extend_from_slice(&body);
    let leaked: &'static [u8] = Box::leak(response.into_boxed_slice());
    let mock = Mock::serve(leaked, false).await;
    let running = Running::boot(&conf(
        &format!(
            "{}\nproxy_buffering on;\nproxy_max_temp_file_size 1m;",
            small_buffers(&temp)
        ),
        &format!("proxy_pass http://{};", mock.addr),
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let (head, mut raw_body) = read_head(&mut client).await;
    assert!(String::from_utf8_lossy(&head).contains("200 OK"));
    wait_until(
        || !files_under(&temp).is_empty(),
        "temp-файл ответа не создан",
    )
    .await;
    raw_body.extend_from_slice(&read_to_end(&mut client, len + 65536).await);
    let body_got = &raw_body[..];
    assert_eq!(body_got.len(), len, "тело ответа обрезано");
    assert_eq!(body_got, body.as_slice());
    wait_until(
        || files_under(&temp).is_empty(),
        "temp-файл не удалён после ответа",
    )
    .await;
    running.stop().await;
    mock.stop().await;
}

/// `proxy_max_temp_file_size 0`: temp-файлы не создаются, большой ответ
/// проходит через ограниченную память (притормаживая апстрим), не обрывается.
#[tokio::test]
async fn proxy_buffering_max_temp_zero_streams_without_temp_files() {
    let dir = tempfile::tempdir().unwrap();
    let temp = dir.path().join("proxy-temp");
    let len = 48 * 1024usize;
    let body: Vec<u8> = (0..len).map(|i| b'A' + (i % 26) as u8).collect();
    let body_static: &'static [u8] = Box::leak(body.clone().into_boxed_slice());
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    response.extend_from_slice(body_static);
    let leaked: &'static [u8] = Box::leak(response.into_boxed_slice());
    let mock = Mock::serve(leaked, false).await;
    let running = Running::boot(&conf(
        &format!(
            "{}\nproxy_buffering on;\nproxy_max_temp_file_size 0;",
            small_buffers(&temp)
        ),
        &format!("proxy_pass http://{};", mock.addr),
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let raw = read_to_end(&mut client, len + 65536).await;
    assert_eq!(body_bytes(&raw), body.as_slice());
    assert!(
        files_under(&temp).is_empty(),
        "temp-файл создан при proxy_max_temp_file_size 0"
    );
    running.stop().await;
    mock.stop().await;
}

/// `proxy_buffering on`: после заполнения busy-буферов тело начинает
/// отдаваться клиенту, не дожидаясь конца большого ответа.
#[tokio::test]
async fn proxy_buffering_on_starts_delivery_after_busy_buffers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let first_len = 16 * 1024usize;
    let total = 32 * 1024usize;
    let body: Vec<u8> = (0..total).map(|i| b'a' + (i % 26) as u8).collect();
    let first = body[..first_len].to_vec();
    let second = body[first_len..].to_vec();
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut raw = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let n = socket.read(&mut tmp).await.unwrap();
            if n == 0 {
                return;
            }
            raw.extend_from_slice(&tmp[..n]);
            if raw.windows(4).any(|part| part == b"\r\n\r\n") {
                break;
            }
        }
        socket
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        socket.write_all(&first).await.unwrap();
        sleep(Duration::from_millis(450)).await;
        let _ = socket.write_all(&second).await;
    });
    let running = Running::boot(&conf(
        "proxy_buffering on;",
        &format!("proxy_pass http://{upstream};"),
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let started = Instant::now();
    let (head, rest) = read_head(&mut client).await;
    assert!(String::from_utf8_lossy(&head).contains("200 OK"));
    let mut got = rest;
    let mut tmp = [0u8; 4096];
    while got.len() < 8192 {
        let n = timeout(Duration::from_millis(250), client.read(&mut tmp))
            .await
            .expect("busy-буферы не отдали данные до завершения апстрима")
            .unwrap();
        assert!(n > 0);
        got.extend_from_slice(&tmp[..n]);
    }
    assert!(
        started.elapsed() < Duration::from_millis(420),
        "данные пришли только после конца ответа"
    );
    let tail = read_to_end(&mut client, total + 65536).await;
    got.extend_from_slice(&tail);
    assert_eq!(got.len(), total);
    assert_eq!(got, body);
    running.stop().await;
    task.await.unwrap();
}

/// `proxy_request_buffering on`: до полного тела запроса соединение с
/// апстримом не открывается.
#[tokio::test]
async fn proxy_request_buffering_on_waits_for_full_client_body() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        false,
    )
    .await;
    let running = Running::boot(&conf(
        "proxy_request_buffering on;",
        &format!("proxy_pass http://{};", mock.addr),
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(
            b"POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    sleep(Duration::from_millis(180)).await;
    assert_eq!(
        mock.accepts.load(Ordering::SeqCst),
        0,
        "апстрим принял соединение до полного тела"
    );
    client.write_all(b"hello").await.unwrap();
    let raw = timeout(
        Duration::from_secs(4),
        crate::http::read_response(&mut client),
    )
    .await
    .expect("нет ответа после отправки тела")
    .unwrap();
    let text = String::from_utf8_lossy(&raw);
    assert!(text.contains("200") && text.ends_with("ok"), "{text}");
    wait_until(
        || !mock
            .hits
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .is_empty(),
        "апстрим не получил запрос",
    )
    .await;
    {
        let hits = mock.hits.lock().unwrap_or_else(|err| err.into_inner());
        assert!(hits[0].contains("content-length: 5"), "{}", hits[0]);
        assert!(hits[0].ends_with("hello"), "{}", hits[0]);
    }
    running.stop().await;
    mock.stop().await;
}

/// `proxy_request_buffering off`: части тела уходят в апстрим по мере
/// прихода, ещё до завершения тела клиентом.
#[tokio::test]
async fn proxy_request_buffering_off_streams_content_length_body() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::<u8>::new()));
    let seen_task = Arc::clone(&seen);
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        let mut tmp = [0u8; 4096];
        let mut leftover = Vec::new();
        loop {
            let n = socket.read(&mut tmp).await.unwrap();
            assert!(n > 0);
            head.extend_from_slice(&tmp[..n]);
            if let Some(pos) = head.windows(4).position(|part| part == b"\r\n\r\n") {
                leftover.extend_from_slice(&head[pos + 4..]);
                head.truncate(pos + 4);
                break;
            }
        }
        if !leftover.is_empty() {
            seen_task
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .extend_from_slice(&leftover);
        }
        let mut received = seen_task
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .len();
        while received < 10 {
            let n = socket.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            received += n;
            seen_task
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .extend_from_slice(&tmp[..n]);
        }
        let _ = socket
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            )
            .await;
    });
    let running = Running::boot(&conf(
        "proxy_request_buffering off;",
        &format!("proxy_pass http://{upstream};"),
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(
            b"POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 10\r\nConnection: close\r\n\r\nabc",
        )
        .await
        .unwrap();
    wait_until(
        || {
            seen.lock()
                .unwrap_or_else(|err| err.into_inner())
                .windows(3)
                .any(|part| part == b"abc")
        },
        "первые байты тела не дошли до апстрима до конца запроса",
    )
    .await;
    client.write_all(b"defghij").await.unwrap();
    let response = timeout(
        Duration::from_secs(4),
        crate::http::read_response(&mut client),
    )
    .await
    .expect("нет ответа")
    .unwrap();
    assert!(String::from_utf8_lossy(&response).ends_with("ok"));
    wait_until(
        || {
            seen.lock()
                .unwrap_or_else(|err| err.into_inner())
                .windows(3)
                .any(|part| part == b"hij")
        },
        "остаток тела не дошёл до апстрима",
    )
    .await;
    assert_eq!(
        seen.lock().unwrap_or_else(|err| err.into_inner()).as_slice(),
        b"abcdefghij"
    );
    running.stop().await;
    task.await.unwrap();
}

/// `proxy_request_buffering off` + `proxy_http_version 1.1`: chunked-тело
/// передаётся в апстрим chunked-потоком, частями.
#[tokio::test]
async fn proxy_request_buffering_off_streams_chunked_body() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::<u8>::new()));
    let seen_task = Arc::clone(&seen);
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        let mut tmp = [0u8; 4096];
        let mut leftover = Vec::new();
        loop {
            let n = socket.read(&mut tmp).await.unwrap();
            assert!(n > 0);
            head.extend_from_slice(&tmp[..n]);
            if let Some(pos) = head.windows(4).position(|part| part == b"\r\n\r\n") {
                leftover.extend_from_slice(&head[pos + 4..]);
                head.truncate(pos + 4);
                break;
            }
        }
        let head_text = String::from_utf8_lossy(&head).to_ascii_lowercase();
        seen_task
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .extend_from_slice(head_text.as_bytes());
        if !leftover.is_empty() {
            seen_task
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .extend_from_slice(&leftover);
        }
        let mut received = Vec::new();
        loop {
            let n = socket.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            received.extend_from_slice(&tmp[..n]);
            seen_task
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .extend_from_slice(&tmp[..n]);
            if received.windows(5).any(|part| part == b"0\r\n\r\n") {
                break;
            }
        }
        let _ = socket
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            )
            .await;
    });
    let running = Running::boot(&conf(
        "proxy_request_buffering off;\nproxy_http_version 1.1;",
        &format!("proxy_pass http://{upstream};"),
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(
            b"POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n",
        )
        .await
        .unwrap();
    wait_until(
        || {
            seen.lock()
                .unwrap_or_else(|err| err.into_inner())
                .windows(3)
                .any(|part| part == b"abc")
        },
        "chunked-часть не ушла в апстрим до конца тела",
    )
    .await;
    let head_text = String::from_utf8_lossy(&seen.lock().unwrap_or_else(|err| err.into_inner()))
        .to_ascii_lowercase();
    assert!(head_text.contains("transfer-encoding: chunked"), "{head_text}");
    client.write_all(b"2\r\nde\r\n0\r\n\r\n").await.unwrap();
    let response = timeout(
        Duration::from_secs(4),
        crate::http::read_response(&mut client),
    )
    .await
    .expect("нет ответа")
    .unwrap();
    assert!(String::from_utf8_lossy(&response).ends_with("ok"));
    wait_until(
        || {
            seen.lock()
                .unwrap_or_else(|err| err.into_inner())
                .windows(2)
                .any(|part| part == b"de")
        },
        "остаток chunked-тела не ушёл",
    )
    .await;
    running.stop().await;
    task.await.unwrap();
}

/// `proxy_request_buffering on` + chunked-запрос: тело буферизуется целиком
/// и уходит в апстрим с Content-Length.
#[tokio::test]
async fn proxy_request_buffering_on_chunked_body_becomes_content_length() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        false,
    )
    .await;
    let running = Running::boot(&conf(
        "proxy_request_buffering on;",
        &format!("proxy_pass http://{};", mock.addr),
    ))
    .await;
    let response = ask(
        running.addr,
        "POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n",
    )
    .await;
    assert!(response.contains("200") && response.ends_with("ok"), "{response}");
    {
        let hits = mock.hits.lock().unwrap_or_else(|err| err.into_inner());
        let text = hits[0].to_ascii_lowercase();
        assert!(text.contains("content-length: 5"), "{text}");
        assert!(!text.contains("transfer-encoding"), "{text}");
        assert!(text.ends_with("abcde"), "{text}");
    }
    running.stop().await;
    mock.stop().await;
}

/// `proxy_request_buffering on`: тело больше памяти буферов вытесняется в
/// temp-файл; при обрыве первой попытки оно повторяется на следующем
/// апстриме. После запроса temp-файл удаляется.
#[tokio::test]
async fn proxy_request_buffering_on_replays_temp_body_on_next_upstream() {
    let dir = tempfile::tempdir().unwrap();
    let temp = dir.path().join("proxy-temp");
    let bad = Mock::reset().await;
    let live = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        false,
    )
    .await;
    let body: Vec<u8> = (0..4096).map(|i| b'a' + (i % 26) as u8).collect();
    let body_text = String::from_utf8(body.clone()).unwrap();
    let upstream = format!(
        "upstream u {{ server {}; server {}; }}",
        bad.addr, live.addr
    );
    let running = Running::boot(&conf(
        &format!(
            "{}\nproxy_next_upstream error timeout non_idempotent;\n{}",
            small_buffers(&temp),
            upstream
        ),
        "proxy_request_buffering on;\nproxy_pass http://u;",
    ))
    .await;
    let response = ask(
        running.addr,
        &format!(
            "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body_text
        ),
    )
    .await;
    assert!(
        response.contains("200") && response.ends_with("ok"),
        "{response}"
    );
    {
        let live_hits = live.hits.lock().unwrap_or_else(|err| err.into_inner());
        assert_eq!(live_hits.len(), 1, "живой апстрим не получил повтор");
        assert!(live_hits[0].ends_with(body_text.as_str()));
        let bad_hits = bad.hits.lock().unwrap_or_else(|err| err.into_inner());
        assert_eq!(bad_hits.len(), 1, "первая попытка не была сделана");
    }
    wait_until(
        || files_under(&temp).is_empty(),
        "temp-файл тела запроса не удалён",
    )
    .await;
    running.stop().await;
    bad.stop().await;
    live.stop().await;
}

/// `proxy_request_buffering off`: после отправленного потокового тела повтор
/// невозможен — запрос не уходит на второй апстрим.
#[tokio::test]
async fn proxy_request_buffering_off_does_not_replay_consumed_body() {
    let bad = Mock::reset().await;
    let live = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        false,
    )
    .await;
    let upstream = format!(
        "upstream u {{ server {}; server {}; }}",
        bad.addr, live.addr
    );
    let running = Running::boot(&conf(
        &format!("proxy_next_upstream error timeout non_idempotent;\n{upstream}"),
        "proxy_request_buffering off;\nproxy_pass http://u;",
    ))
    .await;
    let response = ask(
        running.addr,
        "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    )
    .await;
    assert!(
        response.contains("502") || response.contains("504"),
        "{response}"
    );
    assert!(
        live.hits
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .is_empty(),
        "потоковое тело было повторено"
    );
    running.stop().await;
    bad.stop().await;
    live.stop().await;
}

/// За chunked-тело сверх `client_max_body_size` при буферизации отвечает 413
/// без соединения с апстримом.
#[tokio::test]
async fn proxy_request_buffering_on_chunked_over_limit_is_413() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        false,
    )
    .await;
    let config = format!(
        "events {{ worker_connections 64; }}\nhttp {{\nclient_max_body_size 4;\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_request_buffering on;\nproxy_pass http://{};\n}}\n}}\n}}\n",
        mock.addr
    );
    let running = Running::boot(&config).await;
    let response = ask(
        running.addr,
        "POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nabcde\r\n0\r\n\r\n",
    )
    .await;
    assert!(response.contains("413"), "{response}");
    assert_eq!(mock.accepts.load(Ordering::SeqCst), 0);
    running.stop().await;
    mock.stop().await;
}

/// `proxy_buffering off` отключает сохранение ответа в кэш (как nginx:
/// ngx_http_upstream_send_response освобождает r->cache в небуферизованном
/// пути). Чтение уже сохранённой записи не проверяется — только запись.
#[tokio::test]
async fn proxy_buffering_off_does_not_store_response_in_cache() {
    let (dir, cache) = cache_root("buffering-cache-off");
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody",
        false,
    )
    .await;
    let running = Running::boot(&format!(
        "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:1m max_size=1m;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_buffering off;\nproxy_pass http://{};\n}}\n}}\n}}\n",
        mock.addr
    ))
    .await;
    let first = ask(running.addr, &get_close("/item")).await;
    let second = ask(running.addr, &get_close("/item")).await;
    assert!(first.contains("200") && first.contains("body"), "{first}");
    assert!(second.contains("200") && second.contains("body"), "{second}");
    let hits = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .len();
    assert_eq!(hits, 2, "ответ сохранился в кэш при proxy_buffering off");
    assert!(
        files_under(&dir.path().join("buffering-cache-off")).is_empty(),
        "появились файлы кэша при proxy_buffering off"
    );
    running.stop().await;
    mock.stop().await;
}

/// `proxy_request_buffering off`: обрыв клиента посреди потокового тела
/// закрывает соединение с апстримом.
#[tokio::test]
async fn proxy_request_buffering_off_client_abort_closes_upstream() {
    let seen = Arc::new(Mutex::new(Vec::<u8>::new()));
    let closed = Arc::new(AtomicBool::new(false));
    let seen_task = Arc::clone(&seen);
    let closed_task = Arc::clone(&closed);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        let mut tmp = [0u8; 4096];
        let mut leftover = Vec::new();
        loop {
            let n = socket.read(&mut tmp).await.unwrap();
            assert!(n > 0);
            head.extend_from_slice(&tmp[..n]);
            if let Some(pos) = head.windows(4).position(|part| part == b"\r\n\r\n") {
                leftover.extend_from_slice(&head[pos + 4..]);
                break;
            }
        }
        seen_task
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .extend_from_slice(&leftover);
        loop {
            match socket.read(&mut tmp).await {
                Ok(0) | Err(_) => break,
                Ok(n) => seen_task
                    .lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .extend_from_slice(&tmp[..n]),
            }
        }
        closed_task.store(true, Ordering::SeqCst);
    });
    let running = Running::boot(&conf(
        "proxy_request_buffering off;",
        &format!("proxy_pass http://{upstream};"),
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(
            b"POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 100\r\nConnection: close\r\n\r\nabc",
        )
        .await
        .unwrap();
    wait_until(
        || {
            seen.lock()
                .unwrap_or_else(|err| err.into_inner())
                .windows(3)
                .any(|part| part == b"abc")
        },
        "первые байты тела не дошли до апстрима",
    )
    .await;
    drop(client);
    wait_until(
        || closed.load(Ordering::SeqCst),
        "апстрим не закрыл соединение после обрыва клиента",
    )
    .await;
    running.stop().await;
    task.await.unwrap();
}

/// `proxy_request_buffering on`: chunked-тело, превысившее лимит уже после
/// вытеснения в temp-файл, даёт 413 и не оставляет temp-файл.
#[tokio::test]
async fn proxy_request_buffering_on_over_limit_cleans_spilled_temp_file() {
    let dir = tempfile::tempdir().unwrap();
    let temp = dir.path().join("proxy-temp");
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        false,
    )
    .await;
    let config = format!(
        "events {{ worker_connections 64; }}\nhttp {{\nclient_max_body_size 4k;\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\n{}\nproxy_request_buffering on;\nproxy_pass http://{};\n}}\n}}\n}}\n",
        small_buffers(&temp),
        mock.addr
    );
    let running = Running::boot(&config).await;
    let chunk = "a".repeat(1000);
    let mut request = String::from(
        "POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
    );
    request.push_str(&format!("{:x}\r\n{}\r\n", chunk.len(), chunk).repeat(5));
    request.push_str("0\r\n\r\n");
    let response = ask(running.addr, &request).await;
    assert!(response.contains("413"), "{response}");
    assert_eq!(mock.accepts.load(Ordering::SeqCst), 0);
    wait_until(
        || files_under(&temp).is_empty(),
        "temp-файл тела не удалён после 413",
    )
    .await;
    running.stop().await;
    mock.stop().await;
}

/// Обрыв клиента при буферизованном большом ответе прекращает фоновое
/// чтение и удаляет temp-файлы. Тело больше предельного TCP send buffer
/// (на Linux `tcp_wmem` max обычно 4 МиБ), поэтому пока клиент не читает,
/// ответ остаётся в temp-файле до обрыва.
#[tokio::test]
async fn proxy_buffering_on_client_abort_cleans_temp_files() {
    let dir = tempfile::tempdir().unwrap();
    let temp = dir.path().join("proxy-temp");
    let len = 8 * 1024 * 1024usize;
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    response.extend(std::iter::repeat_n(b'z', len));
    let leaked: &'static [u8] = Box::leak(response.into_boxed_slice());
    let mock = Mock::serve(leaked, false).await;
    let running = Running::boot(&conf(
        &format!(
            "{}\nproxy_buffering on;\nproxy_max_temp_file_size 16m;",
            small_buffers(&temp)
        ),
        &format!("proxy_pass http://{};", mock.addr),
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let (head, _) = read_head(&mut client).await;
    assert!(String::from_utf8_lossy(&head).contains("200 OK"));
    wait_until(
        || !files_under(&temp).is_empty(),
        "temp-файл не создан до обрыва",
    )
    .await;
    drop(client);
    wait_until(
        || files_under(&temp).is_empty(),
        "temp-файл не удалён после обрыва клиента",
    )
    .await;
    running.stop().await;
    mock.stop().await;
}

/// Обрыв клиента посреди входного тела после вытеснения в
/// `client_body_temp_path`: временный файл удаляется, апстрим не вызывается.
#[tokio::test]
async fn client_body_buffer_client_abort_cleans_temp_file() {
    let dir = tempfile::tempdir().unwrap();
    let temp = dir.path().join("client-temp");
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        false,
    )
    .await;
    let running = Running::boot(&conf(
        &format!(
            "client_body_buffer_size 1k;\nclient_body_temp_path \"{}\" 1 2;",
            temp_path_text(&temp)
        ),
        &format!("proxy_request_buffering on;\nproxy_pass http://{};", mock.addr),
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    let mut request = b"POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n".to_vec();
    request.extend(std::iter::repeat_n(b'a', 4096));
    client.write_all(&request).await.unwrap();
    wait_until(
        || !files_under(&temp).is_empty(),
        "temp-файл входного тела не создан до обрыва",
    )
    .await;
    assert_eq!(mock.accepts.load(Ordering::SeqCst), 0);
    drop(client);
    wait_until(
        || files_under(&temp).is_empty(),
        "temp-файл входного тела не удалён после обрыва клиента",
    )
    .await;
    running.stop().await;
    mock.stop().await;
}

/// Запись во временный каталог невозможна (путь — обычный файл): запрос
/// получает 500, апстрим не вызывается, новых файлов не появляется.
#[tokio::test]
async fn client_body_buffer_unwritable_temp_path_is_500_and_leaks_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let blocked = dir.path().join("blocked");
    std::fs::write(&blocked, b"not a directory").unwrap();
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        false,
    )
    .await;
    let running = Running::boot(&conf(
        &format!(
            "client_body_buffer_size 1k;\nclient_body_temp_path \"{}\" 1 2;",
            temp_path_text(&blocked)
        ),
        &format!("proxy_request_buffering on;\nproxy_pass http://{};", mock.addr),
    ))
    .await;
    let body = "a".repeat(4096);
    let response = ask(
        running.addr,
        &format!(
            "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        ),
    )
    .await;
    assert!(response.contains("500"), "{response}");
    assert_eq!(mock.accepts.load(Ordering::SeqCst), 0);
    assert!(blocked.is_file(), "путь temp не должен подменяться каталогом");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    running.stop().await;
    mock.stop().await;
}
