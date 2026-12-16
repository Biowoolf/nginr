fn cached_payload_with(status: u16, fresh_until: u64, body: &[u8]) -> Vec<u8> {
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    if let Ok(value) = HeaderValue::from_str(&body.len().to_string()) {
        headers.insert(header::CONTENT_LENGTH, value);
    }
    encode_entry(status, fresh_until, &headers, body).unwrap()
}

fn cached_payload(body: &[u8]) -> Vec<u8> {
    cached_payload_with(200, u64::MAX, body)
}

fn found_bytes(found: &Found) -> &[u8] {
    match &found.body {
        FoundBody::Bytes(bytes) => bytes,
        FoundBody::File(_) => panic!("ожидались буферизованные байты"),
    }
}

fn large_body(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|index| (index % 251) as u8 ^ seed).collect()
}

async fn boot_with_cache(text: &str) -> (Running, Arc<CacheZone>) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = crate::config::load(&path).unwrap();
    let zone = config
        .sites
        .iter()
        .flat_map(|site| site.locations.iter())
        .find_map(|location| {
            location
                .proxy
                .as_ref()
                .and_then(|proxy| proxy.cache.clone())
        })
        .expect("cache zone не найден в конфиге");
    let server = crate::server::Server::bind(config).await.unwrap();
    let addr = server.local_addr();
    let shutdown = CancellationToken::new();
    let token = shutdown.clone();
    let task = tokio::spawn(async move {
        server.serve(token).await.unwrap();
    });
    (
        Running {
            addr,
            shutdown,
            task,
        },
        zone,
    )
}

async fn stream_store_direct(zone: &Arc<CacheZone>, key: &str, body: Bytes, chunk: usize) {
    let hash = cache_hash(key);
    let path = zone.file_path(&hash).unwrap();
    let parent = path.parent().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&body.len().to_string()).unwrap(),
    );
    let header = encode_header(200, u64::MAX, &headers).unwrap();
    let total_size = header.len() as u64 + body.len() as u64;
    let serial = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{hash}.{}.{serial}.tmp", std::process::id()));
    let (tx, rx) = tokio::sync::mpsc::channel(STREAM_WRITE_QUEUE);
    let finalize = Arc::new(AtomicBool::new(false));
    let handle = tokio::spawn(run_stream_store(
        StreamSetup {
            zone: Arc::clone(zone),
            path,
            tmp,
            header,
            total_size,
            expected: Some(body.len() as u64),
            content_length_offset: None,
            ttl_ms: u64::MAX,
        },
        rx,
        Arc::clone(&finalize),
    ));
    let mut offset = 0;
    while offset < body.len() {
        let end = (offset + chunk).min(body.len());
        tx.send(body.slice(offset..end)).await.unwrap();
        offset = end;
    }
    finalize.store(true, Ordering::Release);
    drop(tx);
    handle.await.unwrap();
}

async fn stream_store_direct_unknown(zone: &Arc<CacheZone>, key: &str, body: Bytes, chunk: usize) {
    let hash = cache_hash(key);
    let path = zone.file_path(&hash).unwrap();
    let parent = path.parent().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_static("00000000000000000000"),
    );
    let header = encode_header(200, u64::MAX, &headers).unwrap();
    let content_length_offset = content_length_value_offset(&header).unwrap();
    let total_size = header.len() as u64;
    let serial = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{hash}.{}.{serial}.tmp", std::process::id()));
    let (tx, rx) = tokio::sync::mpsc::channel(STREAM_WRITE_QUEUE);
    let finalize = Arc::new(AtomicBool::new(false));
    let handle = tokio::spawn(run_stream_store(
        StreamSetup {
            zone: Arc::clone(zone),
            path,
            tmp,
            header,
            total_size,
            expected: None,
            content_length_offset: Some(content_length_offset),
            ttl_ms: u64::MAX,
        },
        rx,
        Arc::clone(&finalize),
    ));
    let mut offset = 0;
    while offset < body.len() {
        let end = (offset + chunk).min(body.len());
        if tx.send(body.slice(offset..end)).await.is_err() {
            break;
        }
        offset = end;
    }
    finalize.store(true, Ordering::Release);
    drop(tx);
    handle.await.unwrap();
}

async fn disk_entry_body(zone: &Arc<CacheZone>, key: &str) -> Vec<u8> {
    let path = zone.file_path(&cache_hash(key)).unwrap();
    let file = tokio::fs::File::open(&path).await.unwrap();
    let file_len = file.metadata().await.unwrap().len();
    let mut reader = BufReader::new(file);
    let header = read_entry_header(&mut reader).await.expect("cache header");
    let body_len = (file_len - header.body_offset) as usize;
    assert_eq!(
        declared_content_length(&header.headers),
        Some(Some(body_len as u64))
    );
    let mut body = vec![0u8; body_len];
    reader.read_exact(&mut body).await.unwrap();
    body
}

async fn disk_entry_body_from_file(cache_dir: &std::path::Path) -> Vec<u8> {
    let files = files_under(cache_dir);
    assert_eq!(files.len(), 1);
    let file = tokio::fs::File::open(&files[0]).await.unwrap();
    let file_len = file.metadata().await.unwrap().len();
    let mut reader = BufReader::new(file);
    let header = read_entry_header(&mut reader).await.expect("cache header");
    let body_len = (file_len - header.body_offset) as usize;
    assert_eq!(
        declared_content_length(&header.headers),
        Some(Some(body_len as u64))
    );
    let mut body = vec![0u8; body_len];
    reader.read_exact(&mut body).await.unwrap();
    body
}

fn chunked_response(body: &[u8], chunk: usize) -> Vec<u8> {
    let mut out =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    for part in body.chunks(chunk) {
        out.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
        out.extend_from_slice(part);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

#[tokio::test]
async fn cache_zone_async_store_lookup_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = CacheZone::open(
        "one".to_string(),
        1024 * 1024,
        root.clone(),
        Some(1024 * 1024),
        None,
        vec![2, 2],
    );
    let payload = cached_payload(b"roundtrip");
    zone.store("the-key", &payload).await;
    let found = zone.lookup("the-key", true).await.expect("cache hit");
    assert!(found.fresh);
    assert_eq!(found.status, 200);
    assert!(matches!(found.body, FoundBody::Bytes(_)));
    assert_eq!(found_bytes(&found), b"roundtrip");
    assert!(zone.lookup("missing", true).await.is_none());
    let path = zone.file_path(&cache_hash("the-key")).unwrap();
    assert!(path.starts_with(&root));
    assert!(tokio::fs::metadata(&path).await.is_ok());
    assert_hash_files(&root);
    let state = lock(&zone.state);
    assert_eq!(state.pending, 0);
    assert_eq!(state.entries.len(), 1);
    assert_eq!(state.total, payload.len() as u64);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_cache_store_and_lookup_never_expose_partial_entries() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let max = 64 * 1024;
    let zone = CacheZone::open(
        "one".to_string(),
        1024 * 1024,
        root.clone(),
        Some(max),
        None,
        vec![1, 2],
    );
    let payloads: Vec<Vec<u8>> = (0..4)
        .map(|index| {
            let body = vec![b'a' + index as u8; 2048 + index * 64];
            cached_payload(&body)
        })
        .collect();
    let mut tasks = Vec::new();
    for _round in 0..12 {
        for payload in &payloads {
            let zone = Arc::clone(&zone);
            let payload = payload.clone();
            tasks.push(tokio::spawn(async move {
                zone.store("shared", &payload).await;
            }));
        }
        let zone = Arc::clone(&zone);
        tasks.push(tokio::spawn(async move {
            for _ in 0..24 {
                if let Some(found) = zone.lookup("shared", true).await {
                    let body = found_bytes(&found);
                    let len = body.len();
                    assert!(
                        matches!(len, 2048 | 2112 | 2176 | 2240),
                        "частичное тело: {len}"
                    );
                    let first = body[0];
                    assert!(
                        body.iter().all(|byte| *byte == first),
                        "смешанное тело: {len} байт"
                    );
                }
                tokio::task::yield_now().await;
            }
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    let found = zone
        .lookup("shared", true)
        .await
        .expect("запись должна остаться");
    assert!(matches!(
        found_bytes(&found).len(),
        2048 | 2112 | 2176 | 2240
    ));
    let files = files_under(&root);
    assert_hash_files(&root);
    let on_disk: u64 = files
        .iter()
        .map(|path| std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0))
        .sum();
    let state = lock(&zone.state);
    assert_eq!(state.pending, 0);
    assert_eq!(state.entries.len(), files.len());
    // При параллельной записи одного ключа rename и commit разных store
    // могут перемежаться: индекс отражает последний commit, а файл —
    // последний rename. Оба значения обязаны быть одним из записанных
    // полных entry, а не частичной записью.
    assert!(payloads
        .iter()
        .any(|payload| payload.len() as u64 == on_disk));
    assert!(payloads
        .iter()
        .any(|payload| payload.len() as u64 == state.total));
    assert!(state.total <= max);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_cache_stores_respect_max_size() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let max = 4096;
    let zone = CacheZone::open(
        "one".to_string(),
        1024 * 1024,
        root.clone(),
        Some(max),
        None,
        vec![1, 1],
    );
    let mut tasks = Vec::new();
    for index in 0..32usize {
        let zone = Arc::clone(&zone);
        tasks.push(tokio::spawn(async move {
            let body = vec![b'x'; 600 + index % 5 * 20];
            let payload = cached_payload(&body);
            zone.store(&format!("key-{index}"), &payload).await;
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    let files = files_under(&root);
    assert_hash_files(&root);
    let on_disk: u64 = files
        .iter()
        .map(|path| std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0))
        .sum();
    assert!(on_disk <= max, "кэш вырос до {on_disk}");
    let state = lock(&zone.state);
    assert_eq!(state.pending, 0);
    assert_eq!(state.entries.len(), files.len());
    assert_eq!(state.total, on_disk);
    assert!(state.total <= max);
}

#[tokio::test]
async fn cache_zone_scans_existing_files_before_eviction() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = CacheZone::open(
        "one".to_string(),
        1024 * 1024,
        root.clone(),
        Some(3000),
        None,
        vec![2],
    );
    let old = cached_payload(&vec![b'o'; 2200]);
    let old_path = zone.file_path(&cache_hash("old")).unwrap();
    tokio::fs::create_dir_all(old_path.parent().unwrap())
        .await
        .unwrap();
    tokio::fs::write(&old_path, &old).await.unwrap();
    let new = cached_payload(&vec![b'n'; 2200]);
    zone.store("new", &new).await;
    assert!(zone.lookup("old", true).await.is_none());
    assert!(zone.lookup("new", true).await.is_some());
    assert!(!old_path.exists());
    assert_hash_files(&root);
    let state = lock(&zone.state);
    assert_eq!(state.pending, 0);
    assert_eq!(state.entries.len(), 1);
    assert_eq!(state.total, new.len() as u64);
}

#[tokio::test]
async fn cache_hits_stream_large_bodies_and_keep_small_buffered() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = CacheZone::open(
        "one".to_string(),
        CACHE_STREAM_THRESHOLD,
        root,
        Some(8 * 1024 * 1024),
        None,
        vec![2],
    );
    let small: &[u8] = b"small-body";
    zone.store("small", &cached_payload(small)).await;
    let found = zone.lookup("small", true).await.expect("small hit");
    assert!(matches!(found.body, FoundBody::Bytes(_)));
    assert_eq!(found.body_len, small.len() as u64);
    let response = response_from_cache(found, &Method::GET);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_LENGTH)
            .unwrap()
            .to_str()
            .unwrap(),
        small.len().to_string()
    );
    let got = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&got[..], small);

    let threshold = vec![b'b'; CACHE_STREAM_THRESHOLD as usize];
    zone.store("at-threshold", &cached_payload(&threshold))
        .await;
    let found = zone
        .lookup("at-threshold", true)
        .await
        .expect("threshold hit");
    assert!(matches!(found.body, FoundBody::Bytes(_)));
    let got = response_from_cache(found, &Method::GET)
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(&got[..], &threshold[..]);

    let body = large_body(CACHE_STREAM_THRESHOLD as usize * 4 + 123, 7);
    let payload = cached_payload(&body);
    zone.store("large", &payload).await;
    let found = zone.lookup("large", true).await.expect("large hit");
    assert_eq!(found.body_len, body.len() as u64);
    assert!(
        matches!(found.body, FoundBody::File(_)),
        "большое тело должно идти потоком"
    );
    let response = response_from_cache(found, &Method::GET);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_LENGTH)
            .unwrap()
            .to_str()
            .unwrap(),
        body.len().to_string()
    );
    let got = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(got.len(), body.len());
    assert_eq!(&got[..], &body[..]);

    let over = large_body(CACHE_STREAM_THRESHOLD as usize + 1, 11);
    zone.store("over", &cached_payload(&over)).await;
    let found = zone.lookup("over", true).await.expect("over threshold hit");
    assert!(matches!(found.body, FoundBody::File(_)));
    let got = response_from_cache(found, &Method::GET)
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(&got[..], &over[..]);
}

#[tokio::test]
async fn cache_large_head_returns_empty_body_without_streaming() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = CacheZone::open(
        "one".to_string(),
        CACHE_STREAM_THRESHOLD,
        root,
        Some(4 * 1024 * 1024),
        None,
        vec![1],
    );
    let body = large_body(300 * 1024, 3);
    zone.store("large", &cached_payload(&body)).await;

    let head = zone.lookup("large", false).await.expect("head hit");
    assert_eq!(head.body_len, body.len() as u64);
    match &head.body {
        FoundBody::Bytes(bytes) => assert!(bytes.is_empty()),
        FoundBody::File(_) => panic!("HEAD не должен открывать поток тела"),
    }
    let response = response_from_cache(head, &Method::HEAD);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_LENGTH)
            .unwrap()
            .to_str()
            .unwrap(),
        body.len().to_string()
    );
    let got = response.into_body().collect().await.unwrap().to_bytes();
    assert!(got.is_empty());

    let found = zone.lookup("large", true).await.expect("get hit");
    assert!(matches!(found.body, FoundBody::File(_)));
    let response = response_from_cache(found, &Method::HEAD);
    let length = response
        .headers()
        .get(header::CONTENT_LENGTH)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let got = response.into_body().collect().await.unwrap().to_bytes();
    assert!(got.is_empty());
    assert_eq!(length, body.len().to_string());
}

#[tokio::test]
async fn cache_large_stream_survives_delete_and_replace_after_lookup() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = CacheZone::open(
        "one".to_string(),
        CACHE_STREAM_THRESHOLD,
        root,
        Some(8 * 1024 * 1024),
        None,
        vec![1],
    );
    let body = large_body(384 * 1024 + 7, 5);
    zone.store("large", &cached_payload(&body)).await;
    let found = zone.lookup("large", true).await.expect("large hit");
    assert!(matches!(found.body, FoundBody::File(_)));
    let path = zone.file_path(&cache_hash("large")).unwrap();
    let _ = tokio::fs::remove_file(&path).await;
    let got = response_from_cache(found, &Method::GET)
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(&got[..], &body[..]);

    zone.store("large", &cached_payload(&body)).await;
    let found = zone.lookup("large", true).await.expect("second hit");
    let replacement = large_body(300 * 1024, 9);
    zone.store("large", &cached_payload(&replacement)).await;
    let got = response_from_cache(found, &Method::GET)
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(
        &got[..],
        &body[..],
        "открытый поток не должен смешиваться с новой записью"
    );
}

#[tokio::test]
async fn truncated_cache_entry_is_rejected_and_short_stream_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = CacheZone::open(
        "one".to_string(),
        CACHE_STREAM_THRESHOLD,
        root,
        Some(4 * 1024 * 1024),
        None,
        vec![1],
    );
    let body = large_body(200 * 1024, 2);
    let payload = cached_payload(&body);
    zone.store("large", &payload).await;
    let path = zone.file_path(&cache_hash("large")).unwrap();
    let file = tokio::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .await
        .unwrap();
    file.set_len(payload.len() as u64 - 1000).await.unwrap();
    drop(file);
    assert!(
        zone.lookup("large", true).await.is_none(),
        "усечённая запись не должна отдаваться"
    );

    let short_path = dir.path().join("short");
    tokio::fs::write(&short_path, b"short").await.unwrap();
    let short_file = tokio::fs::File::open(&short_path).await.unwrap();
    let short_body = CacheFileBody::new(BufReader::new(short_file), 10);
    let err = match short_body.collect().await {
        Ok(_) => panic!("усечённый поток не должен завершиться успешно"),
        Err(err) => err,
    };
    assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_large_cache_hits_stream_complete_bodies() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = CacheZone::open(
        "one".to_string(),
        CACHE_STREAM_THRESHOLD,
        root,
        Some(8 * 1024 * 1024),
        None,
        vec![2, 2],
    );
    let expected = Arc::new(large_body(512 * 1024 + 17, 13));
    let payload = cached_payload(&expected);
    zone.store("large", &payload).await;
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let zone = Arc::clone(&zone);
        let expected = Arc::clone(&expected);
        tasks.push(tokio::spawn(async move {
            for _ in 0..3 {
                let found = zone.lookup("large", true).await.expect("large hit");
                assert!(matches!(found.body, FoundBody::File(_)));
                let response = response_from_cache(found, &Method::GET);
                let length = response
                    .headers()
                    .get(header::CONTENT_LENGTH)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_string();
                assert_eq!(length, expected.len().to_string());
                let got = response.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(got.len(), expected.len());
                assert_eq!(&got[..], expected.as_slice());
            }
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
}

#[tokio::test]
async fn stage10_large_cache_hit_streams_end_to_end() {
    let size = 256 * 1024 + 37;
    let body: Vec<u8> = (0..size).map(|index| b'a' + (index % 26) as u8).collect();
    let mut response =
        format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n")
            .into_bytes();
    response.extend_from_slice(&body);
    let mock = Mock::run(move |mut socket, hits| {
        let response = response.clone();
        async move {
            if let Some((head, _)) = read_message(&mut socket).await {
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
                let _ = socket.write_all(&response).await;
            }
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:64k max_size=2m;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
    for _ in 0..2 {
        let response = ask(running.addr, &get_close("/big")).await;
        let split = response.find("\r\n\r\n").expect("нет заголовков ответа");
        let head = &response[..split];
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert!(
            head.to_ascii_lowercase()
                .contains(&format!("content-length: {size}")),
            "{head}"
        );
        assert_eq!(response.len() - split - 4, size);
        assert_eq!(&response.as_bytes()[split + 4..], body.as_slice());
    }
    let hits = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .len();
    assert_eq!(hits, 1, "второй запрос должен был обслужить кэш");
    running.stop().await;
    mock.stop().await;
    let _ = dir;
}

#[tokio::test]
async fn use_temp_path_on_publishes_streamed_entry_and_cleans_temp() {
    let size = 2 * 1024 * 1024 + 123;
    // Тело строго ASCII: `ask` читает ответ как String, не-ASCII байты
    // потерялись бы при lossy-конвертации UTF-8.
    let body: Vec<u8> = (0..size).map(|index| b'a' + (index % 26) as u8).collect();
    let mut response =
        format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n")
            .into_bytes();
    response.extend_from_slice(&body);
    let mock = Mock::run(move |mut socket, hits| {
        let response = response.clone();
        async move {
            if let Some((head, _)) = read_message(&mut socket).await {
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
                let _ = socket.write_all(&response).await;
            }
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let temp = dir.path().join("temp");
    let temp_text = temp.display().to_string().replace('\\', "/");
    // use_temp_path по умолчанию on: запись идёт через proxy_temp_path,
    // в каталог кэша entry попадает одним rename по завершении записи.
    let (running, zone) = boot_with_cache(&format!(
        "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_temp_path {temp_text} 1 2;\nproxy_cache_path {cache} keys_zone=one:2m max_size=4m;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
        mock.addr
    ))
    .await;
    for _ in 0..2 {
        let response = ask(running.addr, &get_close("/use-temp")).await;
        let split = response.find("\r\n\r\n").expect("нет заголовков ответа");
        let head = &response[..split];
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert_eq!(response.len() - split - 4, size);
        assert_eq!(&response.as_bytes()[split + 4..], body.as_slice());
    }
    let hits = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .len();
    assert_eq!(hits, 1, "второй запрос должен был обслужить кэш");
    let stats = zone.stats();
    assert_eq!(stats.disk_hits, 1);
    assert_eq!(stats.hot_inserted, 0);
    {
        let state = lock(&zone.state);
        assert_eq!(state.pending, 0);
        assert_eq!(state.entries.len(), 1);
    }
    let cache_dir = dir.path().join("cache");
    let files = files_under(&cache_dir);
    assert_eq!(files.len(), 1, "в кэше должна остаться только entry");
    assert_hash_files(&cache_dir);
    // temp-каталог создан proxy_temp_path и не содержит осевших tmp-файлов.
    assert!(temp.is_dir(), "proxy_temp_path не использован");
    assert!(
        files_under(&temp).is_empty(),
        "в temp-каталоге остались временные файлы"
    );
    running.stop().await;
    mock.stop().await;
}

