#[tokio::test]
async fn streaming_chunked_large_miss_caches_with_rewritten_content_length() {
    let size = 2 * 1024 * 1024 + 123;
    let body: Vec<u8> = (0..size).map(|index| b'a' + (index % 26) as u8).collect();
    let response = chunked_response(&body, 16 * 1024);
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
    let (running, zone) = boot_with_cache(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:2m max_size=4m;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
    for pass in 0..2 {
        let response = ask(running.addr, &get_close("/chunked")).await;
        let split = response.find("\r\n\r\n").expect("нет заголовков ответа");
        let head = &response[..split];
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        if pass == 1 {
            assert!(
                head.to_ascii_lowercase()
                    .contains(&format!("content-length: {size}")),
                "{head}"
            );
        }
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
    assert_eq!(stats.hot_hits, 0);
    assert_eq!(stats.hot_entries, 0);
    assert_eq!(stats.hot_inserted, 0);
    assert_eq!(stats.hot_bytes, 0);
    let (path, total) = {
        let state = lock(&zone.state);
        assert_eq!(state.pending, 0);
        assert_eq!(state.entries.len(), 1);
        (state.entries.keys().next().unwrap().clone(), state.total)
    };
    let cache_dir = dir.path().join("cache");
    let files = files_under(&cache_dir);
    assert_eq!(files.len(), 1);
    assert_hash_files(&cache_dir);
    let meta = tokio::fs::metadata(&path).await.unwrap();
    assert_eq!(total, meta.len());
    let file = tokio::fs::File::open(&path).await.unwrap();
    let file_len = file.metadata().await.unwrap().len();
    let mut reader = BufReader::new(file);
    let entry = read_entry_header(&mut reader).await.expect("entry header");
    assert_eq!(file_len - entry.body_offset, size as u64);
    assert_eq!(
        declared_content_length(&entry.headers),
        Some(Some(size as u64))
    );
    let mut cached = vec![0u8; size];
    reader.read_exact(&mut cached).await.unwrap();
    assert_eq!(cached, body);
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn streaming_chunked_small_is_cached_on_disk_then_warms_hot() {
    let size = 4096;
    let body: Vec<u8> = (0..size).map(|index| b'a' + (index % 26) as u8).collect();
    let response = chunked_response(&body, 512);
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
    let (running, zone) = boot_with_cache(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:1m max_size=1m;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
    for pass in 0..3 {
        let response = ask(running.addr, &get_close("/small-chunked")).await;
        let split = response.find("\r\n\r\n").expect("нет заголовков ответа");
        assert!(response[..split].starts_with("HTTP/1.1 200"));
        if pass > 0 {
            assert!(
                response[..split]
                    .to_ascii_lowercase()
                    .contains(&format!("content-length: {size}")),
                "{}",
                &response[..split]
            );
        }
        assert_eq!(&response.as_bytes()[split + 4..], body.as_slice());
    }
    let hits = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .len();
    assert_eq!(hits, 1);
    let stats = zone.stats();
    assert_eq!(stats.disk_hits, 1);
    assert_eq!(stats.hot_hits, 1);
    assert_eq!(stats.hot_inserted, 1);
    assert_eq!(stats.hot_entries, 1);
    assert_eq!(stats.hot_bytes, size as u64);
    assert_eq!(
        disk_entry_body_from_file(&dir.path().join("cache")).await,
        body
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn streaming_chunked_truncated_upstream_does_not_commit() {
    let partial = vec![b'q'; 128 * 1024];
    let mut response =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    response.extend_from_slice(format!("{:x}\r\n", partial.len()).as_bytes());
    response.extend_from_slice(&partial);
    response.extend_from_slice(b"\r\n");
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
    let (running, zone) = boot_with_cache(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:2m max_size=4m;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
    let _ = ask(running.addr, &get_close("/chunked-truncated")).await;
    let cache_dir = dir.path().join("cache");
    let cleaned = timeout(Duration::from_secs(5), async {
        loop {
            let clean = {
                let state = lock(&zone.state);
                state.pending == 0 && state.total == 0 && state.entries.is_empty()
            };
            if clean && files_under(&cache_dir).is_empty() {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        cleaned.is_ok(),
        "усечённый chunked upstream оставил tmp или учёт"
    );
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
async fn streaming_chunked_client_abort_cleans_tmp_and_reservation() {
    let header =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    let mock = Mock::run(move |mut socket, hits| {
        let header = header.clone();
        async move {
            if let Some((head, _)) = read_message(&mut socket).await {
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
                if socket.write_all(&header).await.is_err() {
                    return;
                }
                let chunk = vec![b'z'; 16 * 1024];
                let total = 2 * 1024 * 1024;
                let mut sent = 0;
                while sent < total {
                    let take = (total - sent).min(chunk.len());
                    let prefix = format!("{:x}\r\n", take);
                    if socket.write_all(prefix.as_bytes()).await.is_err()
                        || socket.write_all(&chunk[..take]).await.is_err()
                        || socket.write_all(b"\r\n").await.is_err()
                    {
                        break;
                    }
                    sent += take;
                    sleep(Duration::from_millis(1)).await;
                }
                let _ = socket.write_all(b"0\r\n\r\n").await;
            }
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let (running, zone) = boot_with_cache(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:2m max_size=4m use_temp_path=off;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(get_close("/chunked-abort").as_bytes())
        .await
        .unwrap();
    let mut head = Vec::new();
    let mut tmp = [0u8; 1024];
    timeout(Duration::from_secs(3), async {
        loop {
            if head.windows(4).any(|part| part == b"\r\n\r\n") {
                break;
            }
            let n = client.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            head.extend_from_slice(&tmp[..n]);
        }
    })
    .await
    .expect("заголовки ответа не пришли");
    assert!(
        String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&head)
    );
    let cache_dir = dir.path().join("cache");
    let started = timeout(Duration::from_secs(3), async {
        loop {
            let pending = lock(&zone.state).pending;
            let has_tmp = files_under(&cache_dir).iter().any(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.ends_with(".tmp"))
            });
            if pending > 0 || has_tmp {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(started.is_ok(), "потоковая chunked-запись не началась");
    drop(client);
    let cleaned = timeout(Duration::from_secs(5), async {
        loop {
            let clean = {
                let state = lock(&zone.state);
                state.pending == 0 && state.total == 0 && state.entries.is_empty()
            };
            if clean && files_under(&cache_dir).is_empty() {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        cleaned.is_ok(),
        "tmp/pending не очищены после обрыва chunked-клиента"
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn streaming_chunked_over_max_size_passes_through_without_cache() {
    let size = 64 * 1024;
    let body: Vec<u8> = (0..size).map(|index| b'a' + (index % 26) as u8).collect();
    let response = chunked_response(&body, 16 * 1024);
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
    let (running, zone) = boot_with_cache(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:2m max_size=3000;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
    let cache_dir = dir.path().join("cache");
    for _ in 0..2 {
        let response = ask(running.addr, &get_close("/chunked-over")).await;
        let split = response.find("\r\n\r\n").expect("нет заголовков ответа");
        assert!(response[..split].starts_with("HTTP/1.1 200"));
        assert_eq!(&response.as_bytes()[split + 4..], body.as_slice());
        let cleaned = timeout(Duration::from_secs(5), async {
            loop {
                let clean = {
                    let state = lock(&zone.state);
                    state.pending == 0 && state.total == 0 && state.entries.is_empty()
                };
                if clean && files_under(&cache_dir).is_empty() {
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(cleaned.is_ok(), "chunked > max_size оставил tmp или учёт");
    }
    let hits = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .len();
    assert_eq!(hits, 2, "chunked больше max_size не должен кэшироваться");
    assert_eq!(zone.stats().hot_entries, 0);
    running.stop().await;
    mock.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn streaming_chunked_concurrent_same_key_never_corrupts_entry() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = CacheZone::open(
        "one".to_string(),
        2 * 1024 * 1024,
        root.clone(),
        Some(16 * 1024 * 1024),
        None,
        vec![1],
    );
    let size = CACHE_HOT_MAX_ENTRY as usize + 4096;
    let variants: Vec<Bytes> = (0..4)
        .map(|seed| Bytes::from(large_body(size, seed)))
        .collect();
    let mut tasks = Vec::new();
    for _round in 0..2 {
        for body in &variants {
            let zone = Arc::clone(&zone);
            let body = body.clone();
            tasks.push(tokio::spawn(async move {
                stream_store_direct_unknown(&zone, "shared", body, 64 * 1024).await;
            }));
        }
    }
    for task in tasks {
        task.await.unwrap();
    }
    assert_eq!(zone.stats().hot_entries, 0);
    let bytes = disk_entry_body(&zone, "shared").await;
    assert_eq!(bytes.len(), size);
    assert!(
        variants.iter().any(|body| &body[..] == bytes.as_slice()),
        "частичная или смешанная chunked-запись"
    );
    {
        let state = lock(&zone.state);
        assert_eq!(state.pending, 0);
        assert_eq!(state.entries.len(), 1);
        assert_eq!(
            state.total,
            state.entries.values().map(|file| file.len).sum::<u64>()
        );
    }
    assert_hash_files(&root);
    let found = zone.lookup("shared", true).await.expect("streaming hit");
    assert!(matches!(found.body, FoundBody::File(_)));
    let got = response_from_cache(found, &Method::GET)
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert!(variants.iter().any(|body| body[..] == got[..]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn streaming_chunked_concurrent_different_keys_respect_max_size() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let max = 4 * 1024 * 1024;
    let zone = CacheZone::open(
        "one".to_string(),
        2 * 1024 * 1024,
        root.clone(),
        Some(max),
        None,
        vec![1, 1],
    );
    let size = CACHE_HOT_MAX_ENTRY as usize + 4096;
    let entries: Vec<(String, Bytes)> = (0..6u8)
        .map(|seed| {
            (
                format!("key-{seed}"),
                Bytes::from(large_body(size, 80 + seed)),
            )
        })
        .collect();
    let mut tasks = Vec::new();
    for (key, body) in &entries {
        let zone = Arc::clone(&zone);
        let key = key.clone();
        let body = body.clone();
        tasks.push(tokio::spawn(async move {
            stream_store_direct_unknown(&zone, &key, body, 64 * 1024).await;
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    let clean_files = timeout(Duration::from_secs(5), async {
        loop {
            let files = files_under(&root);
            let clean = files.iter().all(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| {
                        name.len() == 64 && name.bytes().all(|byte| byte.is_ascii_hexdigit())
                    })
            });
            if clean {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(clean_files.is_ok(), "tmp-файлы не удалены после гонки");
    let files = files_under(&root);
    assert_hash_files(&root);
    let on_disk: u64 = files
        .iter()
        .map(|path| std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0))
        .sum();
    assert!(on_disk <= max, "кэш вырос до {on_disk}");
    {
        let state = lock(&zone.state);
        assert_eq!(state.pending, 0);
        assert_eq!(state.entries.len(), files.len());
        assert_eq!(state.total, on_disk);
        assert!(state.total <= max);
    }
    assert_eq!(zone.stats().hot_entries, 0);
    for (key, body) in &entries {
        let path = zone.file_path(&cache_hash(key)).unwrap();
        if tokio::fs::metadata(&path).await.is_ok() {
            let got = disk_entry_body(&zone, key).await;
            assert_eq!(got.len(), size);
            assert_eq!(got.as_slice(), &body[..]);
        }
    }
}
