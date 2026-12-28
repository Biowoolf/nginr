fn get_close(path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
}

fn cache_root(name: &str) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(name);
    let text = path.display().to_string().replace('\\', "/");
    (dir, text)
}

fn files_under(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else {
                out.push(path);
            }
        }
    }
    walk(dir, &mut out);
    out
}

fn assert_hash_files(cache: &std::path::Path) {
    let files = files_under(cache);
    assert!(!files.is_empty(), "кэш пуст");
    for path in files {
        let name = path
            .file_name()
            .and_then(|item| item.to_str())
            .unwrap_or("");
        assert!(
            name.len() == 64 && name.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "{name}"
        );
        assert!(path.starts_with(cache), "{}", path.display());
    }
}

#[tokio::test]
async fn stage10_cache_hits_and_stays_inside_hash_files() {
    let (dir, cache) = cache_root("cache");
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody",
        false,
    )
    .await;
    let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:1m max_size=1m;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
    let first = ask(running.addr, &get_close("/item")).await;
    let second = ask(running.addr, &get_close("/item")).await;
    assert!(first.contains("200") && first.contains("body"), "{first}");
    assert!(second.contains("body"), "{second}");
    let hits = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .len();
    assert_eq!(hits, 1);
    assert_hash_files(&dir.path().join("cache"));
    let outside = ask(running.addr, &get_close("/../../outside")).await;
    assert!(outside.contains("400"), "{outside}");
    let encoded = ask(running.addr, &get_close("/foo/%2e%2e/%2e%2e/secret")).await;
    assert!(encoded.contains("400"), "{encoded}");
    for path in files_under(dir.path()) {
        assert!(
            path.starts_with(dir.path().join("cache")),
            "файл вне кэша: {}",
            path.display()
        );
        let name = path
            .file_name()
            .and_then(|item| item.to_str())
            .unwrap_or("");
        assert!(
            name.len() == 64 && name.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "{name}"
        );
        assert!(!name.contains(".."), "{name}");
    }
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn stage10_max_size_drops_older_entry() {
    let (dir, cache) = cache_root("cache");
    let body = "x".repeat(2000);
    let response =
        format!("HTTP/1.1 200 OK\r\nContent-Length: 2000\r\nConnection: close\r\n\r\n{body}");
    let bytes = response.into_bytes();
    let mock = Mock::run(move |mut socket, hits| {
        let bytes = bytes.clone();
        async move {
            if let Some((head, _)) = read_message(&mut socket).await {
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
                let _ = socket.write_all(&bytes).await;
            }
        }
    })
    .await;
    let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:1 max_size=3000;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
    let _ = ask(running.addr, &get_close("/a")).await;
    let _ = ask(running.addr, &get_close("/b")).await;
    let files = files_under(&dir.path().join("cache"));
    let total: u64 = files
        .iter()
        .map(|path| std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0))
        .sum();
    assert!(total <= 3000, "кэш вырос до {total}");
    assert_hash_files(&dir.path().join("cache"));
    let _ = ask(running.addr, &get_close("/a")).await;
    let hits = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .len();
    assert_eq!(hits, 3, "старая запись должна была уйти");
    running.stop().await;
    mock.stop().await;
}


#[tokio::test]
async fn stage10_skips_uncacheable_and_serves_head_from_get() {
    let mock = Mock::run(|mut socket, hits| async move {
            let Some((head, _)) = read_message(&mut socket).await else {
                return;
            };
            hits.lock().unwrap_or_else(|err| err.into_inner()).push(head.clone());
            let response: &[u8] = if head.starts_with("GET /cookie") {
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nSet-Cookie: a=b\r\nConnection: close\r\n\r\nok"
            } else if head.starts_with("GET /nostore") {
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nCache-Control: no-store\r\nConnection: close\r\n\r\nns"
            } else if head.starts_with("GET /priv") {
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nCache-Control: private\r\nConnection: close\r\n\r\npr"
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody"
            };
            let _ = socket.write_all(response).await;
        })
        .await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:1m;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
    let _ = ask(running.addr, &get_close("/item")).await;
    let head = ask(
        running.addr,
        "HEAD /item HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(head.contains("200"), "{head}");
    assert!(!head.contains("body"), "{head}");
    let _ = ask(running.addr, &get_close("/cookie")).await;
    let _ = ask(running.addr, &get_close("/cookie")).await;
    let _ = ask(running.addr, &get_close("/nostore")).await;
    let _ = ask(running.addr, &get_close("/nostore")).await;
    let _ = ask(running.addr, &get_close("/priv")).await;
    let _ = ask(running.addr, &get_close("/priv")).await;
    let _ = ask(
        running.addr,
        "GET /auth HTTP/1.1\r\nHost: t\r\nAuthorization: secret\r\nConnection: close\r\n\r\n",
    )
    .await;
    let _ = ask(
        running.addr,
        "GET /auth HTTP/1.1\r\nHost: t\r\nAuthorization: secret\r\nConnection: close\r\n\r\n",
    )
    .await;
    let hits = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    let count = |prefix: &str| hits.iter().filter(|item| item.starts_with(prefix)).count();
    assert_eq!(count("GET /item"), 1);
    assert_eq!(count("HEAD /item"), 0);
    assert_eq!(count("GET /cookie"), 2);
    assert_eq!(count("GET /nostore"), 2);
    assert_eq!(count("GET /priv"), 2);
    assert_eq!(count("GET /auth"), 2);
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_revalidate_without_validators_stays_plain() {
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
            let body = format!("plain-{n}");
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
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
             proxy_cache_valid 200 1s;\n\
             proxy_cache_key $uri;\n\
             proxy_cache_revalidate on;\n\
             add_header X-Cache-Status $upstream_cache_status always;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let first = ask(running.addr, &get_close("/plain")).await;
    assert!(first.ends_with("plain-1"), "{first}");
    sleep(Duration::from_millis(1100)).await;
    let second = ask(running.addr, &get_close("/plain")).await;
    assert_eq!(response_status(&second), 200, "{second}");
    assert!(second.ends_with("plain-2"), "{second}");
    assert_eq!(
        response_header_values(&second, "x-cache-status"),
        vec!["EXPIRED"],
        "{second}"
    );
    let seen = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    assert_eq!(seen.len(), 2, "{seen:?}");
    let second_head = seen[1].to_ascii_lowercase();
    assert!(
        !second_head.contains("if-none-match") && !second_head.contains("if-modified-since"),
        "без валидаторов запрос должен быть обычным: {second_head}"
    );
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_isolates_query_and_vary_and_skips_authorization() {
    let mock = Mock::run(|mut socket, hits| async move {
        let Some((head, _)) = read_message(&mut socket).await else {
            return;
        };
        hits.lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(head.clone());
        let gzip = head.to_ascii_lowercase().contains("accept-encoding: gzip");
        let body = if gzip { "gzip-body" } else { "plain-body" };
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nVary: Accept-Encoding\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = socket.write_all(response.as_bytes()).await;
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!("proxy_cache one;\nproxy_pass http://{};", mock.addr),
    ))
    .await;
    let plain = ask(
        running.addr,
        "GET /item?x=1 HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(plain.ends_with("plain-body"), "{plain}");
    assert!(
        !plain.to_ascii_lowercase().contains("x-nginr-cache-vary"),
        "{plain}"
    );
    let plain_again = ask(
        running.addr,
        "GET /item?x=1 HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(plain_again.ends_with("plain-body"), "{plain_again}");
    let gzip = ask(
        running.addr,
        "GET /item?x=1 HTTP/1.1\r\nHost: a\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(gzip.ends_with("gzip-body"), "{gzip}");
    let gzip_again = ask(
        running.addr,
        "GET /item?x=1 HTTP/1.1\r\nHost: a\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(gzip_again.ends_with("gzip-body"), "{gzip_again}");
    let plain_third = ask(
        running.addr,
        "GET /item?x=1 HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(plain_third.ends_with("plain-body"), "{plain_third}");
    let other_query = ask(
        running.addr,
        "GET /item?x=2 HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(other_query.ends_with("plain-body"), "{other_query}");
    let _ = ask(
        running.addr,
        "GET /auth HTTP/1.1\r\nHost: a\r\nAuthorization: one\r\nConnection: close\r\n\r\n",
    )
    .await;
    let _ = ask(
        running.addr,
        "GET /auth HTTP/1.1\r\nHost: a\r\nAuthorization: two\r\nConnection: close\r\n\r\n",
    )
    .await;
    let hits = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    let count = |prefix: &str| hits.iter().filter(|item| item.starts_with(prefix)).count();
    assert_eq!(count("GET /item?x=1"), 2, "{hits:?}");
    assert_eq!(count("GET /item?x=2"), 1, "{hits:?}");
    assert_eq!(count("GET /auth"), 2, "{hits:?}");
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_isolates_multiple_vary_headers() {
    let mock = Mock::run(|mut socket, hits| async move {
        let Some((head, _)) = read_message(&mut socket).await else {
            return;
        };
        hits.lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(head.clone());
        let lower = head.to_ascii_lowercase();
        let body = if lower.contains("accept-language: fr") {
            "french-body"
        } else {
            "english-body"
        };
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nVary: Accept-Encoding\r\nVary: Accept-Language\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = socket.write_all(response.as_bytes()).await;
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!("proxy_cache one;\nproxy_pass http://{};", mock.addr),
    ))
    .await;
    let first = ask(
        running.addr,
        "GET /vary2 HTTP/1.1\r\nHost: a\r\nAccept-Encoding: gzip\r\nAccept-Language: en\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(first.ends_with("english-body"), "{first}");
    let second = ask(
        running.addr,
        "GET /vary2 HTTP/1.1\r\nHost: a\r\nAccept-Encoding: gzip\r\nAccept-Language: fr\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(second.ends_with("french-body"), "{second}");
    let hits = mock
        .hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    assert_eq!(hits.len(), 2, "{hits:?}");
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}
