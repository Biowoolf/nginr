fn trace_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn trace_spans(capture: &trace::Capture) -> Vec<trace::SpanData> {
    lock(capture)
        .iter()
        .flat_map(|batch| batch.spans.iter().cloned())
        .collect()
}

fn trace_str<'a>(span: &'a trace::SpanData, key: &str) -> Option<&'a str> {
    span.attributes.iter().find_map(|attribute| {
        (attribute.key == key).then_some(match &attribute.value {
            trace::AttributeValue::Str(value) => value.as_str(),
            _ => "",
        })
    })
}

fn trace_int(span: &trace::SpanData, key: &str) -> Option<i64> {
    span.attributes.iter().find_map(|attribute| {
        (attribute.key == key).then_some(match &attribute.value {
            trace::AttributeValue::Int(value) => *value,
            _ => i64::MIN,
        })
    })
}

fn trace_bool(span: &trace::SpanData, key: &str) -> Option<bool> {
    span.attributes.iter().find_map(|attribute| {
        (attribute.key == key).then_some(match &attribute.value {
            trace::AttributeValue::Bool(value) => *value,
            _ => false,
        })
    })
}

fn direct_proxy(text: &str) -> (Proxy, LocationKind) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = crate::config::load(&path).unwrap();
    let location = &config.sites[0].locations[0];
    (
        location.proxy.clone().expect("proxy location"),
        location.kind.clone(),
    )
}

fn direct_ctx(cache_key: Option<&str>) -> Ctx {
    Ctx {
        peer: "127.0.0.1:40000".parse().unwrap(),
        max_body: 1024 * 1024,
        max_header: 64 * 1024,
        client_body: crate::config::ClientBody::default(),
        cache_key: cache_key.map(str::to_string),
        request_headers: HeaderMap::new(),
        mirror_hop: false,
        slice: 0,
        cache_bypass: false,
        cache_no_cache: false,
        https: false,
        server_name: String::new(),
        server_addr: String::new(),
        server_port: 80,
        request_id: String::new(),
        cache_refresh: false,
    }
}

fn direct_headers(traceparent: Option<&str>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::HOST, HeaderValue::from_static("test.invalid"));
    if let Some(value) = traceparent {
        headers.insert(
            HeaderName::from_static("traceparent"),
            HeaderValue::from_str(value).unwrap(),
        );
    }
    headers
}

#[tokio::test]
async fn trace_cache_lookup_sources_and_sizes() {
    let dir = tempfile::tempdir().unwrap();
    let cache_root = dir.path().join("cache");
    let (mut proxy, _kind) = direct_proxy(&conf(
        &format!(
            "proxy_cache_path {} keys_zone=tracezone:8k;",
            cache_root.display()
        ),
        "proxy_cache tracezone;\nproxy_cache_valid 200 1m;\nproxy_pass http://127.0.0.1:1;",
    ));
    let zone = CacheZone::open(
        "trace-zone".to_string(),
        8 * 1024,
        cache_root,
        Some(1024 * 1024),
        None,
        vec![2, 2],
    );
    proxy.cache = Some(Arc::clone(&zone));

    zone.store("disk", &cached_payload(b"diskbody")).await;
    let disk_path = zone.file_path(&cache_hash("disk")).unwrap();
    {
        let mut state = lock(&zone.state);
        state.remove_hot(&disk_path);
    }
    zone.store("hot", &cached_payload(b"hotbody")).await;
    zone.store("stale", &cached_payload_with(200, 0, b"stalebody"))
        .await;
    let large = large_body(100 * 1024, 9);
    zone.store("large", &cached_payload(&large)).await;

    let (root, capture) = trace::build_test_root("http.request", 101, None, true, 1_000, 64);
    trace::in_context(root.context(), async {
        assert!(lookup_cache(
            &proxy,
            &direct_ctx(Some("secret-cache-key")),
            &Method::GET,
            true
        )
        .await
        .is_none());
        assert!(
            lookup_cache(&proxy, &direct_ctx(Some("missing")), &Method::GET, false)
                .await
                .is_none()
        );
        let disk = lookup_cache(&proxy, &direct_ctx(Some("disk")), &Method::GET, false)
            .await
            .expect("cold disk hit");
        assert_eq!(disk.source, FoundSource::Disk);
        assert_eq!(found_bytes(&disk), b"diskbody");
        let hot = lookup_cache(&proxy, &direct_ctx(Some("hot")), &Method::GET, false)
            .await
            .expect("hot hit");
        assert_eq!(hot.source, FoundSource::Hot);
        let head = lookup_cache(&proxy, &direct_ctx(Some("hot")), &Method::HEAD, false)
            .await
            .expect("HEAD hot hit");
        assert!(found_bytes(&head).is_empty());
        assert_eq!(head.body_len, 7);
        let stale = lookup_cache(&proxy, &direct_ctx(Some("stale")), &Method::GET, false)
            .await
            .expect("stale hit");
        assert!(!stale.fresh);
        let large_found = lookup_cache(&proxy, &direct_ctx(Some("large")), &Method::GET, false)
            .await
            .expect("large disk hit");
        assert!(matches!(large_found.body, FoundBody::File(_)));
    })
    .await;
    root.finish();

    let spans = trace_spans(&capture);
    let lookups: Vec<_> = spans
        .iter()
        .filter(|span| span.name == "cache.lookup")
        .collect();
    let outcomes: Vec<_> = lookups.iter().map(|span| span.outcome).collect();
    assert_eq!(
        outcomes,
        vec!["bypass", "miss", "hit_disk", "hit_hot", "hit_hot", "stale", "hit_disk"]
    );
    let lengths = [
        None,
        None,
        Some(8),
        Some(7),
        Some(7),
        Some(9),
        Some(large.len() as i64),
    ];
    for (span, expected_len) in lookups.iter().zip(lengths) {
        assert_eq!(trace_str(span, "cache_zone"), Some("trace-zone"));
        assert_eq!(trace_int(span, "body_len"), expected_len);
        assert_eq!(span.kind, trace::SpanKind::Internal);
    }
    assert_eq!(trace_bool(lookups[0], "body_len"), None);
    assert!(!format!("{lookups:?}").contains("secret-cache-key"));
}

#[tokio::test]
async fn trace_cache_store_buffered_late_and_across_roots() {
    let dir = tempfile::tempdir().unwrap();
    let cache_root = dir.path().join("cache");
    let mock = Mock::serve(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", false).await;
    let (proxy, kind) = direct_proxy(&conf(
        &format!(
            "proxy_cache_path {} keys_zone=tracezone:8k;",
            cache_root.display()
        ),
        &format!(
            "proxy_cache tracezone;\nproxy_cache_valid 200 1m;\nproxy_pass http://{};",
            mock.addr
        ),
    ));

    let (root, capture) = trace::build_test_root("http.request", 201, None, true, 1_000, 64);
    let root_context = root.context();
    let response = trace::in_context(
        root_context.clone(),
        forward_empty(
            Method::GET,
            "/first?token=SECRET_QUERY_CANARY",
            direct_headers(None),
            &kind,
            &proxy,
            direct_ctx(Some("secret-store-key")),
            "/first",
        ),
    )
    .await;
    root.finish();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"hello");

    let spans = trace_spans(&capture);
    let stores: Vec<_> = spans
        .iter()
        .filter(|span| span.name == "cache.store")
        .collect();
    assert_eq!(stores.len(), 1, "{spans:?}");
    let store = stores[0];
    assert_eq!(store.trace_id, root_context.trace_id);
    assert_eq!(store.parent_span_id, Some(root_context.span_id));
    assert_eq!(store.outcome, "complete");
    assert_eq!(trace_bool(store, "streamed"), Some(false));
    assert_eq!(trace_int(store, "body_len"), Some(5));
    assert_eq!(trace_str(store, "cache_zone"), Some("tracezone"));
    let rendered = format!("{spans:?}");
    for secret in ["SECRET_QUERY_CANARY", "secret-store-key"] {
        assert!(!rendered.contains(secret), "{secret}: {rendered}");
    }
    let attempts: Vec<_> = spans
        .iter()
        .filter(|span| span.name == "upstream.proxy.attempt")
        .collect();
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].outcome, "complete");

    let (root2, capture2) = trace::build_test_root("http.request", 202, None, true, 1_000, 64);
    let root2_context = root2.context();
    let response2 = trace::in_context(
        root2_context.clone(),
        forward_empty(
            Method::GET,
            "/second",
            direct_headers(None),
            &kind,
            &proxy,
            direct_ctx(Some("second-store-key")),
            "/second",
        ),
    )
    .await;
    root2.finish();
    let body2 = response2.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body2[..], b"hello");
    let spans2 = trace_spans(&capture2);
    let store2 = spans2
        .iter()
        .find(|span| span.name == "cache.store")
        .expect("second cache.store");
    assert_eq!(store2.outcome, "complete");
    assert_eq!(store2.trace_id, root2_context.trace_id);
    assert_eq!(store2.parent_span_id, Some(root2_context.span_id));
    assert_ne!(store2.trace_id, store.trace_id);
    mock.stop().await;
}

#[tokio::test]
async fn trace_cache_stream_store_completes_and_reports_streamed() {
    let dir = tempfile::tempdir().unwrap();
    let cache_root = dir.path().join("cache");
    let body = large_body(12_000, 7);
    let mut wire = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    wire.extend_from_slice(&body);
    let wire: &'static [u8] = Box::leak(wire.into_boxed_slice());
    let mock = Mock::serve(wire, false).await;
    let (proxy, kind) = direct_proxy(&conf(
        &format!(
            "proxy_cache_path {} keys_zone=tracezone:8k;",
            cache_root.display()
        ),
        &format!(
            "proxy_cache tracezone;\nproxy_cache_valid 200 1m;\nproxy_pass http://{};",
            mock.addr
        ),
    ));
    let (root, capture) = trace::build_test_root("http.request", 203, None, true, 1_000, 64);
    let root_context = root.context();
    let response = trace::in_context(
        root_context.clone(),
        forward_empty(
            Method::GET,
            "/stream",
            direct_headers(None),
            &kind,
            &proxy,
            direct_ctx(Some("stream-key")),
            "/stream",
        ),
    )
    .await;
    let got = response.into_body().collect().await.unwrap().to_bytes();
    root.finish();
    assert_eq!(got.as_ref(), body.as_slice());
    let spans = trace_spans(&capture);
    let store = spans
        .iter()
        .find(|span| span.name == "cache.store")
        .expect("stream cache.store");
    assert_eq!(store.trace_id, root_context.trace_id);
    assert_eq!(store.parent_span_id, Some(root_context.span_id));
    assert_eq!(store.outcome, "complete");
    assert_eq!(trace_bool(store, "streamed"), Some(true));
    assert_eq!(trace_int(store, "body_len"), Some(body.len() as i64));
    mock.stop().await;
}

#[tokio::test]
async fn trace_cache_store_io_error_and_early_abort() {
    let dir = tempfile::tempdir().unwrap();
    let blocked = dir.path().join("blocked");
    std::fs::write(&blocked, b"not a directory").unwrap();
    let mock = Mock::serve(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", false).await;
    let placeholder_cache = dir.path().join("placeholder-cache");
    let (mut proxy, kind) = direct_proxy(&conf(
        &format!(
            "proxy_cache_path {} keys_zone=tracezone:8k;",
            placeholder_cache.display()
        ),
        &format!(
            "proxy_cache tracezone;\nproxy_cache_valid 200 1m;\nproxy_pass http://{};",
            mock.addr
        ),
    ));
    let bad_zone = CacheZone::open(
        "tracezone".to_string(),
        8 * 1024,
        blocked,
        Some(1024 * 1024),
        None,
        vec![2, 2],
    );
    proxy.cache = Some(Arc::clone(&bad_zone));
    let (root, capture) = trace::build_test_root("http.request", 204, None, true, 1_000, 64);
    let response = trace::in_context(
        root.context(),
        forward_empty(
            Method::GET,
            "/error",
            direct_headers(None),
            &kind,
            &proxy,
            direct_ctx(Some("error-key")),
            "/error",
        ),
    )
    .await;
    let _ = response.into_body().collect().await;
    root.finish();
    let spans = trace_spans(&capture);
    let store = spans
        .iter()
        .find(|span| span.name == "cache.store")
        .expect("error cache.store");
    assert_eq!(store.outcome, "error");
    assert_eq!(trace_str(store, "error.kind"), Some("io"));
    assert_eq!(trace_bool(store, "streamed"), Some(false));
    assert_eq!(trace_int(store, "body_len"), Some(5));

    let cache_root = dir.path().join("abort-cache");
    let (proxy_abort, kind_abort) = direct_proxy(&conf(
        &format!(
            "proxy_cache_path {} keys_zone=tracezone:8k;",
            cache_root.display()
        ),
        &format!(
            "proxy_cache tracezone;\nproxy_cache_valid 200 1m;\nproxy_pass http://{};",
            mock.addr
        ),
    ));
    let (root_abort, capture_abort) =
        trace::build_test_root("http.request", 205, None, true, 1_000, 64);
    let response = trace::in_context(
        root_abort.context(),
        forward_empty(
            Method::GET,
            "/abort",
            direct_headers(None),
            &kind_abort,
            &proxy_abort,
            direct_ctx(Some("abort-key")),
            "/abort",
        ),
    )
    .await;
    root_abort.finish();
    drop(response);
    let spans = trace_spans(&capture_abort);
    let store = spans
        .iter()
        .find(|span| span.name == "cache.store")
        .expect("aborted cache.store");
    assert_eq!(store.outcome, "aborted");
    assert_eq!(trace_bool(store, "streamed"), Some(false));
    assert_eq!(trace_int(store, "body_len"), Some(0));
    let attempt = spans
        .iter()
        .find(|span| span.name == "upstream.proxy.attempt")
        .expect("aborted attempt");
    assert_eq!(attempt.outcome, "aborted");
    let body = spans
        .iter()
        .find(|span| span.name == "upstream.response_body")
        .expect("aborted response_body");
    assert_eq!(body.outcome, "aborted");
    mock.stop().await;
}

#[tokio::test]
async fn trace_upstream_attempt_reuse_hierarchy_and_propagation() {
    let mock = Mock::serve(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", true).await;
    let (proxy, kind) = direct_proxy(&conf(
        &format!("upstream u {{ server {}; keepalive 2; }}", mock.addr),
        "proxy_http_version 1.1;\nproxy_pass http://u;",
    ));
    let old_traceparent = "00-11111111111111111111111111111111-2222222222222222-01";
    let (root, capture) = trace::build_test_root("http.request", 301, None, true, 1_000, 64);
    let root_context = root.context();
    trace::in_context(root_context.clone(), async {
        for path in ["/one", "/two"] {
            let response = forward_empty(
                Method::GET,
                path,
                direct_headers(Some(old_traceparent)),
                &kind,
                &proxy,
                direct_ctx(None),
                path,
            )
            .await;
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(&body[..], b"ok");
        }
    })
    .await;
    root.finish();

    let spans = trace_spans(&capture);
    let mut attempts: Vec<_> = spans
        .iter()
        .filter(|span| span.name == "upstream.proxy.attempt")
        .collect();
    attempts.sort_by_key(|span| span.start_unix_nanos);
    assert_eq!(attempts.len(), 2, "{spans:?}");
    let peer = mock.addr.to_string();
    for (index, attempt) in attempts.iter().enumerate() {
        assert_eq!(attempt.kind, trace::SpanKind::Client);
        assert_eq!(attempt.parent_span_id, Some(root_context.span_id));
        assert_eq!(attempt.trace_id, root_context.trace_id);
        assert_eq!(attempt.outcome, "complete");
        assert_eq!(trace_int(attempt, "attempt"), Some(1));
        assert_eq!(trace_str(attempt, "upstream.peer"), Some(peer.as_str()));
        assert_eq!(trace_bool(attempt, "reused_connection"), Some(index == 1));
        let children: Vec<_> = spans
            .iter()
            .filter(|span| span.parent_span_id == Some(attempt.span_id))
            .collect();
        assert!(children
            .iter()
            .any(|span| span.name == "upstream.send_headers"));
        assert!(children
            .iter()
            .any(|span| span.name == "upstream.response_headers"));
        assert!(children
            .iter()
            .any(|span| span.name == "upstream.response_body"));
        let release = children
            .iter()
            .find(|span| span.name == "upstream.release_connection")
            .expect("release_connection");
        assert_eq!(release.outcome, "reused");
        assert_eq!(
            children
                .iter()
                .filter(|span| span.name == "upstream.connect")
                .count(),
            if index == 0 { 1 } else { 0 }
        );
    }

    let (first, second) = {
        let hits = lock(&mock.hits);
        (hits[0].to_ascii_lowercase(), hits[1].to_ascii_lowercase())
    };
    let expected_first = format!(
        "traceparent: 00-{}-{}-{:02x}",
        trace_hex(&attempts[0].trace_id),
        trace_hex(&attempts[0].span_id),
        attempts[0].trace_flags
    );
    let expected_second = format!(
        "traceparent: 00-{}-{}-{:02x}",
        trace_hex(&attempts[1].trace_id),
        trace_hex(&attempts[1].span_id),
        attempts[1].trace_flags
    );
    assert_eq!(first.matches("traceparent:").count(), 1, "{first}");
    assert!(first.contains(&expected_first), "{first}");
    assert!(!first.contains(old_traceparent), "{first}");
    assert_eq!(second.matches("traceparent:").count(), 1, "{second}");
    assert!(second.contains(&expected_second), "{second}");
    mock.stop().await;
}

#[tokio::test]
async fn trace_upstream_propagates_tracestate_and_baggage() {
    let mock = Mock::serve(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", true).await;
    let (proxy, kind) = direct_proxy(&conf(
        &format!("upstream u {{ server {}; keepalive 2; }}", mock.addr),
        "proxy_http_version 1.1;\nproxy_pass http://u;",
    ));
    let state =
        trace::RemoteState::new(Some("rojo=1, congo=2"), Some("userId=alice%20smith;prop=1"));
    let (root, _capture) =
        trace::build_test_root_remote("http.request", 301, None, state, true, 1_000, 64);
    let root_ctx = root.context();
    trace::in_context(root_ctx, async {
        let mut headers = direct_headers(None);
        headers.insert(
            hyper::header::HeaderName::from_static("traceparent"),
            hyper::header::HeaderValue::from_static(
                "00-11111111111111111111111111111111-2222222222222222-01",
            ),
        );
        headers.insert(
            hyper::header::HeaderName::from_static("tracestate"),
            hyper::header::HeaderValue::from_static("vendor=old"),
        );
        headers.insert(
            hyper::header::HeaderName::from_static("baggage"),
            hyper::header::HeaderValue::from_static("user=old%20value"),
        );
        let response = forward_empty(
            Method::GET,
            "/state",
            headers,
            &kind,
            &proxy,
            direct_ctx(None),
            "/state",
        )
        .await;
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"ok");
    })
    .await;
    root.finish();
    let head = {
        let hits = lock(&mock.hits);
        hits[0].to_ascii_lowercase()
    };
    assert_eq!(head.matches("traceparent:").count(), 1, "{head}");
    assert!(!head.contains("11111111111111111111111111111111"), "{head}");
    assert_eq!(head.matches("tracestate:").count(), 1, "{head}");
    assert!(head.contains("tracestate: rojo=1,congo=2"), "{head}");
    assert!(!head.contains("vendor=old"), "{head}");
    assert_eq!(head.matches("baggage:").count(), 1, "{head}");
    assert!(
        head.contains("baggage: userid=alice%20smith;prop=1"),
        "{head}"
    );
    assert!(!head.contains("user=old%20value"), "{head}");

    // Без входящего состояния пользовательские tracestate/baggage не
    // перезаписываются: при None ничего не инжектируем.
    let (root, _capture) = trace::build_test_root("http.request", 302, None, true, 1_000, 64);
    let root_ctx = root.context();
    trace::in_context(root_ctx, async {
        let mut headers = direct_headers(None);
        headers.insert(
            hyper::header::HeaderName::from_static("tracestate"),
            hyper::header::HeaderValue::from_static("vendor=custom"),
        );
        headers.insert(
            hyper::header::HeaderName::from_static("baggage"),
            hyper::header::HeaderValue::from_static("user=custom"),
        );
        let response = forward_empty(
            Method::GET,
            "/nostate",
            headers,
            &kind,
            &proxy,
            direct_ctx(None),
            "/nostate",
        )
        .await;
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"ok");
    })
    .await;
    root.finish();
    let head = {
        let hits = lock(&mock.hits);
        hits[1].to_ascii_lowercase()
    };
    assert_eq!(head.matches("tracestate:").count(), 1, "{head}");
    assert!(head.contains("tracestate: vendor=custom"), "{head}");
    assert_eq!(head.matches("baggage:").count(), 1, "{head}");
    assert!(head.contains("baggage: user=custom"), "{head}");
    mock.stop().await;
}

#[tokio::test]
async fn trace_disabled_does_not_inject_traceparent() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        false,
    )
    .await;
    let (proxy, kind) = direct_proxy(&conf("", &format!("proxy_pass http://{};", mock.addr)));
    let old = "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01";
    let mut headers = direct_headers(Some(old));
    headers.insert(
        hyper::header::HeaderName::from_static("tracestate"),
        hyper::header::HeaderValue::from_static("vendor=old"),
    );
    headers.insert(
        hyper::header::HeaderName::from_static("baggage"),
        hyper::header::HeaderValue::from_static("user=old%20value"),
    );
    let response = forward_empty(
        Method::GET,
        "/disabled",
        headers,
        &kind,
        &proxy,
        direct_ctx(None),
        "/disabled",
    )
    .await;
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"ok");
    let head = {
        let hits = lock(&mock.hits);
        hits[0].to_ascii_lowercase()
    };
    assert_eq!(head.matches("traceparent:").count(), 1, "{head}");
    assert!(head.contains(&format!("traceparent: {old}")), "{head}");
    assert_eq!(head.matches("tracestate:").count(), 1, "{head}");
    assert!(head.contains("tracestate: vendor=old"), "{head}");
    assert_eq!(head.matches("baggage:").count(), 1, "{head}");
    assert!(head.contains("baggage: user=old%20value"), "{head}");
    mock.stop().await;
}

#[tokio::test]
async fn trace_upstream_body_timeout_reports_error_kind() {
    let mock = Mock::run(|mut socket, hits| async move {
        if let Some((head, _)) = read_message(&mut socket).await {
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
        }
        let _ = socket
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n0123456789",
            )
            .await;
        let mut tmp = [0u8; 1];
        let _ = timeout(Duration::from_secs(2), socket.read(&mut tmp)).await;
    })
    .await;
    let (mut proxy, kind) = direct_proxy(&conf_timeouts(
        "2s",
        "2s",
        "2s",
        &format!("proxy_pass http://{};", mock.addr),
    ));
    proxy.read_timeout = Duration::from_millis(100);
    let (root, capture) = trace::build_test_root("http.request", 302, None, true, 1_000, 64);
    let response = trace::in_context(
        root.context(),
        forward_empty(
            Method::GET,
            "/body-timeout",
            direct_headers(None),
            &kind,
            &proxy,
            direct_ctx(None),
            "/body-timeout",
        ),
    )
    .await;
    assert!(response.into_body().collect().await.is_err());
    root.finish();
    let spans = trace_spans(&capture);
    let attempt = spans
        .iter()
        .find(|span| span.name == "upstream.proxy.attempt")
        .expect("attempt");
    assert_eq!(attempt.outcome, "error");
    assert_eq!(trace_str(attempt, "error.kind"), Some("timeout"));
    let headers = spans
        .iter()
        .find(|span| span.name == "upstream.response_headers")
        .expect("response_headers");
    assert_eq!(headers.outcome, "complete");
    let body = spans
        .iter()
        .find(|span| span.name == "upstream.response_body")
        .expect("response_body");
    assert_eq!(body.outcome, "error");
    assert_eq!(trace_str(body, "error.kind"), Some("timeout"));
    let release = spans
        .iter()
        .find(|span| span.name == "upstream.release_connection")
        .expect("release_connection");
    assert_eq!(release.outcome, "error");
    assert_eq!(trace_str(release, "error.kind"), Some("timeout"));
    mock.stop().await;
}

#[tokio::test]
async fn trace_upstream_ttfb_timeout_reports_send_timeout() {
    let mock = Mock::run(|socket, _hits| async move {
        let _socket = socket;
        sleep(Duration::from_secs(2)).await;
    })
    .await;
    let (mut proxy, kind) = direct_proxy(&conf_timeouts(
        "2s",
        "2s",
        "2s",
        &format!("proxy_pass http://{};", mock.addr),
    ));
    proxy.read_timeout = Duration::from_millis(100);
    let (root, capture) = trace::build_test_root("http.request", 303, None, true, 1_000, 64);
    let response = trace::in_context(
        root.context(),
        forward_empty(
            Method::GET,
            "/ttfb-timeout",
            direct_headers(None),
            &kind,
            &proxy,
            direct_ctx(None),
            "/ttfb-timeout",
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
    root.finish();
    let spans = trace_spans(&capture);
    let attempt = spans
        .iter()
        .find(|span| span.name == "upstream.proxy.attempt")
        .expect("attempt");
    assert_eq!(attempt.outcome, "error");
    assert_eq!(trace_str(attempt, "error.kind"), Some("send_timeout"));
    let headers = spans
        .iter()
        .find(|span| span.name == "upstream.response_headers")
        .expect("response_headers");
    assert_eq!(headers.outcome, "error");
    assert_eq!(trace_str(headers, "error.kind"), Some("send_timeout"));
    assert!(!spans
        .iter()
        .any(|span| span.name == "upstream.response_body"));
    let release = spans
        .iter()
        .find(|span| span.name == "upstream.release_connection")
        .expect("release_connection");
    assert_eq!(release.outcome, "error");
    mock.stop().await;
}
