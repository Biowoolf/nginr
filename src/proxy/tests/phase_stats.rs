#[tokio::test]
async fn proxy_phase_stats_record_success_and_reach_metrics_json() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        false,
    )
    .await;
    let (running, proxy, config) =
        Running::boot_watched(&conf("", &format!("proxy_pass http://{};", mock.addr))).await;
    assert_eq!(proxy.progress_stats(), ProxyProgressSnapshot::default());
    let clone = proxy.clone();
    assert_eq!(clone.stats_identity(), proxy.stats_identity());
    let before: serde_json::Value = serde_json::from_str(&crate::metrics::snapshot_json(
        &crate::extra::Live::new(),
        &config,
    ))
    .unwrap();

    for _ in 0..2 {
        let response = ask(
            running.addr,
            "GET /stats HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            response.contains("200") && response.contains("ok"),
            "{response}"
        );
    }
    let stats = proxy.progress_stats();
    assert_eq!(stats, clone.progress_stats(), "клон делит счётчики");
    assert_eq!(stats.requests_total, 2, "{stats:?}");
    assert_eq!(stats.attempts_total, 2, "{stats:?}");
    assert_eq!(stats.retries_total, 0, "{stats:?}");
    assert_eq!(stats.connect_failures, 0, "{stats:?}");
    assert_eq!(stats.connect_timeouts, 0, "{stats:?}");
    assert_eq!(stats.send_failures, 0, "{stats:?}");
    assert_eq!(stats.send_timeouts, 0, "{stats:?}");
    assert_eq!(stats.responses_total, 2, "{stats:?}");
    assert_eq!(stats.connect_count, 2, "{stats:?}");
    assert_eq!(stats.headers_count, 2, "{stats:?}");
    assert!(stats.connect_micros_total > 0, "{stats:?}");
    assert!(stats.headers_micros_total > 0, "{stats:?}");

    let live = crate::extra::Live::new();
    let text = crate::metrics::snapshot_json(&live, &config);
    assert!(!text.contains("127.0.0.1"), "{text}");
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    let proxies = value["proxy_upstreams"].as_array().unwrap();
    assert_eq!(proxies.len(), 1, "{value}");
    let fields = [
        ("requests_total", stats.requests_total),
        ("attempts_total", stats.attempts_total),
        ("retries_total", stats.retries_total),
        ("connect_failures", stats.connect_failures),
        ("connect_timeouts", stats.connect_timeouts),
        ("send_failures", stats.send_failures),
        ("send_timeouts", stats.send_timeouts),
        ("responses_total", stats.responses_total),
        ("connect_micros_total", stats.connect_micros_total),
        ("connect_count", stats.connect_count),
        ("headers_micros_total", stats.headers_micros_total),
        ("headers_count", stats.headers_count),
    ];
    assert_eq!(proxies[0].as_object().unwrap().len(), fields.len());
    for (field, expected) in fields {
        assert_eq!(
            proxies[0][field].as_u64(),
            Some(expected),
            "{field}: {value}"
        );
    }

    // Гистограммы фаз апстрима наполняются теми же реальными запросами.
    let histogram_count = |value: &serde_json::Value, name: &str| {
        value["histograms"][name]["count"].as_u64().unwrap()
    };
    for (name, minimum) in [
        ("proxy_connect_duration_ms", 2),
        ("proxy_headers_duration_ms", 2),
        ("proxy_body_duration_ms", 2),
    ] {
        assert!(
            histogram_count(&value, name) >= histogram_count(&before, name) + minimum,
            "{name}: before={before}, after={value}"
        );
    }
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_phase_stats_record_connect_failure_and_real_retry() {
    let live = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        false,
    )
    .await;
    let (running, proxy, _config) = Running::boot_watched(&conf(
        // Порт 0 на loopback даёт немедленную ошибку connect (не таймаут).
        &format!("upstream u {{ server 127.0.0.1:0; server {}; }}", live.addr),
        "proxy_pass http://u;",
    ))
    .await;
    let response = ask(
        running.addr,
        "GET /retry HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        response.contains("200") && response.contains("ok"),
        "{response}"
    );
    let stats = proxy.progress_stats();
    assert_eq!(stats.requests_total, 1, "{stats:?}");
    assert_eq!(stats.attempts_total, 2, "{stats:?}");
    assert_eq!(stats.retries_total, 1, "{stats:?}");
    assert_eq!(stats.connect_failures, 1, "{stats:?}");
    assert_eq!(stats.connect_timeouts, 0, "{stats:?}");
    assert_eq!(stats.send_failures, 0, "{stats:?}");
    assert_eq!(stats.send_timeouts, 0, "{stats:?}");
    assert_eq!(stats.responses_total, 1, "{stats:?}");
    assert_eq!(stats.connect_count, 2, "{stats:?}");
    assert_eq!(stats.headers_count, 1, "{stats:?}");
    running.stop().await;
    live.stop().await;
}

#[tokio::test]
async fn proxy_phase_stats_record_send_timeout_before_headers() {
    let mock = Mock::run(|mut socket, _hits| async move {
        let mut tmp = [0u8; 1024];
        let _ = socket.read(&mut tmp).await;
        sleep(Duration::from_secs(30)).await;
    })
    .await;
    let (running, proxy, _config) = Running::boot_watched(&conf_timeouts(
        "2s",
        "1s",
        "2s",
        &format!("proxy_pass http://{};", mock.addr),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET /stall HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.contains("504"), "{response}");
    let stats = proxy.progress_stats();
    assert_eq!(stats.requests_total, 1, "{stats:?}");
    assert_eq!(stats.attempts_total, 1, "{stats:?}");
    assert_eq!(stats.retries_total, 0, "{stats:?}");
    assert_eq!(stats.connect_failures, 0, "{stats:?}");
    assert_eq!(stats.connect_timeouts, 0, "{stats:?}");
    assert_eq!(stats.connect_count, 1, "{stats:?}");
    assert_eq!(stats.send_timeouts, 1, "{stats:?}");
    assert_eq!(stats.send_failures, 0, "{stats:?}");
    assert_eq!(stats.responses_total, 0, "{stats:?}");
    assert_eq!(stats.headers_count, 0, "{stats:?}");
    assert_eq!(stats.headers_micros_total, 0, "{stats:?}");
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_phase_stats_record_connect_timeout() {
    // Заполняем backlog и не принимаем соединения: следующий TCP connect
    // к этому адресу висит до proxy_connect_timeout. Ёмкость backlog'а
    // платформозависима (Linux при listen(1) обычно принимает на один
    // установленный connect больше, чем Windows), поэтому заполняем его
    // адаптивно до первого connect, который не завершился за 250 мс.
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(1).unwrap();
    let addr = listener.local_addr().unwrap();
    let mut fillers = Vec::new();
    let mut saturated = false;
    for _ in 0..32 {
        match tokio::time::timeout(Duration::from_millis(250), TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => fillers.push(stream),
            Ok(Err(error)) => panic!("заполнение backlog: {error}"),
            Err(_) => {
                saturated = true;
                break;
            }
        }
    }
    assert!(saturated, "backlog не заполнился за 32 соединения");
    let (running, proxy, _config) = Running::boot_watched(&conf_timeouts(
        "1s",
        "2s",
        "2s",
        &format!("proxy_pass http://{addr};"),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET /timeout HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.contains("504"), "{response}");
    let stats = proxy.progress_stats();
    assert_eq!(stats.requests_total, 1, "{stats:?}");
    assert_eq!(stats.attempts_total, 1, "{stats:?}");
    assert_eq!(stats.retries_total, 0, "{stats:?}");
    assert_eq!(stats.connect_timeouts, 1, "{stats:?}");
    assert_eq!(stats.connect_failures, 0, "{stats:?}");
    assert_eq!(stats.connect_count, 1, "{stats:?}");
    assert_eq!(stats.send_timeouts, 0, "{stats:?}");
    assert_eq!(stats.send_failures, 0, "{stats:?}");
    assert_eq!(stats.responses_total, 0, "{stats:?}");
    assert_eq!(stats.headers_count, 0, "{stats:?}");
    running.stop().await;
    drop(listener);
    drop(fillers);
}
