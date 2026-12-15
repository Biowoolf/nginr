/// Upstream с задержкой: каждый принятый запрос получает тело `v1`, `v2`, …
/// и атомарно увеличивает счётчик. Задержка достаточна, чтобы остальные
/// одновременные запросы успели встать в ожидание `proxy_cache_lock`.
async fn lock_delayed_mock(delay: Duration) -> (Mock, Arc<AtomicU32>) {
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
            sleep(delay).await;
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
    (mock, counter)
}

async fn lock_wait_count(counter: &AtomicU32, want: u32) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if counter.load(Ordering::SeqCst) >= want {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "upstream так и не получил {want} запрос(ов)"
        );
        sleep(Duration::from_millis(5)).await;
    }
}

fn lock_response_body(response: &str) -> String {
    response.split("\r\n\r\n").nth(1).unwrap_or("").to_string()
}

/// Прямой вызов proxy-слоя (без TCP клиента): нужен, чтобы детерминированно
/// отменить future владельца/ожидающего lock.
async fn direct_get_all(proxy: &Proxy, kind: &LocationKind, key: &str) -> (u16, Bytes) {
    let response = forward_empty(
        Method::GET,
        key,
        direct_headers(None),
        kind,
        proxy,
        direct_ctx(Some(key)),
        key,
    )
    .await;
    let status = response.status().as_u16();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("тело ответа")
        .to_bytes();
    (status, body)
}

#[test]
fn cache_lock_parser_inheritance_defaults_and_validation() {
    let config = load_config_text(
        "events { worker_connections 16; }\n\
         http {\n\
         proxy_cache_path c keys_zone=one:1m;\n\
         proxy_cache_lock on;\n\
         proxy_cache_lock_timeout 1500ms;\n\
         proxy_cache_lock_age 2m;\n\
         server { listen 127.0.0.1:0;\n\
         proxy_cache_lock_timeout 250ms;\n\
         location /inherit { proxy_cache one; proxy_pass http://127.0.0.1:9; }\n\
         location /own {\n\
         proxy_cache one;\n\
         proxy_cache_lock off;\n\
         proxy_cache_lock_timeout 0;\n\
         proxy_cache_lock_age 1500ms;\n\
         proxy_pass http://127.0.0.1:9;\n\
         }\n\
         location /zero-age {\n\
         proxy_cache one;\n\
         proxy_cache_lock on;\n\
         proxy_cache_lock_age 0;\n\
         proxy_pass http://127.0.0.1:9;\n\
         }\n\
         }\n\
         }\n",
    )
    .unwrap();
    let inherited = location_proxy(&config, "/inherit");
    assert!(inherited.cache_lock, "on наследуется из http");
    assert_eq!(
        inherited.cache_lock_timeout,
        Duration::from_millis(250),
        "server переопределяет timeout из http"
    );
    assert_eq!(
        inherited.cache_lock_age,
        Duration::from_secs(120),
        "age наследуется из http"
    );
    let own = location_proxy(&config, "/own");
    assert!(!own.cache_lock);
    assert_eq!(own.cache_lock_timeout, Duration::ZERO);
    assert_eq!(own.cache_lock_age, Duration::from_millis(1500));
    let zero_age = location_proxy(&config, "/zero-age");
    assert!(zero_age.cache_lock);
    assert_eq!(zero_age.cache_lock_age, Duration::ZERO);

    // msec-поля nginx принимают и крупные единицы parse_time (h/d), а не
    // только секунды в пределах общих proxy-таймаутов.
    let long = load_config_text(
        "events { worker_connections 16; }\n\
         http { server { listen 127.0.0.1:0;\n\
         location / { proxy_cache_lock on; proxy_cache_lock_timeout 1h;\n\
         proxy_cache_lock_age 1d; proxy_pass http://127.0.0.1:9; } } }\n",
    )
    .unwrap();
    let long_proxy = location_proxy(&long, "/");
    assert_eq!(long_proxy.cache_lock_timeout, Duration::from_secs(3600));
    assert_eq!(long_proxy.cache_lock_age, Duration::from_secs(86_400));

    let defaults = load_config_text(
        "events { worker_connections 16; }\n\
         http { proxy_cache_path c keys_zone=one:1m;\n\
         server { listen 127.0.0.1:0;\n\
         location /d { proxy_cache one; proxy_pass http://127.0.0.1:9; } } }\n",
    )
    .unwrap();
    let default = location_proxy(&defaults, "/d");
    assert!(!default.cache_lock);
    assert_eq!(default.cache_lock_timeout, Duration::from_secs(5));
    assert_eq!(default.cache_lock_age, Duration::from_secs(5));

    // proxy_cache_lock* без proxy_cache — не ошибка (как в nginx).
    let without_cache = load_config_text(
        "events { worker_connections 16; }\n\
         http { server { listen 127.0.0.1:0;\n\
         location / { proxy_cache_lock on; proxy_cache_lock_timeout 1s;\n\
         proxy_cache_lock_age 1s; proxy_pass http://127.0.0.1:9; } } }\n",
    )
    .unwrap();
    let no_cache = location_proxy(&without_cache, "/");
    assert!(no_cache.cache_lock);
    assert!(no_cache.cache.is_none());

    let bad = [
        "proxy_cache_lock;",
        "proxy_cache_lock maybe;",
        "proxy_cache_lock on off;",
        "proxy_cache_lock on;\nproxy_cache_lock off;",
        "proxy_cache_lock_timeout;",
        "proxy_cache_lock_timeout abc;",
        "proxy_cache_lock_timeout -1;",
        "proxy_cache_lock_timeout 1 2;",
        "proxy_cache_lock_timeout 0.5s;",
        "proxy_cache_lock_timeout 2y;",
        "proxy_cache_lock_timeout 1s;\nproxy_cache_lock_timeout 2s;",
        "proxy_cache_lock_age;",
        "proxy_cache_lock_age abc;",
        "proxy_cache_lock_age 1x;",
        "proxy_cache_lock_age 2y;",
        "proxy_cache_lock_age 1s;\nproxy_cache_lock_age 2s;",
    ];
    for directive in bad {
        let text = format!(
            "events {{ worker_connections 16; }}\n\
             http {{ server {{ listen 127.0.0.1:0; location / {{\n\
             {directive}\nproxy_pass http://127.0.0.1:9; }} }} }}\n"
        );
        assert!(
            load_config_text(&text).is_err(),
            "должно быть ошибкой конфига: {directive}"
        );
    }
    // Директивы разрешены только в http/server/location.
    assert!(load_config_text(
        "events { worker_connections 16; proxy_cache_lock on; }\n\
         http { server { listen 127.0.0.1:0; location / { proxy_pass http://127.0.0.1:9; } } }"
    )
    .is_err());
    assert!(load_config_text("proxy_cache_lock on;\nevents { worker_connections 16; }").is_err());
    // На каждом уровне своя проверка дубля: http и location могут задавать
    // одну директиву (наследование/переопределение), дважды в одном — нет.
    assert!(load_config_text(
        "events { worker_connections 16; }\n\
         http { proxy_cache_lock on; server { listen 127.0.0.1:0; location / {\n\
         proxy_cache_lock off; proxy_pass http://127.0.0.1:9; } } }"
    )
    .is_ok());
}

#[test]
fn cache_refresh_parser_inheritance_defaults_and_validation() {
    let config = load_config_text(
        "events { worker_connections 16; }\n\
         http {\n\
         proxy_cache_path c keys_zone=one:1m;\n\
         proxy_cache_revalidate on;\n\
         proxy_cache_background_update on;\n\
         proxy_cache_use_stale error timeout invalid_header updating http_500 http_502 http_503 http_504 http_403 http_404 http_429;\n\
         server {\n\
         listen 127.0.0.1:0;\n\
         proxy_cache_use_stale http_500;\n\
         proxy_cache_revalidate off;\n\
         location /inherit { proxy_cache one; proxy_pass http://127.0.0.1:9; }\n\
         location /own {\n\
         proxy_cache one; proxy_cache_revalidate on; proxy_cache_background_update off;\n\
         proxy_cache_use_stale off; proxy_pass http://127.0.0.1:9;\n\
         }\n\
         location /more {\n\
         proxy_cache one; proxy_cache_use_stale error;\n\
         proxy_cache_use_stale timeout http_429; proxy_pass http://127.0.0.1:9;\n\
         }\n\
         location /offmix {\n\
         proxy_cache one; proxy_cache_use_stale http_500 off; proxy_pass http://127.0.0.1:9;\n\
         }\n\
         location /defaults { proxy_pass http://127.0.0.1:9; }\n\
         }\n\
         }\n",
    )
    .unwrap();
    let inherited = location_proxy(&config, "/inherit");
    assert!(
        !inherited.cache_revalidate,
        "server переопределяет revalidate из http"
    );
    assert!(
        inherited.cache_background_update,
        "background_update наследуется из http"
    );
    assert!(inherited.stale_http_500, "server задаёт http_500");
    assert!(
        !inherited.stale_error,
        "server заменяет набор stale из http"
    );
    assert!(!inherited.stale_timeout);
    assert!(!inherited.stale_invalid_header);
    assert!(!inherited.stale_updating);
    assert!(!inherited.stale_http_404);

    let own = location_proxy(&config, "/own");
    assert!(own.cache_revalidate);
    assert!(!own.cache_background_update);
    for (name, value) in [
        ("error", own.stale_error),
        ("timeout", own.stale_timeout),
        ("invalid_header", own.stale_invalid_header),
        ("updating", own.stale_updating),
        ("http_500", own.stale_http_500),
        ("http_502", own.stale_http_502),
        ("http_503", own.stale_http_503),
        ("http_504", own.stale_http_504),
        ("http_403", own.stale_http_403),
        ("http_404", own.stale_http_404),
        ("http_429", own.stale_http_429),
    ] {
        assert!(!value, "off должен очистить {name}");
    }

    let more = location_proxy(&config, "/more");
    assert!(more.stale_error && more.stale_timeout && more.stale_http_429);
    assert!(!more.stale_http_500);
    assert!(!more.stale_updating);

    let offmix = location_proxy(&config, "/offmix");
    assert!(
        !offmix.stale_http_500 && !offmix.stale_error,
        "off в том же списке очищает весь набор"
    );

    let defaults = load_config_text(
        "events { worker_connections 16; }\n\
         http { proxy_cache_path c keys_zone=one:1m;\n\
         server { listen 127.0.0.1:0;\n\
         location /d { proxy_cache one; proxy_pass http://127.0.0.1:9; } } }\n",
    )
    .unwrap();
    let default = location_proxy(&defaults, "/d");
    assert!(!default.cache_revalidate);
    assert!(!default.cache_background_update);
    assert!(!default.stale_error);
    assert!(!default.stale_timeout);
    assert!(!default.stale_invalid_header);
    assert!(!default.stale_updating);
    assert!(!default.stale_http_500 && !default.stale_http_404 && !default.stale_http_429);

    let without_cache = load_config_text(
        "events { worker_connections 16; }\n\
         http { server { listen 127.0.0.1:0;\n\
         location / { proxy_cache_revalidate on; proxy_cache_background_update on;\n\
         proxy_cache_use_stale updating; proxy_pass http://127.0.0.1:9; } } }\n",
    )
    .unwrap();
    let no_cache = location_proxy(&without_cache, "/");
    assert!(no_cache.cache_revalidate);
    assert!(no_cache.cache_background_update);
    assert!(no_cache.stale_updating);
    assert!(no_cache.cache.is_none());

    let bad = [
        "proxy_cache_revalidate;",
        "proxy_cache_revalidate maybe;",
        "proxy_cache_revalidate on off;",
        "proxy_cache_revalidate on;\nproxy_cache_revalidate off;",
        "proxy_cache_background_update;",
        "proxy_cache_background_update maybe;",
        "proxy_cache_background_update on off;",
        "proxy_cache_background_update on;\nproxy_cache_background_update off;",
        "proxy_cache_use_stale;",
        "proxy_cache_use_stale bogus;",
        "proxy_cache_use_stale error bogus;",
        "proxy_cache_use_stale error off bogus;",
        "proxy_cache_use_stale http_200;",
        "proxy_cache_use_stale busy_lock;",
    ];
    for directive in bad {
        let text = format!(
            "events {{ worker_connections 16; }}\n\
             http {{ server {{ listen 127.0.0.1:0; location / {{\n\
             {directive}\nproxy_pass http://127.0.0.1:9; }} }} }}\n"
        );
        assert!(
            load_config_text(&text).is_err(),
            "должно быть ошибкой конфига: {directive}"
        );
    }
    for directive in [
        "proxy_cache_revalidate on;",
        "proxy_cache_background_update on;",
        "proxy_cache_use_stale updating;",
    ] {
        let text = format!(
            "events {{ worker_connections 16; {directive} }}\n\
             http {{ server {{ listen 127.0.0.1:0; location / {{ proxy_pass http://127.0.0.1:9; }} }} }}\n"
        );
        assert!(
            load_config_text(&text).is_err(),
            "директива разрешена только в http/server/location: {directive}"
        );
    }
}

