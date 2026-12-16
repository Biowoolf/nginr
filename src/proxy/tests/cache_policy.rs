fn hit_count(mock: &Mock) -> usize {
    mock.hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .len()
}

fn hit_heads(mock: &Mock) -> Vec<String> {
    mock.hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone()
}

async fn wait_cached_key(zone: &CacheZone, key: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while zone.lookup(key, false).await.is_none() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "ключ {key} так и не появился в кэше"
        );
        sleep(Duration::from_millis(10)).await;
    }
}

/// Upstream отвечает разным телом на каждый запрос: v1, v2, ... — так видно,
/// отдан ли ответ из кэша или получен заново.
async fn counting_mock() -> (Mock, Arc<AtomicU32>) {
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

#[test]
fn cache_policy_parser_inheritance_defaults_and_validation() {
    let config = load_config_text(
        "events { worker_connections 16; }\n\
         http {\n\
         proxy_cache_path c keys_zone=one:1m;\n\
         proxy_cache_bypass $arg_hb;\n\
         proxy_no_cache $arg_hn;\n\
         proxy_cache_min_uses 4;\n\
         proxy_cache_convert_head off;\n\
         proxy_cache_methods POST;\n\
         server { listen 127.0.0.1:0;\n\
         location /inherit { proxy_cache one; proxy_pass http://127.0.0.1:9; }\n\
         location /own {\n\
         proxy_cache one;\n\
         proxy_cache_bypass $cookie_a $arg_b;\n\
         proxy_cache_bypass $http_c;\n\
         proxy_no_cache $arg_z;\n\
         proxy_cache_min_uses 2;\n\
         proxy_cache_convert_head on;\n\
         proxy_cache_methods GET HEAD;\n\
         proxy_pass http://127.0.0.1:9;\n\
         }\n\
         }\n\
         }\n",
    )
    .unwrap();
    let inherit = location_proxy(&config, "/inherit");
    assert_eq!(inherit.cache_bypass.len(), 1, "наследуется весь массив");
    assert_eq!(inherit.cache_no_cache.len(), 1);
    assert_eq!(inherit.cache_min_uses, 4);
    assert!(!inherit.cache_convert_head);
    assert!(inherit.cache_methods.contains(&Method::GET));
    assert!(inherit.cache_methods.contains(&Method::HEAD));
    assert!(inherit.cache_methods.contains(&Method::POST));
    let own = location_proxy(&config, "/own");
    assert_eq!(
        own.cache_bypass.len(),
        3,
        "свой уровень заменяет унаследованный, повторы накапливаются"
    );
    assert_eq!(own.cache_no_cache.len(), 1);
    assert_eq!(own.cache_min_uses, 2);
    assert!(own.cache_convert_head);
    assert!(own.cache_methods.contains(&Method::GET));
    assert!(own.cache_methods.contains(&Method::HEAD));
    assert!(!own.cache_methods.contains(&Method::POST));

    let defaults = load_config_text(
        "events { worker_connections 16; }\n\
         http { proxy_cache_path c keys_zone=one:1m;\n\
         server { listen 127.0.0.1:0;\n\
         location /d { proxy_cache one; proxy_pass http://127.0.0.1:9; } } }\n",
    )
    .unwrap();
    let default = location_proxy(&defaults, "/d");
    assert!(default.cache_bypass.is_empty());
    assert!(default.cache_no_cache.is_empty());
    assert_eq!(default.cache_min_uses, 1);
    assert!(default.cache_convert_head);
    assert!(default.cache_methods.contains(&Method::GET));
    assert!(default.cache_methods.contains(&Method::HEAD));
    assert!(!default.cache_methods.contains(&Method::POST));

    let bad = [
        "proxy_cache_bypass;",
        "proxy_cache_bypass $arg_a $unknown_var;",
        "proxy_no_cache;",
        "proxy_no_cache $arg_a $unknown_var;",
        "proxy_cache_min_uses;",
        "proxy_cache_min_uses -1;",
        "proxy_cache_min_uses abc;",
        "proxy_cache_min_uses 1.5;",
        "proxy_cache_min_uses 1 2;",
        "proxy_cache_min_uses 0x10;",
        "proxy_cache_min_uses 18446744073709551616;",
        "proxy_cache_min_uses $arg_n;",
        "proxy_cache_min_uses 2;\nproxy_cache_min_uses 3;",
        "proxy_cache_convert_head;",
        "proxy_cache_convert_head maybe;",
        "proxy_cache_convert_head on off;",
        "proxy_cache_convert_head on;\nproxy_cache_convert_head off;",
        "proxy_cache_methods;",
        "proxy_cache_methods PUT;",
        "proxy_cache_methods GET BOGUS;",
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
        "events { worker_connections 16; proxy_cache_bypass $arg_a; }\n\
         http { server { listen 127.0.0.1:0; location / { proxy_pass http://127.0.0.1:9; } } }"
    )
    .is_err());
    assert!(
        load_config_text("proxy_cache_bypass $arg_a;\nevents { worker_connections 16; }").is_err()
    );
}

#[tokio::test]
async fn cache_bypass_arg_cookie_zero_and_save_semantics() {
    let (mock, _counter) = counting_mock().await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $uri;\n\
             proxy_cache_bypass $arg_bypass $cookie_bypass 0;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let first = ask(running.addr, &get_close("/item")).await;
    assert!(first.ends_with("v1"), "{first}");
    let hit = ask(running.addr, &get_close("/item")).await;
    assert!(hit.ends_with("v1"), "{hit}");
    assert_eq!(hit_count(&mock), 1);

    // $arg_bypass=1: ответ не берётся из кэша, но сохраняется (no_cache нет).
    let bypass = ask(running.addr, &get_close("/item?bypass=1")).await;
    assert!(bypass.ends_with("v2"), "{bypass}");
    assert_eq!(hit_count(&mock), 2);
    let after = ask(running.addr, &get_close("/item")).await;
    assert!(
        after.ends_with("v2"),
        "bypass-ответ должен был сохраниться: {after}"
    );
    assert_eq!(hit_count(&mock), 2);

    // $cookie_bypass=1 — тоже условие bypass.
    let cookie = ask(
        running.addr,
        "GET /item HTTP/1.1\r\nHost: t\r\nCookie: bypass=1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(cookie.ends_with("v3"), "{cookie}");
    assert_eq!(hit_count(&mock), 3);
    let after_cookie = ask(running.addr, &get_close("/item")).await;
    assert!(after_cookie.ends_with("v3"), "{after_cookie}");
    assert_eq!(hit_count(&mock), 3);

    // "0" и пустая строка не считаются истинным условием.
    let zero = ask(running.addr, &get_close("/item?bypass=0")).await;
    assert!(zero.ends_with("v3"), "{zero}");
    let empty = ask(running.addr, &get_close("/item?bypass=")).await;
    assert!(empty.ends_with("v3"), "{empty}");
    assert_eq!(hit_count(&mock), 3);

    // Литеральный аргумент "0" в директиве не мешает другим условиям,
    // а "00" — уже не "0" и включает bypass.
    let double_zero = ask(running.addr, &get_close("/item?bypass=00")).await;
    assert!(double_zero.ends_with("v4"), "{double_zero}");
    assert_eq!(hit_count(&mock), 4);
    let after_double = ask(running.addr, &get_close("/item")).await;
    assert!(after_double.ends_with("v4"), "{after_double}");
    assert_eq!(hit_count(&mock), 4);
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_no_cache_prevents_saving_but_not_serving_existing_entry() {
    let (mock, _counter) = counting_mock().await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $uri;\n\
             proxy_cache_bypass $arg_bypass;\n\
             proxy_no_cache $arg_nocache;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let first = ask(running.addr, &get_close("/item")).await;
    assert!(first.ends_with("v1"), "{first}");
    let hit = ask(running.addr, &get_close("/item")).await;
    assert!(hit.ends_with("v1"), "{hit}");
    assert_eq!(hit_count(&mock), 1);

    // bypass + no_cache: свежий ответ upstream, но в кэш не сохраняется;
    // старая запись продолжает отдаваться обычным запросам.
    let fresh = ask(running.addr, &get_close("/item?bypass=1&nocache=1")).await;
    assert!(fresh.ends_with("v2"), "{fresh}");
    assert_eq!(hit_count(&mock), 2);
    let old = ask(running.addr, &get_close("/item")).await;
    assert!(
        old.ends_with("v1"),
        "no_cache-ответ не должен попасть в кэш: {old}"
    );
    assert_eq!(hit_count(&mock), 2);

    // no_cache сам по себе не выключает чтение: существующая запись — HIT.
    let existing = ask(running.addr, &get_close("/item?nocache=1")).await;
    assert!(existing.ends_with("v1"), "{existing}");
    assert_eq!(hit_count(&mock), 2);

    // Холодный ключ с no_cache не сохраняется: каждый раз upstream.
    let cold1 = ask(running.addr, &get_close("/cold?nocache=1")).await;
    assert!(cold1.ends_with("v3"), "{cold1}");
    let cold2 = ask(running.addr, &get_close("/cold?nocache=1")).await;
    assert!(cold2.ends_with("v4"), "{cold2}");
    assert_eq!(hit_count(&mock), 4);
    // nocache=0 — условие ложно, ответ сохраняется.
    let saved = ask(running.addr, &get_close("/cold?nocache=0")).await;
    assert!(saved.ends_with("v5"), "{saved}");
    assert_eq!(hit_count(&mock), 5);
    let cold_hit = ask(running.addr, &get_close("/cold")).await;
    assert!(cold_hit.ends_with("v5"), "{cold_hit}");
    assert_eq!(hit_count(&mock), 5);

    // bypass сохраняет, пока no_cache ложен, и не сохраняет при "00".
    let saved_bypass = ask(running.addr, &get_close("/cold?bypass=1&nocache=0")).await;
    assert!(saved_bypass.ends_with("v6"), "{saved_bypass}");
    assert_eq!(hit_count(&mock), 6);
    let hit_saved = ask(running.addr, &get_close("/cold")).await;
    assert!(hit_saved.ends_with("v6"), "{hit_saved}");
    let no_save = ask(running.addr, &get_close("/cold?bypass=1&nocache=00")).await;
    assert!(no_save.ends_with("v7"), "{no_save}");
    assert_eq!(hit_count(&mock), 7);
    let kept = ask(running.addr, &get_close("/cold")).await;
    assert!(kept.ends_with("v6"), "{kept}");
    assert_eq!(hit_count(&mock), 7);
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_methods_default_excludes_post_but_always_allows_get_head() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody",
        false,
    )
    .await;
    let (dir, cache) = cache_root("cache");
    let (running, zone) = boot_with_cache(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $request_method$uri;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let get = |path: &str| get_close(path);
    let _ = ask(running.addr, &get("/g")).await;
    let _ = ask(running.addr, &get("/g")).await;
    assert_eq!(hit_count(&mock), 1, "GET должен кэшироваться по умолчанию");
    let post = |path: &str| {
        format!("POST {path} HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    };
    let _ = ask(running.addr, &post("/p")).await;
    let _ = ask(running.addr, &post("/p")).await;
    assert_eq!(hit_count(&mock), 3, "POST по умолчанию не кэшируется");
    let head = "HEAD /h HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
    let first_head = ask(running.addr, head).await;
    assert!(!first_head.contains("body"), "{first_head}");
    // HEAD с convert_head on сохраняет GET-ответ в фоне (дренаж тела).
    wait_cached_key(&zone, "HEAD/h").await;
    let second_head = ask(running.addr, head).await;
    assert!(!second_head.contains("body"), "{second_head}");
    assert_eq!(
        hit_count(&mock),
        4,
        "HEAD кэшируется (как GET при convert_head on)"
    );
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_methods_post_opt_in_caches_post_and_still_get_head() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody",
        false,
    )
    .await;
    let (dir, cache) = cache_root("cache");
    let (running, zone) = boot_with_cache(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $request_method$uri;\n\
             proxy_cache_methods POST;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let _ = ask(running.addr, &get_close("/g")).await;
    let _ = ask(running.addr, &get_close("/g")).await;
    assert_eq!(hit_count(&mock), 1, "GET всегда входит в cache_methods");
    let post = "POST /p HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let _ = ask(running.addr, post).await;
    let _ = ask(running.addr, post).await;
    assert_eq!(hit_count(&mock), 2, "POST включён в cache_methods");
    let head = "HEAD /h HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
    let _ = ask(running.addr, head).await;
    wait_cached_key(&zone, "HEAD/h").await;
    let _ = ask(running.addr, head).await;
    assert_eq!(hit_count(&mock), 3, "HEAD всегда входит в cache_methods");
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_convert_head_on_fetches_get_and_populates_cache() {
    let (dir, cache) = cache_root("cache");
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody",
        false,
    )
    .await;
    let config = format!(
        "events {{ worker_connections 32; }}\n\
         http {{\n\
         proxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\n\
         proxy_cache_path {cache} keys_zone=one:1m;\n\
         server {{ listen 127.0.0.1:0;\n\
         location / {{\nproxy_cache one;\nproxy_pass http://{}; }} }} }}\n",
        mock.addr
    );
    let (running, zone) = boot_with_cache(&config).await;
    let head = ask(
        running.addr,
        "HEAD /h HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(
        !head.contains("body"),
        "ответ на HEAD должен быть без тела: {head}"
    );
    let heads = hit_heads(&mock);
    assert_eq!(heads.len(), 1, "{heads:?}");
    assert!(
        heads[0].starts_with("GET /h "),
        "convert_head on должен отправить GET вместо HEAD: {}",
        heads[0]
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while zone.stats().hot_entries == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "HEAD-ответ не сохранился в кэш"
        );
        sleep(Duration::from_millis(10)).await;
    }
    let get = ask(running.addr, &get_close("/h")).await;
    assert!(get.ends_with("body"), "{get}");
    assert_eq!(
        hit_count(&mock),
        1,
        "GET после HEAD должен получить сохранённый ответ"
    );
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_convert_head_off_does_not_convert_or_share_get_key() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody",
        false,
    )
    .await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $request_method$uri;\n\
             proxy_cache_convert_head off;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let head = "HEAD /h HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
    let first = ask(running.addr, head).await;
    assert!(first.starts_with("HTTP/1.1 200"), "{first}");
    assert!(!first.contains("body"), "{first}");
    let heads = hit_heads(&mock);
    assert_eq!(heads.len(), 1, "{heads:?}");
    assert!(
        heads[0].starts_with("HEAD /h "),
        "convert_head off не должен подменять метод: {}",
        heads[0]
    );
    let get = ask(running.addr, &get_close("/h")).await;
    assert!(get.ends_with("body"), "{get}");
    let get2 = ask(running.addr, &get_close("/h")).await;
    assert!(get2.ends_with("body"), "{get2}");
    assert_eq!(
        hit_count(&mock),
        2,
        "GET-запросы должны иметь свой ключ и HIT"
    );
    let after_get_head = ask(running.addr, head).await;
    assert!(!after_get_head.contains("body"), "{after_get_head}");
    assert_eq!(
        hit_count(&mock),
        3,
        "HEAD с ключом $request_method не должен брать GET-запись"
    );
    assert!(hit_heads(&mock)[2].starts_with("HEAD /h "));
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_min_uses_counts_per_key_and_no_cache_requests_still_count() {
    let (mock, _counter) = counting_mock().await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $uri;\n\
             proxy_cache_min_uses 2;\n\
             proxy_no_cache $arg_nocache;\n\
             proxy_cache_bypass $arg_bypass;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    // Первые два запроса — upstream, третий — HIT (сохранён второй ответ).
    let first = ask(running.addr, &get_close("/hot")).await;
    assert!(first.ends_with("v1"), "{first}");
    let second = ask(running.addr, &get_close("/hot")).await;
    assert!(second.ends_with("v2"), "{second}");
    assert_eq!(hit_count(&mock), 2);
    let third = ask(running.addr, &get_close("/hot")).await;
    assert!(third.ends_with("v2"), "{third}");
    assert_eq!(hit_count(&mock), 2);

    // Счётчик свой у каждого ключа: /other начинает с нуля.
    let other1 = ask(running.addr, &get_close("/other")).await;
    assert!(other1.ends_with("v3"), "{other1}");
    let other2 = ask(running.addr, &get_close("/other")).await;
    assert!(other2.ends_with("v4"), "{other2}");
    assert_eq!(hit_count(&mock), 4);
    let other3 = ask(running.addr, &get_close("/other")).await;
    assert!(other3.ends_with("v4"), "{other3}");
    assert_eq!(hit_count(&mock), 4);

    // no_cache не сохраняет, но использование ключа всё равно считается:
    // два no_cache-запроса + третий обычный → сохранён v7 → HIT.
    let n1 = ask(running.addr, &get_close("/n?nocache=1")).await;
    assert!(n1.ends_with("v5"), "{n1}");
    let n2 = ask(running.addr, &get_close("/n?nocache=1")).await;
    assert!(n2.ends_with("v6"), "{n2}");
    assert_eq!(hit_count(&mock), 6);
    let n3 = ask(running.addr, &get_close("/n")).await;
    assert!(n3.ends_with("v7"), "{n3}");
    assert_eq!(hit_count(&mock), 7);
    let n4 = ask(running.addr, &get_close("/n")).await;
    assert!(n4.ends_with("v7"), "{n4}");
    assert_eq!(hit_count(&mock), 7);

    // bypass-запрос не читает кэш, но сразу сохраняет ответ (как nginx:
    // для bypass создаётся cache-entry без порога min_uses).
    let bypass = ask(running.addr, &get_close("/b?bypass=1")).await;
    assert!(bypass.ends_with("v8"), "{bypass}");
    assert_eq!(hit_count(&mock), 8);
    let cached = ask(running.addr, &get_close("/b")).await;
    assert!(cached.ends_with("v8"), "{cached}");
    assert_eq!(hit_count(&mock), 8);
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_min_uses_concurrent_requests_populate_after_threshold() {
    let mock = Mock::run(|mut socket, hits| async move {
        if let Some((head, _)) = read_message(&mut socket).await {
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            sleep(Duration::from_millis(30)).await;
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nrace")
                .await;
        }
    })
    .await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_min_uses 2;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let mut tasks = Vec::new();
    for _ in 0..12 {
        let addr = running.addr;
        tasks.push(tokio::spawn(
            async move { ask(addr, &get_close("/race")).await },
        ));
    }
    for task in tasks {
        let response = task.await.unwrap();
        assert!(response.ends_with("race"), "{response}");
    }
    sleep(Duration::from_millis(50)).await;
    let before = hit_count(&mock);
    assert!(
        (2..=12).contains(&before),
        "после порога часть запросов должна была уйти в upstream: {before}"
    );
    let cached = ask(running.addr, &get_close("/race")).await;
    assert!(cached.ends_with("race"), "{cached}");
    assert_eq!(
        hit_count(&mock),
        before,
        "кэш должен быть заполнен после параллельных запросов"
    );
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cache_min_uses_counter_table_is_bounded_per_zone() {
    let dir = tempfile::tempdir().unwrap();
    let zone = CacheZone::open(
        "t".to_string(),
        1,
        dir.path().to_path_buf(),
        None,
        None,
        Vec::new(),
    );
    assert_eq!(zone.note_use("same"), 1);
    assert_eq!(zone.note_use("same"), 2);
    for index in 0..500 {
        zone.note_use(&format!("key-{index}"));
    }
    assert_eq!(
        zone.uses_len(),
        64,
        "keys_zone=1 даёт минимальный предел 64"
    );
    assert_eq!(
        zone.note_use("same"),
        1,
        "давно не использованный счётчик должен быть вытеснен (LRU)"
    );
    assert_eq!(zone.uses_len(), 64);
}

#[tokio::test]
async fn cache_status_variable_is_available_in_add_header_and_access_log() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody",
        false,
    )
    .await;
    let (dir, cache) = cache_root("cache");
    let log_path = dir.path().join("cache-status.log");
    let log_text = log_path.display().to_string().replace('\\', "/");
    let running = Running::boot(&conf(
        &format!(
            "proxy_cache_path {cache} keys_zone=one:1m;\n\
             log_format cs '$request_method $uri $upstream_cache_status';\n\
             access_log \"{log_text}\" cs;"
        ),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_valid 200 1m;\n\
             proxy_cache_bypass $arg_bypass;\n\
             add_header X-Cache-Status $upstream_cache_status always;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let miss = ask(running.addr, &get_close("/s")).await;
    assert_eq!(
        response_header_values(&miss, "x-cache-status"),
        vec!["MISS"],
        "{miss}"
    );
    let hit = ask(running.addr, &get_close("/s")).await;
    assert_eq!(
        response_header_values(&hit, "x-cache-status"),
        vec!["HIT"],
        "{hit}"
    );
    let bypass = ask(running.addr, &get_close("/s?bypass=1")).await;
    assert_eq!(
        response_header_values(&bypass, "x-cache-status"),
        vec!["BYPASS"],
        "{bypass}"
    );
    // access_log пишется после завершения тела; ждём три строки.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let text = loop {
        let text = std::fs::read_to_string(&log_path).unwrap_or_default();
        if text.lines().count() >= 3 {
            break text;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "нет строк лога: {text:?}"
        );
        sleep(Duration::from_millis(10)).await;
    };
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[0], "GET /s MISS", "{lines:?}");
    assert_eq!(lines[1], "GET /s HIT", "{lines:?}");
    assert_eq!(lines[2], "GET /s BYPASS", "{lines:?}");
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

/// Юнит-семантика `cache_max_range_offset_ok`: точное повторение порядка
/// проверок nginx `ngx_http_upstream_cache_check_range` (включая поведение
/// `ngx_atoof` на неразбираемых числах).
#[test]
fn cache_max_range_offset_gate_unit_semantics() {
    let range = |value: &str| HeaderValue::from_str(value).unwrap();
    // Директива не задана — ограничений нет, любой range кэшируем.
    assert!(cache_max_range_offset_ok(None, Some(&range("bytes=500-600"))));
    // Без заголовка Range ответ сохраняется всегда.
    assert!(cache_max_range_offset_ok(Some(100), None));
    // Порог 0 отвергает любой range — проверка идёт до сверки префикса.
    assert!(!cache_max_range_offset_ok(Some(0), Some(&range("bytes=0-9"))));
    assert!(!cache_max_range_offset_ok(Some(0), Some(&range("BYTES=0-9"))));
    assert!(!cache_max_range_offset_ok(Some(0), Some(&range("items=0-9"))));
    // Не-`bytes=` range не затрагивается порогом (префикс сверяется без
    // учёта регистра).
    assert!(cache_max_range_offset_ok(Some(100), Some(&range("items=0-9"))));
    assert!(cache_max_range_offset_ok(Some(100), Some(&range("BYTES=50-60"))));
    // "bytes=" без цифр короче 7 байт — nginx возвращает OK.
    assert!(cache_max_range_offset_ok(Some(100), Some(&range("bytes="))));
    // Суффиксный range с неизвестным началом — DECLINED.
    assert!(!cache_max_range_offset_ok(Some(100), Some(&range("bytes=-500"))));
    assert!(!cache_max_range_offset_ok(Some(100), Some(&range("bytes=-"))));
    // Пробелы после "bytes=" пропускаются.
    assert!(!cache_max_range_offset_ok(Some(100), Some(&range("bytes=  500-600"))));
    assert!(cache_max_range_offset_ok(Some(100), Some(&range("bytes=  99-600"))));
    // Граница порога: offset >= порога — DECLINED, offset < порога — OK.
    assert!(cache_max_range_offset_ok(Some(100), Some(&range("bytes=99-"))));
    assert!(!cache_max_range_offset_ok(Some(100), Some(&range("bytes=100-"))));
    assert!(!cache_max_range_offset_ok(Some(100), Some(&range("bytes=101-200"))));
    // Ведущие нули разбираются как обычные цифры.
    assert!(cache_max_range_offset_ok(Some(100), Some(&range("bytes=00099-"))));
    // Multi-range: nginx смотрит только на первое начало.
    assert!(cache_max_range_offset_ok(Some(100), Some(&range("bytes=0-1,150-200"))));
    assert!(!cache_max_range_offset_ok(Some(100), Some(&range("bytes=150-200,0-1"))));
    // Неразбираемые цифры: ngx_atoof возвращает ошибку (-1), а `-1 >= порог`
    // ложно — запрос остаётся кэшируемым.
    assert!(cache_max_range_offset_ok(Some(100), Some(&range("bytes=abc"))));
    // Число вне диапазона i64 (off_t) — та же ошибка разбора.
    assert!(cache_max_range_offset_ok(
        Some(100),
        Some(&range("bytes=99999999999999999999"))
    ));
    // Максимальный off_t при пороге 100 — конечно, больше порога.
    assert!(!cache_max_range_offset_ok(
        Some(100),
        Some(&range("bytes=9223372036854775807"))
    ));
}

#[test]
fn proxy_cache_max_range_offset_parser_inheritance_and_validation() {
    let config = load_config_text(
        "events { worker_connections 16; }\n\
         http {\n\
         proxy_cache_path c keys_zone=one:1m;\n\
         proxy_cache_max_range_offset 1k;\n\
         server { listen 127.0.0.1:0;\n\
         location /inherit { proxy_cache one; proxy_pass http://127.0.0.1:9; }\n\
         location /zero {\n\
         proxy_cache one;\n\
         proxy_cache_max_range_offset 0;\n\
         proxy_pass http://127.0.0.1:9;\n\
         }\n\
         location /mb {\n\
         proxy_cache one;\n\
         proxy_cache_max_range_offset 2m;\n\
         proxy_pass http://127.0.0.1:9;\n\
         }\n\
         location /boundary {\n\
         proxy_cache one;\n\
         proxy_cache_max_range_offset 9223372036854775807;\n\
         proxy_pass http://127.0.0.1:9;\n\
         }\n\
         location /unset { proxy_cache one; proxy_pass http://127.0.0.1:9; }\n\
         }\n\
         }\n",
    )
    .unwrap();
    let inherit = location_proxy(&config, "/inherit");
    assert_eq!(inherit.cache_max_range_offset, Some(1024), "1k = 1024");
    let zero = location_proxy(&config, "/zero");
    assert_eq!(zero.cache_max_range_offset, Some(0), "свой 0 перезаписывает");
    let mb = location_proxy(&config, "/mb");
    assert_eq!(mb.cache_max_range_offset, Some(2 * 1024 * 1024));
    let boundary = location_proxy(&config, "/boundary");
    assert_eq!(
        boundary.cache_max_range_offset,
        Some(i64::MAX as u64),
        "максимальный off_t принимается"
    );
    let unset = location_proxy(&config, "/unset");
    assert_eq!(
        unset.cache_max_range_offset,
        Some(1024),
        "http-уровень наследуется location'ами"
    );
    // Без директивы ни на одном уровне — None (ограничение выключено).
    let defaults = load_config_text(
        "events { worker_connections 16; }\n\
         http { proxy_cache_path c keys_zone=one:1m;\n\
         server { listen 127.0.0.1:0;\n\
         location /d { proxy_cache one; proxy_pass http://127.0.0.1:9; } } }\n",
    )
    .unwrap();
    let default = location_proxy(&defaults, "/d");
    assert_eq!(default.cache_max_range_offset, None);

    let bad = [
        "proxy_cache_max_range_offset;",
        "proxy_cache_max_range_offset abc;",
        "proxy_cache_max_range_offset -1;",
        "proxy_cache_max_range_offset 1.5;",
        // NGX_MAX_OFF_T_VALUE (i64::MAX) + 1: nginx хранит значение в off_t.
        "proxy_cache_max_range_offset 9223372036854775808;",
        "proxy_cache_max_range_offset 18446744073709551616;",
        "proxy_cache_max_range_offset $arg_x;",
        "proxy_cache_max_range_offset 1k 2k;",
        "proxy_cache_max_range_offset 1;\nproxy_cache_max_range_offset 2;",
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
}

/// `proxy_cache_max_range_offset` отключает сохранение, а не чтение:
/// свежий HIT отдаётся до проверки порога; range с началом >= порога уходит
/// в upstream, но ответ не сохраняется; bypass проверку пропускает.
#[tokio::test]
async fn proxy_cache_max_range_offset_gates_saving_not_reading() {
    let (mock, _counter) = counting_mock().await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&conf(
        &format!("proxy_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "proxy_cache one;\n\
             proxy_cache_key $uri;\n\
             proxy_cache_bypass $arg_bypass;\n\
             proxy_cache_max_range_offset 64;\n\
             add_header X-Cache-Status $upstream_cache_status always;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;

    // Обычный запрос: MISS, ответ сохраняется.
    let plain = ask(running.addr, &get_close("/item")).await;
    assert!(plain.ends_with("v1"), "{plain}");
    assert_eq!(response_header_values(&plain, "x-cache-status"), vec!["MISS"]);
    assert_eq!(hit_count(&mock), 1);

    // Свежий HIT возвращается до порога: любой Range, включая за порогом,
    // читается из кэша и до upstream не доходит.
    for range in ["bytes=10-19", "bytes=64-73"] {
        let resp = ask(running.addr, &request_with_range("/item", range)).await;
        assert!(resp.ends_with("v1"), "{resp}");
        assert_eq!(
            response_header_values(&resp, "x-cache-status"),
            vec!["HIT"],
            "{resp}"
        );
    }
    assert_eq!(hit_count(&mock), 1, "range-чтение не должно идти в upstream");

    // Холодный ключ + range за порогом: ответ уходит клиенту, но не
    // сохраняется — следующий обычный запрос снова MISS.
    let cold = ask(running.addr, &request_with_range("/cold", "bytes=64-73")).await;
    assert!(cold.ends_with("v2"), "{cold}");
    assert_eq!(response_header_values(&cold, "x-cache-status"), vec!["MISS"]);
    assert_eq!(hit_count(&mock), 2);
    let heads = hit_heads(&mock);
    assert!(
        !heads[1].to_ascii_lowercase().contains("range:"),
        "upstream не должен получать Range: {:?}",
        heads[1]
    );
    let cold_plain = ask(running.addr, &get_close("/cold")).await;
    assert!(
        cold_plain.ends_with("v3"),
        "запись не должна сохраниться: {cold_plain}"
    );
    assert_eq!(
        response_header_values(&cold_plain, "x-cache-status"),
        vec!["MISS"]
    );
    assert_eq!(hit_count(&mock), 3);

    // Начало ниже порога: ответ сохраняется, последующий range его читает.
    let low = ask(running.addr, &request_with_range("/low", "bytes=63-72")).await;
    assert!(low.ends_with("v4"), "{low}");
    assert_eq!(hit_count(&mock), 4);
    let low_hit = ask(running.addr, &request_with_range("/low", "bytes=0-9")).await;
    assert!(low_hit.ends_with("v4"), "{low_hit}");
    assert_eq!(response_header_values(&low_hit, "x-cache-status"), vec!["HIT"]);
    assert_eq!(hit_count(&mock), 4);

    // Суффиксный range (bytes=-5): холодный ответ не сохраняется.
    let suffix = ask(running.addr, &request_with_range("/suffix", "bytes=-5")).await;
    assert!(suffix.ends_with("v5"), "{suffix}");
    assert_eq!(hit_count(&mock), 5);
    let suffix_plain = ask(running.addr, &get_close("/suffix")).await;
    assert!(
        suffix_plain.ends_with("v6"),
        "суффиксный range не сохраняется: {suffix_plain}"
    );
    assert_eq!(hit_count(&mock), 6);

    // Неразбираемое начало (`bytes=abc`): ngx_atoof ошибается, запрос
    // остаётся кэшируемым — запись появляется.
    let bad = ask(running.addr, &request_with_range("/bad", "bytes=abc")).await;
    assert!(bad.ends_with("v7"), "{bad}");
    assert_eq!(hit_count(&mock), 7);
    let bad_hit = ask(running.addr, &get_close("/bad")).await;
    assert!(bad_hit.ends_with("v7"), "{bad_hit}");
    assert_eq!(response_header_values(&bad_hit, "x-cache-status"), vec!["HIT"]);
    assert_eq!(hit_count(&mock), 7);

    // Bypass пропускает проверку порога: range-ответ сохраняется, и обычный
    // последующий запрос читает его как HIT ($uri не включает query).
    let bypass = ask(
        running.addr,
        "GET /item?bypass=1 HTTP/1.1\r\nHost: t\r\nRange: bytes=64-73\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(bypass.ends_with("v8"), "{bypass}");
    assert_eq!(
        response_header_values(&bypass, "x-cache-status"),
        vec!["BYPASS"]
    );
    assert_eq!(hit_count(&mock), 8);
    let after = ask(running.addr, &get_close("/item")).await;
    assert!(after.ends_with("v8"), "bypass-ответ должен сохраниться: {after}");
    assert_eq!(response_header_values(&after, "x-cache-status"), vec!["HIT"]);
    assert_eq!(hit_count(&mock), 8);

    let _ = dir;
    running.stop().await;
    mock.stop().await;
}
