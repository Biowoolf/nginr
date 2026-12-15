// PROXY-03: управление запросом (`proxy_method`, `proxy_set_body`,
// `proxy_pass_request_headers/body`, `proxy_pass_header`, `proxy_ignore_headers`).

const RC_OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

/// Mock хранит `format!("{head}\n{body}")`: сам head содержит CRLF, поэтому
/// разделитель — одиночный `\n` не после `\r`.
fn rc_split(hit: &str) -> (&str, &str) {
    let bytes = hit.as_bytes();
    for (index, byte) in bytes.iter().enumerate() {
        if *byte == b'\n' && (index == 0 || bytes[index - 1] != b'\r') {
            return (&hit[..index], &hit[index + 1..]);
        }
    }
    (hit, "")
}

fn rc_head(hit: &str) -> &str {
    rc_split(hit).0
}

fn rc_body(hit: &str) -> &str {
    rc_split(hit).1
}

fn rc_header(hit: &str, name: &str) -> Option<String> {
    rc_head(hit)
        .split("\r\n")
        .skip(1)
        .filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case(name)
                .then(|| value.trim().to_string())
        })
        .next()
}

fn rc_has_header(hit: &str, name: &str) -> bool {
    rc_header(hit, name).is_some()
}

fn rc_last(mock: &Mock) -> String {
    mock.hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .last()
        .cloned()
        .expect("апстрим не получил запрос")
}

fn rc_hits(mock: &Mock) -> usize {
    mock.hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .len()
}

/// Полный конфиг с произвольным содержимым server-блока.
fn rc_raw(http_extra: &str, server_inner: &str) -> String {
    format!(
        "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\n{http_extra}\nserver {{\nlisten 127.0.0.1:0;\n{server_inner}\n}}\n}}\n"
    )
}

#[test]
fn request_controls_parser_defaults_inheritance_and_arrays() {
    let text = rc_raw(
        "proxy_method PUT;\n\
         proxy_set_body \"root-$arg_v\";\n\
         proxy_pass_request_headers off;\n\
         proxy_pass_request_body off;\n\
         proxy_pass_header Server;\n\
         proxy_pass_header X-Pad;\n\
         proxy_hide_header X-Root-Hide;\n\
         proxy_ignore_headers Cache-Control Expires;\n\
         proxy_set_header X-From-Auth \"$auth_user\";",
        "auth_request /auth;\n\
         auth_request_set $auth_user $upstream_http_x_user;\n\
         location /a { proxy_pass http://127.0.0.1:1; }\n\
         location /b {\n\
           proxy_method $request_method;\n\
           proxy_pass_request_headers on;\n\
           proxy_pass_header X-Accel-Expires;\n\
           proxy_hide_header X-Local-Hide;\n\
           proxy_ignore_headers Vary;\n\
           proxy_set_header X-Method $request_method;\n\
           proxy_pass http://127.0.0.1:1;\n\
         }\n\
         location /c { proxy_pass http://127.0.0.1:1; }",
    );
    let config = load_config_text(&text).expect("config");
    let a = location_proxy(&config, "/a");
    assert!(!a.pass_request_headers);
    assert!(!a.pass_request_body);
    assert!(
        matches!(&a.method, Some(crate::proxy::ProxyMethod::Literal(method)) if method == "PUT"),
        "{:?}",
        a.method
    );
    assert!(matches!(
        &a.set_body,
        Some(crate::proxy::ProxyBody::Template(_))
    ));
    let from_auth = a
        .headers
        .iter()
        .find(|set| set.name == "X-From-Auth")
        .expect("X-From-Auth");
    assert!(from_auth.template.is_some(), "auth var template expected");
    // Дефолтный nginx hide-список минус proxy_pass_header.
    assert!(!a.hide.iter().any(|field| field == "server"));
    assert!(!a.hide.iter().any(|field| field == "x-pad"));
    assert!(a.hide.iter().any(|field| field == "date"));
    assert!(a.hide.iter().any(|field| field == "x-accel-expires"));
    assert!(a.hide.iter().any(|field| field == "x-root-hide"));
    assert_eq!(
        a.ignore_headers,
        crate::proxy::IGNORE_CACHE_CONTROL | crate::proxy::IGNORE_EXPIRES
    );

    // /b: собственная директива заменяет унаследованный набор целиком.
    let b = location_proxy(&config, "/b");
    assert!(b.pass_request_headers);
    assert!(!b.pass_request_body);
    assert!(matches!(
        &b.method,
        Some(crate::proxy::ProxyMethod::Template(_))
    ));
    assert!(b.set_body.is_some());
    assert!(!b.hide.iter().any(|field| field == "x-root-hide"));
    assert!(b.hide.iter().any(|field| field == "x-local-hide"));
    assert!(!b.hide.iter().any(|field| field == "x-accel-expires"));
    assert!(b.hide.iter().any(|field| field == "server"));
    assert_eq!(b.ignore_headers, crate::proxy::IGNORE_VARY);
    let method_header = b
        .headers
        .iter()
        .find(|set| set.name == "X-Method")
        .expect("X-Method");
    assert!(method_header.template.is_some());

    // /c наследует http-уровень.
    let c = location_proxy(&config, "/c");
    assert!(!c.pass_request_headers);
    assert!(matches!(
        &c.method,
        Some(crate::proxy::ProxyMethod::Literal(method)) if method == "PUT"
    ));
    assert_eq!(
        c.ignore_headers,
        crate::proxy::IGNORE_CACHE_CONTROL | crate::proxy::IGNORE_EXPIRES
    );

    // Дефолты отдельного конфига.
    let defaults =
        load_config_text(&conf("", "proxy_pass http://127.0.0.1:1;")).expect("defaults config");
    let d = location_proxy(&defaults, "/");
    assert!(d.pass_request_headers);
    assert!(d.pass_request_body);
    assert_eq!(d.ignore_headers, 0);
    assert!(d.method.is_none());
    assert!(d.set_body.is_none());
    for name in crate::proxy::DEFAULT_HIDE_HEADERS {
        assert!(d.hide.iter().any(|field| field == name), "{name}");
    }

    // Несколько директив одного уровня накапливаются.
    let text = rc_raw(
        "",
        "location / {\n\
           proxy_pass_header Server;\n\
           proxy_pass_header X-Pad;\n\
           proxy_hide_header X-One;\n\
           proxy_hide_header X-Two;\n\
           proxy_ignore_headers Cache-Control;\n\
           proxy_ignore_headers Vary Set-Cookie;\n\
           proxy_pass http://127.0.0.1:1;\n\
         }",
    );
    let config = load_config_text(&text).expect("accumulate config");
    let p = location_proxy(&config, "/");
    assert_eq!(
        p.ignore_headers,
        crate::proxy::IGNORE_CACHE_CONTROL
            | crate::proxy::IGNORE_VARY
            | crate::proxy::IGNORE_SET_COOKIE
    );
    assert!(!p.hide.iter().any(|field| field == "server"));
    assert!(!p.hide.iter().any(|field| field == "x-pad"));
    assert!(p.hide.iter().any(|field| field == "x-one"));
    assert!(p.hide.iter().any(|field| field == "x-two"));
}

#[test]
fn request_controls_parser_rejects_bad_values_duplicates_and_unknown_fields() {
    let cases: &[(&str, &str)] = &[
        ("proxy_method \"BAD METHOD\";", "proxy_method"),
        ("proxy_method \"\";", "proxy_method"),
        ("proxy_method \"GE(T)\";", "proxy_method"),
        ("proxy_method GET; proxy_method POST;", "proxy_method"),
        ("proxy_set_body a; proxy_set_body b;", "proxy_set_body"),
        ("proxy_set_body;", "proxy_set_body"),
        ("proxy_set_body \"$nope\";", "proxy_set_body"),
        (
            "proxy_pass_request_headers 1;",
            "proxy_pass_request_headers",
        ),
        ("proxy_pass_request_headers on off;", "нужен один аргумент"),
        (
            "proxy_pass_request_headers on; proxy_pass_request_headers off;",
            "proxy_pass_request_headers",
        ),
        (
            "proxy_pass_request_body on; proxy_pass_request_body off;",
            "proxy_pass_request_body",
        ),
        ("proxy_pass_request_body maybe;", "proxy_pass_request_body"),
        ("proxy_pass_header \"Bad Name\";", "proxy_pass_header"),
        ("proxy_ignore_headers;", "proxy_ignore_headers"),
        ("proxy_ignore_headers X-Nope;", "proxy_ignore_headers"),
        ("proxy_set_header X-A \"$nope\";", "proxy_set_header"),
        ("proxy_set_header X-A \"a\\r\\nb\";", "proxy_set_header"),
    ];
    for (directive, needle) in cases {
        let text = conf("", &format!("{directive}\nproxy_pass http://127.0.0.1:1;"));
        let err = match load_config_text(&text) {
            Ok(_) => panic!("должно быть ошибкой: {directive}"),
            Err(err) => err,
        };
        let message = format!("{err}");
        assert!(message.contains(needle), "{directive}: {message}");
    }
    // Управляющий символ в литеральном методе — тоже ошибка.
    let text = conf(
        "",
        "proxy_method \"GE\u{7}T\";\nproxy_pass http://127.0.0.1:1;",
    );
    assert!(load_config_text(&text).is_err());

    // Неверный контекст: proxy_method не принимается в upstream.
    let text = rc_raw(
        "",
        "upstream u { proxy_method GET; server 127.0.0.1:1; }\nlocation / { proxy_pass http://u; }",
    );
    assert!(load_config_text(&text).is_err());
}

#[tokio::test]
async fn proxy_method_overrides_upstream_line_but_access_and_request_vars_keep_original() {
    let mock = Mock::serve(RC_OK, false).await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "limit_except GET {{ deny all; }}\n\
             proxy_method POST;\n\
             proxy_set_header X-Client-Method $request_method;\n\
             proxy_set_header X-Client-Uri $uri;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET /mt?a=1 HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.contains("200"), "{response}");
    let hit = rc_last(&mock);
    assert!(hit.starts_with("POST /mt?a=1 HTTP/1.0"), "{hit}");
    assert_eq!(rc_header(&hit, "x-client-method").as_deref(), Some("GET"));
    assert_eq!(rc_header(&hit, "x-client-uri").as_deref(), Some("/mt"));
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_method_keeps_cache_method_decision_on_original_method() {
    let mock = Mock::serve(RC_OK, false).await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&format!(
        "events {{ worker_connections 64; }}\n\
         http {{\n\
           proxy_connect_timeout 2s;\n\
           proxy_read_timeout 2s;\n\
           proxy_send_timeout 2s;\n\
           proxy_cache_path {cache} keys_zone=one:1m;\n\
           server {{\n\
             listen 127.0.0.1:0;\n\
             location / {{\n\
               proxy_cache one;\n\
               proxy_cache_valid 200 10m;\n\
               proxy_method POST;\n\
               proxy_pass http://{};\n\
             }}\n\
           }}\n\
         }}\n",
        mock.addr
    ))
    .await;
    let first = ask(
        running.addr,
        "GET /cached HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    let second = ask(
        running.addr,
        "GET /cached HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(first.contains("200") && second.contains("200"));
    assert_eq!(
        rc_hits(&mock),
        1,
        "GET-запрос с proxy_method POST должен кэшироваться"
    );
    assert!(rc_last(&mock).starts_with("POST /cached HTTP/1.0"));
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_method_follows_cache_convert_head_precedence() {
    let mock = Mock::serve(RC_OK, false).await;
    let (dir, cache) = cache_root("cache");
    let running = Running::boot(&format!(
        "events {{ worker_connections 64; }}\n\
         http {{\n\
           proxy_connect_timeout 2s;\n\
           proxy_read_timeout 2s;\n\
           proxy_send_timeout 2s;\n\
           proxy_cache_path {cache} keys_zone=one:1m;\n\
           server {{\n\
             listen 127.0.0.1:0;\n\
             location / {{\n\
               proxy_cache one;\n\
               proxy_cache_valid 200 10m;\n\
               proxy_method PUT;\n\
               proxy_pass http://{};\n\
             }}\n\
           }}\n\
         }}\n",
        mock.addr
    ))
    .await;
    let head = ask(
        running.addr,
        "HEAD /h HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(head.contains("200"), "{head}");
    let hit = rc_last(&mock);
    assert!(
        hit.starts_with("GET /h HTTP/1.0"),
        "convert_head имеет приоритет: {hit}"
    );
    let _ = dir;
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_method_override_keeps_client_body_and_content_length() {
    let mock = Mock::serve(RC_OK, false).await;
    let running = Running::boot(&conf(
        "",
        &format!("proxy_method PUT;\nproxy_pass http://{};", mock.addr),
    ))
    .await;
    let response = ask(
        running.addr,
        "POST /mb HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    )
    .await;
    assert!(response.contains("200"), "{response}");
    let hit = rc_last(&mock);
    assert!(hit.starts_with("PUT /mb HTTP/1.0"), "{hit}");
    assert_eq!(rc_body(&hit), "hello", "тело должно уйти как было: {hit}");
    assert_eq!(
        rc_header(&hit, "content-length").as_deref(),
        Some("5"),
        "{hit}"
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_method_template_expands_and_rejects_invalid_values_without_injection() {
    let mock = Mock::serve(RC_OK, false).await;
    let running = Running::boot(&conf(
        "",
        &format!("proxy_method $arg_m;\nproxy_pass http://{};", mock.addr),
    ))
    .await;
    let ok = ask(
        running.addr,
        "GET /?m=PATCH HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(ok.contains("200"), "{ok}");
    let hit = rc_last(&mock);
    assert!(hit.starts_with("PATCH /?m=PATCH HTTP/1.0"), "{hit}");
    assert_eq!(rc_hits(&mock), 1);
    running.stop().await;

    // Недопустимое после раскрытия значение -> 500, апстрим не получает запрос.
    let bad_running = Running::boot(&conf(
        "",
        &format!(
            "proxy_method $http_x_method;\nproxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let bad = ask(
        bad_running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nX-Method: BAD METHOD\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(bad.contains("500"), "{bad}");
    let empty = ask(
        bad_running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nX-Method: \r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(empty.contains("500"), "{empty}");
    assert_eq!(
        rc_hits(&mock),
        1,
        "невалидный proxy_method не должен уходить в апстрим"
    );
    bad_running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_set_body_replaces_client_body_with_template_and_correct_length() {
    let mock = Mock::serve(RC_OK, false).await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_set_body \"replacement=$arg_v\";\nproxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let response = ask(
        running.addr,
        "POST /b?v=xyz HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    )
    .await;
    assert!(response.contains("200"), "{response}");
    let hit = rc_last(&mock);
    assert_eq!(rc_body(&hit), "replacement=xyz");
    assert_eq!(
        rc_header(&hit, "content-length").as_deref(),
        Some("15"),
        "{hit}"
    );
    assert!(hit.starts_with("POST /b?v=xyz HTTP/1.0"), "{hit}");
    assert!(
        !hit.contains("hello"),
        "исходное тело не должно уйти: {hit}"
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_set_body_empty_binary_and_pass_request_body_off() {
    // Пустое тело: Content-Length: 0, клиентское тело не уходит.
    let mock = Mock::serve(RC_OK, false).await;
    let running = Running::boot(&conf(
        "",
        &format!("proxy_set_body \"\";\nproxy_pass http://{};", mock.addr),
    ))
    .await;
    let response = ask(
        running.addr,
        "POST /empty HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    )
    .await;
    assert!(response.contains("200"), "{response}");
    let hit = rc_last(&mock);
    assert_eq!(rc_body(&hit), "");
    assert_eq!(
        rc_header(&hit, "content-length").as_deref(),
        Some("0"),
        "{hit}"
    );
    assert_eq!(rc_hits(&mock), 1);
    mock.stop().await;

    // Бинарное тело с NUL не обрезается.
    let mock = Mock::serve(RC_OK, false).await;
    let text = conf(
        "",
        &format!(
            "proxy_set_body \"A\u{0}B\";\nproxy_pass http://{};",
            mock.addr
        ),
    );
    let running = Running::boot(&text).await;
    let response = ask(
        running.addr,
        "GET /binary HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.contains("200"), "{response}");
    let hit = rc_last(&mock);
    assert_eq!(rc_body(&hit), "A\u{0}B");
    assert_eq!(
        rc_header(&hit, "content-length").as_deref(),
        Some("3"),
        "{hit}"
    );
    running.stop().await;
    mock.stop().await;

    // proxy_set_body сильнее proxy_pass_request_body off (nginx body_values).
    let mock = Mock::serve(RC_OK, false).await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_pass_request_body off;\nproxy_set_body \"set-body\";\nproxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let response = ask(
        running.addr,
        "POST /win HTTP/1.1\r\nHost: t\r\nContent-Length: 11\r\nConnection: close\r\n\r\nclient-body",
    )
    .await;
    assert!(response.contains("200"), "{response}");
    let hit = rc_last(&mock);
    assert_eq!(rc_body(&hit), "set-body");
    assert_eq!(
        rc_header(&hit, "content-length").as_deref(),
        Some("8"),
        "{hit}"
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_set_body_with_request_buffering_off_still_consumes_client_body_first() {
    let mock = Mock::serve(RC_OK, false).await;
    let running = Running::boot(&conf(
        "proxy_request_buffering off;",
        &format!(
            "proxy_set_body \"from-set\";\nproxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(
            b"POST /slow HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    sleep(Duration::from_millis(180)).await;
    assert_eq!(
        mock.accepts.load(Ordering::SeqCst),
        0,
        "proxy_set_body всегда дочитывает клиента до похода в апстрим"
    );
    client.write_all(b"hello").await.unwrap();
    let raw = timeout(
        Duration::from_secs(4),
        crate::http::read_response(&mut client),
    )
    .await
    .expect("нет ответа после отправки тела")
    .unwrap();
    assert!(String::from_utf8_lossy(&raw).contains("200"));
    let hit = rc_last(&mock);
    assert_eq!(rc_body(&hit), "from-set");
    assert_eq!(
        rc_header(&hit, "content-length").as_deref(),
        Some("8"),
        "{hit}"
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_pass_request_body_off_sends_no_body_and_clears_automatic_length() {
    let mock = Mock::serve(RC_OK, false).await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_pass_request_body off;\nproxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let response = ask(
        running.addr,
        "POST /x HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    )
    .await;
    assert!(response.contains("200"), "{response}");
    let hit = rc_last(&mock);
    assert!(hit.starts_with("POST /x HTTP/1.0"), "{hit}");
    assert_eq!(rc_body(&hit), "");
    assert!(
        matches!(
            rc_header(&hit, "content-length").as_deref(),
            None | Some("0")
        ),
        "автоматический Content-Length должен быть снят: {hit}"
    );
    assert!(!rc_has_header(&hit, "transfer-encoding"), "{hit}");
    running.stop().await;
    mock.stop().await;

    // Чанковое тело без чтения: длина не переносится.
    let mock = Mock::serve(RC_OK, false).await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_pass_request_body off;\nproxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let response = ask(
        running.addr,
        "POST /chunked HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
    )
    .await;
    assert!(response.contains("200"), "{response}");
    let hit = rc_last(&mock);
    assert_eq!(rc_body(&hit), "");
    assert!(!rc_has_header(&hit, "transfer-encoding"), "{hit}");
    assert!(
        matches!(
            rc_header(&hit, "content-length").as_deref(),
            None | Some("0")
        ),
        "{hit}"
    );
    running.stop().await;
    mock.stop().await;
}

/// `proxy_pass_request_body off` не передаёт тело, но chunked-поток всё равно
/// дочитывается до проверки `client_max_body_size`: сверх лимита — 413 без
/// соединения с апстримом.
#[tokio::test]
async fn proxy_pass_request_body_off_chunked_over_limit_is_413() {
    let mock = Mock::serve(RC_OK, false).await;
    let running = Running::boot(&conf(
        "client_max_body_size 4;",
        &format!(
            "proxy_pass_request_body off;\nproxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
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

#[tokio::test]
async fn proxy_pass_request_body_off_does_not_wait_for_unread_client_body() {
    let mock = Mock::serve(RC_OK, false).await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_pass_request_body off;\nproxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(
            b"POST /nowait HTTP/1.1\r\nHost: t\r\nContent-Length: 100\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let raw = timeout(
        Duration::from_secs(3),
        crate::http::read_response(&mut client),
    )
    .await
    .expect("ответ не должен ждать неотправленное тело клиента")
    .unwrap();
    assert!(String::from_utf8_lossy(&raw).contains("200"));
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_pass_request_headers_off_keeps_explicit_headers_and_default_host() {
    let mock = Mock::serve(RC_OK, false).await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_pass_request_headers off;\n\
             proxy_set_header X-Explicit kept;\n\
             proxy_set_header X-Echo $http_x_client;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET /h HTTP/1.1\r\nHost: client-host\r\nX-Client: secret-value\r\nAuthorization: Bearer token\r\nCookie: a=b\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.contains("200"), "{response}");
    let hit = rc_last(&mock);
    let lowercase = hit.to_ascii_lowercase();
    assert_eq!(rc_header(&hit, "x-explicit").as_deref(), Some("kept"));
    assert_eq!(
        rc_header(&hit, "x-echo").as_deref(),
        Some("secret-value"),
        "переменные заголовков читают исходный запрос и при pass_request_headers off: {hit}"
    );
    assert_eq!(
        rc_header(&hit, "host").as_deref(),
        Some(format!("127.0.0.1:{}", mock.addr.port()).as_str()),
        "дефолтный Host: $proxy_host остаётся: {hit}"
    );
    assert!(!lowercase.contains("x-client"), "{hit}");
    assert!(!lowercase.contains("authorization"), "{hit}");
    assert!(!lowercase.contains("cookie"), "{hit}");
    assert!(!lowercase.contains("client-host"), "{hit}");
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_pass_request_headers_off_still_forwards_body_and_generated_length() {
    let mock = Mock::serve(RC_OK, false).await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_pass_request_headers off;\nproxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let response = ask(
        running.addr,
        "POST /body HTTP/1.1\r\nHost: client-host\r\nContent-Length: 5\r\nX-Client: secret\r\nConnection: close\r\n\r\nhello",
    )
    .await;
    assert!(response.contains("200"), "{response}");
    let hit = rc_last(&mock);
    assert_eq!(rc_body(&hit), "hello");
    assert_eq!(
        rc_header(&hit, "content-length").as_deref(),
        Some("5"),
        "{hit}"
    );
    assert!(rc_has_header(&hit, "host"), "{hit}");
    assert!(!hit.to_ascii_lowercase().contains("x-client"), "{hit}");
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_pass_header_restores_default_hidden_fields_and_explicit_hide_wins() {
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nServer: upstream-srv\r\nX-Pad: pad\r\nX-Accel-Buffering: no\r\nX-Accel-Expires: 30\r\nX-Custom: custom\r\nConnection: close\r\n\r\nok";
    let mock = Mock::serve(response, false).await;
    let running = Running::boot(&conf("", &format!("proxy_pass http://{};", mock.addr))).await;
    let raw = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    let lowercase = raw.to_ascii_lowercase();
    assert!(raw.contains("200") && raw.contains("ok"), "{raw}");
    for hidden in [
        "upstream-srv",
        "x-pad:",
        "x-accel-buffering",
        "x-accel-expires",
    ] {
        assert!(
            !lowercase.contains(hidden),
            "должно быть скрыто ({hidden}): {raw}"
        );
    }
    assert!(lowercase.contains("x-custom"), "{raw}");
    running.stop().await;

    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_pass_header Server;\n\
             proxy_pass_header X-Pad;\n\
             proxy_pass_header X-Custom;\n\
             proxy_hide_header X-Custom;\n\
             proxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let raw = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    let lowercase = raw.to_ascii_lowercase();
    assert!(raw.contains("upstream-srv"), "Server должен пройти: {raw}");
    assert!(raw.contains("x-pad: pad"), "X-Pad должен пройти: {raw}");
    assert!(
        !lowercase.contains("x-custom"),
        "явный hide сильнее pass: {raw}"
    );
    assert!(!lowercase.contains("x-accel-expires"), "{raw}");
    running.stop().await;
    mock.stop().await;
}

fn rc_cache_config(cache: &str, extra: &str, upstream: SocketAddr) -> String {
    format!(
        "events {{ worker_connections 64; }}\n\
         http {{\n\
           proxy_connect_timeout 2s;\n\
           proxy_read_timeout 2s;\n\
           proxy_send_timeout 2s;\n\
           proxy_cache_path {cache} keys_zone=one:1m;\n\
           server {{\n\
             listen 127.0.0.1:0;\n\
             location / {{\n\
               proxy_cache one;\n\
               proxy_cache_valid 200 10m;\n\
               {extra}\n\
               proxy_pass http://{upstream};\n\
             }}\n\
           }}\n\
         }}\n"
    )
}

fn rc_cache_get(_addr: SocketAddr) -> String {
    "GET /item HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n".to_string()
}

#[tokio::test]
async fn proxy_ignore_headers_disables_cache_header_effects_field_by_field() {
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nCache-Control: no-store\r\nSet-Cookie: a=b\r\nVary: *\r\nX-Accel-Expires: 0\r\nExpires: Thu, 01 Jan 1970 00:00:01 GMT\r\nConnection: close\r\n\r\nok";

    // Без ignore ответ не кэшируется.
    let mock = Mock::serve(response, false).await;
    let (_dir, cache) = cache_root("cache");
    let running = Running::boot(&rc_cache_config(&cache, "", mock.addr)).await;
    for _ in 0..2 {
        let raw = ask(running.addr, &rc_cache_get(running.addr)).await;
        assert!(raw.contains("200"), "{raw}");
    }
    assert_eq!(rc_hits(&mock), 2, "маркеры должны запрещать кэш");
    running.stop().await;
    mock.stop().await;

    // Игнорируем только Cache-Control — остальные маркеры всё ещё запрещают.
    let mock = Mock::serve(response, false).await;
    let (_dir2, cache2) = cache_root("cache");
    let running = Running::boot(&rc_cache_config(
        &cache2,
        "proxy_ignore_headers Cache-Control;",
        mock.addr,
    ))
    .await;
    for _ in 0..2 {
        let raw = ask(running.addr, &rc_cache_get(running.addr)).await;
        assert!(raw.contains("200"), "{raw}");
    }
    assert_eq!(rc_hits(&mock), 2, "Set-Cookie всё ещё запрещает кэш");
    running.stop().await;
    mock.stop().await;

    // Игнорируем все поля — ответ кэшируется.
    let mock = Mock::serve(response, false).await;
    let (_dir3, cache3) = cache_root("cache");
    let running = Running::boot(&rc_cache_config(
        &cache3,
        "proxy_ignore_headers Cache-Control Set-Cookie Vary X-Accel-Expires Expires;",
        mock.addr,
    ))
    .await;
    let first = ask(running.addr, &rc_cache_get(running.addr)).await;
    let second = ask(running.addr, &rc_cache_get(running.addr)).await;
    assert!(first.contains("200") && second.contains("200"));
    assert_eq!(
        rc_hits(&mock),
        1,
        "после ignore все маркеры кэшируемости сняты"
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_ignore_headers_x_accel_buffering_controls_cache_save() {
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Accel-Buffering: no\r\nConnection: close\r\n\r\nok";
    // Без ignore X-Accel-Buffering: no отключает буферизацию и сохранение в кэш.
    let mock = Mock::serve(response, false).await;
    let (_dir, cache) = cache_root("cache");
    let running = Running::boot(&rc_cache_config(&cache, "", mock.addr)).await;
    for _ in 0..2 {
        let raw = ask(running.addr, &rc_cache_get(running.addr)).await;
        assert!(raw.contains("200"), "{raw}");
    }
    assert_eq!(
        rc_hits(&mock),
        2,
        "X-Accel-Buffering: no не должен кэшироваться"
    );
    running.stop().await;
    mock.stop().await;

    let mock = Mock::serve(response, false).await;
    let (_dir2, cache2) = cache_root("cache");
    let running = Running::boot(&rc_cache_config(
        &cache2,
        "proxy_ignore_headers X-Accel-Buffering;",
        mock.addr,
    ))
    .await;
    for _ in 0..2 {
        let raw = ask(running.addr, &rc_cache_get(running.addr)).await;
        assert!(raw.contains("200"), "{raw}");
    }
    assert_eq!(
        rc_hits(&mock),
        1,
        "с proxy_ignore_headers X-Accel-Buffering ответ кэшируется"
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_cache_header_ttl_overrides_cache_valid_and_x_accel_expires_can_be_ignored() {
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nCache-Control: max-age=600\r\nX-Accel-Expires: 1\r\nConnection: close\r\n\r\nok";
    // Два одинаковых апстрима с разными зонами кэша: без ignore действует
    // X-Accel-Expires: 1 (приоритетнее Cache-Control), с ignore — max-age=600.
    let mock_no_ignore = Mock::serve(response, false).await;
    let mock_ignore = Mock::serve(response, false).await;
    let (_dir, cache_a) = cache_root("cache");
    let (_dir2, cache_b) = cache_root("cache");
    let running_a = Running::boot(&rc_cache_config(&cache_a, "", mock_no_ignore.addr)).await;
    let running_b = Running::boot(&rc_cache_config(
        &cache_b,
        "proxy_ignore_headers X-Accel-Expires;",
        mock_ignore.addr,
    ))
    .await;
    for _ in 0..2 {
        assert!(ask(running_a.addr, &rc_cache_get(running_a.addr))
            .await
            .contains("200"));
        assert!(ask(running_b.addr, &rc_cache_get(running_b.addr))
            .await
            .contains("200"));
    }
    assert_eq!(rc_hits(&mock_no_ignore), 1);
    assert_eq!(rc_hits(&mock_ignore), 1);
    sleep(Duration::from_millis(1200)).await;
    // X-Accel-Expires: 1 истёк -> второй поход в апстрим.
    assert!(ask(running_a.addr, &rc_cache_get(running_a.addr))
        .await
        .contains("200"));
    // С ignore X-Accel-Expires действует Cache-Control: max-age=600 -> кэш.
    assert!(ask(running_b.addr, &rc_cache_get(running_b.addr))
        .await
        .contains("200"));
    assert_eq!(
        rc_hits(&mock_no_ignore),
        2,
        "X-Accel-Expires: 1 должен был истечь"
    );
    assert_eq!(
        rc_hits(&mock_ignore),
        1,
        "с ignore X-Accel-Expires должен действовать max-age=600"
    );
    running_a.stop().await;
    running_b.stop().await;
    mock_no_ignore.stop().await;
    mock_ignore.stop().await;
}

#[tokio::test]
async fn proxy_set_header_and_body_templates_see_auth_request_set_values_after_auth() {
    let auth = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-User: alice-canary\r\nX-Role: editor\r\nConnection: close\r\n\r\nok",
        false,
    )
    .await;
    let main = Mock::serve(RC_OK, false).await;
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("access.log");
    let log_text = log.display().to_string().replace('\\', "/");
    let text = format!(
        "events {{ worker_connections 64; }}\n\
         http {{\n\
           proxy_connect_timeout 2s;\n\
           proxy_read_timeout 2s;\n\
           proxy_send_timeout 2s;\n\
           log_format compact \"$status|$request_method\";\n\
           access_log \"{log_text}\" compact;\n\
           server {{\n\
             listen 127.0.0.1:0;\n\
             location = /auth {{\n\
               internal;\n\
               proxy_pass http://{auth_addr};\n\
             }}\n\
             location / {{\n\
               auth_request /auth;\n\
               auth_request_set $auth_user $upstream_http_x_user;\n\
               auth_request_set $auth_role $upstream_http_x_role;\n\
               proxy_set_header X-Auth-User \"$auth_user\";\n\
               proxy_set_header X-Auth-Role $auth_role;\n\
               proxy_set_header X-Auth-Combo \"$auth_user/$auth_role\";\n\
               proxy_set_header X-Method $request_method;\n\
               proxy_set_header X-Host-Var $host;\n\
               proxy_set_header X-Arg $arg_tag;\n\
               proxy_set_body \"user=$auth_user\";\n\
               proxy_pass http://{main_addr};\n\
             }}\n\
           }}\n\
         }}\n",
        auth_addr = auth.addr,
        main_addr = main.addr,
    );
    let running = Running::boot(&text).await;
    let response = ask(
        running.addr,
        "GET /hello?tag=xyz HTTP/1.1\r\nHost: client.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.contains("200"), "{response}");
    let hit = rc_last(&main);
    assert_eq!(
        rc_header(&hit, "x-auth-user").as_deref(),
        Some("alice-canary"),
        "{hit}"
    );
    assert_eq!(
        rc_header(&hit, "x-auth-role").as_deref(),
        Some("editor"),
        "{hit}"
    );
    assert_eq!(
        rc_header(&hit, "x-auth-combo").as_deref(),
        Some("alice-canary/editor"),
        "{hit}"
    );
    assert_eq!(rc_header(&hit, "x-method").as_deref(), Some("GET"), "{hit}");
    assert_eq!(
        rc_header(&hit, "x-host-var").as_deref(),
        Some("client.test"),
        "{hit}"
    );
    assert_eq!(rc_header(&hit, "x-arg").as_deref(), Some("xyz"), "{hit}");
    assert_eq!(rc_body(&hit), "user=alice-canary", "{hit}");
    assert_eq!(
        rc_header(&hit, "content-length").as_deref(),
        Some("17"),
        "{hit}"
    );
    assert_eq!(
        rc_hits(&auth),
        1,
        "auth-подзапрос должен выполниться один раз"
    );
    sleep(Duration::from_millis(80)).await;
    let logged = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(logged.contains("200|GET"), "access_log: {logged}");
    assert!(
        !logged.contains("alice-canary"),
        "auth_request_set значение не должно попадать в лог без явного формата: {logged}"
    );
    running.stop().await;
    main.stop().await;
    auth.stop().await;
}
