#[tokio::test]
async fn plain_http_host_and_proxy_host_use_logical_group_or_direct_name() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        false,
    )
    .await;
    let running = Running::boot(&conf(
        &format!("upstream backend {{ server {}; }}", mock.addr),
        "proxy_pass http://backend;",
    ))
    .await;
    let body = ask(
        running.addr,
        "GET /a HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(body.contains("200"), "{body}");
    let head = mock.hits.lock().unwrap_or_else(|err| err.into_inner())[0].to_ascii_lowercase();
    assert!(
        head.contains("host: backend"),
        "default Host is $proxy_host: {head}"
    );
    running.stop().await;
    mock.stop().await;

    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        false,
    )
    .await;
    let running = Running::boot(&conf(
        &format!("upstream backend {{ server {}; }}", mock.addr),
        "proxy_set_header Host $proxy_host;\nproxy_pass http://backend;",
    ))
    .await;
    let body = ask(
        running.addr,
        "GET /b HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(body.contains("200"), "{body}");
    let head = mock.hits.lock().unwrap_or_else(|err| err.into_inner())[0].to_ascii_lowercase();
    assert!(head.contains("host: backend"), "Host: $proxy_host: {head}");
    running.stop().await;
    mock.stop().await;

    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        false,
    )
    .await;
    let running = Running::boot(&conf(
        "",
        &format!("proxy_pass http://localhost:{};", mock.addr.port()),
    ))
    .await;
    let body = ask(
        running.addr,
        "GET /c HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(body.contains("200"), "{body}");
    let head = mock.hits.lock().unwrap_or_else(|err| err.into_inner())[0].to_ascii_lowercase();
    assert!(
        head.contains(&format!("host: localhost:{}", mock.addr.port())),
        "direct Host keeps logical name: {head}"
    );
    running.stop().await;
    mock.stop().await;
}

fn conf_at(location_path: &str, http_extra: &str, location: &str) -> String {
    format!(
        "events {{ worker_connections 64; }}\nhttp {{\nabsolute_redirect off;\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\n{http_extra}\nserver {{\nlisten 127.0.0.1:0;\nlocation {location_path} {{\n{location}\n}}\n}}\n}}\n"
    )
}

/// Локальный апстрим с ответом, который может ссылаться на собственный адрес
/// (порт известен только после bind).
async fn mock_with_response<F>(build: F) -> Mock
where
    F: Fn(SocketAddr) -> String + Send + Sync + 'static,
{
    Mock::run(move |mut socket, hits| {
        let response = build(socket.local_addr().unwrap());
        async move {
            if let Some((head, _)) = read_message(&mut socket).await {
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
            }
            let _ = socket.write_all(response.as_bytes()).await;
        }
    })
    .await
}

fn response_header_values(response: &str, name: &str) -> Vec<String> {
    let head = response.split("\r\n\r\n").next().unwrap_or(response);
    head.split("\r\n")
        .skip(1)
        .filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name)
                .then(|| value.trim().to_string())
        })
        .collect()
}

fn load_config_text(text: &str) -> Result<crate::config::Config, crate::config::ConfigError> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    crate::config::load(&path)
}

fn location_proxy<'a>(config: &'a crate::config::Config, path: &str) -> &'a Proxy {
    let location = config.sites[0]
        .locations
        .iter()
        .find(
            |location| matches!(&location.kind, LocationKind::Prefix { path: p, .. } if p == path),
        )
        .unwrap_or_else(|| panic!("нет location {path}"));
    location.proxy.as_ref().expect("proxy location")
}

#[tokio::test]
async fn proxy_redirect_default_location_and_refresh_rewritten() {
    let mock = mock_with_response(|addr| {
        format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{addr}/two/some/uri/\r\nRefresh: 5; url=http://{addr}/two/next?x=1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
    })
    .await;
    let running = Running::boot(&conf_at(
        "/one/",
        "",
        &format!("proxy_pass http://{}/two/;", mock.addr),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET /one/page HTTP/1.1\r\nHost: frontend\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 302"), "{response}");
    assert_eq!(
        response_header_values(&response, "location"),
        vec!["/one/some/uri/"],
        "{response}"
    );
    assert_eq!(
        response_header_values(&response, "refresh"),
        vec!["5; url=/one/next?x=1"],
        "{response}"
    );
    assert_eq!(
        response_header_values(&response, "content-length"),
        vec!["0"],
        "длина тела не меняется: {response}"
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_redirect_multiple_headers_relative_and_unmatched_untouched() {
    let mock = mock_with_response(|addr| {
        format!(
            "HTTP/1.1 200 OK\r\nLocation: http://{addr}/some/uri/\r\nLocation: /relative\r\nLocation: http://{addr}/other\r\nLocation: http://other.invalid/same\r\nX-Location: http://{addr}/not-a-redirect\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
    })
    .await;
    // proxy_pass без URI: default меняет только scheme+host+"/" на "/".
    let running = Running::boot(&conf("", &format!("proxy_pass http://{};", mock.addr))).await;
    let response = ask(
        running.addr,
        "GET /x HTTP/1.1\r\nHost: frontend\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        response_header_values(&response, "location"),
        vec![
            "/some/uri/",
            "/relative",
            "/other",
            "http://other.invalid/same"
        ],
        "{response}"
    );
    assert_eq!(
        response_header_values(&response, "x-location"),
        vec![format!("http://{}/not-a-redirect", mock.addr)],
        "{response}"
    );
    assert_eq!(
        response_header_values(&response, "content-length"),
        vec!["0"]
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_redirect_off_explicit_rules_variables_and_first_match() {
    for (rules, host, expected) in [
        (
            "proxy_redirect off;",
            "frontend",
            "http://upstream.invalid/a?b=1",
        ),
        (
            "proxy_redirect http://upstream.invalid/ http://first.invalid/;\nproxy_redirect http://upstream.invalid/ http://second.invalid/;",
            "frontend",
            "http://first.invalid/a?b=1",
        ),
        (
            "proxy_redirect http://upstream.invalid/ http://$host/;",
            "Example.Test",
            "http://example.test/a?b=1",
        ),
        (
            "proxy_redirect http://nomatch.invalid/ http://first.invalid/;",
            "frontend",
            "http://upstream.invalid/a?b=1",
        ),
    ] {
        let mock = Mock::serve(
            b"HTTP/1.1 302 Found\r\nLocation: http://upstream.invalid/a?b=1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            false,
        )
        .await;
        let running = Running::boot(&conf(
            "",
            &format!("{rules}\nproxy_pass http://{};", mock.addr),
        ))
        .await;
        let response = ask(
            running.addr,
            &format!("GET /x HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert_eq!(
            response_header_values(&response, "location"),
            vec![expected],
            "правила: {rules}; ответ: {response}"
        );
        running.stop().await;
        mock.stop().await;
    }
}

#[tokio::test]
async fn proxy_redirect_inheritance_override_and_off() {
    let mock = Mock::serve(
        b"HTTP/1.1 302 Found\r\nLocation: http://up.invalid/x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        false,
    )
    .await;
    let port = mock.addr.port();
    let text = format!(
        "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_redirect http://up.invalid/ http://server.invalid/;\nserver {{\nlisten 127.0.0.1:0;\nlocation /inherit/ {{ proxy_pass http://127.0.0.1:{port}; }}\nlocation /override/ {{\nproxy_redirect http://up.invalid/ http://location.invalid/;\nproxy_pass http://127.0.0.1:{port};\n}}\nlocation /off/ {{ proxy_redirect off; proxy_pass http://127.0.0.1:{port}; }}\n}}\n}}\n"
    );
    let running = Running::boot(&text).await;
    for (path, expected) in [
        ("/inherit/x", "http://server.invalid/x"),
        ("/override/x", "http://location.invalid/x"),
        ("/off/x", "http://up.invalid/x"),
    ] {
        let response = ask(
            running.addr,
            &format!("GET {path} HTTP/1.1\r\nHost: frontend\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert_eq!(
            response_header_values(&response, "location"),
            vec![expected],
            "{path}: {response}"
        );
    }
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_redirect_explicit_default_keyword_and_regex_forms() {
    let mock = mock_with_response(|addr| {
        format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{addr}/two/x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
    })
    .await;
    let running = Running::boot(&conf_at(
        "/one/",
        "",
        &format!(
            "proxy_pass http://{}/two/;\nproxy_redirect default;",
            mock.addr
        ),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET /one/x HTTP/1.1\r\nHost: frontend\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        response_header_values(&response, "location"),
        vec!["/one/x"],
        "{response}"
    );
    running.stop().await;
    mock.stop().await;

    for (rule, location, expected) in [
        (
            "proxy_redirect ~^http://up\\.invalid/ /regex/;",
            "http://up.invalid/abc",
            "/regex/",
        ),
        (
            "proxy_redirect ~*^HTTP://UP\\.INVALID/ /caseless/;",
            "http://up.invalid/abc",
            "/caseless/",
        ),
        (
            "proxy_redirect ~^http://up\\.invalid/ /regex/;",
            "http://UP.INVALID/abc",
            "http://UP.INVALID/abc",
        ),
    ] {
        let mock = mock_with_response(move |_| {
            format!(
                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
        })
        .await;
        let running = Running::boot(&conf(
            "",
            &format!("{rule}\nproxy_pass http://{};", mock.addr),
        ))
        .await;
        let response = ask(
            running.addr,
            "GET /x HTTP/1.1\r\nHost: frontend\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(
            response_header_values(&response, "location"),
            vec![expected],
            "правило {rule}: {response}"
        );
        running.stop().await;
        mock.stop().await;
    }
}

#[tokio::test]
async fn proxy_cookie_domain_and_path_preserve_attributes_and_quotes() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=abc; Domain=.upstream.test; Path=/two/page?x=1; Secure; HttpOnly; SameSite=Lax\r\nSet-Cookie: other=1; Path=/two/; Expires=Wed, 21 Oct 2015 07:28:00 GMT\r\nSet-Cookie: quoted=\"b;c\"; Path=/two/x; Domain=UPSTREAM.TEST; Secure\r\nSet-Cookie: untouched=1; Path=/other/; Domain=sub.upstream.test\r\nSet-Cookie: plain=1; Path=/two/\r\nSet-Cookie: unrelated=1; HttpOnly\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        false,
    )
    .await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_pass http://{};\nproxy_cookie_domain .upstream.test .example.test;\nproxy_cookie_path /two/ /one/;",
            mock.addr
        ),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: frontend\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        response_header_values(&response, "set-cookie"),
        vec![
            "sid=abc; Domain=.example.test; Path=/one/page?x=1; Secure; HttpOnly; SameSite=Lax",
            "other=1; Path=/one/; Expires=Wed, 21 Oct 2015 07:28:00 GMT",
            "quoted=\"b;c\"; Path=/one/x; Domain=example.test; Secure",
            "untouched=1; Path=/other/; Domain=sub.upstream.test",
            "plain=1; Path=/one/",
            "unrelated=1; HttpOnly",
        ],
        "{response}"
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_cookie_rules_inherit_override_off_and_first_match() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nSet-Cookie: a=1; Domain=.upstream.test; Path=/two/a/b; Secure\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        false,
    )
    .await;
    let port = mock.addr.port();
    let text = format!(
        "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cookie_domain .upstream.test .example.test;\nproxy_cookie_path /two/ /one/;\nserver {{\nlisten 127.0.0.1:0;\nlocation /inherit/ {{ proxy_pass http://127.0.0.1:{port}; }}\nlocation /override/ {{\nproxy_cookie_domain other.test third.test;\nproxy_cookie_path /two/a/ /first/;\nproxy_cookie_path /two/ /second/;\nproxy_pass http://127.0.0.1:{port};\n}}\nlocation /off/ {{\nproxy_cookie_domain off;\nproxy_cookie_path off;\nproxy_pass http://127.0.0.1:{port};\n}}\n}}\n}}\n"
    );
    let running = Running::boot(&text).await;
    for (path, expected) in [
        (
            "/inherit/x",
            "a=1; Domain=.example.test; Path=/one/a/b; Secure",
        ),
        (
            "/override/x",
            "a=1; Domain=.upstream.test; Path=/first/b; Secure",
        ),
        (
            "/off/x",
            "a=1; Domain=.upstream.test; Path=/two/a/b; Secure",
        ),
    ] {
        let response = ask(
            running.addr,
            &format!("GET {path} HTTP/1.1\r\nHost: frontend\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert_eq!(
            response_header_values(&response, "set-cookie"),
            vec![expected],
            "{path}: {response}"
        );
    }
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_cookie_domain_and_path_regex_replace_whole_value() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nSet-Cookie: a=1; Domain=.upstream.test; Path=/two/x/y\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        false,
    )
    .await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_pass http://{};\nproxy_cookie_domain ~\\.?UPSTREAM\\.TEST$ example.net;\nproxy_cookie_path ~*^/TWO/ /one/;",
            mock.addr
        ),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: frontend\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        response_header_values(&response, "set-cookie"),
        vec!["a=1; Domain=example.net; Path=/one/"],
        "{response}"
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_cookie_flags_add_replace_and_remove() {
    let mock = Mock::serve(
        b"HTTP/1.1 200 OK\r\nSet-Cookie: session=1; Path=/\r\nSet-Cookie: session=2; Secure; HttpOnly; SameSite=Lax; Path=/app\r\nSet-Cookie: SID=3; Secure; HttpOnly; SameSite=Lax; Path=/\r\nSet-Cookie: other=4; Secure\r\nSet-Cookie: session=5; SameSite=None\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        false,
    )
    .await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_pass http://{};\nproxy_cookie_flags session secure httponly samesite=strict;\nproxy_cookie_flags ~^sid nosecure nohttponly nosamesite;",
            mock.addr
        ),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: frontend\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        response_header_values(&response, "set-cookie"),
        vec![
            "session=1; Path=/; Secure; HttpOnly; SameSite=Strict",
            "session=2; Secure; HttpOnly; SameSite=Strict; Path=/app",
            "SID=3; Path=/",
            "other=4; Secure",
            "session=5; SameSite=Strict; Secure; HttpOnly",
        ],
        "{response}"
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn proxy_rewrite_headers_work_for_http2_downstream() {
    let mock = mock_with_response(|addr| {
        format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{addr}/two/x\r\nSet-Cookie: sid=1; Path=/two/; Domain=up.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
    })
    .await;
    let text = format!(
        "events {{ worker_connections 64; }}\nhttp {{\nabsolute_redirect off;\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nserver {{\nlisten 127.0.0.1:0 http2;\nlocation /one/ {{\nproxy_pass http://{}/two/;\nproxy_cookie_path /two/ /one/;\nproxy_cookie_domain up.test example.test;\n}}\n}}\n}}\n",
        mock.addr
    );
    let running = Running::boot(&text).await;
    let tcp = tokio::net::TcpStream::connect(running.addr).await.unwrap();
    let (mut client, conn) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(conn);
    let request = hyper::Request::builder()
        .method(Method::GET)
        .uri("/one/x")
        .body(())
        .unwrap();
    let (response, _send) = client.send_request(request, true).unwrap();
    let response = tokio::time::timeout(Duration::from_secs(3), response)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        response
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap(),
        "/one/x"
    );
    let cookies: Vec<String> = response
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|value| value.to_str().unwrap().to_string())
        .collect();
    assert_eq!(cookies, vec!["sid=1; Path=/one/; Domain=example.test"]);
    drop(client);
    running.stop().await;
    mock.stop().await;
}

#[test]
fn proxy_rewrite_config_validation_and_inheritance() {
    // Неявный default от proxy_pass с URI и без URI.
    let base = "events { worker_connections 64; }\nhttp {\nupstream backend.test { server 127.0.0.1:9; }\n";
    let config = load_config_text(&format!(
        "{base}server {{ listen 127.0.0.1:0; location /one/ {{ proxy_pass http://backend.test/two/; }} }}\n}}"
    ))
    .unwrap();
    let proxy = location_proxy(&config, "/one/");
    assert_eq!(proxy.redirects.len(), 1);
    match &proxy.redirects[0] {
        RewriteRule::Text {
            pattern,
            replacement,
        } => {
            assert_eq!(pattern.as_static(), Some("http://backend.test/two/"));
            assert_eq!(replacement.as_static(), Some("/one/"));
        }
        other => panic!("ожидалось текстовое правило: {other:?}"),
    }
    let config = load_config_text(&format!(
        "{base}server {{ listen 127.0.0.1:0; location /one/ {{ proxy_pass http://backend.test; }} }}\n}}"
    ))
    .unwrap();
    let proxy = location_proxy(&config, "/one/");
    match &proxy.redirects[0] {
        RewriteRule::Text {
            pattern,
            replacement,
        } => {
            assert_eq!(pattern.as_static(), Some("http://backend.test/"));
            assert_eq!(replacement.as_static(), Some("/"));
        }
        other => panic!("ожидалось текстовое правило: {other:?}"),
    }

    // Наследование, замена на уровне location и off.
    let config = load_config_text(&format!(
        "{base}proxy_redirect http://a/ http://b/;\nproxy_redirect http://c/ http://d/;\nproxy_cookie_domain .a.test .b.test;\nproxy_cookie_path /a/ /b/;\nproxy_cookie_flags sid httponly;\nserver {{ listen 127.0.0.1:0;\nlocation /inherit/ {{ proxy_pass http://backend.test; }}\nlocation /own/ {{ proxy_redirect http://x/ http://y/;\nproxy_cookie_domain off;\nproxy_cookie_path /z/ /w/;\nproxy_cookie_flags off;\nproxy_pass http://backend.test; }}\nlocation /off/ {{ proxy_redirect off; proxy_cookie_domain off; proxy_cookie_path off; proxy_cookie_flags off; proxy_pass http://backend.test; }}\n}} }}"
    ))
    .unwrap();
    let inherit = location_proxy(&config, "/inherit/");
    assert_eq!(inherit.redirects.len(), 2);
    assert_eq!(inherit.cookie_domains.len(), 1);
    assert_eq!(inherit.cookie_paths.len(), 1);
    assert_eq!(inherit.cookie_flags.len(), 1);
    let own = location_proxy(&config, "/own/");
    assert_eq!(own.redirects.len(), 1);
    assert!(own.cookie_domains.is_empty());
    assert_eq!(own.cookie_paths.len(), 1);
    assert!(own.cookie_flags.is_empty());
    let off = location_proxy(&config, "/off/");
    assert!(off.redirects.is_empty());
    assert!(off.cookie_domains.is_empty());
    assert!(off.cookie_paths.is_empty());
    assert!(off.cookie_flags.is_empty());

    // Неизвестные переменные, битые regex, захваты в замене, пустые значения
    // и смешение off с правилами — ошибки конфига.
    let bad = [
        "proxy_redirect http://a/ http://$unknown/;",
        "proxy_redirect ~( /x/;",
        "proxy_redirect ~^http://a/(.*)$ /x/$1;",
        "proxy_redirect http://a/ $host$nope;",
        "proxy_redirect off;\nproxy_redirect http://a/ http://b/;",
        "proxy_redirect foo;",
        "proxy_redirect;",
        "proxy_redirect a b c;",
        "proxy_cookie_domain ~[ x;",
        "proxy_cookie_domain ~( x;",
        "proxy_cookie_domain \"\" x;",
        "proxy_cookie_domain . x;",
        "proxy_cookie_domain a/b c;",
        "proxy_cookie_domain a $nope;",
        "proxy_cookie_domain ~^a(.*)$ $1;",
        "proxy_cookie_domain off;\nproxy_cookie_domain a b;",
        "proxy_cookie_domain nope;",
        "proxy_cookie_path ~[ /x/;",
        "proxy_cookie_path ~*[ /x/;",
        "proxy_cookie_path \"\" /x/;",
        "proxy_cookie_path /a/ $nope;",
        "proxy_cookie_path /a;b/ /x/;",
        "proxy_cookie_path ~^/a/(.*)$ /x/$1;",
        "proxy_cookie_path off;\nproxy_cookie_path /a/ /b/;",
        "proxy_cookie_path nope;",
        "proxy_cookie_flags ~[ httponly;",
        "proxy_cookie_flags \"\" httponly;",
        "proxy_cookie_flags sid bogus;",
        "proxy_cookie_flags sid;",
        "proxy_cookie_flags off;\nproxy_cookie_flags sid httponly;",
        "proxy_cookie_flags sid $nope;",
    ];
    for directive in bad {
        let text = format!(
            "{base}server {{ listen 127.0.0.1:0; location / {{ {directive}\nproxy_pass http://backend.test; }} }}\n}}"
        );
        assert!(
            load_config_text(&text).is_err(),
            "должно быть ошибкой конфига: {directive}"
        );
    }
    // Неизвестная директива в events отвергается как чужая для блока.
    let wrong_block = load_config_text(
        "events { worker_connections 64; proxy_redirect off; }\nhttp { server { listen 127.0.0.1:0; location / { proxy_pass http://127.0.0.1:9; } } }",
    );
    assert!(wrong_block.is_err());
}

#[tokio::test]
async fn proxy_pass_uri_preserves_encoded_space_and_question_mark() {
    for (path, expected) in [
        ("/one/a%20b", "/two/a%20b"),
        ("/one/a%3Fb", "/two/a%3Fb"),
    ] {
        let mock = Mock::serve(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            false,
        )
        .await;
        let running = Running::boot(&conf_at(
            "/one/",
            "",
            &format!("proxy_pass http://{}/two/;", mock.addr),
        ))
        .await;
        let response = ask(
            running.addr,
            &format!("GET {path} HTTP/1.1\r\nHost: frontend\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200"), "{path}: {response}");
        let head = mock
            .hits
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .first()
            .expect("upstream hit")
            .clone();
        assert!(
            head.starts_with(&format!("GET {expected} HTTP/1.")),
            "{path}: {head}"
        );
        running.stop().await;
        mock.stop().await;
    }
}

#[tokio::test]
async fn proxy_redirect_variables_use_request_scheme_host_and_server_port() {
    let mock = Mock::serve(
        b"HTTP/1.1 302 Found\r\nLocation: http://upstream.invalid/a\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        false,
    )
    .await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_redirect http://upstream.invalid/ $scheme://$host:$server_port/;\nproxy_pass http://{};",
            mock.addr
        ),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET /x HTTP/1.1\r\nHost: frontend\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        response_header_values(&response, "location"),
        vec![format!("http://frontend:{}/a", running.addr.port())],
        "{response}"
    );
    running.stop().await;
    mock.stop().await;
}
