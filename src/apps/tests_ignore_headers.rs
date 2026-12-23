// `*_ignore_headers` for FastCGI, SCGI and uWSGI, plus the cacheability
// rules those fields already control for `proxy_ignore_headers`.

fn ignore_headers_of(config: &crate::Config, index: usize) -> u32 {
    config.sites[0].locations[index]
        .app
        .as_ref()
        .unwrap()
        .ignore_headers
}

fn ignore_bit(name: &str) -> u32 {
    crate::proxy::ignore_header_bit(name).unwrap()
}

#[test]
fn app_ignore_headers_defaults_to_zero_for_fastcgi_scgi_uwsgi() {
    for (pass, family) in [
        ("fastcgi_pass", "fastcgi"),
        ("scgi_pass", "scgi"),
        ("uwsgi_pass", "uwsgi"),
    ] {
        let config = load_ok(&conf("", &format!("{pass} 127.0.0.1:9;")));
        assert_eq!(
            ignore_headers_of(&config, 0),
            0,
            "{family}_ignore_headers default must stay empty"
        );
    }
}

#[test]
fn app_ignore_headers_inherits_http_to_location_and_location_replaces() {
    for (pass, family) in [
        ("fastcgi_pass", "fastcgi"),
        ("scgi_pass", "scgi"),
        ("uwsgi_pass", "uwsgi"),
    ] {
        let config = load_ok(&format!(
            "events {{ worker_connections 8; }} http {{ {family}_ignore_headers Set-Cookie Vary; server {{ listen 127.0.0.1:0; location /inherit {{ {pass} 127.0.0.1:9; }} location /own {{ {family}_ignore_headers Cache-Control; {pass} 127.0.0.1:9; }} }} }}"
        ));
        assert_eq!(
            ignore_headers_of(&config, 0),
            ignore_bit("Set-Cookie") | ignore_bit("Vary"),
            "{family}: http mask must inherit into location"
        );
        assert_eq!(
            ignore_headers_of(&config, 1),
            ignore_bit("Cache-Control"),
            "{family}: first location directive replaces the inherited mask"
        );
    }
}

#[test]
fn app_ignore_headers_same_level_repeat_accumulates() {
    for (pass, family) in [
        ("fastcgi_pass", "fastcgi"),
        ("scgi_pass", "scgi"),
        ("uwsgi_pass", "uwsgi"),
    ] {
        let config = load_ok(&conf(
            "",
            &format!(
                "{family}_ignore_headers Set-Cookie;\n{family}_ignore_headers Vary;\n{pass} 127.0.0.1:9;"
            ),
        ));
        assert_eq!(
            ignore_headers_of(&config, 0),
            ignore_bit("Set-Cookie") | ignore_bit("Vary"),
            "{family}: later directives on the same level OR more bits"
        );
    }
}

#[test]
fn app_ignore_headers_unknown_field_rejected() {
    for (pass, family) in [
        ("fastcgi_pass", "fastcgi"),
        ("scgi_pass", "scgi"),
        ("uwsgi_pass", "uwsgi"),
    ] {
        let rejected = load_err(&conf(
            "",
            &format!("{family}_ignore_headers X-Unknown;\n{pass} 127.0.0.1:9;"),
        ));
        assert!(
            rejected.contains(&format!("{family}_ignore_headers")),
            "{rejected}"
        );
        assert!(rejected.contains("X-Unknown"), "{rejected}");
    }
}

#[test]
fn app_ignore_headers_empty_directive_rejected() {
    for (pass, family) in [
        ("fastcgi_pass", "fastcgi"),
        ("scgi_pass", "scgi"),
        ("uwsgi_pass", "uwsgi"),
    ] {
        let rejected = load_err(&conf(
            "",
            &format!("{family}_ignore_headers;\n{pass} 127.0.0.1:9;"),
        ));
        assert!(
            rejected.contains(&format!("{family}_ignore_headers")),
            "{rejected}"
        );
        assert!(rejected.contains("field"), "{rejected}");
    }
}

#[test]
fn app_ignore_headers_family_isolation() {
    let config = load_ok(
        "events { worker_connections 8; } http { scgi_ignore_headers Set-Cookie; server { listen 127.0.0.1:0; location /scgi { scgi_pass 127.0.0.1:9; } location /uwsgi { uwsgi_pass 127.0.0.1:9; } location /fcgi { fastcgi_pass 127.0.0.1:9; } } }",
    );
    let apps: Vec<_> = config.sites[0]
        .locations
        .iter()
        .filter_map(|location| location.app.as_ref())
        .collect();
    let scgi = apps.iter().find(|app| app.kind == Kind::Scgi).unwrap();
    let uwsgi = apps.iter().find(|app| app.kind == Kind::Uwsgi).unwrap();
    let fastcgi = apps.iter().find(|app| app.kind == Kind::Fastcgi).unwrap();
    assert_eq!(scgi.ignore_headers, ignore_bit("Set-Cookie"));
    assert_eq!(uwsgi.ignore_headers, 0, "scgi_ignore_headers must not change uWSGI");
    assert_eq!(
        fastcgi.ignore_headers, 0,
        "scgi_ignore_headers must not change FastCGI"
    );
}

#[test]
fn memcached_ignore_headers_stays_unready() {
    let rejected = load_err(&conf(
        "",
        "memcached_ignore_headers Set-Cookie;\nmemcached_pass 127.0.0.1:9;",
    ));
    assert!(rejected.contains("есть в nginx, у нас пока нет"), "{rejected}");
    assert!(rejected.contains("memcached_ignore_headers"), "{rejected}");
}

#[test]
fn app_ignore_headers_accepts_all_nine_proxy_fields() {
    let fields = "X-Accel-Redirect X-Accel-Expires X-Accel-Limit-Rate X-Accel-Buffering X-Accel-Charset Expires Cache-Control Set-Cookie Vary";
    let config = load_ok(&conf(
        "",
        &format!("fastcgi_ignore_headers {fields};\nfastcgi_pass 127.0.0.1:9;"),
    ));
    let mut want = 0u32;
    for name in fields.split_whitespace() {
        want |= ignore_bit(name);
    }
    assert_eq!(ignore_headers_of(&config, 0), want);
}

async fn fcgi_header_door(extra: &'static str) -> Door {
    accept_loop(move |mut socket: TcpStream| {
        tokio::spawn(async move {
            let _ = read_some(&mut socket, Duration::from_millis(200)).await;
            let page = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n{extra}Content-Length: 8\r\n\r\ncache-ok"
            );
            let _ = socket.write_all(&fcgi_stdout(&page)).await;
        });
    })
    .await
}

async fn http_header_door(extra: &'static str) -> Door {
    accept_loop(move |mut socket: TcpStream| {
        tokio::spawn(async move {
            let _ = read_some(&mut socket, Duration::from_millis(200)).await;
            let page = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n{extra}Content-Length: 8\r\n\r\ncache-ok"
            );
            let _ = socket.write_all(page.as_bytes()).await;
        });
    })
    .await
}

async fn boot_fastcgi_cache(door: &Door, extra_location: &str) -> (Running, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let cache = cache_path_text(&dir);
    let running = Running::boot(&conf(
        &format!("fastcgi_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "fastcgi_cache one;\nfastcgi_cache_valid 200 10s;\n{extra_location}fastcgi_pass {};",
            door.addr
        ),
    ))
    .await;
    (running, dir)
}

#[tokio::test]
async fn fastcgi_cache_set_cookie_is_not_cached() {
    let door = fcgi_header_door("Set-Cookie: sid=1\r\n").await;
    let (running, _dir) = boot_fastcgi_cache(&door, "").await;
    let first = ask(running.addr, &get("/same")).await;
    assert!(first.contains("cache-ok"), "{first}");
    let second = ask(running.addr, &get("/same")).await;
    assert!(second.contains("cache-ok"), "{second}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 2);
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_ignore_headers_set_cookie_allows_cache() {
    let door = fcgi_header_door("Set-Cookie: sid=1\r\n").await;
    let (running, _dir) = boot_fastcgi_cache(&door, "fastcgi_ignore_headers Set-Cookie;\n").await;
    let first = ask(running.addr, &get("/same")).await;
    assert!(first.contains("cache-ok"), "{first}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 1);
    let second = ask(running.addr, &get("/same")).await;
    assert!(second.contains("cache-ok"), "{second}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 1);
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_cache_cache_control_no_store_is_not_cached() {
    let door = fcgi_header_door("Cache-Control: no-store\r\n").await;
    let (running, _dir) = boot_fastcgi_cache(&door, "").await;
    let first = ask(running.addr, &get("/same")).await;
    assert!(first.contains("cache-ok"), "{first}");
    let second = ask(running.addr, &get("/same")).await;
    assert!(second.contains("cache-ok"), "{second}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 2);
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_ignore_headers_cache_control_allows_store() {
    let door = fcgi_header_door("Cache-Control: no-store\r\n").await;
    let (running, _dir) =
        boot_fastcgi_cache(&door, "fastcgi_ignore_headers Cache-Control;\n").await;
    let first = ask(running.addr, &get("/same")).await;
    assert!(first.contains("cache-ok"), "{first}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 1);
    let second = ask(running.addr, &get("/same")).await;
    assert!(second.contains("cache-ok"), "{second}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 1);
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_cache_vary_star_is_not_cached() {
    let door = fcgi_header_door("Vary: *\r\n").await;
    let (running, _dir) = boot_fastcgi_cache(&door, "").await;
    let first = ask(running.addr, &get("/same")).await;
    assert!(first.contains("cache-ok"), "{first}");
    let second = ask(running.addr, &get("/same")).await;
    assert!(second.contains("cache-ok"), "{second}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 2);
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_cache_x_accel_expires_zero_is_not_cached() {
    let door = fcgi_header_door("X-Accel-Expires: 0\r\n").await;
    let (running, _dir) = boot_fastcgi_cache(&door, "").await;
    let first = ask(running.addr, &get("/same")).await;
    assert!(first.contains("cache-ok"), "{first}");
    let second = ask(running.addr, &get("/same")).await;
    assert!(second.contains("cache-ok"), "{second}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 2);
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_ignore_headers_x_accel_expires_allows_store() {
    let door = fcgi_header_door("X-Accel-Expires: 0\r\n").await;
    let (running, _dir) =
        boot_fastcgi_cache(&door, "fastcgi_ignore_headers X-Accel-Expires;\n").await;
    let first = ask(running.addr, &get("/same")).await;
    assert!(first.contains("cache-ok"), "{first}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 1);
    let second = ask(running.addr, &get("/same")).await;
    assert!(second.contains("cache-ok"), "{second}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 1);
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_cache_x_accel_buffering_no_is_not_cached() {
    let door = fcgi_header_door("X-Accel-Buffering: no\r\n").await;
    let (running, _dir) = boot_fastcgi_cache(&door, "").await;
    let first = ask(running.addr, &get("/same")).await;
    assert!(first.contains("cache-ok"), "{first}");
    let second = ask(running.addr, &get("/same")).await;
    assert!(second.contains("cache-ok"), "{second}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 2);
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_cache_plain_200_with_cache_valid_still_caches() {
    let door = cache_door().await;
    let (running, _dir) = boot_fastcgi_cache(&door, "").await;
    let first = ask(running.addr, &get("/same")).await;
    assert!(first.contains("cache-ok"), "{first}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 1);
    let second = ask(running.addr, &get("/same")).await;
    assert!(second.contains("cache-ok"), "{second}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 1);
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn scgi_cache_set_cookie_is_not_cached_until_ignored() {
    let door = http_header_door("Set-Cookie: sid=1\r\n").await;
    let dir = tempfile::tempdir().unwrap();
    let cache = cache_path_text(&dir);
    let blocked = Running::boot(&conf(
        &format!("scgi_cache_path {cache} keys_zone=one:1m;"),
        &format!(
            "scgi_cache one;\nscgi_cache_valid 200 10s;\nscgi_pass {};",
            door.addr
        ),
    ))
    .await;
    let first = ask(blocked.addr, &get("/same")).await;
    assert!(first.contains("cache-ok"), "{first}");
    let second = ask(blocked.addr, &get("/same")).await;
    assert!(second.contains("cache-ok"), "{second}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 2);
    blocked.stop().await;

    let allowed = Running::boot(&conf(
        &format!("scgi_cache_path {cache} keys_zone=two:1m;"),
        &format!(
            "scgi_cache two;\nscgi_cache_valid 200 10s;\nscgi_ignore_headers Set-Cookie;\nscgi_pass {};",
            door.addr
        ),
    ))
    .await;
    let third = ask(allowed.addr, &get("/same")).await;
    assert!(third.contains("cache-ok"), "{third}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 3);
    let fourth = ask(allowed.addr, &get("/same")).await;
    assert!(fourth.contains("cache-ok"), "{fourth}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 3);
    allowed.stop().await;
    door.stop().await;
}
