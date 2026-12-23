// P2-03: `*_buffer_size`, `*_buffers` and `*_busy_buffers_size` for FastCGI,
// SCGI and uWSGI. Unset directives keep the historical 64 KiB header cap and
// 8 MiB buffered body cap. `*_busy_buffers_size` is parsed and merge-checked
// only; send timing is unchanged.

fn buffer_caps(config: &crate::Config, site: usize, location: usize) -> (usize, usize, usize) {
    config.sites[site].locations[location]
        .app
        .as_ref()
        .unwrap()
        .test_buffer_caps()
}

fn app_buffer_conf(http: &str, server: &str, locations: &str) -> String {
    format!(
        "events {{ worker_connections 8; }} http {{ {http} server {{ listen 127.0.0.1:9; {server} {locations} }} }}"
    )
}

#[test]
fn app_buffer_sizes_default_to_historical_header_and_body_caps() {
    let header = super::transport::MAX_HEADER;
    let body = super::transport::MAX_REPLY;
    let busy = 2 * 1024 * 1024;
    for (pass, family) in [
        ("fastcgi_pass 127.0.0.1:9;", "fastcgi"),
        ("scgi_pass 127.0.0.1:9;", "scgi"),
        ("uwsgi_pass 127.0.0.1:9;", "uwsgi"),
    ] {
        let config = load_ok(&app_buffer_conf(
            "",
            "",
            &format!("location /a {{ {pass} }}"),
        ));
        assert_eq!(
            buffer_caps(&config, 0, 0),
            (header, body, busy),
            "{family} unset caps"
        );
    }
}

#[test]
fn app_buffer_sizes_inherit_and_location_override() {
    let config = load_ok(&app_buffer_conf(
        "fastcgi_buffer_size 8k; fastcgi_buffers 4 1m; fastcgi_busy_buffers_size 2m;",
        "",
        "location /inherit { fastcgi_pass 127.0.0.1:9; } location /override { fastcgi_buffer_size 4k; fastcgi_buffers 2 1m; fastcgi_busy_buffers_size 1m; fastcgi_pass 127.0.0.1:9; }",
    ));
    assert_eq!(
        buffer_caps(&config, 0, 0),
        (8 * 1024, 4 * 1024 * 1024, 2 * 1024 * 1024)
    );
    assert_eq!(
        buffer_caps(&config, 0, 1),
        (4 * 1024, 2 * 1024 * 1024, 1024 * 1024)
    );

    let server = load_ok(&app_buffer_conf(
        "",
        "scgi_buffer_size 8k; scgi_buffers 4 1m; scgi_busy_buffers_size 2m;",
        "location /a { scgi_pass 127.0.0.1:9; } location /b { scgi_buffer_size 4k; scgi_pass 127.0.0.1:9; }",
    ));
    assert_eq!(
        buffer_caps(&server, 0, 0),
        (8 * 1024, 4 * 1024 * 1024, 2 * 1024 * 1024)
    );
    assert_eq!(
        buffer_caps(&server, 0, 1).0,
        4 * 1024,
        "location overrides inherited scgi_buffer_size"
    );
    assert_eq!(buffer_caps(&server, 0, 1).1, 4 * 1024 * 1024);
}

#[test]
fn app_buffer_sizes_reject_duplicates_count_one_and_busy_bounds() {
    let duplicate = load_err(&app_buffer_conf(
        "",
        "",
        "location /a { fastcgi_pass 127.0.0.1:9; fastcgi_buffer_size 4k; fastcgi_buffer_size 8k; }",
    ));
    assert!(duplicate.contains("fastcgi_buffer_size"), "{duplicate}");
    assert!(duplicate.contains("уже задана"), "{duplicate}");

    let buffers_dup = load_err(&app_buffer_conf(
        "",
        "",
        "location /a { scgi_pass 127.0.0.1:9; scgi_buffers 8 1m; scgi_buffers 8 1m; }",
    ));
    assert!(buffers_dup.contains("scgi_buffers"), "{buffers_dup}");

    let busy_dup = load_err(&app_buffer_conf(
        "",
        "",
        "location /a { uwsgi_pass 127.0.0.1:9; uwsgi_busy_buffers_size 2m; uwsgi_busy_buffers_size 2m; }",
    ));
    assert!(busy_dup.contains("uwsgi_busy_buffers_size"), "{busy_dup}");

    let count_one = load_err(&app_buffer_conf(
        "",
        "",
        "location /a { fastcgi_pass 127.0.0.1:9; fastcgi_buffers 1 1m; }",
    ));
    assert!(count_one.contains("at least 2"), "{count_one}");
    assert!(count_one.contains("fastcgi_buffers"), "{count_one}");

    let too_small = load_err(&app_buffer_conf(
        "",
        "",
        "location /a { fastcgi_pass 127.0.0.1:9; fastcgi_buffer_size 8k; fastcgi_buffers 4 1m; fastcgi_busy_buffers_size 512k; }",
    ));
    assert!(
        too_small.contains("fastcgi_busy_buffers_size"),
        "{too_small}"
    );
    assert!(too_small.contains("equal to or greater"), "{too_small}");

    let too_large = load_err(&app_buffer_conf(
        "",
        "",
        "location /a { scgi_pass 127.0.0.1:9; scgi_buffer_size 4k; scgi_buffers 2 1m; scgi_busy_buffers_size 2m; }",
    ));
    assert!(too_large.contains("scgi_busy_buffers_size"), "{too_large}");
    assert!(too_large.contains("minus one buffer"), "{too_large}");

    let buffering_off = load_err(&app_buffer_conf(
        "",
        "",
        "location /a { uwsgi_pass 127.0.0.1:9; uwsgi_buffering off; uwsgi_buffers 1 1m; }",
    ));
    assert!(buffering_off.contains("at least 2"), "{buffering_off}");
}

#[test]
fn app_buffer_sizes_are_family_isolated_and_stock_names_load() {
    let isolated = load_ok(&app_buffer_conf(
        "fastcgi_buffer_size 4k; fastcgi_buffers 4 1m; fastcgi_busy_buffers_size 2m;",
        "",
        "location /fcgi { fastcgi_pass 127.0.0.1:9; } location /scgi { scgi_pass 127.0.0.1:9; } location /uwsgi { uwsgi_pass 127.0.0.1:9; }",
    ));
    assert_eq!(buffer_caps(&isolated, 0, 0).0, 4 * 1024);
    assert_eq!(
        buffer_caps(&isolated, 0, 1),
        (
            super::transport::MAX_HEADER,
            super::transport::MAX_REPLY,
            2 * 1024 * 1024
        )
    );
    assert_eq!(
        buffer_caps(&isolated, 0, 2).0,
        super::transport::MAX_HEADER
    );

    let stock = load_err(&app_buffer_conf(
        "",
        "",
        "location /a { fastcgi_pass 127.0.0.1:9; fastcgi_buffer_size 4k; }",
    ));
    assert!(stock.is_empty(), "{stock}");

    for name in [
        "fastcgi_cache_purge on;",
        "scgi_cache_purge on;",
        "uwsgi_cache_purge on;",
    ] {
        let unknown = load_err(&app_buffer_conf(
            "",
            "",
            &format!("location /a {{ fastcgi_pass 127.0.0.1:9; {name} }}"),
        ));
        assert!(
            unknown.contains("неизвестная директива") || unknown.contains("есть в nginx, у нас пока нет"),
            "{name}: {unknown}"
        );
    }

    let memcached = load_err(&app_buffer_conf(
        "",
        "",
        "location /a { memcached_pass 127.0.0.1:9; memcached_buffer_size 4k; }",
    ));
    assert!(
        memcached.contains("есть в nginx, у нас пока нет") || memcached.contains("неизвестная"),
        "{memcached}"
    );
}

fn padded_cgi_header(pad: usize, body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nX-Pad: {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
        "a".repeat(pad),
        body.len()
    )
}

#[tokio::test]
async fn fastcgi_buffer_size_rejects_cgi_header_over_the_configured_cap() {
    let page = padded_cgi_header(1500, "ok");
    let head_end = page.find("\r\n\r\n").unwrap();
    assert!(head_end > 1024, "header must exceed 1k: {head_end}");
    assert!(
        head_end < super::transport::MAX_HEADER,
        "header must stay under the historical 64 KiB cap: {head_end}"
    );

    let reply = page.clone();
    let door = raw_fcgi_door(move || fcgi_stdout(&reply)).await;
    let running = Running::boot(&conf(
        "",
        &format!("fastcgi_pass {};\nfastcgi_buffer_size 1k;", door.addr),
    ))
    .await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(
        response.starts_with("HTTP/1.1 502"),
        "{}",
        &response[..response.len().min(200)]
    );
    running.stop().await;
    door.stop().await;

    let reply = page;
    let door = raw_fcgi_door(move || fcgi_stdout(&reply)).await;
    let running = Running::boot(&conf("", &format!("fastcgi_pass {};", door.addr))).await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(
        response.starts_with("HTTP/1.1 200"),
        "{}",
        &response[..response.len().min(200)]
    );
    assert!(response.contains("ok"), "{response}");
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_buffers_cap_buffered_body_and_streaming_still_passes() {
    let body = vec![b'x'; 3072];
    let reply_body = body.clone();
    let door = raw_fcgi_door(move || {
        let mut out = fcgi_record(
            FCGI_STDOUT,
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
                reply_body.len()
            )
            .as_bytes(),
        )
        .unwrap();
        out.extend(fcgi_record(FCGI_STDOUT, &reply_body).unwrap());
        out.extend(fcgi_record(FCGI_END, &[0, 0, 0, 0, 0, 0, 0, 0]).unwrap());
        out
    })
    .await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "fastcgi_pass {};\nfastcgi_buffer_size 1k;\nfastcgi_buffers 2 1k;\nfastcgi_busy_buffers_size 1k;\nfastcgi_max_temp_file_size 0;",
            door.addr
        ),
    ))
    .await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(
        response.starts_with("HTTP/1.1 502"),
        "{}",
        &response[..response.len().min(200)]
    );
    running.stop().await;
    door.stop().await;

    let reply_body = body.clone();
    let door = raw_fcgi_door(move || {
        let mut out = fcgi_record(
            FCGI_STDOUT,
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
                reply_body.len()
            )
            .as_bytes(),
        )
        .unwrap();
        out.extend(fcgi_record(FCGI_STDOUT, &reply_body).unwrap());
        out.extend(fcgi_record(FCGI_END, &[0, 0, 0, 0, 0, 0, 0, 0]).unwrap());
        out
    })
    .await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "fastcgi_pass {};\nfastcgi_buffering off;\nfastcgi_buffer_size 1k;\nfastcgi_buffers 2 1k;\nfastcgi_busy_buffers_size 1k;",
            door.addr
        ),
    ))
    .await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(
        response.starts_with("HTTP/1.1 200"),
        "{}",
        &response[..response.len().min(200)]
    );
    let head_end = response.find("\r\n\r\n").unwrap() + 4;
    assert_eq!(&response.as_bytes()[head_end..], body.as_slice());
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn scgi_buffers_cap_buffered_body() {
    let body = Arc::new(vec![b'y'; 3072]);
    let door = http_body_peer(Kind::Scgi, Arc::clone(&body), true).await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "scgi_pass {};\nscgi_buffer_size 1k;\nscgi_buffers 2 1k;\nscgi_busy_buffers_size 1k;\nscgi_max_temp_file_size 0;",
            door.addr
        ),
    ))
    .await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(
        response.starts_with("HTTP/1.1 502"),
        "{}",
        &response[..response.len().min(200)]
    );
    running.stop().await;
    door.stop().await;
}

async fn adapter_header_peer(kind: Kind, reply: String) -> Door {
    adapter_door(kind, move |_| reply.as_bytes().to_vec()).await
}

async fn assert_adapter_buffer_size_header_cap(kind: Kind, family: &str, pass: &str) {
    let page = padded_cgi_header(1500, "ok");
    let head_end = page.find("\r\n\r\n").unwrap();
    assert!(head_end > 1024, "header must exceed 1k: {head_end}");
    assert!(
        head_end < super::transport::MAX_HEADER,
        "header must stay under the historical 64 KiB cap: {head_end}"
    );

    let door = adapter_header_peer(kind, page.clone()).await;
    let running = Running::boot(&conf(
        "",
        &format!("{pass} {};\n{family}_buffer_size 1k;", door.addr),
    ))
    .await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(
        response.starts_with("HTTP/1.1 502"),
        "{family} buffered: {}",
        &response[..response.len().min(200)]
    );
    running.stop().await;
    door.stop().await;

    let door = adapter_header_peer(kind, page.clone()).await;
    let running = Running::boot(&conf("", &format!("{pass} {};", door.addr))).await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(
        response.starts_with("HTTP/1.1 200"),
        "{family} default cap: {}",
        &response[..response.len().min(200)]
    );
    assert!(response.contains("ok"), "{response}");
    running.stop().await;
    door.stop().await;

    let door = adapter_header_peer(kind, page).await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "{pass} {};\n{family}_buffering off;\n{family}_buffer_size 1k;",
            door.addr
        ),
    ))
    .await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(
        response.starts_with("HTTP/1.1 502"),
        "{family} streaming: {}",
        &response[..response.len().min(200)]
    );
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn scgi_buffer_size_rejects_header_over_the_configured_cap() {
    assert_adapter_buffer_size_header_cap(Kind::Scgi, "scgi", "scgi_pass").await;
}

#[tokio::test]
async fn uwsgi_buffer_size_rejects_header_over_the_configured_cap() {
    assert_adapter_buffer_size_header_cap(Kind::Uwsgi, "uwsgi", "uwsgi_pass").await;
}
