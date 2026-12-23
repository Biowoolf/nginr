// P2-03: `*_temp_path`, `*_max_temp_file_size` and `*_temp_file_write_size`
// for FastCGI, SCGI and uWSGI. Buffered replies larger than `*_buffers` spill
// to a temp file when max_temp allows it, then the file is deleted.

fn temp_caps(
    config: &crate::Config,
    site: usize,
    location: usize,
) -> (u64, usize, std::path::PathBuf, Vec<usize>) {
    config.sites[site].locations[location]
        .app
        .as_ref()
        .unwrap()
        .test_temp_caps()
}

fn app_temp_conf(http: &str, server: &str, locations: &str) -> String {
    format!(
        "events {{ worker_connections 8; }} http {{ {http} server {{ listen 127.0.0.1:9; {server} {locations} }} }}"
    )
}

fn tight_buffers(family: &str) -> String {
    format!(
        "{family}_buffer_size 1k;\n{family}_buffers 2 1k;\n{family}_busy_buffers_size 1k;"
    )
}

fn assert_private_temp_dir(path: &std::path::Path, label: &str) {
    let temp_root = std::env::temp_dir();
    assert_eq!(
        path.parent(),
        Some(temp_root.as_path()),
        "{label}: temp directory is not under the system temp root"
    );
    assert_ne!(
        path,
        temp_root.join(format!("nginr-{label}-temp")),
        "{label}: predictable temp directory name"
    );
    let meta = std::fs::symlink_metadata(path).unwrap();
    assert!(meta.is_dir(), "{label}: default temp path is not a directory");
    assert!(!meta.file_type().is_symlink(), "{label}: default temp path is a symlink");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            meta.permissions().mode() & 0o777,
            0o700,
            "{label}: default temp directory is not private"
        );
    }
}

#[test]
fn default_app_temp_dirs_are_private_unique_and_not_predictable() {
    let first = load_ok(&app_temp_conf(
        "",
        "",
        "location /a { fastcgi_pass 127.0.0.1:9; }",
    ));
    let second = load_ok(&app_temp_conf(
        "",
        "",
        "location /a { fastcgi_pass 127.0.0.1:9; }",
    ));
    let first_path = temp_caps(&first, 0, 0).2;
    let second_path = temp_caps(&second, 0, 0).2;
    assert_private_temp_dir(&first_path, "fastcgi");
    assert_private_temp_dir(&second_path, "fastcgi");
    assert_ne!(
        first_path, second_path,
        "default backend-app temp directory names must be unique"
    );
}

#[test]
fn app_temp_files_default_inherit_override_and_isolate() {
    let default_write = 2 * 1024 * 1024;
    for (pass, family) in [
        ("fastcgi_pass 127.0.0.1:9;", "fastcgi"),
        ("scgi_pass 127.0.0.1:9;", "scgi"),
        ("uwsgi_pass 127.0.0.1:9;", "uwsgi"),
    ] {
        let config = load_ok(&app_temp_conf(
            "",
            "",
            &format!("location /a {{ {pass} }}"),
        ));
        let (max_temp, write, path, levels) = temp_caps(&config, 0, 0);
        assert_eq!(max_temp, 1024 * 1024 * 1024, "{family} default max_temp");
        assert_eq!(write, default_write, "{family} default write size");
        assert_private_temp_dir(&path, family);
        assert_eq!(levels, vec![1, 2], "{family} default levels");
    }

    let spool = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let spool_text = cache_path_text(&spool);
    let other_text = cache_path_text(&other);
    let inherited = load_ok(&app_temp_conf(
        &format!(
            "fastcgi_temp_path {spool_text} 1 2; fastcgi_max_temp_file_size 64m; fastcgi_temp_file_write_size 16k; fastcgi_buffer_size 4k; fastcgi_buffers 4 8k; fastcgi_busy_buffers_size 16k;"
        ),
        "",
        &format!(
            "location /inherit {{ fastcgi_pass 127.0.0.1:9; }} location /override {{ fastcgi_temp_path {other_text} 2; fastcgi_max_temp_file_size 0; fastcgi_temp_file_write_size 8k; fastcgi_pass 127.0.0.1:9; }}"
        ),
    ));
    let (max_temp, write, path, levels) = temp_caps(&inherited, 0, 0);
    assert_eq!(max_temp, 64 * 1024 * 1024);
    assert_eq!(write, 16 * 1024);
    assert_eq!(path, spool.path());
    assert_eq!(levels, vec![1, 2]);
    let (max_temp, write, path, levels) = temp_caps(&inherited, 0, 1);
    assert_eq!(max_temp, 0);
    assert_eq!(write, 8 * 1024);
    assert_eq!(path, other.path());
    assert_eq!(levels, vec![2]);

    let isolated = load_ok(&app_temp_conf(
        &format!("fastcgi_temp_path {spool_text}; fastcgi_max_temp_file_size 32m;"),
        "",
        "location /fcgi { fastcgi_pass 127.0.0.1:9; } location /scgi { scgi_pass 127.0.0.1:9; } location /uwsgi { uwsgi_pass 127.0.0.1:9; }",
    ));
    assert_eq!(temp_caps(&isolated, 0, 0).2, spool.path());
    assert_private_temp_dir(&temp_caps(&isolated, 0, 1).2, "scgi");
    assert_eq!(
        temp_caps(&isolated, 0, 2).0,
        1024 * 1024 * 1024
    );

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    std::fs::write(
        &path,
        app_temp_conf(
            "",
            "",
            "location /a { fastcgi_pass 127.0.0.1:9; fastcgi_temp_path spool/fcgi 1 2; }",
        ),
    )
    .unwrap();
    let relative = crate::config::load(&path).unwrap();
    assert_eq!(
        temp_caps(&relative, 0, 0).2,
        dir.path().join("spool/fcgi")
    );
}

#[test]
fn app_temp_files_reject_duplicates_bad_levels_and_small_merge() {
    let duplicate = load_err(&app_temp_conf(
        "",
        "",
        "location /a { fastcgi_pass 127.0.0.1:9; fastcgi_temp_path /a; fastcgi_temp_path /b; }",
    ));
    assert!(duplicate.contains("fastcgi_temp_path"), "{duplicate}");
    assert!(duplicate.contains("уже задана"), "{duplicate}");

    let max_dup = load_err(&app_temp_conf(
        "",
        "",
        "location /a { scgi_pass 127.0.0.1:9; scgi_max_temp_file_size 8m; scgi_max_temp_file_size 8m; }",
    ));
    assert!(max_dup.contains("scgi_max_temp_file_size"), "{max_dup}");

    let write_dup = load_err(&app_temp_conf(
        "",
        "",
        "location /a { uwsgi_pass 127.0.0.1:9; uwsgi_temp_file_write_size 8k; uwsgi_temp_file_write_size 8k; }",
    ));
    assert!(
        write_dup.contains("uwsgi_temp_file_write_size"),
        "{write_dup}"
    );

    for directive in [
        "fastcgi_temp_path;",
        "fastcgi_temp_path /spool 1 2 3 4;",
        "fastcgi_temp_path /spool 0;",
        "fastcgi_temp_path /spool 4;",
        "fastcgi_temp_path $temp 1 2;",
    ] {
        let bad = load_err(&app_temp_conf(
            "",
            "",
            &format!("location /a {{ fastcgi_pass 127.0.0.1:9; {directive} }}"),
        ));
        assert!(bad.contains("fastcgi_temp_path"), "{directive}: {bad}");
    }

    load_ok(&app_temp_conf(
        "",
        "",
        "location /a { fastcgi_pass 127.0.0.1:9; fastcgi_max_temp_file_size 0; }",
    ));

    let write_small = load_err(&app_temp_conf(
        "",
        "",
        "location /a { fastcgi_pass 127.0.0.1:9; fastcgi_buffer_size 4k; fastcgi_buffers 4 4k; fastcgi_busy_buffers_size 8k; fastcgi_temp_file_write_size 2k; }",
    ));
    assert!(
        write_small.contains("fastcgi_temp_file_write_size"),
        "{write_small}"
    );
    assert!(write_small.contains("equal to or greater"), "{write_small}");

    let max_small = load_err(&app_temp_conf(
        "",
        "",
        "location /a { scgi_pass 127.0.0.1:9; scgi_buffer_size 4k; scgi_buffers 4 4k; scgi_busy_buffers_size 8k; scgi_max_temp_file_size 2k; }",
    ));
    assert!(max_small.contains("scgi_max_temp_file_size"), "{max_small}");

    let buffering_off = load_err(&app_temp_conf(
        "",
        "",
        "location /a { uwsgi_pass 127.0.0.1:9; uwsgi_buffering off; uwsgi_buffer_size 4k; uwsgi_buffers 4 4k; uwsgi_busy_buffers_size 8k; uwsgi_temp_file_write_size 2k; }",
    ));
    assert!(
        buffering_off.contains("uwsgi_temp_file_write_size"),
        "{buffering_off}"
    );

    let memcached = load_err(&app_temp_conf(
        "",
        "",
        "location /a { memcached_pass 127.0.0.1:9; memcached_temp_path /tmp; }",
    ));
    assert!(
        memcached.contains("есть в nginx, у нас пока нет") || memcached.contains("неизвестная"),
        "{memcached}"
    );
    let memcached_max = load_err(&app_temp_conf(
        "",
        "",
        "location /a { memcached_pass 127.0.0.1:9; memcached_max_temp_file_size 8m; }",
    ));
    assert!(
        memcached_max.contains("есть в nginx, у нас пока нет") || memcached_max.contains("неизвестная"),
        "{memcached_max}"
    );
}

fn fcgi_sized_reply(body: &[u8]) -> Vec<u8> {
    let mut out = fcgi_record(
        FCGI_STDOUT,
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .as_bytes(),
    )
    .unwrap();
    out.extend(fcgi_record(FCGI_STDOUT, body).unwrap());
    out.extend(fcgi_record(FCGI_END, &[0, 0, 0, 0, 0, 0, 0, 0]).unwrap());
    out
}

#[tokio::test]
async fn fastcgi_buffered_body_spills_to_temp_and_returns_200() {
    let body = vec![b'x'; 3072];
    let reply_body = body.clone();
    let door = raw_fcgi_door(move || fcgi_sized_reply(&reply_body)).await;
    let temp = tempfile::tempdir().unwrap();
    let temp_text = cache_path_text(&temp);
    let running = Running::boot(&conf(
        "",
        &format!(
            "fastcgi_pass {};\n{}\nfastcgi_temp_path {temp_text} 1 2;",
            door.addr,
            tight_buffers("fastcgi")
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

fn fcgi_padded_header_reply(pad: usize, body: &[u8]) -> Vec<u8> {
    let header = format!(
        "HTTP/1.1 200 OK\r\nX-Pad: {}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
        "a".repeat(pad),
        body.len()
    );
    let mut out = fcgi_record(FCGI_STDOUT, header.as_bytes()).unwrap();
    out.extend(fcgi_record(FCGI_STDOUT, body).unwrap());
    out.extend(fcgi_record(FCGI_END, &[0, 0, 0, 0, 0, 0, 0, 0]).unwrap());
    out
}

#[tokio::test]
async fn fastcgi_body_within_buffers_stays_in_memory_despite_large_header() {
    let body = vec![b'x'; 2048];
    let header = format!(
        "HTTP/1.1 200 OK\r\nX-Pad: {}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
        "a".repeat(2500),
        body.len()
    );
    let head_end = header.find("\r\n\r\n").unwrap();
    assert!(head_end > 2048, "header must exceed 2 KiB: {head_end}");
    assert!(head_end < 3072, "header must stay under 3 KiB: {head_end}");

    let reply_body = body.clone();
    let door = raw_fcgi_door(move || fcgi_padded_header_reply(2500, &reply_body)).await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "fastcgi_pass {};\nfastcgi_buffer_size 3k;\nfastcgi_buffers 4 1k;\nfastcgi_busy_buffers_size 3k;\nfastcgi_max_temp_file_size 0;",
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
    let client_head = response.find("\r\n\r\n").unwrap() + 4;
    assert_eq!(&response.as_bytes()[client_head..], body.as_slice());
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_max_temp_file_size_zero_rejects_body_over_memory() {
    let body = vec![b'x'; 3072];
    let reply_body = body.clone();
    let door = raw_fcgi_door(move || fcgi_sized_reply(&reply_body)).await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "fastcgi_pass {};\n{}\nfastcgi_max_temp_file_size 0;",
            door.addr,
            tight_buffers("fastcgi")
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

#[tokio::test]
async fn fastcgi_body_over_max_temp_file_size_returns_502() {
    let body = vec![b'x'; 3072];
    let reply_body = body.clone();
    let door = raw_fcgi_door(move || fcgi_sized_reply(&reply_body)).await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "fastcgi_pass {};\n{}\nfastcgi_max_temp_file_size 2k;",
            door.addr,
            tight_buffers("fastcgi")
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

#[tokio::test]
async fn scgi_buffered_body_spills_to_temp_and_returns_200() {
    let body = Arc::new(vec![b'y'; 3072]);
    let door = http_body_peer(Kind::Scgi, Arc::clone(&body), true).await;
    let running = Running::boot(&conf(
        "",
        &format!("scgi_pass {};\n{}", door.addr, tight_buffers("scgi")),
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
async fn uwsgi_buffered_body_spills_to_temp_and_returns_200() {
    let body = Arc::new(vec![b'z'; 3072]);
    let door = http_body_peer(Kind::Uwsgi, Arc::clone(&body), true).await;
    let running = Running::boot(&conf(
        "",
        &format!("uwsgi_pass {};\n{}", door.addr, tight_buffers("uwsgi")),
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
async fn app_buffering_off_streams_body_larger_than_memory_without_temp() {
    let body = vec![b'x'; 3072];
    let reply_body = body.clone();
    let door = raw_fcgi_door(move || fcgi_sized_reply(&reply_body)).await;
    let temp = tempfile::tempdir().unwrap();
    let temp_text = cache_path_text(&temp);
    let running = Running::boot(&conf(
        "",
        &format!(
            "fastcgi_pass {};\nfastcgi_buffering off;\n{}\nfastcgi_temp_path {temp_text} 1 2;",
            door.addr,
            tight_buffers("fastcgi")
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
    let leftover: Vec<_> = files_under(temp.path())
        .into_iter()
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("tmp"))
        .collect();
    assert!(leftover.is_empty(), "{leftover:?}");

    for (kind, family, pass) in [
        (Kind::Scgi, "scgi", "scgi_pass"),
        (Kind::Uwsgi, "uwsgi", "uwsgi_pass"),
    ] {
        let body = Arc::new(vec![b'y'; 3072]);
        let door = http_body_peer(kind, Arc::clone(&body), true).await;
        let running = Running::boot(&conf(
            "",
            &format!(
                "{pass} {};\n{family}_buffering off;\n{}",
                door.addr,
                tight_buffers(family)
            ),
        ))
        .await;
        let response = ask(running.addr, &get("/app")).await;
        assert!(
            response.starts_with("HTTP/1.1 200"),
            "{family}: {}",
            &response[..response.len().min(200)]
        );
        running.stop().await;
        door.stop().await;
    }
}

#[tokio::test]
async fn spilled_fastcgi_temp_dir_has_no_leftover_tmp_files() {
    let body = vec![b'x'; 3072];
    let reply_body = body.clone();
    let door = raw_fcgi_door(move || fcgi_sized_reply(&reply_body)).await;
    let temp = tempfile::tempdir().unwrap();
    let temp_text = cache_path_text(&temp);
    let running = Running::boot(&conf(
        "",
        &format!(
            "fastcgi_pass {};\n{}\nfastcgi_temp_path {temp_text} 1 2;",
            door.addr,
            tight_buffers("fastcgi")
        ),
    ))
    .await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(
        response.starts_with("HTTP/1.1 200"),
        "{}",
        &response[..response.len().min(200)]
    );
    running.stop().await;
    door.stop().await;
    wait_temp_empty_tmp(temp.path()).await;
}

async fn wait_temp_empty_tmp(dir: &std::path::Path) {
    let started = Instant::now();
    loop {
        let leftover: Vec<_> = files_under(dir)
            .into_iter()
            .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("tmp"))
            .collect();
        if leftover.is_empty() {
            return;
        }
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "temp dir still has {leftover:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
