// `*_request_buffering on|off` for FastCGI, SCGI and uWSGI.
//
// Default/`on` keeps the historical path: the whole client body is read
// before the upstream is contacted. `off` connects and sends the protocol
// prelude first, then streams the body. FastCGI chunked bodies stay
// unbuffered and do not invent CONTENT_LENGTH. SCGI/uWSGI still need a
// length in the protocol header, so an unknown chunked length is buffered.

fn request_buffering_of(config: &crate::Config, index: usize) -> bool {
    config.sites[0].locations[index]
        .app
        .as_ref()
        .unwrap()
        .request_buffering
}

#[test]
fn app_request_buffering_defaults_on_for_fastcgi_scgi_uwsgi() {
    for (pass, family) in [
        ("fastcgi_pass", "fastcgi"),
        ("scgi_pass", "scgi"),
        ("uwsgi_pass", "uwsgi"),
    ] {
        let config = load_ok(&conf("", &format!("{pass} 127.0.0.1:9;")));
        assert!(
            request_buffering_of(&config, 0),
            "{family}_request_buffering default must stay on"
        );
    }
}

#[test]
fn app_request_buffering_inherits_and_location_overrides() {
    for (pass, family) in [
        ("fastcgi_pass", "fastcgi"),
        ("scgi_pass", "scgi"),
        ("uwsgi_pass", "uwsgi"),
    ] {
        let config = load_ok(&format!(
            "events {{ worker_connections 8; }} http {{ {family}_request_buffering off; server {{ listen 127.0.0.1:0; location /inherit {{ {pass} 127.0.0.1:9; }} location /own {{ {family}_request_buffering on; {pass} 127.0.0.1:9; }} }} }}"
        ));
        assert!(
            !request_buffering_of(&config, 0),
            "{family}: http off must inherit into location"
        );
        assert!(
            request_buffering_of(&config, 1),
            "{family}: location on must override inherited off"
        );
    }
}

#[test]
fn app_request_buffering_duplicate_and_bad_value_rejected() {
    for (pass, family) in [
        ("fastcgi_pass", "fastcgi"),
        ("scgi_pass", "scgi"),
        ("uwsgi_pass", "uwsgi"),
    ] {
        let duplicate = load_err(&conf(
            "",
            &format!(
                "{family}_request_buffering on;\n{family}_request_buffering off;\n{pass} 127.0.0.1:9;"
            ),
        ));
        assert!(
            duplicate.contains(&format!("{family}_request_buffering")),
            "{duplicate}"
        );
        for directive in [
            format!("{family}_request_buffering;"),
            format!("{family}_request_buffering maybe;"),
            format!("{family}_request_buffering on off;"),
        ] {
            let rejected = load_err(&conf("", &format!("{directive}\n{pass} 127.0.0.1:9;")));
            assert!(!rejected.is_empty(), "{directive}");
        }
    }
}

#[test]
fn scgi_request_buffering_does_not_change_fastcgi_or_uwsgi() {
    let config = load_ok(
        "events { worker_connections 8; } http { scgi_request_buffering off; server { listen 127.0.0.1:0; location /scgi { scgi_pass 127.0.0.1:9; } location /uwsgi { uwsgi_pass 127.0.0.1:9; } location /fcgi { fastcgi_pass 127.0.0.1:9; } } }",
    );
    let apps: Vec<_> = config.sites[0]
        .locations
        .iter()
        .filter_map(|location| location.app.as_ref())
        .collect();
    let scgi = apps.iter().find(|app| app.kind == Kind::Scgi).unwrap();
    let uwsgi = apps.iter().find(|app| app.kind == Kind::Uwsgi).unwrap();
    let fastcgi = apps.iter().find(|app| app.kind == Kind::Fastcgi).unwrap();
    assert!(!scgi.request_buffering);
    assert!(uwsgi.request_buffering);
    assert!(fastcgi.request_buffering);
}

#[test]
fn memcached_request_buffering_stays_unready() {
    let rejected = load_err(&conf(
        "",
        "memcached_request_buffering on;\nmemcached_pass 127.0.0.1:9;",
    ));
    assert!(rejected.contains("есть в nginx, у нас пока нет"), "{rejected}");
    assert!(rejected.contains("memcached_request_buffering"), "{rejected}");
}

async fn recording_fcgi_door() -> Keeper {
    keepalive_door(|_n, _raw| async { fcgi_stdout(FCGI_PAGE) }).await
}

#[tokio::test]
async fn fastcgi_request_buffering_on_waits_for_full_client_body() {
    let door = recording_fcgi_door().await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "fastcgi_pass {};\nfastcgi_request_buffering on;",
            door.addr
        ),
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(b"POST /app HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(180)).await;
    assert_eq!(
        door.accepts.load(Ordering::SeqCst),
        0,
        "апстрим принял соединение до полного тела"
    );
    client.write_all(b"hello").await.unwrap();
    let raw = timeout(
        Duration::from_secs(4),
        crate::http::read_response(&mut client),
    )
    .await
    .expect("нет ответа после отправки тела")
    .unwrap();
    let text = String::from_utf8_lossy(&raw);
    assert!(text.contains("200") && text.contains("pool-ok"), "{text}");
    let request = door.raw(0);
    assert_eq!(fcgi_stdin(&request), b"hello");
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_request_buffering_default_waits_for_full_client_body() {
    let door = recording_fcgi_door().await;
    let running = Running::boot(&conf("", &format!("fastcgi_pass {};", door.addr))).await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(b"POST /app HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(180)).await;
    assert_eq!(
        door.accepts.load(Ordering::SeqCst),
        0,
        "default request_buffering must wait for the full body"
    );
    client.write_all(b"hello").await.unwrap();
    let raw = timeout(
        Duration::from_secs(4),
        crate::http::read_response(&mut client),
    )
    .await
    .expect("нет ответа после отправки тела")
    .unwrap();
    assert!(String::from_utf8_lossy(&raw).contains("pool-ok"));
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_request_buffering_off_connects_before_client_body_finishes() {
    let door = recording_fcgi_door().await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "fastcgi_pass {};\nfastcgi_request_buffering off;",
            door.addr
        ),
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(
            b"POST /app HTTP/1.1\r\nHost: t\r\nContent-Length: 10\r\nConnection: close\r\n\r\nabc",
        )
        .await
        .unwrap();
    wait_accepts_keeper(&door, 1).await;
    client.write_all(b"defghij").await.unwrap();
    let raw = timeout(
        Duration::from_secs(4),
        crate::http::read_response(&mut client),
    )
    .await
    .expect("нет ответа")
    .unwrap();
    assert!(String::from_utf8_lossy(&raw).contains("pool-ok"));
    let started = Instant::now();
    while door.requests.load(Ordering::SeqCst) == 0 {
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "backend did not receive the streamed FastCGI request"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let request = door.raw(0);
    assert_eq!(fcgi_stdin(&request), b"abcdefghij");
    assert_eq!(fcgi_param_value(&request, "CONTENT_LENGTH"), "10");
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_request_buffering_off_streams_chunked_without_content_length() {
    let door = recording_fcgi_door().await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "fastcgi_pass {};\nfastcgi_request_buffering off;",
            door.addr
        ),
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(
            b"POST /app HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n",
        )
        .await
        .unwrap();
    wait_accepts_keeper(&door, 1).await;
    client.write_all(b"6\r\n world\r\n0\r\n\r\n").await.unwrap();
    let raw = timeout(
        Duration::from_secs(4),
        crate::http::read_response(&mut client),
    )
    .await
    .expect("нет ответа")
    .unwrap();
    assert!(String::from_utf8_lossy(&raw).contains("pool-ok"));
    let started = Instant::now();
    while door.requests.load(Ordering::SeqCst) == 0 {
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "backend did not receive the chunked FastCGI request"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let request = door.raw(0);
    assert_eq!(fcgi_stdin(&request), b"hello world");
    let length = fcgi_param_value(&request, "CONTENT_LENGTH");
    assert!(
        length.is_empty(),
        "chunked FastCGI must not invent CONTENT_LENGTH, got {length:?}"
    );
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_request_buffering_off_does_not_retry_after_body_started() {
    let first = accept_loop(|mut socket: TcpStream| {
        tokio::spawn(async move {
            loop {
                let mut header = [0u8; 8];
                if socket.read_exact(&mut header).await.is_err() {
                    return;
                }
                let kind = header[1];
                let len = usize::from(u16::from_be_bytes([header[4], header[5]]));
                let pad = usize::from(header[6]);
                let mut rest = vec![0u8; len + pad];
                if socket.read_exact(&mut rest).await.is_err() {
                    return;
                }
                if kind == FCGI_STDIN && len > 0 {
                    return;
                }
            }
        });
    })
    .await;
    let second = recording_fcgi_door().await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; server {}; }}\nfastcgi_next_upstream error timeout non_idempotent;",
            first.addr, second.addr
        ),
        "fastcgi_pass u;\nfastcgi_request_buffering off;",
    ))
    .await;
    let response = ask(
        running.addr,
        "POST /app HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    )
    .await;
    assert!(
        response.contains("502") || response.contains("504"),
        "{response}"
    );
    assert_eq!(
        second.accepts.load(Ordering::SeqCst),
        0,
        "streamed body must not be replayed on the next upstream"
    );
    running.stop().await;
    first.stop().await;
    second.stop().await;
}

#[tokio::test]
async fn fastcgi_request_buffering_off_does_not_retry_pooled_connection_after_body_started() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicU32::new(0));
    let requests = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let shutdown = CancellationToken::new();
    let stop = shutdown.clone();
    let opened = Arc::clone(&accepts);
    let seen = Arc::clone(&requests);
    let task = tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                () = stop.cancelled() => break,
                result = listener.accept() => result,
            };
            let Ok((mut socket, _)) = accepted else { break };
            opened.fetch_add(1, Ordering::SeqCst);
            let stop = stop.clone();
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                tokio::select! {
                    () = stop.cancelled() => {}
                    () = async move {
                        while let Some(raw) = read_fcgi_request(&mut socket).await {
                            let n = {
                                let mut hits = seen.lock().unwrap_or_else(|err| err.into_inner());
                                hits.push(raw);
                                hits.len() - 1
                            };
                            if n == 0 {
                                if socket.write_all(&fcgi_stdout(FCGI_PAGE)).await.is_err() {
                                    return;
                                }
                            } else {
                                // Второй запрос прочитан вместе с телом;
                                // закрываем сокет без ответа. Повтор на
                                // свежем соединении дал бы третий запрос.
                                return;
                            }
                        }
                    } => {}
                }
            });
        }
    });
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {addr}; keepalive 4; }}\nfastcgi_keep_conn on;"
        ),
        "fastcgi_pass u;\nfastcgi_request_buffering off;",
    ))
    .await;
    let first = ask(running.addr, &get("/app")).await;
    assert!(first.contains("200") && first.contains("pool-ok"), "{first}");
    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    let second = ask(
        running.addr,
        "POST /app HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    )
    .await;
    assert!(
        second.contains("502") || second.contains("504"),
        "{second}"
    );
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "streamed body must not reopen a fresh FastCGI connection"
    );
    let seen = requests
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    assert_eq!(seen.len(), 2, "backend must see exactly two requests");
    assert_eq!(fcgi_stdin(&seen[1]), b"hello");
    assert!(
        seen.get(2).is_none_or(|raw| fcgi_stdin(raw) != b""),
        "there must be no third request with empty STDIN"
    );
    running.stop().await;
    shutdown.cancel();
    let _ = task.await;
}

#[tokio::test]
async fn scgi_request_buffering_off_connects_before_client_body_finishes() {
    let hits = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&hits);
    let door = accept_loop(move |mut socket: TcpStream| {
        let hits = Arc::clone(&seen);
        tokio::spawn(async move {
            let Some(record) = read_scgi_request(&mut socket).await else {
                return;
            };
            push_hit(&hits, String::from_utf8_lossy(&record.body).into_owned());
            let page = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok";
            let _ = socket.write_all(page).await;
        });
    })
    .await;
    let running = Running::boot(&conf(
        "",
        &format!("scgi_pass {};\nscgi_request_buffering off;", door.addr),
    ))
    .await;
    let mut client = TcpStream::connect(running.addr).await.unwrap();
    client
        .write_all(
            b"POST /app HTTP/1.1\r\nHost: t\r\nContent-Length: 10\r\nConnection: close\r\n\r\nabc",
        )
        .await
        .unwrap();
    wait_accepts(&door, 1).await;
    client.write_all(b"defghij").await.unwrap();
    let raw = timeout(
        Duration::from_secs(4),
        crate::http::read_response(&mut client),
    )
    .await
    .expect("нет ответа")
    .unwrap();
    assert!(String::from_utf8_lossy(&raw).contains("ok"));
    let started = Instant::now();
    loop {
        if hits
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .iter()
            .any(|body| body == "abcdefghij")
        {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "SCGI backend did not receive the streamed body"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    running.stop().await;
    door.stop().await;
}

async fn wait_accepts_keeper(door: &Keeper, want: u32) {
    let started = Instant::now();
    while door.accepts.load(Ordering::SeqCst) < want {
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "не дождались accept {want}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
