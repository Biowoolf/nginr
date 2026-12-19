// `scgi_buffering` / `uwsgi_buffering`. `on` keeps the full-buffer HTTP path
// (Content-Length required, body capped at MAX_REPLY). `off` streams after
// the header, with or without Content-Length, and does not open the next
// upstream once the header has been accepted.

fn large_app_body() -> Arc<Vec<u8>> {
    let size = super::transport::MAX_REPLY + 4096;
    Arc::new(
        (0..size)
            .map(|index| b'a' + u8::try_from(index % 26).unwrap_or(0))
            .collect(),
    )
}

/// Один SCGI/uWSGI-запрос, затем HTTP-ответ и закрытие сокета.
/// Content-Length пишется только если `with_length`.
async fn http_body_peer(kind: Kind, body: Arc<Vec<u8>>, with_length: bool) -> Door {
    accept_loop(move |mut socket: TcpStream| {
        let body = Arc::clone(&body);
        tokio::spawn(async move {
            if read_adapter_request(kind, &mut socket).await.is_none() {
                return;
            }
            let header = if with_length {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                )
            } else {
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n".to_string()
            };
            if socket.write_all(header.as_bytes()).await.is_err() {
                return;
            }
            if socket.write_all(&body).await.is_err() {
                return;
            }
            let _ = socket.shutdown().await;
        });
    })
    .await
}

#[tokio::test]
async fn scgi_uwsgi_buffering_on_rejects_oversized_body_without_failover() {
    let body = large_app_body();
    for (kind, family, pass) in [
        (Kind::Scgi, "scgi", "scgi_pass"),
        (Kind::Uwsgi, "uwsgi", "uwsgi_pass"),
    ] {
        let first = http_body_peer(kind, Arc::clone(&body), true).await;
        let second = http_body_peer(kind, Arc::clone(&body), true).await;
        let running = Running::boot(&conf(
            &format!(
                "upstream u {{ server {}; server {}; }}",
                first.addr, second.addr
            ),
            &format!(
                "{pass} u;\n{family}_buffering on;\n{family}_max_temp_file_size 0;\n{family}_next_upstream error;"
            ),
        ))
        .await;
        let response = ask(running.addr, &get("/app")).await;
        assert!(
            response.starts_with("HTTP/1.1 502"),
            "{family}: {}",
            &response[..response.len().min(200)]
        );
        assert_eq!(
            second.accepts.load(Ordering::SeqCst),
            0,
            "{family}: oversized body must not open the next upstream"
        );
        running.stop().await;
        first.stop().await;
        second.stop().await;
    }
}

#[tokio::test]
async fn scgi_uwsgi_buffering_off_streams_oversized_content_length() {
    let body = large_app_body();
    for (kind, family, pass) in [
        (Kind::Scgi, "scgi", "scgi_pass"),
        (Kind::Uwsgi, "uwsgi", "uwsgi_pass"),
    ] {
        let first = http_body_peer(kind, Arc::clone(&body), true).await;
        let second = http_body_peer(kind, Arc::clone(&body), true).await;
        let running = Running::boot(&conf(
            &format!(
                "upstream u {{ server {}; server {}; }}",
                first.addr, second.addr
            ),
            &format!("{pass} u;\n{family}_buffering off;\n{family}_next_upstream error;"),
        ))
        .await;
        let response = ask(running.addr, &get("/app")).await;
        assert!(
            response.starts_with("HTTP/1.1 200"),
            "{family}: {}",
            &response[..response.len().min(200)]
        );
        let head_end = response.find("\r\n\r\n").unwrap() + 4;
        let received = &response.as_bytes()[head_end..];
        assert_eq!(received.len(), body.len(), "{family}");
        assert_eq!(received, body.as_slice(), "{family}");
        assert_eq!(second.accepts.load(Ordering::SeqCst), 0, "{family}");
        running.stop().await;
        first.stop().await;
        second.stop().await;
    }
}

#[tokio::test]
async fn scgi_uwsgi_buffering_off_reads_body_until_eof_without_content_length() {
    let body = Arc::new(b"eof-body".to_vec());
    for (kind, family, pass) in [
        (Kind::Scgi, "scgi", "scgi_pass"),
        (Kind::Uwsgi, "uwsgi", "uwsgi_pass"),
    ] {
        let door = http_body_peer(kind, Arc::clone(&body), false).await;
        let running = Running::boot(&conf(
            "",
            &format!("{pass} {};\n{family}_buffering off;", door.addr),
        ))
        .await;
        let response = ask(running.addr, &get("/app")).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{family}: {response}");
        assert!(response.contains("eof-body"), "{family}: {response}");
        running.stop().await;
        door.stop().await;
    }
}

#[tokio::test]
async fn scgi_uwsgi_buffering_on_rejects_missing_content_length() {
    let body = Arc::new(b"eof-body".to_vec());
    for (kind, family, pass) in [
        (Kind::Scgi, "scgi", "scgi_pass"),
        (Kind::Uwsgi, "uwsgi", "uwsgi_pass"),
    ] {
        let door = http_body_peer(kind, Arc::clone(&body), false).await;
        let running = Running::boot(&conf(
            "",
            &format!("{pass} {};\n{family}_buffering on;", door.addr),
        ))
        .await;
        let response = ask(running.addr, &get("/app")).await;
        assert!(
            response.starts_with("HTTP/1.1 502"),
            "{family}: {response}"
        );
        running.stop().await;
        door.stop().await;
    }
}
